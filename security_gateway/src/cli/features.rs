use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{ArgGroup, Args, Subcommand};
use security_gateway::config::{self, Overrides};
use security_gateway::datapath::CoreProgram;
use security_gateway::features::{
    check::Problem,
    definition::Definition,
    elf::{MapInfo, MapKind},
    hook::Hook,
    load, pcap,
    plan::Plan,
    record::{self, Records},
    runtime::{attach_of, open_table},
    spec::{self, SOURCES, Spec, compile::OpenRecords, connection::CONN_SOURCES},
};
use security_gateway::forwarding::Mode;
use security_gateway::kernel::bpf::user::{Ring, Table, UserProgram};

#[derive(Debug, Args)]
pub struct FeaturesArgs {
    #[command(subcommand)]
    command: FeaturesCommand,
}

#[derive(Debug, Subcommand)]
enum FeaturesCommand {
    Test(TestArgs),
    /// Write a feature spec to start from, and the spec schema next to it
    Init(InitArgs),
    /// Check a feature spec and show what wnc-gw fills in
    Check(CheckArgs),
    /// List the packet fields a feature spec can use
    Sources,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("start").required(true).args(["ring", "table", "from"])))]
struct InitArgs {
    /// The spec file to write (not overwritten)
    path: PathBuf,
    /// A record per packet (ring buffer)
    #[arg(long)]
    ring: bool,
    /// Values added up per key (table)
    #[arg(long)]
    table: bool,
    /// A copy of an example spec: perpacket, firstn, timewindow, ladder, window, flowend or connend
    #[arg(long, value_name = "EXAMPLE")]
    from: Option<String>,
}

#[derive(Debug, Args)]
struct CheckArgs {
    path: PathBuf,
}

#[derive(Debug, Args)]
struct TestArgs {
    name: String,
    pcap: PathBuf,
    /// Use the packets' times in the pcap instead of the clock (feature specs only). They are
    /// written over the start of each frame's Ethernet header, which specs do not read
    #[arg(long)]
    pcap_time: bool,
}

const RING_DRAIN_EVERY: usize = 1_000;

pub fn run(config_path: Option<&Path>, overrides: Overrides, args: FeaturesArgs) -> ExitCode {
    let result = match args.command {
        FeaturesCommand::Test(args) => test(config_path, overrides, &args),
        FeaturesCommand::Init(args) => init(&args),
        FeaturesCommand::Check(args) => check_spec(&args.path),
        FeaturesCommand::Sources => {
            sources();
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn feature_name(path: &Path) -> String {
    path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

fn init(args: &InitArgs) -> Result<(), String> {
    let text = match (&args.from, args.table) {
        (Some(name), _) => spec::template_from(name).ok_or_else(|| {
            let known: Vec<&str> = spec::EXAMPLE_SPECS.iter().map(|(n, _)| *n).collect();
            format!("no example spec named {name:?} (known: {})", known.join(", "))
        })?,
        (None, true) => spec::TEMPLATE_TABLE.to_string(),
        (None, false) => spec::TEMPLATE_RING.to_string(),
    };
    Spec::parse(&text, &feature_name(&args.path)).map_err(|e| format!("the starting spec does not parse: {e}"))?;
    write_new(&args.path, &text)?;
    out!("wrote {}", args.path.display());
    let schema = args.path.parent().unwrap_or(Path::new("")).join(spec::SCHEMA_FILE);
    if !schema.exists() {
        write_new(&schema, spec::SCHEMA)?;
        out!("wrote {} (the spec's \"$schema\": editors use it to complete and check the file)", schema.display());
    }
    out!("check it with: wnc-gw features check {}", args.path.display());
    Ok(())
}

fn write_new(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(text.as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn field_text(f: &security_gateway::features::definition::Field) -> String {
    let ty = serde_json::to_value(f.scalar).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let len = f.len.map(|n| format!("[{n}]")).unwrap_or_default();
    let endian = if f.endian == security_gateway::features::definition::Endian::Big { " big-endian" } else { "" };
    format!("{}@{} {ty}{len}{endian}", f.name, f.offset)
}

fn check_spec(path: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let name = feature_name(path);
    let s = Spec::parse(&text, &name).map_err(|e| format!("{}: {e}", path.display()))?;
    spec::compile::compile(&[&s]).map_err(|e| format!("{}: {e}", path.display()))?;
    print_spec(&name, &s);
    Ok(())
}

/// What a spec makes: its map, states, layout, and what wnc-gw filled in (`features check`, doctor).
pub(crate) fn print_spec(name: &str, s: &Spec) {
    let d = &s.definition;
    match &s.emit {
        spec::Emit::Ring(r) => out!("feature {name}: ring {}, {} bytes", d.map, r.size),
        spec::Emit::Record(r) => out!("feature {name}: record {}, {} record(s), {} bytes of ring", d.map, r.entries, r.ring_size),
        spec::Emit::Connection(c) => out!("feature {name}: connection {}, {} connection(s), {} bytes of ring", d.map, c.entries, c.ring_size),
        spec::Emit::Table(t) => {
            let per_cpu = if t.per_cpu { ", per-CPU" } else { "" };
            out!("feature {name}: table {}, {} entries{per_cpu}, {} update(s) per packet", d.map, t.entries, t.updates.len())
        }
    }
    for st in &s.state {
        let key = match &st.key {
            spec::StateKey::Global => "one value for all packets".to_string(),
            spec::StateKey::Flow => format!("key flow ({} entries)", st.entries),
            spec::StateKey::Fields(f) => format!("key of {} value(s) ({} entries)", f.len(), st.entries),
        };
        let kind = match st.kind {
            spec::StateKind::Count => "count",
            spec::StateKind::Since => "since",
        };
        let when = if st.when.is_some() { ", with a condition" } else { "" };
        out!("  state {}: {kind}, {key}{when}", st.name);
    }
    if let Some(key) = &d.key {
        out!("  key ({} bytes): {}", key.size, key.fields.iter().map(field_text).collect::<Vec<_>>().join(", "));
    }
    out!("  value ({} bytes): {}", d.value.size, d.value.fields.iter().map(field_text).collect::<Vec<_>>().join(", "));
    if !d.derived.is_empty() {
        out!("  derived: {}", d.derived.iter().map(|x| x.name.as_str()).collect::<Vec<_>>().join(", "));
    }
    if !s.filled.is_empty() {
        out!("  filled in:");
        for line in &s.filled {
            out!("    {line}");
        }
    }
}

fn sources() {
    let width = SOURCES.iter().map(|s| s.name.len()).max().unwrap_or(0);
    for s in &SOURCES {
        let ty = serde_json::to_value(s.scalar).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let len = s.len.map(|n| format!("[{n}]")).unwrap_or_default();
        out!("{:width$}  {:8}  {}", s.name, format!("{ty}{len}"), s.about);
    }
    out!("\nOnly in a \"connection\" spec, which has no others:");
    let width = CONN_SOURCES.iter().map(|s| s.name.len()).max().unwrap_or(0);
    for s in CONN_SOURCES {
        out!("{:width$}  {}", s.name, s.about);
    }
}

fn test(config_path: Option<&Path>, overrides: Overrides, args: &TestArgs) -> Result<(), String> {
    let config = config::load(config_path, overrides).map_err(|e| e.to_string())?;
    let (definition, info, program, hook, open) = match config.features.iter().find(|f| f.name == args.name) {
        Some(_) if args.pcap_time => return Err("--pcap-time is only for feature specs".to_string()),
        Some(feature) => {
            let loaded = load::load(feature.program.as_path(), feature.definition.as_path(), &feature.entry, feature.hook)
                .map_err(|e| e.to_string())?;
            report(&args.name, &loaded.problems)?;
            let info = loaded.elf.maps[&loaded.definition.map];
            let program = UserProgram::load(&loaded.bytes, &feature.entry, attach_of(feature.hook)).map_err(|e| e.to_string())?;
            (loaded.definition, info, Runner::User(program), feature.hook, None)
        }
        None => match config.feature_specs.iter().find(|f| f.name == args.name) {
            Some(feature) => spec_program(&feature.name, feature.spec.as_path(), args.pcap_time)?,
            None => return Err(format!("the config has no [[features]] named {:?}", args.name)),
        },
    };
    let file = File::open(&args.pcap).map_err(|e| format!("cannot open {}: {e}", args.pcap.display()))?;
    let mut packets = Vec::new();
    for (time_ns, mut packet) in pcap::timed_packets(BufReader::new(file)).map_err(|e| e.to_string())? {
        if args.pcap_time && let Some(start) = packet.first_chunk_mut::<8>() {
            *start = time_ns.to_ne_bytes();
        }
        packets.push(packet);
    }
    let mut program = program;
    let mut returns: BTreeMap<u32, usize> = BTreeMap::new();
    let mut plan = Plan::new(&definition, &args.name, info.kind.per_cpu(), info.kind.is_array());
    let bad = if info.kind.is_events() {
        let mut ring = program.take_ring(&definition.map)?;
        let mut records = Vec::new();
        for (i, packet) in packets.iter().enumerate() {
            *returns.entry(program.test_run(packet)?).or_default() += 1;
            if i % RING_DRAIN_EVERY == RING_DRAIN_EVERY - 1 {
                records.extend(ring.drain(usize::MAX));
            }
        }
        records.extend(ring.drain(usize::MAX));
        if let Some(open) = &open {
            let still_open = program.open_records(open, definition.value.size, info.max_entries as usize)?;
            if !still_open.is_empty() {
                eprintln!("note: the last {} record(s) were still open when the packets ended; run sends them when they end or expire", still_open.len());
            }
            records.extend(still_open);
        }
        plan.round(&records[..], Instant::now())
    } else {
        let key_size = definition.key.as_ref().map_or(0, |k| k.size);
        let mut table = program.take_table(&definition.map, key_size, definition.value.size, info.kind.per_cpu())?;
        for packet in &packets {
            *returns.entry(program.test_run(packet)?).or_default() += 1;
        }
        table.read(info.max_entries as usize).map_err(|e| format!("cannot read map {}: {e}", definition.map))?;
        plan.round(&table, Instant::now())
    };
    let ts_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    let mut lines = Vec::new();
    plan.json(&mut lines, ts_ms);
    for line in String::from_utf8_lossy(&lines).lines() {
        print_line(line);
    }
    let returned: Vec<String> = returns.iter().map(|(value, n)| format!("{} ×{n}", return_name(hook, *value))).collect();
    eprintln!(
        "ran {} packets from {}: returned {}; {} records{}",
        packets.len(),
        args.pcap.display(),
        if returned.is_empty() { "nothing".to_string() } else { returned.join(", ") },
        plan.len(),
        if bad > 0 { format!(", {bad} did not match the definition's size") } else { String::new() }
    );
    Ok(())
}

fn report(name: &str, problems: &[Problem]) -> Result<(), String> {
    for problem in problems {
        if problem.blocks_loading() {
            return Err(format!("feature {name}: {problem} (see wnc-gw doctor)"));
        }
        eprintln!("note: feature {name}: {problem}");
    }
    Ok(())
}

/// A feature spec: the core with only this spec's generated program, loaded but not attached.
/// The definition returned names the core's map that holds the spec's output.
fn spec_program(name: &str, path: &Path, pcap_time: bool) -> Result<(Definition, MapInfo, Runner, Hook, Option<OpenRecords>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let spec = Spec::parse(&text, name).map_err(|e| format!("feature {name}: {}: {e}", path.display()))?;
    let mut compiled = spec::compile::compile(&[&spec]).map_err(|e| format!("feature {name}: {e}"))?;
    compiled.frame_time = pcap_time;
    let out = compiled.outputs[0].clone();
    let core = CoreProgram::load_with(&[], Mode::Bridge, Some(&compiled)).map_err(|e| e.to_string())?;
    let kind = match (out.ring, out.per_cpu) {
        (true, _) => MapKind::RingBuf,
        (false, true) => MapKind::PerCpuHash,
        (false, false) => MapKind::Hash,
    };
    let mut definition = spec.definition;
    let info = MapInfo {
        kind,
        key_size: definition.key.as_ref().map_or(0, |k| k.size as u32),
        value_size: definition.value.size as u32,
        max_entries: out.entries.max(1),
    };
    definition.map = out.map;
    Ok((definition, info, Runner::Core(core), Hook::TcIngress, out.open))
}

/// What a test run runs: a user's program, or the core program with a spec's generated program.
enum Runner {
    User(UserProgram),
    Core(CoreProgram),
}

impl Runner {
    fn test_run(&self, packet: &[u8]) -> Result<u32, String> {
        match self {
            Self::User(p) => p.test_run(packet).map_err(|e| e.to_string()),
            Self::Core(c) => c.run_once(packet).map_err(|e| e.to_string()),
        }
    }

    fn take_ring(&mut self, map: &str) -> Result<Ring, String> {
        match self {
            Self::User(p) => p.take_ring(map).map_err(|e| e.to_string()),
            Self::Core(c) => Ring::from_map(c.take_map(map).map_err(|e| e.to_string())?, map).map_err(|e| e.to_string()),
        }
    }

    /// The records of a record spec that have packets not sent yet.
    fn open_records(&mut self, open: &OpenRecords, size: usize, limit: usize) -> Result<Vec<Vec<u8>>, String> {
        let Self::Core(core) = self else { return Ok(Vec::new()) };
        let map = core.take_map(&open.map).map_err(|e| e.to_string())?;
        let mut table = open_table(map, open, size)?;
        table.read(limit).map_err(|e| format!("cannot read map {}: {e}", open.map))?;
        let read = record::OpenRecords { table: &table, locked: open.locked };
        Ok((0..table.len()).filter(|&i| read.live(i)).map(|i| read.copy(i, 0).to_vec()).collect())
    }

    fn take_table(&mut self, map: &str, key_size: usize, value_size: usize, per_cpu: bool) -> Result<Table, String> {
        match self {
            Self::User(p) => p.take_table(map, key_size, value_size, per_cpu).map_err(|e| e.to_string()),
            Self::Core(c) => Table::from_map(c.take_map(map).map_err(|e| e.to_string())?, map, key_size, value_size, per_cpu).map_err(|e| e.to_string()),
        }
    }
}

fn print_line(line: &str) {
    out!("{}", line.trim_end());
}

fn return_name(hook: Hook, value: u32) -> String {
    let name = match (hook, value as i32) {
        (Hook::Xdp(_), 0) => "XDP_ABORTED",
        (Hook::Xdp(_), 1) => "XDP_DROP",
        (Hook::Xdp(_), 2) => "XDP_PASS",
        (Hook::Xdp(_), 3) => "XDP_TX",
        (Hook::Xdp(_), 4) => "XDP_REDIRECT",
        (Hook::TcIngress | Hook::TcEgress, -1) => "TCX_NEXT",
        (Hook::TcIngress | Hook::TcEgress, 0) => "TCX_PASS",
        (Hook::TcIngress | Hook::TcEgress, 2) => "TCX_DROP",
        (Hook::TcIngress | Hook::TcEgress, 7) => "TCX_REDIRECT",
        _ => return format!("{}", value as i32),
    };
    name.to_string()
}

#[cfg(test)]
mod tests;

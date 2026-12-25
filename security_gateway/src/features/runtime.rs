use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::future::{FutureExt, select_all};
use tokio::io::unix::AsyncFd;
use tokio::time::{self, Interval, MissedTickBehavior};
use tracing::{debug, error, info, warn};

use super::definition::Definition;
use super::elf::{MapInfo, MapKind};
use super::hook::{Hook, XdpMode};
use super::load;
use super::plan::Plan;
use super::record::OpenRecords;
use super::spec::compile::OpenRecords as OpenMap;
use crate::issue::Issue;
use crate::kernel::bpf::user::{Attach, BpfMap, Ring, Table, UserProgram};

pub const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
const RING_BATCH: usize = 10_000;
const STATS_LIMIT: usize = 64;
const REPORT_EVERY: Duration = Duration::from_secs(60);

pub struct Spec<'a> {
    pub name: &'a str,
    pub program: &'a Path,
    pub entry: &'a str,
    pub definition: &'a Path,
    pub hook: Hook,
    pub interval: Duration,
}

/// A feature spec's map, taken from the core program, and what it holds (DECISIONS.md §26).
pub struct SpecOutput {
    pub name: String,
    pub definition: Definition,
    pub map: BpfMap,
    pub ring: bool,
    pub per_cpu: bool,
    pub entries: u32,
    /// A record or connection spec's open records.
    pub open: Option<(BpfMap, OpenMap)>,
    /// The array and index that count packets left out because that map was full.
    pub missed: Option<(BpfMap, u32)>,
    pub interval: Duration,
}

/// A record spec's map, read for the records that have expired.
struct Expiring {
    table: Table,
    locked: bool,
    tick: Interval,
    limit: usize,
    missed: Option<Missed>,
}

/// Packets that were not counted in any record because the map was full.
struct Missed {
    stats: Table,
    index: u32,
    seen: u64,
    reported: Option<Instant>,
}

impl Missed {
    /// How many more there are, at most once every REPORT_EVERY.
    fn more(&mut self, now: Instant) -> Option<u64> {
        if self.reported.is_some_and(|t| now.duration_since(t) < REPORT_EVERY) {
            return None;
        }
        self.stats.read(STATS_LIMIT).ok()?;
        let i = (0..self.stats.len()).find(|&i| self.stats.key(i) == self.index.to_ne_bytes())?;
        let total = u64::from_ne_bytes(self.stats.value(i, 0).try_into().ok()?);
        let more = total.wrapping_sub(self.seen);
        self.seen = total;
        (more > 0).then(|| {
            self.reported = Some(now);
            more
        })
    }
}

enum Source {
    Table { table: Table, tick: Interval, limit: usize },
    Ring(AsyncFd<Ring>),
    Record { ring: AsyncFd<Ring>, open: Expiring },
}

struct Running {
    name: String,
    source: Source,
    plan: Plan,
    buffer: Vec<u8>,
    sink: Sink,
    _program: Option<Arc<UserProgram>>,
    written: u64,
    bad: u64,
    bad_reported: u64,
    read_failing: bool,
    last_report: Instant,
}

#[derive(Default)]
pub struct Features {
    running: Vec<Running>,
}

impl Features {
    pub fn start(specs: &[Spec<'_>], spec_outputs: Vec<SpecOutput>, ifindexes: &[u32], out_dir: &Path) -> Self {
        let checked: Vec<(&Spec<'_>, load::Loaded)> = specs.iter().filter_map(|spec| check(spec).map(|loaded| (spec, loaded))).collect();
        let groups = shared(
            &checked
                .iter()
                .map(|(spec, loaded)| Share { bytes: &loaded.bytes, entry: spec.entry, hook: spec.hook, map: &loaded.definition.map })
                .collect::<Vec<_>>(),
        );
        let mut checked: Vec<Option<_>> = checked.into_iter().map(Some).collect();
        let mut running: Vec<Running> = groups
            .into_iter()
            .flat_map(|group| start_group(group.iter().filter_map(|&i| checked[i].take()).collect(), ifindexes, out_dir))
            .collect();
        running.extend(start_spec_outputs(spec_outputs, out_dir));
        Self { running }
    }

    pub fn is_empty(&self) -> bool {
        self.running.is_empty()
    }

    /// Waits until a map is due to be read or a ring buffer has records, and handles it.
    pub async fn step(&mut self) {
        if self.running.is_empty() {
            return std::future::pending().await;
        }
        let waits = self.running.iter_mut().map(|r| r.step().boxed());
        select_all(waits).await;
    }
}

impl Drop for Features {
    fn drop(&mut self) {
        for r in &self.running {
            info!(feature = r.name.as_str(), records = r.written, bad_records = r.bad, "feature program detached");
        }
    }
}

pub fn attach_of(hook: Hook) -> Attach {
    match hook {
        Hook::Xdp(XdpMode::Native) => Attach::Xdp { generic: false },
        Hook::Xdp(XdpMode::Generic) => Attach::Xdp { generic: true },
        Hook::TcIngress => Attach::TcxIngressLast,
        Hook::TcEgress => Attach::TcxEgressLast,
    }
}

fn failed(name: &str, e: &dyn std::fmt::Display) {
    error!(
        code = %Issue::FeatureLoadFailed,
        feature = name,
        error = %e,
        "cannot start the feature program; running without it (forwarding and inspection are not affected)"
    );
}

fn check(spec: &Spec<'_>) -> Option<load::Loaded> {
    let loaded = match load::load(spec.program, spec.definition, spec.entry, spec.hook) {
        Ok(loaded) => loaded,
        Err(e) => {
            failed(spec.name, &e);
            return None;
        }
    };
    if let Some(problem) = loaded.problems.iter().find(|p| p.blocks_loading()) {
        failed(spec.name, problem);
        return None;
    }
    Some(loaded)
}

struct Share<'a> {
    bytes: &'a [u8],
    entry: &'a str,
    hook: Hook,
    map: &'a str,
}

/// Groups the features that can run on one loaded copy of their program: the same object file,
/// entry and hook, each reading a different map. Returns indexes into `features`, in their order.
fn shared(features: &[Share<'_>]) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for (i, f) in features.iter().enumerate() {
        let fits = |group: &Vec<usize>| {
            let first = &features[group[0]];
            first.bytes == f.bytes && first.entry == f.entry && first.hook == f.hook && group.iter().all(|&j| features[j].map != f.map)
        };
        match groups.iter_mut().find(|group| fits(group)) {
            Some(group) => group.push(i),
            None => groups.push(vec![i]),
        }
    }
    groups
}

fn start_group(members: Vec<(&Spec<'_>, load::Loaded)>, ifindexes: &[u32], out_dir: &Path) -> Vec<Running> {
    let Some((first, loaded)) = members.first() else { return Vec::new() };
    let all_failed = |e: &dyn std::fmt::Display| members.iter().for_each(|(spec, _)| failed(spec.name, e));
    let mut program = match UserProgram::load(&loaded.bytes, first.entry, attach_of(first.hook)) {
        Ok(program) => program,
        Err(e) => {
            all_failed(&e);
            return Vec::new();
        }
    };
    for &ifindex in ifindexes {
        if let Err(e) = program.attach(ifindex) {
            all_failed(&e);
            return Vec::new();
        }
    }
    let mut opened = Vec::new();
    for (spec, loaded) in &members {
        let definition = &loaded.definition;
        let opened_one = program
            .take_map(&definition.map)
            .map_err(|e| e.to_string())
            .and_then(|map| open(spec.name, definition, loaded.elf.maps[&definition.map], spec.interval, map, out_dir));
        match opened_one {
            Ok(one) => {
                info!(
                    feature = spec.name,
                    prog_id = program.id().unwrap_or_default(),
                    hook = %spec.hook,
                    map = definition.map.as_str(),
                    output = %one.sink.path.display(),
                    "feature program attached"
                );
                opened.push(one);
            }
            Err(e) => failed(spec.name, &e),
        }
    }
    let program = Arc::new(program);
    opened.into_iter().map(|one| Running::new(one, Some(Arc::clone(&program)))).collect()
}

fn start_spec_outputs(outputs: Vec<SpecOutput>, out_dir: &Path) -> Vec<Running> {
    let mut running = Vec::new();
    for out in outputs {
        let kind = match (out.ring, out.per_cpu) {
            (true, _) => MapKind::RingBuf,
            (false, true) => MapKind::PerCpuHash,
            (false, false) => MapKind::Hash,
        };
        let info = MapInfo {
            kind,
            key_size: out.definition.key.as_ref().map_or(0, |k| k.size as u32),
            value_size: out.definition.value.size as u32,
            max_entries: out.entries,
        };
        let opened = open(&out.name, &out.definition, info, out.interval, out.map, out_dir).and_then(|one| match out.open {
            Some((map, open)) => one.expiring(map, &open, out.missed, out.entries, out.interval),
            None => Ok(one),
        });
        match opened {
            Ok(one) => {
                info!(feature = out.name.as_str(), output = %one.sink.path.display(), "feature spec started in the core ebpf program");
                running.push(Running::new(one, None));
            }
            Err(e) => failed(&out.name, &e),
        }
    }
    running
}

struct Opened {
    name: String,
    plan: Plan,
    source: Source,
    sink: Sink,
}

impl Opened {
    fn expiring(mut self, map: BpfMap, open: &OpenMap, missed: Option<(BpfMap, u32)>, entries: u32, interval: Duration) -> Result<Self, String> {
        let Source::Ring(ring) = self.source else { return Err("a record spec sends its records through a ring".to_string()) };
        let size = self.plan.value_size();
        let table = open_table(map, open, size)?;
        let missed = match missed {
            Some((stats, index)) => {
                let stats = Table::from_map(stats, "of statistics", 4, 8, false).map_err(|e| e.to_string())?;
                Some(Missed { stats, index, seen: 0, reported: None })
            }
            None => None,
        };
        let open = Expiring { table, locked: open.locked, tick: ticks(interval), limit: entries as usize, missed };
        self.source = Source::Record { ring, open };
        Ok(self)
    }
}

/// The reader of a record or connection spec's open records, each `size` bytes.
pub fn open_table(map: BpfMap, open: &OpenMap, size: usize) -> Result<Table, String> {
    let table = if open.locked {
        Table::from_locked_map(map, &open.map, open.key_size, open.value_size(size))
    } else {
        Table::from_map(map, &open.map, open.key_size, size, false)
    };
    table.map_err(|e| e.to_string())
}

fn ticks(interval: Duration) -> Interval {
    let mut tick = time::interval(interval);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick
}

/// Takes the records that have expired out of the map, and keeps those with something to send.
fn take_expired_records(table: &mut Table, locked: bool, limit: usize, plan: &Plan, now_ns: u64) -> io::Result<()> {
    table.read(limit)?;
    table.take_expired(|table, i| {
        let records = OpenRecords { table, locked };
        records.begun(i) && plan.expired(&records, i, now_ns)
    })?;
    table.retain(|table, i| OpenRecords { table, locked }.sent_when_expired(i));
    Ok(())
}

fn open(name: &str, definition: &Definition, info: MapInfo, interval: Duration, map: BpfMap, out_dir: &Path) -> Result<Opened, String> {
    let source = if info.kind.is_events() {
        let ring = Ring::from_map(map, &definition.map).map_err(|e| e.to_string())?;
        Source::Ring(ring.into_async().map_err(|e| e.to_string())?)
    } else {
        let key_size = definition.key.as_ref().map_or(0, |k| k.size);
        let table = Table::from_map(map, &definition.map, key_size, definition.value.size, info.kind.per_cpu()).map_err(|e| e.to_string())?;
        Source::Table { table, tick: ticks(interval), limit: info.max_entries as usize }
    };
    let sink = Sink::open(out_dir, name).map_err(|e| format!("cannot open the output file in {}: {e}", out_dir.display()))?;
    let plan = Plan::new(definition, name, info.kind.per_cpu(), info.kind.is_array());
    Ok(Opened { name: name.to_string(), plan, source, sink })
}

impl Running {
    fn new(opened: Opened, program: Option<Arc<UserProgram>>) -> Self {
        Self {
            name: opened.name,
            plan: opened.plan,
            source: opened.source,
            buffer: Vec::new(),
            sink: opened.sink,
            _program: program,
            written: 0,
            bad: 0,
            bad_reported: 0,
            read_failing: false,
            last_report: Instant::now(),
        }
    }

    async fn step(&mut self) {
        let bad = match &mut self.source {
            Source::Table { table, tick, limit } => {
                tick.tick().await;
                let batched = table.reads_in_batches();
                let plan = &self.plan;
                let read = table.read(*limit).and_then(|()| {
                    if !plan.expires() {
                        return Ok(());
                    }
                    let now = monotonic_ns();
                    table.take_expired(|t, i| plan.expired(t, i, now))
                });
                self.read_failing = read_result(&self.name, self.read_failing, &read);
                match read {
                    Ok(()) => {
                        if batched && !table.reads_in_batches() {
                            info!(feature = self.name.as_str(), "the kernel cannot read this map in batches; reading one entry at a time");
                        }
                        self.plan.round(&*table, Instant::now())
                    }
                    Err(_) => return,
                }
            }
            Source::Ring(ring) => {
                let Some(records) = next_records(ring).await else { return };
                self.plan.round(&records[..], Instant::now())
            }
            Source::Record { ring, open } => {
                let records = tokio::select! {
                    records = next_records(ring) => Some(records),
                    _ = open.tick.tick() => None,
                };
                match records {
                    Some(Some(records)) => self.plan.round(&records[..], Instant::now()),
                    Some(None) => return,
                    None => {
                        if let Some(packets) = open.missed.as_mut().and_then(|m| m.more(Instant::now())) {
                            warn!(
                                code = %Issue::FeatureTableFull,
                                feature = self.name.as_str(),
                                packets,
                                "the feature's map is full; packets of new records are not counted"
                            );
                        }
                        if !self.plan.expires() {
                            return;
                        }
                        let read = take_expired_records(&mut open.table, open.locked, open.limit, &self.plan, monotonic_ns());
                        self.read_failing = read_result(&self.name, self.read_failing, &read);
                        if read.is_err() || open.table.is_empty() {
                            return;
                        }
                        self.plan.round(&OpenRecords { table: &open.table, locked: open.locked }, Instant::now())
                    }
                }
            }
        };
        self.bad += bad;
        let now = Instant::now();
        self.buffer.clear();
        let ts_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        self.plan.json(&mut self.buffer, ts_ms);
        match self.sink.write(&self.buffer) {
            Ok(()) => self.written += self.plan.len() as u64,
            Err(e) => {
                if !self.sink.failing {
                    self.sink.failing = true;
                    warn!(code = %Issue::FeatureOutputFailed, feature = self.name.as_str(), error = %e, "cannot write feature records");
                }
            }
        }
        debug!(feature = self.name.as_str(), records = self.plan.len(), "feature records written");
        if self.bad > self.bad_reported && now.duration_since(self.last_report) >= REPORT_EVERY {
            warn!(
                code = %Issue::FeatureRecordsDropped,
                feature = self.name.as_str(),
                dropped = self.bad - self.bad_reported,
                "feature records did not match the definition's size and were dropped"
            );
            self.bad_reported = self.bad;
            self.last_report = now;
        }
    }
}

async fn next_records(ring: &mut AsyncFd<Ring>) -> Option<Vec<Vec<u8>>> {
    let mut guard = ring.readable_mut().await.ok()?;
    let records = guard.get_inner_mut().drain(RING_BATCH);
    if records.len() < RING_BATCH {
        guard.clear_ready();
    }
    Some(records)
}

/// Logs when a map stops being readable and when it can be read again. Returns whether it fails now.
fn read_result(name: &str, failing: bool, read: &io::Result<()>) -> bool {
    match read {
        Ok(()) if failing => info!(feature = name, "feature map can be read again"),
        Err(e) if !failing => warn!(code = %Issue::FeatureReadFailed, feature = name, error = %e, "cannot read the feature map"),
        _ => {}
    }
    read.is_err()
}

/// The clock bpf_ktime_get_ns() reads.
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is a valid timespec for clock_gettime to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

struct Sink {
    path: PathBuf,
    file: BufWriter<File>,
    size: u64,
    max: u64,
    failing: bool,
}

impl Sink {
    fn open(dir: &Path, name: &str) -> io::Result<Self> {
        Self::open_with(dir, name, MAX_OUTPUT_BYTES)
    }

    fn open_with(dir: &Path, name: &str, max: u64) -> io::Result<Self> {
        fs::DirBuilder::new().recursive(true).mode(0o750).create(dir)?;
        let path = dir.join(format!("{name}.jsonl"));
        let file = OpenOptions::new().create(true).append(true).mode(0o640).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self { path, file: BufWriter::new(file), size, max, failing: false })
    }

    /// Appends whole lines; the file is renamed only between writes, so no line is split.
    fn write(&mut self, lines: &[u8]) -> io::Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        self.file.write_all(lines)?;
        self.size += lines.len() as u64;
        self.file.flush()?;
        if self.size >= self.max {
            self.rotate()?;
        }
        self.failing = false;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        fs::rename(&self.path, self.path.with_extension("jsonl.1"))?;
        let file = OpenOptions::new().create(true).append(true).mode(0o640).open(&self.path)?;
        self.file = BufWriter::new(file);
        self.size = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

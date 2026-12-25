use std::{collections::BTreeMap, time::Duration};

use super::packet::*;
use super::*;
use crate::{
    features::{
        definition::{Field, Layout},
        spec::{
            Spec, StateKey,
            compile::{OpenRecords, compile},
            model::{self, LIVE, NEW, Open, Output, Packet},
        },
    },
    kernel::bpf::user::{Ring, Table},
};

macro_rules! example {
    ($path:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/spec_examples/", $path, ".json"))
    };
}

const PSH: u8 = 0x08;

/// Packets that take every path of the three features (not IPv4, fragments, IP options, VLAN,
/// short headers, many flows from few sources), then a long mix of flows in both directions.
pub(super) fn frames() -> Vec<Frame> {
    let mut v = vec![
        Frame::tcp("10.0.1.2:40000", "10.0.2.2:80", SYN),
        Frame::tcp("10.0.2.2:80", "10.0.1.2:40000", SYN | ACK),
        Frame::tcp("[2001:db8:1::2]:40000", "[2001:db8:2::2]:80", ACK),
        Frame::ip("10.0.1.2:0", "10.0.2.2:0", 1),
        Frame::udp("10.0.1.3:5353", "10.0.2.2:53"),
    ];
    let mut fragment = Frame::tcp("10.0.1.2:40000", "10.0.2.2:80", ACK);
    fragment.set_ipv4_fragment(0x2001);
    let mut options = Frame::tcp("10.0.1.2:40001", "10.0.2.2:80", ACK);
    options.add_ipv4_options(3);
    let mut vlan = Frame::tcp("10.0.1.2:40000", "10.0.2.2:80", ACK);
    vlan.add_vlan_tag(20);
    let mut short_tcp = Frame::tcp("10.0.1.4:40000", "10.0.2.2:80", ACK);
    let doff = short_tcp.l4 + 12;
    short_tcp.bytes[doff] = 4 << 4;
    let mut truncated = Frame::tcp("10.0.1.5:40000", "10.0.2.2:80", ACK);
    let cut = truncated.l4 + 10;
    truncated.bytes.truncate(cut);
    let mut long_total = Frame::tcp("10.0.1.6:40000", "10.0.2.2:80", ACK);
    long_total.set_ipv4_total_length(1500);
    // A fragment has no ports, so its flow key has port 0; it must not count toward a real port-0 flow.
    let mut port0_fragment = Frame::tcp("10.0.9.9:0", "10.0.2.2:0", ACK);
    port0_fragment.set_ipv4_fragment(0x2001);
    let port0 = Frame::tcp("10.0.9.9:0", "10.0.2.2:0", SYN);
    v.extend([fragment, options, vlan, short_tcp, truncated, long_total, port0_fragment, port0]);
    let flags = [SYN, SYN | ACK, ACK, PSH | ACK, FIN | ACK, RST, ACK];
    for i in 0..1200usize {
        let k = i % 37;
        let src = format!("10.0.{}.{}:{}", k % 7, k % 5 + 1, 40000 + k);
        let dst = format!("10.1.0.{}:{}", k % 3 + 1, [80, 443, 53][k % 3]);
        let (a, b) = if (i / 37 + k) % 2 == 0 { (src, dst) } else { (dst, src) };
        v.push(if k % 4 == 3 { Frame::udp(&a, &b) } else { Frame::tcp(&a, &b, flags[i % flags.len()]) });
    }
    v
}

pub(super) fn int(bytes: &[u8], field: &Field) -> u64 {
    let mut b = [0u8; 8];
    b[..field.size()].copy_from_slice(&bytes[field.offset..field.offset + field.size()]);
    u64::from_le_bytes(b)
}

pub(super) fn named<'a>(layout: &'a Layout, name: &str) -> &'a Field {
    layout.fields.iter().find(|f| f.name == name).unwrap()
}

/// Every field of every record is the same (padding is not compared: the ring does not clear it).
fn same_records(what: &str, layout: &Layout, ebpf: &[Vec<u8>], model: &[Vec<u8>]) {
    assert_eq!(ebpf.len(), model.len(), "{what}: record count");
    for (i, (e, m)) in ebpf.iter().zip(model).enumerate() {
        for f in &layout.fields {
            let at = f.offset..f.offset + f.size();
            assert_eq!(e[at.clone()], m[at], "{what}: record {i}, field {}", f.name);
        }
    }
}

/// Records each packet's clock: a spec put first in every program the interpreter tests run, so the
/// model gets the same times (the interpreter reads the clock once per packet for every spec).
const CLOCK: &str = r#"{
  "ring": {},
  "state": [{"name": "n", "kind": "count"}],
  "value": [{"name": "n", "type": "u64", "from": "n"}, {"name": "t", "from": "time.ns"}, {"name": "ts", "from": "skb.tstamp"}]
}"#;

pub(super) enum Got {
    Ring(Vec<Vec<u8>>),
    Table(BTreeMap<Vec<u8>, Vec<u8>>),
    /// What was sent, and the records still open.
    Record(Vec<Vec<u8>>, BTreeMap<Vec<u8>, Open>),
}

/// The time the specs see for each packet.
#[derive(Clone, Copy)]
pub(super) enum Clock<'a> {
    Kernel,
    /// The kernel's, waiting this long before frame i.
    Paused(&'a dyn Fn(usize) -> Duration),
    /// What `at` wrote in the frame, as `features test --pcap-time` does.
    Frames,
}

/// The frame as seen at this time, for `Clock::Frames`.
pub(super) fn at(mut frame: Frame, time_ns: u64) -> Frame {
    frame.bytes[..8].copy_from_slice(&time_ns.to_ne_bytes());
    frame
}

/// An open record starts with its lock and status (u32 each).
const RECORD_HEADER: usize = 8;

/// A record spec's open records, as its map has them.
pub(super) fn open_records(core: &mut CoreProgram, open: &OpenRecords, value: &Layout) -> BTreeMap<Vec<u8>, Open> {
    let map = core.take_map(&open.map).unwrap();
    let mut table = Table::from_locked_map(map, &open.map, open.key_size, open.value_size(value.size)).unwrap();
    table.read(1 << 20).unwrap();
    let word = |v: &[u8], at: usize| u32::from_le_bytes(v[at..at + 4].try_into().unwrap());
    (0..table.len())
        .map(|i| {
            let v = table.value(i, 0);
            assert_eq!(word(v, 0), 0, "{}: the lock reads as 0", open.map);
            (table.key(i).to_vec(), Open { status: word(v, 4) & 0xffff, quiet: word(v, 4) >> 16 != 0, record: v[RECORD_HEADER..][..value.size].to_vec() })
        })
        .collect()
}

fn merged(table: &Table, value: &Layout) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    for i in 0..table.len() {
        let mut v = vec![0u8; value.size];
        for cpu in 0..table.copies() {
            for f in &value.fields {
                let sum = int(&v, f).wrapping_add(int(table.value(i, cpu), f));
                v[f.offset..f.offset + f.size()].copy_from_slice(&sum.to_le_bytes()[..f.size()]);
            }
        }
        out.insert(table.key(i).to_vec(), v);
    }
    out
}

/// Runs the frames through the core program with the clock and these specs compiled in; returns
/// what the interpreter gave for each spec, and the model's packets with the interpreter's clock.
fn run_specs<'f>(specs: &[&Spec], frames: &'f [Frame]) -> (Vec<Got>, Vec<Packet<'f>>) {
    run_specs_on(specs, frames, Mode::Bridge)
}

/// The same, in a forwarding mode.
pub(super) fn run_specs_on<'f>(specs: &[&Spec], frames: &'f [Frame], mode: Mode) -> (Vec<Got>, Vec<Packet<'f>>) {
    run_specs_timed(specs, frames, mode, Clock::Kernel)
}

fn run_specs_timed<'f>(specs: &[&Spec], frames: &'f [Frame], mode: Mode, time: Clock) -> (Vec<Got>, Vec<Packet<'f>>) {
    let arp = specs.iter().any(|s| s.arp);
    let clock = if arp { CLOCK.replacen('{', r#"{"frames": ["ipv4", "arp"], "#, 1) } else { CLOCK.to_string() };
    let clock = Spec::parse(&clock, "clock").unwrap();
    let all: Vec<&Spec> = std::iter::once(&clock).chain(specs.iter().copied()).collect();
    let mut compiled = compile(&all).unwrap();
    compiled.frame_time = matches!(time, Clock::Frames);
    let start = std::time::Instant::now();
    let mut core = CoreProgram::load_with(&[LOOPBACK, OTHER_PORT], mode, Some(&compiled)).unwrap();
    if std::env::var_os("SPEC_TIMES").is_some() {
        let verified = core.generated.as_ref().and_then(|g| g.verifier_cost().0);
        eprintln!("LOAD: {} ms, generated verified {verified:?}", start.elapsed().as_millis());
    }
    for (i, f) in frames.iter().enumerate() {
        if let Clock::Paused(pause) = time {
            let wait = pause(i);
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
        }
        run(&core, f);
    }
    let mut got: Vec<Got> = all
        .iter()
        .zip(&compiled.outputs)
        .map(|(spec, out)| {
            let map = core.take_map(&out.map).unwrap();
            if let Some(open) = &out.open {
                let sent = Ring::from_map(map, &out.map).unwrap().drain(usize::MAX);
                Got::Record(sent, open_records(&mut core, open, &spec.definition.value))
            } else if out.ring {
                Got::Ring(Ring::from_map(map, &out.map).unwrap().drain(usize::MAX))
            } else {
                let key = spec.definition.key.as_ref().unwrap();
                let mut table = Table::from_map(map, &out.map, key.size, spec.definition.value.size, out.per_cpu).unwrap();
                table.read(1 << 20).unwrap();
                Got::Table(merged(&table, &spec.definition.value))
            }
        })
        .collect();
    let Got::Ring(ticks) = got.remove(0) else { unreachable!() };
    let layout = &clock.definition.value;
    let (n, t, ts) = (named(layout, "n"), named(layout, "t"), named(layout, "ts"));
    let mut ticks: Vec<(u64, u64, u64)> = ticks.iter().map(|r| (int(r, n), int(r, t), int(r, ts))).collect();
    ticks.sort();
    let mut seen = ticks.iter();
    let packets = frames
        .iter()
        .map(|f| match model::seen(&f.bytes, arp) {
            true => {
                let &(_, time_ns, tstamp) = seen.next().expect("the model sees no more packets than the generated program");
                Packet { bytes: &f.bytes, time_ns, tstamp }
            }
            false => Packet { bytes: &f.bytes, time_ns: 0, tstamp: 0 },
        })
        .collect();
    assert!(seen.next().is_none(), "the generated program sees no more packets than the model");
    (got, packets)
}

/// The generated program's output for each spec is the model's, field by field.
pub(super) fn same_as_model(what: &str, specs: &[&Spec], frames: &[Frame]) {
    same_as_model_on(what, specs, frames, Mode::Bridge);
}

pub(super) fn same_as_model_on(what: &str, specs: &[&Spec], frames: &[Frame], mode: Mode) {
    same_as_model_timed(what, specs, frames, mode, Clock::Kernel);
}

/// The same with the packets' times chosen; returns what the model gave for each spec.
pub(super) fn same_as_model_timed(what: &str, specs: &[&Spec], frames: &[Frame], mode: Mode, time: Clock) -> Vec<Output> {
    let what = format!("{what} ({mode:?})");
    let (got, packets) = run_specs_timed(specs, frames, mode, time);
    let mut wanted = Vec::new();
    for ((spec, got), i) in specs.iter().zip(&got).zip(0..) {
        let want = model::run(spec, &packets);
        match got {
            Got::Record(sent, open) => {
                same_records(&format!("{what}: spec {i}"), &spec.definition.value, sent, &want.records);
                same_open(&format!("{what}: spec {i}"), spec, open, &want.open);
            }
            Got::Ring(records) => same_records(&format!("{what}: spec {i}"), &spec.definition.value, records, &want.records),
            Got::Table(table) => {
                assert_eq!(table.keys().collect::<Vec<_>>(), want.table.keys().collect::<Vec<_>>(), "{what}: spec {i}: the same keys");
                for (k, v) in table {
                    assert_eq!(v, &want.table[k], "{what}: spec {i}: key {k:?}");
                }
            }
        }
        wanted.push(want);
    }
    wanted
}

/// The same records are open, with the same status and fields. Of a reset record only what the
/// next packet can still see is compared: its carried fields and when it expires.
fn same_open(what: &str, spec: &Spec, ebpf: &BTreeMap<Vec<u8>, Open>, model: &BTreeMap<Vec<u8>, Open>) {
    let r = spec.record().unwrap();
    // The one record for all packets may be there before the first packet, as new.
    let ebpf: BTreeMap<_, _> = ebpf.iter().filter(|(_, o)| r.key != StateKey::Global || o.status != NEW).collect();
    assert_eq!(ebpf.keys().copied().collect::<Vec<_>>(), model.keys().collect::<Vec<_>>(), "{what}: the same open records");
    for (k, e) in ebpf {
        let m = &model[k];
        assert_eq!(e.status, m.status, "{what}: open record {k:?}, status");
        assert!(e.status != LIVE || e.quiet == m.quiet, "{what}: open record {k:?}, sent if it expires");
        for (i, f) in spec.definition.value.fields.iter().enumerate() {
            if e.status == LIVE || r.fields.get(i).is_none_or(|f| f.carry) {
                let at = f.offset..f.offset + f.size();
                assert_eq!(e.record[at.clone()], m.record[at], "{what}: open record {k:?} (status {}), field {}", e.status, f.name);
            }
        }
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn the_example_specs_give_what_the_model_gives() {
    let pp = Spec::parse(example!("perpacket"), "perpacket").unwrap();
    let firstn = Spec::parse(example!("firstn"), "firstn").unwrap();
    let tw = Spec::parse(example!("timewindow"), "timewindow").unwrap();
    let frames = frames();
    same_as_model("example specs", &[&pp, &firstn, &tw], &frames);
    let (got, _) = run_specs(&[&pp, &firstn, &tw], &frames);
    let counts: Vec<usize> = got.iter().map(|g| match g {
        Got::Ring(r) => r.len(),
        Got::Table(t) => t.len(),
        Got::Record(sent, _) => sent.len(),
    }).collect();
    assert!(counts[0] > 1000 && counts[1] >= 150 && counts[2] > 100, "each spec emits ({counts:?})");
}

/// One field per operation, on packet values that change from packet to packet (and l4.hdr_len,
/// which ICMP and fragments do not have), so every operation is compared with the model.
const EVERY_OP_A: &str = r#"{"ring": {}, "value": [
  {"name": "add", "type": "u64", "from": {"op": "add", "args": ["ip.total_len", "l4.src_port"]}},
  {"name": "sub", "type": "u64", "from": {"op": "sub", "args": ["ip.hdr_len", "l4.src_port"]}},
  {"name": "mul", "type": "u64", "from": {"op": "mul", "args": ["ip.total_len", "l4.dst_port"]}},
  {"name": "div", "type": "u64", "from": {"op": "div", "args": ["l4.src_port", "tcp.flags"]}},
  {"name": "and", "type": "u64", "from": {"op": "bit_and", "args": ["l4.src_port", "l4.dst_port"]}},
  {"name": "or", "type": "u64", "from": {"op": "bit_or", "args": ["l4.src_port", "tcp.flags"]}},
  {"name": "shl", "type": "u64", "from": {"op": "shl", "args": ["l4.src_port", {"op": "bit_and", "args": ["l4.dst_port", 15]}]}},
  {"name": "shr", "type": "u64", "from": {"op": "shr", "args": ["l4.src_port", {"op": "bit_and", "args": ["l4.dst_port", 15]}]}},
  {"name": "eq", "type": "u8", "from": {"op": "eq", "args": ["l4.dst_port", 80]}},
  {"name": "ne", "type": "u8", "from": {"op": "ne", "args": ["l4.dst_port", 80]}},
  {"name": "lt", "type": "u8", "from": {"op": "lt", "args": ["l4.src_port", 40005]}},
  {"name": "le", "type": "u8", "from": {"op": "le", "args": ["l4.src_port", 40005]}},
  {"name": "gt", "type": "u8", "from": {"op": "gt", "args": ["l4.src_port", 40005]}},
  {"name": "ge", "type": "u8", "from": {"op": "ge", "args": ["l4.src_port", 40005]}},
  {"name": "shift_far", "type": "u64", "from": {"op": "default", "args": [{"op": "shl", "args": [1, "ip.total_len"]}, 7]}}
]}"#;

const EVERY_OP_B: &str = r#"{"ring": {}, "value": [
  {"name": "all", "type": "u8", "from": {"op": "all", "args": ["tcp.flags", "l4.present", {"op": "bit_and", "args": ["tcp.flags", 16]}]}},
  {"name": "any", "type": "u8", "from": {"op": "any", "args": [{"op": "bit_and", "args": ["tcp.flags", 1]}, {"op": "bit_and", "args": ["tcp.flags", 4]}]}},
  {"name": "not", "type": "u8", "from": {"op": "not", "args": ["tcp.flags"]}},
  {"name": "bits", "type": "u8", "from": {"op": "bit_length", "args": ["l4.src_port"]}},
  {"name": "dflt", "type": "u16", "from": {"op": "default", "args": ["l4.hdr_len", 999]}},
  {"name": "pres", "type": "u8", "from": {"op": "present", "args": ["l4.hdr_len"]}},
  {"name": "case", "type": "u16", "from": {"case": [[{"op": "eq", "args": ["ip.proto", 6]}, "l4.hdr_len"], [{"op": "eq", "args": ["ip.proto", 17]}, 3]], "else": 10}},
  {"name": "addr_eq", "type": "u8", "from": {"op": "eq", "args": ["ip.src", "10.0.1.2"]}},
  {"name": "big", "type": "u64", "from": {"op": "add", "args": ["l4.src_port", 1099511627776]}},
  {"name": "div0", "type": "u64", "from": {"op": "default", "args": [{"op": "div", "args": ["l4.src_port", {"op": "bit_and", "args": ["tcp.flags", 0]}]}, 5]}},
  {"name": "sport_be", "type": "u16", "endian": "big", "from": "l4.src_port"},
  {"name": "dst", "type": "u32", "from": "ip.dst"},
  {"name": "l4", "from": "bytes.l4"},
  {"name": "seq", "from": "ring.seq"}
]}"#;

/// Found by the random test: cases whose arms are constants, folded into an alias or a constant
/// that the next arm writes while reading it.
const CASE_OF_CONSTANTS: &str = r#"{"ring": {}, "state": [{"name": "s1", "kind": "since", "key": "flow"}], "value": [
  {"name": "f0", "type": "u32", "endian": "big", "from": {"op": "all", "args": ["tcp.flags", {"case": [[238, 55], ["l4.present", 73]], "else": "s1"}]}},
  {"name": "f1", "type": "u64", "from": {"case": [["l4.present", 5], [0, 6]], "else": {"op": "div", "args": ["s1", 0]}}},
  {"name": "f2", "type": "u8", "from": {"case": [[{"op": "ne", "args": ["10.0.1.2", "ip.src"]}, {"op": "bit_length", "args": ["s1"]}],
    [{"op": "ne", "args": ["10.1.0.1", "10.0.1.2"]}, 1099511627783]], "else": {"case": [[213, 241], ["s1", 129]], "else": 1099511627777}}}
]}"#;

/// A table that fills up at once, whose overflow count is not its first value field.
const OVERFLOW_IN_SECOND_FIELD: &str = r#"{"table": {"entries": 3, "per_cpu": false}, "key": [{"name": "k", "type": "u32", "from": "ip.src"}],
  "value": [{"name": "v0", "type": "u64", "add": 1}, {"name": "v1", "type": "u32", "add": 2}],
  "overflow": {"key": {"k": 0}, "count": "v1"}}"#;

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn every_operation_gives_what_the_model_gives() {
    let a = Spec::parse(EVERY_OP_A, "a").unwrap();
    let b = Spec::parse(EVERY_OP_B, "b").unwrap();
    let case = Spec::parse(CASE_OF_CONSTANTS, "case").unwrap();
    let overflow = Spec::parse(OVERFLOW_IN_SECOND_FIELD, "overflow").unwrap();
    same_as_model("every operation", &[&a, &b, &case, &overflow], &frames());
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn the_generated_program_passes_the_verifier_with_every_slot_in_use() {
    let ring = Spec::parse(crate::features::spec::TEMPLATE_RING, "r").unwrap();
    let table = Spec::parse(crate::features::spec::TEMPLATE_TABLE, "t").unwrap();
    let flows = Spec::parse(&example!("firstn"), "f").unwrap();
    let all = [&ring, &flows, &ring, &flows, &table, &table, &table, &table];
    let compiled = compile(&all).unwrap();
    for mode in [Mode::Bridge, Mode::Routed] {
        let core = CoreProgram::load_with(&[LOOPBACK, OTHER_PORT], mode, Some(&compiled));
        assert!(core.is_ok(), "{mode:?}: {}", core.err().unwrap());
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn how_much_the_verifier_goes_through() {
    let pp = Spec::parse(example!("perpacket"), "perpacket").unwrap();
    let firstn = Spec::parse(example!("firstn"), "firstn").unwrap();
    let tw = Spec::parse(example!("timewindow"), "timewindow").unwrap();
    let ladder = Spec::parse(example!("ladder"), "ladder").unwrap();
    let window = Spec::parse(example!("window"), "window").unwrap();
    let flowend = Spec::parse(example!("flowend"), "flowend").unwrap();
    let connend = Spec::parse(example!("connend"), "connend").unwrap();
    let sets: [(&str, &[&Spec]); 10] = [
        ("core only", &[]),
        ("firstn", &[&firstn]),
        ("perpacket, firstn, timewindow", &[&pp, &firstn, &tw]),
        ("ladder", &[&ladder]),
        ("window", &[&window]),
        ("flowend", &[&flowend]),
        ("connend", &[&connend]),
        ("ladder, window", &[&ladder, &window]),
        ("window, flowend", &[&window, &flowend]),
        ("ladder, window, flowend", &[&ladder, &window, &flowend]),
    ];
    for (what, specs) in sets {
        let compiled = (!specs.is_empty()).then(|| compile(specs).unwrap());
        let start = std::time::Instant::now();
        let core = match CoreProgram::load_with(&[LOOPBACK, OTHER_PORT], Mode::Bridge, compiled.as_ref()) {
            Ok(core) => core,
            Err(e) => {
                eprintln!("COST {what}: refused after {} ms: {}", start.elapsed().as_millis(), e.to_string().lines().next().unwrap());
                continue;
            }
        };
        let (verified, jited) = core.program.verifier_cost();
        let generated = core.generated.as_ref().map(|g| (g.instructions(), g.verifier_cost()));
        eprintln!("COST {what}: core verified {verified:?}, jited {jited:?} bytes; generated (instructions, (verified, jited)) {generated:?}; load {} ms", start.elapsed().as_millis());
    }
}

/// The eBPF time per packet of the example specs, alone and together. Prints; nothing to assert
/// (run with --nocapture, on the machine to measure).
#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn cost_per_packet() {
    let parse = |n: &str, t: &str| Spec::parse(t, n).unwrap();
    let pp = parse("perpacket", example!("perpacket"));
    let firstn = parse("firstn", example!("firstn"));
    let tw = parse("timewindow", example!("timewindow"));
    let rounds = std::env::var("COST_ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(5usize);
    let repeat = 2000u32;
    let packet = Frame::tcp("10.0.1.2:40000", "10.0.2.2:80", ACK);
    let rings = ["SP_RING0", "SP_RING1", "SP_RING2"];
    let measure = |what: &str, specs: &[&Spec]| {
        let compiled = (!specs.is_empty()).then(|| compile(specs).unwrap());
        let mut core = CoreProgram::load_with(&[LOOPBACK, OTHER_PORT], Mode::Bridge, compiled.as_ref()).unwrap();
        let mut drains: Vec<Ring> =
            rings.iter().filter_map(|r| core.take_map(r).ok().and_then(|m| Ring::from_map(m, r).ok())).collect();
        let mut ns: Vec<u32> = (0..rounds)
            .map(|_| {
                drains.iter_mut().for_each(|r| drop(r.drain(usize::MAX)));
                core.program.test_run_repeat(&packet.bytes, repeat).unwrap()
            })
            .collect();
        ns.sort_unstable();
        eprintln!("COST {what}: {} ns per packet (median of {rounds} x {repeat}; {ns:?})", ns[ns.len() / 2]);
    };
    measure("core only", &[]);
    let idle = parse("idle", r#"{"ring": {}, "when": 0, "value": [{"name": "x", "type": "u8", "from": 0}]}"#);
    measure("generated, emits nothing", &[&idle]);
    measure("perpacket+firstn+timewindow", &[&pp, &firstn, &tw]);
    for (name, spec) in [("perpacket", &pp), ("firstn", &firstn), ("timewindow", &tw)] {
        measure(name, &[spec]);
    }
    let examples: Vec<(&str, Spec)> = [
        ("ladder", example!("ladder")),
        ("window", example!("window")),
        ("flowend", example!("flowend")),
        ("connend", example!("connend")),
    ]
    .map(|(n, text)| (n, parse(n, text)))
    .into();
    for (name, spec) in &examples {
        measure(name, &[spec]);
    }
    measure("ladder+window+flowend+connend", &examples.iter().map(|(_, s)| s).collect::<Vec<_>>());
}

pub(super) mod random {
    use proptest::prelude::*;
    use proptest::sample::select;
    use proptest::strategy::ValueTree;

    use super::*;

    const INT_SOURCES: [&str; 14] = [
        "ip.proto", "ip.total_len", "ip.hdr_len", "l4.present", "l4.src_port", "l4.dst_port", "l4.hdr_len", "tcp.flags", "time.ns", "ip.ttl",
        "frame.len", "tcp.window", "l4.payload_len", "eth.arp",
    ];
    const BINARY: [&str; 16] = ["sub_sat", "add", "sub", "mul", "div", "bit_and", "bit_or", "shl", "shr", "eq", "ne", "lt", "le", "gt", "ge", "default"];

    pub(in super::super) fn addr() -> impl Strategy<Value = String> {
        select(&["\"ip.src\"", "\"ip.dst\"", "\"10.0.1.2\"", "\"10.1.0.1\""][..]).prop_map(str::to_string)
    }

    /// An integer expression that may use the states named in `states`.
    pub(in super::super) fn int(states: &'static [&'static str]) -> impl Strategy<Value = String> {
        let leaf = prop_oneof![
            select(&INT_SOURCES[..]).prop_map(|s| format!("\"{s}\"")),
            (0u64..300).prop_map(|n| n.to_string()),
            (0u64..8).prop_map(|n| ((1u64 << 40) + n).to_string()),
            select(states).prop_map(|s| format!("\"{s}\"")),
        ];
        leaf.prop_recursive(3, 12, 3, |inner| {
            prop_oneof![
                (select(&BINARY[..]), inner.clone(), inner.clone()).prop_map(|(op, a, b)| format!(r#"{{"op": "{op}", "args": [{a}, {b}]}}"#)),
                (select(&["not", "bit_length", "present"][..]), inner.clone()).prop_map(|(op, a)| format!(r#"{{"op": "{op}", "args": [{a}]}}"#)),
                (select(&["all", "any"][..]), proptest::collection::vec(inner.clone(), 2..4))
                    .prop_map(|(op, a)| format!(r#"{{"op": "{op}", "args": [{}]}}"#, a.join(", "))),
                (select(&["eq", "ne"][..]), addr(), addr()).prop_map(|(op, a, b)| format!(r#"{{"op": "{op}", "args": [{a}, {b}]}}"#)),
                (inner.clone(), inner.clone(), inner.clone(), inner.clone(), inner)
                    .prop_map(|(c1, v1, c2, v2, e)| format!(r#"{{"case": [[{c1}, {v1}], [{c2}, {v2}]], "else": {e}}}"#)),
            ]
        })
    }

    fn state(name: &'static str, earlier: &'static [&'static str]) -> impl Strategy<Value = String> {
        let key = prop_oneof![
            Just(String::new()),
            Just(r#", "key": "flow""#.to_string()),
            proptest::collection::vec(prop_oneof![int(earlier), addr()], 1..3).prop_map(|k| format!(r#", "key": [{}]"#, k.join(", "))),
        ];
        let entries = prop_oneof![Just(String::new()), (1u32..5).prop_map(|n| format!(r#", "entries": {n}"#))];
        let when = prop_oneof![Just(String::new()), int(earlier).prop_map(|w| format!(r#", "when": {w}"#))];
        (select(&["count", "since"][..]), key, entries, when).prop_map(move |(kind, key, entries, when)| {
            let entries = if key.is_empty() { String::new() } else { entries };
            format!(r#"{{"name": "{name}", "kind": "{kind}"{key}{entries}{when}}}"#)
        })
    }

    pub(in super::super) fn states() -> impl Strategy<Value = String> {
        (state("s0", &["ip.proto"]), state("s1", &["s0"])).prop_map(|(a, b)| format!("{a}, {b}"))
    }

    pub(in super::super) fn ring_spec() -> impl Strategy<Value = String> {
        let field = prop_oneof![
            (select(&["u8", "u16", "u32", "u64"][..]), any::<bool>(), int(&["s0", "s1"])).prop_map(|(t, big, e)| {
                let endian = if big && t != "u8" { r#", "endian": "big""# } else { "" };
                format!(r#""type": "{t}"{endian}, "from": {e}"#)
            }),
            addr().prop_map(|a| format!(r#""type": "ipv4", "from": {a}"#)),
            select(&["bytes.ip", "bytes.l4", "ring.seq"][..]).prop_map(|s| format!(r#""from": "{s}""#)),
        ];
        let when = prop_oneof![Just(String::new()), int(&["s0", "s1"]).prop_map(|w| format!(r#", "when": {w}"#))];
        (states(), proptest::collection::vec(field, 1..7), when).prop_map(|(states, fields, when)| {
            let fields: Vec<String> = fields.iter().enumerate().map(|(i, f)| format!(r#"{{"name": "f{i}", {f}}}"#)).collect();
            format!(r#"{{"ring": {{}}, "state": [{states}]{when}, "value": [{}]}}"#, fields.join(", "))
        })
    }

    fn table_spec() -> impl Strategy<Value = String> {
        let key = prop_oneof![
            (select(&["u16", "u32", "u64"][..]), int(&["s0", "s1"])).prop_map(|(t, e)| format!(r#""type": "{t}", "from": {e}"#)),
            addr().prop_map(|a| format!(r#""type": "ipv4", "from": {a}"#)),
        ];
        let group = prop_oneof![
            Just(None),
            proptest::collection::vec((int(&["s0", "s1"]), proptest::option::of(int(&["s0", "s1"]))), 1..4).prop_map(Some),
        ];
        let value = (select(&["u32", "u64"][..]), int(&["s0", "s1"])).prop_map(|(t, e)| format!(r#""type": "{t}", "add": {e}"#));
        let entries = prop_oneof![Just(String::new()), (1u32..12).prop_map(|n| format!(r#""entries": {n}"#))];
        (states(), proptest::collection::vec(key, 1..3), group, proptest::collection::vec(value, 1..3), entries, any::<bool>(), any::<bool>(), any::<proptest::sample::Index>())
            .prop_map(|(states, keys, group, values, entries, per_cpu, overflow, count)| {
                let keys_json: Vec<String> = keys.iter().enumerate().map(|(i, k)| format!(r#"{{"name": "k{i}", {k}}}"#)).collect();
                let values_json: Vec<String> = values.iter().enumerate().map(|(i, v)| format!(r#"{{"name": "v{i}", {v}}}"#)).collect();
                let group_json = group.as_ref().map_or(String::new(), |g| {
                    let by: Vec<String> = g
                        .iter()
                        .enumerate()
                        .map(|(i, (from, when))| {
                            let when = when.as_ref().map_or(String::new(), |w| format!(r#", "when": {w}"#));
                            format!(r#"{{"name": "e{i}", "from": {from}{when}}}"#)
                        })
                        .collect();
                    format!(r#", "group": {{"name": "g", "value": "gv", "by": [{}]}}"#, by.join(", "))
                });
                let overflow_json = if overflow {
                    let mut ks: Vec<String> = keys
                        .iter()
                        .enumerate()
                        .map(|(i, k)| format!(r#""k{i}": {}"#, if k.contains("ipv4") { "\"0.0.0.0\"" } else { "0" }))
                        .collect();
                    if group.is_some() {
                        ks.push(r#""g": 255, "gv": 0"#.to_string());
                    }
                    format!(r#", "overflow": {{"key": {{{}}}, "count": "v{}"}}"#, ks.join(", "), count.index(values.len()))
                } else {
                    String::new()
                };
                // A table with an overflow count gets few entries, so it fills up and the count is used.
                let entries = if overflow { format!(r#""entries": {}"#, 1 + count.index(3)) } else { entries };
                let sep = if entries.is_empty() { "" } else { ", " };
                format!(
                    r#"{{"table": {{{entries}{sep}"per_cpu": {per_cpu}}}, "state": [{states}], "key": [{}]{group_json}, "value": [{}]{overflow_json}}}"#,
                    keys_json.join(", "),
                    values_json.join(", ")
                )
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: std::env::var("SPEC_CASES").ok().and_then(|n| n.parse().ok()).unwrap_or(48),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        #[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
        fn the_generated_program_gives_what_the_model_gives_for_random_specs(ring in ring_spec(), table in table_spec()) {
            let parsed: Vec<Spec> = [&ring, &table].iter().filter_map(|t| Spec::parse(t, "random").ok()).collect();
            prop_assume!(parsed.len() == 2, "both specs parse");
            let frames: Vec<Frame> = frames().into_iter().take(400).collect();
            same_as_model(&format!("ring {ring}\ntable {table}\n"), &[&parsed[0], &parsed[1]], &frames);
            if std::env::var_os("SPEC_STATS").is_some() {
                let (_, packets) = run_specs(&[&parsed[0], &parsed[1]], &frames);
                let (r, t) = (model::run(&parsed[0], &packets), model::run(&parsed[1], &packets));
                let table = parsed[1].table().unwrap();
                // The overflow key the generator writes: every key field 0, the group field 255.
                let key = parsed[1].definition.key.as_ref().unwrap();
                let overflow_key = |k: &[u8]| key.fields.iter().all(|f| super::int(k, f) == if f.name == "g" { 255 } else { 0 });
                let overflowed = table.overflow.as_ref().is_some_and(|o| {
                    let f = &parsed[1].definition.value.fields[o.count];
                    t.table.iter().any(|(k, v)| overflow_key(k) && super::int(v, f) > 0)
                });
                let count = table.overflow.as_ref().map(|o| o.count);
                eprintln!("STATS records={} entries={} full={} overflowed={} count={count:?}", r.records.len(), t.table.len(), t.table.len() == table.entries as usize, overflowed);
            }
        }
    }

    #[test]
    fn the_generators_make_specs_that_parse() {
        let mut runner = proptest::test_runner::TestRunner::deterministic();
        let (mut ok, mut all) = (0, 0);
        for _ in 0..200 {
            let r = ring_spec().new_tree(&mut runner).unwrap().current();
            let t = table_spec().new_tree(&mut runner).unwrap().current();
            for text in [r, t] {
                all += 1;
                match Spec::parse(&text, "random") {
                    Ok(s) => {
                        ok += 1;
                        assert!(compile(&[&s]).is_ok(), "{text}");
                    }
                    Err(e) => eprintln!("{e}: {text}"),
                }
            }
        }
        assert!(ok * 10 >= all * 9, "{ok} of {all} generated specs parse");
    }
}

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::packet::*;
use super::spec::{frames, int, named, same_as_model, same_as_model_on};
use super::*;
use crate::{
    features::spec::{Spec, SpecEngine, TEMPLATE_RING, TEMPLATE_TABLE, compile::compile},
    kernel::bpf::user::Ring,
};

macro_rules! builtin {
    ($path:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/builtin_features/", $path))
    };
}

fn spec(text: &str) -> Spec {
    Spec::parse(text, "edge").unwrap_or_else(|e| panic!("{e}: {text}"))
}

/// Runs `check`; when it fails, fails again with `review` in front of what it said.
fn review(review: &str, check: impl FnOnce()) {
    if let Err(e) = catch_unwind(AssertUnwindSafe(check)) {
        let said = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        panic!("{review}\n{said}");
    }
}

/// IPv4 packets that take each way the core parses a header: straight from the packet (no
/// options), through the helpers (options, short headers), or not at all.
fn edge_frames() -> Vec<Frame> {
    let tcp = |s: &str| Frame::tcp(&format!("10.0.1.{s}:40000"), "10.0.2.2:80", ACK);
    let mut v = vec![Frame::tcp("10.0.1.1:40000", "10.0.2.2:80", SYN), Frame::udp("10.0.1.1:5353", "10.0.2.2:53"), Frame::ip("10.0.1.1:0", "10.0.2.2:0", 1)];
    let mut one_option = tcp("2");
    one_option.add_ipv4_options(1);
    let mut longest_header = tcp("3");
    longest_header.add_ipv4_options(10);
    let mut header_past_the_end = tcp("4");
    header_past_the_end.add_ipv4_options(10);
    let cut = header_past_the_end.l3 + 40;
    header_past_the_end.bytes.truncate(cut);
    let mut ihl_4 = tcp("5");
    ihl_4.set_version_and_ihl(0x44);
    let mut version_6 = tcp("6");
    version_6.set_version_and_ihl(0x65);
    let mut options_tcp_13 = tcp("7");
    options_tcp_13.add_ipv4_options(2);
    let cut = options_tcp_13.l4 + 13;
    options_tcp_13.bytes.truncate(cut);
    let mut tcp_13 = tcp("8");
    let cut = tcp_13.l4 + 13;
    tcp_13.bytes.truncate(cut);
    let mut tcp_4 = tcp("9");
    let cut = tcp_4.l4 + 4;
    tcp_4.bytes.truncate(cut);
    let mut udp_2 = Frame::udp("10.0.1.10:5353", "10.0.2.2:53");
    let cut = udp_2.l4 + 2;
    udp_2.bytes.truncate(cut);
    let mut first_fragment = tcp("11");
    first_fragment.set_ipv4_fragment(0x2000);
    let mut later_fragment = tcp("12");
    later_fragment.set_ipv4_fragment(0x0001);
    let mut tcp_60_past_the_end = tcp("13");
    let doff = tcp_60_past_the_end.l4 + 12;
    tcp_60_past_the_end.bytes[doff] = 15 << 4;
    let mut tcp_doff_1 = tcp("14");
    let doff = tcp_doff_1.l4 + 12;
    tcp_doff_1.bytes[doff] = 1 << 4;
    let mut short_total = tcp("15");
    short_total.set_ipv4_total_length(20);
    let mut options_udp = Frame::udp("10.0.1.16:5353", "10.0.2.2:53");
    options_udp.add_ipv4_options(3);
    let mut vlan = tcp("19");
    vlan.add_vlan_tag(7);
    let ipv6 = Frame::tcp("[2001:db8::1]:40000", "[2001:db8::2]:80", ACK);
    v.extend([
        one_option,
        longest_header,
        header_past_the_end,
        ihl_4,
        version_6,
        options_tcp_13,
        tcp_13,
        tcp_4,
        udp_2,
        first_fragment,
        later_fragment,
        tcp_60_past_the_end,
        tcp_doff_1,
        short_total,
        options_udp,
        vlan,
        ipv6,
    ]);
    let edge = v.clone();
    // Each again, so flow and count states see a second packet.
    v.extend(edge);
    v.extend(frames().into_iter().take(150));
    v
}

const EVERY_SOURCE: &str = r#"{"ring": {}, "value": [
  {"name": "src", "from": "ip.src"},
  {"name": "dst", "from": "ip.dst"},
  {"name": "proto", "from": "ip.proto"},
  {"name": "total", "from": "ip.total_len"},
  {"name": "ihl", "from": "ip.hdr_len"},
  {"name": "l4", "from": "l4.present"},
  {"name": "sport", "from": "l4.src_port"},
  {"name": "dport", "from": "l4.dst_port"},
  {"name": "l4len", "type": "u8", "from": {"op": "default", "args": ["l4.hdr_len", 255]}},
  {"name": "flags", "from": "tcp.flags"},
  {"name": "ip", "from": "bytes.ip"},
  {"name": "seq", "from": "ring.seq"}
]}"#;

const L4_BYTES: &str = r#"{"ring": {}, "state": [{"name": "n", "kind": "count", "key": "flow"}],
  "value": [{"name": "len", "from": "l4.hdr_len"}, {"name": "n", "type": "u32", "from": "n"}, {"name": "l4", "from": "bytes.l4"}, {"name": "ip", "type": "u8", "len": 24, "from": "bytes.ip"}]}"#;

const BY_PATH: &str = r#"{"table": {"per_cpu": false}, "state": [{"name": "gap", "kind": "since", "key": ["ip.src", "l4.src_port"]}],
  "key": [{"name": "proto", "from": "ip.proto"}, {"name": "ihl", "from": "ip.hdr_len"}, {"name": "l4", "from": "l4.present"},
          {"name": "l4len", "type": "u8", "from": {"op": "default", "args": ["l4.hdr_len", 255]}}, {"name": "flags", "from": "tcp.flags"}],
  "value": [{"name": "pkts", "add": 1}, {"name": "bytes", "add": "ip.total_len"}, {"name": "gaps", "type": "u32", "add": {"op": "present", "args": ["gap"]}}]}"#;

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn every_way_the_core_parses_a_header_gives_what_the_model_gives() {
    let (a, b, c) = (spec(EVERY_SOURCE), spec(L4_BYTES), spec(BY_PATH));
    same_as_model("parse paths", &[&a, &b, &c], &edge_frames());
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_tcp_header_with_data_offset_0_gives_what_the_model_gives() {
    let mut doff_0 = Frame::tcp("10.0.1.20:40000", "10.0.2.2:80", ACK);
    let at = doff_0.l4 + 12;
    doff_0.bytes[at] = 0;
    let frames = [Frame::tcp("10.0.1.20:40000", "10.0.2.2:80", SYN), doff_0];
    let s = spec(r#"{"ring": {}, "value": [{"name": "len", "from": "l4.hdr_len"}, {"name": "l4", "from": "bytes.l4"}]}"#);
    review("SPEC REVIEW 2: l4.hdr_len 0 (TCP data offset 0): the model sends a record with bytes.l4 all zero, the eBPF side sends none", || {
        same_as_model("data offset 0", &[&s], &frames)
    });
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_address_in_a_u32_field_gives_what_the_model_gives() {
    let ring = spec(r#"{"ring": {}, "value": [{"name": "src", "type": "u32", "from": "ip.src"},
      {"name": "fixed", "type": "u32", "from": "10.0.1.2"}, {"name": "little", "type": "i32", "from": "ip.dst"}]}"#);
    let table = spec(r#"{"table": {}, "key": [{"name": "dst", "type": "u32", "from": "ip.dst"}], "value": [{"name": "n", "add": 1}]}"#);
    let frames: Vec<Frame> = frames().into_iter().take(40).collect();
    same_as_model("address in a u32 field", &[&ring, &table], &frames);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn constants_on_the_immediate_boundaries_give_what_the_model_gives() {
    let s = spec(r#"{"ring": {}, "value": [
      {"name": "lt31", "type": "u8", "from": {"op": "lt", "args": ["time.ns", 2147483648]}},
      {"name": "add31m", "type": "u64", "from": {"op": "add", "args": ["l4.src_port", 2147483647]}},
      {"name": "add31", "type": "u64", "from": {"op": "add", "args": ["l4.src_port", 2147483648]}},
      {"name": "sub32m", "type": "u64", "from": {"op": "sub", "args": ["l4.src_port", 4294967295]}},
      {"name": "add32", "type": "u64", "from": {"op": "add", "args": ["l4.src_port", 4294967296]}},
      {"name": "and63", "type": "u64", "from": {"op": "bit_and", "args": [{"op": "add", "args": ["l4.src_port", 9223372036854775808]}, 9223372036854775808]}},
      {"name": "mul31", "type": "u64", "from": {"op": "mul", "args": ["l4.src_port", 2147483648]}},
      {"name": "div31", "type": "u64", "from": {"op": "div", "args": [{"op": "mul", "args": ["l4.src_port", 4294967296]}, 2147483648]}},
      {"name": "shr", "type": "u64", "from": {"op": "shr", "args": [18446744073709551615, {"op": "bit_and", "args": ["l4.src_port", 63]}]}},
      {"name": "or31", "type": "u64", "from": {"op": "bit_or", "args": ["l4.dst_port", 2147483648]}},
      {"name": "max", "type": "u64", "from": 18446744073709551615},
      {"name": "c31", "type": "u64", "from": 2147483648},
      {"name": "trunc", "type": "u32", "from": 4294967301},
      {"name": "ge", "type": "u8", "from": {"op": "ge", "args": [{"op": "add", "args": ["l4.src_port", 18446744073709551615]}, 9223372036854775808]}},
      {"name": "eq", "type": "u8", "from": {"op": "eq", "args": [{"op": "sub", "args": [0, "l4.src_port"]}, {"op": "mul", "args": ["l4.src_port", 18446744073709551615]}]}}
    ]}"#);
    same_as_model("constants", &[&s], &frames().into_iter().take(120).collect::<Vec<_>>());
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn states_shared_only_when_the_same_give_what_the_model_gives() {
    let a = spec(r#"{"ring": {}, "state": [{"name": "g", "kind": "since", "key": ["ip.src"], "entries": 3},
      {"name": "n", "kind": "count", "key": "flow", "entries": 4, "when": "l4.present"}],
      "value": [{"name": "g", "type": "u64", "from": {"op": "default", "args": ["g", 0]}}, {"name": "n", "type": "u64", "from": {"op": "default", "args": ["n", 99]}}]}"#);
    let b = spec(r#"{"ring": {}, "state": [{"name": "g", "kind": "since", "key": ["ip.src"], "entries": 5},
      {"name": "n", "kind": "count", "key": "flow", "entries": 4}],
      "value": [{"name": "g", "type": "u64", "from": {"op": "default", "args": ["g", 0]}}, {"name": "n", "type": "u64", "from": {"op": "default", "args": ["n", 99]}}]}"#);
    let c = spec(r#"{"ring": {}, "state": [{"name": "h", "kind": "since", "key": ["ip.src"], "entries": 3},
      {"name": "m", "kind": "count", "key": "flow", "entries": 4, "when": "l4.present"}, {"name": "k", "kind": "count", "key": ["m"], "entries": 2}],
      "value": [{"name": "h", "type": "u64", "from": {"op": "default", "args": ["h", 0]}}, {"name": "k", "type": "u64", "from": {"op": "default", "args": ["k", 99]}}]}"#);
    let d = spec(r#"{"table": {"per_cpu": false}, "state": [{"name": "g", "kind": "since", "key": ["ip.src"], "entries": 3}, {"name": "o", "kind": "count", "key": ["ip.dst", "ip.src"], "entries": 6}],
      "key": [{"name": "proto", "from": "ip.proto"}, {"name": "o", "type": "u16", "from": {"op": "default", "args": ["o", 999]}}],
      "value": [{"name": "pkts", "add": 1}, {"name": "gaps", "add": {"op": "present", "args": ["g"]}}]}"#);
    let e = spec(r#"{"table": {}, "state": [{"name": "o", "kind": "count", "key": ["ip.src", "ip.dst"], "entries": 6}],
      "key": [{"name": "o", "type": "u16", "from": {"op": "default", "args": ["o", 999]}}], "value": [{"name": "pkts", "add": 1}]}"#);
    same_as_model("shared states", &[&a, &b, &c, &d, &e], &frames().into_iter().take(300).collect::<Vec<_>>());
}

const GROUP_WHEN_OVERFLOW: &str = r#"{"table": {"entries": ENTRIES, "per_cpu": PER_CPU}, "key": [{"name": "src", "from": "ip.src"}],
  "group": {"name": "g", "value": "gv", "type": "u16", "by": [
    {"name": "syn", "from": "l4.dst_port", "when": {"op": "bit_and", "args": ["tcp.flags", 2]}},
    {"name": "udp", "from": "l4.src_port", "when": {"op": "eq", "args": ["ip.proto", 17]}},
    {"name": "all", "from": 0}]},
  "when": "l4.present",
  "value": [{"name": "pkts", "type": "u32", "add": 1}, {"name": "drop", "type": "u64", "add": 0}, {"name": "len", "add": "ip.total_len"}],
  "overflow": {"key": {"src": "0.0.0.0", "g": 255, "gv": 65535}, "count": "drop"}}"#;

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_group_with_conditions_and_an_overflow_key_gives_what_the_model_gives() {
    let make = |entries: u32, per_cpu: bool| spec(&GROUP_WHEN_OVERFLOW.replace("ENTRIES", &entries.to_string()).replace("PER_CPU", &per_cpu.to_string()));
    let (tiny, small, shared, large) = (make(1, true), make(3, true), make(5, false), make(4096, false));
    same_as_model("group, when and overflow", &[&tiny, &small, &shared, &large], &frames().into_iter().take(300).collect::<Vec<_>>());
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn every_slot_in_both_modes_gives_what_the_model_gives() {
    let pp = spec(builtin!("perpacket/spec.json"));
    let firstn = spec(builtin!("firstn/spec.json"));
    let ring = spec(TEMPLATE_RING);
    let tw = spec(builtin!("timewindow/spec.json"));
    let table = spec(TEMPLATE_TABLE);
    let group = spec(&GROUP_WHEN_OVERFLOW.replace("ENTRIES", "7").replace("PER_CPU", "false"));
    let by_path = spec(BY_PATH);
    let frames: Vec<Frame> = edge_frames().into_iter().take(250).collect();
    for mode in [Mode::Bridge, Mode::Routed] {
        same_as_model_on("every slot", &[&pp, &firstn, &ring, &tw, &table, &group, &by_path], &frames, mode);
    }
}

/// 100 packets into a ring that holds 85 records, then one whose IPv4 header (24 bytes) does not
/// fit the 20-byte field, so it would make no record; the ring is then read and one more packet
/// sent. ring.drops counts "records this ring could not take": 15.
#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_packet_that_makes_no_record_is_not_counted_as_dropped_when_the_ring_is_full() {
    let s = spec(r#"{"ring": {"size": 4096}, "value": [{"name": "h", "type": "u8", "len": 20, "from": "bytes.ip"}, {"name": "seq", "from": "ring.seq"}]}"#);
    let c = compile(&[&s]).unwrap();
    let mut core = CoreProgram::load_engine(&[LOOPBACK, OTHER_PORT], Mode::Bridge, &[], Some(&c), SpecEngine::Generated).unwrap();
    let mut ring = Ring::from_map(core.take_map(&c.outputs[0].map).unwrap(), &c.outputs[0].map).unwrap();
    let good = Frame::tcp("10.0.1.2:40000", "10.0.2.2:80", ACK);
    for _ in 0..100 {
        run(&core, &good);
    }
    let mut options = good.clone();
    options.add_ipv4_options(1);
    run(&core, &options);
    let kept = ring.drain(usize::MAX);
    assert_eq!(kept.len(), 85, "the ring holds 85 records of 48 bytes");
    run(&core, &good);
    let last = ring.drain(usize::MAX);
    assert_eq!(last.len(), 1);
    let layout = &s.definition.value;
    let (drops, seq) = (int(&last[0], named(layout, "drops")), int(&last[0], named(layout, "seq")));
    assert_eq!(
        drops, 15,
        "SPEC REVIEW 6: with the ring full, a packet that would make no record (its header does not fit the field) is counted in ring.drops (seq {seq})"
    );
}

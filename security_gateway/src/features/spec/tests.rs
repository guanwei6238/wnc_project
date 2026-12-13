use super::model::{Output, Packet, run};
use super::*;

macro_rules! builtin {
    ($path:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/builtin_features/", $path))
    };
}

const PERPACKET: &str = builtin!("perpacket/spec.json");
const FIRSTN: &str = builtin!("firstn/spec.json");
const TIMEWINDOW: &str = builtin!("timewindow/spec.json");

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// An Ethernet + IPv4 frame with a TCP (20-byte) or UDP header, or 8 zero bytes for other protocols.
fn frame(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, proto: u8, flags: u8) -> Vec<u8> {
    let l4 = match proto {
        6 => {
            let mut h = vec![0u8; 20];
            h[0..2].copy_from_slice(&sport.to_be_bytes());
            h[2..4].copy_from_slice(&dport.to_be_bytes());
            h[12] = 5 << 4;
            h[13] = flags;
            h
        }
        17 => {
            let mut h = vec![0u8; 8];
            h[0..2].copy_from_slice(&sport.to_be_bytes());
            h[2..4].copy_from_slice(&dport.to_be_bytes());
            h
        }
        _ => vec![0u8; 8],
    };
    let mut b = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
    let total = (20 + l4.len() + 10) as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    b.extend_from_slice(&ip);
    b.extend_from_slice(&l4);
    b.extend_from_slice(&[0u8; 10]);
    b
}

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];

fn tcp(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, flags: u8) -> Vec<u8> {
    frame(src, sport, dst, dport, 6, flags)
}

fn packets(frames: &[(Vec<u8>, u64)]) -> Vec<Packet<'_>> {
    frames.iter().map(|(bytes, t)| Packet { bytes, time_ns: *t, tstamp: 0 }).collect()
}

fn spec(text: &str) -> Spec {
    Spec::parse(text, "test").unwrap()
}

fn field<'a>(spec: &'a Spec, name: &str) -> &'a definition::Field {
    let layout = &spec.definition;
    layout.key.iter().flat_map(|k| &k.fields).chain(&layout.value.fields).find(|f| f.name == name).unwrap()
}

fn int(spec: &Spec, bytes: &[u8], name: &str) -> u64 {
    let f = field(spec, name);
    let at = &bytes[f.offset..f.offset + f.size()];
    let mut b = [0u8; 8];
    match f.endian {
        definition::Endian::Big => {
            b[8 - at.len()..].copy_from_slice(at);
            u64::from_be_bytes(b)
        }
        definition::Endian::Little => {
            b[..at.len()].copy_from_slice(at);
            u64::from_le_bytes(b)
        }
    }
}

#[test]
fn each_builtin_spec_fills_the_same_map_as_its_hand_written_definition() {
    for (spec_text, def_text) in [
        (PERPACKET, builtin!("perpacket/perpacket.json")),
        (FIRSTN, builtin!("firstn/firstn.json")),
        (TIMEWINDOW, builtin!("timewindow/timewindow.json")),
    ] {
        let s = spec(spec_text);
        let hand = Definition::parse(def_text).unwrap();
        let what = &hand.map;
        assert_eq!((&s.definition.map, &s.definition.key, &s.definition.value), (&hand.map, &hand.key, &hand.value), "{what}");
        assert_eq!(s.definition.derived[..hand.derived.len()], hand.derived[..], "{what}: the hand-written derived values come first");
    }
}

#[test]
fn a_group_numbers_its_entries_and_names_them_in_a_derived_field() {
    let tw = spec(TIMEWINDOW);
    let derived = tw.definition.derived.last().unwrap();
    assert_eq!(derived.name, "kind_name");
    let definition::Op::Enum { values, other, .. } = &derived.op else { panic!("kind_name is an enum: {:?}", derived.op) };
    let names: Vec<&str> = (0..6).map(|i| values.iter().find(|(v, _)| **v == i as i128).map(|(_, l)| l.as_str()).unwrap()).collect();
    assert_eq!(names, ["total", "dst", "sport", "dport", "len", "gap"]);
    assert_eq!(other.as_deref(), Some("other"), "the overflow key's kind (255) shows as other");
    let table = tw.table().unwrap();
    let kinds: Vec<&Expr> = table.updates.iter().map(|u| &u.key[1]).collect();
    assert_eq!(kinds, (0..6).map(Expr::Int).collect::<Vec<_>>().iter().collect::<Vec<_>>());
    assert!(table.updates.iter().all(|u| u.key[0] == Expr::Source(Source::IpSrc)), "the shared key field is in every update");
    assert_eq!(table.updates.iter().filter(|u| u.when.is_some()).count(), 1, "only gap has a condition");
}

#[test]
fn the_builtin_specs_keep_their_sizes() {
    let pp = spec(PERPACKET);
    assert_eq!(pp.ring().map(|r| r.size), Some(4 << 20));
    assert_eq!(pp.state.iter().map(|s| (s.name.as_str(), s.kind, s.entries)).collect::<Vec<_>>(), [("seq", StateKind::Count, 1), ("src_gap", StateKind::Since, 65536)]);
    let table = spec(TIMEWINDOW).table().cloned().unwrap();
    assert_eq!((table.entries, table.per_cpu, table.updates.len()), (131072, true, 6));
    assert_eq!(spec(FIRSTN).state[0].key, StateKey::Flow);
}

const FULL_PERPACKET: &str = r#"{
  "map": "PP_EVENTS",
  "ring": {"size": 4194304},
  "state": [
    {"name": "seq", "kind": "count"},
    {"name": "src_gap", "kind": "since", "key": ["ip.src"], "entries": 65536}
  ],
  "value": [
    {"name": "saddr", "type": "ipv4", "from": "ip.src"},
    {"name": "total_len", "type": "u16", "from": "ip.total_len"},
    {"name": "proto", "type": "u8", "from": "ip.proto"},
    {"name": "tcp_flags", "type": "u8", "from": "tcp.flags"},
    {"name": "proto_code", "type": "u16", "from": {"case": [
      [{"op": "all", "args": [{"op": "eq", "args": ["ip.proto", 6]}, {"op": "bit_and", "args": ["tcp.flags", 2]}]}, 1],
      [{"op": "all", "args": [{"op": "eq", "args": ["ip.proto", 6]}, {"op": "bit_and", "args": ["tcp.flags", 1]}]}, 40],
      [{"op": "all", "args": [{"op": "eq", "args": ["ip.proto", 6]}, {"op": "bit_and", "args": ["tcp.flags", 4]}]}, 1],
      [{"op": "eq", "args": ["ip.proto", 6]}, 1000],
      [{"op": "eq", "args": ["ip.proto", 17]}, 3]
    ], "else": 10}},
    {"name": "seq", "type": "u64", "from": "seq"},
    {"name": "ts_ns", "type": "u64", "from": "time.ns"},
    {"name": "ipd_ns", "type": "u64", "from": {"op": "default", "args": ["src_gap", 0]}},
    {"name": "skb_tstamp", "type": "u64", "from": "skb.tstamp"},
    {"name": "drops", "type": "u64", "from": "ring.drops"}
  ],
  "derived": [{"name": "ipd_s", "op": "scale", "of": "ipd_ns", "by": 1e-9},
    {"name": "proto_name", "op": "enum", "of": "proto", "values": {"1": "icmp", "6": "tcp", "17": "udp"}, "other": "other"}]
}"#;

const FULL_TIMEWINDOW: &str = r#"{
  "map": "TW_COUNTS",
  "table": {"entries": 131072, "per_cpu": true},
  "state": [{"name": "src_gap", "kind": "since", "key": ["ip.src"], "entries": 65536}],
  "key": [{"name": "saddr", "type": "ipv4", "from": "ip.src"}],
  "group": {"name": "kind", "value": "val", "type": "u32", "by": [
    {"name": "total", "from": 0},
    {"name": "dst", "from": "ip.dst"},
    {"name": "sport", "from": "l4.src_port"},
    {"name": "dport", "from": "l4.dst_port"},
    {"name": "len", "from": "ip.total_len"},
    {"name": "gap", "from": {"op": "bit_length", "args": [{"op": "div", "args": ["src_gap", 1000]}]},
     "when": {"op": "present", "args": ["src_gap"]}}
  ]},
  "value": [
    {"name": "pkts", "type": "u64", "merge": "sum", "add": 1},
    {"name": "bytes", "type": "u64", "merge": "sum", "add": "ip.total_len"}
  ],
  "overflow": {"key": {"saddr": "0.0.0.0", "kind": 255, "val": 0}, "count": "pkts"},
  "derived": [{"name": "d_pkts", "op": "delta", "of": "pkts"}, {"name": "d_bytes", "op": "delta", "of": "bytes"}]
}"#;

#[test]
fn leaving_out_what_the_mode_fixes_gives_the_same_spec_as_writing_it_all() {
    for (short, full) in [(PERPACKET, FULL_PERPACKET), (TIMEWINDOW, FULL_TIMEWINDOW)] {
        let (a, b) = (spec(short), spec(full));
        assert_eq!((&a.state, &a.emit, &a.definition), (&b.state, &b.emit, &b.definition));
        assert!(!a.filled.is_empty(), "the short one is filled in");
        assert!(b.filled.iter().all(|l| l.contains("(group")), "the full one gets only what a group always adds: {:?}", b.filled);
    }
}

#[test]
fn what_is_filled_in_is_listed() {
    let pp = spec(PERPACKET);
    for line in [
        "ring size 4194304 (default)",
        "state src_gap: entries 65536 (default)",
        "value saddr: type ipv4 (from ip.src)",
        "value drops: u64 from ring.drops (added: records the ring could not take)",
    ] {
        assert!(pp.filled.iter().any(|l| l == line), "{line:?} in {:?}", pp.filled);
    }
    let tw = spec(TIMEWINDOW);
    for line in ["table per_cpu true (default)", "value pkts: type u64 (default)", "value pkts: merge sum (default)", "key val: type u32 (default)"] {
        assert!(tw.filled.iter().any(|l| l == line), "{line:?} in {:?}", tw.filled);
    }
    let unnamed = Spec::parse(TEMPLATE_RING, "my-events.v2").unwrap();
    assert_eq!(unnamed.definition.map, "MYEVENTSV2", "the map follows the feature's name");
    assert!(unnamed.filled.iter().any(|l| l == "map MYEVENTSV2 (default)"));
}

#[test]
fn a_ring_gets_drops_only_when_it_does_not_have_them() {
    let names = |s: &Spec| s.definition.value.fields.iter().map(|f| f.name.clone()).collect::<Vec<_>>();
    assert_eq!(names(&spec(FIRSTN)).iter().filter(|n| n.contains("drops")).count(), 1, "firstn has its own u32 drops");
    let own = spec(r#"{"ring": {}, "value": [{"name": "drops", "from": "ip.proto"}]}"#);
    assert_eq!(names(&own), ["drops", "ring_drops"]);
}

#[test]
fn every_template_and_builtin_starting_point_parses() {
    for (what, text) in [("ring", TEMPLATE_RING.to_string()), ("table", TEMPLATE_TABLE.to_string())]
        .into_iter()
        .chain(BUILTIN_SPECS.iter().map(|(n, _)| (*n, template_from(n).unwrap())))
    {
        let s = Spec::parse(&text, "mine").unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(text.contains(r#""$schema": "feature_spec.schema.json""#), "{what} points at the schema");
        if BUILTIN_SPECS.iter().any(|(n, _)| *n == what) {
            assert_eq!(s.definition.map, "MINE", "{what}: a copy is named after the new feature");
        }
    }
    assert!(template_from("connend").is_none());
}


const RING: &str = r#"{"ring": {}, "value": [{"name": "n", "type": "u32", "from": VALUE}] STATE}"#;

fn ring(value: &str, state: &str) -> String {
    RING.replace("VALUE", value).replace("STATE", state)
}

fn rejects(text: &str, wanted: &str) {
    let e = Spec::parse(text, "test").expect_err(wanted).to_string();
    assert!(e.contains(wanted), "{e}");
}

#[test]
fn bad_specs_are_rejected_with_where_and_why() {
    rejects(&ring(r#""ip.nope""#, ""), r#"value n: unknown packet field "ip.nope" (wnc-gw features sources lists them)"#);
    rejects(r#"{"ring": {}, "value": [{"name": "n", "from": "ip.nope"}]}"#, r#"value n: unknown packet field "ip.nope""#);
    rejects(&ring(r#""nope""#, ""), r#"value n: unknown name "nope""#);
    rejects(&ring(r#""bytes.ip""#, ""), "value n: this field cannot hold a value of kind Bytes");
    rejects(&ring(r#"{"op": "add", "args": [1]}"#, ""), "add takes 2 argument(s)");
    rejects(&ring(r#"{"op": "pow", "args": [1, 2]}"#, ""), r#"unknown name "pow""#);
    rejects(&ring(r#"{"op": "add", "args": ["ip.src", 1]}"#, ""), "this operation takes integers, not Addr");
    rejects(&ring(r#"{"op": "eq", "args": ["ip.src", 1]}"#, ""), "Addr and Int do not compare");
    rejects(&ring("-1", ""), "numbers are integers");
    rejects(&ring(r#"{"case": [[1, 2]]}"#, ""), "a case needs \"else\"");
    rejects(&ring("1", r#", "state": [{"name": "x", "kind": "count"}, {"name": "x", "kind": "since"}]"#), r#""x" is defined twice"#);
    rejects(&ring("1", r#", "state": [{"name": "x", "kind": "count", "entries": 4}]"#), "a state without a key has no entries");
    rejects(&ring("1", r#", "state": [{"name": "Bad", "kind": "count"}]"#), "names are lowercase");
    rejects(&ring(r#""later""#, r#", "state": [{"name": "x", "kind": "count", "when": "later"}, {"name": "later", "kind": "count"}]"#), r#"state x: unknown name "later""#);
    rejects(&ring("1", r#", "colour": 1"#), "unknown field `colour`");
    rejects(r#"{"value": []}"#, r#"exactly one of "ring" and "table""#);
    rejects(r#"{"ring": {}, "table": {}, "value": []}"#, r#"exactly one of "ring" and "table""#);
    rejects(r#"{"ring": {"size": 5000}, "value": []}"#, "size is a power of two from 4096 to 1073741824 (2^30)");
    rejects(r#"{"ring": {}, "value": [{"name": "n"}]}"#, "value n: needs \"from\"");
    rejects(r#"{"ring": {}, "value": [{"name": "n", "add": 1, "from": 1}]}"#, "a ring's fields take \"from\"");
    rejects(r#"{"ring": {}, "value": [{"name": "n", "from": 1}]}"#, "value n: needs \"type\": only a packet field in \"from\" gives one");
    rejects(r#"{"ring": {}, "key": [{"name": "k", "from": "ip.src"}], "value": []}"#, "a ring has no key, group or overflow");
    rejects(r#"{"table": {}, "value": [{"name": "n", "add": 1}]}"#, "a table needs key fields or a group");
    rejects(r#"{"table": {}, "key": [{"name": "k", "type": "u32"}], "value": [{"name": "n", "add": 1}]}"#, "key k: needs \"from\"");
    rejects(r#"{"table": {}, "key": [{"name": "k", "from": "ip.src"}], "value": [{"name": "n", "from": 1}]}"#, "a table's fields take \"add\"");
    rejects(r#"{"table": {}, "key": [{"name": "k", "from": "ip.src"}], "value": [{"name": "n", "add": "ring.seq"}]}"#, "ring.seq is only in a ring");
    rejects(r#"{"table": {}, "key": [{"name": "k", "from": "ip.src"}], "value": [{"name": "n", "add": "ip.dst"}]}"#, "add takes an integer");
    rejects(r#"{"table": {}, "group": {"name": "g", "value": "v", "by": []}, "value": [{"name": "n", "add": 1}]}"#, "by has 1 to 256 entries");
    rejects(r#"{"ring": {}, "value": [{"name": "a", "from": "ring.seq"}, {"name": "b", "from": "ring.seq"}]}"#, "ring.seq is in at most one field");
    rejects(r#"{"ring": {}, "value": [{"name": "a", "type": "u64", "from": {"op": "add", "args": ["ring.seq", 1]}}]}"#, "ring.seq is only a ring field's whole value");
    rejects(r#"{"ring": {}, "when": {"op": "present", "args": ["bytes.ip"]}, "value": [{"name": "a", "from": "ip.proto"}]}"#, "bytes.ip is only a ring field's whole value");
    rejects(r#"{"table": {}, "key": [{"name": "k", "from": "ip.src"}], "value": [{"name": "n", "type": "u16", "add": 1}]}"#, "32- or 64-bit integer");
    rejects(&TIMEWINDOW.replace(r#""count": "pkts""#, r#""count": "nope""#), r#"overflow: unknown name "nope""#);
    rejects(&TIMEWINDOW.replace(r#""kind": 255, "val": 0}"#, r#""kind": 255}"#), r#"overflow: no value for key field "val""#);
    rejects(&TIMEWINDOW.replace(r#"{"name": "dst", "from": "ip.dst"}"#, r#"{"name": "dst", "from": "bytes.ip"}"#), "group dst: this field cannot hold a value of kind Bytes");
}

#[test]
fn perpacket_numbers_packets_and_gives_the_gap_to_the_same_source() {
    let s = spec(PERPACKET);
    let frames = vec![
        (tcp(A, 1000, B, 80, SYN), 100),
        (tcp(B, 80, A, 1000, SYN | ACK), 150),
        (vec![0u8; 20], 160),
        (tcp(A, 1000, B, 80, ACK), 400),
        (frame(B, 53, A, 999, 17, 0), 1000),
    ];
    let out = run(&s, &packets(&frames));
    assert_eq!(out.records.len(), 4, "the frame that is not IPv4 is not seen");
    let col = |name: &str| out.records.iter().map(|r| int(&s, r, name)).collect::<Vec<_>>();
    assert_eq!(col("seq"), [0, 1, 2, 3]);
    assert_eq!(col("ts_ns"), [100, 150, 400, 1000]);
    assert_eq!(col("ipd_ns"), [0, 0, 300, 850], "0 for a source's first packet");
    assert_eq!(col("proto_code"), [1, 1, 1000, 3], "Whisper's codes: SYN 1, other TCP 1000, UDP 3");
    assert_eq!(col("total_len"), [50, 50, 50, 38]);
}

#[test]
fn perpacket_codes_fin_rst_and_other_protocols_like_whisper() {
    let s = spec(PERPACKET);
    let frames = vec![(tcp(A, 1, B, 2, FIN | ACK), 0), (tcp(A, 1, B, 2, RST), 0), (frame(A, 0, B, 0, 1, 0), 0), (tcp(A, 1, B, 2, SYN | FIN), 0)];
    let out = run(&s, &packets(&frames));
    assert_eq!(out.records.iter().map(|r| int(&s, r, "proto_code")).collect::<Vec<_>>(), [40, 1, 10, 1]);
}

#[test]
fn firstn_sends_the_first_five_packets_of_each_flow_in_both_directions() {
    let s = spec(FIRSTN);
    let mut frames = Vec::new();
    for i in 0..4 {
        frames.push((tcp(A, 1000, B, 80, ACK), i));
        frames.push((tcp(B, 80, A, 1000, ACK), i));
    }
    frames.push((frame(A, 5000, B, 53, 17, 0), 9));
    let out = run(&s, &packets(&frames));
    let idx: Vec<_> = out.records.iter().map(|r| (int(&s, r, "index"), int(&s, r, "sport"))).collect();
    assert_eq!(idx, [(0, 1000), (1, 80), (2, 1000), (3, 80), (4, 1000), (0, 5000)]);
    let udp = out.records.last().unwrap();
    assert_eq!((int(&s, udp, "ip_len"), int(&s, udp, "l4_len")), (20, 8));
    let ip = field(&s, "ip");
    assert_eq!(&udp[ip.offset..ip.offset + 20], &frames.last().unwrap().0[14..34], "the IPv4 header as sent");
    assert!(udp[ip.offset + 20..ip.offset + 60].iter().all(|b| *b == 0), "zero after ip_len");
}

#[test]
fn firstn_skips_fragments_and_counts_but_does_not_send_a_tcp_header_shorter_than_20() {
    let s = spec(FIRSTN);
    let mut fragment = tcp(A, 1, B, 2, ACK);
    fragment[14 + 6..14 + 8].copy_from_slice(&0x0001u16.to_be_bytes());
    let mut short = tcp(A, 1, B, 2, ACK);
    short[14 + 20 + 12] = 4 << 4;
    let frames = vec![(fragment, 0), (short, 1), (tcp(A, 1, B, 2, ACK), 2)];
    let out = run(&s, &packets(&frames));
    let idx: Vec<_> = out.records.iter().map(|r| int(&s, r, "index")).collect();
    assert_eq!(idx, [1], "the fragment has no ports and is not counted; the short header is counted (index 0) but not sent");
}

#[test]
fn a_state_that_is_full_leaves_the_value_missing_and_nothing_is_sent() {
    let s = spec(&FIRSTN.replace(r#""when": "l4.present""#, r#""entries": 1, "when": "l4.present""#));
    let frames = vec![(tcp(A, 1, B, 2, ACK), 0), (tcp(A, 3, B, 4, ACK), 1), (tcp(B, 2, A, 1, ACK), 2)];
    let out = run(&s, &packets(&frames));
    let idx: Vec<_> = out.records.iter().map(|r| (int(&s, r, "sport"), int(&s, r, "index"))).collect();
    assert_eq!(idx, [(1, 0), (2, 1)], "the second flow does not fit");
}

fn table_entry(s: &Spec, out: &Output, saddr: [u8; 4], kind: u64, val: u64) -> Option<(u64, u64)> {
    out.table.iter().find_map(|(k, v)| {
        let hit = k[0..4] == saddr && int(s, k, "kind") == kind && int(s, k, "val") == val;
        hit.then(|| (int(s, v, "pkts"), int(s, v, "bytes")))
    })
}

#[test]
fn timewindow_counts_each_source_by_kind() {
    let s = spec(TIMEWINDOW);
    let frames = vec![
        (tcp(A, 1000, B, 80, SYN), 0),
        (tcp(A, 1000, B, 80, ACK), 3_000),
        (tcp(A, 1001, B, 443, ACK), 3_000 + 40_000),
        (tcp(B, 80, A, 1000, ACK), 50_000),
    ];
    let out = run(&s, &packets(&frames));
    assert_eq!(table_entry(&s, &out, A, 0, 0), Some((3, 150)), "kind 0: the source's total");
    assert_eq!(table_entry(&s, &out, A, 1, u64::from(u32::from_le_bytes(B))), Some((3, 150)), "kind 1: destination (packet byte order)");
    assert_eq!(table_entry(&s, &out, A, 3, 80), Some((2, 100)), "kind 3: destination port");
    assert_eq!(table_entry(&s, &out, A, 3, 443), Some((1, 50)));
    assert_eq!(table_entry(&s, &out, A, 4, 50), Some((3, 150)), "kind 4: total length");
    assert_eq!(table_entry(&s, &out, A, 5, 2), Some((1, 50)), "kind 5: gap 3 µs has bit length 2");
    assert_eq!(table_entry(&s, &out, A, 5, 6), Some((1, 50)), "gap 40 µs has bit length 6");
    assert_eq!(table_entry(&s, &out, B, 5, 0), None, "B's first packet has no gap");
    assert_eq!(table_entry(&s, &out, [0; 4], 255, 0), Some((0, 0)), "the overflow counter is there from the start");
}

#[test]
fn timewindow_counts_updates_that_do_not_fit_on_the_overflow_key() {
    let s = spec(&TIMEWINDOW.replace(r#""entries": 131072"#, r#""entries": 4"#));
    let out = run(&s, &packets(&[(tcp(A, 1000, B, 80, ACK), 0)]));
    assert_eq!(out.table.len(), 4);
    assert_eq!(table_entry(&s, &out, [0; 4], 255, 0), Some((2, 0)), "kind 0, 1, 2 fit after the overflow key; 3 and 4 do not");
}

#[test]
fn ring_seq_counts_the_records_the_ring_took() {
    let s = spec(TEMPLATE_RING);
    let frames = vec![(tcp(A, 1, B, 2, ACK), 0), (vec![0u8; 20], 0), (tcp(B, 2, A, 1, ACK), 0)];
    let out = run(&s, &packets(&frames));
    assert_eq!(out.records.iter().map(|r| int(&s, r, "seq")).collect::<Vec<_>>(), [0, 1]);
}

const SCHEMA_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/feature_spec_schema.json");
const WRITE_ENV: &str = "WNC_GW_WRITE_SCHEMA";

#[test]
fn the_schema_file_matches_the_spec_types() {
    let generated = serde_json::to_string_pretty(&Spec::schema()).expect("a JSON value serializes") + "\n";
    if std::env::var_os(WRITE_ENV).is_some() {
        std::fs::write(SCHEMA_PATH, &generated).expect("feature_spec_schema.json is writable");
        return;
    }
    assert!(
        SCHEMA == generated,
        "feature_spec_schema.json is out of date; run {WRITE_ENV}=1 cargo test --target x86_64-unknown-linux-musl \
         features::spec::tests::the_schema_file and commit the file"
    );
}

#[test]
fn the_schema_lists_every_packet_field_and_op_with_what_it_is() {
    let schema = Spec::schema();
    let expr = &schema["$defs"]["Expr"]["anyOf"];
    let sources: Vec<&str> = expr[0]["oneOf"].as_array().unwrap().iter().map(|s| s["const"].as_str().unwrap()).collect();
    assert_eq!(sources, SOURCES.iter().map(|s| s.name).collect::<Vec<_>>());
    assert!(expr[0]["oneOf"].as_array().unwrap().iter().all(|s| !s["description"].as_str().unwrap().is_empty()));
    let ops: Vec<&str> = expr[4]["oneOf"].as_array().unwrap().iter().map(|o| o["properties"]["op"]["const"].as_str().unwrap()).collect();
    assert_eq!(ops, OPS.iter().map(|o| o.0).collect::<Vec<_>>());
    let top = schema["properties"].as_object().unwrap();
    assert!(top["ring"]["description"].as_str().is_some_and(|d| d.contains("exactly one")));
}

mod edge;

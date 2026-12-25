use std::{sync::Barrier, time::Duration};

use super::packet::*;
use super::spec::{Clock, at, frames, int, named, open_records, same_as_model_timed};
use super::spec_edge::edge_frames;
use super::*;
use crate::{
    features::spec::{
        Spec, TEMPLATE_RING, TEMPLATE_TABLE,
        compile::{Compiled, compile},
        model::{LIVE, Output},
    },
    kernel::bpf::user::{Ring, Table},
};

macro_rules! example {
    ($path:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/spec_examples/", $path, ".json"))
    };
}

const MODES: [Mode; 2] = [Mode::Bridge, Mode::Routed];
const PKTS: &str = r#"{"name": "n", "add": 1}"#;

fn spec(text: &str) -> Spec {
    Spec::parse(text, "record").unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn arp() -> Frame {
    let mut f = Frame::udp("10.0.1.2:1", "10.0.2.2:2");
    f.bytes.truncate(12);
    f.bytes.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 10, 0, 1, 2, 0, 0, 0, 0, 0, 0, 10, 0, 2, 2]);
    f
}

/// The mix of flows of the other spec tests, with sizes, TTLs and windows that change from packet
/// to packet, some padded or cut, and ARP frames in between.
fn varied(n: usize) -> Vec<Frame> {
    let mut v = Vec::new();
    for (i, mut f) in frames().into_iter().take(n).enumerate() {
        if f.is_ipv4() {
            f.bytes[f.l3 + 8] = (i * 7) as u8;
            if f.bytes[f.l3 + 9] == TCP && f.bytes.len() >= f.l4 + 16 {
                f.bytes[f.l4 + 14..f.l4 + 16].copy_from_slice(&((i * 977) as u16).to_be_bytes());
            }
            match i % 11 {
                3 => f.bytes.extend_from_slice(&[0; 9]),
                5 if f.bytes.len() > f.l4 + 20 => f.bytes.truncate(f.l4 + 20),
                7 => f.set_ipv4_total_length(40 + i as u16 % 900),
                _ => {}
            }
        }
        v.push(f);
        if i % 13 == 0 {
            v.push(arp());
        }
    }
    v
}

/// Every spec gives what the model gives, in both forwarding modes.
fn same(what: &str, specs: &[&Spec], frames: &[Frame], time: Clock) -> Vec<Output> {
    MODES.map(|mode| same_as_model_timed(what, specs, frames, mode, time)).into_iter().next_back().unwrap()
}

fn seen(out: &[Output]) -> String {
    format!("{:?}", out.iter().map(|o| (o.records.len(), o.seen)).collect::<Vec<_>>())
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn every_way_to_update_every_width_gives_what_the_model_gives() {
    // Spread over 64 bits, so a narrower field has to cut it.
    let wide = r#"{"op": "mul", "args": [{"op": "add", "args": ["l4.src_port", {"op": "mul", "args": ["ip.ttl", 65537]}]}, 11400714819323198485]}"#;
    for t in ["u8", "u16", "u32", "u64"] {
        let mut fields = vec![PKTS.to_string()];
        for how in ["add", "min", "max", "first", "last"] {
            fields.push(format!(r#"{{"name": "{how}", "type": "{t}", "{how}": {wide}}}"#));
            fields.push(format!(r#"{{"name": "{how}_kept", "type": "{t}", "{how}": {wide}, "carry": true}}"#));
            fields.push(format!(r#"{{"name": "{how}_when", "type": "{t}", "{how}": {wide}, "when": {{"op": "bit_and", "args": ["ip.ttl", 1]}}}}"#));
        }
        let s = spec(&format!(
            r#"{{"record": {{"key": "flow"}}, "value": [{}], "end": [{{"name": "six", "when": {{"op": "eq", "args": ["n", 6]}}, "then": "reset"}}]}}"#,
            fields.join(", ")
        ));
        let out = same(&format!("every update of a {t}"), &[&s], &varied(700), Clock::Kernel);
        assert!(out[0].seen.reset > 50, "{t}: {}", seen(&out));
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn missing_values_and_conditions_leave_a_field_alone_like_the_model() {
    let s = spec(
        r#"{"record": {"key": ["ip.src"]}, "value": [{"name": "n", "add": 1}, {"name": "win", "min": "tcp.window"}, {"name": "win_n", "add": 1, "when": {"op": "ge", "args": ["tcp.window", 0]}},
          {"name": "pay", "type": "u64", "add": "l4.payload_len"}, {"name": "div", "type": "u32", "last": {"op": "div", "args": ["l4.src_port", {"op": "bit_and", "args": ["tcp.flags", 2]}]}},
          {"name": "dflt", "type": "u32", "max": {"op": "default", "args": ["tcp.window", 70000]}}, {"name": "gap", "type": "u64", "max": {"op": "sub", "args": ["time.ns", "last"]}},
          {"name": "last", "last": "time.ns"}, {"name": "udp_low", "type": "u16", "min": "l4.src_port", "when": {"op": "eq", "args": ["ip.proto", 17]}}],
          "end": [{"name": "each", "when": 1, "then": "keep"}]}"#,
    );
    let mut frames = varied(500);
    frames.extend(edge_frames());
    let out = same("missing values", &[&s], &frames, Clock::Kernel);
    assert!(out[0].records.len() > 500);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn values_lets_and_rules_see_the_fields_at_the_right_time() {
    let fields = [
        r#"{"name": "prev", "type": "u16", "last": "cur"}"#,
        r#"{"name": "cur", "last": "l4.src_port"}"#,
        r#"{"name": "prev2", "type": "u16", "last": "prev"}"#,
        r#"{"name": "n", "add": 1}"#,
        r#"{"name": "all", "add": "one", "carry": true}"#,
        r#"{"name": "before", "type": "u32", "last": "n0"}"#,
        r#"{"name": "seen_all", "type": "u32", "first": {"op": "default", "args": ["all", 777]}}"#,
        r#"{"name": "a", "first": "ip.src"}"#,
        r#"{"name": "same", "type": "u8", "last": {"op": "eq", "args": ["a", "ip.src"]}}"#,
        r#"{"name": "gated", "add": 1, "when": {"op": "gt", "args": ["cur", 40000]}}"#,
    ];
    let make = |fields: Vec<&str>| {
        spec(&format!(
            r#"{{"record": {{"key": "flow"}}, "state": [{{"name": "s", "kind": "count", "key": ["ip.src"]}}],
              "let": [{{"name": "n0", "value": {{"op": "default", "args": ["n", 0]}}}}, {{"name": "one", "value": {{"op": "add", "args": [{{"op": "bit_and", "args": ["s", 1]}}, 1]}}}},
                      {{"name": "five", "value": {{"op": "eq", "args": ["n0", 4]}}}}],
              "value": [{}],
              "end": [{{"name": "let_rule", "when": {{"op": "all", "args": ["five", {{"op": "eq", "args": ["n", 5]}}, {{"op": "ne", "args": ["cur", "prev"]}}]}}, "then": "reset"}},
                      {{"name": "nine", "when": {{"op": "ge", "args": ["n", 9]}}, "then": "reset"}}]}}"#,
            fields.join(", ")
        ))
    };
    let forward = make(fields.to_vec());
    let backward = make(fields.iter().rev().copied().collect());
    let out = same("when fields are read", &[&forward, &backward], &varied(900), Clock::Kernel);
    assert!(out.iter().all(|o| o.records.len() > 30), "{}", seen(&out));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn rules_before_and_after_give_what_the_model_gives() {
    let from = |n: u32| format!(r#"{{"op": "ge", "args": ["n", {n}]}}"#);
    let flag = |mask: u8| format!(r#"{{"op": "bit_and", "args": ["tcp.flags", {mask}]}}"#);
    let missing = r#"{"op": "div", "args": [1, 0]}"#;
    let rules = [
        format!(r#"{{"name": "never", "when": {missing}, "then": "remove"}}"#),
        format!(r#"{{"name": "b_missing", "before": true, "when": {missing}, "then": "reset"}}"#),
        format!(r#"{{"name": "syn", "before": true, "when": {}, "then": "reset"}}"#, flag(SYN)),
        format!(r#"{{"name": "fin", "when": {}, "then": "remove"}}"#, flag(FIN)),
        format!(r#"{{"name": "quiet", "before": true, "when": {}, "then": "reset", "send": false}}"#, from(6)),
        format!(r#"{{"name": "rst", "when": {}, "then": "remove", "send": false}}"#, flag(RST)),
        format!(r#"{{"name": "three", "when": {}, "then": "keep"}}"#, from(3)),
    ]
    .join(", ");
    let value = format!(r#"{PKTS}, {{"name": "all", "add": 1, "carry": true}}, {{"name": "port", "first": "l4.src_port", "carry": true}}, {{"name": "len", "max": "frame.len"}}"#);
    let specs = [r#""flow""#, r#"["ip.src", "l4.dst_port"]"#, r#"["ip.proto"]"#]
        .map(|key| spec(&format!(r#"{{"record": {{"key": {key}}}, "value": [{value}], "end": [{rules}]}}"#)));
    let out = same("rules", &specs.each_ref(), &varied(1200), Clock::Kernel);
    let reason = named(&specs[0].definition.value, "reason");
    let mut reasons: Vec<u64> = out.iter().flat_map(|o| &o.records).map(|r| int(r, reason)).collect();
    reasons.sort_unstable();
    reasons.dedup();
    assert_eq!(reasons, [3, 4, 7], "every rule that sends was used");
    assert!(out.iter().all(|o| o.seen.reset > 20 && o.seen.removed > 20), "{}", seen(&out));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn every_kind_of_key_gives_what_the_model_gives() {
    let make = |key: &str, then: &str| {
        spec(&format!(
            r#"{{"record": {{{key}}}, "value": [{PKTS}, {{"name": "src", "last": "ip.src"}}, {{"name": "bytes", "add": "ip.total_len"}}],
              "end": [{{"name": "four", "when": {{"op": "eq", "args": ["n", 4]}}, "then": "{then}"}}]}}"#
        ))
    };
    let (none, flow) = (make("", "reset"), make(r#""key": "flow""#, "remove"));
    let list = make(r#""key": ["ip.src", "l4.hdr_len", {"op": "div", "args": ["ip.total_len", 100]}]"#, "remove");
    let one = make(r#""key": ["ip.dst"]"#, "keep");
    let many = make(r#""key": ["ip.src", "ip.dst", "l4.src_port", "l4.dst_port", "ip.proto", "tcp.window"]"#, "keep");
    let mut frames = varied(600);
    frames.extend(edge_frames());
    let out = same("keys", &[&none, &flow, &list], &frames, Clock::Kernel);
    assert!(out.iter().all(|o| o.records.len() > 20), "{}", seen(&out));
    same("keys", &[&one, &many], &frames, Clock::Kernel);
}

/// A record over 2 ms after its last packet, in each status a packet can find it in.
fn expiring() -> [Spec; 3] {
    let make = |key: &str, end: &str| {
        spec(&format!(
            r#"{{"record": {{{key}}}, "value": [{PKTS}, {{"name": "all", "add": 1, "carry": true}}, {{"name": "port", "first": "l4.src_port", "carry": true}}, {{"name": "last", "last": "time.ns"}},
              {{"name": "known", "type": "u8", "last": {{"op": "present", "args": ["all"]}}}}], "end": [{end}], "expire": {{"op": "add", "args": ["last", 2000000]}}}}"#
        ))
    };
    [
        make(r#""key": "flow""#, r#"{"name": "seen", "before": true, "when": 1, "then": "reset", "send": false}"#),
        make("", r#"{"name": "each", "when": 1, "then": "reset"}"#),
        make(
            r#""key": ["ip.src"]"#,
            r#"{"name": "even", "when": {"op": "eq", "args": [{"op": "bit_and", "args": ["n", 1]}, 0]}, "then": "reset"}, {"name": "b", "before": true, "when": {"op": "ge", "args": ["n", 5]}, "then": "reset"}"#,
        ),
    ]
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn records_expire_by_the_kernels_clock_like_the_model() {
    let specs = expiring();
    let pause = |i: usize| if i % 20 == 19 { Duration::from_millis(5) } else { Duration::ZERO };
    let out = same("expiry", &specs.each_ref(), &varied(500), Clock::Paused(&pause));
    let (flow, all, src) = (out[0].seen, out[1].seen, out[2].seen);
    assert!(flow.expired > 50 && src.expired > 10 && src.expired_reset > 10, "{}", seen(&out));
    assert!(all.expired == 0 && all.expired_reset >= 10, "{}", seen(&out));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_record_expires_at_exactly_its_time_not_1_ns_before() {
    let specs = expiring();
    // Gaps of 2 ms - 1 ns, 2 ms and 2 ms + 1 ns within a flow, from both record statuses.
    let mut t = 1_000_000_000;
    let gaps = [1_999_999, 2_000_000, 1_999_999, 2_000_001, 1_999_999, 1, 2_000_000];
    let frames: Vec<Frame> = (0..210usize)
        .map(|i| {
            t += gaps[i % gaps.len()];
            at(Frame::tcp("10.0.1.2:40000", "10.0.2.2:80", ACK), t)
        })
        .collect();
    let out = same("exact expiry", &specs.each_ref(), &frames, Clock::Frames);
    assert_eq!(out[0].seen.expired, 90, "3 of 7 gaps reach it: {}", seen(&out));
    assert_eq!((out[1].seen.expired, out[1].seen.expired_reset), (0, 90));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_let_that_names_a_state_does_not_free_its_register() {
    let s = spec(
        r#"{"record": {}, "state": [{"name": "s", "kind": "count"}], "let": [{"name": "unused", "value": "s"}],
          "value": [{"name": "at", "last": "time.ns"}, {"name": "m", "type": "u8", "max": "s"}], "end": [{"name": "each", "when": 1, "then": "reset"}]}"#,
    );
    same("a state behind a let", &[&s], &varied(60), Clock::Kernel);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn expire_send_decides_which_expired_records_are_sent() {
    let make = |send: &str| spec(&format!(
        r#"{{"record": {{"key": ["ip.src"]}}, "value": [{PKTS}, {{"name": "last", "last": "time.ns"}}], "expire": {{"op": "add", "args": ["last", 1]}}, "expire_send": {send},
          "end": [{{"name": "third", "when": {{"op": "eq", "args": ["n", 3]}}, "then": "keep"}}]}}"#
    ));
    // Sent when the packet before was TCP; never; missing for all but TCP, so not sent then.
    let specs = [make(r#"{"op": "eq", "args": ["ip.proto", 6]}"#), make("0"), make(r#"{"op": "add", "args": ["tcp.window", 1]}"#)];
    let out = same("expire_send", &specs.each_ref(), &varied(600), Clock::Kernel);
    assert!(out[0].seen.expired > 50 && out[0].seen.expired_quiet > 50, "{}", seen(&out));
    assert!(out[1].seen.expired == 0 && out[1].seen.expired_quiet > 100, "{}", seen(&out));
    assert!(out[2].seen.expired > 50 && out[2].seen.expired_quiet > 50, "{}", seen(&out));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn expire_reads_the_fields_after_the_packet_and_missing_or_0_is_never() {
    let make = |expire: &str| spec(&format!(r#"{{"record": {{"key": ["ip.src"]}}, "value": [{PKTS}, {{"name": "last", "last": "time.ns"}}], "expire": {expire}}}"#));
    let second = make(r#"{"case": [[{"op": "ge", "args": ["n", 2]}, "last"]], "else": 0}"#);
    let never = make(r#"{"op": "div", "args": ["last", 0]}"#);
    let window = make(r#"{"op": "sub", "args": ["last", {"op": "bit_and", "args": ["tcp.window", 1]}]}"#);
    let out = same("expire", &[&second, &never, &window], &varied(600), Clock::Kernel);
    assert!(out[0].seen.expired > 100 && out[1].seen.expired == 0 && out[2].seen.expired > 50, "{}", seen(&out));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_full_map_refuses_new_records_like_the_model() {
    let make = |entries: u32| {
        spec(&format!(
            r#"{{"record": {{"key": "flow", "entries": {entries}}}, "value": [{PKTS}, {{"name": "port", "first": "l4.src_port"}}],
              "end": [{{"name": "fin", "when": {{"op": "bit_and", "args": ["tcp.flags", 5]}}, "then": "remove"}}, {{"name": "three", "when": {{"op": "ge", "args": ["n", 3]}}, "then": "remove"}}]}}"#
        ))
    };
    // Without the first frames, whose flows are too short to end and would hold the map for good.
    let out = same("full map", &[&make(1), &make(9)], &varied(1200)[20..], Clock::Kernel);
    assert!(out.iter().all(|o| o.seen.refused > 100 && o.seen.removed > 5), "{}", seen(&out));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn the_new_packet_fields_give_what_the_model_gives_in_every_mode_of_spec() {
    let ring = spec(
        r#"{"ring": {}, "frames": ["ipv4", "arp"], "value": [{"name": "ttl", "from": "ip.ttl"}, {"name": "len", "from": "frame.len"}, {"name": "arp", "from": "eth.arp"},
          {"name": "src", "from": "ip.src"}, {"name": "total", "from": "ip.total_len"}, {"name": "ihl", "from": "ip.hdr_len"}, {"name": "proto", "from": "ip.proto"}, {"name": "l4", "from": "l4.present"},
          {"name": "win", "type": "u32", "from": {"op": "default", "args": ["tcp.window", 99999]}}, {"name": "pay", "type": "u32", "from": {"op": "default", "args": ["l4.payload_len", 99999]}},
          {"name": "hdr", "type": "u32", "from": {"op": "default", "args": ["l4.hdr_len", 99999]}}, {"name": "sat", "type": "u32", "from": {"op": "sub_sat", "args": ["ip.total_len", "frame.len"]}},
          {"name": "ports", "type": "u32", "from": {"op": "add", "args": ["l4.src_port", "l4.dst_port"]}}, {"name": "flags", "from": "tcp.flags"}]}"#,
    );
    let table = spec(
        r#"{"table": {"per_cpu": false}, "frames": ["ipv4", "arp"], "key": [{"name": "arp", "from": "eth.arp"}, {"name": "ttl", "from": "ip.ttl"}, {"name": "win", "type": "u8", "from": {"op": "present", "args": ["tcp.window"]}}],
          "value": [{"name": "n", "add": 1}, {"name": "bytes", "add": "frame.len"}, {"name": "pay", "add": {"op": "default", "args": ["l4.payload_len", 0]}}]}"#,
    );
    let record = spec(
        r#"{"record": {"key": "flow"}, "frames": ["ipv4", "arp"], "value": [{"name": "ttl", "last": "ip.ttl"}, {"name": "len", "last": "frame.len"}, {"name": "win", "last": "tcp.window"},
          {"name": "pay", "last": "l4.payload_len"}, {"name": "arp", "last": "eth.arp"}, {"name": "win_n", "add": {"op": "present", "args": ["tcp.window"]}}, {"name": "pay_n", "add": {"op": "present", "args": ["l4.payload_len"]}}],
          "end": [{"name": "each", "when": 1, "then": "keep"}]}"#,
    );
    let mut frames = varied(200);
    // Every length the kernel runs (an IPv4 header at least; ARP from its first byte) up to a
    // whole frame, without and with IP options.
    let whole = Frame::tcp("10.0.1.7:40000", "10.0.2.2:80", ACK);
    let mut options = whole.clone();
    options.add_ipv4_options(3);
    for f in [&whole, &options, &Frame::udp("10.0.1.7:40000", "10.0.2.2:53"), &arp()] {
        for len in if f.is_ipv4() { 34 } else { 14 }..=f.bytes.len() {
            let mut cut = f.clone();
            cut.bytes.truncate(len);
            frames.push(cut);
        }
    }
    for field in [0x2000, 0x0001, 0x2001] {
        let mut fragment = whole.clone();
        fragment.set_ipv4_fragment(field);
        frames.push(fragment);
    }
    let mut vlan = arp();
    vlan.bytes.splice(12..12, [0x81, 0, 0, 20]);
    frames.push(vlan);
    frames.extend(edge_frames());
    let out = same("new packet fields", &[&ring, &table, &record], &frames, Clock::Kernel);
    let is_arp = named(&ring.definition.value, "arp");
    assert_eq!(out[0].records.iter().filter(|r| int(r, is_arp) == 1).count(), 16 + 29, "16 between the others, one of each length");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_spec_without_arp_is_untouched_by_arp_frames_even_next_to_one_with_it() {
    let make = |frames: &str| {
        spec(&format!(
            r#"{{"record": {{}}, {frames}"state": [{{"name": "s", "kind": "count"}}, {{"name": "k", "kind": "since", "key": "flow"}}, {{"name": "c", "kind": "count", "key": ["ip.proto"]}}],
              "value": [{PKTS}, {{"name": "s_last", "type": "u64", "last": "s"}}, {{"name": "gap", "type": "u64", "last": {{"op": "default", "args": ["k", 7]}}}}, {{"name": "c_last", "type": "u64", "last": "c"}}],
              "end": [{{"name": "each", "when": 1, "then": "keep"}}]}}"#
        ))
    };
    let (without, with) = (make(""), make(r#""frames": ["ipv4", "arp"], "#));
    let frames = varied(300);
    // The same states in both: sharing them would let ARP frames into the first spec's.
    let out = same("IPv4 only next to ARP", &[&without, &with], &frames, Clock::Kernel);
    assert!(out[1].records.len() > out[0].records.len() + 20, "{}", seen(&out));
    same("ARP next to IPv4 only", &[&with, &without], &frames, Clock::Kernel);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn records_run_next_to_rings_and_tables() {
    let record = spec(
        r#"{"record": {"key": "flow"}, "state": [{"name": "index", "kind": "count", "key": "flow", "when": "l4.present"}],
          "value": [{"name": "n", "add": 1}, {"name": "i", "type": "u32", "last": "index"}, {"name": "at", "last": "time.ns"}],
          "end": [{"name": "even", "when": {"op": "eq", "args": [{"op": "bit_and", "args": ["n", 1]}, 0]}, "then": "keep"}]}"#,
    );
    let (firstn, ring) = (spec(example!("firstn")), spec(TEMPLATE_RING));
    let (tw, table) = (spec(example!("timewindow")), spec(TEMPLATE_TABLE));
    let frames = varied(600);
    let out = same("record, ring, table", &[&record, &firstn, &tw, &ring, &table], &frames, Clock::Kernel);
    assert!(out[0].records.len() > 100);
    same("ring, table, record", &[&firstn, &table, &record], &frames, Clock::Kernel);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn the_example_record_specs_give_what_the_model_gives() {
    let mut frames = varied(1200);
    frames.extend(edge_frames());
    // Up to 8 s between packets, so flows go idle and run past 120 s.
    let slow: Vec<Frame> = frames.iter().enumerate().map(|(i, f)| at(f.clone(), 1_000_000_000 + i as u64 * 97_000_000 + (i as u64 / 100) * 8_000_000_000)).collect();
    for (name, text) in [("ladder", example!("ladder")), ("window", example!("window")), ("flowend", example!("flowend"))] {
        let s = spec(text);
        let out = same(name, &[&s], &frames, Clock::Kernel);
        assert!(out[0].records.len() > 50, "{name}: {}", seen(&out));
        let out = same(name, &[&s], &slow, Clock::Frames);
        if name == "flowend" {
            let reason = named(&s.definition.value, "reason");
            let of = |n: u64| out[0].records.iter().filter(|r| int(r, reason) == n).count();
            assert!(of(1) > 10 && of(2) > 10, "FIN {}, timeout {}", of(1), of(2));
            let idle = named(&s.definition.value, "idle_n");
            assert!(out[0].records.iter().any(|r| int(r, idle) > 0));
        }
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn the_example_record_specs_load_together() {
    let specs = [example!("ladder"), example!("window"), example!("flowend")].map(spec);
    for s in &specs {
        let core = CoreProgram::load_with(&[LOOPBACK, OTHER_PORT], Mode::Bridge, Some(&compile(&[s]).unwrap())).unwrap();
        let g = core.generated.as_ref().unwrap();
        eprintln!("COST {}: {} instructions, verified {:?}", s.definition.map, g.instructions(), g.verifier_cost().0);
    }
    let compiled = compile(&specs.each_ref()).unwrap_or_else(|e| panic!("{e}"));
    for mode in MODES {
        let core = CoreProgram::load_with(&[LOOPBACK, OTHER_PORT], mode, Some(&compiled));
        assert!(core.is_ok(), "{mode:?}: {}", core.err().unwrap());
    }
}

fn load(s: &Spec) -> (CoreProgram, Compiled, Ring) {
    let c = compile(&[s]).unwrap();
    let mut core = CoreProgram::load_with(&[LOOPBACK, OTHER_PORT], Mode::Bridge, Some(&c)).unwrap();
    let map = &c.outputs[0].map;
    let ring = Ring::from_map(core.take_map(map).unwrap(), map).unwrap();
    (core, c, ring)
}

/// 200 packets that each send, into a ring too small for them, then one more after it is read:
/// what did not fit is counted once per record, and the record itself goes on all the same.
#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn records_a_full_ring_cannot_take_are_counted_in_the_next_one() {
    for (then, last_n) in [("keep", 201), ("reset", 1), ("remove", 1)] {
        let s = spec(&format!(
            r#"{{"record": {{"key": "flow", "ring_size": 4096}}, "value": [{PKTS}, {{"name": "all", "add": 1, "carry": true}}], "end": [{{"name": "each", "when": 1, "then": "{then}"}}]}}"#
        ));
        let (core, _, mut ring) = load(&s);
        let f = Frame::tcp("10.0.1.2:40000", "10.0.2.2:80", ACK);
        let get = |r: &[u8], name: &str| int(r, named(&s.definition.value, name));
        for _ in 0..200 {
            run(&core, &f);
        }
        let kept = ring.drain(usize::MAX);
        assert!((20..200).contains(&kept.len()), "{then}: the ring took {}", kept.len());
        assert!(kept.iter().all(|r| get(r, "drops") == 0), "{then}: nothing was lost before these");
        run(&core, &f);
        let next = ring.drain(usize::MAX);
        assert_eq!(next.len(), 1, "{then}");
        assert_eq!(get(&next[0], "drops"), 200 - kept.len() as u64, "{then}: drops");
        assert_eq!(get(&next[0], "n"), last_n, "{then}: a lost record is still kept, reset or removed");
        assert_eq!(get(&next[0], "all"), if then == "remove" { 1 } else { 201 }, "{then}: carried");
    }
}

fn cpus() -> Vec<usize> {
    // SAFETY: the set is plain bits, zero is an empty one, and its own size is passed.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        assert_eq!(libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set), 0);
        (0..libc::CPU_SETSIZE as usize).filter(|c| libc::CPU_ISSET(*c, &set)).collect()
    }
}

fn pin(cpu: usize) {
    // SAFETY: as in cpus; 0 is this thread.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        assert_eq!(libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set), 0, "cannot move to CPU {cpu}");
    }
}

/// Runs `per_cpu` packets on each of up to 4 CPUs at the same time: half one call at a time, half
/// in batches the kernel repeats, which keep the CPUs on the same record. Returns how many ran.
fn on_every_cpu(core: &CoreProgram, frame: &Frame, per_cpu: u64) -> u64 {
    const BATCH: u32 = 500;
    let cpus: Vec<usize> = cpus().into_iter().take(4).collect();
    assert!(cpus.len() >= 2, "needs two CPUs to race");
    let start = Barrier::new(cpus.len());
    std::thread::scope(|scope| {
        for cpu in &cpus {
            scope.spawn(|| {
                pin(*cpu);
                start.wait();
                for _ in 0..per_cpu / 2 {
                    run(core, frame);
                }
                start.wait();
                for _ in 0..per_cpu / 2 / u64::from(BATCH) {
                    core.program.test_run_repeat(&frame.bytes, BATCH).unwrap();
                }
            });
        }
    });
    cpus.len() as u64 * per_cpu
}

const PER_CPU: u64 = 20_000;
const N: u64 = 16;

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_window_many_cpus_fill_has_exactly_its_packets_and_loses_none() {
    let s = spec(&format!(
        r#"{{"record": {{}}, "value": [{PKTS}, {{"name": "bytes", "add": "ip.total_len"}}, {{"name": "all", "add": 1, "carry": true}}, {{"name": "small", "type": "u8", "add": 3}}],
          "end": [{{"name": "full", "when": {{"op": "ge", "args": ["n", {N}]}}, "then": "reset"}}]}}"#
    ));
    let (mut core, c, mut ring) = load(&s);
    let frame = Frame::tcp("10.0.1.2:40000", "10.0.2.2:80", ACK);
    let sent = on_every_cpu(&core, &frame, PER_CPU);
    let records = ring.drain(usize::MAX);
    let get = |r: &[u8], name: &str| int(r, named(&s.definition.value, name));
    assert_eq!(records.len() as u64, sent / N, "windows of {N} from {sent} packets");
    for r in &records {
        assert_eq!((get(r, "n"), get(r, "bytes"), get(r, "small")), (N, N * u64::from(frame.ipv4_total_length()), 3 * N));
        assert_eq!((get(r, "reason"), get(r, "drops")), (1, 0));
    }
    let mut all: Vec<u64> = records.iter().map(|r| get(r, "all")).collect();
    all.sort_unstable();
    assert!(all.iter().zip(1u64..).all(|(a, i)| *a == i * N), "every window goes on from the one before it");
    let left = open_records(&mut core, c.outputs[0].open.as_ref().unwrap(), &s.definition.value);
    let live: u64 = left.values().filter(|o| o.status == LIVE).map(|o| get(&o.record, "n")).sum();
    assert_eq!(live, sent % N);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_flow_removed_and_made_again_by_many_cpus_counts_every_packet() {
    let s = spec(&format!(
        r#"{{"record": {{"key": "flow", "entries": 64}}, "value": [{PKTS}, {{"name": "bytes", "add": "ip.total_len"}}],
          "end": [{{"name": "full", "when": {{"op": "ge", "args": ["n", {N}]}}, "then": "remove"}}]}}"#
    ));
    let (mut core, c, mut ring) = load(&s);
    let frame = Frame::tcp("10.0.1.2:40000", "10.0.2.2:80", ACK);
    let sent = on_every_cpu(&core, &frame, PER_CPU);
    let records = ring.drain(usize::MAX);
    let get = |r: &[u8], name: &str| int(r, named(&s.definition.value, name));
    let wrong = records.iter().filter(|r| get(r, "n") != N || get(r, "bytes") != N * u64::from(frame.ipv4_total_length())).count();
    let left = open_records(&mut core, c.outputs[0].open.as_ref().unwrap(), &s.definition.value);
    let counted: u64 = records.iter().map(|r| get(r, "n")).chain(left.values().map(|o| get(&o.record, "n"))).sum();
    let (map, index) = c.outputs[0].missed.unwrap();
    let mut stats = Table::from_map(core.take_map(map).unwrap(), map, 4, 8, false).unwrap();
    stats.read(64).unwrap();
    let missed = (0..stats.len()).find(|i| stats.key(*i) == index.to_le_bytes()).map_or(0, |i| u64::from_le_bytes(stats.value(i, 0).try_into().unwrap()));
    // A CPU interrupted between marking a record removed and deleting it can outlast the lookups of
    // the others; their packets are then counted as left out.
    assert_eq!((wrong, counted + missed), (0, sent), "records without exactly {N} packets; packets in records ({missed} counted as left out)");
    assert!(missed < sent / 1000, "{missed} of {sent} packets left out");
}

mod random {
    use std::cell::RefCell;

    use proptest::prelude::*;
    use proptest::sample::select;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};

    use super::super::spec::random::{addr, int, ring_spec, states};
    use super::*;

    const STATES: &[&str] = &["s0", "s1"];
    const BEFORE: &[&str] = &["s0", "s1", "f0", "f1", "n"];
    const ALL: &[&str] = &["s0", "s1", "f0", "f1", "n", "x0", "x1"];

    fn when(names: &'static [&'static str]) -> impl Strategy<Value = String> {
        prop_oneof![3 => Just(String::new()), 1 => int(names).prop_map(|w| format!(r#", "when": {w}"#))]
    }

    fn field() -> impl Strategy<Value = String> {
        let how = select(&["add", "min", "max", "first", "last"][..]);
        (select(&["u8", "u16", "u32", "u64"][..]), how, int(ALL), when(ALL), any::<bool>())
            .prop_map(|(t, how, e, when, carry)| format!(r#""type": "{t}", "{how}": {e}{when}, "carry": {carry}"#))
    }

    fn address_field() -> impl Strategy<Value = String> {
        (select(&["first", "last"][..]), addr(), when(ALL), any::<bool>())
            .prop_map(|(how, a, when, carry)| format!(r#""type": "ipv4", "{how}": {a}{when}, "carry": {carry}"#))
    }

    /// A rule's condition: a packet count or a flag more often than not, so records do end.
    fn condition(names: &'static [&'static str]) -> impl Strategy<Value = String> {
        prop_oneof![
            2 => (2u32..8).prop_map(|n| format!(r#"{{"op": "ge", "args": ["n", {n}]}}"#)),
            1 => select(&[1u8, 2, 4][..]).prop_map(|m| format!(r#"{{"op": "bit_and", "args": ["tcp.flags", {m}]}}"#)),
            1 => int(names),
        ]
    }

    /// A "before" rule cannot use a let, which is computed after it.
    fn end() -> impl Strategy<Value = (bool, String, bool, &'static str)> {
        prop_oneof![
            1 => (Just(true), condition(BEFORE), any::<bool>(), Just("reset")),
            2 => (Just(false), condition(ALL), prop::bool::weighted(0.8), select(&["keep", "reset", "reset", "remove"][..])),
        ]
    }

    fn record_spec() -> impl Strategy<Value = String> {
        let key = prop_oneof![
            1 => Just(String::new()),
            2 => Just(r#""key": "flow""#.to_string()),
            2 => proptest::collection::vec(prop_oneof![int(STATES), addr()], 1..3).prop_map(|k| format!(r#""key": [{}]"#, k.join(", "))),
            2 => Just(r#""key": ["ip.src"]"#.to_string()),
        ];
        let entries = prop_oneof![2 => Just(String::new()), 1 => (1u32..12).prop_map(|n| format!(r#", "entries": {n}"#))];
        let expire = prop_oneof![
            1 => Just(String::new()),
            3 => select(&[1_000u64, 10_000, 100_000][..]).prop_map(|n| format!(r#", "expire": {{"op": "add", "args": ["at", {n}]}}"#)),
            1 => int(ALL).prop_map(|e| format!(r#", "expire": {e}"#)),
            2 => (select(&[1_000u64, 10_000][..]), int(ALL)).prop_map(|(n, e)| format!(r#", "expire": {{"op": "add", "args": ["at", {n}]}}, "expire_send": {e}"#)),
        ];
        let lets = (int(BEFORE), int(&["s0", "s1", "f0", "f1", "n", "x0"]));
        let fields = (field(), field(), proptest::collection::vec(prop_oneof![3 => field(), 1 => address_field()], 0..4));
        let frames = select(&["", r#", "frames": ["ipv4", "arp"]"#][..]);
        (key, entries, states(), when(STATES), lets, fields, proptest::collection::vec(end(), 1..4), expire, frames).prop_map(
            |(key, entries, states, when, (x0, x1), (f0, f1, more), ends, expire, frames)| {
                let entries = if key.is_empty() { "" } else { &entries };
                let mut fields = vec![format!(r#"{{"name": "f0", {f0}}}"#), format!(r#"{{"name": "f1", {f1}}}"#)];
                fields.push(r#"{"name": "n", "type": "u32", "add": 1}, {"name": "at", "last": "time.ns"}"#.into());
                fields.extend(more.iter().enumerate().map(|(i, f)| format!(r#"{{"name": "g{i}", {f}}}"#)));
                let ends: Vec<String> = ends
                    .iter()
                    .enumerate()
                    .map(|(i, (before, when, send, then))| {
                        let then = if key.is_empty() && *then == "remove" { "reset" } else { then };
                        format!(r#"{{"name": "e{i}", "before": {before}, "when": {when}, "send": {send}, "then": "{then}"}}"#)
                    })
                    .collect();
                format!(
                    r#"{{"record": {{{key}{entries}}}{frames}, "state": [{states}]{when}, "let": [{{"name": "x0", "value": {x0}}}, {{"name": "x1", "value": {x1}}}], "value": [{}], "end": [{}]{expire}}}"#,
                    fields.join(", "),
                    ends.join(", ")
                )
            },
        )
    }

    fn runner(cases: u32) -> TestRunner {
        let config = ProptestConfig { cases, failure_persistence: None, max_shrink_iters: 200, ..ProptestConfig::default() };
        TestRunner::new_with_rng(config, TestRng::deterministic_rng(RngAlgorithm::ChaCha))
    }

    /// How many specs did each of these.
    #[derive(Debug, Default)]
    struct Used {
        run: usize,
        too_big: usize,
        sent: usize,
        reset: usize,
        removed: usize,
        expired: usize,
        expired_reset: usize,
        expired_quiet: usize,
        refused: usize,
    }

    #[test]
    #[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
    fn random_record_specs_give_what_the_model_gives() {
        let cases = std::env::var("SPEC_CASES").ok().and_then(|n| n.parse().ok()).unwrap_or(48);
        let used = RefCell::new(Used::default());
        let frames = varied(400);
        let result = runner(cases).run(&(record_spec(), ring_spec(), any::<bool>()), |(record, ring, routed)| {
            let r = spec(&record);
            let Ok(other) = Spec::parse(&ring, "ring") else { return Err(TestCaseError::reject("the ring does not parse")) };
            if compile(&[&r, &other]).is_err() {
                used.borrow_mut().too_big += 1;
                return Ok(());
            }
            let mode = if routed { Mode::Routed } else { Mode::Bridge };
            let pause = |i: usize| if i % 50 == 49 { Duration::from_micros(200) } else { Duration::ZERO };
            let out = same_as_model_timed(&format!("record {record}\nring {ring}\n"), &[&r, &other], &frames, mode, Clock::Paused(&pause));
            let (o, mut u) = (&out[0], used.borrow_mut());
            u.run += 1;
            u.sent += usize::from(!o.records.is_empty());
            u.reset += usize::from(o.seen.reset > 0);
            u.removed += usize::from(o.seen.removed > 0);
            u.expired += usize::from(o.seen.expired > 0);
            u.expired_reset += usize::from(o.seen.expired_reset > 0);
            u.expired_quiet += usize::from(o.seen.expired_quiet > 0);
            u.refused += usize::from(o.seen.refused > 0);
            Ok(())
        });
        if let Err(e) = result {
            panic!("{e}");
        }
        let u = used.into_inner();
        eprintln!("RANDOM {u:?}");
        let least = |n: usize, percent: usize| n * 100 >= u.run * percent;
        assert!(u.too_big * 10 <= cases as usize, "most specs compile: {u:?}");
        assert!(least(u.sent, 60) && least(u.reset, 20) && least(u.removed, 5) && least(u.expired, 25), "the specs do little: {u:?}");
        assert!(least(u.expired_reset, 5) && least(u.expired_quiet, 5) && least(u.refused, 5), "the specs do little: {u:?}");
    }

    #[test]
    fn the_record_generator_makes_specs_that_parse() {
        let mut runner = runner(1);
        for _ in 0..300 {
            spec(&record_spec().new_tree(&mut runner).unwrap().current());
        }
    }
}

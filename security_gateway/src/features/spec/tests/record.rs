use std::time::Instant;

use super::*;
use crate::features::{
    plan::Plan,
    record::Value,
    spec::model::{LIVE, RESET},
};

const LADDER: &str = example!("ladder");
const WINDOW: &str = example!("window");
const FLOWEND: &str = example!("flowend");

const NEVER: &str = r#"[{"name": "never", "when": 0, "then": "keep"}]"#;
const EACH: &str = r#"[{"name": "each", "when": 1, "then": "keep"}]"#;
const PKTS: &str = r#"{"name": "n", "add": 1}"#;

/// One record for all packets, with these value fields and whatever else.
fn rec(value: &str, end: &str, rest: &str) -> String {
    format!(r#"{{"record": {{}}, "value": [{value}], "end": {end}{rest}}}"#)
}

/// One record per source address.
fn by_src(value: &str, end: &str, rest: &str) -> String {
    format!(r#"{{"record": {{"key": ["ip.src"]}}, "value": [{value}], "end": {end}{rest}}}"#)
}

/// A TCP packet from A whose source port is the value under test.
fn port(sport: u16, time: u64) -> (Vec<u8>, u64) {
    flagged(sport, ACK, time)
}

fn flagged(sport: u16, flags: u8, time: u64) -> (Vec<u8>, u64) {
    (tcp(A, sport, B, 80, flags), time)
}

fn udp(sport: u16, time: u64) -> (Vec<u8>, u64) {
    (frame(A, sport, B, 53, 17, 0), time)
}

fn arp(time: u64) -> (Vec<u8>, u64) {
    let mut b = vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, 0x08, 0x06];
    b.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2]);
    (b, time)
}

fn after(text: &str, frames: &[(Vec<u8>, u64)]) -> (Spec, Output) {
    let s = spec(text);
    let out = run(&s, &packets(frames));
    (s, out)
}

fn col(s: &Spec, out: &Output, name: &str) -> Vec<u64> {
    out.records.iter().map(|r| int(s, r, name)).collect()
}

/// The status and a field of the only open record.
fn open(s: &Spec, out: &Output, name: &str) -> (u32, u64) {
    assert_eq!(out.open.len(), 1);
    let o = out.open.values().next().unwrap();
    (o.status, int(s, &o.record, name))
}

mod parse {
    use super::*;

    #[test]
    fn a_record_gets_its_defaults_and_lists_them() {
        let s = spec(
            r#"{"record": {"key": "flow"}, "value": [{"name": "src", "first": "ip.src"}, {"name": "big", "max": "ip.total_len"},
              {"name": "small", "min": "ip.ttl"}, {"name": "at", "last": "time.ns"}, {"name": "n", "add": 1}],
              "end": [{"name": "fin", "when": 1, "then": "remove"}], "expire": 5}"#,
        );
        let r = s.record().unwrap();
        assert_eq!((&r.key, r.entries, r.ring_size), (&StateKey::Flow, 65536, 4 << 20));
        assert_eq!(r.fields.iter().map(|f| f.how).collect::<Vec<_>>(), [How::First, How::Max, How::Min, How::Last, How::Add]);
        assert!(r.fields.iter().all(|f| !f.carry && f.when.is_none()));
        assert_eq!((r.when.clone(), r.expire.clone(), s.arp), (None, Some(Expr::Int(5)), false));
        assert_eq!((r.ends[0].before, r.ends[0].send, r.ends[0].then), (false, true, Then::Remove));
        let fields: Vec<(&str, Scalar)> = s.definition.value.fields.iter().map(|f| (f.name.as_str(), f.scalar)).collect();
        let wanted = [
            ("src", Scalar::Ipv4),
            ("big", Scalar::U16),
            ("small", Scalar::U16),
            ("at", Scalar::U64),
            ("n", Scalar::U64),
            ("reason", Scalar::U8),
            ("drops", Scalar::U64),
            ("expire_at", Scalar::U64),
        ];
        assert_eq!(fields, wanted);
        assert_eq!((r.reason, r.drops, r.expire_at), (5, 6, Some(7)));
        assert_eq!(s.definition.expire, Some(7));
        assert_eq!(s.definition.value.fields.iter().map(|f| f.unset).collect::<Vec<_>>(), [None, None, Some(65535), None, None, None, None, None]);
        for line in [
            "map TEST (default)",
            "record entries 65536 (default)",
            "record ring_size 4194304 (default)",
            "value src: type ipv4 (from ip.src)",
            "value big: type u16 (from ip.total_len)",
            "value n: type u64 (default)",
        ] {
            assert!(s.filled.iter().any(|l| l == line), "{line:?} in {:?}", s.filled);
        }
        for added in ["reason", "drops", "expire_at"] {
            let start = format!("value {added}: ");
            assert!(s.filled.iter().any(|l| l.starts_with(&start) && l.ends_with("(added)")), "{added} in {:?}", s.filled);
        }
    }

    #[test]
    fn one_record_for_all_packets_has_one_entry_and_no_expire_field_without_expire() {
        let s = spec(&rec(PKTS, NEVER, ""));
        let r = s.record().unwrap();
        assert_eq!((&r.key, r.entries, r.expire_at), (&StateKey::Global, 1, None));
        assert!(s.definition.value.fields.iter().all(|f| f.name != "expire_at"));
        assert_eq!(s.definition.expire, None);
        assert!(!s.filled.iter().any(|l| l.contains("entries")), "{:?}", s.filled);
    }

    #[test]
    fn the_unset_value_of_min_is_the_largest_the_field_holds() {
        for (t, unset) in [("u8", 0xff), ("u16", 0xffff), ("u32", 0xffff_ffff), ("u64", u64::MAX)] {
            let value = format!(r#"{{"name": "n", "type": "{t}", "min": 1}}, {{"name": "m", "type": "{t}", "max": 1}}"#);
            let s = spec(&rec(&value, NEVER, ""));
            assert_eq!((field(&s, "n").unset, field(&s, "m").unset), (Some(unset), None), "{t}");
        }
    }

    #[test]
    fn reason_name_gives_every_rule_its_name() {
        let s = spec(&rec(PKTS, r#"[{"name": "a", "when": 0, "then": "reset"}, {"name": "b", "before": true, "when": 0, "then": "reset"}]"#, ""));
        let d = s.definition.derived.iter().find(|d| d.name == "reason_name").unwrap();
        let definition::Op::Enum { values, .. } = &d.op else { panic!("reason_name is an enum: {:?}", d.op) };
        let names: Vec<&str> = (0..3).map(|i| values.iter().find(|(v, _)| **v == i).map(|(_, l)| l.as_str()).unwrap()).collect();
        assert_eq!(names, ["expired", "a", "b"]);
    }

    #[test]
    fn every_way_to_write_a_record_parses() {
        let ends = |e: &str| rec(PKTS, &format!("[{e}]"), "");
        let expiring = |record: &str, rest: &str| format!(r#"{{"record": {{{record}}}, "value": [{PKTS}]{rest}}}"#);
        for ok in [
            ends(r#"{"name": "x", "when": 1, "then": "keep"}"#),
            ends(r#"{"name": "x", "when": 1, "then": "reset"}"#),
            ends(r#"{"name": "x", "when": 1, "then": "reset", "send": false}"#),
            ends(r#"{"name": "x", "when": 1, "then": "reset", "before": true}"#),
            ends(r#"{"name": "x", "when": 1, "then": "keep", "before": false}"#),
            by_src(PKTS, r#"[{"name": "x", "when": 1, "then": "remove"}]"#, ""),
            expiring(r#""key": "flow", "entries": 1, "ring_size": 4096"#, r#", "expire": "time.ns""#),
            expiring(
                r#""key": ["ip.src", "l4.dst_port", {"op": "div", "args": ["time.ns", 9]}], "entries": 16777216, "ring_size": 1073741824"#,
                r#", "expire": 0"#,
            ),
            expiring("", r#", "expire": 0, "frames": ["ipv4"]"#),
            expiring("", r#", "expire": 0, "frames": ["arp", "ipv4"]"#),
            rec(r#"{"name": "d", "type": "ipv4", "last": "ip.dst", "carry": true, "when": "tcp.flags"}"#, NEVER, ""),
            rec(r#"{"name": "x", "type": "u8", "min": "l4.src_port", "endian": "little"}"#, NEVER, r#", "when": "l4.present""#),
        ] {
            if let Err(e) = Spec::parse(&ok, "ok") {
                panic!("{e}: {ok}");
            }
        }
        for (i, t) in ["u8", "u16", "u32", "u64"].into_iter().enumerate() {
            for how in ["add", "min", "max", "first", "last"] {
                let s = spec(&rec(&format!(r#"{{"name": "x", "type": "{t}", "{how}": 1}}"#), NEVER, ""));
                assert_eq!(field(&s, "x").size(), 1 << i, "{t} {how}");
            }
        }
    }

    #[test]
    fn names_resolve_to_states_lets_and_fields() {
        let s = spec(&rec(
            r#"{"name": "a", "add": "x"}, {"name": "b", "type": "u8", "last": "a"}"#,
            r#"[{"name": "e", "when": {"op": "all", "args": ["b", "y", "s"]}, "then": "keep"}]"#,
            r#", "state": [{"name": "s", "kind": "count"}],
               "let": [{"name": "x", "value": "s"}, {"name": "y", "value": {"op": "add", "args": ["x", "b"]}}]"#,
        ));
        let r = s.record().unwrap();
        assert_eq!(r.lets, [("x".into(), Expr::State(0)), ("y".into(), Expr::Op(Op::Add, vec![Expr::Let(0), Expr::Field(1)]))]);
        assert_eq!((&r.fields[0].value, &r.fields[1].value), (&Expr::Let(0), &Expr::Field(0)));
        assert_eq!(r.ends[0].when, Expr::Op(Op::All, vec![Expr::Field(1), Expr::Let(1), Expr::State(0)]));
    }

    #[test]
    fn frames_works_in_every_mode() {
        for text in [
            r#"{"ring": {}, "frames": ["ipv4", "arp"], "value": [{"name": "a", "from": "eth.arp"}]}"#,
            r#"{"table": {}, "frames": ["ipv4", "arp"], "key": [{"name": "k", "from": "eth.arp"}], "value": [{"name": "n", "add": 1}]}"#,
            &rec(PKTS, NEVER, r#", "frames": ["ipv4", "arp"]"#),
        ] {
            assert!(spec(text).arp, "{text}");
        }
        assert!(!spec(r#"{"ring": {}, "frames": ["ipv4"], "value": [{"name": "a", "from": "eth.arp"}]}"#).arp);
        for frames in ["[]", r#"["arp"]"#] {
            rejects(&rec(PKTS, NEVER, &format!(r#", "frames": {frames}"#)), "frames: ipv4 is always in the list");
        }
        rejects(&rec(PKTS, NEVER, r#", "frames": ["ipv6"]"#), "unknown variant `ipv6`");
    }

    #[test]
    fn exactly_one_mode() {
        for modes in ["", r#""ring": {}, "record": {}, "#, r#""table": {}, "record": {}, "#, r#""ring": {}, "table": {}, "record": {}, "#] {
            rejects(&format!(r#"{{{modes}"value": []}}"#), r#"a spec has exactly one of "ring", "table", "record" and "connection""#);
        }
    }

    #[test]
    fn what_only_a_record_has_is_refused_in_the_other_modes() {
        let ring = |v: &str, rest: &str| format!(r#"{{"ring": {{}}, "value": [{{"name": "a", "from": "ip.proto"{v}}}]{rest}}}"#);
        let table = |v: &str, rest: &str| {
            format!(r#"{{"table": {{}}, "key": [{{"name": "k", "from": "ip.src"}}], "value": [{{"name": "a", "add": 1{v}}}]{rest}}}"#)
        };
        for (rest, at) in [
            (r#", "let": [{"name": "x", "value": 1}]"#, "let"),
            (r#", "end": [{"name": "x", "when": 1, "then": "keep"}]"#, "end"),
            (r#", "expire": 1"#, "expire"),
            (r#", "expire_send": 1"#, "expire_send"),
        ] {
            let wanted = format!("{at}: is only in a \"record\" spec");
            rejects(&ring("", rest), &wanted);
            rejects(&table("", rest), &wanted);
        }
        for v in [r#""min": 1"#, r#""max": 1"#, r#""first": 1"#, r#""last": 1"#, r#""when": 1"#, r#""carry": false"#] {
            let wanted = "value a: min, max, first, last, when and carry are only in a \"record\" spec";
            rejects(&ring(&format!(", {v}"), ""), wanted);
            rejects(&table(&format!(", {v}"), ""), wanted);
        }
    }

    #[test]
    fn bad_records_are_rejected_with_where_and_why() {
        let record = |r: &str| format!(r#"{{"record": {{{r}}}, "value": [{PKTS}], "expire": 0}}"#);
        let top = "a record has no top-level key, group or overflow";
        rejects(&rec(PKTS, NEVER, r#", "key": [{"name": "k", "from": "ip.src"}]"#), top);
        rejects(&rec(PKTS, NEVER, r#", "group": {"name": "g", "value": "v", "by": []}"#), top);
        rejects(&rec(PKTS, NEVER, r#", "overflow": {"key": {}, "count": "n"}"#), top);
        rejects(&record(r#""entries": 4"#), "one record for all packets has no entries");
        for n in ["0", "16777217"] {
            rejects(&record(&format!(r#""key": "flow", "entries": {n}"#)), "entries is 1 to 16777216 (2^24)");
        }
        for n in ["0", "2048", "5000", "2147483648"] {
            rejects(&record(&format!(r#""ring_size": {n}"#)), "ring_size is a power of two from 4096 to 1073741824 (2^30)");
        }
        for key in [r#""ip.src""#, "[]", "3"] {
            rejects(&record(&format!(r#""key": {key}"#)), "key is \"flow\" or a list of values");
        }
        rejects(&record(r#""key": ["bytes.ip"]"#), "bytes.ip is only a ring field's whole value");
        rejects(&record(r#""key": ["n"]"#), r#"record key: unknown name "n""#);
        rejects(&record(r#""size": 4096"#), "unknown field `size`");
        rejects(r#"{"record": {}, "value": [], "expire": 1}"#, "needs \"value\"");
        rejects(&format!(r#"{{"record": {{}}, "value": [{PKTS}]}}"#), "needs \"end\" or \"expire\"");
        let many = |n: usize| {
            let e: Vec<String> = (0..n).map(|i| format!(r#"{{"name": "e{i}", "when": 0, "then": "keep"}}"#)).collect();
            rec(PKTS, &format!("[{}]", e.join(", ")), "")
        };
        rejects(&many(255), "at most 254 rules");
        assert_eq!(spec(&many(254)).record().unwrap().ends.len(), 254);
    }

    #[test]
    fn bad_record_fields_are_rejected_with_where_and_why() {
        let one = "value x: a record's field takes exactly one of \"add\", \"min\", \"max\", \"first\" and \"last\"";
        for v in ["", r#", "add": 1, "max": 1"#, r#", "from": 1"#, r#", "add": 1, "from": 1"#, r#", "add": 1, "merge": "sum""#] {
            rejects(&rec(&format!(r#"{{"name": "x"{v}}}"#), NEVER, ""), one);
        }
        for v in [
            r#""type": "i32", "add": 1"#,
            r#""type": "i64", "last": 1"#,
            r#""type": "u32", "len": 2, "add": 1"#,
            r#""type": "u16", "endian": "big", "last": "l4.src_port""#,
            r#""type": "ipv4", "add": 1"#,
            r#""type": "ipv4", "min": "ip.src""#,
            r#""type": "ipv4", "max": "ip.src""#,
            r#""type": "ipv6", "first": "ip.src""#,
            r#""first": "bytes.ip""#,
        ] {
            rejects(
                &rec(&format!(r#"{{"name": "x", {v}}}"#), NEVER, ""),
                "a record's field is a little-endian u8, u16, u32 or u64 (or ipv4 with first or last)",
            );
        }
        for name in ["reason", "drops", "expire_at"] {
            rejects(&rec(&format!(r#"{{"name": "{name}", "add": 1}}"#), NEVER, ""), "wnc-gw adds a field of this name to every record");
        }
        for how in ["min", "max", "first", "last"] {
            rejects(&rec(&format!(r#"{{"name": "x", "{how}": 1}}"#), NEVER, ""), "value x: needs \"type\"");
        }
        for how in ["add", "min", "max"] {
            rejects(&rec(&format!(r#"{{"name": "x", "type": "u32", "{how}": "ip.src"}}"#), NEVER, ""), "value x: an address has no order and no sum");
        }
        rejects(&rec(r#"{"name": "x", "first": "ip.nope"}"#, NEVER, ""), r#"unknown packet field "ip.nope""#);
        rejects(&rec(r#"{"name": "x", "add": "nope"}"#, NEVER, ""), r#"value x: unknown name "nope""#);
        rejects(&rec(r#"{"name": "x", "add": "ring.seq"}"#, NEVER, ""), "ring.seq is only in a ring");
        rejects(&rec(r#"{"name": "x", "type": "ipv4", "first": 1}"#, NEVER, ""), "cannot hold a value of kind Int");
        rejects(&rec(r#"{"name": "x", "type": "u16", "first": "ip.src"}"#, NEVER, ""), "cannot hold a value of kind Addr");
        rejects(&rec(r#"{"name": "x", "add": 1, "when": "ip.src"}"#, NEVER, ""), "value x: a condition is an integer");
        rejects(&rec(r#"{"name": "x", "add": 1, "when": {"op": "present", "args": ["bytes.l4"]}}"#, NEVER, ""), "bytes.l4 is only a ring field's whole value");
        assert!(Spec::parse(&rec(&format!("{PKTS}, {PKTS}"), NEVER, ""), "t").is_err(), "two fields of one name");
    }

    #[test]
    fn bad_lets_rules_and_expire_are_rejected_with_where_and_why() {
        let lets = |l: &str| rec(PKTS, NEVER, &format!(r#", "let": [{l}], "state": [{{"name": "s", "kind": "count"}}]"#));
        rejects(&lets(r#"{"name": "Bad", "value": 1}"#), "let Bad: names are lowercase");
        for taken in ["n", "s"] {
            rejects(&lets(&format!(r#"{{"name": "{taken}", "value": 1}}"#)), &format!("{taken:?} is defined twice"));
        }
        rejects(&lets(r#"{"name": "x", "value": 1}, {"name": "x", "value": 2}"#), r#""x" is defined twice"#);
        rejects(&lets(r#"{"name": "x", "value": "y"}, {"name": "y", "value": 1}"#), r#"let x: unknown name "y""#);
        rejects(&lets(r#"{"name": "x", "value": "x"}"#), r#"let x: unknown name "x""#);
        rejects(&lets(r#"{"name": "x", "value": "ip.src"}"#), "let x: a condition is an integer");
        rejects(&lets(r#"{"name": "x"}"#), "missing field `value`");
        rejects(&rec(PKTS, NEVER, r#", "state": [{"name": "n", "kind": "count"}]"#), r#""n" is defined twice"#);
        rejects(&rec(PKTS, NEVER, r#", "state": [{"name": "s", "kind": "count", "when": "n"}]"#), r#"state s: unknown name "n""#);
        rejects(&rec(PKTS, NEVER, r#", "when": "n""#), r#"when: unknown name "n""#);

        let end = |e: &str| by_src(PKTS, &format!("[{e}]"), "");
        rejects(&end(r#"{"name": "expired", "when": 1, "then": "keep"}"#), r#""expired" is defined twice"#);
        rejects(&end(r#"{"name": "a", "when": 1, "then": "keep"}, {"name": "a", "when": 1, "then": "keep"}"#), r#""a" is defined twice"#);
        for then in ["keep", "remove"] {
            let e = format!(r#"{{"name": "a", "when": 1, "then": "{then}", "before": true}}"#);
            rejects(&end(&e), "end a: a rule with \"before\" starts the record again");
        }
        let with_let = |rules: &str| rec(PKTS, &format!("[{rules}]"), r#", "let": [{"name": "x", "value": "n"}]"#);
        let before = r#"{"name": "b", "when": {"op": "gt", "args": [1, "x"]}, "then": "reset", "before": true}"#;
        let later = r#"{"name": "a", "when": "x", "then": "reset"}"#;
        rejects(&with_let(before), r#"end b: unknown name "x""#);
        rejects(&with_let(&format!("{later}, {before}")), r#"end b: unknown name "x""#);
        let own = r#"{"name": "b", "when": "n", "then": "reset", "before": true}"#;
        let ok = spec(&with_let(&format!("{own}, {later}")));
        assert_eq!(ok.record().unwrap().ends[1].when, Expr::Let(0), "a rule after a \"before\" one still reads the lets");
        rejects(&end(r#"{"name": "a", "when": 1}"#), "missing field `then`");
        rejects(&end(r#"{"name": "a", "when": 1, "then": "stop"}"#), "unknown variant `stop`");
        rejects(&end(r#"{"name": "a", "then": "keep"}"#), "missing field `when`");
        rejects(&end(r#"{"name": "a", "when": "ip.src", "then": "keep"}"#), "end a: a condition is an integer");
        rejects(&end(r#"{"name": "a", "when": "reason", "then": "keep"}"#), r#"end a: unknown name "reason""#);
        rejects(&rec(PKTS, r#"[{"name": "a", "when": 1, "then": "remove"}]"#, ""), "one record for all packets is not removed: use \"reset\"");
        rejects(&rec(PKTS, NEVER, r#", "expire": 1, "expire_send": "ip.src""#), "expire_send: a condition is an integer");
        rejects(&rec(PKTS, NEVER, r#", "expire_send": 1"#), "is only with \"expire\"");
        rejects(&format!(r#"{{"record": {{}}, "value": [{PKTS}], "expire": 1, "expire_send": 0}}"#), "the record is never sent");
        rejects(&rec(PKTS, NEVER, r#", "expire": "ip.src""#), "expire: a condition is an integer");
        rejects(&rec(PKTS, NEVER, r#", "expire": "expire_at""#), r#"expire: unknown name "expire_at""#);
    }
}

/// Each step of a packet, with what it has to give worked out by hand.
mod steps {
    use super::*;

    #[test]
    fn a_new_records_fields_are_missing_and_start_at_their_first_values() {
        let value = r#"{"name": "add", "type": "u16", "add": "l4.src_port"}, {"name": "min", "type": "u16", "min": "l4.src_port"},
          {"name": "max", "type": "u16", "max": "l4.src_port"}, {"name": "first", "first": "l4.src_port"}, {"name": "last", "last": "l4.src_port"},
          {"name": "known", "type": "u8", "last": {"op": "present", "args": ["add"]}}"#;
        let (s, out) = after(&rec(value, EACH, ""), &[port(500, 1), port(300, 2), port(700, 3), port(600, 4)]);
        assert_eq!(col(&s, &out, "add"), [500, 800, 1500, 2100]);
        assert_eq!(col(&s, &out, "min"), [500, 300, 300, 300]);
        assert_eq!(col(&s, &out, "max"), [500, 500, 700, 700]);
        assert_eq!(col(&s, &out, "first"), [500, 500, 500, 500]);
        assert_eq!(col(&s, &out, "last"), [500, 300, 700, 600]);
        assert_eq!(col(&s, &out, "known"), [0, 1, 1, 1]);
    }

    #[test]
    fn values_use_the_fields_as_they_were_before_the_packet_whatever_their_order() {
        let earlier = r#"{"name": "prev", "type": "u16", "last": "last"}"#;
        let later = r#"{"name": "last", "last": "l4.src_port"}"#;
        let gated = r#"{"name": "gated", "type": "u16", "add": 1, "when": {"op": "eq", "args": ["last", 300]}}"#;
        for value in [format!("{earlier}, {later}, {gated}"), format!("{gated}, {later}, {earlier}"), format!("{later}, {gated}, {earlier}")] {
            let (s, out) = after(&rec(&value, EACH, ""), &[port(500, 1), port(300, 2), port(700, 3)]);
            assert_eq!(col(&s, &out, "prev"), [0, 500, 300], "{value}: missing for the first packet, so prev stays 0");
            assert_eq!(col(&s, &out, "gated"), [0, 0, 1], "{value}: \"when\" reads the value before the packet too");
        }
    }

    #[test]
    fn a_let_reads_states_earlier_lets_and_fields_before_the_packet_and_keeps_its_value_for_the_rules() {
        let (s, out) = after(
            &rec(
                r#"{"name": "n", "add": 1}, {"name": "x", "type": "u8", "last": "c"}"#,
                r#"[{"name": "both", "when": {"op": "all", "args": [{"op": "eq", "args": ["a", 2]}, {"op": "eq", "args": ["n", 3]}]}, "then": "keep"}]"#,
                r#", "state": [{"name": "seq", "kind": "count"}],
                   "let": [{"name": "a", "value": {"op": "default", "args": ["n", 0]}}, {"name": "b", "value": {"op": "add", "args": ["a", 10]}},
                           {"name": "c", "value": {"op": "add", "args": ["b", "seq"]}}]"#,
            ),
            &[port(1, 1), port(1, 2), port(1, 3), port(1, 4)],
        );
        assert_eq!(col(&s, &out, "n"), [3], "the rule sees n after the packet (3) and the let from before it (2)");
        assert_eq!(col(&s, &out, "x"), [2 + 10 + 2], "the third packet: n 2, seq 2");
    }

    #[test]
    fn a_missing_value_or_condition_leaves_the_field_alone_and_the_others_go_on() {
        let value = r#"{"name": "win", "type": "u32", "add": {"op": "add", "args": ["tcp.window", 1]}},
          {"name": "cond", "add": 1, "when": {"op": "ge", "args": ["tcp.window", 0]}}, {"name": "zero", "add": 1, "when": {"op": "eq", "args": ["l4.dst_port", 53]}},
          {"name": "dflt", "add": {"op": "default", "args": ["tcp.window", 7]}}, {"name": "n", "add": 1}"#;
        let (s, out) = after(&rec(value, EACH, ""), &[port(1, 1), udp(2, 2), port(3, 3)]);
        assert_eq!(col(&s, &out, "win"), [1, 1, 2]);
        assert_eq!(col(&s, &out, "cond"), [1, 1, 2]);
        assert_eq!(col(&s, &out, "zero"), [0, 1, 1]);
        assert_eq!(col(&s, &out, "dflt"), [0, 7, 7]);
        assert_eq!(col(&s, &out, "n"), [1, 2, 3]);
    }

    #[test]
    fn first_is_written_by_the_records_first_packet_or_never() {
        let value = format!(r#"{{"name": "syn_port", "first": "l4.src_port", "when": {{"op": "bit_and", "args": ["tcp.flags", 2]}}}}, {PKTS}"#);
        let end = r#"[{"name": "two", "when": {"op": "eq", "args": ["n", 2]}, "then": "reset"}]"#;
        let (s, out) = after(&rec(&value, end, ""), &[flagged(500, ACK, 1), flagged(600, SYN, 2), flagged(700, SYN, 3), flagged(800, SYN, 4)]);
        assert_eq!(col(&s, &out, "syn_port"), [0, 700], "the first record's first packet has no SYN: it stays 0");
    }

    #[test]
    fn carried_fields_keep_their_values_over_a_reset_and_carried_first_is_written_once() {
        let (s, out) = after(
            &rec(
                r#"{"name": "n", "add": 1}, {"name": "total", "add": 1, "carry": true}, {"name": "first", "first": "l4.src_port", "carry": true},
                   {"name": "low", "type": "u16", "min": "l4.src_port", "carry": true}, {"name": "prev", "type": "u16", "last": "l4.src_port", "carry": true},
                   {"name": "from_prev", "type": "u16", "first": "prev"}, {"name": "from_n", "type": "u16", "first": {"op": "default", "args": ["n", 99]}}"#,
                r#"[{"name": "two", "when": {"op": "eq", "args": ["n", 2]}, "then": "reset"}]"#,
                "",
            ),
            &[port(500, 1), port(300, 2), port(700, 3), port(800, 4), port(900, 5), port(901, 6)],
        );
        assert_eq!(col(&s, &out, "n"), [2, 2, 2]);
        assert_eq!(col(&s, &out, "total"), [2, 4, 6]);
        assert_eq!(col(&s, &out, "first"), [500, 500, 500]);
        assert_eq!(col(&s, &out, "low"), [300, 300, 300]);
        assert_eq!(col(&s, &out, "from_prev"), [0, 300, 800], "after a reset a carried field can be read");
        assert_eq!(col(&s, &out, "from_n"), [99, 99, 99], "the others are missing");
        assert_eq!(open(&s, &out, "total"), (RESET, 6));
    }

    #[test]
    fn a_carried_first_whose_first_packet_did_not_pass_stays_unset_after_a_reset() {
        let value = format!(r#"{{"name": "syn_port", "first": "l4.src_port", "when": {{"op": "bit_and", "args": ["tcp.flags", 2]}}, "carry": true}}, {PKTS}"#);
        let (s, out) = after(&rec(&value, r#"[{"name": "one", "when": 1, "then": "reset"}]"#, ""), &[flagged(500, ACK, 1), flagged(600, SYN, 2)]);
        assert_eq!(col(&s, &out, "syn_port"), [0, 0], "written only when the record is new, not when it was reset");
    }

    #[test]
    fn add_wraps_and_every_value_is_cut_to_the_fields_width_first() {
        let plus = |v: u64| format!(r#"{{"op": "add", "args": ["l4.src_port", {v}]}}"#);
        let value = [
            r#"{"name": "add", "type": "u8", "add": 200}"#.to_string(),
            r#"{"name": "max", "type": "u8", "max": "l4.src_port"}"#.to_string(),
            r#"{"name": "min", "type": "u8", "min": "l4.src_port"}"#.to_string(),
            format!(r#"{{"name": "last", "type": "u16", "last": {}}}"#, plus(65536)),
            format!(r#"{{"name": "add64", "add": {}}}"#, plus(u64::MAX)),
            format!(r#"{{"name": "max32", "type": "u32", "max": {}}}"#, plus(1 << 32)),
        ];
        let (s, out) = after(&rec(&value.join(", "), EACH, ""), &[port(0x105, 1), port(0x203, 2), port(0x1ff, 3)]);
        assert_eq!(col(&s, &out, "add"), [200, 144, 88], "200, 400 - 256, 344 - 256");
        assert_eq!(col(&s, &out, "max"), [5, 5, 255], "the low byte is compared, not the whole value");
        assert_eq!(col(&s, &out, "min"), [5, 3, 3]);
        assert_eq!(col(&s, &out, "last"), [0x105, 0x203, 0x1ff]);
        assert_eq!(col(&s, &out, "add64"), [0x104, 0x306, 0x504]);
        assert_eq!(col(&s, &out, "max32"), [0x105, 0x203, 0x203]);
    }

    #[test]
    fn an_unset_min_is_read_as_the_largest_value() {
        let (s, out) = after(
            &rec(
                r#"{"name": "low", "type": "u16", "min": "l4.src_port", "when": 0}, {"name": "copy", "type": "u32", "last": "low"}"#,
                r#"[{"name": "unset", "when": {"op": "eq", "args": ["low", 65535]}, "then": "keep"}]"#,
                "",
            ),
            &[port(1, 1), port(2, 2)],
        );
        assert_eq!(col(&s, &out, "copy"), [0, 65535], "missing for the first packet; live for the second, so low has a value");
    }

    #[test]
    fn a_min_of_the_largest_ttl_or_window_is_not_null() {
        let s = spec(&rec(r#"{"name": "ttl", "min": 255, "type": "u16"}, {"name": "low", "min": "ip.ttl"}, {"name": "win", "min": "tcp.window"}"#, r#"[{"name": "each", "when": 1, "then": "reset"}]"#, ""));
        let types: Vec<Scalar> = s.definition.value.fields.iter().take(3).map(|f| f.scalar).collect();
        assert_eq!(types, [Scalar::U16, Scalar::U16, Scalar::U32]);
        assert_eq!(s.definition.value.fields[2].unset, Some(u64::from(u32::MAX)), "65535 is a value");
    }

    #[test]
    fn a_min_no_packet_set_is_null_in_the_output() {
        let s = spec(&rec(
            r#"{"name": "low", "type": "u32", "min": "l4.src_port", "when": {"op": "eq", "args": ["ip.proto", 17]}},
               {"name": "top", "type": "u32", "max": 0}, {"name": "low8", "min": "ip.ttl"}"#,
            r#"[{"name": "each", "when": 1, "then": "reset"}]"#,
            "",
        ));
        let out = run(&s, &packets(&[port(1, 1), udp(77, 2)]));
        let mut plan = Plan::new(&s.definition, "r", false, false);
        assert_eq!(plan.round(&out.records[..], Instant::now()), 0, "every record has the definition's size");
        assert_eq!(&plan.row(0)[..3], [Value::Null, Value::Unsigned(0), Value::Unsigned(64)]);
        assert_eq!(&plan.row(1)[..3], [Value::Unsigned(77), Value::Unsigned(0), Value::Unsigned(64)]);
        let mut json = Vec::new();
        plan.json(&mut json, 0);
        let text = String::from_utf8(json).unwrap();
        let line: Json = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        let line = line.to_string();
        assert!(line.contains(r#""low":null"#) && line.contains(r#""reason_name":"each""#), "{line}");
    }

    #[test]
    fn a_before_rule_sends_the_record_without_the_packet_which_starts_the_next() {
        let (s, out) = after(
            &rec(
                r#"{"name": "n", "add": 1}, {"name": "first", "first": "l4.src_port"}, {"name": "last", "last": "l4.src_port"}, {"name": "all", "add": 1, "carry": true}"#,
                r#"[{"name": "never", "when": 0, "then": "keep"}, {"name": "three", "before": true, "when": {"op": "eq", "args": ["n", 3]}, "then": "reset"}]"#,
                "",
            ),
            &[port(1, 1), port(2, 2), port(3, 3), port(4, 4), port(5, 5)],
        );
        assert_eq!(col(&s, &out, "n"), [3], "the fourth packet finds 3 packets");
        assert_eq!((col(&s, &out, "first"), col(&s, &out, "last")), (vec![1], vec![3]));
        assert_eq!(col(&s, &out, "reason"), [2], "numbered in the whole list, from 1");
        assert_eq!(col(&s, &out, "all"), [3]);
        assert_eq!((open(&s, &out, "n"), open(&s, &out, "first"), open(&s, &out, "all")), ((LIVE, 2), (LIVE, 4), (LIVE, 5)));
    }

    #[test]
    fn a_before_rule_is_not_checked_on_a_new_or_reset_record() {
        let end = r#"[{"name": "always", "before": true, "when": 1, "then": "reset"}, {"name": "two", "when": {"op": "eq", "args": ["l4.src_port", 2]}, "then": "reset"}]"#;
        let (s, out) = after(&rec(PKTS, end, ""), &[port(1, 1), port(2, 2), port(3, 3), port(4, 4)]);
        // 1: new, nothing sent. 2: sent before (n 1), then after (n 1), reset. 3: reset, so not
        // checked before. 4: sent before (n 1).
        assert_eq!(col(&s, &out, "reason"), [1, 2, 1]);
        assert_eq!(col(&s, &out, "n"), [1, 1, 1]);
    }

    #[test]
    fn the_first_rule_that_holds_is_the_only_one_before_and_again_after() {
        let when = |p: u16| format!(r#"{{"op": "ge", "args": ["l4.src_port", {p}]}}"#);
        let missing = r#"{"op": "div", "args": [1, 0]}"#;
        let rules = format!(
            r#"[{{"name": "a1", "when": {missing}, "then": "reset"}}, {{"name": "b2", "before": true, "when": {missing}, "then": "reset"}},
                {{"name": "b3", "before": true, "when": {}, "then": "reset", "send": false}}, {{"name": "a4", "when": {}, "then": "reset", "send": false}},
                {{"name": "b5", "before": true, "when": {}, "then": "reset"}}, {{"name": "a6", "when": {}, "then": "keep"}}]"#,
            when(400),
            when(300),
            when(200),
            when(100)
        );
        let frames = [port(50, 1), port(100, 2), port(200, 3), port(300, 4), port(100, 5), port(400, 6), port(100, 7)];
        let (s, out) = after(&rec(PKTS, &rules, ""), &frames);
        // 50: nothing. 100: a6 (n 2). 200: b5 sends n 2, then a6 n 1. 300: b5 sends n 1, then a4
        // resets silently. 100: a6 (n 1). 400: b3 resets silently, a4 too. 100: a6 (n 1).
        assert_eq!(col(&s, &out, "reason"), [6, 5, 6, 5, 6, 6]);
        assert_eq!(col(&s, &out, "n"), [2, 2, 1, 1, 1, 1]);
    }

    #[test]
    fn keep_goes_on_reset_starts_again_and_remove_deletes() {
        let end = |then: &str| format!(r#"[{{"name": "even", "when": {{"op": "eq", "args": [{{"op": "bit_and", "args": ["n", 1]}}, 0]}}, "then": "{then}"}}]"#);
        let value = r#"{"name": "n", "add": 1}, {"name": "all", "add": 1, "carry": true}"#;
        let frames = [port(1, 1), port(2, 2), port(3, 3), port(4, 4)];
        for (then, n, all, left) in
            [("keep", [2, 4], [2, 4], Some(LIVE)), ("reset", [2, 2], [2, 4], Some(RESET)), ("remove", [2, 2], [2, 2], None)]
        {
            let (s, out) = after(&by_src(value, &end(then), ""), &frames);
            assert_eq!((col(&s, &out, "n"), col(&s, &out, "all")), (n.to_vec(), all.to_vec()), "{then}");
            assert_eq!(out.open.values().next().map(|o| o.status), left, "{then}");
        }
    }

    #[test]
    fn a_rule_that_does_not_send_still_resets_or_removes() {
        for then in ["reset", "remove"] {
            let end = format!(r#"[{{"name": "quiet", "when": {{"op": "eq", "args": ["n", 2]}}, "then": "{then}", "send": false}}]"#);
            let (s, out) = after(&by_src(PKTS, &end, ""), &[port(1, 1), port(2, 2), port(3, 3)]);
            assert!(out.records.is_empty());
            assert_eq!(open(&s, &out, "n"), (LIVE, 1), "{then}");
        }
    }

    #[test]
    fn a_record_expires_at_expire_at_and_starts_new_without_its_carried_fields() {
        let value = r#"{"name": "n", "add": 1}, {"name": "all", "add": 1, "carry": true}, {"name": "last", "last": "time.ns"},
          {"name": "known", "type": "u8", "last": {"op": "present", "args": ["all"]}}"#;
        let text = rec(value, NEVER, r#", "expire": {"op": "add", "args": ["last", 10]}"#);
        let (s, out) = after(&text, &[port(1, 100), port(1, 109), port(1, 118), port(1, 128), port(1, 200)]);
        // expire_at follows the updated last: 110, 119, 128. 128 >= 128: it expires.
        assert_eq!(col(&s, &out, "n"), [3, 1]);
        assert_eq!(col(&s, &out, "last"), [118, 128]);
        assert_eq!(col(&s, &out, "expire_at"), [128, 138]);
        assert_eq!(col(&s, &out, "reason"), [0, 0]);
        assert_eq!(col(&s, &out, "all"), [3, 1], "carried fields do not outlive the record");
        assert_eq!(col(&s, &out, "known"), [1, 0]);
        assert_eq!((open(&s, &out, "all"), open(&s, &out, "expire_at")), ((LIVE, 1), (LIVE, 210)));
    }

    #[test]
    fn expire_missing_or_0_is_never() {
        for expire in ["0", r#"{"op": "div", "args": [1, 0]}"#, r#"{"op": "sub", "args": ["n", "n"]}"#] {
            let (s, out) = after(&rec(PKTS, NEVER, &format!(r#", "expire": {expire}"#)), &[port(1, 1), port(1, u64::MAX)]);
            assert!(out.records.is_empty(), "{expire}");
            assert_eq!((open(&s, &out, "n"), open(&s, &out, "expire_at")), ((LIVE, 2), (LIVE, 0)), "{expire}");
        }
    }

    #[test]
    fn expire_can_be_taken_back_by_a_later_packet() {
        let expire = r#", "expire": {"case": [[{"op": "eq", "args": ["l4.src_port", 1]}, 50]], "else": 0}"#;
        let (s, out) = after(&rec(PKTS, NEVER, expire), &[port(1, 10), port(2, 20), port(1, 60), port(3, 70)]);
        // 10: 50. 20: 0. 60: not expired, 50 again. 70: expired (n 3).
        assert_eq!(col(&s, &out, "n"), [3]);
        assert_eq!(open(&s, &out, "n"), (LIVE, 1));
    }

    #[test]
    fn a_packet_sends_at_most_one_record_before_and_one_after() {
        let end = r#"[{"name": "before", "before": true, "when": 1, "then": "reset"}, {"name": "after", "when": 1, "then": "keep"}]"#;
        let (s, out) = after(&rec(PKTS, end, r#", "expire": 100"#), &[port(1, 10), port(1, 20), port(1, 100)]);
        // 10: after. 20: before, after. 100: expired (so no before), after.
        assert_eq!(col(&s, &out, "reason"), [2, 1, 2, 0, 2]);
        assert_eq!(col(&s, &out, "n"), [1; 5]);
    }

    #[test]
    fn a_reset_record_expires_without_being_sent_and_loses_its_carried_fields() {
        let value = r#"{"name": "n", "add": 1}, {"name": "all", "add": 1, "carry": true}, {"name": "first", "first": "l4.src_port", "carry": true},
          {"name": "known", "type": "u8", "last": {"op": "present", "args": ["all"]}}"#;
        let text = rec(value, r#"[{"name": "each", "when": 1, "then": "reset"}]"#, r#", "expire": {"op": "add", "args": ["time.ns", 100]}"#);
        // 10 (expires at 110) and 50 (at 150) are resets; 150 finds it over: nothing is sent for
        // that, and all and first are missing. 160 finds the record 150 reset.
        let (s, out) = after(&text, &[port(1, 10), port(2, 50), port(3, 150), port(4, 160)]);
        assert_eq!(col(&s, &out, "reason"), [1, 1, 1, 1], "no reason 0");
        assert_eq!(col(&s, &out, "all"), [1, 2, 1, 2]);
        assert_eq!(col(&s, &out, "first"), [1, 1, 3, 3]);
        assert_eq!(col(&s, &out, "known"), [0, 1, 0, 1]);
        assert_eq!(col(&s, &out, "expire_at"), [110, 150, 250, 260]);
        assert_eq!((out.seen.expired, out.seen.expired_reset), (0, 1));
    }

    #[test]
    fn a_packet_that_does_not_pass_or_has_no_key_does_not_touch_the_record() {
        let text = r#"{"record": {"key": ["ip.src", {"op": "div", "args": [1, "l4.present"]}]}, "when": {"op": "ne", "args": ["l4.src_port", 9]},
          "value": [{"name": "n", "add": 1}], "expire": 50}"#;
        let (s, out) = after(text, &[port(1, 10), port(9, 60), (frame(A, 0, B, 0, 1, 0), 60)]);
        assert!(out.records.is_empty(), "neither expires it");
        assert_eq!(open(&s, &out, "n"), (LIVE, 1));
        let missing = r#"{"record": {}, "when": "tcp.window", "value": [{"name": "n", "add": 1}], "expire": 50}"#;
        assert!(after(missing, &[udp(1, 60)]).1.open.is_empty(), "a missing condition does not pass");
    }

    #[test]
    fn states_go_on_for_packets_the_record_does_not_take() {
        let rest = r#", "state": [{"name": "seq0", "kind": "count"}], "when": {"op": "ne", "args": ["l4.src_port", 9]}"#;
        let (s, out) = after(&rec(r#"{"name": "seq", "type": "u64", "last": "seq0"}"#, EACH, rest), &[port(1, 1), port(9, 2), port(1, 3)]);
        assert_eq!(col(&s, &out, "seq"), [0, 2]);
    }

    #[test]
    fn a_full_map_takes_no_new_record_until_one_is_removed() {
        let text = r#"{"record": {"key": ["l4.src_port"], "entries": 2}, "value": [{"name": "port", "first": "l4.src_port"}, {"name": "n", "add": 1}],
          "end": [{"name": "fin", "when": {"op": "bit_and", "args": ["tcp.flags", 1]}, "then": "remove"}]}"#;
        let (s, out) = after(text, &[port(1, 1), port(2, 2), port(3, 3), flagged(3, FIN, 4), port(2, 5), flagged(1, FIN, 6), port(3, 7), port(1, 8)]);
        assert_eq!((col(&s, &out, "port"), col(&s, &out, "n")), (vec![1], vec![2]), "3's FIN finds no record and makes none");
        let left: Vec<(u64, u64)> = out.open.values().map(|o| (int(&s, &o.record, "port"), int(&s, &o.record, "n"))).collect();
        assert_eq!(left, [(2, 2), (3, 1)]);
        assert_eq!(out.seen.refused, 3);
    }

    #[test]
    fn keys_are_8_zero_bytes_the_16_byte_flow_or_8_bytes_per_value() {
        let keys = |key: &str| -> Vec<Vec<u8>> {
            let text = format!(r#"{{"record": {{{key}}}, "value": [{PKTS}], "expire": 0}}"#);
            let (s, out) = after(&text, &[(tcp(A, 0x1234, B, 80, ACK), 1), (tcp(B, 80, A, 0x1234, ACK), 2)]);
            assert_eq!(out.open.values().map(|o| int(&s, &o.record, "n")).sum::<u64>(), 2);
            out.open.into_keys().collect()
        };
        assert_eq!(keys(""), [vec![0; 8]]);
        assert_eq!(keys(r#""key": "flow""#), [vec![10, 0, 0, 1, 10, 0, 0, 2, 0x12, 0x34, 0, 80, 6, 0, 0, 0]], "both directions are one record");
        assert_eq!(
            keys(r#""key": ["ip.src", "l4.src_port"]"#),
            [vec![10, 0, 0, 1, 0, 0, 0, 0, 0x34, 0x12, 0, 0, 0, 0, 0, 0], vec![10, 0, 0, 2, 0, 0, 0, 0, 80, 0, 0, 0, 0, 0, 0, 0]]
        );
    }

    #[test]
    fn an_address_field_is_set_by_first_and_last_and_is_0_until_then() {
        let value = r#"{"name": "a", "first": "ip.src"}, {"name": "b", "last": "ip.src"}, {"name": "never", "last": "ip.dst", "when": 0},
          {"name": "same", "type": "u8", "last": {"op": "eq", "args": ["a", "ip.src"]}}"#;
        let (s, out) = after(&rec(value, EACH, ""), &[(tcp(A, 1, B, 2, ACK), 1), (tcp(B, 2, A, 1, ACK), 2), (tcp(A, 1, B, 2, ACK), 3)]);
        let addr = |r: &[u8], name: &str| -> [u8; 4] { r[field(&s, name).offset..][..4].try_into().unwrap() };
        let got: Vec<_> = out.records.iter().map(|r| (addr(r, "a"), addr(r, "b"), addr(r, "never"))).collect();
        assert_eq!(got, [(A, A, [0; 4]), (A, B, [0; 4]), (A, A, [0; 4])]);
        assert_eq!(col(&s, &out, "same"), [0, 0, 1], "a is missing for the first packet");
    }

    #[test]
    fn reason_and_drops_are_only_in_what_is_sent() {
        let end = r#"[{"name": "a", "when": 0, "then": "keep"}, {"name": "each", "when": 1, "then": "keep"}]"#;
        let (s, out) = after(&rec(PKTS, end, ""), &[port(1, 1)]);
        assert_eq!((col(&s, &out, "reason"), col(&s, &out, "drops")), (vec![2], vec![0]));
        assert_eq!((open(&s, &out, "reason"), open(&s, &out, "drops")), ((LIVE, 0), (LIVE, 0)));
    }
}

mod sources {
    use super::*;

    const NONE: u64 = 99999;
    const ALL: &str = r#"{"ring": {}, "frames": ["ipv4", "arp"], "value": [
      {"name": "ttl", "from": "ip.ttl"}, {"name": "len", "from": "frame.len"}, {"name": "arp", "from": "eth.arp"},
      {"name": "proto", "from": "ip.proto"}, {"name": "src", "from": "ip.src"}, {"name": "at", "from": "time.ns"},
      {"name": "win", "type": "u32", "from": {"op": "default", "args": ["tcp.window", 99999]}},
      {"name": "payload", "type": "u32", "from": {"op": "default", "args": ["l4.payload_len", 99999]}},
      {"name": "hdr", "type": "u32", "from": {"op": "default", "args": ["l4.hdr_len", 99999]}},
      {"name": "any", "type": "u8", "from": {"op": "any", "args": ["ip.total_len", "ip.hdr_len", "l4.present", "l4.src_port", "l4.dst_port", "tcp.flags"]}}]}"#;

    #[test]
    fn the_new_packet_fields() {
        let mut sent = tcp(A, 1, B, 2, ACK);
        sent[14 + 20 + 14..14 + 20 + 16].copy_from_slice(&0x1234u16.to_be_bytes());
        sent[14 + 8] = 57;
        let with = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut b = sent.clone();
            change(&mut b);
            b
        };
        let options = with(&|b| {
            b.splice(34..34, [1u8; 8]);
            b[14] = 0x47;
            b[16..18].copy_from_slice(&58u16.to_be_bytes());
        });
        let cases = [
            ("as sent", sent.clone(), (57, 64, 0x1234, 10)),
            ("Ethernet padding is not payload", with(&|b| b.extend_from_slice(&[0; 6])), (57, 70, 0x1234, 10)),
            ("cut inside the payload", with(&|b| b.truncate(57)), (57, 57, 0x1234, 3)),
            ("cut after the window", with(&|b| b.truncate(50)), (57, 50, 0x1234, 0)),
            ("cut inside the window", with(&|b| b.truncate(49)), (57, 49, NONE, 0)),
            ("total length inside the header", with(&|b| b[17] = 30), (57, 64, 0x1234, 0)),
            ("a later fragment", with(&|b| b[21] = 1), (57, 64, NONE, NONE)),
            ("IP options", options, (57, 72, 0x1234, 10)),
            ("UDP", frame(A, 1, B, 2, 17, 0), (64, 52, NONE, 10)),
            ("ICMP", frame(A, 1, B, 2, 1, 0), (64, 52, NONE, NONE)),
        ];
        for (what, bytes, want) in cases {
            let (s, out) = after(ALL, &[(bytes, 0)]);
            let get = |n: &str| int(&s, &out.records[0], n);
            assert_eq!((get("ttl"), get("len"), get("win"), get("payload")), want, "{what}: ttl, frame.len, tcp.window, l4.payload_len");
            assert_eq!(get("arp"), 0, "{what}");
        }
    }

    #[test]
    fn sub_sat_stops_at_0() {
        let (s, out) = after(&ring(r#"{"op": "sub_sat", "args": ["l4.src_port", 100]}"#, ""), &[port(99, 1), port(100, 2), port(101, 3)]);
        assert_eq!(col(&s, &out, "n"), [0, 0, 1]);
    }

    #[test]
    fn an_arp_frame_has_its_length_and_time_and_nothing_else() {
        let (s, out) = after(ALL, &[port(1, 5), arp(9)]);
        assert_eq!(out.records.len(), 2);
        let get = |n: &str| int(&s, &out.records[1], n);
        assert_eq!((get("arp"), get("len"), get("at")), (1, 42, 9));
        assert_eq!((get("ttl"), get("proto"), get("any"), get("src")), (0, 0, 0, 0));
        assert_eq!((get("win"), get("payload"), get("hdr")), (NONE, NONE, NONE), "missing");
        for bytes in ["bytes.ip", "bytes.l4"] {
            let text = format!(r#"{{"ring": {{}}, "frames": ["ipv4", "arp"], "value": [{{"name": "b", "from": "{bytes}"}}]}}"#);
            assert!(after(&text, &[arp(1)]).1.records.is_empty(), "no {bytes}");
        }
    }

    #[test]
    fn a_spec_without_arp_does_not_see_arp_frames_not_even_its_states() {
        let text = |frames: &str| format!(r#"{{"ring": {{}}, {frames}"state": [{{"name": "s", "kind": "count"}}], "value": [{{"name": "n", "type": "u32", "from": "s"}}]}}"#);
        let frames = [port(1, 1), arp(2), port(1, 3)];
        let (s, out) = after(&text(""), &frames);
        assert_eq!(col(&s, &out, "n"), [0, 1]);
        let (s, out) = after(&text(r#""frames": ["ipv4", "arp"], "#), &frames);
        assert_eq!(col(&s, &out, "n"), [0, 1, 2]);
        assert!(after(&rec(PKTS, NEVER, ""), &[arp(1)]).1.open.is_empty());
    }

    #[test]
    fn arp_frames_share_the_flow_key_of_zeros_and_a_table_counts_them() {
        let text = r#"{"record": {"key": "flow"}, "frames": ["ipv4", "arp"], "value": [{"name": "n", "add": 1}], "expire": 0}"#;
        let (s, out) = after(text, &[arp(1), port(1, 2), arp(3)]);
        assert_eq!(out.open.len(), 2);
        assert_eq!(int(&s, &out.open[&vec![0; 16]].record, "n"), 2);
        let table = r#"{"table": {}, "frames": ["ipv4", "arp"], "key": [{"name": "arp", "from": "eth.arp"}], "value": [{"name": "bytes", "add": "frame.len"}]}"#;
        let (s, out) = after(table, &[arp(1), arp(2), port(1, 3)]);
        let bytes: Vec<(u64, u64)> = out.table.iter().map(|(k, v)| (int(&s, k, "arp"), int(&s, v, "bytes"))).collect();
        assert_eq!(bytes, [(0, 64), (1, 84)]);
    }
}

/// The three hand-written programs as record specs: small cases worked out by hand.
mod examples {
    use super::*;

    const US: u64 = 1000;
    const S: u64 = 1_000_000_000;

    /// A TCP packet between A:1000 and B:80 with `payload` bytes.
    fn data(src: [u8; 4], flags: u8, window: u16, payload: usize) -> Vec<u8> {
        let (dst, sport, dport) = if src == A { (B, 1000, 80) } else { (A, 80, 1000) };
        let mut b = tcp(src, sport, dst, dport, flags);
        b.truncate(54);
        b.extend(std::iter::repeat_n(7u8, payload));
        b[16..18].copy_from_slice(&((40 + payload) as u16).to_be_bytes());
        b[48..50].copy_from_slice(&window.to_be_bytes());
        b
    }

    #[test]
    fn ladder_sends_at_every_power_of_two() {
        // Sizes 50, 90, 100, 50, 50.
        let frames: Vec<_> = [(10, 0), (50, 10), (60, 14), (10, 30), (10, 31)].iter().map(|(n, t)| (data(A, ACK, 1, *n), *t)).collect();
        let (s, out) = after(LADDER, &frames);
        let c = |n: &str| col(&s, &out, n);
        assert_eq!(c("pkts"), [2, 4]);
        assert_eq!(c("sum"), [140, 290]);
        assert_eq!(c("sumsq"), [2500 + 8100, 2500 + 8100 + 10000 + 2500]);
        assert_eq!((c("size_max"), c("size_min")), (vec![90, 100], vec![50, 50]));
        assert_eq!(c("ipd_min_ns"), [10, 4]);
        assert_eq!((c("bin_48"), c("bin_80"), c("bin_96"), c("bin_112")), (vec![1, 2], vec![1, 1], vec![0, 1], vec![0, 0]));
        assert_eq!((c("sport"), c("dport")), (vec![1000; 2], vec![80; 2]));
    }

    #[test]
    fn window_sends_every_10_packets_and_goes_on_from_the_last_time() {
        let mut frames: Vec<_> = (0..10u64).map(|i| flagged(1000, if i == 0 { SYN } else { ACK }, 100 + i)).collect();
        frames.push(arp(200));
        frames.extend((1..8u64).map(|i| (frame(A, 68, B, 67, 17, 0), 200 + i)));
        frames.push((frame(A, 0, B, 0, 47, 0), 210));
        frames.push((frame(A, 0, B, 0, 50, 0), 220));
        frames.push(port(1, 300));
        let (s, out) = after(WINDOW, &frames);
        let c = |n: &str| <[u64; 2]>::try_from(col(&s, &out, n)).unwrap();
        assert_eq!((c("seq"), c("packets")), ([0, 1], [10, 10]));
        assert_eq!((c("min_len"), c("max_len"), c("len_sum")), ([64, 42], [64, 52], [640, 42 + 9 * 52]));
        assert_eq!((c("ts_min"), c("ts_max")), ([100, 200], [109, 220]));
        assert_eq!(c("iat_sum"), [9, 220 - 109], "the second window's first gap is from the first window's last packet");
        assert_eq!((c("syn"), c("ack"), c("http"), c("tcp")), ([1, 0], [9, 0], [10, 0], [10, 0]));
        assert_eq!((c("udp"), c("dhcp"), c("arp"), c("ipv")), ([0, 7], [0, 7], [0, 1], [10, 9]));
        assert_eq!((c("hdr_sum"), c("ttl_sum")), ([200, 56], [640, 576]));
        assert_eq!((c("p0"), c("p6"), c("p17"), c("p_other")), ([0, 1], [10, 0], [0, 7], [0, 2]));
        assert_eq!((c("other_proto"), c("other_conflict")), ([0, 47], [0, 1]));
        assert_eq!((open(&s, &out, "seq"), open(&s, &out, "packets"), open(&s, &out, "iat_sum")), ((LIVE, 2), (LIVE, 1), (LIVE, 80)));
    }

    #[test]
    fn flowend_sends_on_fin_with_both_directions_apart() {
        let frames = [
            (data(A, SYN, 100, 0), 0),
            (data(B, SYN | ACK, 200, 0), 10 * US),
            (data(A, ACK | 8, 101, 30), 30 * US),
            (data(B, ACK, 201, 50), 6 * S),
            (data(A, ACK, 102, 5), 6 * S + 20 * US),
            (data(B, FIN | ACK, 202, 1), 6 * S + 50 * US),
            (data(A, FIN | ACK, 103, 0), 6 * S + 60 * US),
        ];
        let (s, out) = after(FLOWEND, &frames);
        assert_eq!(out.records.len(), 1);
        let c = |n: &str| int(&s, &out.records[0], n);
        assert_eq!((c("reason"), c("proto"), c("sport"), c("dport")), (1, 6, 1000, 80));
        assert_eq!((c("first_us"), c("last_us"), c("fwd_last_us"), c("bwd_last_us")), (0, 6_000_050, 6_000_020, 6_000_050));
        assert_eq!((c("fwd_pkts"), c("bwd_pkts"), c("fwd_bytes"), c("bwd_bytes")), (3, 3, 35, 51));
        assert_eq!((c("fwd_sumsq"), c("bwd_sumsq"), c("fwd_hdr"), c("bwd_hdr")), (925, 2501, 60, 60));
        assert_eq!((c("fwd_len_min"), c("fwd_len_max"), c("bwd_len_min"), c("bwd_len_max")), (0, 30, 0, 50));
        assert_eq!((c("len_min"), c("len_max"), c("len_n"), c("act_data_fwd"), c("min_seg_fwd")), (0, 50, 7, 2, 20));
        assert_eq!((c("iat_n"), c("iat_sum"), c("iat_min"), c("iat_max")), (5, 6_000_050, 10, 5_999_970));
        assert_eq!((c("fiat_n"), c("fiat_sum"), c("fiat_min"), c("fiat_max")), (2, 6_000_020, 30, 5_999_990));
        assert_eq!((c("biat_n"), c("biat_sum"), c("biat_min"), c("biat_max")), (2, 6_000_040, 50, 5_999_990));
        assert_eq!((c("active_n"), c("active_sum"), c("idle_n"), c("idle_sum")), (1, 30, 1, 5_999_970));
        assert_eq!((c("act_start"), c("act_end")), (6_000_000, 6_000_020), "a FIN does not move them");
        assert_eq!((c("fin_all"), c("syn_all"), c("psh_all"), c("ack_all"), c("fwd_psh_all")), (1, 2, 1, 5, 1));
        assert_eq!((c("syn_first"), c("ack_first")), (1, 0));
        assert_eq!((c("init_win_fwd"), c("init_win_bwd_first"), c("init_win_bwd_last")), (100, 200, 202));
        assert_eq!(open(&s, &out, "fwd_pkts"), (LIVE, 1), "the packet after the FIN starts a new flow, and its FIN does not end it");
    }

    #[test]
    fn flowend_after_120_s_sends_and_keeps_the_direction_but_counts_the_first_packet_forward() {
        let frames = [(data(A, SYN, 100, 0), 0), (data(B, ACK, 200, 4), S), (data(B, ACK, 201, 6), 121 * S - 1), (data(B, ACK, 202, 8), 122 * S), (data(A, ACK, 101, 9), 123 * S)];
        let (s, out) = after(FLOWEND, &frames);
        assert_eq!((col(&s, &out, "reason"), col(&s, &out, "fwd_pkts"), col(&s, &out, "bwd_pkts")), (vec![2], vec![1], vec![1]));
        assert_eq!((open(&s, &out, "fwd_pkts").1, open(&s, &out, "bwd_pkts").1), (2, 1));
        assert_eq!((open(&s, &out, "sport").1, open(&s, &out, "fwd_bytes").1), (1000, 15));
        let (s, out) = after(FLOWEND, &[(data(A, SYN, 100, 0), 0), (data(B, ACK, 200, 4), 5 * S)]);
        assert!(out.records.is_empty(), "a flow of one packet is not sent");
        assert_eq!((open(&s, &out, "first_us").1, open(&s, &out, "sport").1), (5_000_000, 80), "5 s after its only packet it is forgotten");
        let (s, out) = after(FLOWEND, &[(data(A, SYN, 100, 0), 0), (data(B, ACK, 200, 4), S), (data(B, ACK, 201, 6), 121 * S)]);
        assert_eq!((col(&s, &out, "reason"), open(&s, &out, "sport").1), (vec![0], 80), "idle for 120 s it is sent, and its direction forgotten");
    }

    #[test]
    fn flowend_without_ports_takes_the_new_direction_after_a_timeout() {
        let icmp = |src, dst, t| (frame(src, 0, dst, 0, 1, 0), t);
        let (s, out) = after(FLOWEND, &[icmp(A, B, 0), icmp(B, A, S), icmp(B, A, 121 * S)]);
        assert_eq!((col(&s, &out, "proto"), col(&s, &out, "bwd_pkts")), (vec![0], vec![1]));
        let r = &out.open.values().next().unwrap().record;
        assert_eq!(&r[field(&s, "saddr").offset..][..4], &B);
    }
}

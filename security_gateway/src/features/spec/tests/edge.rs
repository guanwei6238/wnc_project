use super::*;
use crate::features::spec::compile::{CompileError, compile};

fn table(key: &str, value: &str, rest: &str) -> String {
    format!(r#"{{"table": {{}}, "key": [{key}], "value": [{value}]{rest}}}"#)
}

#[test]
fn a_state_reads_only_states_written_before_it() {
    rejects(&ring("1", r#", "state": [{"name": "x", "kind": "count", "key": ["later"]}, {"name": "later", "kind": "count"}]"#), r#"state x: unknown name "later""#);
    rejects(&ring("1", r#", "state": [{"name": "x", "kind": "count", "when": "x"}]"#), r#"state x: unknown name "x""#);
    rejects(&ring("1", r#", "state": [{"name": "x", "kind": "since", "key": ["x"]}]"#), r#"state x: unknown name "x""#);
    let ok = spec(&ring(r#""b""#, r#", "state": [{"name": "a", "kind": "count"}, {"name": "b", "kind": "since", "key": ["a"], "when": "a"}]"#));
    assert_eq!(ok.state[1].key, StateKey::Fields(vec![Expr::State(0)]));
}

#[test]
fn a_state_named_flow_is_a_value_in_a_key_list_but_the_word_flow_is_the_five_tuple() {
    let s = spec(&ring("1", r#", "state": [{"name": "flow", "kind": "count"}, {"name": "a", "kind": "count", "key": "flow"}, {"name": "b", "kind": "count", "key": ["flow"]}]"#));
    assert_eq!(s.state[1].key, StateKey::Flow);
    assert_eq!(s.state[2].key, StateKey::Fields(vec![Expr::State(0)]));
}

#[test]
fn ring_only_and_whole_value_sources_are_refused_inside_expressions_everywhere() {
    rejects(r#"{"ring": {}, "when": "ring.drops", "value": [{"name": "a", "from": "ip.proto"}]}"#, "ring.drops is only a ring field's whole value");
    rejects(&ring("1", r#", "state": [{"name": "s", "kind": "count", "key": ["bytes.l4"]}]"#), "bytes.l4 is only a ring field's whole value");
    rejects(&ring("1", r#", "state": [{"name": "s", "kind": "count", "when": {"op": "present", "args": ["ring.seq"]}}]"#), "ring.seq is only a ring field's whole value");
    rejects(&table(r#"{"name": "k", "type": "u8", "len": 60, "from": "bytes.ip"}"#, r#"{"name": "n", "add": 1}"#, ""), "bytes.ip is only a ring field's whole value");
    rejects(&table(r#"{"name": "k", "from": "ip.src"}"#, r#"{"name": "n", "add": {"op": "present", "args": ["bytes.ip"]}}"#, ""), "bytes.ip is only a ring field's whole value");
    rejects(&table(r#"{"name": "k", "from": "ip.src"}"#, r#"{"name": "n", "add": 1}"#, r#", "when": {"op": "eq", "args": ["bytes.l4", "bytes.ip"]}"#), "is only a ring field's whole value");
    let group = r#", "group": {"name": "g", "value": "v", "by": [{"name": "e", "from": 1, "when": "ring.drops"}]}"#;
    rejects(&table(r#"{"name": "k", "from": "ip.src"}"#, r#"{"name": "n", "add": 1}"#, group), "ring.drops is only in a ring");
    rejects(&ring(r#"{"case": [[1, "bytes.ip"]], "else": "bytes.l4"}"#, ""), "cannot hold a value of kind Bytes");
    rejects(r#"{"ring": {}, "value": [{"name": "h", "from": {"case": [[1, "bytes.ip"]], "else": "bytes.l4"}}]}"#, "needs \"type\"");
    rejects(r#"{"ring": {}, "value": [{"name": "h", "type": "u8", "len": 60, "from": {"case": [[1, "bytes.ip"]], "else": "bytes.l4"}}]}"#, "bytes.ip is only a ring field's whole value");
}

#[test]
fn two_ring_drops_fields_are_both_drop_counts_and_no_third_is_added() {
    let s = spec(r#"{"ring": {}, "value": [{"name": "a", "from": "ring.drops"}, {"name": "b", "type": "u8", "from": "ring.drops"}]}"#);
    assert_eq!(s.definition.value.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
    let c = compile(&[&s]).unwrap();
    let ring = c.program.insns.iter().find(|i| i.op == gw_common::spec::op::RING).unwrap();
    let kinds: Vec<u8> = (0..ring.b as usize).map(|k| c.program.fields[ring.imm as usize + k].kind).collect();
    assert_eq!(kinds, [gw_common::spec::field::DROPS; 2]);
}

#[test]
fn the_added_drops_field_does_not_take_a_name_already_used() {
    let both = r#"{"ring": {}, "value": [{"name": "drops", "from": "ip.proto"}, {"name": "ring_drops", "from": "ip.proto"}]}"#;
    assert!(Spec::parse(both, "t").is_err(), "fields drops and ring_drops leave no name for the added drop count");
}

#[test]
fn names_that_clash_inside_the_map_are_refused() {
    let tw = |from: &str, to: &str| TIMEWINDOW.replace(from, to);
    assert!(Spec::parse(&tw(r#""name": "kind", "value": "val""#, r#""name": "saddr", "value": "val""#), "t").is_err(), "group name = key field");
    assert!(Spec::parse(&tw(r#""name": "kind", "value": "val""#, r#""name": "kind", "value": "kind""#), "t").is_err(), "group value = group name");
    assert!(Spec::parse(&tw(r#""name": "kind", "value": "val""#, r#""name": "kind", "value": "pkts""#), "t").is_err(), "group value = value field");
    let derived = tw(r#""derived": [{"name": "d_pkts""#, r#""derived": [{"name": "kind_name", "op": "delta", "of": "pkts"}, {"name": "d_pkts""#);
    assert!(Spec::parse(&derived, "t").is_err(), "a derived field named like the group's added one");
}

#[test]
fn a_table_value_is_a_plain_little_endian_32_or_64_bit_integer() {
    let key = r#"{"name": "k", "from": "ip.src"}"#;
    let bad = "a table's value is a little-endian 32- or 64-bit integer";
    for value in [
        r#"{"name": "n", "type": "u64", "endian": "big", "add": 1}"#,
        r#"{"name": "n", "type": "u32", "len": 2, "add": 1}"#,
        r#"{"name": "n", "type": "u8", "add": 1}"#,
        r#"{"name": "n", "type": "i16", "add": 1}"#,
        r#"{"name": "n", "type": "ipv4", "add": 1}"#,
    ] {
        rejects(&table(key, value, ""), bad);
    }
    for t in ["u32", "u64", "i32", "i64"] {
        let s = spec(&table(key, &format!(r#"{{"name": "n", "type": "{t}", "endian": "little", "add": 1}}"#), ""));
        assert!(compile(&[&s]).is_ok(), "{t}");
    }
}

#[test]
fn entries_of_zero_are_refused_for_tables_and_keyed_states() {
    rejects(r#"{"table": {"entries": 0}, "key": [{"name": "k", "from": "ip.src"}], "value": [{"name": "n", "add": 1}]}"#, "entries is 1 to 16777216 (2^24)");
    rejects(&ring("1", r#", "state": [{"name": "s", "kind": "count", "key": "flow", "entries": 0}]"#), "entries is 1 to 16777216 (2^24)");
    rejects(r#"{"table": {"entries": 16777217}, "key": [{"name": "k", "from": "ip.src"}], "value": [{"name": "n", "add": 1}]}"#, "entries is 1 to 16777216 (2^24)");
    rejects(&ring("1", r#", "state": [{"name": "s", "kind": "count", "key": "flow", "entries": 4000000000}]"#), "entries is 1 to 16777216 (2^24)");
    let one = spec(&ring("1", r#", "state": [{"name": "s", "kind": "count", "key": "flow", "entries": 1}]"#));
    assert_eq!(one.state[0].entries, 1);
}

#[test]
fn ring_sizes_are_powers_of_two_from_4096() {
    let size = |n: u64| format!(r#"{{"ring": {{"size": {n}}}, "value": [{{"name": "a", "from": "ip.proto"}}]}}"#);
    assert_eq!(spec(&size(4096)).ring().unwrap().size, 4096);
    for n in [0, 2048, 4097, 6144, 2147483648] {
        rejects(&size(n), "size is a power of two from 4096 to 1073741824 (2^30)");
    }
    assert!(Spec::parse(&size(1 << 32), "t").is_err(), "a size past u32 does not parse");
}

#[test]
fn numbers_are_whole_and_fit_in_64_bits() {
    let n = |v: &str| ring(&format!(r#"{{"op": "add", "args": ["ip.proto", {v}]}}"#), "");
    assert_eq!(spec(&n("18446744073709551615")).ring().unwrap().values[0], Expr::Op(Op::Add, vec![Expr::Source(Source::IpProto), Expr::Int(u64::MAX)]));
    for bad in ["18446744073709551616", "1.5", "-1", "1e3"] {
        rejects(&n(bad), "numbers are integers from 0 to 2^64 - 1");
    }
}

#[test]
fn every_arm_of_a_case_gives_the_same_kind() {
    rejects(&ring(r#"{"case": [[1, "ip.src"]], "else": 0}"#, ""), "every case gives the same kind of value");
    rejects(&ring(r#"{"case": [["ip.src", 1]], "else": 0}"#, ""), "a condition is an integer");
    rejects(&ring(r#"{"op": "default", "args": ["ip.src", 0]}"#, ""), "Addr and Int do not compare");
}

#[test]
fn overflow_keys_are_constants_of_the_key_fields_kinds() {
    let key = r#"{"name": "k", "type": "u16", "from": "l4.src_port"}, {"name": "a", "from": "ip.src"}"#;
    let value = r#"{"name": "n", "add": 1}"#;
    let over = |k: &str| table(key, value, &format!(r#", "overflow": {{"key": {k}, "count": "n"}}"#));
    assert!(Spec::parse(&over(r#"{"k": 0, "a": "0.0.0.0"}"#), "t").is_ok());
    rejects(&over(r#"{"k": 0, "a": "0.0.0.0", "z": 1}"#), r#"overflow: unknown name "z""#);
    rejects(&over(r#"{"k": "0.0.0.0", "a": "0.0.0.0"}"#), "cannot hold a value of kind Addr");
    rejects(&over(r#"{"k": 0, "a": 0}"#), "cannot hold a value of kind Int");
    rejects(&over(r#"{"k": "l4.src_port", "a": "0.0.0.0"}"#), "overflow: the key is constants");
    rejects(&over(r#"{"k": {"op": "add", "args": [1, 2]}, "a": "0.0.0.0"}"#), "overflow: the key is constants");
    rejects(&over(r#"{"k": 0, "a": "ip.src"}"#), "overflow: the key is constants");
    rejects(&table(key, value, r#", "overflow": {"key": {"k": 0, "a": "0.0.0.0"}, "count": "k"}"#), r#"overflow: unknown name "k""#);
}

#[test]
fn an_overflow_constant_wider_than_its_key_field_is_refused() {
    let text = TIMEWINDOW.replace(r#""kind": 255"#, r#""kind": 300"#);
    let parsed = Spec::parse(&text, "t");
    assert!(
        parsed.is_err(),
        "SPEC REVIEW 7: overflow key kind = 300 goes into a u8 field and is silently written as 44"
    );
}

#[test]
fn an_address_does_not_go_into_an_ipv6_field() {
    let text = r#"{"ring": {}, "value": [{"name": "a", "type": "ipv6", "from": "ip.src"}]}"#;
    let parsed = Spec::parse(text, "t");
    let compiled = parsed.as_ref().ok().map(|s| compile(&[s]).err());
    assert!(
        parsed.is_err(),
        "SPEC REVIEW 5: an IPv4 address in an ipv6 field passes the spec check; compile then says {compiled:?}"
    );
}

#[test]
fn big_endian_on_a_u8_field_writes_the_same_byte() {
    let s = spec(r#"{"ring": {}, "value": [{"name": "p", "type": "u8", "endian": "big", "from": "l4.src_port"}]}"#);
    let out = run(&s, &packets(&[(tcp(A, 0x1234, B, 80, ACK), 0)]));
    assert_eq!(out.records[0][0], 0x34, "the low byte, as for little-endian");
}

#[test]
fn a_bytes_field_shorter_than_the_header_sends_nothing_and_a_longer_one_is_zero_after_it() {
    let short = spec(r#"{"ring": {}, "value": [{"name": "h", "type": "u8", "len": 16, "from": "bytes.ip"}]}"#);
    assert!(run(&short, &packets(&[(tcp(A, 1, B, 2, ACK), 0)])).records.is_empty(), "20 header bytes do not fit in 16");
    let long = spec(r#"{"ring": {}, "value": [{"name": "h", "type": "u8", "len": 100, "from": "bytes.ip"}]}"#);
    let frame = tcp(A, 1, B, 2, ACK);
    let out = run(&long, &packets(&[(frame.clone(), 0)]));
    assert_eq!(&out.records[0][..20], &frame[14..34]);
    assert!(out.records[0][20..100].iter().all(|b| *b == 0));
}

#[test]
fn a_group_has_at_most_256_entries_and_256_runs_out_of_fields_when_compiled() {
    let by = |n: usize| (0..n).map(|i| format!(r#"{{"name": "e{i}", "from": {i}}}"#)).collect::<Vec<_>>().join(", ");
    let text = |n: usize| format!(r#"{{"table": {{}}, "group": {{"name": "g", "value": "v", "by": [{}]}}, "value": [{{"name": "n", "add": 1}}]}}"#, by(n));
    rejects(&text(257), "by has 1 to 256 entries");
    let s = spec(&text(256));
    assert!(matches!(compile(&[&s]), Err(CompileError::TooMany { what: "fields for all specs", .. })));
}

#[test]
fn an_address_keeps_the_packets_byte_order_so_a_big_endian_field_is_refused() {
    for from in ["ip.src", "10.0.1.2"] {
        rejects(&format!(r#"{{"ring": {{}}, "value": [{{"name": "a", "type": "u32", "endian": "big", "from": "{from}"}}]}}"#), "leave out \"endian\"");
    }
    rejects(r#"{"table": {}, "key": [{"name": "a", "type": "u32", "endian": "big", "from": "ip.dst"}], "value": [{"name": "n", "add": 1}]}"#, "leave out \"endian\"");
    assert!(Spec::parse(r#"{"ring": {}, "value": [{"name": "a", "type": "u32", "from": "ip.src"}]}"#, "a").is_ok());
}

#[test]
fn sizes_the_kernel_would_refuse_are_refused_before_loading() {
    rejects(r#"{"table": {"entries": 4000000000}, "key": [{"name": "k", "from": "ip.src"}], "value": [{"name": "n", "add": 1}]}"#, "entries is 1 to 16777216");
    rejects(r#"{"ring": {}, "state": [{"name": "s", "kind": "count", "key": "flow", "entries": 4000000000}], "value": [{"name": "v", "type": "u64", "from": "s"}]}"#, "entries is 1 to 16777216");
    rejects(r#"{"ring": {"size": 2147483648}, "value": [{"name": "p", "from": "ip.proto"}]}"#, "from 4096 to 1073741824");
}

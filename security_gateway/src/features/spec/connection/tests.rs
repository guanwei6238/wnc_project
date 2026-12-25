use std::mem::size_of;

use super::*;
use crate::features::{plan::Plan, spec::{Emit, Spec}};

fn parse(text: &str) -> Result<Spec, SpecError> {
    Spec::parse(text, "conn")
}

fn error(text: &str) -> String {
    parse(text).unwrap_err().to_string()
}

#[test]
fn the_definition_lays_the_record_out_as_the_program_does() {
    let s = parse(r#"{"connection": {}}"#).unwrap();
    assert_eq!(s.definition.value.size, size_of::<Conn>());
    for ((raw, _, offset), field) in RAW.iter().zip(&s.definition.value.fields) {
        assert_eq!(field.offset, *offset, "{raw}");
    }
    assert_eq!(s.emit, Emit::Connection(Connection { entries: DEFAULT_CONNECTIONS, ring_size: DEFAULT_RING_SIZE, zeek: Zeek::V30 }));
}

#[test]
fn every_connection_field_can_be_picked() {
    for s in CONN_SOURCES {
        let spec = parse(&format!(r#"{{"connection": {{}}, "value": [{{"name": "x", "from": "{}"}}]}}"#, s.name));
        assert_eq!(spec.unwrap().definition.shown, Some(vec!["x".to_string()]), "{}", s.name);
    }
    assert!(DEFAULT_VALUE.iter().all(|(_, from)| CONN_SOURCES.iter().any(|s| s.name == *from)));
}

#[test]
fn only_the_picked_fields_are_written_in_the_specs_order() {
    let s = parse(
        r#"{"connection": {}, "value": [{"name": "h", "from": "conn.history"}, {"name": "secs", "from": "conn.duration"},
            {"name": "st", "from": "conn.state_name"}, {"name": "a", "from": "conn.orig_pkts"}, {"name": "b", "from": "conn.resp_pkts"}],
            "derived": [{"name": "total", "op": "add", "args": ["a", "b"]}]}"#,
    )
    .unwrap();
    let mut record = vec![0u8; size_of::<Conn>()];
    let mut put = |raw: &str, bytes: &[u8]| {
        let at = RAW.iter().find(|(n, _, _)| *n == raw).unwrap().2;
        record[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put("first_ns", &1_000_000_000u64.to_ne_bytes());
    put("last_ns", &3_500_000_000u64.to_ne_bytes());
    put("hist_lo", b"ShAD");
    put("conn_state", &[3]);
    put("o_pkts", &7u64.to_ne_bytes());
    put("r_pkts", &5u64.to_ne_bytes());
    let mut plan = Plan::new(&s.definition, "c", false, false);
    assert_eq!(plan.round(&[record][..], std::time::Instant::now()), 0);
    let mut out = Vec::new();
    plan.json(&mut out, 1);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "{\"ts_ms\":1,\"feature\":\"c\",\"h\":\"ShAD\",\"secs\":2.5,\"st\":\"SF\",\"a\":7,\"b\":5,\"total\":12}\n"
    );
}

#[test]
fn what_a_connection_spec_cannot_have_is_refused() {
    for (extra, says) in [
        (r#""when": "ip.src""#, "no state or when"),
        (r#""key": [{"name": "s", "from": "ip.src"}]"#, "no key, group or overflow"),
        (r#""frames": ["ipv4"]"#, "no frames"),
        (r#""let": [{"name": "a", "value": 1}]"#, "only in a"),
        (r#""expire": 1"#, "only in a"),
        (r#""ring": {}"#, "exactly one of"),
        (r#""value": [{"name": "x", "from": "ip.src"}]"#, "no connection field named"),
        (r#""value": [{"name": "x", "from": "conn.proto", "type": "u8"}]"#, "only a name and"),
        (r#""value": [{"name": "x"}]"#, "only a name and"),
        (r#""value": [{"name": "conn__x", "from": "conn.proto"}]"#, "wnc-gw's own"),
        (r#""value": [{"name": "x", "from": "conn.proto"}, {"name": "y", "from": "conn.proto"}]"#, "already the field x"),
        (r#""value": [{"name": "x", "from": "conn.proto"}, {"name": "x", "from": "conn.state"}]"#, "x"),
    ] {
        let e = error(&format!(r#"{{"connection": {{}}, {extra}}}"#));
        assert!(e.contains(says), "{extra}: {e}");
    }
    assert!(error(r#"{"connection": {"entries": 0}}"#).contains("entries"));
    assert!(error(r#"{"connection": {"ring_size": 5000}}"#).contains("power of two"));
    assert!(error(r#"{"connection": {"zeek": "4"}}"#).contains("2.5"));
}

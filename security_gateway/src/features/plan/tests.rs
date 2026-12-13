use super::*;
use crate::features::record::tests::Entries;

fn plan(text: &str) -> Plan {
    Plan::new(&Definition::parse(text).unwrap(), "flows", false, false)
}

fn json(plan: &Plan) -> String {
    let mut out = Vec::new();
    plan.json(&mut out, 1_763_500_000_000);
    String::from_utf8(out).unwrap()
}

#[test]
fn writes_one_object_per_row_in_the_definition_order() {
    let mut plan = plan(
        r#"{"map": "M", "key": [{"name": "saddr", "type": "ipv4"}, {"name": "level", "type": "i8"}],
            "value": [{"name": "packets", "type": "u32"}, {"name": "hist", "type": "u16", "len": 3}],
            "derived": [{"name": "pps", "op": "rate", "of": "packets"},
                        {"name": "half", "op": "scale", "of": "packets", "by": 0.5},
                        {"name": "proto", "op": "enum", "of": "level", "values": {"-1": "low-1.a_b"}}]}"#,
    );
    let value = |packets: u32, hist: [u16; 3]| {
        let mut v = packets.to_le_bytes().to_vec();
        hist.iter().for_each(|h| v.extend(h.to_le_bytes()));
        v.extend([0, 0]);
        v
    };
    let entries = Entries(vec![
        (vec![10, 0, 1, 2, 0xff, 0, 0, 0], vec![value(3, [1, 2, 3])]),
        (vec![192, 168, 0, 255, 5, 0, 0, 0], vec![value(4, [0, 0, 9])]),
    ]);
    assert_eq!(plan.round(&entries, Instant::now()), 0);
    assert_eq!(
        json(&plan),
        concat!(
            r#"{"ts_ms":1763500000000,"feature":"flows","saddr":"10.0.1.2","level":-1,"packets":3,"hist":[1,2,3],"pps":null,"half":1.5,"proto":"low-1.a_b"}"#,
            "\n",
            r#"{"ts_ms":1763500000000,"feature":"flows","saddr":"192.168.0.255","level":5,"packets":4,"hist":[0,0,9],"pps":null,"half":2.0,"proto":null}"#,
            "\n"
        )
    );
}

#[test]
fn ipv6_is_written_in_its_short_form() {
    let mut plan = plan(r#"{"map": "M", "value": [{"name": "a", "type": "ipv6"}]}"#);
    let addr: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    plan.round(&[addr.octets().to_vec()][..], Instant::now());
    assert_eq!(json(&plan), "{\"ts_ms\":1763500000000,\"feature\":\"flows\",\"a\":\"2001:db8::1\"}\n");
}

#[test]
fn records_of_the_wrong_size_are_counted_and_left_out() {
    let mut plan = plan(r#"{"map": "M", "value": [{"name": "a", "type": "u32"}]}"#);
    let records = [vec![1, 0, 0, 0], vec![2, 0, 0], vec![3, 0, 0, 0]];
    assert_eq!(plan.round(&records[..], Instant::now()), 1);
    assert_eq!(plan.len(), 2);
    assert_eq!(plan.row(1), [Value::Unsigned(3)]);
    assert_eq!(plan.round(&records[..0], Instant::now()), 0);
    assert!(plan.is_empty());
    assert_eq!(json(&plan), "");
}

#[test]
fn matches_serde_json_for_floats() {
    let mut plan = plan(
        r#"{"map": "M", "value": [{"name": "a", "type": "u64"}],
            "derived": [{"name": "s", "op": "scale", "of": "a", "by": 1e-9}, {"name": "t", "op": "scale", "of": "a", "by": 3.3}]}"#,
    );
    for a in [0u64, 1, 7, 123_456_789, 1_763_500_000_123_456_789, u64::MAX] {
        plan.round(&[a.to_le_bytes().to_vec()][..], Instant::now());
        let line = json(&plan);
        for (name, by) in [("s", 1e-9), ("t", 3.3)] {
            let want = format!(",\"{name}\":{}", serde_json::to_string(&(a as f64 * by)).unwrap());
            assert!(line.contains(&want), "{a} × {by}: {line}");
        }
    }
}

/// Parses one JSON object and fails on a key that appears twice (serde_json keeps the last).
struct UniqueKeys;

impl<'de> serde::Deserialize<'de> for UniqueKeys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<UniqueKeys, A::Error> {
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    map.next_value::<serde::de::IgnoredAny>()?;
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("key {key:?} appears twice")));
                    }
                }
                Ok(UniqueKeys)
            }
        }
        d.deserialize_map(Visitor)
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config { cases: 128, failure_persistence: None, ..Default::default() })]

    #[test]
    fn every_line_of_an_accepted_definition_is_json_with_unique_keys(
        names in proptest::collection::vec(proptest::sample::select(&["a", "b", "packets", "ts_ms", "feature", "bytes"][..]), 1..4),
        derived in proptest::option::of(proptest::sample::select(&["c", "ts_ms", "feature", "rate_a"][..])),
    ) {
        let fields: Vec<String> = names.iter().map(|n| format!(r#"{{"name": "{n}", "type": "u64"}}"#)).collect();
        let derived = derived.map_or(String::new(), |d| format!(r#", "derived": [{{"name": "{d}", "op": "scale", "of": "{}", "by": 2}}]"#, names[0]));
        let text = format!(r#"{{"map": "M", "value": [{}]{derived}}}"#, fields.join(", "));
        let Ok(definition) = Definition::parse(&text) else { return Ok(()) };
        let mut plan = Plan::new(&definition, "flows", false, false);
        plan.round(&[vec![7u8; definition.value.size]][..], Instant::now());
        let out = json(&plan);
        for line in out.lines() {
            if let Err(e) = serde_json::from_str::<UniqueKeys>(line) {
                panic!("REVIEW B5: invariant 8: {text} was accepted, but its output {line} is not usable: {e}");
            }
        }
    }
}

fn u64s(values: &[u64]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

const EXPIRE_WITH_DELTA: &str = r#"{"map": "M", "key": [{"name": "k", "type": "u64"}],
    "value": [{"name": "packets", "type": "u64"}, {"name": "deadline", "type": "u64"}],
    "expire": "deadline", "derived": [{"name": "d", "op": "delta", "of": "packets"}]}"#;

#[test]
fn expire_with_delta_is_refused() {
    assert!(Definition::parse(EXPIRE_WITH_DELTA).is_err(), "NOTE J1: expire with delta is accepted");
}

#[test]
fn delta_of_an_expired_entry_is_not_taken_from_an_earlier_flow() {
    let Ok(definition) = Definition::parse(EXPIRE_WITH_DELTA) else { return };
    let mut plan = Plan::new(&definition, "flows", false, false);
    // run passes only the expired entries and deletes each one. Key 7 expires with 100 packets; a
    // new flow with the same key expires at the next read with 130.
    plan.round(&Entries(vec![(u64s(&[7]), vec![u64s(&[100, 1])])]), Instant::now());
    assert!(json(&plan).contains(r#""d":null"#), "the first flow's only record has no delta");
    plan.round(&Entries(vec![(u64s(&[7]), vec![u64s(&[130, 1])])]), Instant::now());
    assert!(json(&plan).contains(r#""d":null"#), "NOTE J1: the delta is 130 - 100, against a flow that was deleted: {}", json(&plan));
}

/// Whether an entry with these deadlines on two CPUs has expired at 1500, or None if the
/// definition is refused.
fn expired_with(merge: &str, deadlines: [u64; 2]) -> Option<bool> {
    let text = format!(
        r#"{{"map": "M", "key": [{{"name": "k", "type": "u64"}}],
            "value": [{{"name": "deadline", "type": "u64", "merge": "{merge}"}}], "expire": "deadline"}}"#
    );
    let plan = Plan::new(&Definition::parse(&text).ok()?, "f", true, false);
    Some(plan.expired(&Entries(vec![(u64s(&[7]), deadlines.iter().map(|d| u64s(&[*d])).collect())]), 0, 1500))
}

#[test]
fn a_per_cpu_entry_expires_when_every_cpu_s_deadline_has_passed_and_not_before() {
    assert_eq!(expired_with("max", [1000, 1200]), Some(true));
    assert_eq!(expired_with("max", [1000, 9000]), Some(false));
    for merge in ["sum", "or"] {
        assert_ne!(expired_with(merge, [1000, 1200]), Some(false), "NOTE J2: merge {merge} never expires the entry");
    }
    for merge in ["min", "first"] {
        assert_ne!(expired_with(merge, [1000, 9000]), Some(true), "NOTE J2: merge {merge} expires an entry another CPU still updates");
    }
}

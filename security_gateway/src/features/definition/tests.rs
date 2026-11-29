use super::*;

mod c_layout;
mod derived;
mod files;
mod layout;
mod names;
mod schema;

const FLOWS: &str = r#"{
  "map": "FLOWS",
  "key": [
    {"name": "saddr", "type": "ipv4"},
    {"name": "daddr", "type": "ipv4"},
    {"name": "sport", "type": "u16", "endian": "big"},
    {"name": "dport", "type": "u16", "endian": "big"},
    {"name": "proto", "type": "u8"}
  ],
  "value": [
    {"name": "flags", "type": "u8", "merge": "or"},
    {"name": "packets", "type": "u64", "merge": "sum"},
    {"name": "bytes", "type": "u64", "merge": "sum"},
    {"name": "len_sumsq", "type": "u64", "merge": "sum"},
    {"name": "hist", "type": "u32", "len": 4, "merge": "sum"}
  ],
  "derived": [
    {"name": "len_std", "op": "std", "sum": "bytes", "sumsq": "len_sumsq", "count": "packets"},
    {"name": "pps", "op": "rate", "of": "packets"},
    {"name": "len_mean", "op": "div", "args": ["bytes", "packets"]},
    {"name": "proto_name", "op": "enum", "of": "proto", "values": {"6": "tcp", "17": "udp"}, "other": "other"},
    {"name": "len_p50", "op": "percentile", "of": "hist", "p": 50, "bounds": [64, 256, 1024, 1514]}
  ]
}"#;

fn offsets(layout: &Layout) -> Vec<(&str, usize)> {
    layout.fields.iter().map(|f| (f.name.as_str(), f.offset)).collect()
}

fn with_value(value: &str) -> String {
    format!(r#"{{"map": "M", "key": [{{"name": "k", "type": "u32"}}], "value": {value}}}"#)
}

fn with_derived(derived: &str) -> String {
    format!(
        r#"{{"map": "M", "key": [{{"name": "k", "type": "u32"}}],
            "value": [{{"name": "a", "type": "u64"}}, {{"name": "b", "type": "u32"}}, {{"name": "addr", "type": "ipv4"}},
                      {{"name": "hist", "type": "u32", "len": 2}}],
            "derived": {derived}}}"#
    )
}

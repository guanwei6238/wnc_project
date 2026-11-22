use std::collections::BTreeMap;

use super::*;
use crate::features::btf::{Btf, tests::Builder};
use crate::features::elf::MapKind;
use crate::features::hook::XdpMode;

mod layout;
mod program;

const DEFINITION: &str = r#"{"map": "FLOWS",
  "key": [{"name": "saddr", "type": "ipv4"}, {"name": "sport", "type": "u16", "endian": "big"}],
  "value": [{"name": "flags", "type": "u8"}, {"name": "packets", "type": "u64"}, {"name": "hist", "type": "u32", "len": 2}]}"#;

const VALUE: [(&str, &str); 3] = [("flags", "u8"), ("packets", "u64"), ("hist", "hist")];

fn btf(value_members: &[(&str, &str)]) -> Btf {
    let mut b = Builder::new();
    let u8_ = b.int("unsigned char", 1, false);
    let u16_ = b.int("unsigned short", 2, false);
    let u32_ = b.int("unsigned int", 4, false);
    let u64_ = b.int("unsigned long long", 8, false);
    let hist = b.array(u32_, u32_, 2);
    let key = b.structure("flow_key", 8, &[("saddr", u32_, 0), ("sport", u16_, 32)]);
    let mut members = Vec::new();
    let mut offset = 0u32;
    for (name, kind) in value_members {
        let (ty, size, align) = match *kind {
            "u8" => (u8_, 1, 1),
            "u64" => (u64_, 8, 8),
            _ => (hist, 8, 4),
        };
        offset = offset.next_multiple_of(align);
        members.push((*name, ty, offset * 8));
        offset += size;
    }
    let value = b.structure("flow_val", 24, &members);
    b.map("FLOWS", key, value);
    Btf::parse(&b.bytes()).unwrap()
}

fn elf(kind: MapKind, value_size: u32, btf: Option<Btf>) -> Elf {
    Elf {
        programs: BTreeMap::from([("flows".to_string(), ProgramKind::Classifier), ("x".to_string(), ProgramKind::Xdp)]),
        maps: BTreeMap::from([("FLOWS".to_string(), MapInfo { kind, key_size: 8, value_size, max_entries: 1024 })]),
        btf: btf.map(Ok),
    }
}

fn run(elf: &Elf, entry: &str, hook: Hook) -> Vec<Problem> {
    check(&Definition::parse(DEFINITION).unwrap(), elf, entry, hook)
}

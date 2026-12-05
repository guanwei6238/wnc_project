use super::*;

#[test]
fn a_matching_program_has_no_problems() {
    assert_eq!(run(&elf(MapKind::Hash, 24, Some(btf(&VALUE))), "flows", Hook::TcEgress), []);
}

#[test]
fn entry_must_exist_and_fit_the_hook() {
    let e = elf(MapKind::Hash, 24, Some(btf(&VALUE)));
    assert!(matches!(&run(&e, "nope", Hook::TcEgress)[..], [Problem::EntryMissing { available, .. }] if available.len() == 2));
    assert!(matches!(&run(&e, "flows", Hook::Xdp(XdpMode::Native))[..], [Problem::EntryWrongKind { .. }]));
    assert!(matches!(&run(&e, "x", Hook::TcIngress)[..], [Problem::EntryWrongKind { found: ProgramKind::Xdp, .. }]));
    assert_eq!(run(&e, "x", Hook::Xdp(XdpMode::Generic)), []);
}

#[test]
fn sizes_and_map_kinds() {
    let size = run(&elf(MapKind::Hash, 32, None), "flows", Hook::TcEgress);
    assert!(matches!(&size[..], [Problem::Shape(m)] if m.contains("24 bytes") && m.contains("32-byte")), "{size:?}");
    let ring = run(&elf(MapKind::RingBuf, 0, None), "flows", Hook::TcEgress);
    assert!(matches!(&ring[..], [Problem::Shape(m)] if m.contains("ringbuf")), "{ring:?}");
    let events = Definition::parse(r#"{"map": "FLOWS", "value": [{"name": "a", "type": "u64"}]}"#).unwrap();
    let declared = elf(MapKind::RingBuf, 16, None);
    assert!(matches!(&check(&events, &declared, "flows", Hook::TcEgress)[..], [Problem::Shape(m)] if m.contains("16-byte")));
    let per_cpu = run(&elf(MapKind::PerCpuHash, 24, None), "flows", Hook::TcEgress);
    assert!(matches!(&per_cpu[..], [Problem::Shape(m)] if m.contains("missing on: flags, packets, hist")), "{per_cpu:?}");
    let other = run(&elf(MapKind::Other(12), 24, None), "flows", Hook::TcEgress);
    assert!(matches!(&other[..], [Problem::MapUnsupported { .. }]));
    let expiring = Definition::parse(&DEFINITION.replace(r#""map": "FLOWS","#, r#""map": "FLOWS", "expire": "packets","#)).unwrap();
    for kind in [MapKind::Hash, MapKind::LruHash] {
        let hash = check(&expiring, &elf(kind, 24, None), "flows", Hook::TcEgress);
        assert!(hash.iter().all(|p| !p.blocks_loading()), "{hash:?}");
    }
    let array = check(&expiring, &elf(MapKind::Array, 24, None), "flows", Hook::TcEgress);
    assert!(array.iter().any(|p| matches!(p, Problem::Shape(m) if m.contains("expire") && m.contains("array"))), "{array:?}");
    let mut no_map = elf(MapKind::Hash, 24, None);
    no_map.maps.clear();
    assert!(matches!(&run(&no_map, "flows", Hook::TcEgress)[..], [Problem::MapMissing { .. }]));
}

#[test]
fn without_btf_only_sizes_are_checked() {
    assert!(matches!(&run(&elf(MapKind::Hash, 24, None), "flows", Hook::TcEgress)[..], [Problem::NoBtf(_)]));
}

#[test]
fn btf_catches_what_sizes_do_not() {
    let swapped = btf(&[("packets", "u64"), ("flags", "u8"), ("hist", "hist")]);
    let found = run(&elf(MapKind::Hash, 24, Some(swapped)), "flows", Hook::TcEgress);
    let [Problem::BtfMismatch { part: "value", details }] = &found[..] else { panic!("{found:?}") };
    assert!(details.iter().any(|d| d.contains("packets is at offset 0 in the struct, 8 in the definition")), "{details:?}");
    let renamed = btf(&[("flags", "u8"), ("pkts", "u64"), ("hist", "hist")]);
    let found = run(&elf(MapKind::Hash, 24, Some(renamed)), "flows", Hook::TcEgress);
    assert!(
        matches!(&found[..], [Problem::BtfMismatch { .. }, Problem::Undescribed { members, .. }] if members == &["pkts"]),
        "{found:?}"
    );
}

#[test]
fn compare_scalar_and_signedness() {
    let def = Definition::parse(
        r#"{"map": "M", "key": [{"name": "k", "type": "u32"}], "value": [{"name": "v", "type": "u32"}]}"#,
    )
    .unwrap();
    let (ok, _) = compare(def.key.as_ref().unwrap(), &Shape::Int { size: 4, signed: false });
    assert_eq!(ok, Vec::<String>::new());
    let (signed, _) = compare(&def.value, &Shape::Int { size: 4, signed: true });
    assert_eq!(signed, ["v is signed in the struct, unsigned in the definition"]);
    let (wrong, _) = compare(&def.value, &Shape::Int { size: 8, signed: false });
    assert_eq!(wrong, ["v is 8 bytes in the struct, 4 in the definition"]);
}

#[test]
fn a_ringbuf_without_a_record_type_gets_a_warning() {
    let events = Definition::parse(r#"{"map": "FLOWS", "value": [{"name": "a", "type": "u64"}]}"#).unwrap();
    let found = check(&events, &elf(MapKind::RingBuf, 0, None), "flows", Hook::TcEgress);
    assert!(
        matches!(&found[..], [p] if !p.blocks_loading()),
        "REVIEW B4: a ringbuf whose records have no declared size or type (libbpf) is only checked when read, \
         so the check must warn about it: {found:?}"
    );
}

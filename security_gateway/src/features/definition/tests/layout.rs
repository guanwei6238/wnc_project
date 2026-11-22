use super::*;

#[test]
fn padding_follows_c_alignment() {
    let def = Definition::parse(FLOWS).unwrap();
    let key = def.key.as_ref().unwrap();
    assert_eq!(offsets(key), [("saddr", 0), ("daddr", 4), ("sport", 8), ("dport", 10), ("proto", 12)]);
    assert_eq!(key.size, 16);
    assert_eq!(offsets(&def.value), [("flags", 0), ("packets", 8), ("bytes", 16), ("len_sumsq", 24), ("hist", 32)]);
    assert_eq!(def.value.size, 48);
}

#[test]
fn packed_has_no_padding() {
    let def = Definition::parse(&FLOWS.replace(r#""map": "FLOWS","#, r#""map": "FLOWS", "packed": true,"#)).unwrap();
    assert_eq!(def.key.as_ref().unwrap().size, 13);
    assert_eq!(offsets(&def.value), [("flags", 0), ("packets", 1), ("bytes", 9), ("len_sumsq", 17), ("hist", 25)]);
    assert_eq!(def.value.size, 41);
}

#[test]
fn field_rules() {
    let cases = [
        r#"[{"name": "a", "type": "ipv4", "endian": "big"}]"#,
        r#"[{"name": "a", "type": "ipv6", "len": 2}]"#,
        r#"[{"name": "a", "type": "u8", "len": 0}]"#,
        r#"[{"name": "a", "type": "u8", "len": 1025}]"#,
        r#"[{"name": "a", "type": "ipv4", "merge": "sum"}]"#,
    ];
    for case in cases {
        assert!(matches!(Definition::parse(&with_value(case)).unwrap_err(), DefinitionError::Field(..)), "{case}");
    }
    let key_merge = r#"{"map": "M", "key": [{"name": "k", "type": "u32", "merge": "sum"}], "value": [{"name": "a", "type": "u8"}]}"#;
    assert!(matches!(Definition::parse(key_merge).unwrap_err(), DefinitionError::Field(..)));
    assert!(matches!(Definition::parse(&with_value("[]")).unwrap_err(), DefinitionError::Empty("value")));
}

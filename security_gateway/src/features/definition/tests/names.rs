use super::*;

#[test]
fn names_must_be_unique_and_well_formed() {
    let dup = with_value(r#"[{"name": "k", "type": "u8"}]"#);
    assert!(matches!(Definition::parse(&dup).unwrap_err(), DefinitionError::Duplicate(n) if n == "k"));
    for bad in ["Bytes", "1x", "a-b", ""] {
        let text = with_value(&format!(r#"[{{"name": "{bad}", "type": "u8"}}]"#));
        assert!(matches!(Definition::parse(&text).unwrap_err(), DefinitionError::BadName(_)), "{bad}");
    }
}

#[test]
fn unknown_keys_and_ops_are_rejected() {
    assert!(Definition::parse(&with_value(r#"[{"name": "a", "type": "u8", "unit": "s"}]"#)).is_err());
    assert!(Definition::parse(&with_derived(r#"[{"name": "x", "op": "median", "of": "a"}]"#)).is_err());
    assert!(Definition::parse(&with_derived(r#"[{"name": "x", "op": "rate", "of": "a", "extra": 1}]"#)).is_err());
    assert!(Definition::parse(&with_value(r#"[{"name": "a", "type": "f32"}]"#)).is_err());
}

#[test]
fn the_names_every_line_starts_with_are_reserved() {
    for reserved in ["ts_ms", "feature"] {
        let field = with_value(&format!(r#"[{{"name": "{reserved}", "type": "u8"}}]"#));
        assert!(
            Definition::parse(&field).is_err(),
            "REVIEW B5: every JSONL line starts with {reserved:?}, so a field named {reserved:?} repeats the key"
        );
        let derived = with_derived(&format!(r#"[{{"name": "{reserved}", "op": "scale", "of": "a", "by": 2}}]"#));
        assert!(
            Definition::parse(&derived).is_err(),
            "REVIEW B5: every JSONL line starts with {reserved:?}, so a derived field named {reserved:?} repeats the key"
        );
    }
}

#[test]
fn a_derived_name_cannot_repeat_a_field_or_another_derived() {
    let same_as_field = with_derived(r#"[{"name": "a", "op": "scale", "of": "b", "by": 2}]"#);
    assert!(matches!(Definition::parse(&same_as_field).unwrap_err(), DefinitionError::Duplicate(n) if n == "a"));
    let twice = with_derived(
        r#"[{"name": "x", "op": "scale", "of": "a", "by": 2}, {"name": "x", "op": "scale", "of": "b", "by": 2}]"#,
    );
    assert!(matches!(Definition::parse(&twice).unwrap_err(), DefinitionError::Duplicate(n) if n == "x"));
}

#[test]
fn fields_and_derived_have_a_limit() {
    let fields: Vec<String> = (0..=MAX_FIELDS).map(|i| format!(r#"{{"name": "f{i}", "type": "u8"}}"#)).collect();
    let too_many = with_value(&format!("[{}]", fields.join(", ")));
    assert!(matches!(Definition::parse(&too_many).unwrap_err(), DefinitionError::TooMany { what: "value", .. }));
    let derived: Vec<String> =
        (0..=MAX_DERIVED).map(|i| format!(r#"{{"name": "d{i}", "op": "scale", "of": "a", "by": 2}}"#)).collect();
    let too_many = with_derived(&format!("[{}]", derived.join(", ")));
    assert!(matches!(Definition::parse(&too_many).unwrap_err(), DefinitionError::TooMany { what: "derived", .. }));
}

#[test]
fn an_empty_key_is_an_error() {
    let text = r#"{"map": "M", "key": [], "value": [{"name": "a", "type": "u8"}]}"#;
    assert!(matches!(Definition::parse(text).unwrap_err(), DefinitionError::Empty("key")));
}

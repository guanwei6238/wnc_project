use super::*;

#[test]
fn derived_fields_are_ordered_by_what_they_use() {
    let def = Definition::parse(&with_derived(
        r#"[{"name": "z", "op": "scale", "of": "y", "by": 2},
            {"name": "y", "op": "add", "args": ["a", "b"]}]"#,
    ))
    .unwrap();
    let names: Vec<&str> = def.derived.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["y", "z"]);
    assert_eq!(def.derived[0].op, Op::Add(1, 2));
    assert_eq!(def.derived[1].op, Op::Scale { of: 5, by: 2.0 });
    assert_eq!(def.derived[0].kind, Kind::Int);
}

#[test]
fn a_cycle_is_an_error() {
    let err = Definition::parse(&with_derived(
        r#"[{"name": "x", "op": "add", "args": ["a", "y"]}, {"name": "y", "op": "add", "args": ["a", "x"]}]"#,
    ))
    .unwrap_err();
    assert!(matches!(err, DefinitionError::Cycle(names) if names == ["x", "y"]));
}

#[test]
fn unknown_and_wrong_kind_references_are_errors() {
    let unknown = Definition::parse(&with_derived(r#"[{"name": "x", "op": "rate", "of": "nope"}]"#)).unwrap_err();
    assert!(matches!(unknown, DefinitionError::Unknown { target, .. } if target == "nope"));
    let address = Definition::parse(&with_derived(r#"[{"name": "x", "op": "rate", "of": "addr"}]"#)).unwrap_err();
    assert!(matches!(address, DefinitionError::Kind { found: Kind::Address, .. }));
    let array = Definition::parse(&with_derived(r#"[{"name": "x", "op": "div", "args": ["a", "hist"]}]"#)).unwrap_err();
    assert!(matches!(array, DefinitionError::Kind { found: Kind::List(2), .. }));
}

#[test]
fn rate_needs_a_key() {
    let text = r#"{"map": "EVENTS", "value": [{"name": "a", "type": "u64"}],
                   "derived": [{"name": "r", "op": "rate", "of": "a"}]}"#;
    assert!(matches!(Definition::parse(text).unwrap_err(), DefinitionError::NeedsKey(n) if n == "r"));
}

#[test]
fn parameter_rules() {
    let cases = [
        r#"[{"name": "x", "op": "bucket", "of": "a", "edges": [10, 5]}]"#,
        r#"[{"name": "x", "op": "bucket", "of": "a", "edges": []}]"#,
        r#"[{"name": "x", "op": "percentile", "of": "hist", "p": 0, "bounds": [1, 2]}]"#,
        r#"[{"name": "x", "op": "percentile", "of": "hist", "p": 50, "bounds": [1, 2, 3]}]"#,
        r#"[{"name": "x", "op": "enum", "of": "a", "values": {"six": "tcp"}}]"#,
        r#"[{"name": "x", "op": "enum", "of": "a", "values": {"6": "t c p"}}]"#,
        r#"[{"name": "x", "op": "enum", "of": "a", "values": {}}]"#,
    ];
    for case in cases {
        assert!(matches!(Definition::parse(&with_derived(case)).unwrap_err(), DefinitionError::Param(..)), "{case}");
    }
}

fn enum_on(scalar: &str, values: &str) -> String {
    format!(
        r#"{{"map": "M", "key": [{{"name": "k", "type": "u32"}}], "value": [{{"name": "p", "type": "{scalar}"}}],
            "derived": [{{"name": "x", "op": "enum", "of": "p", "values": {values}}}]}}"#
    )
}

#[test]
fn enum_keys_name_each_number_once() {
    for values in [r#"{"1": "one", "01": "uno"}"#, r#"{"1": "one", "+1": "uno"}"#, r#"{"0": "zero", "-0": "nil"}"#] {
        assert!(
            Definition::parse(&enum_on("u8", values)).is_err(),
            "REVIEW B6: {values} names the same number twice, so one label is silently lost"
        );
    }
}

#[test]
fn enum_keys_fit_the_field() {
    for (scalar, key) in [("u8", "256"), ("u8", "-1"), ("i8", "128"), ("i8", "-129"), ("u64", "-1"), ("u16", "65536")] {
        let values = format!(r#"{{"{key}": "never"}}"#);
        assert!(
            Definition::parse(&enum_on(scalar, &values)).is_err(),
            "REVIEW B6: a {scalar} field never holds {key}, so this label can never be written"
        );
    }
    assert!(Definition::parse(&enum_on("u8", r#"{"255": "max"}"#)).is_ok());
    assert!(Definition::parse(&enum_on("i8", r#"{"-128": "min"}"#)).is_ok());
}

#[test]
fn an_enum_value_listed_twice_is_an_error() {
    assert!(Definition::parse(&enum_on("u8", r#"{"1": "one", "1": "uno"}"#)).is_err());
}

#[test]
fn enum_keys_in_the_usual_form_are_accepted() {
    let def = Definition::parse(&enum_on("i8", r#"{"0": "zero", "-5": "low", "10": "high"}"#)).unwrap();
    let Op::Enum { values, .. } = &def.derived[0].op else { panic!("expected an enum") };
    assert_eq!(values.len(), 3);
    assert_eq!(values[&-5], "low");
}

#[test]
fn enum_keys_on_a_derived_integer_are_not_range_checked() {
    let text = r#"{"map": "M", "key": [{"name": "k", "type": "u32"}], "value": [{"name": "p", "type": "u8"}],
                   "derived": [{"name": "b", "op": "bucket", "of": "p", "edges": [10]},
                               {"name": "x", "op": "enum", "of": "b", "values": {"300": "never"}}]}"#;
    assert!(Definition::parse(text).is_ok());
}

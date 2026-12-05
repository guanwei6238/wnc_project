use super::*;

const SCHEMA_FILE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/feature_schema.json"));
const WRITE_ENV: &str = "WNC_GW_WRITE_SCHEMA";

#[test]
fn the_schema_file_matches_the_definition_types() {
    let generated = serde_json::to_string_pretty(&Definition::schema()).expect("a JSON value serializes") + "\n";
    if std::env::var_os(WRITE_ENV).is_some() {
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/feature_schema.json"), &generated)
            .expect("feature_schema.json is writable");
        return;
    }
    assert!(
        SCHEMA_FILE == generated,
        "feature_schema.json is out of date; run {WRITE_ENV}=1 cargo test --target x86_64-unknown-linux-musl \
         features::definition::tests::schema and commit the file"
    );
}

#[test]
fn schema_describes_the_top_level_fields() {
    let schema = Definition::schema();
    let properties = schema["properties"].as_object().expect("top level has properties");
    let mut names: Vec<&str> = properties.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["$schema", "derived", "expire", "key", "map", "packed", "value"]);
    assert_eq!(schema["required"], serde_json::json!(["map", "value"]));
    assert_eq!(schema["additionalProperties"], false);
}

#[test]
fn schema_lists_every_op() {
    let schema = Definition::schema();
    let variants = schema["$defs"]["Derived"]["oneOf"].as_array().expect("derived is a oneOf");
    let ops: Vec<&str> = variants.iter().map(|v| v["properties"]["op"]["const"].as_str().expect("op is a const")).collect();
    assert_eq!(
        ops,
        ["add", "sub", "mul", "div", "mean", "var", "std", "delta", "rate", "scale", "bucket", "percentile", "enum"]
    );
}

#[test]
fn schema_limits_match_the_constants() {
    let schema = Definition::schema();
    let defs = &schema["$defs"];
    assert_eq!(defs["Name"]["pattern"], NAME_PATTERN);
    assert_eq!(defs["Field"]["properties"]["len"]["maximum"], MAX_ARRAY_LEN);
    assert_eq!(schema["properties"]["value"]["maxItems"], MAX_FIELDS);
    assert_eq!(schema["properties"]["derived"]["maxItems"], MAX_DERIVED);
}

#[test]
fn name_pattern_allows_the_longest_valid_name() {
    let longest = format!("a{}", "b".repeat(MAX_NAME - 1));
    assert!(valid_name(&longest));
    assert!(NAME_PATTERN.ends_with(&format!("{{0,{}}}$", MAX_NAME - 1)), "NAME_PATTERN must allow {MAX_NAME} characters");
}

#[test]
fn a_schema_reference_in_the_definition_is_ignored() {
    let with = Definition::parse(r#"{"$schema": "./feature_schema.json", "map": "M", "value": [{"name": "n", "type": "u64"}]}"#)
        .expect("$schema is allowed");
    let without = Definition::parse(r#"{"map": "M", "value": [{"name": "n", "type": "u64"}]}"#).expect("valid definition");
    assert_eq!(format!("{with:?}"), format!("{without:?}"));
}

#[test]
fn schema_reserves_the_same_names() {
    let schema = Definition::schema();
    assert_eq!(schema["$defs"]["Name"]["not"]["enum"], serde_json::json!(RESERVED_NAMES));
}

#[test]
fn integer_pattern_is_the_form_canonical_integer_accepts() {
    for (text, ok) in [("0", true), ("-5", true), ("17", true), ("01", false), ("+1", false), ("-0", false), ("-", false), ("", false)] {
        assert_eq!(canonical_integer(text).is_some(), ok, "{text:?}");
    }
    assert_eq!(INTEGER_PATTERN, "^(0|-?[1-9][0-9]*)$");
}

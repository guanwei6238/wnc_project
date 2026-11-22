use super::*;

#[test]
fn the_example_parses() {
    let def = Definition::parse(FLOWS).unwrap();
    assert_eq!(def.map, "FLOWS");
    assert_eq!(def.names().count(), 15);
    assert_eq!(def.derived.iter().find(|d| d.name == "proto_name").unwrap().kind, Kind::Text);
}

#[test]
fn a_large_file_is_rejected_before_reading() {
    let dir = std::env::temp_dir().join(format!("wnc-gw-def-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("big.json");
    std::fs::write(&path, " ".repeat(MAX_DEFINITION_BYTES as usize + 1)).unwrap();
    assert!(matches!(Definition::load(&path).unwrap_err(), DefinitionError::TooLarge { .. }));
    std::fs::write(&path, FLOWS).unwrap();
    assert!(Definition::load(&path).is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
}

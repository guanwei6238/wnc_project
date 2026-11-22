//! The offsets a definition computes are compared with the ones gcc gives the same struct, for
//! random layouts (the compiler as the oracle, like bindgen's layout tests and Cilium's
//! alignchecker). `ipv4` and `ipv6` are written the way kernel headers declare them: `__be32`
//! and `struct in6_addr`, both 4-byte aligned.

use std::fmt::Write;
use std::process::Command;

use proptest::{prelude::*, strategy::ValueTree, test_runner::TestRunner};

use super::*;

const TYPES: [(&str, &str); 10] = [
    ("u8", "uint8_t"),
    ("u16", "uint16_t"),
    ("u32", "uint32_t"),
    ("u64", "uint64_t"),
    ("i8", "int8_t"),
    ("i16", "int16_t"),
    ("i32", "int32_t"),
    ("i64", "int64_t"),
    ("ipv4", "uint32_t"),
    ("ipv6", "struct in6"),
];
const LAYOUTS: usize = 300;

#[derive(Debug, Clone)]
struct Case {
    packed: bool,
    fields: Vec<(usize, Option<u32>)>,
}

fn case() -> impl Strategy<Value = Case> {
    let field = (0..TYPES.len(), prop::option::of(1..=5u32)).prop_map(|(t, len)| (t, if t >= 8 { None } else { len }));
    (any::<bool>(), prop::collection::vec(field, 1..12)).prop_map(|(packed, fields)| Case { packed, fields })
}

fn json(case: &Case) -> String {
    let fields: Vec<String> = case
        .fields
        .iter()
        .enumerate()
        .map(|(i, &(t, len))| match len {
            Some(len) => format!(r#"{{"name": "f{i}", "type": "{}", "len": {len}}}"#, TYPES[t].0),
            None => format!(r#"{{"name": "f{i}", "type": "{}"}}"#, TYPES[t].0),
        })
        .collect();
    format!(r#"{{"map": "M", "packed": {}, "value": [{}]}}"#, case.packed, fields.join(", "))
}

fn c_struct(n: usize, case: &Case, out: &mut String) {
    let _ = writeln!(out, "struct s{n} {{");
    for (i, &(t, len)) in case.fields.iter().enumerate() {
        let _ = writeln!(out, "  {} f{i}{};", TYPES[t].1, len.map_or(String::new(), |l| format!("[{l}]")));
    }
    let _ = writeln!(out, "}}{};", if case.packed { " __attribute__((packed))" } else { "" });
}

fn c_print(n: usize, case: &Case, out: &mut String) {
    let _ = write!(out, "  printf(\"%zu");
    for _ in &case.fields {
        out.push_str(" %zu");
    }
    let _ = write!(out, "\\n\", sizeof(struct s{n})");
    for i in 0..case.fields.len() {
        let _ = write!(out, ", offsetof(struct s{n}, f{i})");
    }
    out.push_str(");\n");
}

/// Compiles and runs one C program that prints, for every case, the struct size followed by
/// each field's offset.
fn gcc_layouts(cases: &[Case]) -> Vec<Vec<usize>> {
    let mut c = String::from("#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\nstruct in6 { uint32_t w[4]; };\n");
    for (n, case) in cases.iter().enumerate() {
        c_struct(n, case, &mut c);
    }
    c.push_str("int main(void) {\n");
    for (n, case) in cases.iter().enumerate() {
        c_print(n, case, &mut c);
    }
    c.push_str("  return 0;\n}\n");
    let dir = std::env::temp_dir().join(format!("wnc-gw-c-layout-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (source, binary) = (dir.join("layout.c"), dir.join("layout"));
    std::fs::write(&source, c).unwrap();
    let built = Command::new("gcc")
        .args(["-std=c11", "-Wall", "-Werror", "-o"])
        .arg(&binary)
        .arg(&source)
        .output()
        .expect("this test needs gcc");
    assert!(built.status.success(), "gcc failed: {}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(&binary).output().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    String::from_utf8(ran.stdout)
        .unwrap()
        .lines()
        .map(|line| line.split(' ').map(|n| n.parse().unwrap()).collect())
        .collect()
}

#[test]
fn offsets_and_sizes_match_what_gcc_gives_the_same_struct() {
    let mut runner = TestRunner::deterministic();
    let cases: Vec<Case> = (0..LAYOUTS).map(|_| case().new_tree(&mut runner).unwrap().current()).collect();
    let expected = gcc_layouts(&cases);
    assert_eq!(expected.len(), cases.len());
    for (case, gcc) in cases.iter().zip(expected) {
        let definition = Definition::parse(&json(case)).unwrap();
        let mut ours = vec![definition.value.size];
        ours.extend(definition.value.fields.iter().map(|f| f.offset));
        assert_eq!(ours, gcc, "size and offsets differ from gcc for {}", json(case));
    }
}

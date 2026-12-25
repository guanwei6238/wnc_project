use super::*;
use crate::features::spec::{Spec, TEMPLATE_RING, TEMPLATE_TABLE, compile::compile};

fn fds(_: &str) -> Option<RawFd> {
    Some(3)
}

#[test]
fn instructions_are_encoded_as_the_kernel_reads_them() {
    // r1 = 5 (BPF_ALU64 | BPF_MOV | BPF_K), then exit.
    assert_eq!(encode(0xb7, 1, 0, 0, 5), 0x0000_0005_0000_01b7);
    assert_eq!(encode(0x95, 0, 0, 0, 0), 0x95);
    // *(u64 *)(r10 - 8) = r1: dst in the low nibble, src in the high one, offset after.
    assert_eq!(encode(0x7b, 10, 1, -8, 0), 0x0000_0000_fff8_1a7b);
}

#[test]
fn jumps_land_on_their_labels() {
    let mut a = Asm { out: Vec::new(), labels: Vec::new(), fixups: Vec::new() };
    let l = a.label();
    a.jmpi(JEQ, R1, 0, l);
    a.movi(R0, 1);
    a.movi(R0, 2);
    a.bind(l);
    a.exit();
    let out = a.finish().unwrap();
    assert_eq!((out[0] >> 16) as u16 as i16, 2);
}

#[test]
fn a_map_reference_takes_two_instructions_with_the_fd() {
    let mut a = Asm { out: Vec::new(), labels: Vec::new(), fixups: Vec::new() };
    a.map(R1, 7);
    let out = a.finish().unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0] & 0xff, 0x18);
    assert_eq!((out[0] >> 12) & 0xf, 1, "BPF_PSEUDO_MAP_FD");
    assert_eq!(out[0] >> 32, 7);
    assert_eq!(out[1], 0);
}

#[test]
fn every_template_and_example_spec_generates() {
    let ring = Spec::parse(TEMPLATE_RING, "r").unwrap();
    let table = Spec::parse(TEMPLATE_TABLE, "t").unwrap();
    for spec in crate::features::spec::EXAMPLE_SPECS {
        let s = Spec::parse(spec.1, spec.0).unwrap();
        let c = compile(&[&s, &ring, &table]).unwrap();
        let insns = generate(&c, fds).unwrap();
        assert!(insns.len() > 20, "{}", spec.0);
    }
}

#[test]
fn a_missing_map_is_an_error() {
    let ring = Spec::parse(TEMPLATE_RING, "r").unwrap();
    let c = compile(&[&ring]).unwrap();
    assert_eq!(generate(&c, |n| (n != STATS_MAP).then_some(3)).err(), Some(CodegenError::NoMap(STATS_MAP.to_string())));
}

#[test]
fn code_no_path_reaches_is_dropped_and_jumps_still_land() {
    let mut a = Asm { out: Vec::new(), labels: Vec::new(), fixups: Vec::new() };
    let end = a.label();
    a.movi(R0, 0);
    a.ja(end);
    a.movi(R0, 1);
    a.map(R1, 3);
    a.bind(end);
    a.skip(JEQ, R0, None, 0, 1);
    a.movi(R0, 2);
    a.exit();
    let out = a.finish().unwrap();
    assert_eq!(out.len(), 5, "the move and the map load after the jump are gone");
    assert_eq!((out[1] >> 16) as u16 as i16, 0, "the jump goes to what follows it");
    assert_eq!((out[2] >> 16) as u16 as i16, 1, "the skip still skips one");
}

#[test]
#[ignore = "prints the generated code"]
fn print_generated() {
    let name = std::env::var("SPEC").unwrap_or("perpacket".into());
    let text = match crate::features::spec::EXAMPLE_SPECS.iter().find(|s| s.0 == name) {
        Some(b) => b.1.to_string(),
        None => std::fs::read_to_string(&name).unwrap(),
    };
    let s = Spec::parse(&text, "s").unwrap();
    let c = compile(&[&s]).unwrap();
    for (n, i) in c.program.insns.iter().take_while(|i| i.op != gw_common::spec::op::END).enumerate() {
        eprintln!("IR {n}: {i:?}");
    }
    let insns = generate(&c, fds).unwrap();
    eprintln!("{} instructions", insns.len());
    for (n, i) in insns.iter().enumerate() {
        eprintln!("{n:4}: code {:#04x} dst {} src {} off {} imm {}", *i as u8, (i >> 8) & 0xf, (i >> 12) & 0xf, (i >> 16) as u16 as i16, (i >> 32) as u32 as i32);
    }
}

/// Where the jump at `at` lands, or None when the instruction is not a jump with an offset.
fn target(insns: &[u64], at: usize) -> Option<i64> {
    is_jump(insns[at]).then(|| at as i64 + 1 + i64::from((insns[at] >> 16) as u16 as i16))
}

/// The check that the scratch map is there (the first instruction that tests r9) must land on the
/// tail call to the core program's rest: `r1 = r6; r2 = map; r3 = AFTER; call tail_call`.
fn scratch_check_lands_on_the_tail_call(insns: &[u64]) -> Result<(), String> {
    let check = insns.iter().position(|&i| i as u8 == 0x15 && (i >> 8) & 0xf == u64::from(SCRATCH)).ok_or("no scratch check")?;
    let call = insns.iter().rposition(|&i| i as u8 == 0x85 && (i >> 32) as i32 == TAIL_CALL).ok_or("no tail call")?;
    let landed = target(insns, check).unwrap();
    if landed != call as i64 - 4 {
        return Err(format!("the jump at {check} lands on {landed}, not {} ({} instructions)", call - 4, insns.len()));
    }
    Ok(())
}

#[test]
fn every_jump_goes_forward_and_lands_inside_the_program() {
    let ring = Spec::parse(TEMPLATE_RING, "r").unwrap();
    let table = Spec::parse(TEMPLATE_TABLE, "t").unwrap();
    for (name, text) in crate::features::spec::EXAMPLE_SPECS {
        let s = Spec::parse(text, name).unwrap();
        let insns = generate(&compile(&[&s, &ring, &table]).unwrap(), fds).unwrap();
        for at in 0..insns.len() {
            if let Some(t) = target(&insns, at) {
                assert!(t > at as i64 && (t as usize) < insns.len(), "{name}: the jump at {at} lands on {t} of {}", insns.len());
            }
        }
        // A connection spec adds nothing here: its own program does the work.
        if name != "connend" {
            scratch_check_lands_on_the_tail_call(&insns).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
}

#[test]
fn the_scratch_check_reaches_the_tail_call_in_a_program_longer_than_a_jump_offset() {
    // 35 arms of 24 nested bit_length (about 92 instructions each) and a value that may be
    // missing (l4.hdr_len), so the validity bits go through the scratch map.
    let mut value = String::new();
    let arms: Vec<String> = (0..35)
        .map(|i| {
            value = format!(r#"{{"op": "add", "args": ["time.ns", {i}]}}"#);
            for _ in 0..24 {
                value = format!(r#"{{"op": "bit_length", "args": [{value}]}}"#);
            }
            format!("[0, {value}]")
        })
        .collect();
    let text = format!(
        r#"{{"ring": {{}}, "when": {{"op": "present", "args": ["l4.hdr_len"]}}, "value": [{{"name": "v", "type": "u8", "from": {{"case": [{}], "else": 0}}}}]}}"#,
        arms.join(", ")
    );
    let s = Spec::parse(&text, "long").unwrap();
    let c = compile(&[&s]).unwrap();
    assert!(c.instructions() <= 1022, "{} interpreter instructions", c.instructions());
    match generate(&c, fds) {
        Err(e) => eprintln!("refused: {e}"),
        Ok(insns) => {
            assert!(insns.len() > 32768, "the program is long enough to test ({} instructions)", insns.len());
            if let Err(e) = scratch_check_lands_on_the_tail_call(&insns) {
                panic!("SPEC REVIEW 3: a jump offset past 32767 wraps around in Asm::finish: {e}");
            }
        }
    }
}

#[test]
fn constants_on_the_immediate_boundaries_load_as_the_full_value() {
    // r1 = imm sign-extends (BPF_ALU64 | BPF_MOV | BPF_K), so 2^31 and up need a 32-bit move or ld_imm64.
    for (value, code) in [(0x7fff_ffffu64, 0xb7u8), (0x8000_0000, 0xb4), (0xffff_ffff, 0xb4), (1 << 32, 0x18), (1 << 63, 0x18), (u64::MAX, 0x18)] {
        // lt is computed without an immediate, so the constant is loaded into r2.
        let text = format!(r#"{{"ring": {{}}, "value": [{{"name": "v", "type": "u8", "from": {{"op": "lt", "args": ["time.ns", {value}]}}}}]}}"#);
        let s = Spec::parse(&text, "c").unwrap();
        let insns = generate(&compile(&[&s]).unwrap(), fds).unwrap();
        let loads: Vec<(usize, u64)> = insns.iter().enumerate().filter(|(_, i)| **i as u8 == code && (*i >> 8) & 0xf == u64::from(R2)).map(|(n, i)| (n, *i)).collect();
        let found = loads.iter().any(|&(n, i)| match code {
            0x18 => (i >> 32) | (insns[n + 1] >> 32) << 32 == value,
            _ => i >> 32 == value,
        });
        assert!(found, "{value:#x}: no load of the full value into r2 with code {code:#04x}");
    }
}

#[test]
fn a_big_endian_u8_is_not_byte_swapped() {
    let s = Spec::parse(r#"{"ring": {}, "value": [{"name": "p", "type": "u8", "endian": "big", "from": "l4.src_port"}]}"#, "b").unwrap();
    let insns = generate(&compile(&[&s]).unwrap(), fds).unwrap();
    assert!(!insns.iter().any(|i| *i as u8 == 0xdc), "no bswap for one byte");
}

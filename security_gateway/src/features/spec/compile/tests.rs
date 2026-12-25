use super::*;
use crate::features::spec::{EXAMPLE_SPECS, TEMPLATE_RING, TEMPLATE_TABLE};

fn spec(text: &str) -> Spec {
    Spec::parse(text, "t").unwrap()
}

fn example(name: &str) -> Spec {
    let (_, text) = EXAMPLE_SPECS.iter().find(|(n, _)| *n == name).unwrap();
    Spec::parse(text, name).unwrap()
}

#[test]
fn the_three_example_specs_compile_into_one_program() {
    let (pp, firstn, tw) = (example("perpacket"), example("firstn"), example("timewindow"));
    let c = compile(&[&pp, &firstn, &tw]).unwrap();
    assert_eq!(c.outputs.iter().map(|o| o.map.as_str()).collect::<Vec<_>>(), ["SP_RING0", "SP_RING1", "SP_PTAB0"]);
    assert_eq!(c.maps["SP_RING0"], MapSize { entries: 4 << 20, key_value: None });
    assert_eq!(c.maps["SP_STATE0"], MapSize { entries: 65536, key_value: Some((8, 8)) }, "src_gap of perpacket and timewindow, once");
    assert_eq!(c.maps["SP_STATE1"], MapSize { entries: 65536, key_value: Some((16, 8)) }, "firstn's index: the flow key");
    assert_eq!(c.maps["SP_STATE2"], MapSize { entries: 1, key_value: None }, "no third keyed state");
    assert_eq!(c.maps["SP_PTAB0"], MapSize { entries: 131072, key_value: Some((12, 16)) });
    assert_eq!(c.maps["SP_TAB0"], MapSize { entries: 1, key_value: None }, "unused slots are as small as they go");
    assert_eq!(c.maps["SP_RING3"].entries, 64 * 1024);
    let n = c.instructions();
    assert!(n > 50 && n < 300, "{n} instructions");
    assert_eq!(c.program.insns[n].op, op::END);
}

#[test]
fn states_two_specs_have_the_same_are_computed_once_and_kept_for_both() {
    let a = spec(r#"{"ring": {}, "state": [{"name": "g", "kind": "since", "key": ["ip.src"]}, {"name": "n", "kind": "count"}],
        "value": [{"name": "g", "type": "u64", "from": {"op": "default", "args": ["g", 0]}}, {"name": "n", "type": "u64", "from": "n"}]}"#);
    let b = spec(r#"{"ring": {}, "state": [{"name": "h", "kind": "since", "key": ["ip.src"]}, {"name": "m", "kind": "count", "key": ["ip.src"], "entries": 10}],
        "value": [{"name": "h", "type": "u64", "from": {"op": "default", "args": ["h", 0]}}, {"name": "m", "type": "u64", "from": "m"}]}"#);
    let c = compile(&[&a, &b]).unwrap();
    let insns = &c.program.insns[..c.instructions()];
    let states: Vec<&Insn> = insns.iter().filter(|i| i.op == op::STATE).collect();
    assert_eq!(states.len(), 3, "the since state once, each count once");
    assert_eq!(insns.iter().filter(|i| i.op == op::CLEAR).map(|i| i.imm).collect::<Vec<_>>(), [0, 1, 1], "each spec keeps register 0");
    assert_eq!(states[0].dst, 0);
    let c1 = compile(&[&a]).unwrap();
    assert_eq!(c1.program.insns[0].imm, 0, "one spec shares nothing");
}

#[test]
fn no_spec_compiles_to_no_instructions() {
    let c = compile(&[]).unwrap();
    assert_eq!(c.instructions(), 0);
}

#[test]
fn a_ring_record_writes_each_field_where_the_definition_puts_it() {
    let s = spec(TEMPLATE_RING);
    let c = compile(&[&s]).unwrap();
    let ring = c.program.insns.iter().find(|i| i.op == op::RING).unwrap();
    assert_eq!(ring.imm2 as usize, s.definition.value.size);
    let fields = &c.program.fields[ring.imm as usize..ring.imm as usize + usize::from(ring.b)];
    let got: Vec<(u8, u8, u16)> = fields.iter().map(|f| (f.kind, f.size, f.offset)).collect();
    let want: Vec<(u8, u8, u16)> = s.definition.value.fields.iter().map(|f| {
        let kind = match f.name.as_str() {
            "seq" => field::SEQ,
            "drops" => field::DROPS,
            _ => field::REG,
        };
        (kind, f.size() as u8, f.offset as u16)
    }).collect();
    assert_eq!(got, want);
}

#[test]
fn a_table_update_needs_its_key_and_values() {
    let s = spec(TEMPLATE_TABLE);
    let c = compile(&[&s]).unwrap();
    let upd = c.program.insns.iter().find(|i| i.op == op::TUPD).unwrap();
    assert_eq!((upd.b, upd.c, upd.e, upd.f), (1, 2, 1, 0), "one key field, two values, per-CPU, no overflow");
    let key = c.program.fields[upd.imm as usize];
    let regs = [key.reg, c.program.fields[upd.imm2 as usize].reg, c.program.fields[upd.imm2 as usize + 1].reg];
    assert_eq!(upd.need, regs.iter().map(|r| 1u32 << r).sum::<u32>());
}

#[test]
fn a_case_becomes_a_chain_of_selects_from_the_last_arm() {
    let s = spec(r#"{"ring": {}, "value": [{"name": "v", "type": "u16", "from": {"case": [[1, 7], [0, 8]], "else": 9}}]}"#);
    let c = compile(&[&s]).unwrap();
    let sels = c.program.insns.iter().filter(|i| i.op == op::SEL).count();
    assert_eq!(sels, 2);
}

#[test]
fn large_constants_go_to_the_constant_table() {
    let s = spec(r#"{"ring": {}, "value": [{"name": "v", "type": "u64", "from": {"op": "add", "args": ["time.ns", 10000000000]}}]}"#);
    let c = compile(&[&s]).unwrap();
    assert_eq!(c.program.consts[0], 10_000_000_000);
    assert!(c.program.insns.iter().any(|i| i.op == op::LDK));
}

#[test]
fn too_many_specs_of_a_mode_are_refused() {
    let s = spec(TEMPLATE_RING);
    let five = [&s, &s, &s, &s, &s];
    assert_eq!(compile(&five).err(), Some(CompileError::TooMany { what: "ring and record specs", limit: RINGS }));
}

#[test]
fn too_many_values_at_once_are_refused() {
    let mut e = String::from("1");
    for _ in 0..20 {
        e = format!(r#"{{"op": "add", "args": [1, {e}]}}"#);
    }
    let s = spec(&format!(r#"{{"ring": {{}}, "value": [{{"name": "v", "type": "u64", "from": {e}}}]}}"#));
    assert!(matches!(compile(&[&s]), Err(CompileError::TooMany { what: "values alive at once in a spec", .. })));
}

#[test]
fn the_source_numbers_match_the_ebpf_side() {
    use gw_common::spec::src;
    let numbers = [
        (Source::IpSrc, src::IP_SRC),
        (Source::IpDst, src::IP_DST),
        (Source::IpProto, src::IP_PROTO),
        (Source::IpTotalLen, src::IP_TOTAL_LEN),
        (Source::IpHdrLen, src::IP_HDR_LEN),
        (Source::L4Present, src::L4_PRESENT),
        (Source::L4SrcPort, src::L4_SRC_PORT),
        (Source::L4DstPort, src::L4_DST_PORT),
        (Source::L4HdrLen, src::L4_HDR_LEN),
        (Source::TcpFlags, src::TCP_FLAGS),
        (Source::BytesIp, src::BYTES_IP),
        (Source::BytesL4, src::BYTES_L4),
        (Source::TimeNs, src::TIME_NS),
        (Source::SkbTstamp, src::SKB_TSTAMP),
        (Source::RingDrops, src::RING_DROPS),
        (Source::RingSeq, src::RING_SEQ),
        (Source::IpTtl, src::IP_TTL),
        (Source::FrameLen, src::FRAME_LEN),
        (Source::TcpWindow, src::TCP_WINDOW),
        (Source::L4PayloadLen, src::L4_PAYLOAD_LEN),
        (Source::EthArp, src::ETH_ARP),
    ];
    assert_eq!(numbers.len(), SOURCES.len());
    for (s, n) in numbers {
        assert_eq!(source_number(s), n, "{}", s.info().name);
    }
}

#[test]
fn a_record_has_at_most_16_fields() {
    let fields: Vec<String> = (0..17).map(|i| format!(r#"{{"name": "f{i}", "from": "ip.proto"}}"#)).collect();
    let s = spec(&format!(r#"{{"ring": {{}}, "value": [{}]}}"#, fields.join(", ")));
    assert!(matches!(compile(&[&s]), Err(CompileError::Invalid { .. })));
}

fn ring_with(states: &[String], value: &str) -> Spec {
    spec(&format!(r#"{{"ring": {{}}, "state": [{}], "value": [{value}]}}"#, states.join(", ")))
}

fn keyed(name: &str, key: usize) -> String {
    format!(r#"{{"name": "{name}", "kind": "count", "key": [{key}]}}"#)
}

fn state_insns(c: &Compiled) -> Vec<Insn> {
    c.program.insns[..c.instructions()].iter().filter(|i| i.op == op::STATE).copied().collect()
}

fn clears(c: &Compiled) -> Vec<u32> {
    c.program.insns[..c.instructions()].iter().filter(|i| i.op == op::CLEAR).map(|i| i.imm).collect()
}

const ONE: &str = r#"{"name": "v", "type": "u8", "from": 1}"#;

#[test]
fn eight_keyed_states_fit_and_a_ninth_does_not_in_one_spec_or_across_specs() {
    let eight: Vec<String> = (0..8).map(|i| keyed(&format!("s{i}"), i)).collect();
    assert!(compile(&[&ring_with(&eight, ONE)]).is_ok());
    let nine: Vec<String> = (0..9).map(|i| keyed(&format!("s{i}"), i)).collect();
    let too_many = Some(CompileError::TooMany { what: "states with a key", limit: STATES });
    assert_eq!(compile(&[&ring_with(&nine, ONE)]).err(), too_many);
    let a: Vec<String> = (0..5).map(|i| keyed(&format!("s{i}"), i)).collect();
    let b: Vec<String> = (5..9).map(|i| keyed(&format!("s{i}"), i)).collect();
    assert_eq!(compile(&[&ring_with(&a, ONE), &ring_with(&b, ONE)]).err(), too_many);
}

#[test]
fn eight_states_without_a_key_fit_and_a_ninth_does_not() {
    let globals = |n: usize| -> Vec<String> { (0..n).map(|i| format!(r#"{{"name": "g{i}", "kind": "count", "when": {}}}"#, i + 1)).collect() };
    assert!(compile(&[&ring_with(&globals(8), ONE)]).is_ok());
    assert_eq!(compile(&[&ring_with(&globals(9), ONE)]).err(), Some(CompileError::TooMany { what: "states without a key", limit: GLOBALS }));
}

#[test]
fn a_shared_state_takes_one_slot_so_nine_written_states_fit_in_eight() {
    let a: Vec<String> = (0..8).map(|i| keyed(&format!("s{i}"), i)).collect();
    let same = ring_with(&[keyed("t", 0)], ONE);
    let c = compile(&[&ring_with(&a, ONE), &same]).unwrap();
    assert_eq!(state_insns(&c).len(), 8);
    let other = ring_with(&[keyed("t", 8)], ONE);
    assert!(compile(&[&ring_with(&a, ONE), &other]).is_err(), "a ninth different state does not fit");
}

#[test]
fn states_that_differ_in_entries_condition_kind_or_key_order_are_not_shared() {
    let pairs = [
        (r#"{"name": "s", "kind": "count", "key": "flow", "entries": 5}"#, r#"{"name": "s", "kind": "count", "key": "flow", "entries": 6}"#),
        (r#"{"name": "s", "kind": "count", "key": "flow", "when": "l4.present"}"#, r#"{"name": "s", "kind": "count", "key": "flow"}"#),
        (r#"{"name": "s", "kind": "count", "key": "flow"}"#, r#"{"name": "s", "kind": "since", "key": "flow"}"#),
        (r#"{"name": "s", "kind": "count", "key": ["ip.src", "ip.dst"]}"#, r#"{"name": "s", "kind": "count", "key": ["ip.dst", "ip.src"]}"#),
        (r#"{"name": "s", "kind": "count", "key": ["ip.src"]}"#, r#"{"name": "s", "kind": "count", "key": "flow"}"#),
        (r#"{"name": "s", "kind": "count", "when": 1}"#, r#"{"name": "s", "kind": "count", "when": 2}"#),
    ];
    for (x, y) in pairs {
        let c = compile(&[&ring_with(&[x.to_string()], ONE), &ring_with(&[y.to_string()], ONE)]).unwrap();
        assert_eq!((state_insns(&c).len(), clears(&c)), (2, vec![0, 0]), "{x} and {y}");
        let same = compile(&[&ring_with(&[x.to_string()], ONE), &ring_with(&[x.to_string()], ONE)]).unwrap();
        assert_eq!((state_insns(&same).len(), clears(&same)), (1, vec![0, 1, 1]), "{x} twice");
    }
}

#[test]
fn a_state_that_reads_another_state_is_never_shared() {
    let s = |a: &str, b: &str| ring_with(&[format!(r#"{{"name": "{a}", "kind": "count"}}"#), format!(r#"{{"name": "{b}", "kind": "count", "key": ["{a}"]}}"#)], ONE);
    let c = compile(&[&s("a", "b"), &s("x", "y")]).unwrap();
    let states = state_insns(&c);
    assert_eq!(states.len(), 3, "the global count once, each keyed state that reads it on its own");
    assert_eq!(clears(&c), [0, 1, 1]);
    for keyed in &states[1..] {
        let f = c.program.fields[keyed.imm as usize];
        assert_eq!(f.reg, 0, "the key is the shared count's register");
    }
}

#[test]
fn three_specs_share_one_state() {
    let g = || ring_with(&[r#"{"name": "g", "kind": "since", "key": ["ip.src"]}"#.to_string()], r#"{"name": "v", "type": "u64", "from": "g"}"#);
    let (a, b, c) = (g(), g(), g());
    let compiled = compile(&[&a, &b, &c]).unwrap();
    assert_eq!(state_insns(&compiled).len(), 1);
    assert_eq!(clears(&compiled), [0, 1, 1, 1]);
    assert_eq!(compiled.maps["SP_STATE1"], MapSize { entries: 1, key_value: None }, "one map for the three");
    let rings: Vec<&Insn> = compiled.program.insns.iter().filter(|i| i.op == op::RING).collect();
    assert!(rings.iter().all(|r| compiled.program.fields[r.imm as usize].reg == 0), "each spec reads the shared register");
}

#[test]
fn two_names_for_one_state_in_a_spec_read_the_shared_register_when_another_spec_has_it() {
    let st = |n: &str| format!(r#"{{"name": "{n}", "kind": "since", "key": ["ip.src"]}}"#);
    let a = ring_with(&[st("p"), st("q")], r#"{"name": "p", "type": "u64", "from": "p"}, {"name": "q", "type": "u64", "from": "q"}"#);
    let b = ring_with(&[st("r")], r#"{"name": "r", "type": "u64", "from": "r"}"#);
    let c = compile(&[&a, &b]).unwrap();
    assert_eq!(state_insns(&c).len(), 1);
    let alone = compile(&[&a]).unwrap();
    assert_eq!(state_insns(&alone).len(), 2, "within one spec the two are kept apart");
}

#[test]
fn four_table_specs_fit_with_four_rings_and_a_fifth_table_does_not() {
    let (r, t) = (spec(TEMPLATE_RING), spec(TEMPLATE_TABLE));
    let c = compile(&[&r, &t, &r, &t, &r, &t, &r, &t]).unwrap();
    assert_eq!(c.outputs.iter().map(|o| o.map.as_str()).collect::<Vec<_>>(), [
        "SP_RING0", "SP_PTAB0", "SP_RING1", "SP_PTAB1", "SP_RING2", "SP_PTAB2", "SP_RING3", "SP_PTAB3"
    ]);
    assert_eq!(compile(&[&t, &t, &t, &t, &t]).err(), Some(CompileError::TooMany { what: "table specs", limit: TABLES }));
}

#[test]
fn per_cpu_and_shared_tables_take_the_slot_by_order_not_by_kind() {
    let shared = spec(&TEMPLATE_TABLE.replace(r#""table": {}"#, r#""table": {"per_cpu": false}"#));
    let per_cpu = spec(TEMPLATE_TABLE);
    let c = compile(&[&shared, &per_cpu]).unwrap();
    assert_eq!(c.outputs.iter().map(|o| (o.map.as_str(), o.per_cpu)).collect::<Vec<_>>(), [("SP_TAB0", false), ("SP_PTAB1", true)]);
    assert_eq!(c.maps["SP_PTAB0"].entries, 1, "the per-CPU map of slot 0 stays unused");
}

fn u64_fields(prefix: &str, n: usize, from: &str) -> String {
    (0..n).map(|i| format!(r#"{{"name": "{prefix}{i}", "type": "u64", {from}}}"#)).collect::<Vec<_>>().join(", ")
}

#[test]
fn keys_and_values_of_eight_u64_fields_fit_and_a_ninth_field_does_not() {
    let t = |k: usize, v: usize| spec(&format!(r#"{{"table": {{}}, "key": [{}], "value": [{}]}}"#, u64_fields("k", k, r#""from": "time.ns""#), u64_fields("v", v, r#""add": 1"#)));
    let full = t(8, 8);
    assert_eq!((full.definition.key.as_ref().unwrap().size, full.definition.value.size), (64, 64));
    assert!(compile(&[&full]).is_ok());
    for (k, v) in [(9, 1), (1, 9)] {
        assert!(matches!(compile(&[&t(k, v)]), Err(CompileError::Invalid { .. })), "{k} key fields, {v} value fields");
    }
    let group = TEMPLATE_TABLE.replace(r#""key": [{"name": "saddr", "from": "ip.src"}]"#, &format!(
        r#""key": [{}], "group": {{"name": "g", "value": "gv", "by": [{{"name": "e", "from": 1}}]}}"#,
        u64_fields("k", 7, r#""from": "time.ns""#)
    ));
    assert!(matches!(compile(&[&spec(&group)]), Err(CompileError::Invalid { .. })), "7 key fields and a group's 2 are 9");
}

#[test]
fn a_record_of_512_bytes_and_16_fields_counting_the_added_drops_fits() {
    let bytes = (0..8).map(|i| format!(r#"{{"name": "h{i}", "from": "bytes.ip"}}"#)).collect::<Vec<_>>().join(", ");
    let fits = spec(&format!(r#"{{"ring": {{}}, "value": [{bytes}, {}]}}"#, u64_fields("x", 3, r#""from": "time.ns""#)));
    assert_eq!(fits.definition.value.size, 512);
    assert!(compile(&[&fits]).is_ok());
    let over = spec(&format!(r#"{{"ring": {{}}, "value": [{bytes}, {}, {{"name": "y", "type": "u8", "from": 1}}]}}"#, u64_fields("x", 3, r#""from": "time.ns""#)));
    assert!(over.definition.value.size > 512);
    assert!(matches!(compile(&[&over]), Err(CompileError::Invalid { .. })));
    let fifteen = (0..15).map(|i| format!(r#"{{"name": "f{i}", "from": "ip.proto"}}"#)).collect::<Vec<_>>().join(", ");
    assert!(compile(&[&spec(&format!(r#"{{"ring": {{}}, "value": [{fifteen}]}}"#))]).is_ok(), "15 fields and the added drops");
    let sixteen = format!(r#"{{"ring": {{}}, "value": [{fifteen}, {{"name": "f15", "from": "ip.proto"}}]}}"#);
    assert!(matches!(compile(&[&spec(&sixteen)]), Err(CompileError::Invalid { .. })), "16 fields and the added drops are 17");
}

fn case_of(arms: &[u64], other: u64) -> String {
    let arms: Vec<String> = arms.iter().map(|v| format!(r#"["l4.present", {v}]"#)).collect();
    format!(r#"{{"case": [{}], "else": {other}}}"#, arms.join(", "))
}

#[test]
fn sixty_four_large_constants_fit_and_a_sixty_fifth_does_not() {
    let big = |n: u64| -> Vec<u64> { (0..n).map(|i| (1 << 32) + i).collect() };
    let ring = |arms: &[u64], other: u64| spec(&format!(r#"{{"ring": {{}}, "value": [{{"name": "v", "type": "u64", "from": {}}}]}}"#, case_of(arms, other)));
    let c = compile(&[&ring(&big(63), 1 << 40)]).unwrap();
    assert_eq!(c.program.consts.iter().filter(|k| **k != 0).count(), 64);
    assert_eq!(compile(&[&ring(&big(64), 1 << 40)]).err(), Some(CompileError::TooMany { what: "constants over 32 bits", limit: MAX_CONSTS }));
    let edge = compile(&[&ring(&[u64::from(u32::MAX)], 1 << 32)]).unwrap();
    let insns = &edge.program.insns[..edge.instructions()];
    assert!(insns.iter().any(|i| i.op == op::LDI && i.imm == u32::MAX), "2^32 - 1 is an immediate");
    assert!(insns.iter().any(|i| i.op == op::LDK), "2^32 goes to the table");
}

/// A ring whose case has `arms` arms (3 instructions each) and `extra` constant fields (1 each).
fn sized(arms: usize, extra: usize) -> Spec {
    let consts: String = (0..extra).map(|i| format!(r#", {{"name": "c{i}", "type": "u8", "from": {i}}}"#)).collect();
    let values: Vec<u64> = (0..arms as u64).collect();
    spec(&format!(r#"{{"ring": {{}}, "value": [{{"name": "v", "type": "u16", "from": {}}}{consts}]}}"#, case_of(&values, 9)))
}

#[test]
fn the_instruction_limit_is_the_one_the_error_names() {
    let at_1022 = compile(&[&sized(339, 2)]).unwrap();
    assert_eq!(at_1022.instructions(), 1022);
    assert_eq!(compile(&[&sized(339, 4)]).err(), Some(CompileError::TooMany { what: "instructions for all specs", limit: MAX_INSNS - 1 }), "1024");
    let at_1023 = compile(&[&sized(339, 3)]);
    assert!(
        at_1023.is_ok(),
        "SPEC REVIEW 4: a program of exactly 1023 instructions (plus END, 1024 slots) is refused with {:?}",
        at_1023.err().map(|e| e.to_string())
    );
}

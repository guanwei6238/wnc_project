use super::*;
use crate::features::elf::inspect;

#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// Built from `fixture/src/main.rs` by `fixture/build.sh`.
static FIXTURE: &Aligned<[u8]> = &Aligned(*include_bytes!("fixture/fixture.o"));

const FLOWS: &str = r#"{"map": "FLOWS",
  "key": [{"name": "saddr", "type": "ipv4"}, {"name": "sport", "type": "u16"}, {"name": "pad", "type": "u16"}],
  "value": [{"name": "packets", "type": "u64"}, {"name": "bytes", "type": "u64"}]}"#;

const TC: [Hook; 2] = [Hook::TcIngress, Hook::TcEgress];
const XDP: [Hook; 2] = [Hook::Xdp(XdpMode::Native), Hook::Xdp(XdpMode::Generic)];

fn problems(definition: &str, entry: &str, hook: Hook) -> Vec<Problem> {
    check(&Definition::parse(definition).unwrap(), &inspect(&FIXTURE.0).unwrap(), entry, hook)
}

fn assert_refused(entry: &str, hooks: [Hook; 2], why: &str) {
    for hook in hooks {
        let found = problems(FLOWS, entry, hook);
        assert!(
            found.iter().any(Problem::blocks_loading),
            "{why}: {entry:?} on {} passed the check with {found:?}",
            hook.name()
        );
    }
}

#[test]
fn entries_that_only_read_and_count_pass() {
    for hook in TC {
        assert_eq!(problems(FLOWS, "reads_tc", hook), [], "{}", hook.name());
    }
    for hook in XDP {
        assert_eq!(problems(FLOWS, "reads_xdp", hook), [], "{}", hook.name());
    }
}

#[test]
fn a_btf_map_has_its_fields_compared() {
    let swapped = FLOWS.replace(r#"{"name": "packets", "type": "u64"}, {"name": "bytes", "type": "u64"}"#, r#"{"name": "bytes", "type": "u64"}, {"name": "packets", "type": "u64"}"#);
    let found = problems(&swapped, "reads_tc", Hook::TcIngress);
    assert!(matches!(&found[..], [Problem::BtfMismatch { part: "value", .. }]), "{found:?}");
}

#[test]
fn a_legacy_map_says_its_fields_were_not_compared() {
    let legacy = FLOWS.replace(r#""map": "FLOWS""#, r#""map": "LEGACY""#);
    let found = problems(&legacy, "reads_tc", Hook::TcIngress);
    let [problem @ Problem::NoBtf(_)] = &found[..] else { panic!("{found:?}") };
    let message = problem.to_string();
    assert!(
        message.contains("order") && message.contains("offset"),
        "REVIEW B3: without BTF the warning must say that the order and offsets of the fields were not checked: {message}"
    );
}

#[test]
fn bpf_redirect_is_refused() {
    assert_refused("redirects", TC, "REVIEW B1: bpf_redirect sends the packet past nft and suricata");
}

#[test]
fn bpf_skb_store_bytes_is_refused() {
    assert_refused("stores_bytes", TC, "REVIEW B1: bpf_skb_store_bytes changes the packet");
}

#[test]
fn bpf_tail_call_is_refused() {
    assert_refused("tail_calls", TC, "REVIEW B1: bpf_tail_call runs a program that was not checked");
}

#[test]
fn xdp_tx_is_refused() {
    assert_refused("transmits", XDP, "REVIEW B1: XDP_TX sends the packet back before the core program sees it");
}

#[test]
fn bpf_redirect_from_xdp_is_refused() {
    assert_refused("xdp_redirects", XDP, "REVIEW B1: bpf_redirect from XDP skips the core program, nft and suricata");
}

#[test]
fn tcx_pass_is_refused() {
    assert_refused("returns_pass", TC, "REVIEW B2: TCX_PASS ends the TCX chain, so the programs after it do not run");
}

#[test]
fn tcx_drop_is_refused() {
    assert_refused("drops", TC, "REVIEW B1, B2: TCX_DROP drops the packet");
}

#[test]
fn an_xdp_devmap_program_is_refused() {
    assert_refused("on_devmap", XDP, "REVIEW B13: a program in section xdp/devmap cannot be attached to an interface");
}

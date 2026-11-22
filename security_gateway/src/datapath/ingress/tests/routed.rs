use super::packet::*;
use super::*;

const C: &str = "10.0.1.2:40000";
const S: &str = "10.0.2.2:80";

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn ipv4_ttl_is_decremented_and_the_header_checksum_stays_valid() {
    let mut core = core(Mode::Routed);
    trust(&mut core, Protocol::Tcp, C, S);
    for ttl in [64, 2, 255] {
        let mut frame = Frame::tcp(C, S, ACK);
        frame.set_ttl(ttl);
        let (ret, out) = run(&core, &frame);
        assert_eq!(ret, REDIRECT, "ttl {ttl}");
        let out = Frame { bytes: out, ..frame.clone() };
        assert_eq!(out.ttl(), ttl - 1);
        assert!(out.ipv4_checksum_is_valid(), "ttl {ttl}: checksum after the decrement");
        let mut expected = frame.clone();
        expected.set_ttl(ttl - 1);
        assert_eq!(out.bytes, expected.bytes, "only the ttl and checksum change");
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn ipv6_hop_limit_is_decremented() {
    let mut core = core(Mode::Routed);
    let (c, s) = ("[2001:db8:1::2]:40000", "[2001:db8:2::2]:80");
    trust(&mut core, Protocol::Tcp, c, s);
    let frame = Frame::tcp(c, s, ACK);
    let (ret, out) = run(&core, &frame);
    assert_eq!(ret, REDIRECT);
    let mut expected = frame.clone();
    expected.set_ttl(63);
    assert_eq!(out, expected.bytes);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_ttl_of_1_or_0_goes_to_the_kernel_unchanged_and_uncounted() {
    let mut core = core(Mode::Routed);
    let t = trust(&mut core, Protocol::Tcp, C, S);
    for ttl in [1, 0] {
        let mut frame = Frame::tcp(C, S, ACK);
        frame.set_ttl(ttl);
        let (ret, out) = run(&core, &frame);
        assert_eq!(ret, NEXT, "ttl {ttl}");
        assert_eq!(out, frame.bytes, "ttl {ttl}");
    }
    assert_eq!(flow(&mut core, &t).unwrap().original.packets, 0);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_hop_limit_of_1_goes_to_the_kernel() {
    let mut core = core(Mode::Routed);
    let (c, s) = ("[2001:db8:1::2]:40000", "[2001:db8:2::2]:80");
    trust(&mut core, Protocol::Tcp, c, s);
    let mut frame = Frame::tcp(c, s, ACK);
    frame.set_ttl(1);
    assert_eq!(run(&core, &frame).0, NEXT);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn bridge_mode_does_not_touch_the_ttl() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    let mut frame = Frame::tcp(C, S, ACK);
    frame.set_ttl(1);
    let (ret, out) = run(&core, &frame);
    assert_eq!(ret, REDIRECT);
    assert_eq!(out, frame.bytes);
}

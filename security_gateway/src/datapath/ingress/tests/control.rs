use super::packet::*;
use super::*;

const C: &str = "10.0.1.2:40000";
const S: &str = "10.0.2.2:80";

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_pure_syn_goes_to_the_kernel_and_ends_trust_in_both_directions() {
    let mut core = core(Mode::Bridge);
    let t = trust(&mut core, Protocol::Tcp, C, S);
    assert_eq!(run(&core, &Frame::tcp(C, S, SYN)).0, NEXT);
    assert!(flow(&mut core, &t).is_none());
    assert!(core.trusted().unwrap().is_empty(), "the reply direction is removed too");
    assert_eq!(run(&core, &Frame::tcp(S, C, ACK)).0, NEXT);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_pure_syn_from_the_server_side_ends_trust_too() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    assert_eq!(run(&core, &Frame::tcp(S, C, SYN)).0, NEXT);
    assert!(core.trusted().unwrap().is_empty());
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_syn_ack_goes_to_the_kernel_and_keeps_trust() {
    let mut core = core(Mode::Bridge);
    let t = trust(&mut core, Protocol::Tcp, C, S);
    assert_eq!(run(&core, &Frame::tcp(S, C, SYN | ACK)).0, NEXT);
    assert!(flow(&mut core, &t).is_some());
    assert_eq!(run(&core, &Frame::tcp(C, S, ACK)).0, REDIRECT);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn fin_and_rst_go_to_the_kernel() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    for flags in [FIN | ACK, FIN, RST, RST | ACK] {
        assert_eq!(run(&core, &Frame::tcp(C, S, flags)).0, NEXT, "flags {flags:#04x}");
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_fin_ends_trust() {
    let mut core = core(Mode::Bridge);
    let t = trust(&mut core, Protocol::Tcp, C, S);
    run(&core, &Frame::tcp(C, S, FIN | ACK));
    assert!(flow(&mut core, &t).is_none(), "REVIEW A6: trust stays after a FIN");
    assert_eq!(run(&core, &Frame::tcp(S, C, ACK)).0, NEXT, "REVIEW A6: packets after a FIN skip inspection");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_rst_ends_trust() {
    let mut core = core(Mode::Bridge);
    let t = trust(&mut core, Protocol::Tcp, C, S);
    run(&core, &Frame::tcp(S, C, RST));
    assert!(flow(&mut core, &t).is_none(), "REVIEW A6: trust stays after an RST");
    assert_eq!(run(&core, &Frame::tcp(C, S, ACK)).0, NEXT, "REVIEW A6: packets after an RST skip inspection");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn udp_has_no_control_packets() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Udp, C, S);
    let mut frame = Frame::udp(C, S);
    frame.bytes[frame.l4 + 13] = SYN;
    assert_eq!(run(&core, &frame).0, REDIRECT, "a UDP payload byte that looks like TCP flags");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_trust_written_after_the_connection_closed_is_not_used() {
    let mut core = core(Mode::Bridge);
    for frame in [Frame::tcp(C, S, FIN | ACK), Frame::tcp(S, C, FIN | ACK), Frame::tcp(C, S, ACK)] {
        assert_eq!(run(&core, &frame).0, NEXT, "the close goes through the kernel");
    }
    trust(&mut core, Protocol::Tcp, C, S);
    assert_eq!(run(&core, &Frame::tcp(S, C, ACK)).0, NEXT, "NOTE T3: packets of a connection that closed before its trust was written take the fast path");
}

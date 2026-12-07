use super::packet::*;
use super::*;

const C: &str = "10.0.1.2:40000";
const S: &str = "10.0.2.2:80";

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn frames_cut_inside_the_l4_header_go_to_the_kernel() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    for keep in [2, 12] {
        let mut frame = Frame::tcp(C, S, ACK);
        frame.bytes.truncate(frame.l4 + keep);
        assert_eq!(run(&core, &frame).0, NEXT, "{keep} bytes of TCP header");
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn ethernet_padding_after_the_ipv4_packet_is_allowed() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    let mut frame = Frame::tcp(C, S, ACK);
    frame.bytes.extend([0; 10]);
    assert_eq!(run(&core, &frame).0, REDIRECT);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_ipv4_packet_longer_than_the_frame_is_not_redirected() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    let mut frame = Frame::tcp(C, S, ACK);
    frame.set_ipv4_total_length(frame.ipv4_total_length() + 100);
    assert_eq!(run(&core, &frame).0, NEXT, "REVIEW A7: a truncated packet was redirected");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_ipv4_header_length_below_5_is_not_redirected() {
    let mut core = core(Mode::Bridge);
    // With IHL 4 the program looks for the ports 16 bytes into the IP header, at the
    // destination address 10.0.2.2: as ports that is 2560 → 514. Trust exactly that, so a
    // missing check shows up as a redirect.
    let (c, s) = ("10.0.1.2:2560", "10.0.2.2:514");
    trust(&mut core, Protocol::Tcp, c, s);
    let mut frame = Frame::tcp(c, s, ACK);
    frame.set_version_and_ihl(0x44);
    assert_eq!(run(&core, &frame).0, NEXT, "REVIEW A7: a packet with IHL 4 was redirected");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_ipv4_ethertype_with_another_ip_version_is_not_redirected() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    let mut frame = Frame::tcp(C, S, ACK);
    frame.set_version_and_ihl(0x65);
    assert_eq!(run(&core, &frame).0, NEXT, "REVIEW A7: version 6 in an IPv4 frame was redirected");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_ipv6_packet_longer_than_the_frame_is_not_redirected() {
    let mut core = core(Mode::Bridge);
    let (c, s) = ("[2001:db8:1::2]:40000", "[2001:db8:2::2]:80");
    trust(&mut core, Protocol::Tcp, c, s);
    let mut frame = Frame::tcp(c, s, ACK);
    frame.set_ipv6_payload_length(frame.ipv6_payload_length() + 100);
    assert_eq!(run(&core, &frame).0, NEXT, "REVIEW A7: a truncated IPv6 packet was redirected");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_ipv4_total_length_that_ends_inside_the_tcp_header_is_not_redirected() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    let mut frame = Frame::tcp(C, S, ACK);
    frame.set_ipv4_total_length(20 + 10);
    assert_eq!(run(&core, &frame).0, NEXT, "REVIEW A7: the kernel would drop a TCP header cut by the total length");
}

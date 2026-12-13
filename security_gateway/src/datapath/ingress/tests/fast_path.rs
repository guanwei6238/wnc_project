use super::packet::*;
use super::*;

const C: &str = "10.0.1.2:40000";
const S: &str = "10.0.2.2:80";

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_untrusted_connection_goes_to_the_kernel() {
    let core = core(Mode::Bridge);
    let (ret, _) = run(&core, &Frame::tcp(C, S, ACK));
    assert_eq!(ret, NEXT);
    assert_eq!((core.packets().unwrap(), core.redirected().unwrap()), (1, 0));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_trusted_tcp_connection_is_redirected_in_both_directions_and_counted() {
    let mut core = core(Mode::Bridge);
    let t = trust(&mut core, Protocol::Tcp, C, S);
    let original = Frame::tcp(C, S, ACK);
    let reply = Frame::tcp(S, C, ACK);
    assert_eq!(run(&core, &original).0, REDIRECT, "original direction");
    assert_eq!(run(&core, &reply).0, REDIRECT, "reply direction");
    assert_eq!(run(&core, &reply).0, REDIRECT, "reply direction again");
    let f = flow(&mut core, &t).unwrap();
    assert_eq!((f.original.packets, f.original.bytes), (1, original.bytes.len() as u64));
    assert_eq!((f.reply.packets, f.reply.bytes), (2, 2 * reply.bytes.len() as u64));
    assert!(f.original.last_ns > 0);
    assert_eq!((core.packets().unwrap(), core.redirected().unwrap()), (3, 3));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_trusted_udp_connection_is_redirected() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Udp, "10.0.1.2:5353", "10.0.2.2:53");
    assert_eq!(run(&core, &Frame::udp("10.0.1.2:5353", "10.0.2.2:53")).0, REDIRECT);
    assert_eq!(run(&core, &Frame::udp("10.0.2.2:53", "10.0.1.2:5353")).0, REDIRECT);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_trusted_ipv6_connection_is_redirected() {
    let mut core = core(Mode::Bridge);
    let (c, s) = ("[2001:db8:1::2]:40000", "[2001:db8:2::2]:80");
    trust(&mut core, Protocol::Tcp, c, s);
    assert_eq!(run(&core, &Frame::tcp(c, s, ACK)).0, REDIRECT);
    assert_eq!(run(&core, &Frame::tcp(s, c, ACK)).0, REDIRECT);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_trust_covers_only_its_own_five_tuple() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    assert_eq!(run(&core, &Frame::tcp("10.0.1.2:40001", S, ACK)).0, NEXT, "another source port");
    assert_eq!(run(&core, &Frame::tcp(C, "10.0.2.3:80", ACK)).0, NEXT, "another destination");
    assert_eq!(run(&core, &Frame::udp(C, S)).0, NEXT, "UDP on the same addresses and ports");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn bridge_mode_leaves_the_packet_unchanged() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    let frame = Frame::tcp(C, S, ACK);
    let (ret, out) = run(&core, &frame);
    assert_eq!(ret, REDIRECT);
    assert_eq!(out, frame.bytes);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn without_a_peer_trusted_packets_go_to_the_kernel_uncounted() {
    let mut core = CoreProgram::load(&[], Mode::Bridge).unwrap();
    let t = trust(&mut core, Protocol::Tcp, C, S);
    assert_eq!(run(&core, &Frame::tcp(C, S, ACK)).0, NEXT);
    assert_eq!(flow(&mut core, &t).unwrap().original.packets, 0);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn untrusted_packets_after_untrust_go_to_the_kernel() {
    let mut core = core(Mode::Bridge);
    let t = trust(&mut core, Protocol::Tcp, C, S);
    assert!(core.untrust(&t).unwrap());
    assert_eq!(run(&core, &Frame::tcp(C, S, ACK)).0, NEXT);
    assert_eq!(run(&core, &Frame::tcp(S, C, ACK)).0, NEXT);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn protocols_other_than_tcp_and_udp_go_to_the_kernel() {
    let core = core(Mode::Bridge);
    for protocol in [1, 47, 132] {
        assert_eq!(run(&core, &Frame::ip(C, S, protocol)).0, NEXT, "protocol {protocol}");
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn multicast_frames_go_to_the_kernel() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Udp, "10.0.1.2:5353", "10.0.2.2:5353");
    let mut frame = Frame::udp("10.0.1.2:5353", "10.0.2.2:5353");
    frame.set_multicast_destination();
    assert_eq!(run(&core, &frame).0, NEXT);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn ipv4_fragments_go_to_the_kernel() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Udp, "10.0.1.2:5000", "10.0.2.2:6000");
    for (field, what) in [(0x2000, "more fragments"), (0x0001, "offset 8"), (0x4000 | 0x00b9, "DF and offset")] {
        let mut frame = Frame::udp("10.0.1.2:5000", "10.0.2.2:6000");
        frame.set_ipv4_fragment(field);
        assert_eq!(run(&core, &frame).0, NEXT, "{what}");
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn vlan_tags_in_the_frame_go_to_the_kernel() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, C, S);
    let mut frame = Frame::tcp(C, S, ACK);
    frame.add_vlan_tag(10);
    assert_eq!(run(&core, &frame).0, NEXT);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn ipv6_extension_headers_go_to_the_kernel() {
    let mut core = core(Mode::Bridge);
    let (c, s) = ("[2001:db8:1::2]:40000", "[2001:db8:2::2]:80");
    trust(&mut core, Protocol::Tcp, c, s);
    for next in [0, 43, 44, 60] {
        let mut frame = Frame::tcp(c, s, ACK);
        frame.set_ipv6_next_header(next);
        assert_eq!(run(&core, &frame).0, NEXT, "next header {next}");
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn ipv4_options_are_skipped_to_find_the_ports() {
    let mut core = core(Mode::Bridge);
    let t = trust(&mut core, Protocol::Tcp, C, S);
    for words in [1, 10] {
        let mut frame = Frame::tcp(C, S, ACK);
        frame.add_ipv4_options(words);
        assert!(frame.ipv4_checksum_is_valid());
        assert_eq!(run(&core, &frame).0, REDIRECT, "{words} option words");
    }
    let mut syn = Frame::tcp(C, S, SYN);
    syn.add_ipv4_options(2);
    assert_eq!(run(&core, &syn).0, NEXT, "the flags are found after the options too");
    assert!(flow(&mut core, &t).is_none());
}

/// LAN is interface 2 and WAN is loopback, where BPF_PROG_TEST_RUN delivers every packet, so both
/// packets here arrive from the WAN side.
#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn a_packet_with_the_lan_host_s_address_that_arrives_on_wan_goes_to_the_kernel() {
    let mut core = CoreProgram::load(&[OTHER_PORT, LOOPBACK], Mode::Bridge).unwrap();
    trust(&mut core, Protocol::Tcp, C, S);
    assert_eq!(run(&core, &Frame::tcp(S, C, ACK)).0, REDIRECT, "test setup: the server's reply arrives on WAN");
    assert_eq!(run(&core, &Frame::tcp(C, S, ACK)).0, NEXT, "NOTE T6: a packet with the LAN host's source address that arrives on WAN is redirected into the LAN");
}

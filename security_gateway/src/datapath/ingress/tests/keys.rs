use super::packet::*;
use super::*;

#[test]
fn keys_hold_the_packet_bytes_and_convert_back() {
    let t = tuple(Protocol::Tcp, "10.0.1.2:40000", "10.0.2.2:5001");
    let key = key_of(&t).unwrap();
    assert_eq!(key.saddr[0].to_ne_bytes(), [10, 0, 1, 2]);
    assert_eq!(key.sport.to_ne_bytes(), 40000u16.to_be_bytes());
    assert_eq!(key.proto, 6);
    assert_eq!(tuple_of(&key), Some(t));
    let v6 = tuple(Protocol::Udp, "[2001:db8::1]:53", "[2001:db8::2]:4000");
    assert_eq!(tuple_of(&key_of(&v6).unwrap()), Some(v6));
}

#[test]
fn only_tcp_and_udp_can_be_trusted() {
    let icmp = tuple(Protocol::Other(1), "10.0.1.2:0", "10.0.2.2:0");
    assert_eq!(
        key_of(&icmp).unwrap_err().to_string(),
        "only TCP and UDP connections can be trusted, not 1"
    );
}

const V4: (&str, &str) = ("10.0.1.2:40000", "10.0.2.2:80");
const V6_SAME_WORDS: (&str, &str) = ("[a00:102::]:40000", "[a00:202::]:80");

#[test]
fn an_ipv6_key_whose_low_words_are_zero_differs_from_the_ipv4_key() {
    let v4 = key_of(&tuple(Protocol::Tcp, V4.0, V4.1)).unwrap();
    let v6 = key_of(&tuple(Protocol::Tcp, V6_SAME_WORDS.0, V6_SAME_WORDS.1)).unwrap();
    assert!(v4 != v6, "REVIEW A3: 10.0.1.2 and a00:102:: give the same trust key");
}

#[test]
fn an_ipv6_key_whose_low_words_are_zero_converts_back_to_ipv6() {
    let v6 = tuple(Protocol::Tcp, V6_SAME_WORDS.0, V6_SAME_WORDS.1);
    assert_eq!(tuple_of(&key_of(&v6).unwrap()), Some(v6), "REVIEW A3: shown as an IPv4 connection");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_ipv6_packet_does_not_hit_an_ipv4_trust() {
    let mut core = core(Mode::Bridge);
    trust(&mut core, Protocol::Tcp, V4.0, V4.1);
    let (ret, _) = run(&core, &Frame::tcp(V6_SAME_WORDS.0, V6_SAME_WORDS.1, ACK));
    assert_eq!(ret, NEXT, "REVIEW A3: an IPv6 packet was redirected by an IPv4 connection's trust");
}

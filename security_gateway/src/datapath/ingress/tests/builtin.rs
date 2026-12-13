use super::packet::*;
use super::*;
use crate::kernel::bpf::user::{Ring, Table};

const C: &str = "10.0.1.2:40000";
const S: &str = "10.0.2.2:80";

fn with_builtins(mode: Mode, outputs: &[Output]) -> CoreProgram {
    CoreProgram::load_with(&[LOOPBACK, OTHER_PORT], mode, outputs, None).unwrap()
}

/// Frames that take each path of the fast path, with the trust they run under.
fn frames() -> Vec<(&'static str, Frame)> {
    let mut options = Frame::tcp(C, S, ACK);
    options.add_ipv4_options(2);
    let mut ttl1 = Frame::tcp(C, S, ACK);
    ttl1.set_ttl(1);
    let mut short = Frame::tcp(C, S, ACK);
    short.set_ipv4_total_length(10);
    let mut multicast = Frame::udp(C, S);
    multicast.set_multicast_destination();
    vec![
        ("trusted ack", Frame::tcp(C, S, ACK)),
        ("trusted reply", Frame::tcp(S, C, ACK)),
        ("trusted udp", Frame::udp("10.0.1.2:5353", "10.0.2.2:53")),
        ("trusted ipv6", Frame::tcp("[2001:db8:1::2]:40000", "[2001:db8:2::2]:80", ACK)),
        ("untrusted", Frame::tcp("10.0.1.2:40001", S, ACK)),
        ("ip options", options),
        ("ttl 1", ttl1),
        ("short total length", short),
        ("multicast", multicast),
        ("syn-ack", Frame::tcp(S, C, SYN | ACK)),
        ("fin", Frame::tcp(C, S, FIN | ACK)),
        ("after fin", Frame::tcp(C, S, ACK)),
    ]
}

fn trust_all(core: &mut CoreProgram) {
    trust(core, Protocol::Tcp, C, S);
    trust(core, Protocol::Udp, "10.0.1.2:5353", "10.0.2.2:53");
    trust(core, Protocol::Tcp, "[2001:db8:1::2]:40000", "[2001:db8:2::2]:80");
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn with_every_builtin_feature_on_the_fast_path_gives_the_same_results() {
    for mode in [Mode::Bridge, Mode::Routed] {
        let mut plain = core(mode);
        let mut featured = with_builtins(mode, &Output::ALL);
        trust_all(&mut plain);
        trust_all(&mut featured);
        for (what, frame) in frames() {
            assert_eq!(run(&featured, &frame), run(&plain, &frame), "{mode:?}: {what}");
        }
        assert_eq!(featured.packets().unwrap(), plain.packets().unwrap());
        assert_eq!(featured.redirected().unwrap(), plain.redirected().unwrap());
    }
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn the_builtin_maps_fill_from_the_packets() {
    let mut core = with_builtins(Mode::Bridge, &Output::ALL);
    trust(&mut core, Protocol::Tcp, C, S);
    let mut sent = 0;
    for i in 0..20u16 {
        let client = format!("10.0.1.2:{}", 41000 + i % 2);
        run(&core, &Frame::tcp(&client, S, ACK));
        run(&core, &Frame::tcp(S, &client, ACK));
        sent += 2;
    }
    for client in ["10.0.1.2:41000", "10.0.1.2:41001"] {
        run(&core, &Frame::tcp(client, S, FIN | ACK));
        run(&core, &Frame::tcp(S, client, FIN | ACK));
        sent += 2;
    }
    let ring = |core: &mut CoreProgram, map: &str| {
        let mut ring = Ring::from_map(core.take_map(map).unwrap(), map).unwrap();
        ring.drain(usize::MAX).len()
    };
    let table = |core: &mut CoreProgram, map: &str, key: usize, value: usize, per_cpu: bool| {
        let mut table = Table::from_map(core.take_map(map).unwrap(), map, key, value, per_cpu).unwrap();
        table.read(1 << 20).unwrap();
        table.len()
    };
    assert_eq!(ring(&mut core, "PP_EVENTS"), sent, "perpacket: one record per packet");
    assert_eq!(ring(&mut core, "WINDOWS"), sent / 10, "window: one record per 10 packets");
    assert_eq!(ring(&mut core, "FN_EVENTS"), 2 * 5, "firstn: the first 5 packets of each flow (both directions are one flow)");
    assert!(ring(&mut core, "LD_EVENTS") > 0, "ladder: records at packet 2, 4, 8, ...");
    assert_eq!(ring(&mut core, "FL_ENDED"), 2, "flowend: one record per flow ended by FIN");
    assert!(table(&mut core, "TW_COUNTS", 12, 16, true) > 0, "timewindow counts");
    assert!(ring(&mut core, "CE_ENDED") <= 2, "connend: at most one record per connection");
    assert!(matches!(core.take_map("TRUST"), Err(TakeMapError::CoreMap(_))));
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn each_builtin_output_alone_passes_the_verifier() {
    for output in Output::ALL {
        for mode in [Mode::Bridge, Mode::Routed] {
            let core = CoreProgram::load_with(&[LOOPBACK, OTHER_PORT], mode, &[output], None);
            assert!(core.is_ok(), "{output} ({mode:?}): {}", core.err().unwrap());
        }
    }
}

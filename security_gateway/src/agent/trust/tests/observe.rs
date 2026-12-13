use super::*;

#[test]
fn trusts_after_enough_time_and_packets_each_way() {
    let mut a = agent();
    let t0 = Instant::now();
    assert_eq!(a.observe(&[conn(1, tcp(), (3, 2), 0)], t0), []);
    assert_eq!(a.observe(&[conn(1, tcp(), (30, 30), 0)], after(t0, 4)), [], "too early");
    assert_eq!(
        a.observe(&[conn(1, tcp(), (30, 30), 0)], after(t0, 5)),
        [Decision::Trust { tuple: tcp(), packets: (27, 28) }]
    );
}

#[test]
fn needs_packets_in_both_directions() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    assert_eq!(a.observe(&[conn(1, tcp(), (500, 9), 0)], after(t0, 10)), []);
    assert_eq!(a.observe(&[conn(1, tcp(), (500, 10), 0)], after(t0, 11)).len(), 1);
}

#[test]
fn tcp_must_be_established_but_udp_needs_no_state() {
    let mut a = agent();
    let t0 = Instant::now();
    let mut half_open = conn(1, tcp(), (0, 0), 0);
    half_open.tcp_state = Some(TcpState::SynSent);
    let udp = tuple(Protocol::Udp, "10.0.1.2:5353", "10.0.2.2:53");
    a.observe(&[half_open.clone(), conn(2, udp, (0, 0), 0)], t0);
    half_open.original_counters = Some(Counters { packets: 50, bytes: 0 });
    half_open.reply_counters = Some(Counters { packets: 50, bytes: 0 });
    let decisions = a.observe(&[half_open, conn(2, udp, (50, 50), 0)], after(t0, 10));
    assert_eq!(decisions, [Decision::Trust { tuple: udp, packets: (50, 50) }]);
}

#[test]
fn ignores_protocols_without_ports() {
    let mut a = agent();
    let t0 = Instant::now();
    let icmp = tuple(Protocol::Other(1), "10.0.1.2:0", "10.0.2.2:0");
    a.observe(&[conn(1, icmp, (0, 0), 0)], t0);
    assert_eq!(a.observe(&[conn(1, icmp, (99, 99), 0)], after(t0, 10)), []);
}

#[test]
fn connections_without_counters_are_never_trusted() {
    let mut a = agent();
    let t0 = Instant::now();
    let mut c = conn(1, tcp(), (0, 0), 0);
    c.original_counters = None;
    c.reply_counters = None;
    a.observe(std::slice::from_ref(&c), t0);
    assert_eq!(a.observe(&[c], after(t0, 60)), []);
}

#[test]
fn watching_starts_over_when_inspection_resumes() {
    let mut a = TrustAgent::new(POLICY);
    let t0 = Instant::now();
    assert_eq!(a.observe(&[conn(1, tcp(), (100, 100), 0)], t0), [], "suricata is not inspecting yet");
    assert_eq!(a.observe(&[conn(1, tcp(), (200, 200), 0)], after(t0, 10)), []);
    a.set_inspecting(true);
    a.observe(&[conn(1, tcp(), (205, 205), 0)], after(t0, 11));
    assert_eq!(a.observe(&[conn(1, tcp(), (209, 209), 0)], after(t0, 20)), [], "packets seen before inspection do not count");
    assert_eq!(
        a.observe(&[conn(1, tcp(), (215, 216), 0)], after(t0, 21)),
        [Decision::Trust { tuple: tcp(), packets: (15, 16) }]
    );
}

#[test]
fn a_stop_of_suricata_forgets_what_was_watched() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    a.set_inspecting(false);
    a.set_inspecting(true);
    a.observe(&[conn(1, tcp(), (50, 50), 0)], after(t0, 10));
    assert_eq!(a.observe(&[conn(1, tcp(), (60, 60), 0)], after(t0, 11)), [], "watching restarted at 10 s");
}

#[test]
fn nothing_new_is_trusted_while_alerts_are_not_current() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    a.set_alerts_current(false);
    assert_eq!(a.observe(&[conn(1, tcp(), (50, 50), 0)], after(t0, 10)), [], "paused");
    a.set_alerts_current(true);
    assert_eq!(a.observe(&[conn(1, tcp(), (60, 60), 0)], after(t0, 11)), [], "watching restarted at 10 s");
    assert_eq!(
        a.observe(&[conn(1, tcp(), (70, 70), 0)], after(t0, 15)),
        [Decision::Trust { tuple: tcp(), packets: (20, 20) }]
    );
}

#[test]
fn trust_expires_after_the_ttl_and_the_connection_is_watched_again() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    a.observe(&[conn(1, tcp(), (20, 20), 0)], after(t0, 5));
    assert_eq!(a.observe(&[conn(1, tcp(), (20, 20), 0)], after(t0, 64)), []);
    assert_eq!(
        a.observe(&[conn(1, tcp(), (20, 20), 0)], after(t0, 65)),
        [Decision::Expire { tuple: tcp() }]
    );
    assert_eq!(a.observe(&[conn(1, tcp(), (25, 25), 0)], after(t0, 70)), [], "needs new packets");
    assert_eq!(a.observe(&[conn(1, tcp(), (30, 30), 0)], after(t0, 71)).len(), 1);
}

#[test]
fn ended_connections_are_forgotten() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    a.observe(&[], after(t0, 1));
    assert!(a.tracked.is_empty());
}

#[test]
fn a_trusted_connection_missing_from_conntrack_is_kept_until_the_ttl() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    assert_eq!(a.observe(&[conn(1, tcp(), (20, 20), 0)], after(t0, 5)).len(), 1);
    assert_eq!(a.observe(&[], after(t0, 30)), [], "trusted packets skip conntrack, so its entry may time out");
    assert_eq!(a.observe(&[], after(t0, 65)), [Decision::Expire { tuple: tcp() }]);
    assert!(a.tracked.is_empty());
}

#[test]
fn a_new_conntrack_entry_keeps_the_trust_until_the_ttl() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    assert_eq!(a.observe(&[conn(1, tcp(), (20, 20), 0)], after(t0, 5)).len(), 1);
    assert_eq!(a.observe(&[conn(2, tcp(), (1, 0), 0)], after(t0, 30)), [], "a control packet made a new entry");
    assert_eq!(
        a.observe(&[conn(2, tcp(), (1, 0), 0)], after(t0, 65)),
        [Decision::Expire { tuple: tcp() }]
    );
}

#[test]
fn a_trust_lasts_no_longer_than_its_ttl_when_checks_are_further_apart() {
    use super::privd::{FakePrivd, checked, holds};
    // ttl = 10 with check_interval = 60 passes the config's bounds.
    let policy = TrustPolicy { min_packets: 1, min_age: Duration::from_secs(1), ttl: Duration::from_secs(10) };
    let (mut a, mut privd, t0) = (TrustAgent::new(policy), FakePrivd::default(), Instant::now());
    a.set_inspecting(true);
    let (mut since, mut longest) = (None, 0);
    // What run does: one check every check_interval, while the connection keeps sending.
    for s in (0..=600).step_by(60) {
        privd.connections = vec![conn(1, tcp(), (s, s), 0)];
        checked(&mut a, &mut privd, after(t0, s));
        match (holds(&privd, &tcp()), since) {
            (true, None) => since = Some(s),
            (false, Some(start)) => {
                longest = longest.max(s - start);
                since = None;
            }
            _ => {}
        }
    }
    assert!(longest <= 10, "NOTE S3: ttl is 10 s but the trust lasted {longest} s");
}

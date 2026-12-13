use super::*;

#[test]
fn an_alert_while_watching_means_never_trusted() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    assert_eq!(a.alert(&alert_on(&tcp(), 7), after(t0, 1)), None);
    assert_eq!(a.observe(&[conn(1, tcp(), (99, 99), 0)], after(t0, 30)), []);
}

#[test]
fn an_alert_from_the_other_direction_counts_too() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    let reverse = FiveTuple::new(Protocol::Tcp, tcp().dst(), tcp().src()).unwrap();
    a.alert(&alert_on(&reverse, 7), after(t0, 1));
    assert_eq!(a.observe(&[conn(1, tcp(), (99, 99), 0)], after(t0, 30)), []);
}

#[test]
fn an_alert_before_the_connection_is_seen_still_counts() {
    let mut a = agent();
    let t0 = Instant::now();
    a.alert(&alert_on(&tcp(), 7), t0);
    a.observe(&[conn(1, tcp(), (0, 0), 0)], after(t0, 1));
    assert_eq!(a.observe(&[conn(1, tcp(), (99, 99), 0)], after(t0, 30)), []);
}

#[test]
fn an_alert_on_a_trusted_connection_revokes_it() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    a.observe(&[conn(1, tcp(), (20, 20), 0)], after(t0, 5));
    assert_eq!(
        a.alert(&alert_on(&tcp(), 2001), after(t0, 6)),
        Some(Decision::Revoke {
            tuple: tcp(),
            sid: 2001,
            signature: "test".into(),
            flow_id: Some(42),
        })
    );
    assert_eq!(a.observe(&[conn(1, tcp(), (99, 99), 0)], after(t0, 100)), [], "never trusted again");
}

#[test]
fn a_new_connection_with_the_same_tuple_starts_over() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    a.alert(&alert_on(&tcp(), 7), after(t0, 1));
    a.observe(&[conn(2, tcp(), (0, 0), 0)], after(t0, 700));
    assert_eq!(
        a.observe(&[conn(2, tcp(), (10, 10), 0)], after(t0, 705)).len(),
        1,
        "the old alert is forgotten after 10 minutes and the new entry is watched from the start"
    );
}

#[test]
fn trust_given_before_a_pause_still_expires_and_can_be_revoked() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[conn(1, tcp(), (0, 0), 0)], t0);
    assert_eq!(a.observe(&[conn(1, tcp(), (20, 20), 0)], after(t0, 5)).len(), 1);
    a.set_alerts_current(false);
    assert!(matches!(a.alert(&alert_on(&tcp(), 7), after(t0, 6)), Some(Decision::Revoke { sid: 7, .. })));
}

#[test]
fn an_alert_is_remembered_even_when_many_others_came_first() {
    let mut a = agent();
    let t0 = Instant::now();
    for port in 0..MAX_ALERTED as u16 {
        let scanned = tuple(Protocol::Tcp, &format!("192.0.2.1:{}", 1024 + port), "198.51.100.1:80");
        a.alert(&alert_on(&scanned, 1), t0);
    }
    a.alert(&alert_on(&tcp(), 7), after(t0, 1));
    a.observe(&[conn(1, tcp(), (0, 0), 0)], after(t0, 2));
    assert_eq!(
        a.observe(&[conn(1, tcp(), (99, 99), 0)], after(t0, 30)),
        [],
        "REVIEW C5: suricata alerted on this connection before it was watched, after {MAX_ALERTED} alerts on others"
    );
}

#[test]
fn a_host_whose_trust_was_revoked_is_not_trusted_again_on_the_same_terms() {
    use super::privd::{FakePrivd, checked, holds};
    let (mut a, mut privd, t0) = (agent(), FakePrivd::default(), Instant::now());
    privd.connections = vec![conn(1, tcp(), (0, 0), 0)];
    checked(&mut a, &mut privd, t0);
    privd.connections = vec![conn(1, tcp(), (20, 20), 0)];
    checked(&mut a, &mut privd, after(t0, 5));
    a.on_alert(&alert_on(&tcp(), 9000002), &mut privd, after(t0, 6));
    assert!(!holds(&privd, &tcp()), "test setup: the alert revoked the trust");
    // The same client and server, one source port later.
    let again = tuple(Protocol::Tcp, "10.0.1.2:40001", "10.0.2.2:5001");
    privd.connections = vec![conn(2, again, (0, 0), 0)];
    checked(&mut a, &mut privd, after(t0, 7));
    privd.connections = vec![conn(2, again, (10, 10), 0)];
    checked(&mut a, &mut privd, after(t0, 12));
    assert!(!holds(&privd, &again), "NOTE T4: 6 s after the alert the same host is trusted again with the same thresholds");
}

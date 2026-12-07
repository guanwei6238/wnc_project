use super::*;

/// A port forward: srv 10.0.2.2 reaches 10.0.2.1:21500, which gw translates to cli 10.0.1.2:21500.
fn port_forward(packets: (u64, u64)) -> Connection {
    let mut c = conn(1, tuple(Protocol::Udp, "10.0.2.2:21400", "10.0.2.1:21500"), packets, 0);
    c.reply = tuple(Protocol::Udp, "10.0.1.2:21500", "10.0.2.2:21400");
    c
}

/// What Suricata sees of the port forward: the addresses after NAT.
fn after_nat() -> FiveTuple {
    tuple(Protocol::Udp, "10.0.2.2:21400", "10.0.1.2:21500")
}

fn alert_after_nat() -> Alert {
    Alert { protocol: "UDP".into(), ..alert_on(&after_nat(), 9) }
}

#[test]
fn a_connection_is_translated_when_its_reply_is_not_the_original_turned_around() {
    assert!(port_forward((0, 0)).translated());
    assert!(!conn(1, tcp(), (0, 0), 0).translated());
}

#[test]
fn a_translated_connection_is_not_trusted_when_the_backend_skips_nat() {
    let mut a = agent();
    let t0 = Instant::now();
    a.observe(&[port_forward((0, 0))], t0);
    assert_eq!(
        a.observe(&[port_forward((50, 50))], after(t0, 10)),
        [],
        "REVIEW A1: the tc backend would send the trusted packets untranslated"
    );
    assert_eq!(a.counts.translated, 1);
}

#[test]
fn a_translated_connection_is_trusted_when_the_backend_keeps_nat() {
    let mut a = agent();
    a.keeps_nat = true;
    let t0 = Instant::now();
    a.observe(&[port_forward((0, 0))], t0);
    assert_eq!(a.observe(&[port_forward((50, 50))], after(t0, 10)).len(), 1);
}

#[test]
fn an_alert_on_the_addresses_after_nat_refuses_the_connection() {
    let mut a = agent();
    a.keeps_nat = true;
    let t0 = Instant::now();
    a.observe(&[port_forward((0, 0))], t0);
    assert_eq!(a.alert(&alert_after_nat(), after(t0, 1)), None);
    assert_eq!(
        a.observe(&[port_forward((50, 50))], after(t0, 10)),
        [],
        "REVIEW A2: suricata alerted on the connection as it sees it after NAT"
    );
}

#[test]
fn an_alert_after_nat_that_came_before_the_connection_was_watched_refuses_it() {
    let mut a = agent();
    a.keeps_nat = true;
    let t0 = Instant::now();
    a.alert(&alert_after_nat(), t0);
    a.observe(&[port_forward((0, 0))], after(t0, 1));
    assert_eq!(a.observe(&[port_forward((50, 50))], after(t0, 10)), [], "REVIEW A2");
}

#[test]
fn an_alert_after_nat_revokes_a_trusted_connection() {
    let mut a = agent();
    a.keeps_nat = true;
    let t0 = Instant::now();
    a.observe(&[port_forward((0, 0))], t0);
    a.observe(&[port_forward((50, 50))], after(t0, 10));
    assert!(
        matches!(a.alert(&alert_after_nat(), after(t0, 11)), Some(Decision::Revoke { .. })),
        "REVIEW A2"
    );
}

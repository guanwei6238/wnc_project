use super::privd::{FakePrivd, checked, holds};
use super::*;

fn in_state(id: u32, t: FiveTuple, packets: (u64, u64), state: TcpState) -> Connection {
    Connection { tcp_state: Some(state), ..conn(id, t, packets, 0) }
}

#[test]
fn a_connection_that_closed_before_its_trust_is_written_is_not_trusted() {
    let (mut a, mut privd, t0) = (agent(), FakePrivd::default(), Instant::now());
    privd.connections = vec![conn(1, tcp(), (0, 0), 0)];
    checked(&mut a, &mut privd, t0);
    privd.connections = vec![conn(1, tcp(), (20, 20), 0)];
    a.check(&mut privd, after(t0, 5));
    assert!(!holds(&privd, &tcp()), "test setup: the trust waits for the EVE read");
    // Both sides send FIN between the decision and the EVE read: the core program has no entry to delete yet.
    privd.connections = vec![in_state(1, tcp(), (22, 22), TcpState::TimeWait)];
    a.alerts_read(&mut privd, after(t0, 5) + ALERT_LAG);
    assert!(!holds(&privd, &tcp()), "NOTE T3: the trust of a connection that already closed is written");
}

#[test]
fn a_trusted_connection_that_conntrack_sees_closed_is_untrusted_at_the_next_check() {
    let (mut a, mut privd, t0) = (agent(), FakePrivd::default(), Instant::now());
    privd.connections = vec![conn(1, tcp(), (0, 0), 0)];
    checked(&mut a, &mut privd, t0);
    privd.connections = vec![conn(1, tcp(), (20, 20), 0)];
    checked(&mut a, &mut privd, after(t0, 5));
    assert!(holds(&privd, &tcp()), "test setup: trusted");
    privd.connections = vec![in_state(1, tcp(), (22, 22), TcpState::Close)];
    checked(&mut a, &mut privd, after(t0, 10));
    assert!(!holds(&privd, &tcp()), "NOTE T3: a connection conntrack sees as closed stays trusted until its ttl");
}

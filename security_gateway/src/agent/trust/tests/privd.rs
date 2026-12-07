use std::collections::HashSet;

use crate::datapath::{TrustError, TrustedFlow};
use crate::kernel::{bpf::BpfError, conntrack::ConntrackError};
use super::*;

/// Stands in for the trust map: `map` is what the kernel would hold, `trusted` and `untrusted`
/// record the writes that succeeded. The `fail_*` switches make the matching call fail until
/// they are turned off.
#[derive(Default)]
pub(super) struct FakePrivd {
    pub connections: Vec<Connection>,
    pub map: HashSet<Key>,
    pub trusted: Vec<FiveTuple>,
    pub untrusted: Vec<FiveTuple>,
    pub fail_reads: bool,
    pub fail_trust: bool,
    pub fail_untrust: bool,
    pub keeps_nat: bool,
}

impl Privd for FakePrivd {
    fn forwarded_connections(&mut self) -> Result<Vec<Connection>, ConntrackError> {
        if self.fail_reads {
            return Err(ConntrackError::NoReply);
        }
        Ok(self.connections.clone())
    }

    fn trust(&mut self, tuple: &FiveTuple) -> Result<(), PrivdError> {
        if self.fail_trust {
            return Err(PrivdError::Trust(TrustError::Bpf(BpfError::MapFull { name: "TRUST" })));
        }
        self.map.insert(Key::of(tuple));
        self.trusted.push(*tuple);
        Ok(())
    }

    fn untrust(&mut self, tuple: &FiveTuple) -> Result<(), PrivdError> {
        if self.fail_untrust {
            let error = BpfError::Map { name: "TRUST", error: "Operation not permitted (os error 1)".into() };
            return Err(PrivdError::Trust(TrustError::Bpf(error)));
        }
        if !self.map.remove(&Key::of(tuple)) {
            return Err(PrivdError::NotTrusted);
        }
        self.untrusted.push(*tuple);
        Ok(())
    }

    fn trusted(&mut self) -> Result<Vec<TrustedFlow>, PrivdError> {
        Ok(Vec::new())
    }

    fn keeps_nat(&self) -> bool {
        self.keeps_nat
    }
}

/// A check, then the EVE read that lets the trusts it decided be written.
pub(super) fn checked(a: &mut TrustAgent, privd: &mut FakePrivd, now: Instant) {
    a.check(privd, now);
    a.alerts_read(privd, now + ALERT_LAG);
}

pub(super) fn holds(privd: &FakePrivd, t: &FiveTuple) -> bool {
    privd.map.contains(&Key::of(t))
}

/// An agent that trusted `tcp()` at 5 s through `privd`.
fn trusted_at_5s(privd: &mut FakePrivd, t0: Instant) -> TrustAgent {
    let mut a = agent();
    privd.connections = vec![conn(1, tcp(), (0, 0), 0)];
    checked(&mut a, privd, t0);
    privd.connections = vec![conn(1, tcp(), (20, 20), 0)];
    checked(&mut a, privd, after(t0, 5));
    assert!(holds(privd, &tcp()), "test setup: the connection should be trusted");
    a
}

#[test]
fn check_writes_trust_and_revokes_on_alerts() {
    let mut a = agent();
    let mut privd = FakePrivd {
        connections: vec![conn(1, tcp(), (0, 0), 0)],
        ..FakePrivd::default()
    };
    let t0 = Instant::now();
    checked(&mut a, &mut privd, t0);
    privd.connections[0] = conn(1, tcp(), (20, 20), 0);
    checked(&mut a, &mut privd, after(t0, 5));
    assert_eq!(privd.trusted, [tcp()]);
    a.on_alert(&alert_on(&tcp(), 9), &mut privd, after(t0, 6));
    assert_eq!(privd.untrusted, [tcp()]);
    assert_eq!(a.counts.revoked, 1);
}

#[test]
fn check_survives_a_failed_read() {
    let mut a = agent();
    let mut privd = FakePrivd {
        fail_reads: true,
        ..FakePrivd::default()
    };
    checked(&mut a, &mut privd, Instant::now());
    privd.fail_reads = false;
    checked(&mut a, &mut privd, Instant::now());
    assert!(!a.failing);
}

#[test]
fn a_trust_that_failed_is_tried_again() {
    let mut a = agent();
    let mut privd = FakePrivd { connections: vec![conn(1, tcp(), (0, 0), 0)], ..FakePrivd::default() };
    let t0 = Instant::now();
    checked(&mut a, &mut privd, t0);
    privd.connections = vec![conn(1, tcp(), (20, 20), 0)];
    privd.fail_trust = true;
    checked(&mut a, &mut privd, after(t0, 5));
    assert!(!holds(&privd, &tcp()));
    privd.fail_trust = false;
    for (secs, packets) in [(6, 40), (11, 60), (20, 80)] {
        privd.connections = vec![conn(1, tcp(), (packets, packets), 0)];
        checked(&mut a, &mut privd, after(t0, secs));
    }
    assert!(holds(&privd, &tcp()), "REVIEW A4: a trust that failed (the map was full) must be tried again");
}

#[test]
fn a_revocation_that_failed_is_tried_again() {
    let mut privd = FakePrivd::default();
    let t0 = Instant::now();
    let mut a = trusted_at_5s(&mut privd, t0);
    privd.fail_untrust = true;
    a.on_alert(&alert_on(&tcp(), 9), &mut privd, after(t0, 6));
    privd.fail_untrust = false;
    checked(&mut a, &mut privd, after(t0, 11));
    checked(&mut a, &mut privd, after(t0, 16));
    assert!(
        !holds(&privd, &tcp()),
        "REVIEW A4: suricata alerted on this connection, so a revocation that failed must be tried again"
    );
}

#[test]
fn an_expiry_that_failed_is_tried_again() {
    let mut privd = FakePrivd::default();
    let t0 = Instant::now();
    let mut a = trusted_at_5s(&mut privd, t0);
    privd.fail_untrust = true;
    checked(&mut a, &mut privd, after(t0, 65));
    privd.fail_untrust = false;
    checked(&mut a, &mut privd, after(t0, 70));
    checked(&mut a, &mut privd, after(t0, 75));
    assert!(!holds(&privd, &tcp()), "REVIEW A4: the ttl is over, so an expiry that failed must be tried again");
}

#[test]
fn an_alert_ends_a_trust_given_by_request() {
    let mut a = agent();
    let mut privd = FakePrivd { connections: vec![conn(1, tcp(), (3, 3), 0)], ..FakePrivd::default() };
    let t0 = Instant::now();
    checked(&mut a, &mut privd, t0);
    privd.trust(&tcp()).unwrap();
    a.on_alert(&alert_on(&tcp(), 9), &mut privd, after(t0, 1));
    checked(&mut a, &mut privd, after(t0, 6));
    assert!(!holds(&privd, &tcp()), "REVIEW C4: an alert must end a trust given by `wnc-gw trust add`");
}

#[test]
fn an_alert_read_before_the_trust_is_written_stops_it() {
    let mut a = agent();
    let mut privd = FakePrivd { connections: vec![conn(1, tcp(), (0, 0), 0)], ..FakePrivd::default() };
    let t0 = Instant::now();
    checked(&mut a, &mut privd, t0);
    privd.connections = vec![conn(1, tcp(), (20, 20), 0)];
    a.check(&mut privd, after(t0, 5));
    a.alerts_read(&mut privd, after(t0, 5));
    assert!(!holds(&privd, &tcp()), "REVIEW A9: trusted before an EVE read that started after the conntrack read");
    a.on_alert(&alert_on(&tcp(), 9), &mut privd, after(t0, 5));
    a.alerts_read(&mut privd, after(t0, 5) + ALERT_LAG);
    assert!(!holds(&privd, &tcp()), "REVIEW A9: the alert was read before the trust was written");
    assert!(privd.trusted.is_empty());
}

#[test]
fn a_trust_is_written_at_the_first_eve_read_that_starts_late_enough() {
    let mut a = agent();
    let mut privd = FakePrivd { connections: vec![conn(1, tcp(), (0, 0), 0)], ..FakePrivd::default() };
    let t0 = Instant::now();
    checked(&mut a, &mut privd, t0);
    privd.connections = vec![conn(1, tcp(), (20, 20), 0)];
    a.check(&mut privd, after(t0, 5));
    a.alerts_read(&mut privd, after(t0, 5) + ALERT_LAG - Duration::from_millis(1));
    assert!(!holds(&privd, &tcp()));
    a.alerts_read(&mut privd, after(t0, 5) + ALERT_LAG);
    assert!(holds(&privd, &tcp()));
}

#[test]
fn trusts_waiting_for_alerts_are_dropped_when_suricata_stops() {
    let mut a = agent();
    let mut privd = FakePrivd { connections: vec![conn(1, tcp(), (0, 0), 0)], ..FakePrivd::default() };
    let t0 = Instant::now();
    checked(&mut a, &mut privd, t0);
    privd.connections = vec![conn(1, tcp(), (20, 20), 0)];
    a.check(&mut privd, after(t0, 5));
    a.set_inspecting(false);
    a.alerts_read(&mut privd, after(t0, 6));
    assert!(!holds(&privd, &tcp()));
    assert!(a.tracked.is_empty(), "the connection is watched again from the start");
}

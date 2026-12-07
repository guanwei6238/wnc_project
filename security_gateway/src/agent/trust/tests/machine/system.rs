use std::collections::HashSet;

use proptest_state_machine::StateMachineTest;

use crate::datapath::firewall::FORWARDED_MARK;
use super::*;

pub(super) struct System {
    agent: TrustAgent,
    privd: FakePrivd,
    start: Instant,
}

fn alert(t: &FiveTuple, sid: u64) -> Alert {
    let mut alert = alert_on(t, sid);
    alert.protocol = if t.protocol() == Protocol::Udp { "UDP" } else { "TCP" }.into();
    alert
}

impl<S: Scenario> StateMachineTest for Machine<S> {
    type SystemUnderTest = System;
    type Reference = Self;

    fn init_test(_: &Model) -> System {
        System { agent: agent(), privd: FakePrivd::default(), start: Instant::now() }
    }

    fn apply(mut sys: System, m: &Model, step: Step) -> System {
        sys.privd.connections = m
            .conntrack
            .iter()
            .map(|(&slot, e)| conn(e.id, slot_tuple(slot, e.reversed), e.packets, FORWARDED_MARK))
            .collect();
        sys.privd.fail_trust = m.fail_trust;
        sys.privd.fail_untrust = m.fail_untrust;
        let now = sys.start + Duration::from_secs(m.now);
        match step {
            Step::Check => {
                let before = sys.privd.map.clone();
                sys.agent.check(&mut sys.privd, now);
                sys.agent.alerts_read(&mut sys.privd, now + ALERT_LAG);
                if !m.inspecting || !m.alerts_current {
                    let added: Vec<_> = sys.privd.map.difference(&before).collect();
                    assert!(
                        added.is_empty(),
                        "{}invariant 1: a check trusted {added:?} while suricata was not inspecting or its alerts were late",
                        S::REVIEW
                    );
                }
            }
            Step::Alert { slot, reversed } => sys.agent.on_alert(&alert(&slot_tuple(slot, reversed), 7), &mut sys.privd, now),
            Step::Inspecting(on) => sys.agent.set_inspecting(on),
            Step::AlertsCurrent(on) => sys.agent.set_alerts_current(on),
            Step::TrustByRequest { slot } => {
                let _ = sys.privd.trust(&slot_tuple(slot, m.conntrack[&slot].reversed));
            }
            Step::AlertFlood => {
                for port in 0..MAX_ALERTED as u16 {
                    let scanned = tuple(Protocol::Tcp, &format!("192.0.2.1:{}", 1024 + port), "198.51.100.1:80");
                    sys.agent.on_alert(&alert(&scanned, 1), &mut sys.privd, now);
                }
            }
            Step::Start { .. }
            | Step::Traffic { .. }
            | Step::End { .. }
            | Step::Wait { .. }
            | Step::Break { .. }
            | Step::Repair => {}
        }
        sys
    }

    fn check_invariants(sys: &System, m: &Model) {
        if !m.settled {
            return;
        }
        let map = &sys.privd.map;
        let alerted: HashSet<Key> = m.alerted.iter().map(|&slot| Key::of(&slot_tuple(slot, false))).collect();
        let leaked: Vec<_> = map.intersection(&alerted).collect();
        assert!(
            leaked.is_empty(),
            "{}invariant 3: suricata alerted on {leaked:?} but it is still in the trust map",
            S::REVIEW
        );
        let agent: HashSet<Key> = sys
            .agent
            .tracked
            .iter()
            .filter(|(_, t)| matches!(t.state, State::Trusted { .. }))
            .map(|(key, _)| *key)
            .collect();
        let unknown: Vec<_> = map.difference(&agent).collect();
        assert!(
            unknown.is_empty(),
            "{}invariant 6: {unknown:?} is in the trust map but the agent does not count it as trusted, \
             so neither an alert nor the ttl ends its trust",
            S::REVIEW
        );
        let missing: Vec<_> = agent.difference(map).collect();
        assert!(
            missing.is_empty(),
            "{}invariant 6: the agent counts {missing:?} as trusted but it is not in the trust map",
            S::REVIEW
        );
    }
}

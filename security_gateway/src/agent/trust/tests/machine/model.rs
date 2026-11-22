use std::collections::{BTreeMap, BTreeSet};

use proptest::{prelude::*, sample::select, strategy::Union};
use proptest_state_machine::ReferenceStateMachine;

use super::*;

/// The connections the tests use. Few on purpose, so starts, ends and alerts often meet the
/// same connection.
pub(super) const SLOTS: [(Protocol, &str, &str); 5] = [
    (Protocol::Tcp, "10.0.1.2:40000", "10.0.2.2:443"),
    (Protocol::Tcp, "10.0.1.3:40001", "10.0.2.2:443"),
    (Protocol::Tcp, "10.0.1.2:40002", "10.0.2.3:22"),
    (Protocol::Udp, "10.0.1.2:5353", "10.0.2.2:53"),
    (Protocol::Udp, "10.0.1.3:123", "10.0.2.4:123"),
];

/// Every test case stays below this many seconds, so no alert is forgotten (`ALERT_MEMORY`).
const SPAN: u64 = 550;

pub(super) fn slot_tuple(slot: usize, reversed: bool) -> FiveTuple {
    let (protocol, a, b) = SLOTS[slot];
    if reversed { tuple(protocol, b, a) } else { tuple(protocol, a, b) }
}

/// Pauses are generated less often than resumes, so that cases still reach trust.
fn mostly_on() -> impl Strategy<Value = bool> {
    prop_oneof![3 => Just(true), 1 => Just(false)]
}

#[derive(Debug, Clone)]
pub(super) enum Step {
    Start { slot: usize, reversed: bool },
    Traffic { slot: usize, original: u64, reply: u64 },
    End { slot: usize },
    Wait { secs: u64 },
    Check,
    Alert { slot: usize, reversed: bool },
    Inspecting(bool),
    AlertsCurrent(bool),
    Break { trust: bool, untrust: bool },
    Repair,
    TrustByRequest { slot: usize },
    AlertFlood,
}

#[derive(Debug, Clone)]
pub(super) struct Entry {
    pub id: u32,
    pub reversed: bool,
    pub packets: (u64, u64),
}

/// The world around the agent: the conntrack table, the clock, the alerts so far and whether
/// writes to the trust map fail. `settled` is true once a check ran with nothing failing.
#[derive(Debug, Clone)]
pub(super) struct Model {
    pub now: u64,
    pub next_id: u32,
    pub conntrack: BTreeMap<usize, Entry>,
    pub alerted: BTreeSet<usize>,
    pub inspecting: bool,
    pub alerts_current: bool,
    pub fail_trust: bool,
    pub fail_untrust: bool,
    pub settled: bool,
    pub flooded: bool,
}

impl<S: Scenario> ReferenceStateMachine for Machine<S> {
    type State = Model;
    type Transition = Step;

    fn init_state() -> BoxedStrategy<Model> {
        Just(Model {
            now: 0,
            next_id: 1,
            conntrack: BTreeMap::new(),
            alerted: BTreeSet::new(),
            inspecting: true,
            alerts_current: true,
            fail_trust: false,
            fail_untrust: false,
            settled: true,
            flooded: false,
        })
        .boxed()
    }

    fn transitions(m: &Model) -> BoxedStrategy<Step> {
        let free: Vec<usize> = (0..SLOTS.len()).filter(|s| !m.conntrack.contains_key(s)).collect();
        let open: Vec<usize> = m.conntrack.keys().copied().collect();
        let mut steps: Vec<(u32, BoxedStrategy<Step>)> = vec![
            (5, Just(Step::Check).boxed()),
            (1, (0..SLOTS.len(), any::<bool>()).prop_map(|(slot, reversed)| Step::Alert { slot, reversed }).boxed()),
            (1, mostly_on().prop_map(Step::Inspecting).boxed()),
            (1, mostly_on().prop_map(Step::AlertsCurrent).boxed()),
        ];
        if m.now < SPAN {
            steps.push((3, (1..=30.min(SPAN - m.now)).prop_map(|secs| Step::Wait { secs }).boxed()));
        }
        if !free.is_empty() {
            let start = (select(free), any::<bool>()).prop_map(|(slot, reversed)| Step::Start { slot, reversed });
            steps.push((2, start.boxed()));
        }
        if !open.is_empty() {
            let traffic = (select(open.clone()), 0..=20u64, 0..=20u64)
                .prop_map(|(slot, original, reply)| Step::Traffic { slot, original, reply });
            steps.push((5, traffic.boxed()));
            steps.push((1, select(open.clone()).prop_map(|slot| Step::End { slot }).boxed()));
            if S::BY_REQUEST {
                steps.push((1, select(open).prop_map(|slot| Step::TrustByRequest { slot }).boxed()));
            }
        }
        if S::FAILURES {
            steps.push((1, (any::<bool>(), any::<bool>()).prop_map(|(trust, untrust)| Step::Break { trust, untrust }).boxed()));
            steps.push((1, Just(Step::Repair).boxed()));
        }
        if S::FLOOD && !m.flooded {
            steps.push((1, Just(Step::AlertFlood).boxed()));
        }
        Union::new_weighted(steps).boxed()
    }

    fn preconditions(m: &Model, step: &Step) -> bool {
        match *step {
            Step::Start { slot, .. } => !m.conntrack.contains_key(&slot),
            Step::Traffic { slot, .. } | Step::End { slot } | Step::TrustByRequest { slot } => m.conntrack.contains_key(&slot),
            Step::Wait { secs } => m.now + secs <= SPAN,
            Step::AlertFlood => !m.flooded,
            _ => true,
        }
    }

    fn apply(mut m: Model, step: &Step) -> Model {
        match *step {
            Step::Start { slot, reversed } => {
                m.conntrack.insert(slot, Entry { id: m.next_id, reversed, packets: (0, 0) });
                m.next_id += 1;
            }
            Step::Traffic { slot, original, reply } => {
                let entry = m.conntrack.get_mut(&slot).unwrap();
                entry.packets.0 += original;
                entry.packets.1 += reply;
            }
            Step::End { slot } => {
                m.conntrack.remove(&slot);
            }
            Step::Wait { secs } => m.now += secs,
            Step::Check => m.settled |= !m.fail_trust && !m.fail_untrust,
            Step::Alert { slot, .. } => {
                m.alerted.insert(slot);
            }
            Step::Inspecting(on) => m.inspecting = on,
            Step::AlertsCurrent(on) => m.alerts_current = on,
            Step::Break { trust, untrust } => {
                m.fail_trust = trust;
                m.fail_untrust = untrust;
                m.settled &= !trust && !untrust;
            }
            Step::Repair => {
                m.fail_trust = false;
                m.fail_untrust = false;
            }
            Step::TrustByRequest { .. } => {}
            Step::AlertFlood => m.flooded = true,
        }
        m
    }
}

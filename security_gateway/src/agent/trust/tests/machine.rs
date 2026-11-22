//! Random sequences of conntrack changes, alerts, time and failed writes run against the real
//! `TrustAgent` and a `FakePrivd` (proptest-state-machine, in the style of ShardStore, SOSP '21).
//! After every step the trust map is compared with the alerts so far and with what the agent
//! counts as trusted. A failing case is shrunk to the shortest sequence that still fails.

use std::marker::PhantomData;

use proptest::test_runner::Config;
use proptest_state_machine::prop_state_machine;

use super::*;
use super::privd::FakePrivd;
use model::{Model, Step, slot_tuple};

mod model;
mod system;

/// Which steps a test may take, besides conntrack changes, time, checks and alerts.
trait Scenario: 'static {
    const REVIEW: &'static str = "";
    const FAILURES: bool = false;
    const BY_REQUEST: bool = false;
    const FLOOD: bool = false;
}

struct Machine<S>(PhantomData<S>);

struct Normal;
impl Scenario for Normal {}

struct FailedWrites;
impl Scenario for FailedWrites {
    const REVIEW: &'static str = "REVIEW A4: ";
    const FAILURES: bool = true;
}

struct ByRequest;
impl Scenario for ByRequest {
    const REVIEW: &'static str = "REVIEW C4: ";
    const BY_REQUEST: bool = true;
}

struct AlertFlood;
impl Scenario for AlertFlood {
    const REVIEW: &'static str = "REVIEW C5: ";
    const FLOOD: bool = true;
}

fn config() -> Config {
    Config { cases: 256, failure_persistence: None, ..Config::default() }
}

prop_state_machine! {
    #![proptest_config(config())]

    #[test]
    fn the_trust_map_follows_the_agent(sequential 10..100 => Machine<Normal>);

    #[test]
    fn failed_writes_are_tried_again(sequential 10..100 => Machine<FailedWrites>);

    #[test]
    fn alerts_end_trust_given_by_request(sequential 10..100 => Machine<ByRequest>);

    #[test]
    fn alerts_are_remembered_during_an_alert_flood(sequential 10..100 => Machine<AlertFlood>);
}

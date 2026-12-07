use std::collections::{HashMap, HashSet};
use std::mem;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tracing::{debug, error, info, warn};

use crate::ids::eve::Alert;
use crate::issue::Issue;
use crate::kernel::conntrack::{Connection, FiveTuple, Protocol, TcpState};
use super::{Privd, PrivdError};

pub const DEFAULT_MIN_PACKETS: u64 = 10;
pub const DEFAULT_MIN_AGE: Duration = Duration::from_secs(5);
pub const DEFAULT_TTL: Duration = Duration::from_secs(900);
pub const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const ALERT_MEMORY: Duration = Duration::from_secs(600);
const MAX_ALERTED: usize = 10_000;
const SUMMARY_INTERVAL: Duration = Duration::from_secs(60);
/// How long Suricata may take to log an alert for a packet that conntrack has already counted. A
/// trust is written only after an EVE read that started this long after the conntrack read.
pub const ALERT_LAG: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustPolicy {
    pub min_packets: u64,
    pub min_age: Duration,
    pub ttl: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    protocol: Protocol,
    low: SocketAddr,
    high: SocketAddr,
}

impl Key {
    fn new(protocol: Protocol, a: SocketAddr, b: SocketAddr) -> Self {
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        Self { protocol, low, high }
    }

    fn of(tuple: &FiveTuple) -> Self {
        Self::new(tuple.protocol(), tuple.src(), tuple.dst())
    }

    fn of_alert(alert: &Alert) -> Option<Self> {
        let protocol = match alert.protocol.to_ascii_lowercase().as_str() {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => return None,
        };
        let src = SocketAddr::new(alert.src?, alert.src_port?);
        let dst = SocketAddr::new(alert.dst?, alert.dst_port?);
        Some(Self::new(protocol, src, dst))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Watching { since: Instant, base: (u64, u64) },
    Trusted { until: Instant },
    /// Met the conditions, but writing the trust failed; tried again at the next check.
    TrustFailed,
    /// Translated by NAT, which the backend cannot keep for trusted packets.
    Translated,
    Refused,
}

#[derive(Debug, Clone)]
struct Tracked {
    id: u32,
    tuple: FiveTuple,
    state: State,
    /// The connection as Suricata sees it after NAT, when NAT changed it.
    translated: Option<Key>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Trust { tuple: FiveTuple, packets: (u64, u64) },
    Expire { tuple: FiveTuple },
    Revoke { tuple: FiveTuple, sid: u64, signature: String, flow_id: Option<u64> },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Counts {
    trusted: u64,
    expired: u64,
    revoked: u64,
    refused: u64,
    translated: u64,
}

#[derive(Debug)]
pub struct TrustAgent {
    policy: TrustPolicy,
    tracked: HashMap<Key, Tracked>,
    alerted: HashMap<Key, Instant>,
    inspecting: bool,
    alerts_current: bool,
    counts: Counts,
    last_summary: Option<Instant>,
    failing: bool,
    no_counters: bool,
    trust_failing: bool,
    keeps_nat: bool,
    /// Alerts name a translated connection by its addresses after NAT: those keys, to the
    /// connection's own key.
    translated: HashMap<Key, Key>,
    /// Expiries and revocations that could not be written, tried again at every check until the
    /// trust map no longer holds the connection.
    untrusting: HashMap<Key, Decision>,
    /// Trusts decided at a conntrack read (the time), waiting for the alerts up to that read.
    pending: Vec<(Instant, Decision)>,
}

impl TrustAgent {
    pub fn new(policy: TrustPolicy) -> Self {
        Self {
            policy,
            tracked: HashMap::new(),
            alerted: HashMap::new(),
            inspecting: false,
            alerts_current: true,
            counts: Counts::default(),
            last_summary: None,
            failing: false,
            no_counters: false,
            trust_failing: false,
            keeps_nat: false,
            translated: HashMap::new(),
            untrusting: HashMap::new(),
            pending: Vec::new(),
        }
    }

    pub fn set_inspecting(&mut self, inspecting: bool) {
        self.inspecting = inspecting;
        if !inspecting {
            self.forget_pending();
            self.tracked.retain(|_, t| !matches!(t.state, State::Watching { .. } | State::TrustFailed));
        }
    }

    /// Trusts not written yet are dropped; their connections are watched again from the start.
    fn forget_pending(&mut self) {
        for (_, decision) in mem::take(&mut self.pending) {
            if let Decision::Trust { tuple, .. } = decision {
                self.tracked.remove(&Key::of(&tuple));
            }
        }
    }

    pub fn set_alerts_current(&mut self, current: bool) {
        if mem::replace(&mut self.alerts_current, current) == current {
            return;
        }
        if current {
            info!("suricata's alerts are current again; automatic trust resumed");
        } else {
            self.forget_pending();
            warn!(
                code = %Issue::AutoTrustPaused,
                "automatic trust is paused because suricata's alerts are not current; no new connection is trusted"
            );
        }
    }

    pub fn check(&mut self, privd: &mut impl Privd, now: Instant) {
        for decision in mem::take(&mut self.untrusting).into_values() {
            self.apply(privd, decision, true);
        }
        self.keeps_nat = privd.keeps_nat();
        match privd.forwarded_connections() {
            Ok(connections) => {
                if mem::take(&mut self.failing) {
                    info!("reading the conntrack table again; automatic trust resumed");
                }
                for decision in self.observe(&connections, now) {
                    match decision {
                        Decision::Trust { .. } => self.pending.push((now, decision)),
                        _ => self.apply(privd, decision, false),
                    }
                }
            }
            Err(e) => {
                if !mem::replace(&mut self.failing, true) {
                    warn!(code = %Issue::ConntrackUnreadable, error = %e, "cannot read the conntrack table; automatic trust is paused");
                }
            }
        }
        self.summarize(now);
    }

    /// Called after every read of the EVE file with the time the read started: the trusts decided
    /// at least ALERT_LAG before it had their alerts read, so the ones no alert refused are written.
    pub fn alerts_read(&mut self, privd: &mut impl Privd, read_started: Instant) {
        let (ready, waiting): (Vec<_>, Vec<_>) =
            mem::take(&mut self.pending).into_iter().partition(|(at, _)| *at + ALERT_LAG <= read_started);
        self.pending = waiting;
        for (_, decision) in ready {
            let Decision::Trust { tuple, .. } = &decision else { continue };
            if self.tracked.get(&Key::of(tuple)).is_some_and(|t| matches!(t.state, State::Trusted { .. })) {
                self.apply(privd, decision, false);
            }
        }
    }

    pub fn on_alert(&mut self, alert: &Alert, privd: &mut impl Privd, now: Instant) {
        if let Some(decision) = self.alert(alert, now) {
            self.apply(privd, decision, false);
        }
    }

    fn alert(&mut self, alert: &Alert, now: Instant) -> Option<Decision> {
        let key = Key::of_alert(alert)?;
        let key = self.translated.get(&key).copied().unwrap_or(key);
        if self.alerted.len() >= MAX_ALERTED {
            self.alerted.retain(|_, at| now.duration_since(*at) < ALERT_MEMORY);
        }
        if self.alerted.len() < MAX_ALERTED || self.alerted.contains_key(&key) {
            self.alerted.insert(key, now);
        }
        let tracked = self.tracked.get_mut(&key)?;
        let pending = self.pending.iter().position(|(_, d)| matches!(d, Decision::Trust { tuple, .. } if Key::of(tuple) == key));
        if let Some(i) = pending {
            self.pending.remove(i);
            tracked.state = State::Refused;
            self.counts.refused += 1;
            let connection = tracked.tuple.to_string();
            debug!(
                connection = connection.as_str(),
                sid = alert.signature_id,
                flow_id = alert.flow_id,
                "suricata alerted on a connection about to be trusted; it will not be trusted"
            );
            return None;
        }
        match tracked.state {
            State::Trusted { .. } => {
                tracked.state = State::Refused;
                Some(Decision::Revoke {
                    tuple: tracked.tuple,
                    sid: alert.signature_id,
                    signature: alert.signature.clone(),
                    flow_id: alert.flow_id,
                })
            }
            State::Watching { .. } | State::TrustFailed | State::Translated => {
                tracked.state = State::Refused;
                self.counts.refused += 1;
                let connection = tracked.tuple.to_string();
                debug!(
                    connection = connection.as_str(),
                    sid = alert.signature_id,
                    flow_id = alert.flow_id,
                    "suricata alerted on a watched connection; it will not be trusted"
                );
                None
            }
            State::Refused => None,
        }
    }

    fn observe(&mut self, connections: &[Connection], now: Instant) -> Vec<Decision> {
        self.alerted.retain(|_, at| now.duration_since(*at) < ALERT_MEMORY);
        let mut seen = HashSet::new();
        let mut decisions = Vec::new();
        for c in connections {
            let protocol = c.original.protocol();
            if !matches!(protocol, Protocol::Tcp | Protocol::Udp) {
                continue;
            }
            let key = Key::of(&c.original);
            seen.insert(key);
            let packets = c.original_counters.zip(c.reply_counters).map(|(o, r)| (o.packets, r.packets));
            if packets.is_none() && !mem::replace(&mut self.no_counters, true) {
                warn!(
                    code = %Issue::NoPacketCounters,
                    "conntrack keeps no packet counters for forwarded connections, so none of them can be trusted; \
                     set net.netfilter.nf_conntrack_acct = 1 (it applies to connections that start after that)"
                );
            }
            let watching = State::Watching {
                since: now,
                base: packets.unwrap_or_default(),
            };
            let translated = c.translated().then(|| Key::of(&c.reply)).filter(|k| *k != key);
            let tracked = self.tracked.entry(key).or_insert_with(|| Tracked {
                id: c.id,
                tuple: c.original,
                state: watching,
                translated,
            });
            if tracked.id != c.id {
                let (tuple, state) = match tracked.state {
                    State::Trusted { until } => (tracked.tuple, State::Trusted { until }),
                    _ => (c.original, watching),
                };
                *tracked = Tracked { id: c.id, tuple, state, translated };
            }
            let alerted = self.alerted.contains_key(&key) || translated.is_some_and(|k| self.alerted.contains_key(&k));
            if alerted && matches!(tracked.state, State::Watching { .. } | State::TrustFailed | State::Translated) {
                tracked.state = State::Refused;
                self.counts.refused += 1;
                let connection = tracked.tuple.to_string();
                debug!(
                    connection = connection.as_str(),
                    "suricata alerted on this connection before it was watched; it will not be trusted"
                );
            }
            if translated.is_some() && !self.keeps_nat && matches!(tracked.state, State::Watching { .. } | State::TrustFailed) {
                tracked.state = State::Translated;
                self.counts.translated += 1;
                let connection = tracked.tuple.to_string();
                debug!(
                    connection = connection.as_str(),
                    "connection is translated by NAT, which trusted packets would skip with this backend; it will not be trusted"
                );
            }
            match tracked.state {
                State::Trusted { until } => {
                    if now >= until {
                        tracked.state = watching;
                        decisions.push(Decision::Expire { tuple: tracked.tuple });
                    }
                }
                State::Watching { since, base } => {
                    if !self.inspecting || !self.alerts_current {
                        tracked.state = watching;
                        continue;
                    }
                    let Some((original, reply)) = packets else {
                        continue;
                    };
                    if protocol == Protocol::Tcp && c.tcp_state != Some(TcpState::Established) {
                        continue;
                    }
                    let seen_packets = (original.saturating_sub(base.0), reply.saturating_sub(base.1));
                    if now.duration_since(since) >= self.policy.min_age
                        && seen_packets.0 >= self.policy.min_packets
                        && seen_packets.1 >= self.policy.min_packets
                    {
                        tracked.state = State::Trusted {
                            until: now + self.policy.ttl,
                        };
                        decisions.push(Decision::Trust {
                            tuple: tracked.tuple,
                            packets: seen_packets,
                        });
                    }
                }
                State::TrustFailed => {
                    if !self.inspecting || !self.alerts_current {
                        tracked.state = watching;
                        continue;
                    }
                    if protocol == Protocol::Tcp && c.tcp_state != Some(TcpState::Established) {
                        continue;
                    }
                    tracked.state = State::Trusted {
                        until: now + self.policy.ttl,
                    };
                    decisions.push(Decision::Trust {
                        tuple: tracked.tuple,
                        packets: packets.unwrap_or_default(),
                    });
                }
                State::Translated | State::Refused => {}
            }
        }
        self.tracked.retain(|key, tracked| match tracked.state {
            _ if seen.contains(key) => true,
            State::Trusted { until } if now < until => true,
            State::Trusted { .. } => {
                decisions.push(Decision::Expire { tuple: tracked.tuple });
                false
            }
            _ => false,
        });
        self.translated = self.tracked.iter().filter_map(|(key, t)| Some((t.translated?, *key))).collect();
        decisions
    }

    /// Writes a decision. A trust that fails leaves the connection to be trusted at the next check;
    /// an expiry or revocation that fails is kept in `untrusting` and written again at every check.
    fn apply(&mut self, privd: &mut impl Privd, decision: Decision, retry: bool) {
        match decision {
            Decision::Trust { tuple, packets } => {
                let connection = tuple.to_string();
                match privd.trust(&tuple) {
                    Ok(()) => {
                        self.untrusting.remove(&Key::of(&tuple));
                        if mem::take(&mut self.trust_failing) {
                            info!("connections can be trusted again");
                        }
                        self.counts.trusted += 1;
                        info!(
                            connection = connection.as_str(),
                            packets_original = packets.0,
                            packets_reply = packets.1,
                            ttl_s = self.policy.ttl.as_secs(),
                            "connection trusted; its packets other than syn/fin/rst skip inspection"
                        );
                    }
                    Err(e) => {
                        if let Some(tracked) = self.tracked.get_mut(&Key::of(&tuple))
                            && matches!(tracked.state, State::Trusted { .. })
                        {
                            tracked.state = State::TrustFailed;
                        }
                        if !mem::replace(&mut self.trust_failing, true) {
                            warn!(
                                code = %Issue::TrustFailed,
                                connection = connection.as_str(),
                                error = %e,
                                "cannot trust connection; trying again at every check (logged once until a trust succeeds)"
                            );
                        } else {
                            debug!(connection = connection.as_str(), error = %e, "cannot trust connection");
                        }
                    }
                }
            }
            Decision::Expire { tuple } => {
                let connection = tuple.to_string();
                match privd.untrust(&tuple) {
                    Ok(()) => {
                        self.counts.expired += 1;
                        debug!(connection = connection.as_str(), "trust expired; connection is inspected again");
                    }
                    Err(PrivdError::NotTrusted) => {}
                    Err(e) => {
                        if !retry {
                            error!(
                                code = %Issue::ExpireFailed,
                                connection = connection.as_str(),
                                error = %e,
                                "cannot end trust; trying again at every check, and until then this connection skips inspection"
                            );
                        }
                        self.untrusting.insert(Key::of(&tuple), Decision::Expire { tuple });
                    }
                }
            }
            Decision::Revoke {
                tuple,
                sid,
                signature,
                flow_id,
            } => {
                let connection = tuple.to_string();
                match privd.untrust(&tuple) {
                    Ok(()) | Err(PrivdError::NotTrusted) => {
                        self.counts.revoked += 1;
                        warn!(
                            code = %Issue::TrustRevoked,
                            connection = connection.as_str(),
                            sid,
                            signature = ?signature,
                            flow_id,
                            "suricata alerted on a trusted connection; trust revoked"
                        );
                    }
                    Err(e) => {
                        if !retry {
                            error!(
                                code = %Issue::RevokeFailed,
                                connection = connection.as_str(),
                                sid,
                                error = %e,
                                "suricata alerted on a trusted connection but its trust cannot be revoked; trying again at \
                                 every check, and until then it skips inspection"
                            );
                        }
                        self.untrusting.insert(Key::of(&tuple), Decision::Revoke { tuple, sid, signature, flow_id });
                    }
                }
            }
        }
    }

    fn summarize(&mut self, now: Instant) {
        let last = *self.last_summary.get_or_insert(now);
        if now.duration_since(last) < SUMMARY_INTERVAL {
            return;
        }
        self.last_summary = Some(now);
        let counts = mem::take(&mut self.counts);
        if counts == Counts::default() {
            return;
        }
        let trusted_now = self.tracked.values().filter(|t| matches!(t.state, State::Trusted { .. })).count();
        info!(
            trusted = counts.trusted,
            expired = counts.expired,
            revoked = counts.revoked,
            refused = counts.refused,
            translated = counts.translated,
            trusted_now,
            interval_s = SUMMARY_INTERVAL.as_secs(),
            "automatic trust"
        );
    }
}

#[cfg(test)]
mod tests;

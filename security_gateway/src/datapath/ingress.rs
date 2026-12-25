use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use gw_common::{
    CONFIG_MODE, CONFIG_ROUTE_GENERATION, COUNTER_PACKETS, COUNTER_REDIRECTED, DIRECTION_ORIGINAL, DIRECTION_REPLY,
    FlowKey, FlowStats, MODE_BRIDGE, MODE_ROUTED, NH_INET, NH_INET6, NH_NONE,
};

use crate::config::ports::Port;
use crate::features::spec::{Zeek, codegen, compile::{CONNECTIONS, CONNECTIONS_ENDED, Compiled, ConnectionProgram}};
use crate::forwarding::Mode;
use crate::kernel::{
    bpf::{BpfError, ObjectOptions, TcxProgram, raw::{self, RawProgram, put_program}, resize_legacy_maps, user::BpfMap},
    conntrack::{ConntrackError, FiveTuple, Protocol},
};
use super::trust::TrustStore;

#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

static ELF: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/gw-ebpf")));
/// The same core with the hand-over to the program generated from feature specs (switched on by a global).
static FEATURES_ELF: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/gw-ebpf-features")));

/// The program that follows connections, loaded only when a feature spec asks for it.
static CONN_ELF: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/gw-ebpf-conn")));

pub const CORE_PROGRAM_NAME: &str = "wnc_gw_ingress";
/// The core program's rest, which the program generated from feature specs tail-calls.
const AFTER_SPECS: &str = "wnc_gw_after_specs";
const GENERATED_NAME: &str = "wnc_gw_specs";
const LICENSE: &str = "Dual MIT/GPL";
const COUNTERS: &str = "COUNTERS";
const TRUST: &str = "TRUST";
const PEER: &str = "PEER";
const CONFIG: &str = "CONFIG";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedFlow {
    pub tuple: FiveTuple,
    pub original: FlowStats,
    pub reply: FlowStats,
}

impl TrustedFlow {
    pub fn next_hop_original(&self, generation: Option<u32>) -> Option<IpAddr> {
        next_hop(&self.original, generation?)
    }

    pub fn next_hop_reply(&self, generation: Option<u32>) -> Option<IpAddr> {
        next_hop(&self.reply, generation?)
    }
}

fn next_hop(stats: &FlowStats, generation: u32) -> Option<IpAddr> {
    if stats.nh_generation != generation {
        return None;
    }
    let words = stats.nh;
    match stats.nh_family {
        NH_INET => Some(IpAddr::V4(Ipv4Addr::from(words[0].to_ne_bytes()))),
        NH_INET6 => {
            let mut bytes = [0u8; 16];
            for (chunk, word) in bytes.chunks_exact_mut(4).zip(words) {
                chunk.copy_from_slice(&word.to_ne_bytes());
            }
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("only TCP and UDP connections can be trusted, not {0}")]
pub struct UntrustableProtocol(Protocol);

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error(transparent)]
    Protocol(#[from] UntrustableProtocol),
    #[error(transparent)]
    Bpf(#[from] BpfError),
    #[error(transparent)]
    Conntrack(#[from] ConntrackError),
}

#[derive(Debug, thiserror::Error)]
pub enum TakeMapError {
    #[error("map {0:?} belongs to the core program's forwarding and trust")]
    CoreMap(String),
    #[error("the core program has no map {0:?}, or it was already taken")]
    NoMap(String),
}

pub struct CoreProgram {
    program: TcxProgram,
    /// The program generated from feature specs; the program array holds it too.
    generated: Option<RawProgram>,
    /// The record specs' maps, until a reader takes them.
    records: BTreeMap<String, BpfMap>,
    /// The program that follows connections, between the generated one and the core.
    connections: Option<TcxProgram>,
    ports: Vec<u32>,
    route_generation: u32,
}

impl CoreProgram {
    /// With feature specs, loads the core that hands packets to the program generated from them
    /// and that program; without, the core alone (no feature code at all).
    pub fn attach(ports: &[Port], mode: Mode, specs: Option<&Compiled>) -> Result<Self, BpfError> {
        let ifindexes: Vec<u32> = ports.iter().map(|port| port.interface.index).collect();
        let mut core = Self::load_with(&ifindexes, mode, specs)?;
        for &ifindex in &ifindexes {
            core.program.attach_ingress_first(ifindex)?;
        }
        Ok(core)
    }

    #[cfg(test)]
    fn load(ports: &[u32], mode: Mode) -> Result<Self, BpfError> {
        Self::load_with(ports, mode, None)
    }

    /// Loads without attaching (tests and `wnc-gw features test`).
    pub fn load_with(ports: &[u32], mode: Mode, specs: Option<&Compiled>) -> Result<Self, BpfError> {
        let (mut program, generated, records, connections) = match specs {
            None => (TcxProgram::load(&ELF.0, CORE_PROGRAM_NAME)?, None, BTreeMap::new(), None),
            Some(c) => {
                let globals = BTreeMap::from([("SPEC_TAIL".to_string(), if c.arp { 2 } else { 1 })]);
                let max_entries: BTreeMap<String, u32> = c.maps.iter().map(|(name, size)| (name.clone(), size.entries)).collect();
                let sizes = c.maps.iter().filter_map(|(name, size)| size.key_value.map(|kv| (name.clone(), kv))).collect();
                let elf = resize_legacy_maps(&FEATURES_ELF.0, &sizes)?;
                let options = ObjectOptions { globals: Some(&globals), max_entries: Some(&max_entries) };
                let mut program = TcxProgram::load_with(&elf, CORE_PROGRAM_NAME, options)?;
                let (generated, records) = load_generated(&mut program, c)?;
                let connections = c.connection.as_ref().map(|conn| load_connections(&program, conn, c.frame_time)).transpose()?;
                (program, Some(generated), records, connections)
            }
        };
        let mode = match mode {
            Mode::Bridge => MODE_BRIDGE,
            Mode::Routed => MODE_ROUTED,
        };
        program.set_u32(CONFIG, CONFIG_MODE, mode)?;
        program.set_u32(CONFIG, CONFIG_ROUTE_GENERATION, 1)?;
        if let [a, b] = *ports {
            program.insert_u32(PEER, a, b)?;
            program.insert_u32(PEER, b, a)?;
        }
        Ok(Self {
            program,
            generated,
            records,
            connections,
            ports: ports.to_vec(),
            route_generation: 1,
        })
    }

    /// Runs the core program (and the generated one) once on a packet, as if it arrived on the
    /// first port; returns the return value. For `wnc-gw features test`.
    pub fn run_once(&self, packet: &[u8]) -> Result<u32, BpfError> {
        self.program.run_once(packet)
    }

    /// The generated program's size (instructions), when specs are generated.
    pub fn generated_instructions(&self) -> Option<usize> {
        self.generated.as_ref().map(RawProgram::instructions)
    }

    /// Moves a map the forwarding and trust do not use out, for a feature reader to own.
    pub fn take_map(&mut self, name: &str) -> Result<BpfMap, TakeMapError> {
        if [COUNTERS, TRUST, PEER, CONFIG].contains(&name) {
            return Err(TakeMapError::CoreMap(name.to_string()));
        }
        self.records
            .remove(name)
            .or_else(|| self.program.take_map(name))
            .or_else(|| self.connections.as_mut()?.take_map(name))
            .ok_or_else(|| TakeMapError::NoMap(name.to_string()))
    }

    /// Another handle on an array of counters, which stays in place.
    pub fn share_array(&self, name: &str) -> Option<BpfMap> {
        self.program.share_array(name).or_else(|| self.connections.as_ref()?.share_array(name))
    }

    pub fn ports(&self) -> &[u32] {
        &self.ports
    }

    pub fn route_generation(&self) -> u32 {
        self.route_generation
    }

    pub fn invalidate_next_hops(&mut self) -> Result<(), BpfError> {
        let next = self.route_generation.wrapping_add(1).max(1);
        self.program.set_u32(CONFIG, CONFIG_ROUTE_GENERATION, next)?;
        self.route_generation = next;
        Ok(())
    }

    pub fn set_next_hops(
        &mut self,
        tuple: &FiveTuple,
        original: Option<IpAddr>,
        reply: Option<IpAddr>,
        generation: u32,
    ) -> Result<bool, TrustError> {
        let key = key_of(tuple)?;
        for (key, hop) in [(key, original), (key.reverse(), reply)] {
            let Some(mut stats) = self.program.get_flow(TRUST, &key)? else {
                return Ok(false);
            };
            (stats.nh_family, stats.nh) = match hop {
                Some(ip @ IpAddr::V4(_)) => (NH_INET, address(ip)),
                Some(ip @ IpAddr::V6(_)) => (NH_INET6, address(ip)),
                None => (NH_NONE, [0; 4]),
            };
            stats.nh_generation = generation;
            if !self.program.update_flow(TRUST, &key, &stats)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn id(&self) -> u32 {
        self.program.id()
    }

    pub fn packets(&self) -> Result<u64, BpfError> {
        self.program.per_cpu_sum(COUNTERS, COUNTER_PACKETS)
    }

    pub fn redirected(&self) -> Result<u64, BpfError> {
        self.program.per_cpu_sum(COUNTERS, COUNTER_REDIRECTED)
    }
}

impl TrustStore for CoreProgram {
    fn trust(&mut self, tuple: &FiveTuple) -> Result<(), TrustError> {
        let key = key_of(tuple)?;
        let stats = |direction| FlowStats {
            direction,
            ..FlowStats::default()
        };
        self.program.insert_flow(TRUST, &key, &stats(DIRECTION_ORIGINAL))?;
        if let Err(e) = self.program.insert_flow(TRUST, &key.reverse(), &stats(DIRECTION_REPLY)) {
            let _ = self.program.remove_flow(TRUST, &key);
            return Err(e.into());
        }
        Ok(())
    }

    fn untrust(&mut self, tuple: &FiveTuple) -> Result<bool, TrustError> {
        let key = key_of(tuple)?;
        let original = self.program.remove_flow(TRUST, &key)?;
        let reply = self.program.remove_flow(TRUST, &key.reverse())?;
        Ok(original || reply)
    }

    fn trusted(&mut self) -> Result<Vec<TrustedFlow>, TrustError> {
        Ok(pair_flows(self.program.flows(TRUST)?))
    }
}

fn pair_flows(mut flows: Vec<(FlowKey, FlowStats)>) -> Vec<TrustedFlow> {
    let mut pairs = Vec::new();
    while let Some((key, stats)) = flows.pop() {
        let reverse = key.reverse();
        let other = flows.iter().position(|(k, _)| *k == reverse).map(|i| flows.swap_remove(i).1);
        let (key, original, reply) = match other {
            Some(other) if stats.direction == DIRECTION_REPLY => (reverse, other, stats),
            other => (key, stats, other.unwrap_or_default()),
        };
        let Some(tuple) = tuple_of(&key) else { continue };
        pairs.push(TrustedFlow { tuple, original, reply });
    }
    pairs.sort_by_key(|flow| flow.tuple.to_string());
    pairs
}

pub(super) fn trustable(tuple: &FiveTuple) -> Result<(), UntrustableProtocol> {
    key_of(tuple).map(drop)
}

fn key_of(tuple: &FiveTuple) -> Result<FlowKey, UntrustableProtocol> {
    let proto = match tuple.protocol() {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
        other => return Err(UntrustableProtocol(other)),
    };
    Ok(FlowKey {
        saddr: address(tuple.src().ip()),
        daddr: address(tuple.dst().ip()),
        sport: tuple.src().port().to_be(),
        dport: tuple.dst().port().to_be(),
        proto,
        family: if tuple.src().is_ipv4() { NH_INET as u8 } else { NH_INET6 as u8 },
        pad: 0,
    })
}

fn tuple_of(key: &FlowKey) -> Option<FiveTuple> {
    let protocol = match key.proto {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        _ => return None,
    };
    let ipv4 = match u32::from(key.family) {
        NH_INET => true,
        NH_INET6 => false,
        _ => return None,
    };
    let ip = |words: [u32; 4]| -> IpAddr {
        if ipv4 {
            IpAddr::V4(Ipv4Addr::from(words[0].to_ne_bytes()))
        } else {
            let mut bytes = [0u8; 16];
            for (chunk, word) in bytes.chunks_exact_mut(4).zip(words) {
                chunk.copy_from_slice(&word.to_ne_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
    };
    let src = SocketAddr::new(ip(key.saddr), u16::from_be(key.sport));
    let dst = SocketAddr::new(ip(key.daddr), u16::from_be(key.dport));
    FiveTuple::new(protocol, src, dst).ok()
}

fn address(ip: IpAddr) -> [u32; 4] {
    match ip {
        IpAddr::V4(a) => [u32::from_ne_bytes(a.octets()), 0, 0, 0],
        IpAddr::V6(a) => {
            let o = a.octets();
            std::array::from_fn(|i| u32::from_ne_bytes([o[i * 4], o[i * 4 + 1], o[i * 4 + 2], o[i * 4 + 3]]))
        }
    }
}

#[cfg(test)]
mod tests;

/// Puts the connection program where the generated one goes on, and the core after it.
fn load_connections(core: &TcxProgram, c: &ConnectionProgram, frame_time: bool) -> Result<TcxProgram, BpfError> {
    let name = match c.zeek {
        Zeek::V25 => "wnc_gw_conn_25",
        Zeek::V26 => "wnc_gw_conn_26",
        Zeek::V30 => "wnc_gw_conn_30",
    };
    let failed = |error: String| BpfError::Load { name, error };
    let globals = BTreeMap::from([("CN_FRAME_TIME".to_string(), u32::from(frame_time))]);
    let max_entries = BTreeMap::from([(CONNECTIONS.to_string(), c.entries), (CONNECTIONS_ENDED.to_string(), c.ring_size)]);
    let program = TcxProgram::load_with(&CONN_ELF.0, name, ObjectOptions { globals: Some(&globals), max_entries: Some(&max_entries) })?;
    let next = program.map_fd("CN_NEXT").ok_or(BpfError::NoMap("CN_NEXT"))?;
    put_program(next, 0, core.program_fd(AFTER_SPECS)?, AFTER_SPECS).map_err(|e| failed(e.to_string()))?;
    let progs = core.map_fd(codegen::PROGS_MAP).ok_or(BpfError::NoMap(codegen::PROGS_MAP))?;
    put_program(progs, gw_common::spec::tail::AFTER, program.program_fd(name)?, name).map_err(|e| failed(e.to_string()))?;
    Ok(program)
}

/// Generates the specs' instructions against the core program's maps, loads them and puts them and
/// the core program's rest in the program array (the rest first, so a tail call never misses it).
fn load_generated(program: &mut TcxProgram, specs: &Compiled) -> Result<(RawProgram, BTreeMap<String, BpfMap>), BpfError> {
    use std::os::fd::AsRawFd;
    let failed = |error: String| BpfError::Generated(error);
    program.load_program(AFTER_SPECS)?;
    let mut records = BTreeMap::new();
    for r in &specs.records {
        let map = raw::create_locked_hash(&r.name, r.key_size, r.value_size(), r.entries)
            .map_err(|e| failed(e.to_string()))?;
        records.insert(r.name.clone(), map);
    }
    let fd_of = |name: &str| records.get(name).and_then(raw::map_fd).or_else(|| program.map_fd(name)).map(|fd| fd.as_raw_fd());
    let insns = codegen::generate(specs, fd_of).map_err(|e| failed(e.to_string()))?;
    let generated = RawProgram::load_classifier(GENERATED_NAME, &insns, LICENSE).map_err(|e| failed(e.to_string()))?;
    let progs = program.map_fd(codegen::PROGS_MAP).ok_or(BpfError::NoMap(codegen::PROGS_MAP))?;
    let after = program.program_fd(AFTER_SPECS)?;
    put_program(progs, gw_common::spec::tail::AFTER, after, AFTER_SPECS).map_err(|e| failed(e.to_string()))?;
    generated.put_in(progs, gw_common::spec::tail::SPEC).map_err(|e| failed(e.to_string()))?;
    Ok((generated, records))
}

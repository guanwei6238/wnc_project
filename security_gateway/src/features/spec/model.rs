//! The reference model: runs a spec over packets in user space, one packet after another, and
//! gives the records and table the eBPF side has to give. Not a fast path: it is what the eBPF
//! side is tested against.

use std::collections::BTreeMap;

use super::{Emit, Expr, Op, Source, Spec, StateKey, StateKind};
use crate::features::definition::{Endian, Field, Kind, Layout};

const ETH_HLEN: usize = 14;

pub(crate) struct Packet<'a> {
    pub bytes: &'a [u8],
    pub time_ns: u64,
    pub tstamp: u64,
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Output {
    /// Ring records, laid out as the definition's value (padding is zero).
    pub records: Vec<Vec<u8>>,
    /// Table entries: key bytes to value bytes.
    pub table: BTreeMap<Vec<u8>, Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
enum V {
    Int(u64),
    Addr([u8; 4]),
    Bytes(Vec<u8>),
}

/// The IPv4 fields, as gw-ebpf's shared::parse reads them.
struct Parsed {
    saddr: [u8; 4],
    daddr: [u8; 4],
    proto: u8,
    total_len: u16,
    ip_len: usize,
    has_l4: bool,
    sport: u16,
    dport: u16,
    tcp_flags: u8,
}

fn parse(b: &[u8]) -> Option<Parsed> {
    if b.get(12..14)? != [0x08, 0x00] {
        return None;
    }
    let ip = b.get(ETH_HLEN..ETH_HLEN + 20)?;
    if ip[0] >> 4 != 4 || ip[0] & 0x0f < 5 {
        return None;
    }
    let ip_len = usize::from(ip[0] & 0x0f) * 4;
    let frag_off = u16::from_be_bytes([ip[6] & 0x1f, ip[7]]);
    let mut p = Parsed {
        saddr: ip[12..16].try_into().unwrap(),
        daddr: ip[16..20].try_into().unwrap(),
        proto: ip[9],
        total_len: u16::from_be_bytes([ip[2], ip[3]]),
        ip_len,
        has_l4: false,
        sport: 0,
        dport: 0,
        tcp_flags: 0,
    };
    if frag_off == 0 && (p.proto == 6 || p.proto == 17) {
        let l4 = ETH_HLEN + ip_len;
        if let Some(ports) = b.get(l4..l4 + 4) {
            p.sport = u16::from_be_bytes([ports[0], ports[1]]);
            p.dport = u16::from_be_bytes([ports[2], ports[3]]);
            p.has_l4 = true;
            if p.proto == 6 {
                p.tcp_flags = b.get(l4 + 13).copied().unwrap_or(0);
            }
        }
    }
    Some(p)
}

struct Ctx<'a> {
    packet: &'a Packet<'a>,
    p: &'a Parsed,
    states: &'a [Option<V>],
    ring_seq: u64,
}

impl Ctx<'_> {
    fn l4_hdr_len(&self) -> Option<u64> {
        if !self.p.has_l4 {
            return None;
        }
        if self.p.proto == 6 {
            let doff = *self.packet.bytes.get(ETH_HLEN + self.p.ip_len + 12)?;
            Some(u64::from(doff >> 2) & 0x3c)
        } else {
            Some(8)
        }
    }

    fn source(&self, s: Source) -> Option<V> {
        let p = self.p;
        let int = |v: u64| Some(V::Int(v));
        match s {
            Source::IpSrc => Some(V::Addr(p.saddr)),
            Source::IpDst => Some(V::Addr(p.daddr)),
            Source::IpProto => int(p.proto.into()),
            Source::IpTotalLen => int(p.total_len.into()),
            Source::IpHdrLen => int(p.ip_len as u64),
            Source::L4Present => int(p.has_l4.into()),
            Source::L4SrcPort => int(p.sport.into()),
            Source::L4DstPort => int(p.dport.into()),
            Source::L4HdrLen => self.l4_hdr_len().map(V::Int),
            Source::TcpFlags => int(p.tcp_flags.into()),
            Source::BytesIp => self.packet.bytes.get(ETH_HLEN..ETH_HLEN + p.ip_len).map(|b| V::Bytes(b.to_vec())),
            Source::BytesL4 => {
                let start = ETH_HLEN + p.ip_len;
                let len = self.l4_hdr_len()? as usize;
                self.packet.bytes.get(start..start + len).map(|b| V::Bytes(b.to_vec()))
            }
            Source::TimeNs => int(self.packet.time_ns),
            Source::SkbTstamp => int(self.packet.tstamp),
            Source::RingDrops => int(0),
            Source::RingSeq => int(self.ring_seq),
        }
    }

    fn eval(&self, e: &Expr) -> Option<V> {
        match e {
            Expr::Int(n) => Some(V::Int(*n)),
            Expr::Addr(a) => Some(V::Addr(*a)),
            Expr::Source(s) => self.source(*s),
            Expr::State(i) => self.states[*i].clone(),
            Expr::Op(Op::Present, args) => Some(V::Int(self.eval(&args[0]).is_some().into())),
            Expr::Op(Op::Default, args) => self.eval(&args[0]).or_else(|| self.eval(&args[1])),
            Expr::Op(op @ (Op::Eq | Op::Ne), args) => {
                let same = self.eval(&args[0])? == self.eval(&args[1])?;
                Some(V::Int((same == (*op == Op::Eq)).into()))
            }
            Expr::Op(op, args) => {
                let n: Vec<u64> = args.iter().map(|a| self.int(a)).collect::<Option<_>>()?;
                let b = |v: bool| Some(u64::from(v));
                let r = match op {
                    Op::Add => Some(n[0].wrapping_add(n[1])),
                    Op::Sub => Some(n[0].wrapping_sub(n[1])),
                    Op::Mul => Some(n[0].wrapping_mul(n[1])),
                    Op::Div => n[0].checked_div(n[1]),
                    Op::BitAnd => Some(n[0] & n[1]),
                    Op::BitOr => Some(n[0] | n[1]),
                    Op::Shl => n[0].checked_shl(u32::try_from(n[1]).ok()?),
                    Op::Shr => n[0].checked_shr(u32::try_from(n[1]).ok()?),
                    Op::Lt => b(n[0] < n[1]),
                    Op::Le => b(n[0] <= n[1]),
                    Op::Gt => b(n[0] > n[1]),
                    Op::Ge => b(n[0] >= n[1]),
                    Op::All => b(n.iter().all(|v| *v != 0)),
                    Op::Any => b(n.iter().any(|v| *v != 0)),
                    Op::Not => b(n[0] == 0),
                    Op::BitLength => Some(u64::from(64 - n[0].leading_zeros())),
                    Op::Eq | Op::Ne | Op::Default | Op::Present => unreachable!(),
                };
                r.map(V::Int)
            }
            Expr::Case(arms, other) => {
                for (cond, value) in arms {
                    if self.int(cond)? != 0 {
                        return self.eval(value);
                    }
                }
                self.eval(other)
            }
        }
    }

    fn int(&self, e: &Expr) -> Option<u64> {
        match self.eval(e)? {
            V::Int(n) => Some(n),
            _ => None,
        }
    }

    fn holds(&self, when: &Option<Expr>) -> bool {
        when.as_ref().is_none_or(|w| self.int(w).is_some_and(|v| v != 0))
    }
}

fn flow_key(p: &Parsed) -> Vec<u8> {
    let s = (u32::from_be_bytes(p.saddr), p.sport);
    let d = (u32::from_be_bytes(p.daddr), p.dport);
    let ((a, ap), (b, bp)) = if s <= d { ((p.saddr, p.sport), (p.daddr, p.dport)) } else { ((p.daddr, p.dport), (p.saddr, p.sport)) };
    [&a[..], &b[..], &ap.to_be_bytes(), &bp.to_be_bytes(), &[p.proto]].concat()
}

fn key_bytes(values: &[V]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in values {
        match v {
            V::Int(n) => {
                out.push(0);
                out.extend_from_slice(&n.to_le_bytes());
            }
            V::Addr(a) => {
                out.push(1);
                out.extend_from_slice(a);
            }
            V::Bytes(b) => {
                out.push(2);
                out.extend_from_slice(&(b.len() as u64).to_le_bytes());
                out.extend_from_slice(b);
            }
        }
    }
    out
}

/// Writes a value into its field; None when it does not fit (bytes longer than the array).
fn put(buf: &mut [u8], field: &Field, v: &V) -> Option<()> {
    let at = &mut buf[field.offset..field.offset + field.size()];
    match (field.kind(), v) {
        (Kind::List(_), V::Bytes(b)) => {
            if b.len() > at.len() {
                return None;
            }
            at.fill(0);
            at[..b.len()].copy_from_slice(b);
        }
        (_, V::Addr(a)) => at.copy_from_slice(a),
        (_, V::Int(n)) => {
            let size = at.len();
            match field.endian {
                Endian::Big => at.copy_from_slice(&n.to_be_bytes()[8 - size..]),
                Endian::Little => at.copy_from_slice(&n.to_le_bytes()[..size]),
            }
        }
        _ => return None,
    }
    Some(())
}

fn get_int(buf: &[u8], field: &Field) -> u64 {
    let at = &buf[field.offset..field.offset + field.size()];
    let mut b = [0u8; 8];
    match field.endian {
        Endian::Big => {
            b[8 - at.len()..].copy_from_slice(at);
            u64::from_be_bytes(b)
        }
        Endian::Little => {
            b[..at.len()].copy_from_slice(at);
            u64::from_le_bytes(b)
        }
    }
}

fn record(layout: &Layout, values: &[V]) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; layout.size];
    for (field, v) in layout.fields.iter().zip(values) {
        put(&mut buf, field, v)?;
    }
    Some(buf)
}

fn add_to(buf: &mut [u8], field: &Field, n: u64) {
    let sum = get_int(buf, field).wrapping_add(n);
    put(buf, field, &V::Int(sum)).expect("an integer always fits");
}

/// Whether the features see the packet at all (Ethernet + IPv4).
pub(crate) fn seen(bytes: &[u8]) -> bool {
    parse(bytes).is_some()
}

pub(crate) fn run(spec: &Spec, packets: &[Packet]) -> Output {
    let mut out = Output::default();
    let mut stores: Vec<BTreeMap<Vec<u8>, u64>> = vec![BTreeMap::new(); spec.state.len()];
    for packet in packets {
        let Some(p) = parse(packet.bytes) else { continue };
        let mut values: Vec<Option<V>> = vec![None; spec.state.len()];
        for (i, state) in spec.state.iter().enumerate() {
            let ctx = Ctx { packet, p: &p, states: &values, ring_seq: out.records.len() as u64 };
            if !ctx.holds(&state.when) {
                continue;
            }
            let key = match &state.key {
                StateKey::Global => Some(Vec::new()),
                StateKey::Flow => Some(flow_key(&p)),
                StateKey::Fields(fields) => fields.iter().map(|f| ctx.eval(f)).collect::<Option<Vec<_>>>().map(|v| key_bytes(&v)),
            };
            let Some(key) = key else { continue };
            let store = &mut stores[i];
            let room = matches!(state.key, StateKey::Global) || store.len() < state.entries as usize;
            values[i] = match (state.kind, store.get_mut(&key)) {
                (StateKind::Count, Some(n)) => {
                    let before = *n;
                    *n += 1;
                    Some(V::Int(before))
                }
                (StateKind::Since, Some(last)) => {
                    let gap = packet.time_ns.wrapping_sub(*last);
                    *last = packet.time_ns;
                    Some(V::Int(gap))
                }
                (kind, None) => {
                    if room {
                        store.insert(key, if kind == StateKind::Count { 1 } else { packet.time_ns });
                    }
                    (kind == StateKind::Count && room).then_some(V::Int(0))
                }
            };
        }
        let ctx = Ctx { packet, p: &p, states: &values, ring_seq: out.records.len() as u64 };
        match &spec.emit {
            Emit::Ring(ring) => {
                if !ctx.holds(&ring.when) {
                    continue;
                }
                let Some(vs) = ring.values.iter().map(|e| ctx.eval(e)).collect::<Option<Vec<_>>>() else { continue };
                if let Some(r) = record(&spec.definition.value, &vs) {
                    out.records.push(r);
                }
            }
            Emit::Table(table) => {
                let key_layout = spec.definition.key.as_ref().expect("a table has a key");
                let value_layout = &spec.definition.value;
                let overflow_key = table.overflow.as_ref().map(|o| {
                    let vs: Vec<V> = o.key.iter().map(|e| ctx.eval(e).expect("constants")).collect();
                    record(key_layout, &vs).expect("the overflow key fits")
                });
                if let Some(k) = &overflow_key {
                    if !out.table.contains_key(k) && out.table.len() < table.entries as usize {
                        out.table.insert(k.clone(), vec![0; value_layout.size]);
                    }
                }
                for update in &table.updates {
                    if !ctx.holds(&update.when) {
                        continue;
                    }
                    let Some(kv) = update.key.iter().map(|e| ctx.eval(e)).collect::<Option<Vec<_>>>() else { continue };
                    let Some(adds) = table.add.iter().map(|e| ctx.int(e)).collect::<Option<Vec<_>>>() else { continue };
                    let Some(key) = record(key_layout, &kv) else { continue };
                    if let Some(v) = out.table.get_mut(&key) {
                        for (field, n) in value_layout.fields.iter().zip(&adds) {
                            add_to(v, field, *n);
                        }
                    } else if out.table.len() < table.entries as usize {
                        let mut v = vec![0u8; value_layout.size];
                        for (field, n) in value_layout.fields.iter().zip(&adds) {
                            add_to(&mut v, field, *n);
                        }
                        out.table.insert(key, v);
                    } else if let (Some(k), Some(o)) = (&overflow_key, &table.overflow) {
                        if let Some(v) = out.table.get_mut(k) {
                            add_to(v, &value_layout.fields[o.count], 1);
                        }
                    }
                }
            }
        }
    }
    out
}

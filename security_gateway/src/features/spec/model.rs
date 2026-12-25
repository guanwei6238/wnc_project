//! The reference model: runs a spec over packets in user space, one packet after another, and
//! gives the records and table the eBPF side has to give. Not a fast path: it is what the eBPF
//! side is tested against.

use std::collections::BTreeMap;

use super::{Emit, Expr, How, Op, REASON_EXPIRED, Record, Source, Spec, StateKey, StateKind, Then};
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
    /// A record spec's open records, by the bytes of their map key.
    pub open: BTreeMap<Vec<u8>, Open>,
    /// How often a record expired, was reset, removed or did not fit, to check that a test used it.
    pub seen: Seen,
}

/// The statuses of a record between packets (a new one is 0 only until its first packet is done).
pub(crate) const NEW: u32 = 0;
pub(crate) const LIVE: u32 = 1;
pub(crate) const RESET: u32 = 2;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Open {
    pub status: u32,
    /// Not sent if it expires.
    pub quiet: bool,
    /// Laid out as the definition's value.
    pub record: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub(crate) struct Seen {
    pub expired: usize,
    pub expired_reset: usize,
    pub expired_quiet: usize,
    pub reset: usize,
    pub removed: usize,
    pub refused: usize,
}

#[derive(Debug, Clone, PartialEq)]
enum V {
    Int(u64),
    Addr([u8; 4]),
    Bytes(Vec<u8>),
}

/// The IPv4 fields, as gw-ebpf's shared::parse reads them.
struct Parsed {
    arp: bool,
    saddr: [u8; 4],
    daddr: [u8; 4],
    proto: u8,
    ttl: u8,
    total_len: u16,
    ip_len: usize,
    has_l4: bool,
    sport: u16,
    dport: u16,
    tcp_flags: u8,
}

fn parse(b: &[u8]) -> Option<Parsed> {
    match b.get(12..14)? {
        [0x08, 0x00] => {}
        [0x08, 0x06] => {
            return Some(Parsed {
                arp: true,
                saddr: [0; 4],
                daddr: [0; 4],
                proto: 0,
                ttl: 0,
                total_len: 0,
                ip_len: 0,
                has_l4: false,
                sport: 0,
                dport: 0,
                tcp_flags: 0,
            });
        }
        _ => return None,
    }
    let ip = b.get(ETH_HLEN..ETH_HLEN + 20)?;
    if ip[0] >> 4 != 4 || ip[0] & 0x0f < 5 {
        return None;
    }
    let ip_len = usize::from(ip[0] & 0x0f) * 4;
    let frag_off = u16::from_be_bytes([ip[6] & 0x1f, ip[7]]);
    let mut p = Parsed {
        arp: false,
        saddr: ip[12..16].try_into().unwrap(),
        daddr: ip[16..20].try_into().unwrap(),
        proto: ip[9],
        ttl: ip[8],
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
    lets: &'a [Option<V>],
    /// A record's fields: before this packet, or as it left them.
    fields: &'a [Option<V>],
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

    fn l4_payload_len(&self) -> Option<u64> {
        let frame = self.packet.bytes.len() as u64;
        let headers = (ETH_HLEN + self.p.ip_len) as u64 + self.l4_hdr_len()?;
        Some((ETH_HLEN as u64 + u64::from(self.p.total_len)).min(frame).saturating_sub(headers))
    }

    fn tcp_window(&self) -> Option<u64> {
        if !self.p.has_l4 || self.p.proto != 6 {
            return None;
        }
        let at = ETH_HLEN + self.p.ip_len + 14;
        self.packet.bytes.get(at..at + 2).map(|w| u16::from_be_bytes([w[0], w[1]]).into())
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
            Source::BytesIp if p.arp => None,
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
            Source::IpTtl => int(p.ttl.into()),
            Source::FrameLen => int(self.packet.bytes.len() as u64),
            Source::TcpWindow => self.tcp_window().map(V::Int),
            Source::L4PayloadLen => self.l4_payload_len().map(V::Int),
            Source::EthArp => int(p.arp.into()),
        }
    }

    fn eval(&self, e: &Expr) -> Option<V> {
        match e {
            Expr::Int(n) => Some(V::Int(*n)),
            Expr::Addr(a) => Some(V::Addr(*a)),
            Expr::Source(s) => self.source(*s),
            Expr::State(i) => self.states[*i].clone(),
            Expr::Let(i) => self.lets[*i].clone(),
            Expr::Field(i) => self.fields[*i].clone(),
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
                    Op::SubSat => Some(n[0].saturating_sub(n[1])),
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

/// Whether the features see the packet at all (Ethernet + IPv4, and ARP for those that ask).
pub(crate) fn seen(bytes: &[u8], arp: bool) -> bool {
    parse(bytes).is_some_and(|p| arp || !p.arp)
}

/// A record's map key: 8 zero bytes for one record, the 16-byte flow key, or 8 bytes per value.
fn record_key(key: &StateKey, ctx: &Ctx) -> Option<Vec<u8>> {
    Some(match key {
        StateKey::Global => vec![0; 8],
        StateKey::Flow => {
            let mut k = flow_key(ctx.p);
            k.resize(16, 0);
            k
        }
        StateKey::Fields(fields) => {
            let mut k = Vec::new();
            for f in fields {
                match ctx.eval(f)? {
                    V::Int(n) => k.extend_from_slice(&n.to_le_bytes()),
                    V::Addr(a) => k.extend_from_slice(&[a[0], a[1], a[2], a[3], 0, 0, 0, 0]),
                    V::Bytes(_) => unreachable!("a key has no bytes"),
                }
            }
            k
        }
    })
}

fn field_value(buf: &[u8], field: &Field) -> V {
    match field.kind() {
        Kind::Address => V::Addr(buf[field.offset..field.offset + 4].try_into().unwrap()),
        _ => V::Int(get_int(buf, field)),
    }
}

fn largest(field: &Field) -> u64 {
    u64::MAX >> (64 - 8 * field.size())
}

/// One packet against its record; the steps are numbered as in the record mode's contract.
fn record_packet(r: &Record, layout: &Layout, ctx: &Ctx, out: &mut Output) {
    let packet = ctx.packet;
    let Output { records, open, seen, .. } = out;
    let send = |records: &mut Vec<Vec<u8>>, record: &[u8], reason: u8| {
        let mut sent = record.to_vec();
        put(&mut sent, &layout.fields[r.reason], &V::Int(reason.into())).expect("an integer always fits");
        records.push(sent);
    };
    // 0
    if !ctx.holds(&r.when) {
        return;
    }
    let Some(key) = record_key(&r.key, ctx) else { return };
    // 1
    let mut now = match open.remove(&key) {
        Some(o) => o,
        None if open.len() >= r.entries as usize => {
            seen.refused += 1;
            return;
        }
        None => Open { status: NEW, quiet: false, record: vec![0; layout.size] },
    };
    let read = |record: &[u8]| -> Vec<Option<V>> { layout.fields[..r.fields.len()].iter().map(|f| Some(field_value(record, f))).collect() };
    // 2
    if let Some(at) = r.expire_at {
        let at = get_int(&now.record, &layout.fields[at]);
        if now.status != NEW && at != 0 && packet.time_ns >= at {
            // A reset record has nothing in it to send, but its carried fields end here too.
            if now.status == LIVE && now.quiet {
                seen.expired_quiet += 1;
            } else if now.status == LIVE {
                send(records, &now.record, REASON_EXPIRED);
                seen.expired += 1;
            } else {
                seen.expired_reset += 1;
            }
            now.status = NEW;
        }
    }
    let lets_of = |fields: &[Option<V>]| {
        let mut lets: Vec<Option<V>> = Vec::new();
        for (_, e) in &r.lets {
            let v = Ctx { lets: &lets, fields, ..*ctx }.eval(e);
            lets.push(v);
        }
        lets
    };
    // 3
    if now.status == LIVE {
        let fields = read(&now.record);
        let ctx = Ctx { fields: &fields, ..*ctx };
        if let Some((i, rule)) = r.ends.iter().enumerate().find(|(_, e)| e.before && ctx.int(&e.when).is_some_and(|v| v != 0)) {
            if rule.send {
                send(records, &now.record, i as u8 + 1);
            }
            seen.reset += 1;
            now.status = RESET;
        }
    }
    // 4
    let status = now.status;
    if status != LIVE {
        for (f, field) in r.fields.iter().zip(&layout.fields) {
            if !(f.carry && status == RESET) {
                let at = field.offset..field.offset + field.size();
                now.record[at].fill(if f.how == How::Min { 0xff } else { 0 });
            }
        }
        if let Some(at) = r.expire_at {
            put(&mut now.record, &layout.fields[at], &V::Int(0)).expect("an integer always fits");
        }
    }
    // 5
    let mut before = read(&now.record);
    for (v, f) in before.iter_mut().zip(&r.fields) {
        if status == NEW || (status == RESET && !f.carry) {
            *v = None;
        }
    }
    let lets = lets_of(&before);
    let first = Ctx { lets: &lets, fields: &before, ..*ctx };
    let values: Vec<Option<V>> = r.fields.iter().map(|f| first.holds(&f.when).then(|| first.eval(&f.value)).flatten()).collect();
    // 6
    for ((f, field), v) in r.fields.iter().zip(&layout.fields).zip(values) {
        let Some(v) = v else { continue };
        let v = match (v, field.kind()) {
            // An address in an integer field: its bytes as they are in the packet.
            (V::Addr(a), Kind::Int) => V::Int(u32::from_le_bytes(a).into()),
            (V::Int(n), _) => V::Int(n & largest(field)),
            (v, _) => v,
        };
        let new = match (f.how, v, field_value(&now.record, field)) {
            (How::Last, v, _) => v,
            (How::First, v, old) => match if f.carry { status == NEW } else { status != LIVE } {
                true => v,
                false => old,
            },
            (How::Add, V::Int(n), V::Int(old)) => V::Int(old.wrapping_add(n)),
            (How::Min, V::Int(n), V::Int(old)) => V::Int(old.min(n)),
            (How::Max, V::Int(n), V::Int(old)) => V::Int(old.max(n)),
            other => unreachable!("add, min and max take integers: {other:?}"),
        };
        put(&mut now.record, field, &new).expect("a value of the field's kind");
    }
    // 7
    let fields = read(&now.record);
    let after = Ctx { lets: &lets, fields: &fields, ..*ctx };
    if let (Some(e), Some(at)) = (&r.expire, r.expire_at) {
        let at_ns = after.int(e).unwrap_or(0);
        put(&mut now.record, &layout.fields[at], &V::Int(at_ns)).expect("an integer always fits");
    }
    now.status = LIVE;
    now.quiet = r.expire_send.as_ref().is_some_and(|e| after.int(e).is_none_or(|v| v == 0));
    // 8
    let rule = r.ends.iter().enumerate().find(|(_, e)| !e.before && after.int(&e.when).is_some_and(|v| v != 0));
    if let Some((i, rule)) = rule {
        if rule.send {
            send(records, &now.record, i as u8 + 1);
        }
        match rule.then {
            Then::Keep => {}
            Then::Reset => {
                seen.reset += 1;
                now.status = RESET;
            }
            Then::Remove => {
                seen.removed += 1;
                return;
            }
        }
    }
    open.insert(key, now);
}

pub(crate) fn run(spec: &Spec, packets: &[Packet]) -> Output {
    let mut out = Output::default();
    let mut stores: Vec<BTreeMap<Vec<u8>, u64>> = vec![BTreeMap::new(); spec.state.len()];
    for packet in packets {
        let Some(p) = parse(packet.bytes).filter(|p| spec.arp || !p.arp) else { continue };
        let mut values: Vec<Option<V>> = vec![None; spec.state.len()];
        for (i, state) in spec.state.iter().enumerate() {
            let ctx = Ctx { packet, p: &p, states: &values, lets: &[], fields: &[], ring_seq: out.records.len() as u64 };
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
        let ctx = Ctx { packet, p: &p, states: &values, lets: &[], fields: &[], ring_seq: out.records.len() as u64 };
        match &spec.emit {
            Emit::Connection(_) => unreachable!("connections are compared with the hand-written program, not modelled"),
            Emit::Ring(ring) => {
                if !ctx.holds(&ring.when) {
                    continue;
                }
                let Some(vs) = ring.values.iter().map(|e| ctx.eval(e)).collect::<Option<Vec<_>>>() else { continue };
                if let Some(r) = record(&spec.definition.value, &vs) {
                    out.records.push(r);
                }
            }
            Emit::Record(r) => record_packet(r, &spec.definition.value, &ctx, &mut out),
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

//! Compiles feature specs into one intermediate program (gw-common's `spec`), which codegen turns
//! into eBPF instructions, and says which map each spec fills and how big each map is.

use std::collections::BTreeMap;

use gw_common::conn::{KEY_LEN, STAT_MAP_FULL};
use gw_common::spec::{
    self as abi, FLOW_KEY_LEN, GLOBALS, Insn, KEY_FLOW, KEY_GLOBAL, KEY_MAX, MAX_CONSTS, MAX_FIELDS, MAX_INSNS,
    NONE, Program, REGS, RINGS, STATES, TABLES, VALUE_MAX, field, kind, op, src,
};
use thiserror::Error;

use super::{Emit, End, Expr, How, Op, Record, Source, SOURCES, Spec, State, StateKey, StateKind, Then, Zeek};
use crate::features::definition::{Endian, Field as DefField, Layout};

/// The ring buffer an unused ring slot gets: the largest page size Linux uses (arm64).
const UNUSED_RING: u32 = 64 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CompileError {
    #[error("more than {limit} {what}")]
    TooMany { what: &'static str, limit: usize },
    #[error("{at}: {message}")]
    Invalid { at: String, message: String },
}

/// A map of the core program, sized for the specs: entries, and for hash maps the key and value
/// sizes (wnc-gw writes them into the object before loading).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSize {
    pub entries: u32,
    pub key_value: Option<(u32, u32)>,
}

/// Where a spec's records or table end up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub map: String,
    pub ring: bool,
    pub per_cpu: bool,
    pub entries: u32,
    /// A record or connection spec: the map its open records are in (`map` is the ring sent ones go through).
    pub open: Option<OpenRecords>,
    /// The array and index that count packets whose record could not be made because the map was full.
    pub missed: Option<(&'static str, u32)>,
}

/// A record spec's hash map. Its values are the lock (u32) and a status (u32: 0 new, 1 has
/// packets, 2 reset), then the record as the definition lays it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRecords {
    pub map: String,
    pub key_size: usize,
    /// A record spec's values start with a lock and a status; a connection's do not.
    pub locked: bool,
}

impl OpenRecords {
    /// The size of the map's values, for a record of `record` bytes.
    pub fn value_size(&self, record: usize) -> usize {
        if self.locked { locked_value_size(self.key_size, record) } else { record }
    }
}

fn locked_value_size(key: usize, record: usize) -> usize {
    abi::RECORD_HEADER + record + key
}

impl RecordMap {
    pub fn value_size(&self) -> usize {
        locked_value_size(self.key_size, self.record_size)
    }
}

/// The connection program's maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionProgram {
    pub zeek: Zeek,
    pub entries: u32,
    pub ring_size: u32,
}

pub const CONNECTIONS: &str = "CN_CONNS";
pub const CONNECTIONS_ENDED: &str = "CN_ENDED";
pub const CONNECTION_STATS: &str = "CN_STATS";



pub struct Compiled {
    pub program: Box<Program>,
    pub maps: BTreeMap<String, MapSize>,
    /// One per spec, in order.
    pub outputs: Vec<Output>,
    /// The record specs' maps, which wnc-gw creates itself (a lock needs a map with BTF).
    pub records: Vec<RecordMap>,
    pub connection: Option<ConnectionProgram>,
    /// Packets carry their time in their first 8 bytes (`features test --pcap-time`).
    pub frame_time: bool,
    /// Whether some spec sees ARP frames.
    pub arp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordMap {
    pub name: String,
    pub key_size: usize,
    /// Without the header.
    pub record_size: usize,
    pub entries: u32,
}

/// Per-CPU memory (see codegen.rs): the validity bits, what is waiting to be sent, and room for
/// the two records one packet can send.
pub const SCRATCH_HEADER: usize = 32 + 8 * REGS;

impl Compiled {
    pub fn instructions(&self) -> usize {
        self.program.insns.iter().take_while(|i| i.op != op::END).count()
    }
}

pub fn state_map(slot: usize) -> String {
    format!("SP_STATE{slot}")
}

pub fn ring_map(slot: usize) -> String {
    format!("SP_RING{slot}")
}

pub fn record_map(slot: usize) -> String {
    format!("SP_RECORD{slot}")
}

pub fn table_map(slot: usize, per_cpu: bool) -> String {
    if per_cpu { format!("SP_PTAB{slot}") } else { format!("SP_TAB{slot}") }
}

fn source_number(s: Source) -> u32 {
    let n = SOURCES.iter().position(|i| i.source == s).expect("every source is listed") as u32;
    debug_assert!(n <= src::ETH_ARP);
    n
}

struct Gen {
    insns: Vec<Insn>,
    fields: Vec<abi::Field>,
    consts: Vec<u64>,
    /// The next free register.
    /// The registers in use.
    live: u32,
    /// The register that holds each state of the spec being compiled.
    state_regs: Vec<u8>,
    let_regs: Vec<u8>,
    /// The record's fields: their layout, and how an expression reads them.
    record_fields: Vec<RecordSlot>,
}

struct RecordSlot {
    offset: u32,
    size: u8,
    /// The register with the value from before this packet, while "let" and "value" are compiled;
    /// None: expressions read the record as it is.
    reg: Option<u8>,
}

impl Gen {
    fn alloc(&mut self) -> Result<u8, CompileError> {
        let r = self.live.trailing_ones() as u8;
        if usize::from(r) >= REGS {
            return Err(CompileError::TooMany { what: "values alive at once in a spec", limit: REGS });
        }
        self.live |= bit(r);
        Ok(r)
    }

    fn emit(&mut self, insn: Insn) -> Result<(), CompileError> {
        // The last slot is END's.
        if self.insns.len() >= MAX_INSNS - 1 {
            return Err(CompileError::TooMany { what: "instructions for all specs", limit: MAX_INSNS - 1 });
        }
        self.insns.push(insn);
        Ok(())
    }

    fn fields(&mut self, fields: Vec<abi::Field>) -> Result<u32, CompileError> {
        if self.fields.len() + fields.len() > MAX_FIELDS {
            return Err(CompileError::TooMany { what: "fields for all specs", limit: MAX_FIELDS });
        }
        let first = self.fields.len() as u32;
        self.fields.extend(fields);
        Ok(first)
    }

    fn ins(op: u8, dst: u8, a: u8, b: u8) -> Insn {
        Insn { op, dst, a, b, ..Insn::default() }
    }

    /// Emits code that computes `e`; returns the register that holds it.
    fn expr(&mut self, e: &Expr, at: &str) -> Result<u8, CompileError> {
        match e {
            Expr::State(i) => Ok(self.state_regs[*i]),
            Expr::Let(i) => Ok(self.let_regs[*i]),
            Expr::Field(i) => {
                let RecordSlot { offset, size, reg } = self.record_fields[*i];
                if let Some(r) = reg {
                    return Ok(r);
                }
                let r = self.alloc()?;
                self.emit(Insn { imm: offset, ..Self::ins(op::FLDN, r, 0, size) })?;
                Ok(r)
            }
            Expr::Int(n) => {
                let r = self.alloc()?;
                match u32::try_from(*n) {
                    Ok(small) => self.emit(Insn { imm: small, ..Self::ins(op::LDI, r, 0, 0) })?,
                    Err(_) => {
                        if self.consts.len() >= MAX_CONSTS {
                            return Err(CompileError::TooMany { what: "constants over 32 bits", limit: MAX_CONSTS });
                        }
                        self.consts.push(*n);
                        self.emit(Insn { imm: self.consts.len() as u32 - 1, ..Self::ins(op::LDK, r, 0, 0) })?;
                    }
                }
                Ok(r)
            }
            Expr::Addr(a) => {
                let r = self.alloc()?;
                self.emit(Insn { imm: u32::from_ne_bytes(*a), ..Self::ins(op::LDI, r, 0, 0) })?;
                Ok(r)
            }
            Expr::Source(s) => {
                if matches!(s, Source::BytesIp | Source::BytesL4 | Source::RingDrops | Source::RingSeq) {
                    return Err(invalid(at, "bytes.ip, bytes.l4, ring.drops and ring.seq are only a ring field's whole value"));
                }
                let r = self.alloc()?;
                self.emit(Insn { imm: source_number(*s), ..Self::ins(op::SRC, r, 0, 0) })?;
                Ok(r)
            }
            Expr::Op(o, args) => {
                let r = self.alloc()?;
                let mark = self.live;
                let regs: Vec<u8> = args.iter().map(|a| self.expr(a, at)).collect::<Result<_, _>>()?;
                let code = match o {
                    Op::Add => op::ADD,
                    Op::Sub => op::SUB,
                    Op::SubSat => op::SUBS,
                    Op::Mul => op::MUL,
                    Op::Div => op::DIV,
                    Op::BitAnd => op::AND,
                    Op::BitOr => op::OR,
                    Op::Shl => op::SHL,
                    Op::Shr => op::SHR,
                    Op::Eq => op::EQ,
                    Op::Ne => op::NE,
                    Op::Lt => op::LT,
                    Op::Le => op::LE,
                    Op::Gt => op::GT,
                    Op::Ge => op::GE,
                    Op::All => op::ALL2,
                    Op::Any => op::ANY2,
                    Op::Not => op::NOT,
                    Op::BitLength => op::BITLEN,
                    Op::Default => op::DEFAULT,
                    Op::Present => op::PRESENT,
                };
                match o {
                    Op::All | Op::Any => {
                        self.emit(Self::ins(code, r, regs[0], regs[1]))?;
                        for &more in &regs[2..] {
                            self.emit(Self::ins(code, r, r, more))?;
                        }
                    }
                    Op::Not | Op::BitLength | Op::Present => self.emit(Self::ins(code, r, regs[0], 0))?,
                    _ => self.emit(Self::ins(code, r, regs[0], regs[1]))?,
                }
                self.live = mark;
                Ok(r)
            }
            Expr::Case(arms, other) => {
                let r = self.alloc()?;
                let mark = self.live;
                let mut acc = self.expr(other, at)?;
                for (cond, value) in arms.iter().rev() {
                    let c = self.expr(cond, at)?;
                    let v = self.expr(value, at)?;
                    self.emit(Insn { c: acc, ..Self::ins(op::SEL, r, c, v) })?;
                    acc = r;
                    self.live = mark;
                }
                Ok(r)
            }
        }
    }

    /// Emits state `state`, whose register is `self.state_regs[i]`, and gives it a map slot.
    fn state(&mut self, state: &State, i: usize, slots: &mut States<'_>) -> Result<(), CompileError> {
        let at = format!("state {}", state.name);
        let mark = self.live;
        let cond = self.cond(&state.when, &at)?;
        let d = match state.kind {
            StateKind::Count => kind::COUNT,
            StateKind::Since => kind::SINCE,
        };
        let mut insn = Insn { d, ..Gen::ins(op::STATE, self.state_regs[i], cond, 0) };
        match &state.key {
            StateKey::Global => {
                if *slots.globals == GLOBALS {
                    return Err(CompileError::TooMany { what: "states without a key", limit: GLOBALS });
                }
                insn.b = KEY_GLOBAL;
                insn.c = *slots.globals as u8;
                *slots.globals += 1;
            }
            key => {
                if *slots.states == STATES {
                    return Err(CompileError::TooMany { what: "states with a key", limit: STATES });
                }
                let key_len = match key {
                    StateKey::Flow => {
                        insn.b = KEY_FLOW;
                        FLOW_KEY_LEN
                    }
                    StateKey::Fields(values) => {
                        (insn.b, insn.imm, insn.need) = self.key(values, &at)?;
                        values.len() * 8
                    }
                    StateKey::Global => unreachable!(),
                };
                insn.c = *slots.states as u8;
                slots.maps.insert(state_map(*slots.states), MapSize { entries: state.entries, key_value: Some((key_len as u32, 8)) });
                *slots.states += 1;
            }
        }
        self.emit(insn)?;
        self.live = mark;
        Ok(())
    }

    /// Frees the registers of the lets and fields that none of `rest`, all that is still to come, reads
    /// (the flag: whether it reads fields from registers).
    fn release<'e>(&mut self, rest: impl Iterator<Item = (&'e Expr, bool)>) {
        // A let that is only a state's name has the state's own register.
        let mut needed = self.state_regs.iter().fold(0, |all, r| all | bit(*r));
        rest.for_each(|(e, fields)| self.registers_read(e, fields, &mut needed));
        let held = self.let_regs.iter().copied().chain(self.record_fields.iter().filter_map(|f| f.reg)).map(bit).fold(0, |all, b| all | b);
        self.live &= !(held & !needed);
    }

    fn registers_read(&self, e: &Expr, fields: bool, read: &mut u32) {
        match e {
            // One not computed yet has no register to keep.
            Expr::Let(i) => *read |= self.let_regs.get(*i).copied().map_or(0, bit),
            Expr::Field(i) if fields => *read |= self.record_fields[*i].reg.map_or(0, bit),
            Expr::Op(_, args) => args.iter().for_each(|a| self.registers_read(a, fields, read)),
            Expr::Case(arms, other) => {
                arms.iter().for_each(|(c, v)| {
                    self.registers_read(c, fields, read);
                    self.registers_read(v, fields, read);
                });
                self.registers_read(other, fields, read);
            }
            _ => {}
        }
    }

    /// A record or state key's values, 8 bytes each: how many, the first one's index, and the
    /// registers that must hold a value.
    fn key(&mut self, values: &[Expr], at: &str) -> Result<(u8, u32, u32), CompileError> {
        if values.len() > abi::KEY_FIELDS {
            return Err(CompileError::TooMany { what: "values in a key", limit: abi::KEY_FIELDS });
        }
        let (mut fields, mut need) = (Vec::new(), 0);
        for (k, v) in values.iter().enumerate() {
            let r = self.expr(v, at)?;
            need |= bit(r);
            fields.push(abi::Field { kind: field::REG, reg: r, size: 8, big: 0, offset: (k * 8) as u16, pad: 0 });
        }
        Ok((values.len() as u8, self.fields(fields)?, need))
    }

    fn rule(&mut self, end: &End, reason: usize) -> Result<(), CompileError> {
        let mark = self.live;
        let cond = self.expr(&end.when, &format!("end {}", end.name))?;
        let then = match end.then {
            Then::Keep => abi::then::KEEP,
            Then::Reset => abi::then::RESET,
            Then::Remove => abi::then::REMOVE,
        };
        self.emit(Insn { c: end.before.into(), d: reason as u8, e: end.send.into(), f: then, need: bit(cond), ..Self::ins(op::REND, 0, cond, 0) })?;
        self.live = mark;
        Ok(())
    }

    fn record(&mut self, record: &Record, layout: &Layout, slot: usize, ring: usize) -> Result<RecordMap, CompileError> {
        if layout.size > abi::RECORD_MAX {
            return Err(invalid("record", &format!("a record has at most {} bytes (this one {})", abi::RECORD_MAX, layout.size)));
        }
        let start = self.live;
        let cond = self.cond(&record.when, "when")?;
        let mut open = Insn { c: ring as u8, need: bit(cond), imm2: layout.size as u32, ..Self::ins(op::ROPEN, slot as u8, cond, 0) };
        let key_size = match &record.key {
            StateKey::Global => {
                open.b = KEY_GLOBAL;
                8
            }
            StateKey::Flow => {
                open.b = KEY_FLOW;
                FLOW_KEY_LEN
            }
            StateKey::Fields(values) => {
                let (n, first, need) = self.key(values, "record key")?;
                (open.b, open.imm) = (n, first);
                open.need |= need;
                values.len() * 8
            }
        };
        let expire_offset = record.expire_at.map(|i| layout.fields[i].offset as u32);
        (open.d, open.pad) = (expire_offset.is_some().into(), expire_offset.unwrap_or(0));
        self.emit(open)?;
        self.live = start;

        self.record_fields = layout.fields[..record.fields.len()]
            .iter()
            .map(|f| RecordSlot { offset: f.offset as u32, size: f.size() as u8, reg: None })
            .collect();
        self.emit(Self::ins(op::RBEFORE, 0, 0, 0))?;
        for (i, end) in record.ends.iter().enumerate().filter(|(_, e)| e.before) {
            self.rule(end, i + 1)?;
        }
        let init = layout
            .fields
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let own = record.fields.get(i);
                let largest = own.is_some_and(|o| o.how == How::Min);
                let carry = own.is_some_and(|o| o.carry);
                abi::Field { kind: field::INIT, reg: largest.into(), size: f.size() as u8, big: carry.into(), offset: f.offset as u16, pad: 0 }
            })
            .collect();
        let first = self.fields(init)?;
        self.emit(Insn { imm: first, imm2: layout.fields.len() as u32, ..Self::ins(op::RINIT, 0, 0, 0) })?;

        // Every field "let" and "value" read, before any is written.
        let mut read = vec![false; record.fields.len()];
        let values = record.fields.iter().flat_map(|f| f.when.iter().chain([&f.value]));
        record.lets.iter().map(|(_, e)| e).chain(values).for_each(|e| fields_read(e, &mut read));
        for i in (0..read.len()).filter(|&i| read[i]) {
            let r = self.alloc()?;
            let RecordSlot { offset, size, .. } = self.record_fields[i];
            self.emit(Insn { imm: offset, c: record.fields[i].carry.into(), ..Self::ins(op::FLD, r, 0, size) })?;
            self.record_fields[i].reg = Some(r);
        }
        self.let_regs.clear();
        let after = |rest: usize| {
            let values = record.fields[rest.min(record.fields.len())..].iter().flat_map(|f| f.when.iter().chain([&f.value]));
            // The rules and "expire" read the fields from the record, no longer from these registers.
            let ends = record.ends.iter().filter(|e| !e.before).map(|e| &e.when).chain(&record.expire).chain(&record.expire_send);
            values.map(|e| (e, true)).chain(ends.map(|e| (e, false)))
        };
        for (k, (name, e)) in record.lets.iter().enumerate() {
            let mark = self.live;
            let r = self.expr(e, &format!("let {name}"))?;
            // What the expression used on the way is free again.
            self.live = mark | bit(r);
            self.let_regs.push(r);
            self.release(record.lets[k + 1..].iter().map(|(_, e)| (e, true)).chain(after(0)));
        }
        for (i, f) in record.fields.iter().enumerate() {
            self.release(after(i));
            let field = &layout.fields[i];
            let at = format!("value {}", field.name);
            let mark = self.live;
            let cond = self.cond(&f.when, &at)?;
            let value = self.expr(&f.value, &at)?;
            let how = match f.how {
                How::Add => abi::how::ADD,
                How::Min => abi::how::MIN,
                How::Max => abi::how::MAX,
                How::First => abi::how::FIRST,
                How::Last => abi::how::LAST,
            };
            self.emit(Insn {
                c: how,
                d: f.carry.into(),
                e: field.size() as u8,
                imm: field.offset as u32,
                need: bit(cond) | bit(value),
                ..Self::ins(op::RUPD, 0, cond, value)
            })?;
            self.live = mark;
        }
        self.record_fields.iter_mut().for_each(|f| f.reg = None);
        let mark = self.live;
        let expire = record.expire.as_ref().map(|e| self.expr(e, "expire")).transpose()?;
        let send = record.expire_send.as_ref().map(|e| self.expr(e, "expire_send")).transpose()?;
        self.emit(Insn {
            b: expire.unwrap_or(NONE),
            c: send.unwrap_or(NONE),
            d: open.d,
            e: send.is_some().into(),
            imm: open.pad,
            ..Self::ins(op::RLIVE, 0, 0, 0)
        })?;
        self.live = mark;
        for (i, end) in record.ends.iter().enumerate().filter(|(_, e)| !e.before) {
            self.rule(end, i + 1)?;
        }
        let at = |i: usize| layout.fields[i].offset as u32;
        self.emit(Insn { imm: at(record.reason), imm2: at(record.drops), ..Self::ins(op::RCLOSE, 0, 0, 0) })?;
        self.live = start;
        Ok(RecordMap { name: record_map(slot), key_size, record_size: layout.size, entries: record.entries })
    }

    fn cond(&mut self, when: &Option<Expr>, at: &str) -> Result<u8, CompileError> {
        when.as_ref().map_or(Ok(NONE), |w| self.expr(w, at))
    }
}

/// The map slots states have taken so far, and the maps.
struct States<'a> {
    states: &'a mut usize,
    globals: &'a mut usize,
    maps: &'a mut BTreeMap<String, MapSize>,
}

fn invalid(at: &str, message: &str) -> CompileError {
    CompileError::Invalid { at: at.to_string(), message: message.to_string() }
}

fn reg_field(f: &DefField, reg: u8, at: &str) -> Result<abi::Field, CompileError> {
    if f.len.is_some() || ![1, 2, 4, 8].contains(&f.size()) {
        return Err(invalid(at, "this field takes bytes.ip or bytes.l4"));
    }
    Ok(abi::Field { kind: field::REG, reg, size: f.size() as u8, big: u8::from(f.endian == Endian::Big), offset: f.offset as u16, pad: 0 })
}

fn bit(r: u8) -> u32 {
    if r == NONE { 0 } else { 1 << r }
}

fn reads_state(e: &Expr) -> bool {
    match e {
        Expr::State(_) => true,
        Expr::Op(_, args) => args.iter().any(reads_state),
        Expr::Case(arms, other) => arms.iter().any(|(c, v)| reads_state(c) || reads_state(v)) || reads_state(other),
        _ => false,
    }
}

fn fields_read(e: &Expr, read: &mut [bool]) {
    match e {
        Expr::Field(i) => read[*i] = true,
        Expr::Op(_, args) => args.iter().for_each(|a| fields_read(a, read)),
        Expr::Case(arms, other) => {
            arms.iter().for_each(|(c, v)| {
                fields_read(c, read);
                fields_read(v, read);
            });
            fields_read(other, read);
        }
        _ => {}
    }
}

/// A state that reads no other state, as two specs would have it the same.
fn shareable(state: &State) -> bool {
    let key = match &state.key {
        StateKey::Fields(values) => values.iter().any(reads_state),
        _ => false,
    };
    !key && !state.when.as_ref().is_some_and(reads_state)
}

fn same_state(a: &State, b: &State) -> bool {
    a.kind == b.kind && a.key == b.key && a.when == b.when && (a.key == StateKey::Global || a.entries == b.entries)
}

/// Compiles the specs, in order, into one program.
pub fn compile(specs: &[&Spec]) -> Result<Compiled, CompileError> {
    let mut g = Gen { insns: Vec::new(), fields: Vec::new(), consts: Vec::new(), live: 0, state_regs: Vec::new(), let_regs: Vec::new(), record_fields: Vec::new() };
    let mut maps = BTreeMap::new();
    let mut outputs = Vec::new();
    let mut records = Vec::new();
    let arp = specs.iter().any(|s| s.arp);
    let mut connection = None;
    let (mut states, mut globals, mut rings, mut tables) = (0usize, 0usize, 0usize, 0usize);
    // States more than one spec has (the same kind, key, condition and size, reading no other
    // state): computed once, before the specs, into registers every spec keeps.
    let mut shared: Vec<&State> = Vec::new();
    for (n, spec) in specs.iter().enumerate() {
        for state in spec.state.iter().filter(|s| !spec.arp && shareable(s)) {
            let elsewhere = specs.iter().enumerate().any(|(m, other)| m != n && !other.arp && other.state.iter().any(|o| same_state(o, state)));
            if elsewhere && !shared.iter().any(|s| same_state(s, state)) {
                shared.push(state);
            }
        }
    }
    let keep = shared.len() as u32;
    let mut slots = States { states: &mut states, globals: &mut globals, maps: &mut maps };
    if keep > 0 {
        g.emit(Gen::ins(op::CLEAR, 0, 0, 0))?;
        if arp {
            g.emit(Gen::ins(op::SEE, 0, 0, 0))?;
        }
        g.live = 0;
        g.state_regs.clear();
        for _ in &shared {
            let r = g.alloc()?;
            g.state_regs.push(r);
        }
        for (i, state) in shared.iter().enumerate() {
            g.state(state, i, &mut slots)?;
        }
        if arp {
            g.emit(Gen::ins(op::SPECEND, 0, 0, 0))?;
        }
    }
    for spec in specs {
        g.emit(Insn { imm: keep, ..Gen::ins(op::CLEAR, 0, 0, 0) })?;
        if arp {
            g.emit(Insn { imm: spec.arp.into(), ..Gen::ins(op::SEE, 0, 0, 0) })?;
        }
        g.live = ((1u64 << keep) - 1) as u32;
        g.state_regs.clear();
        let mut own = Vec::new();
        for state in &spec.state {
            match shared.iter().position(|s| !spec.arp && shareable(state) && same_state(s, state)) {
                Some(r) => g.state_regs.push(r as u8),
                None => {
                    let r = g.alloc()?;
                    g.state_regs.push(r);
                    own.push(state);
                }
            }
        }
        for (i, state) in spec.state.iter().enumerate() {
            if !own.iter().any(|o| std::ptr::eq(*o, state)) {
                continue;
            }
            g.state(state, i, &mut slots)?;
        }
        let maps = &mut *slots.maps;
        let layout = &spec.definition;
        match &spec.emit {
            Emit::Ring(ring) => {
                if rings == RINGS {
                    return Err(CompileError::TooMany { what: "ring and record specs", limit: RINGS });
                }
                if layout.value.fields.len() > abi::RING_FIELDS || layout.value.size > abi::RECORD_MAX {
                    return Err(invalid("ring", &format!("a record has at most {} fields and {} bytes", abi::RING_FIELDS, abi::RECORD_MAX)));
                }
                let mark = g.live;
                let cond = g.cond(&ring.when, "when")?;
                let mut fields = Vec::new();
                let mut need = 0;
                for (f, value) in layout.value.fields.iter().zip(&ring.values) {
                    let at = format!("value {}", f.name);
                    let copy = |kind| abi::Field { kind, reg: 0, size: f.size().min(60) as u8, big: 0, offset: f.offset as u16, pad: 0 };
                    fields.push(match value {
                        Expr::Source(Source::BytesIp) => copy(field::COPY_IP),
                        Expr::Source(Source::BytesL4) => copy(field::COPY_L4),
                        Expr::Source(Source::RingDrops) => reg_field(f, 0, &at).map(|x| abi::Field { kind: field::DROPS, ..x })?,
                        Expr::Source(Source::RingSeq) => reg_field(f, 0, &at).map(|x| abi::Field { kind: field::SEQ, ..x })?,
                        value => {
                            let r = g.expr(value, &at)?;
                            need |= bit(r);
                            reg_field(f, r, &at)?
                        }
                    });
                }
                let first = g.fields(fields)?;
                g.emit(Insn { imm: first, imm2: layout.value.size as u32, need: need | bit(cond), ..Gen::ins(op::RING, rings as u8, cond, layout.value.fields.len() as u8) })?;
                g.live = mark;
                maps.insert(ring_map(rings), MapSize { entries: ring.size, key_value: None });
                outputs.push(Output { map: ring_map(rings), ring: true, per_cpu: false, entries: 0, open: None, missed: None });
                rings += 1;
            }
            Emit::Connection(c) => {
                if connection.is_some() {
                    return Err(CompileError::TooMany { what: "connection spec", limit: 1 });
                }
                connection = Some(ConnectionProgram { zeek: c.zeek, entries: c.entries, ring_size: c.ring_size });
                outputs.push(Output {
                    map: CONNECTIONS_ENDED.to_string(),
                    ring: true,
                    per_cpu: false,
                    entries: c.entries,
                    open: Some(OpenRecords { map: CONNECTIONS.to_string(), key_size: KEY_LEN, locked: false }),
                    missed: Some((CONNECTION_STATS, STAT_MAP_FULL)),
                });
            }
            Emit::Record(record) => {
                if rings == RINGS {
                    return Err(CompileError::TooMany { what: "ring and record specs", limit: RINGS });
                }
                let map = g.record(record, &layout.value, records.len(), rings)?;
                maps.insert(ring_map(rings), MapSize { entries: record.ring_size, key_value: None });
                let open = OpenRecords { map: map.name.clone(), key_size: map.key_size, locked: true };
                let missed = Some((super::codegen::STATS_MAP, rings as u32 * 2 + 1));
                outputs.push(Output { map: ring_map(rings), ring: true, per_cpu: false, entries: record.entries, open: Some(open), missed });
                records.push(map);
                rings += 1;
            }
            Emit::Table(table) => {
                if tables == TABLES {
                    return Err(CompileError::TooMany { what: "table specs", limit: TABLES });
                }
                let key = layout.key.as_ref().expect("a table has a key");
                if key.fields.len() > abi::KEY_FIELDS || layout.value.fields.len() > abi::VALUE_FIELDS {
                    return Err(invalid("table", &format!("at most {} key fields and {} value fields", abi::KEY_FIELDS, abi::VALUE_FIELDS)));
                }
                if key.size > KEY_MAX || layout.value.size > VALUE_MAX {
                    return Err(invalid("table", &format!("the key is at most {KEY_MAX} bytes and the value at most {VALUE_MAX}")));
                }
                let slot = tables as u8;
                let per_cpu = u8::from(table.per_cpu);
                let mut overflow = (0u8, 0u8);
                if let Some(o) = &table.overflow {
                    let mark = g.live;
                    let mut fields = Vec::new();
                    for (f, v) in key.fields.iter().zip(&o.key) {
                        let r = g.expr(v, "overflow")?;
                        fields.push(reg_field(f, r, "overflow")?);
                    }
                    let first = g.fields(fields)?;
                    g.emit(Insn { imm: first, imm2: layout.value.size as u32, e: per_cpu, ..Gen::ins(op::TINIT, slot, 0, key.fields.len() as u8) })?;
                    g.live = mark;
                    let count = &layout.value.fields[o.count];
                    overflow = (count.size() as u8, count.offset as u8);
                }
                for update in &table.updates {
                    let mark = g.live;
                    let cond = g.cond(&update.when, "update")?;
                    let mut need = bit(cond);
                    let mut fields = Vec::new();
                    for (f, v) in key.fields.iter().zip(&update.key) {
                        let at = format!("key {}", f.name);
                        let r = g.expr(v, &at)?;
                        need |= bit(r);
                        fields.push(reg_field(f, r, &at)?);
                    }
                    let first_key = g.fields(fields)?;
                    let mut adds = Vec::new();
                    for (f, v) in layout.value.fields.iter().zip(&table.add) {
                        let at = format!("value {}", f.name);
                        let r = g.expr(v, &at)?;
                        need |= bit(r);
                        adds.push(abi::Field { kind: field::ADD, reg: r, size: f.size() as u8, big: 0, offset: f.offset as u16, pad: 0 });
                    }
                    let first_value = g.fields(adds)?;
                    g.emit(Insn {
                        c: layout.value.fields.len() as u8,
                        d: overflow.1,
                        e: per_cpu,
                        f: overflow.0,
                        imm: first_key,
                        imm2: first_value,
                        need,
                        ..Gen::ins(op::TUPD, slot, cond, key.fields.len() as u8)
                    })?;
                    g.live = mark;
                }
                let map = table_map(tables, table.per_cpu);
                maps.insert(map.clone(), MapSize { entries: table.entries, key_value: Some((key.size as u32, layout.value.size as u32)) });
                outputs.push(Output { map, ring: false, per_cpu: table.per_cpu, entries: table.entries, open: None, missed: None });
                tables += 1;
            }
        }
        if arp {
            g.emit(Gen::ins(op::SPECEND, 0, 0, 0))?;
        }
    }
    g.insns.push(Gen::ins(op::END, 0, 0, 0));
    for slot in states..STATES {
        maps.insert(state_map(slot), MapSize { entries: 1, key_value: None });
    }
    for slot in rings..RINGS {
        maps.insert(ring_map(slot), MapSize { entries: UNUSED_RING, key_value: None });
    }
    for slot in 0..TABLES {
        for per_cpu in [false, true] {
            maps.entry(table_map(slot, per_cpu)).or_insert(MapSize { entries: 1, key_value: None });
        }
    }
    if let Some(room) = records.iter().map(|r| (2 * r.record_size).max(r.value_size())).max() {
        let size = SCRATCH_HEADER + room;
        maps.insert(super::codegen::SCRATCH_MAP.to_string(), MapSize { entries: 1, key_value: Some((4, size as u32)) });
    }
    let mut program = Box::new(Program::EMPTY);
    program.insns[..g.insns.len()].copy_from_slice(&g.insns);
    program.fields[..g.fields.len()].copy_from_slice(&g.fields);
    program.consts[..g.consts.len()].copy_from_slice(&g.consts);
    Ok(Compiled { program, maps, outputs, records, connection, frame_time: false, arp })
}

#[cfg(test)]
mod tests;

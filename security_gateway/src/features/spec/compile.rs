//! Compiles feature specs into the program the core program's spec interpreter runs (gw-common's
//! `spec`), and says which map each spec fills and how big each map is.

use std::collections::BTreeMap;

use gw_common::spec::{
    self as abi, FLOW_KEY_LEN, GLOBALS, Insn, KEY_FLOW, KEY_GLOBAL, KEY_MAX, MAX_CONSTS, MAX_FIELDS, MAX_INSNS,
    NONE, Program, REGS, RINGS, STATES, TABLES, VALUE_MAX, field, kind, op, src,
};
use thiserror::Error;

use super::{Emit, Expr, Op, Source, SOURCES, Spec, State, StateKey, StateKind};
use crate::features::definition::{Endian, Field as DefField};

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
}

pub struct Compiled {
    pub program: Box<Program>,
    pub maps: BTreeMap<String, MapSize>,
    /// One per spec, in order.
    pub outputs: Vec<Output>,
}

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

pub fn table_map(slot: usize, per_cpu: bool) -> String {
    if per_cpu { format!("SP_PTAB{slot}") } else { format!("SP_TAB{slot}") }
}

fn source_number(s: Source) -> u32 {
    let n = SOURCES.iter().position(|i| i.source == s).expect("every source is listed") as u32;
    debug_assert!(n <= src::RING_SEQ);
    n
}

struct Gen {
    insns: Vec<Insn>,
    fields: Vec<abi::Field>,
    consts: Vec<u64>,
    /// The next free register.
    next: u8,
    /// The register that holds each state of the spec being compiled.
    state_regs: Vec<u8>,
}

impl Gen {
    fn alloc(&mut self) -> Result<u8, CompileError> {
        if usize::from(self.next) >= REGS {
            return Err(CompileError::TooMany { what: "values alive at once in a spec", limit: REGS });
        }
        self.next += 1;
        Ok(self.next - 1)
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
                let mark = self.next;
                let regs: Vec<u8> = args.iter().map(|a| self.expr(a, at)).collect::<Result<_, _>>()?;
                let code = match o {
                    Op::Add => op::ADD,
                    Op::Sub => op::SUB,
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
                self.next = mark;
                Ok(r)
            }
            Expr::Case(arms, other) => {
                let r = self.alloc()?;
                let mark = self.next;
                let mut acc = self.expr(other, at)?;
                for (cond, value) in arms.iter().rev() {
                    let c = self.expr(cond, at)?;
                    let v = self.expr(value, at)?;
                    self.emit(Insn { c: acc, ..Self::ins(op::SEL, r, c, v) })?;
                    acc = r;
                    self.next = mark;
                }
                Ok(r)
            }
        }
    }

    /// Emits state `state`, whose register is `self.state_regs[i]`, and gives it a map slot.
    fn state(&mut self, state: &State, i: usize, slots: &mut States<'_>) -> Result<(), CompileError> {
        let at = format!("state {}", state.name);
        let mark = self.next;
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
                        if values.len() > abi::KEY_FIELDS {
                            return Err(CompileError::TooMany { what: "values in a state's key", limit: abi::KEY_FIELDS });
                        }
                        let mut fields = Vec::new();
                        for (k, v) in values.iter().enumerate() {
                            let r = self.expr(v, &at)?;
                            insn.need |= bit(r);
                            fields.push(abi::Field { kind: field::REG, reg: r, size: 8, big: 0, offset: (k * 8) as u16, pad: 0 });
                        }
                        insn.b = values.len() as u8;
                        insn.imm = self.fields(fields)?;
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
        self.next = mark;
        Ok(())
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
    let mut g = Gen { insns: Vec::new(), fields: Vec::new(), consts: Vec::new(), next: 0, state_regs: Vec::new() };
    let mut maps = BTreeMap::new();
    let mut outputs = Vec::new();
    let (mut states, mut globals, mut rings, mut tables) = (0usize, 0usize, 0usize, 0usize);
    let mut table_values = Vec::new();
    // States more than one spec has (the same kind, key, condition and size, reading no other
    // state): computed once, before the specs, into registers every spec keeps.
    let mut shared: Vec<&State> = Vec::new();
    for (n, spec) in specs.iter().enumerate() {
        for state in spec.state.iter().filter(|s| shareable(s)) {
            let elsewhere = specs.iter().enumerate().any(|(m, other)| m != n && other.state.iter().any(|o| same_state(o, state)));
            if elsewhere && !shared.iter().any(|s| same_state(s, state)) {
                shared.push(state);
            }
        }
    }
    let keep = shared.len() as u32;
    let mut slots = States { states: &mut states, globals: &mut globals, maps: &mut maps };
    if keep > 0 {
        g.emit(Gen::ins(op::CLEAR, 0, 0, 0))?;
        g.next = 0;
        g.state_regs.clear();
        for _ in &shared {
            let r = g.alloc()?;
            g.state_regs.push(r);
        }
        for (i, state) in shared.iter().enumerate() {
            g.state(state, i, &mut slots)?;
        }
    }
    for spec in specs {
        g.emit(Insn { imm: keep, ..Gen::ins(op::CLEAR, 0, 0, 0) })?;
        g.next = keep as u8;
        g.state_regs.clear();
        let mut own = Vec::new();
        for state in &spec.state {
            match shared.iter().position(|s| shareable(state) && same_state(s, state)) {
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
                    return Err(CompileError::TooMany { what: "ring specs", limit: RINGS });
                }
                if layout.value.fields.len() > abi::RING_FIELDS || layout.value.size > abi::RECORD_MAX {
                    return Err(invalid("ring", &format!("a record has at most {} fields and {} bytes", abi::RING_FIELDS, abi::RECORD_MAX)));
                }
                let mark = g.next;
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
                g.next = mark;
                maps.insert(ring_map(rings), MapSize { entries: ring.size, key_value: None });
                outputs.push(Output { map: ring_map(rings), ring: true, per_cpu: false, entries: 0 });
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
                    let mark = g.next;
                    let mut fields = Vec::new();
                    for (f, v) in key.fields.iter().zip(&o.key) {
                        let r = g.expr(v, "overflow")?;
                        fields.push(reg_field(f, r, "overflow")?);
                    }
                    let first = g.fields(fields)?;
                    g.emit(Insn { imm: first, imm2: layout.value.size as u32, e: per_cpu, ..Gen::ins(op::TINIT, slot, 0, key.fields.len() as u8) })?;
                    g.next = mark;
                    let count = &layout.value.fields[o.count];
                    overflow = (count.size() as u8, count.offset as u8);
                }
                for update in &table.updates {
                    let mark = g.next;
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
                    g.next = mark;
                }
                table_values.push(layout.value.size as u32);
                let map = table_map(tables, table.per_cpu);
                maps.insert(map.clone(), MapSize { entries: table.entries, key_value: Some((key.size as u32, layout.value.size as u32)) });
                outputs.push(Output { map, ring: false, per_cpu: table.per_cpu, entries: table.entries });
                tables += 1;
            }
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
    let mut program = Box::new(Program::EMPTY);
    program.on = u32::from(!specs.is_empty());
    program.table_value = [VALUE_MAX as u32; TABLES];
    for (slot, size) in table_values.iter().enumerate() {
        program.table_value[slot] = *size;
    }
    program.insns[..g.insns.len()].copy_from_slice(&g.insns);
    program.fields[..g.fields.len()].copy_from_slice(&g.fields);
    program.consts[..g.consts.len()].copy_from_slice(&g.consts);
    Ok(Compiled { program, maps, outputs })
}

#[cfg(test)]
mod tests;

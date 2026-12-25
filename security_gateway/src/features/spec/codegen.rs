//! Generates eBPF instructions from the program `compile` made for the interpreter (DECISIONS.md
//! §26, A): one straight run of code for the specs, with every offset, size and map a constant.
//! The core program tail-calls it with the parsed packet in `__sk_buff.cb` (gw-common's
//! `spec::tail`) and it tail-calls the core program's rest.
//!
//! Values live in stack slots, one per interpreter register. Whether a value is there is known
//! when generating for most values; for the rest (states, division, shifts, l4.hdr_len) one bit
//! per register in r7 says so at run time.

use std::collections::BTreeMap;
use std::os::fd::RawFd;

use gw_common::spec::{Field, Insn, RECORD_HEADER, RECORD_LIVE, RECORD_NEW, RECORD_REMOVED, RECORD_RESET, KEY_FLOW, KEY_GLOBAL, NONE, Program, REGS, field, how, kind, op, src, tail, then};
use thiserror::Error;

use super::compile::{Compiled, MapSize, RecordMap, SCRATCH_HEADER, record_map, ring_map, state_map, table_map};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CodegenError {
    #[error("the core program has no map {0:?}")]
    NoMap(String),
    #[error("instruction {0} cannot be generated")]
    Unsupported(usize),
    #[error("the generated program is too long: a jump spans more than 32767 instructions ({0})")]
    TooLong(usize),
}

pub const GLOBAL_MAP: &str = "SP_GLOBAL";
pub const STATS_MAP: &str = "SP_STATS";
pub const PROGS_MAP: &str = "SPEC_PROGS";
/// Per-CPU memory the validity bits go through where paths join (the interpreter's scratch map).
pub const SCRATCH_MAP: &str = "SP_SCRATCH";

const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R5: u8 = 5;
const CTX: u8 = 6;
const VALID: u8 = 7;
const PTR: u8 = 8;
const SCRATCH: u8 = 9;
const FP: u8 = 10;

const B: u8 = 0x10;
const H: u8 = 0x08;
const W: u8 = 0x00;
const DW: u8 = 0x18;

const ADD: u8 = 0x00;
const SUB: u8 = 0x10;
const MUL: u8 = 0x20;
const DIV: u8 = 0x30;
const OR: u8 = 0x40;
const AND: u8 = 0x50;
const LSH: u8 = 0x60;
const RSH: u8 = 0x70;
const MOV: u8 = 0xb0;
const XOR: u8 = 0xa0;

const JEQ: u8 = 0x10;
const JGT: u8 = 0x20;
const JGE: u8 = 0x30;
const JNE: u8 = 0x50;
const JSLT: u8 = 0xc0;
const JLT: u8 = 0xa0;
const JLE: u8 = 0xb0;

const MAP_LOOKUP: i32 = 1;
const MAP_UPDATE: i32 = 2;
const MAP_DELETE: i32 = 3;
const KTIME_GET_NS: i32 = 5;
const TAIL_CALL: i32 = 12;
const SKB_LOAD_BYTES: i32 = 26;
const SPIN_LOCK: i32 = 93;
const SPIN_UNLOCK: i32 = 94;
const RINGBUF_OUTPUT: i32 = 130;
const RINGBUF_RESERVE: i32 = 131;
const RINGBUF_SUBMIT: i32 = 132;
const RINGBUF_DISCARD: i32 = 133;

const BPF_NOEXIST: i32 = 1;
const ETH_HLEN: i32 = 14;
const TCX_NEXT: i32 = -1;

/// Stack: the registers' slots, the packet time, three 64-byte buffers and an 8-byte one.
const fn slot(r: u8) -> i16 {
    -8 * (r as i16 + 1)
}
const TIME: i16 = -264;
const KEY: i16 = -328;
const OKEY: i16 = -392;
const VAL: i16 = -456;
const TMP: i16 = -464;
/// Read before the specs run (no helper can be called while a record is locked); TCP_WINDOW is -1
/// when there is none.
const WINDOW: i16 = -472;
const TTL: i16 = -480;

/// In the scratch map's value: for the record ended before this packet and the one after it, its
/// reason + 1 when it is to be sent; whether the record is to be removed; then the two records.
/// In memory, not in registers or the stack, so the verifier does not follow each combination.
const SEND: [i16; 2] = [8, 16];
const REMOVE: i16 = 24;
/// Then the registers, for a program with records: a record's many conditions, each known on each
/// path of a stack slot, would make the verifier follow every combination of them.
const SCRATCH_SLOTS: i16 = 32 + 8 * REGS as i16;
const _: () = assert!(SCRATCH_SLOTS as usize == SCRATCH_HEADER);
/// How often a record is looked up when other CPUs keep removing it.
const LOOKUPS: usize = 4;
/// In a record's map value.
const STATUS: i16 = 4;
const QUIET: i16 = STATUS + 2;
const RECORD: i16 = RECORD_HEADER as i16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Known {
    No,
    Maybe,
    Yes,
}

#[derive(Clone, Copy)]
struct Label(usize);

fn encode(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    u64::from(code) | u64::from(dst & 0xf) << 8 | u64::from(src & 0xf) << 12 | u64::from(off as u16) << 16 | u64::from(imm as u32) << 32
}

/// A jump with an offset (not a call or exit; the second half of a 64-bit load is code 0).
fn is_jump(insn: u64) -> bool {
    let code = insn as u8;
    matches!(code & 0x07, 0x05 | 0x06) && !matches!(code & 0xf0, 0x80 | 0x90)
}

struct Asm {
    out: Vec<u64>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, Label)>,
}

impl Asm {
    fn raw(&mut self, code: u8, dst: u8, src: u8, off: i16, imm: i32) {
        self.out.push(encode(code, dst, src, off, imm));
    }
    fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }
    fn bind(&mut self, l: Label) {
        self.labels[l.0] = Some(self.out.len());
    }
    fn jump(&mut self, code: u8, dst: u8, src: u8, imm: i32, l: Label) {
        self.fixups.push((self.out.len(), l));
        self.raw(code, dst, src, 0, imm);
    }
    fn used(&self, l: Label) -> bool {
        self.fixups.iter().any(|(_, f)| f.0 == l.0)
    }

    /// Resolves the jumps and drops the instructions no path reaches (the verifier refuses them).
    fn finish(self) -> Result<Vec<u64>, CodegenError> {
        let n = self.out.len();
        let mut target: Vec<Option<usize>> = vec![None; n];
        for (i, &insn) in self.out.iter().enumerate() {
            if is_jump(insn) {
                target[i] = Some((i as i64 + 1 + i64::from((insn >> 16) as u16 as i16)) as usize);
            }
        }
        for &(at, l) in &self.fixups {
            target[at] = Some(self.labels[l.0].expect("every label is bound"));
        }
        let mut reached = vec![false; n];
        let mut todo = vec![0usize];
        while let Some(i) = todo.pop() {
            if i >= n || reached[i] {
                continue;
            }
            reached[i] = true;
            let code = self.out[i] as u8;
            if code == 0x18 {
                reached[i + 1] = true;
                todo.push(i + 2);
                continue;
            }
            if let Some(t) = target[i] {
                todo.push(t);
            }
            if code != 0x05 && code != 0x95 {
                todo.push(i + 1);
            }
        }
        let mut index = vec![0usize; n + 1];
        let mut next = 0;
        for i in 0..n {
            index[i] = next;
            if reached[i] {
                next += 1;
            }
        }
        index[n] = next;
        let mut out = Vec::with_capacity(next);
        for i in (0..n).filter(|&i| reached[i]) {
            let mut insn = self.out[i];
            if let Some(t) = target[i] {
                let off = index[t] as i64 - index[i] as i64 - 1;
                let off = i16::try_from(off).map_err(|_| CodegenError::TooLong(next))?;
                insn = (insn & !(0xffff << 16)) | u64::from(off as u16) << 16;
            }
            out.push(insn);
        }
        Ok(out)
    }

    fn mov(&mut self, dst: u8, src: u8) {
        self.raw(0x07 | MOV | 0x08, dst, src, 0, 0);
    }
    fn movi(&mut self, dst: u8, imm: i32) {
        self.raw(0x07 | MOV, dst, 0, 0, imm);
    }
    /// dst = imm, zero-extended (32-bit move).
    fn movu(&mut self, dst: u8, imm: u32) {
        self.raw(0x04 | MOV, dst, 0, 0, imm as i32);
    }
    fn alu(&mut self, op: u8, dst: u8, src: u8) {
        self.raw(0x07 | op | 0x08, dst, src, 0, 0);
    }
    fn alui(&mut self, op: u8, dst: u8, imm: i32) {
        self.raw(0x07 | op, dst, 0, 0, imm);
    }
    fn alu32i(&mut self, op: u8, dst: u8, imm: i32) {
        self.raw(0x04 | op, dst, 0, 0, imm);
    }
    fn ld64(&mut self, dst: u8, src: u8, imm: u64) {
        self.raw(0x18, dst, src, 0, imm as u32 as i32);
        self.raw(0, 0, 0, 0, (imm >> 32) as u32 as i32);
    }
    fn map(&mut self, dst: u8, fd: RawFd) {
        self.ld64(dst, 1, fd as u32 as u64);
    }
    fn ldx(&mut self, size: u8, dst: u8, src: u8, off: i16) {
        self.raw(0x61 | size, dst, src, off, 0);
    }
    fn stx(&mut self, size: u8, dst: u8, off: i16, src: u8) {
        self.raw(0x63 | size, dst, src, off, 0);
    }
    fn st(&mut self, size: u8, dst: u8, off: i16, imm: i32) {
        self.raw(0x62 | size, dst, 0, off, imm);
    }
    /// *(dst + off) += src atomically; with `fetch`, src gets the old value.
    fn atomic_add(&mut self, size: u8, dst: u8, off: i16, src: u8, fetch: bool) {
        self.raw(0xc3 | size, dst, src, off, i32::from(fetch));
    }
    fn bswap(&mut self, dst: u8, bits: i32) {
        self.raw(0xdc, dst, 0, 0, bits);
    }
    fn jmp(&mut self, op: u8, dst: u8, src: u8, l: Label) {
        self.jump(0x05 | op | 0x08, dst, src, 0, l);
    }
    fn jmpi(&mut self, op: u8, dst: u8, imm: i32, l: Label) {
        self.jump(0x05 | op, dst, 0, imm, l);
    }
    fn jmp32i(&mut self, op: u8, dst: u8, imm: i32, l: Label) {
        self.jump(0x06 | op, dst, 0, imm, l);
    }
    /// Skips the next `n` instructions when the condition holds.
    fn skip(&mut self, op: u8, dst: u8, src: Option<u8>, imm: i32, n: i16) {
        match src {
            Some(s) => self.raw(0x05 | op | 0x08, dst, s, n, 0),
            None => self.raw(0x05 | op, dst, 0, n, imm),
        }
    }
    fn ja(&mut self, l: Label) {
        self.jump(0x05, 0, 0, 0, l);
    }
    fn call(&mut self, helper: i32) {
        self.raw(0x85, 0, 0, 0, helper);
    }
    fn exit(&mut self) {
        self.raw(0x95, 0, 0, 0, 0);
    }
    fn stack_ptr(&mut self, dst: u8, off: i16) {
        self.mov(dst, FP);
        self.alui(ADD, dst, i32::from(off));
    }
    /// Zeroes `len` bytes at base + off (base + off 8-byte aligned).
    fn zero(&mut self, base: u8, off: i16, len: usize) {
        let mut at = 0;
        for (size, width) in [(DW, 8), (W, 4), (H, 2), (B, 1)] {
            while len - at >= width {
                self.st(size, base, off + at as i16, 0);
                at += width;
            }
        }
    }
    /// Stores the low `size` bytes of `src` at base + off; bytewise when not aligned to its size.
    /// Clobbers R0 for a bytewise store.
    fn store(&mut self, base: u8, off: i16, size: u8, src: u8) {
        let code = match size {
            1 => B,
            2 => H,
            4 => W,
            _ => DW,
        };
        if i32::from(off).rem_euclid(i32::from(size)) == 0 {
            self.stx(code, base, off, src);
            return;
        }
        for i in 0..size {
            self.mov(R0, src);
            if i > 0 {
                self.alui(RSH, R0, i32::from(i) * 8);
            }
            self.stx(B, base, off + i16::from(i), R0);
        }
    }
    /// dst = (dst != 0), without a branch; clobbers `tmp`.
    fn nonzero(&mut self, dst: u8, tmp: u8) {
        self.mov(tmp, dst);
        self.raw(0x87, tmp, 0, 0, 0);
        self.alu(OR, dst, tmp);
        self.alui(RSH, dst, 63);
    }
    /// R0 = (a < b) for unsigned a and b, without a branch; clobbers R3.
    fn less(&mut self, a: u8, b: u8) {
        self.mov(R0, a);
        self.alu(XOR, R0, b);
        self.alui(XOR, R0, -1);
        self.mov(R3, a);
        self.alu(SUB, R3, b);
        self.alu(AND, R0, R3);
        self.mov(R3, a);
        self.alui(XOR, R3, -1);
        self.alu(AND, R3, b);
        self.alu(OR, R0, R3);
        self.alui(RSH, R0, 63);
    }
    /// a = a - b, or 0 when b is larger, without a branch; clobbers R0 and R3.
    fn sub_sat(&mut self, a: u8, b: u8) {
        self.less(a, b);
        self.alui(SUB, R0, 1);
        self.alu(SUB, a, b);
        self.alu(AND, a, R0);
    }
    fn cb(&mut self, dst: u8, word: usize) {
        self.ldx(W, dst, CTX, tail::CB + 4 * word as i16);
    }
}

/// What a pure instruction computes, for finding it again: op, imm, and its operands' values.
type ValueKey = (u8, u32, u32, u32, u32);

struct Gen<'a> {
    asm: Asm,
    program: &'a Program,
    maps: &'a BTreeMap<String, MapSize>,
    records: &'a [RecordMap],
    /// Where the registers are: a machine register and an offset (see `slot`).
    slots: (u8, i16),
    /// Whether ARP frames can come.
    arp: bool,
    /// Where the spec being generated ends.
    spec_end: Option<Label>,
    record: Option<Open>,
    fds: BTreeMap<String, RawFd>,
    /// For each register that holds its own value (not an alias): whether it is there.
    known: [Known; REGS],
    /// A register whose value is another register's (found again, so not computed twice).
    alias: [Option<u8>; REGS],
    /// A register whose value is known when generating: nothing is stored for it.
    constant: [Option<u64>; REGS],
    /// Each register's value number, and where each pure computation's value is.
    value: [u32; REGS],
    values: BTreeMap<ValueKey, (u32, u8)>,
    next_value: u32,
    /// Whether the validity bits go through memory where paths join; whether any path joined.
    launder: bool,
    joined: bool,
}

/// The record spec being generated.
#[derive(Clone, Copy)]
struct Open {
    slot: u8,
    ring: u32,
    size: i16,
    /// The packet does not reach a record.
    skip: Label,
    /// Past the "before" rules; past the others.
    begun: Label,
    done: Label,
}

/// What the interpreter computes for a binary operation on two values (None: missing).
fn fold(op: u8, a: u64, b: u64) -> Option<u64> {
    Some(match op {
        op::ADD => a.wrapping_add(b),
        op::SUB => a.wrapping_sub(b),
        op::SUBS => a.saturating_sub(b),
        op::MUL => a.wrapping_mul(b),
        op::DIV => a.checked_div(b)?,
        op::AND => a & b,
        op::OR => a | b,
        op::SHL => {
            if b >= 64 {
                return None;
            }
            a << b
        }
        op::SHR => {
            if b >= 64 {
                return None;
            }
            a >> b
        }
        op::EQ => u64::from(a == b),
        op::NE => u64::from(a != b),
        op::LT => u64::from(a < b),
        op::LE => u64::from(a <= b),
        op::GT => u64::from(a > b),
        op::GE => u64::from(a >= b),
        op::ALL2 => u64::from(a != 0 && b != 0),
        op::ANY2 => u64::from(a != 0 || b != 0),
        _ => return None,
    })
}

/// An immediate operand: a constant the 64-bit instructions take as is (sign-extended 32 bits).
fn immediate(v: Option<u64>) -> Option<i32> {
    v.filter(|&v| v < 1 << 31).map(|v| v as i32)
}

fn width_code(size: u8) -> u8 {
    match size {
        1 => B,
        2 => H,
        4 => W,
        _ => DW,
    }
}

impl Gen<'_> {
    fn fd(&self, name: &str) -> RawFd {
        self.fds[name]
    }

    fn key_size(&self, name: &str) -> (usize, usize) {
        let (k, v) = self.maps[name].key_value.unwrap_or((8, 8));
        (k as usize, v as usize)
    }

    fn field(&self, i: u32) -> Field {
        self.program.fields[i as usize]
    }

    fn canon(&self, r: u8) -> u8 {
        self.alias[r as usize].unwrap_or(r)
    }

    fn known_of(&self, r: u8) -> Known {
        self.known[self.canon(r) as usize]
    }

    fn constant_of(&self, r: u8) -> Option<u64> {
        let c = self.canon(r) as usize;
        if self.known[c] == Known::Yes { self.constant[c] } else { None }
    }

    /// Loads register `r`'s value into machine register `dst`.
    fn load(&mut self, dst: u8, r: u8) {
        let c = self.canon(r);
        match self.constant[c as usize] {
            Some(v) if v < 1 << 31 => self.asm.movi(dst, v as i32),
            Some(v) if v < 1 << 32 => self.asm.movu(dst, v as u32),
            Some(v) => self.asm.ld64(dst, 0, v),
            None => self.asm.ldx(DW, dst, self.slots.0, self.slots.1 + slot(c)),
        }
    }

    fn put(&mut self, r: u8, src: u8) {
        self.asm.stx(DW, self.slots.0, self.slots.1 + slot(r), src);
        self.constant[r as usize] = None;
    }

    fn set_constant(&mut self, d: u8, v: u64) {
        self.constant[d as usize] = Some(v);
        self.known[d as usize] = Known::Yes;
    }

    /// Gives alias `y` its own copy of the value it aliases.
    fn materialize(&mut self, y: u8) {
        let Some(d) = self.alias[y as usize].take() else { return };
        self.known[y as usize] = self.known[d as usize];
        self.constant[y as usize] = self.constant[d as usize];
        self.value[y as usize] = self.value[d as usize];
        if self.constant[d as usize].is_none() && self.known[d as usize] != Known::No {
            self.asm.ldx(DW, R0, self.slots.0, self.slots.1 + slot(d));
            self.asm.stx(DW, self.slots.0, self.slots.1 + slot(y), R0);
        }
        if self.known[d as usize] == Known::Maybe {
            self.asm.alu32i(AND, VALID, !Self::bit(y));
            self.asm.raw(0xbc, R0, VALID, 0, 0);
            self.asm.alu32i(RSH, R0, i32::from(d));
            self.asm.alu32i(AND, R0, 1);
            self.asm.alu32i(LSH, R0, i32::from(y));
            self.asm.raw(0x04 | OR | 0x08, VALID, R0, 0, 0);
        }
    }

    /// Before `d` is written: registers that alias it get their own copy of its value, and so does
    /// `d` when it is itself an alias and the instruction reads it.
    fn begin(&mut self, d: u8, reads_d: bool) {
        if reads_d {
            self.materialize(d);
            if self.constant[d as usize].is_some() && self.known[d as usize] == Known::Yes {
                self.load(R1, d);
                self.asm.stx(DW, self.slots.0, self.slots.1 + slot(d), R1);
            }
        }
        for y in 0..REGS as u8 {
            if y != d && self.alias[y as usize] == Some(d) {
                self.materialize(y);
                for holder in self.values.values_mut() {
                    if holder.1 == d {
                        holder.1 = y;
                    }
                }
            }
        }
        self.alias[d as usize] = None;
        self.constant[d as usize] = None;
    }

    fn value_key(&self, i: &Insn) -> Option<ValueKey> {
        let v = |r: u8| if usize::from(r) < REGS { self.value[self.canon(r) as usize] } else { u32::MAX };
        match i.op {
            op::SRC => Some((i.op, i.imm, 0, 0, 0)),
            op::ADD..=op::SUBS => Some((i.op, 0, v(i.a), v(i.b), v(i.c))),
            _ => None,
        }
    }

    fn bit(r: u8) -> i32 {
        (1u32 << r) as i32
    }

    /// Jumps to `fail` unless every register in `regs` holds a value; false when one never does.
    fn need(&mut self, regs: impl IntoIterator<Item = u8>, fail: Label) -> bool {
        let mut mask = 0u32;
        for r in regs {
            let r = self.canon(r);
            match self.known[r as usize] {
                Known::No => return false,
                Known::Maybe => mask |= 1 << r,
                Known::Yes => {}
            }
        }
        if mask != 0 {
            self.asm.raw(0xbc, R0, VALID, 0, 0);
            self.asm.alu32i(AND, R0, mask as i32);
            self.asm.jmp32i(JNE, R0, mask as i32, fail);
        }
        true
    }

    /// An emit's or a state's `need` and condition: jumps to `fail` when it does not run.
    fn passes(&mut self, i: &Insn, fail: Label) -> bool {
        let regs = (0..REGS as u8).filter(|r| i.need & (1 << r) != 0);
        let cond = (i.a != NONE).then_some(i.a);
        if !self.need(regs.chain(cond), fail) {
            return false;
        }
        if let Some(c) = cond {
            self.load(R1, c);
            self.asm.jmpi(JEQ, R1, 0, fail);
        }
        true
    }

    /// Ends an instruction whose result may be missing: on the path that falls through here it is
    /// there, at `fail` it is not.
    fn result(&mut self, r: u8, fail: Label) {
        if !self.asm.used(fail) {
            self.asm.bind(fail);
            self.known[r as usize] = Known::Yes;
            return;
        }
        let end = self.asm.label();
        self.asm.alu32i(OR, VALID, Self::bit(r));
        self.asm.ja(end);
        self.asm.bind(fail);
        self.asm.alu32i(AND, VALID, !Self::bit(r));
        self.asm.bind(end);
        // Each path knows its bits, so the verifier would go on with each separately (and with
        // every later combination); read back from memory they are unknown and the paths merge.
        self.joined = true;
        if self.launder {
            self.asm.stx(W, SCRATCH, 0, VALID);
            self.asm.ldx(W, VALID, SCRATCH, 0);
        }
        self.known[r as usize] = Known::Maybe;
    }

    fn missing(&mut self, r: u8) {
        self.known[r as usize] = Known::No;
    }

    fn insn(&mut self, i: &Insn, at: usize) -> Result<(), CodegenError> {
        let writes = !matches!(
            i.op,
            op::CLEAR | op::RING | op::TINIT | op::TUPD | op::SEE | op::SPECEND | op::ROPEN | op::RBEFORE | op::REND | op::RINIT | op::RUPD
                | op::RLIVE | op::RCLOSE
        );
        let reads_d = matches!(i.op, op::ADD..=op::SUBS) && [i.a, i.b, i.c].contains(&i.dst)
            || i.op == op::STATE && (i.a == i.dst || i.need & (1 << i.dst) != 0);
        let key = self.value_key(i);
        if writes {
            if let Some(&(value, holder)) = key.as_ref().and_then(|k| self.values.get(k)) {
                if self.value[holder as usize] == value && self.alias[holder as usize].is_none() {
                    if holder != i.dst {
                        self.begin(i.dst, reads_d);
                        self.alias[i.dst as usize] = Some(holder);
                    }
                    self.value[i.dst as usize] = value;
                    return Ok(());
                }
            }
            self.begin(i.dst, reads_d);
        }
        self.emit(i, at)?;
        if writes {
            self.next_value += 1;
            self.value[i.dst as usize] = self.next_value;
            if let Some(k) = key {
                self.values.insert(k, (self.next_value, i.dst));
            }
        }
        Ok(())
    }

    fn emit(&mut self, i: &Insn, at: usize) -> Result<(), CodegenError> {
        match i.op {
            op::CLEAR => {
                let keep = i.imm as usize;
                for r in keep..REGS {
                    self.known[r] = Known::No;
                    self.alias[r] = None;
                    self.constant[r] = None;
                }
                self.values.clear();
                if keep == 0 {
                    self.asm.movu(VALID, 0);
                } else {
                    self.asm.alu32i(AND, VALID, ((1u64 << keep) - 1) as u32 as i32);
                }
            }
            op::LDI => self.set_constant(i.dst, u64::from(i.imm)),
            op::LDK => self.set_constant(i.dst, self.program.consts[i.imm as usize]),
            op::SRC => self.source(i.dst, i.imm, at)?,
            op::NOT | op::BITLEN => self.unary(i),
            op::PRESENT => self.present(i),
            op::DEFAULT => self.default(i),
            op::SEL => self.select(i),
            op::STATE => self.state(i),
            op::RING => self.ring(i),
            op::TINIT => self.tinit(i),
            op::TUPD => self.tupd(i),
            op::ADD..=op::ANY2 | op::SUBS => self.binary(i),
            op::SEE => {
                let end = self.asm.label();
                self.spec_end = Some(end);
                if self.arp && i.imm == 0 {
                    self.asm.cb(R1, 4);
                    self.asm.alu32i(RSH, R1, tail::ARP_BIT as i32);
                    self.asm.jmp32i(JNE, R1, 0, end);
                }
            }
            op::SPECEND => {
                let end = self.spec_end.take().ok_or(CodegenError::Unsupported(at))?;
                self.asm.bind(end);
            }
            op::ROPEN => self.open(i),
            op::RBEFORE..=op::RCLOSE => {
                let open = self.record.ok_or(CodegenError::Unsupported(at))?;
                match i.op {
                    op::RBEFORE => {
                        // What follows is skipped for a record without packets, so no copy may be left for it to make.
                        (0..REGS as u8).for_each(|r| self.materialize(r));
                        self.status_is_not(RECORD_LIVE, open.begun);
                    }
                    op::REND => self.rule(i, open),
                    op::RINIT => self.first_values(i, open),
                    op::FLD => {
                        let fail = self.asm.label();
                        if i.c != 0 {
                            self.asm.ldx(H, R1, PTR, STATUS);
                            self.asm.jmpi(JEQ, R1, RECORD_NEW as i32, fail);
                        } else {
                            self.status_is_not(RECORD_LIVE, fail);
                        }
                        self.asm.ldx(width_code(i.b), R1, PTR, RECORD + i.imm as i16);
                        self.put(i.dst, R1);
                        self.result(i.dst, fail);
                    }
                    op::FLDN => {
                        self.asm.ldx(width_code(i.b), R1, PTR, RECORD + i.imm as i16);
                        self.put(i.dst, R1);
                        self.known[i.dst as usize] = Known::Yes;
                    }
                    op::RUPD => self.update_field(i),
                    op::RLIVE => {
                        if i.d != 0 {
                            self.asm.st(DW, PTR, RECORD + i.imm as i16, 0);
                            let never = self.asm.label();
                            if self.need([i.b], never) {
                                self.load(R1, i.b);
                                self.asm.stx(DW, PTR, RECORD + i.imm as i16, R1);
                            }
                            self.asm.bind(never);
                        }
                        self.asm.st(W, PTR, STATUS, RECORD_LIVE as i32);
                        if i.e != 0 {
                            let (quiet, end) = (self.asm.label(), self.asm.label());
                            if self.need([i.c], quiet) {
                                self.load(R1, i.c);
                                self.asm.jmpi(JNE, R1, 0, end);
                            }
                            self.asm.bind(quiet);
                            self.asm.st(H, PTR, QUIET, 1);
                            self.asm.bind(end);
                        }
                    }
                    _ => {
                        self.close(i, open);
                        self.record = None;
                    }
                }
            }
            _ => return Err(CodegenError::Unsupported(at)),
        }
        Ok(())
    }

    fn source(&mut self, d: u8, n: u32, at: usize) -> Result<(), CodegenError> {
        let a = &mut self.asm;
        let mut maybe = None;
        match n {
            src::IP_SRC => a.cb(R1, 0),
            src::IP_DST => a.cb(R1, 1),
            src::L4_SRC_PORT => {
                a.cb(R1, 2);
                a.alu32i(AND, R1, 0xffff);
            }
            src::L4_DST_PORT => {
                a.cb(R1, 2);
                a.alu32i(RSH, R1, 16);
            }
            src::IP_TOTAL_LEN => {
                a.cb(R1, 3);
                a.alu32i(AND, R1, 0xffff);
            }
            src::IP_PROTO => {
                a.cb(R1, 3);
                a.alu32i(RSH, R1, 16);
                a.alu32i(AND, R1, 0xff);
            }
            src::TCP_FLAGS => {
                a.cb(R1, 3);
                a.alu32i(RSH, R1, 24);
            }
            src::IP_HDR_LEN => {
                a.cb(R1, 4);
                a.alu32i(AND, R1, 0xff);
            }
            src::L4_PRESENT => {
                a.cb(R1, 4);
                a.alu32i(RSH, R1, 8);
                a.alu32i(AND, R1, 1);
            }
            src::L4_HDR_LEN => {
                let fail = a.label();
                a.cb(R1, 4);
                a.mov(R0, R1);
                a.alu32i(RSH, R0, 24);
                a.alu32i(AND, R0, 1);
                a.jmp32i(JEQ, R0, 0, fail);
                a.alu32i(RSH, R1, 16);
                a.alu32i(AND, R1, 0xff);
                maybe = Some(fail);
            }
            src::ETH_ARP => {
                a.cb(R1, 4);
                a.alu32i(RSH, R1, tail::ARP_BIT as i32);
            }
            src::FRAME_LEN => a.ldx(W, R1, CTX, 0),
            src::IP_TTL => a.ldx(DW, R1, FP, TTL),
            src::TCP_WINDOW => {
                let fail = a.label();
                a.ldx(DW, R1, FP, WINDOW);
                a.jmpi(JEQ, R1, -1, fail);
                maybe = Some(fail);
            }
            src::L4_PAYLOAD_LEN => {
                let fail = a.label();
                a.cb(R4, 4);
                a.mov(R0, R4);
                a.alu32i(RSH, R0, 24);
                a.alu32i(AND, R0, 1);
                a.jmp32i(JEQ, R0, 0, fail);
                // The packet's end: the IPv4 total length says, but not past the frame.
                a.cb(R1, 3);
                a.alu32i(AND, R1, 0xffff);
                a.alui(ADD, R1, ETH_HLEN);
                a.ldx(W, R2, CTX, 0);
                a.sub_sat(R1, R2);
                // R1 = what is past the frame; take it back off.
                a.cb(R5, 3);
                a.alu32i(AND, R5, 0xffff);
                a.alui(ADD, R5, ETH_HLEN);
                a.alu(SUB, R5, R1);
                a.mov(R2, R4);
                a.alu32i(AND, R2, 0xff);
                a.alu32i(RSH, R4, 16);
                a.alu32i(AND, R4, 0xff);
                a.alu(ADD, R2, R4);
                a.alui(ADD, R2, ETH_HLEN);
                a.mov(R1, R5);
                a.sub_sat(R1, R2);
                maybe = Some(fail);
            }
            src::TIME_NS => a.ldx(DW, R1, FP, TIME),
            src::SKB_TSTAMP => a.ldx(DW, R1, CTX, tail::TSTAMP),
            _ => return Err(CodegenError::Unsupported(at)),
        }
        self.put(d, R1);
        match maybe {
            Some(fail) => self.result(d, fail),
            None => self.known[d as usize] = Known::Yes,
        }
        Ok(())
    }

    fn binary(&mut self, i: &Insn) {
        let (d, mut x, mut y) = (i.dst, i.a, i.b);
        let fail = self.asm.label();
        if !self.need([x, y], fail) {
            self.missing(d);
            self.asm.bind(fail);
            return;
        }
        if let (Some(a), Some(b)) = (self.constant_of(x), self.constant_of(y)) {
            match fold(i.op, a, b) {
                Some(v) => self.set_constant(d, v),
                None => self.missing(d),
            }
            self.asm.bind(fail);
            return;
        }
        let commutes = matches!(i.op, op::ADD | op::MUL | op::AND | op::OR | op::EQ | op::NE | op::ALL2 | op::ANY2);
        if commutes && immediate(self.constant_of(x)).is_some() {
            std::mem::swap(&mut x, &mut y);
        }
        let mut can_fail = self.known_of(x) == Known::Maybe || self.known_of(y) == Known::Maybe;
        let imm = immediate(self.constant_of(y));
        if matches!(i.op, op::DIV | op::SHL | op::SHR) {
            match self.constant_of(y) {
                Some(0) if i.op == op::DIV => {
                    self.missing(d);
                    self.asm.bind(fail);
                    return;
                }
                Some(v) if i.op != op::DIV && v >= 64 => {
                    self.missing(d);
                    self.asm.bind(fail);
                    return;
                }
                _ => {}
            }
        }
        let branchless = matches!(i.op, op::EQ | op::NE | op::LT | op::LE | op::GT | op::GE | op::ALL2 | op::ANY2 | op::SUBS);
        let imm = if branchless { None } else { imm };
        self.load(R1, x);
        if imm.is_none() {
            self.load(R2, y);
        }
        let a = &mut self.asm;
        let alu = |a: &mut Asm, op: u8| match imm {
            Some(v) => a.alui(op, R1, v),
            None => a.alu(op, R1, R2),
        };
        match i.op {
            op::ADD => alu(a, ADD),
            op::SUB => alu(a, SUB),
            op::SUBS => a.sub_sat(R1, R2),
            op::MUL => alu(a, MUL),
            op::AND => alu(a, AND),
            op::OR => alu(a, OR),
            op::DIV => {
                if imm.is_none() {
                    a.jmpi(JEQ, R2, 0, fail);
                    can_fail = true;
                }
                alu(a, DIV);
            }
            op::SHL | op::SHR => {
                if imm.is_none() {
                    a.jmpi(JGE, R2, 64, fail);
                    can_fail = true;
                }
                alu(a, if i.op == op::SHL { LSH } else { RSH });
            }
            // Without branches: a branch would leave each path with its own constant, and the
            // verifier would go on with every combination of them.
            op::EQ | op::NE => {
                a.alu(XOR, R1, R2);
                a.nonzero(R1, R0);
                if i.op == op::EQ {
                    a.alui(XOR, R1, 1);
                }
            }
            op::LT | op::GE => {
                a.less(R1, R2);
                a.mov(R1, R0);
                if i.op == op::GE {
                    a.alui(XOR, R1, 1);
                }
            }
            op::GT | op::LE => {
                a.less(R2, R1);
                a.mov(R1, R0);
                if i.op == op::LE {
                    a.alui(XOR, R1, 1);
                }
            }
            op::ALL2 => {
                a.nonzero(R1, R0);
                a.nonzero(R2, R0);
                a.alu(AND, R1, R2);
            }
            op::ANY2 => {
                a.alu(OR, R1, R2);
                a.nonzero(R1, R0);
            }
            _ => {}
        }
        self.put(d, R1);
        if can_fail {
            self.result(d, fail);
        } else {
            self.asm.bind(fail);
            self.known[d as usize] = Known::Yes;
        }
    }

    fn unary(&mut self, i: &Insn) {
        let (d, x) = (i.dst, i.a);
        let fail = self.asm.label();
        if !self.need([x], fail) {
            self.missing(d);
            self.asm.bind(fail);
            return;
        }
        if let Some(v) = self.constant_of(x) {
            self.set_constant(d, if i.op == op::NOT { u64::from(v == 0) } else { u64::from(64 - v.leading_zeros()) });
            self.asm.bind(fail);
            return;
        }
        let can_fail = self.known_of(x) == Known::Maybe;
        self.load(R1, x);
        let a = &mut self.asm;
        if i.op == op::NOT {
            a.nonzero(R1, R2);
            a.alui(XOR, R1, 1);
            a.mov(R0, R1);
        } else {
            // Binary search without branches: where x >> s is not 0, add s and keep x >> s.
            a.movi(R0, 0);
            for (s, log) in [(32, 5), (16, 4), (8, 3), (4, 2), (2, 1), (1, 0)] {
                a.mov(R2, R1);
                a.alui(RSH, R2, s);
                a.mov(R3, R2);
                a.nonzero(R3, R4);
                a.mov(R4, R3);
                a.alui(LSH, R4, log);
                a.alu(ADD, R0, R4);
                a.raw(0x87, R3, 0, 0, 0);
                a.alu(XOR, R2, R1);
                a.alu(AND, R2, R3);
                a.alu(XOR, R1, R2);
            }
            a.nonzero(R1, R2);
            a.alu(ADD, R0, R1);
        }
        self.put(d, R0);
        if can_fail {
            self.result(d, fail);
        } else {
            self.asm.bind(fail);
            self.known[d as usize] = Known::Yes;
        }
    }

    fn present(&mut self, i: &Insn) {
        match self.known_of(i.a) {
            Known::Yes => self.set_constant(i.dst, 1),
            Known::No => self.set_constant(i.dst, 0),
            Known::Maybe => {
                self.asm.raw(0xbc, R1, VALID, 0, 0);
                self.asm.alu32i(RSH, R1, i32::from(self.canon(i.a)));
                self.asm.alu32i(AND, R1, 1);
                self.put(i.dst, R1);
                self.known[i.dst as usize] = Known::Yes;
            }
        }
    }

    /// Loads register `r` into R1 or jumps to `fail` when it has no value.
    fn take(&mut self, r: u8, fail: Label) {
        match self.known_of(r) {
            Known::No => self.asm.ja(fail),
            Known::Maybe => {
                self.need([r], fail);
                self.load(R1, r);
            }
            Known::Yes => self.load(R1, r),
        }
    }

    fn default(&mut self, i: &Insn) {
        let (d, x, y) = (i.dst, i.a, i.b);
        let (kx, ky) = (self.known_of(x), self.known_of(y));
        if kx != Known::Maybe {
            let from = self.canon(if kx == Known::Yes { x } else { y });
            if from != d {
                self.alias[d as usize] = Some(from);
            }
            return;
        }
        let fail = self.asm.label();
        let store = self.asm.label();
        match kx {
            Known::Yes => self.load(R1, x),
            Known::No => self.take(y, fail),
            Known::Maybe => {
                let use_x = self.asm.label();
                self.asm.raw(0xbc, R0, VALID, 0, 0);
                self.asm.alu32i(AND, R0, Self::bit(self.canon(x)));
                self.asm.jmp32i(JNE, R0, 0, use_x);
                self.take(y, fail);
                self.asm.ja(store);
                self.asm.bind(use_x);
                self.load(R1, x);
            }
        }
        self.asm.bind(store);
        self.put(d, R1);
        let known = match (kx, ky) {
            (Known::Yes, _) | (_, Known::Yes) => Known::Yes,
            (Known::No, Known::No) => Known::No,
            _ => Known::Maybe,
        };
        match known {
            Known::Maybe => self.result(d, fail),
            k => {
                self.asm.bind(fail);
                self.known[d as usize] = k;
            }
        }
    }

    fn select(&mut self, i: &Insn) {
        let (d, cond, yes, no) = (i.dst, i.a, i.b, i.c);
        let (kc, ky, kn) = (self.known_of(cond), self.known_of(yes), self.known_of(no));
        let fail = self.asm.label();
        if kc == Known::No || (ky == Known::No && kn == Known::No) {
            self.missing(d);
            self.asm.bind(fail);
            return;
        }
        if let Some(c) = self.constant_of(cond) {
            let from = self.canon(if c != 0 { yes } else { no });
            match self.known_of(from) {
                Known::No => self.missing(d),
                _ if from != d => self.alias[d as usize] = Some(from),
                _ => {}
            }
            self.asm.bind(fail);
            return;
        }
        if kc == Known::Yes && ky == Known::Yes && kn == Known::Yes {
            self.load(R1, cond);
            self.load(R2, yes);
            self.load(R3, no);
            let a = &mut self.asm;
            a.nonzero(R1, R0);
            a.raw(0x87, R1, 0, 0, 0);
            a.alu(AND, R2, R1);
            a.alui(XOR, R1, -1);
            a.alu(AND, R3, R1);
            a.alu(OR, R2, R3);
            self.put(d, R2);
            self.asm.bind(fail);
            self.known[d as usize] = Known::Yes;
            return;
        }
        let otherwise = self.asm.label();
        let store = self.asm.label();
        self.take(cond, fail);
        self.asm.jmpi(JEQ, R1, 0, otherwise);
        self.take(yes, fail);
        self.asm.ja(store);
        self.asm.bind(otherwise);
        self.take(no, fail);
        self.asm.bind(store);
        self.put(d, R1);
        if kc == Known::Yes && ky == Known::Yes && kn == Known::Yes {
            self.asm.bind(fail);
            self.known[d as usize] = Known::Yes;
        } else {
            self.result(d, fail);
        }
    }

    /// Writes key fields (registers) into a zeroed key buffer on the stack.
    fn key_fields(&mut self, buf: i16, len: usize, first: u32, n: u8) {
        self.asm.zero(FP, buf, len);
        for k in 0..u32::from(n) {
            let f = self.field(first + k);
            self.load(R1, f.reg);
            if f.big != 0 && f.size > 1 {
                self.asm.bswap(R1, i32::from(f.size) * 8);
            }
            self.asm.store(FP, buf + f.offset as i16, f.size, R1);
        }
    }

    /// The 5-tuple key with the smaller (address, port) first, as the interpreter builds it.
    fn flow_key(&mut self) {
        let a = &mut self.asm;
        a.zero(FP, KEY, 16);
        a.cb(R1, 0);
        a.cb(R2, 1);
        a.cb(R3, 2);
        a.mov(R4, R3);
        a.alu32i(AND, R3, 0xffff);
        a.alu32i(RSH, R4, 16);
        a.mov(R0, R1);
        a.bswap(R0, 32);
        a.mov(R5, R2);
        a.bswap(R5, 32);
        let keep = a.label();
        let swap = a.label();
        a.jmp(JLT, R0, R5, keep);
        a.jmp(JGT, R0, R5, swap);
        a.jmp(JLE, R3, R4, keep);
        a.bind(swap);
        a.mov(R0, R1);
        a.mov(R1, R2);
        a.mov(R2, R0);
        a.mov(R0, R3);
        a.mov(R3, R4);
        a.mov(R4, R0);
        a.bind(keep);
        a.stx(W, FP, KEY, R1);
        a.stx(W, FP, KEY + 4, R2);
        a.bswap(R3, 16);
        a.bswap(R4, 16);
        a.stx(H, FP, KEY + 8, R3);
        a.stx(H, FP, KEY + 10, R4);
        a.cb(R1, 3);
        a.alu32i(RSH, R1, 16);
        a.alu32i(AND, R1, 0xff);
        a.stx(B, FP, KEY + 12, R1);
    }

    fn lookup(&mut self, map: RawFd, key: i16) {
        self.asm.map(R1, map);
        self.asm.stack_ptr(R2, key);
        self.asm.call(MAP_LOOKUP);
    }

    fn update(&mut self, map: RawFd, key: i16, value: i16, flags: i32) {
        self.asm.map(R1, map);
        self.asm.stack_ptr(R2, key);
        self.asm.stack_ptr(R3, value);
        self.asm.movi(R4, flags);
        self.asm.call(MAP_UPDATE);
    }

    /// R0 = pointer to SP_STATS[index], or 0.
    fn stats(&mut self, index: u32) {
        self.asm.st(W, FP, TMP, index as i32);
        let fd = self.fd(STATS_MAP);
        self.lookup(fd, TMP);
    }

    fn state(&mut self, i: &Insn) {
        let d = i.dst;
        let fail = self.asm.label();
        if !self.passes(i, fail) {
            self.missing(d);
            self.asm.bind(fail);
            return;
        }
        let valid = self.asm.label();
        if i.b == KEY_GLOBAL {
            self.asm.st(W, FP, TMP, i32::from(i.c));
            let fd = self.fd(GLOBAL_MAP);
            self.lookup(fd, TMP);
            self.asm.jmpi(JEQ, R0, 0, fail);
            if i.d == kind::COUNT {
                self.asm.movi(R1, 1);
                self.asm.atomic_add(DW, R0, 0, R1, true);
                self.put(d, R1);
            } else {
                self.asm.ldx(DW, R1, R0, 0);
                self.asm.ldx(DW, R2, FP, TIME);
                self.asm.stx(DW, R0, 0, R2);
                self.asm.jmpi(JEQ, R1, 0, fail);
                self.asm.alu(SUB, R2, R1);
                self.put(d, R2);
            }
        } else {
            let name = state_map(i.c as usize);
            let fd = self.fd(&name);
            let (len, _) = self.key_size(&name);
            if i.b == KEY_FLOW {
                self.flow_key();
            } else {
                self.key_fields(KEY, len, i.imm, i.b);
            }
            self.lookup(fd, KEY);
            let insert = self.asm.label();
            self.asm.jmpi(JEQ, R0, 0, insert);
            if i.d == kind::COUNT {
                self.asm.movi(R1, 1);
                self.asm.atomic_add(DW, R0, 0, R1, true);
                self.put(d, R1);
                self.asm.ja(valid);
                self.asm.bind(insert);
                self.asm.st(DW, FP, TMP, 1);
                self.update(fd, KEY, TMP, BPF_NOEXIST);
                let again = self.asm.label();
                self.asm.jmpi(JNE, R0, 0, again);
                self.asm.movi(R1, 0);
                self.put(d, R1);
                self.asm.ja(valid);
                self.asm.bind(again);
                self.lookup(fd, KEY);
                self.asm.jmpi(JEQ, R0, 0, fail);
                self.asm.movi(R1, 1);
                self.asm.atomic_add(DW, R0, 0, R1, true);
                self.put(d, R1);
            } else {
                self.asm.ldx(DW, R1, R0, 0);
                self.asm.ldx(DW, R2, FP, TIME);
                self.asm.stx(DW, R0, 0, R2);
                self.asm.alu(SUB, R2, R1);
                self.put(d, R2);
                self.asm.ja(valid);
                self.asm.bind(insert);
                self.update(fd, KEY, TIME, 0);
                self.asm.ja(fail);
            }
        }
        self.asm.bind(valid);
        self.result(d, fail);
    }

    fn ring(&mut self, i: &Insn) {
        let end = self.asm.label();
        if !self.passes(i, end) {
            self.asm.bind(end);
            return;
        }
        let fields: Vec<Field> = (0..u32::from(i.b)).map(|k| self.field(i.imm + k)).collect();
        // A header that cannot be copied means no record: checked before the ring is asked for
        // room, so such a packet does not count as a record the ring could not take.
        for f in fields.iter().filter(|f| matches!(f.kind, field::COPY_IP | field::COPY_L4)) {
            self.asm.cb(R4, 4);
            self.asm.mov(R2, R4);
            self.asm.alu32i(AND, R2, 0xff);
            if f.kind == field::COPY_L4 {
                self.asm.mov(R0, R4);
                self.asm.alu32i(RSH, R0, 24);
                self.asm.alu32i(AND, R0, 1);
                self.asm.jmp32i(JEQ, R0, 0, end);
                self.asm.alu32i(RSH, R4, 16);
                self.asm.alu32i(AND, R4, 0xff);
                self.asm.alu(ADD, R2, R4);
            } else {
                self.asm.mov(R4, R2);
            }
            self.asm.jmpi(JGT, R4, i32::from(f.size), end);
            if self.arp && f.kind == field::COPY_IP {
                self.asm.jmpi(JEQ, R4, 0, end);
            }
            self.asm.alui(ADD, R2, ETH_HLEN);
            self.asm.ldx(W, R0, CTX, 0);
            self.asm.jmp(JGT, R2, R0, end);
        }
        let ring = u32::from(i.dst);
        let size = i.imm2 as i32;
        let seq = fields.iter().find(|f| f.kind == field::SEQ).copied();
        let fd = self.fd(&ring_map(ring as usize));
        self.asm.map(R1, fd);
        self.asm.movi(R2, size);
        self.asm.movi(R3, 0);
        self.asm.call(RINGBUF_RESERVE);
        self.asm.mov(PTR, R0);
        let have = self.asm.label();
        self.asm.jmpi(JNE, PTR, 0, have);
        for index in [Some(ring * 2), seq.map(|_| ring * 2 + 1)].into_iter().flatten() {
            self.stats(index);
            self.asm.skip(JEQ, R0, None, 0, 2);
            self.asm.movi(R1, 1);
            self.asm.atomic_add(DW, R0, 0, R1, false);
        }
        self.asm.ja(end);
        self.asm.bind(have);
        self.asm.zero(PTR, 0, size as usize);
        let discard = self.asm.label();
        for f in &fields {
            let off = f.offset as i16;
            match f.kind {
                field::REG => {
                    self.load(R1, f.reg);
                    self.swap_and_store(f, R1);
                }
                field::DROPS => {
                    self.stats(ring * 2);
                    self.asm.movi(R1, 0);
                    self.asm.skip(JEQ, R0, None, 0, 1);
                    self.asm.ldx(DW, R1, R0, 0);
                    self.swap_and_store(f, R1);
                }
                field::COPY_IP | field::COPY_L4 => {
                    self.asm.cb(R4, 4);
                    if f.kind == field::COPY_IP {
                        self.asm.movi(R2, ETH_HLEN);
                        self.asm.alu32i(AND, R4, 0xff);
                    } else {
                        self.asm.mov(R2, R4);
                        self.asm.alu32i(AND, R2, 0xff);
                        self.asm.alui(ADD, R2, ETH_HLEN);
                        self.asm.alu32i(RSH, R4, 16);
                        self.asm.alu32i(AND, R4, 0xff);
                    }
                    let copied = self.asm.label();
                    self.asm.jmpi(JEQ, R4, 0, copied);
                    self.asm.jmpi(JGT, R4, i32::from(f.size), discard);
                    self.asm.mov(R1, CTX);
                    self.asm.mov(R3, PTR);
                    self.asm.alui(ADD, R3, i32::from(off));
                    self.asm.call(SKB_LOAD_BYTES);
                    self.asm.jmpi(JSLT, R0, 0, discard);
                    self.asm.bind(copied);
                }
                _ => {}
            }
        }
        if let Some(f) = seq {
            self.stats(ring * 2 + 1);
            self.asm.movi(R1, 0);
            self.asm.skip(JEQ, R0, None, 0, 2);
            self.asm.movi(R1, 1);
            self.asm.atomic_add(DW, R0, 0, R1, true);
            self.swap_and_store(&f, R1);
        }
        self.asm.mov(R1, PTR);
        self.asm.movi(R2, 0);
        self.asm.call(RINGBUF_SUBMIT);
        self.asm.ja(end);
        self.asm.bind(discard);
        self.asm.mov(R1, PTR);
        self.asm.movi(R2, 0);
        self.asm.call(RINGBUF_DISCARD);
        self.asm.bind(end);
    }

    fn swap_and_store(&mut self, f: &Field, r: u8) {
        if f.big != 0 && f.size > 1 {
            self.asm.bswap(r, i32::from(f.size) * 8);
        }
        self.asm.store(PTR, f.offset as i16, f.size, r);
    }

    fn table(&self, i: &Insn) -> (RawFd, usize, usize, bool) {
        let per_cpu = i.e != 0;
        let name = table_map(i.dst as usize, per_cpu);
        let (k, v) = self.key_size(&name);
        (self.fd(&name), k, v, per_cpu)
    }

    fn tinit(&mut self, i: &Insn) {
        let (fd, key_len, value_len, _) = self.table(i);
        let end = self.asm.label();
        self.key_fields(OKEY, key_len, i.imm, i.b);
        self.lookup(fd, OKEY);
        self.asm.jmpi(JNE, R0, 0, end);
        self.asm.zero(FP, VAL, value_len);
        self.update(fd, OKEY, VAL, BPF_NOEXIST);
        self.asm.bind(end);
    }

    /// Adds R1 to the `width`-byte value field at PTR + off.
    fn add_to(&mut self, off: i16, width: u8, per_cpu: bool) {
        let code = width_code(width);
        if per_cpu || i32::from(off) % i32::from(width) != 0 {
            self.asm.ldx(code, R2, PTR, off);
            self.asm.alu(ADD, R2, R1);
            self.asm.stx(code, PTR, off, R2);
        } else {
            self.asm.atomic_add(code, PTR, off, R1, false);
        }
    }

    fn add_values(&mut self, i: &Insn, per_cpu: bool) {
        for k in 0..u32::from(i.c) {
            let f = self.field(i.imm2 + k);
            self.load(R1, f.reg);
            self.add_to(f.offset as i16, f.size, per_cpu);
        }
    }

    fn tupd(&mut self, i: &Insn) {
        let (fd, key_len, value_len, per_cpu) = self.table(i);
        let end = self.asm.label();
        if !self.passes(i, end) {
            self.asm.bind(end);
            return;
        }
        self.key_fields(KEY, key_len, i.imm, i.b);
        self.lookup(fd, KEY);
        let insert = self.asm.label();
        self.asm.jmpi(JEQ, R0, 0, insert);
        self.asm.mov(PTR, R0);
        self.add_values(i, per_cpu);
        self.asm.ja(end);
        self.asm.bind(insert);
        self.asm.zero(FP, VAL, value_len);
        for k in 0..u32::from(i.c) {
            let f = self.field(i.imm2 + k);
            self.load(R1, f.reg);
            self.asm.store(FP, VAL + f.offset as i16, f.size, R1);
        }
        self.update(fd, KEY, VAL, BPF_NOEXIST);
        self.asm.jmpi(JEQ, R0, 0, end);
        self.lookup(fd, KEY);
        let overflow = self.asm.label();
        self.asm.jmpi(JEQ, R0, 0, overflow);
        self.asm.mov(PTR, R0);
        self.add_values(i, per_cpu);
        self.asm.ja(end);
        self.asm.bind(overflow);
        if i.f != 0 {
            self.lookup(fd, OKEY);
            self.asm.jmpi(JEQ, R0, 0, end);
            self.asm.mov(PTR, R0);
            self.asm.movi(R1, 1);
            self.add_to(i16::from(i.d), i.f, per_cpu);
        }
        self.asm.bind(end);
    }
}

impl Gen<'_> {
    /// Jumps to `to` when the record's status is another than `status`.
    fn status_is_not(&mut self, status: u32, to: Label) {
        self.asm.ldx(H, R1, PTR, STATUS);
        self.asm.jmpi(JNE, R1, status as i32, to);
    }

    /// Adds 1 to SP_STATS[index].
    fn count(&mut self, index: u32) {
        self.stats(index);
        self.asm.skip(JEQ, R0, None, 0, 2);
        self.asm.movi(R1, 1);
        self.asm.atomic_add(DW, R0, 0, R1, false);
    }

    /// Copies the locked record to the scratch map, to be sent once it is unlocked.
    fn keep_copy(&mut self, open: Open, which: usize, reason: i32) {
        let to = SCRATCH_HEADER as i16 + which as i16 * open.size;
        for at in (0..open.size).step_by(8) {
            self.asm.ldx(DW, R1, PTR, RECORD + at);
            self.asm.stx(DW, SCRATCH, to + at, R1);
        }
        self.asm.st(DW, SCRATCH, SEND[which], reason + 1);
    }

    fn open(&mut self, i: &Insn) {
        let open = Open {
            slot: i.dst,
            ring: u32::from(i.c),
            size: i.imm2 as i16,
            skip: self.asm.label(),
            begun: self.asm.label(),
            done: self.asm.label(),
        };
        self.record = Some(open);
        // When the condition can never hold the rest is dropped as unreachable.
        if !self.passes(i, open.skip) {
            self.asm.ja(open.skip);
        }
        let name = record_map(usize::from(i.dst));
        let fd = self.fd(&name);
        let key_size = self.records[usize::from(i.dst)].key_size;
        match i.b {
            KEY_FLOW => self.flow_key(),
            KEY_GLOBAL => self.asm.zero(FP, KEY, key_size),
            n => self.key_fields(KEY, key_size, i.imm, n),
        }
        for off in [SEND[0], SEND[1], REMOVE] {
            self.asm.st(DW, SCRATCH, off, 0);
        }
        let locked = self.asm.label();
        // Another CPU can remove the record between the lookup and the lock, and the kernel can give
        // its memory to another key at once; both show under the lock, and the record is looked up again.
        for _ in 0..LOOKUPS {
            let (found, again) = (self.asm.label(), self.asm.label());
            self.lookup(fd, KEY);
            self.asm.jmpi(JNE, R0, 0, found);
            // A new record: all 0, which is also its status; its first values are written under the lock.
            let key_at = SCRATCH_HEADER as i16 + RECORD + open.size;
            self.asm.zero(SCRATCH, SCRATCH_HEADER as i16, RECORD_HEADER + open.size as usize);
            for k in (0..key_size as i16).step_by(8) {
                self.asm.ldx(DW, R1, FP, KEY + k);
                self.asm.stx(DW, SCRATCH, key_at + k, R1);
            }
            self.asm.map(R1, fd);
            self.asm.stack_ptr(R2, KEY);
            self.asm.mov(R3, SCRATCH);
            self.asm.alui(ADD, R3, SCRATCH_HEADER as i32);
            self.asm.movi(R4, BPF_NOEXIST);
            self.asm.call(MAP_UPDATE);
            self.lookup(fd, KEY);
            self.asm.jmpi(JEQ, R0, 0, again);
            self.asm.bind(found);
            self.asm.mov(PTR, R0);
            self.asm.mov(R1, PTR);
            self.asm.call(SPIN_LOCK);
            let stale = self.asm.label();
            self.asm.ldx(H, R1, PTR, STATUS);
            self.asm.jmpi(JEQ, R1, RECORD_REMOVED as i32, stale);
            for k in (0..key_size as i16).step_by(8) {
                self.asm.ldx(DW, R1, PTR, RECORD + open.size + k);
                self.asm.ldx(DW, R2, FP, KEY + k);
                self.asm.jmp(JNE, R1, R2, stale);
            }
            self.asm.ja(locked);
            self.asm.bind(stale);
            self.asm.mov(R1, PTR);
            self.asm.call(SPIN_UNLOCK);
            self.asm.bind(again);
        }
        self.count(open.ring * 2 + 1);
        self.asm.ja(open.skip);
        self.asm.bind(locked);
        if i.d != 0 {
            let going = self.asm.label();
            self.asm.ldx(H, R1, PTR, STATUS);
            self.asm.jmpi(JEQ, R1, RECORD_NEW as i32, going);
            self.asm.ldx(DW, R1, PTR, RECORD + i.pad as i16);
            self.asm.jmpi(JEQ, R1, 0, going);
            self.asm.ldx(DW, R2, FP, TIME);
            self.asm.jmp(JLT, R2, R1, going);
            // One that was reset has nothing to send, only its "carry" fields to forget.
            let empty = self.asm.label();
            self.status_is_not(RECORD_LIVE, empty);
            self.asm.ldx(H, R1, PTR, QUIET);
            self.asm.jmpi(JNE, R1, 0, empty);
            self.keep_copy(open, 0, 0);
            self.asm.bind(empty);
            self.asm.st(W, PTR, STATUS, RECORD_NEW as i32);
            self.asm.bind(going);
        }
    }

    fn rule(&mut self, i: &Insn, open: Open) {
        let next = self.asm.label();
        if !self.passes(i, next) {
            self.asm.bind(next);
            return;
        }
        let before = i.c != 0;
        if i.e != 0 {
            self.keep_copy(open, usize::from(!before), i32::from(i.d));
        }
        match i.f {
            then::KEEP => {}
            then::REMOVE => self.asm.st(W, PTR, STATUS, RECORD_REMOVED as i32),
            _ => self.asm.st(W, PTR, STATUS, RECORD_RESET as i32),
        }
        if i.f == then::REMOVE {
            self.asm.st(DW, SCRATCH, REMOVE, 1);
        }
        self.asm.ja(if before { open.begun } else { open.done });
        self.asm.bind(next);
    }

    fn first_values(&mut self, i: &Insn, open: Open) {
        self.asm.bind(open.begun);
        // What the "before" rules computed is not there when they were skipped.
        self.values.clear();
        let fields: Vec<Field> = (0..i.imm2).map(|k| self.field(i.imm + k)).collect();
        let (going, reset) = (self.asm.label(), self.asm.label());
        self.asm.ldx(H, R1, PTR, STATUS);
        self.asm.jmpi(JEQ, R1, RECORD_LIVE as i32, going);
        self.asm.jmpi(JNE, R1, RECORD_NEW as i32, reset);
        for carried in [true, false] {
            for f in fields.iter().filter(|f| (f.big != 0) == carried) {
                self.asm.st(width_code(f.size), PTR, RECORD + f.offset as i16, if f.reg != 0 { -1 } else { 0 });
            }
            if carried {
                self.asm.bind(reset);
            }
        }
        self.asm.bind(going);
    }

    fn update_field(&mut self, i: &Insn) {
        let end = self.asm.label();
        if !self.passes(i, end) {
            self.asm.bind(end);
            return;
        }
        let (code, off) = (width_code(i.e), RECORD + i.imm as i16);
        match i.c {
            how::FIRST if i.d != 0 => self.status_is_not(RECORD_NEW, end),
            how::FIRST => {
                self.asm.ldx(H, R1, PTR, STATUS);
                self.asm.jmpi(JEQ, R1, RECORD_LIVE as i32, end);
            }
            _ => {}
        }
        self.load(R1, i.b);
        let a = &mut self.asm;
        match i.c {
            how::ADD => {
                a.ldx(code, R2, PTR, off);
                a.alu(ADD, R1, R2);
            }
            how::MIN | how::MAX => {
                if i.e < 8 {
                    a.alui(LSH, R1, 64 - 8 * i32::from(i.e));
                    a.alui(RSH, R1, 64 - 8 * i32::from(i.e));
                }
                a.ldx(code, R2, PTR, off);
                a.jmp(if i.c == how::MIN { JGE } else { JLE }, R1, R2, end);
            }
            _ => {}
        }
        a.stx(code, PTR, off, R1);
        a.bind(end);
    }

    fn close(&mut self, i: &Insn, open: Open) {
        self.asm.bind(open.done);
        self.asm.mov(R1, PTR);
        self.asm.call(SPIN_UNLOCK);
        // Before sending: other CPUs with a packet of this key wait for it.
        let kept = self.asm.label();
        self.asm.ldx(DW, R1, SCRATCH, REMOVE);
        self.asm.jmpi(JEQ, R1, 0, kept);
        let fd = self.fd(&record_map(usize::from(open.slot)));
        self.asm.map(R1, fd);
        self.asm.stack_ptr(R2, KEY);
        self.asm.call(MAP_DELETE);
        self.asm.bind(kept);
        let ring = self.fd(&ring_map(open.ring as usize));
        for (which, send) in SEND.into_iter().enumerate() {
            let at = SCRATCH_HEADER as i16 + which as i16 * open.size;
            let sent = self.asm.label();
            self.asm.ldx(DW, R1, SCRATCH, send);
            self.asm.jmpi(JEQ, R1, 0, sent);
            self.asm.alui(SUB, R1, 1);
            self.asm.stx(B, SCRATCH, at + i.imm as i16, R1);
            self.stats(open.ring * 2);
            self.asm.movi(R1, 0);
            self.asm.skip(JEQ, R0, None, 0, 1);
            self.asm.ldx(DW, R1, R0, 0);
            self.asm.stx(DW, SCRATCH, at + i.imm2 as i16, R1);
            self.asm.map(R1, ring);
            self.asm.mov(R2, SCRATCH);
            self.asm.alui(ADD, R2, i32::from(at));
            self.asm.movi(R3, i32::from(open.size));
            self.asm.movi(R4, 0);
            self.asm.call(RINGBUF_OUTPUT);
            self.asm.jmpi(JEQ, R0, 0, sent);
            self.count(open.ring * 2);
            self.asm.bind(sent);
        }
        self.asm.bind(open.skip);
    }

    /// Reads what no helper can be called for later: the TTL and the TCP window.
    fn packet_values(&mut self, ttl: bool, window: bool) {
        let a = &mut self.asm;
        if ttl {
            a.st(DW, FP, TTL, 0);
            let done = a.label();
            a.cb(R1, 4);
            a.alu32i(RSH, R1, tail::ARP_BIT as i32);
            a.jmp32i(JNE, R1, 0, done);
            a.mov(R1, CTX);
            a.movi(R2, ETH_HLEN + 8);
            a.stack_ptr(R3, TTL);
            a.movi(R4, 1);
            a.call(SKB_LOAD_BYTES);
            a.bind(done);
        }
        if window {
            let (none, done) = (a.label(), a.label());
            a.st(DW, FP, WINDOW, 0);
            a.cb(R1, 3);
            a.alu32i(RSH, R1, 16);
            a.alu32i(AND, R1, 0xff);
            a.jmp32i(JNE, R1, 6, none);
            a.cb(R2, 4);
            a.mov(R1, R2);
            a.alu32i(RSH, R1, 8);
            a.alu32i(AND, R1, 1);
            a.jmp32i(JEQ, R1, 0, none);
            a.alu32i(AND, R2, 0xff);
            a.alui(ADD, R2, ETH_HLEN + 14);
            a.mov(R1, CTX);
            a.stack_ptr(R3, WINDOW);
            a.movi(R4, 2);
            a.call(SKB_LOAD_BYTES);
            a.jmpi(JSLT, R0, 0, none);
            a.ldx(H, R1, FP, WINDOW);
            a.bswap(R1, 16);
            a.stx(DW, FP, WINDOW, R1);
            a.ja(done);
            a.bind(none);
            a.st(DW, FP, WINDOW, -1);
            a.bind(done);
        }
    }
}

/// The maps the generated code uses, by name.
pub fn maps_used(c: &Compiled) -> Vec<String> {
    let mut names: Vec<String> = c.maps.keys().cloned().collect();
    names.extend([GLOBAL_MAP, STATS_MAP, PROGS_MAP, SCRATCH_MAP].map(str::to_string));
    names.extend(c.records.iter().map(|r| r.name.clone()));
    names
}

/// The instructions for the compiled specs; `fd` gives a core program map's fd by name.
pub fn generate(c: &Compiled, fd: impl Fn(&str) -> Option<RawFd>) -> Result<Vec<u64>, CodegenError> {
    let mut fds = BTreeMap::new();
    for name in maps_used(c) {
        let f = fd(&name).ok_or_else(|| CodegenError::NoMap(name.clone()))?;
        fds.insert(name, f);
    }
    let (insns, joined) = pass(c, &fds, false)?;
    if !joined {
        return Ok(insns);
    }
    Ok(pass(c, &fds, true)?.0)
}

fn pass(c: &Compiled, fds: &BTreeMap<String, RawFd>, launder: bool) -> Result<(Vec<u64>, bool), CodegenError> {
    let program = &*c.program;
    let insns: Vec<Insn> = program.insns.iter().take_while(|i| i.op != op::END).copied().collect();
    let mut g = Gen {
        asm: Asm { out: Vec::new(), labels: Vec::new(), fixups: Vec::new() },
        program,
        maps: &c.maps,
        records: &c.records,
        slots: if c.records.is_empty() { (FP, 0) } else { (SCRATCH, SCRATCH_SLOTS) },
        arp: c.arp,
        spec_end: None,
        record: None,
        fds: fds.clone(),
        known: [Known::No; REGS],
        alias: [None; REGS],
        constant: [None; REGS],
        value: [0; REGS],
        values: BTreeMap::new(),
        next_value: 0,
        launder,
        joined: false,
    };
    let out = g.asm.label();
    g.asm.mov(CTX, R1);
    g.asm.movu(VALID, 0);
    if launder || !c.records.is_empty() {
        g.asm.st(W, FP, TMP, 0);
        let scratch = g.fd(SCRATCH_MAP);
        g.lookup(scratch, TMP);
        g.asm.mov(SCRATCH, R0);
        g.asm.jmpi(JEQ, SCRATCH, 0, out);
    }
    let uses_time = insns.iter().any(|i| (i.op == op::SRC && i.imm == src::TIME_NS) || (i.op == op::STATE && i.d == kind::SINCE) || (i.op == op::ROPEN && i.d != 0));
    if uses_time {
        if c.frame_time {
            g.asm.mov(R1, CTX);
            g.asm.movi(R2, 0);
            g.asm.stack_ptr(R3, TIME);
            g.asm.movi(R4, 8);
            g.asm.call(SKB_LOAD_BYTES);
        } else {
            g.asm.call(KTIME_GET_NS);
            g.asm.stx(DW, FP, TIME, R0);
        }
    }
    let reads = |n: u32| insns.iter().any(|i| i.op == op::SRC && i.imm == n);
    g.packet_values(reads(src::IP_TTL), reads(src::TCP_WINDOW));
    let regs = insns.iter().flat_map(|i| [i.dst, i.a, i.b, i.c]).filter(|&r| usize::from(r) < REGS).max().map_or(0, |r| r + 1);
    for r in 0..regs {
        g.asm.st(DW, g.slots.0, g.slots.1 + slot(r), 0);
    }
    for (at, i) in insns.iter().enumerate() {
        g.insn(i, at)?;
    }
    g.asm.bind(out);
    let progs = g.fd(PROGS_MAP);
    g.asm.mov(R1, CTX);
    g.asm.map(R2, progs);
    g.asm.movu(R3, tail::AFTER);
    g.asm.call(TAIL_CALL);
    g.asm.movi(R0, TCX_NEXT);
    g.asm.exit();
    let joined = g.joined;
    Ok((g.asm.finish()?, joined))
}

#[cfg(test)]
mod tests;

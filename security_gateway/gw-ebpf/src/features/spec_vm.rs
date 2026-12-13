//! Runs the program wnc-gw compiled from feature specs (gw-common's `spec`, DECISIONS.md §26):
//! bpf_loop calls `step` once per instruction, so the verifier checks the interpreter once, not
//! once per instruction. Without CAP_PERFMON the verifier refuses an instruction that adds
//! different constants to a pointer on different visits, so every offset here is either unknown
//! and masked or fixed in its own copy of the code (`unroll!`).

use core::ffi::c_void;
use core::intrinsics::{AtomicOrdering, atomic_xadd};
use core::ptr::{read_volatile, write_volatile};

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::__sk_buff;
use aya_ebpf::helpers::{bpf_ktime_get_ns, bpf_loop, bpf_skb_load_bytes};
use aya_ebpf::macros::map;
use aya_ebpf::maps::{Array, HashMap, PerCpuArray, PerCpuHashMap, RingBuf};
use aya_ebpf::programs::TcContext;
use gw_common::spec::{
    Field, GLOBALS, Insn, KEY_FIELDS, KEY_FLOW, KEY_GLOBAL, KEY_MAX, MAX_CONSTS, MAX_FIELDS, MAX_INSNS, NONE, Program,
    RECORD_MAX, REGS, RING_FIELDS, RINGS, VALUE_FIELDS, VALUE_MAX, field, kind, op, src,
};

use super::shared::{ETH_HLEN, flow_key, parse};

#[unsafe(no_mangle)]
static SPEC_PROGRAM: Program = Program::EMPTY;

const SOURCES: usize = 16;
/// Masked offsets go up to the size; 8 more bytes so a write at the last offset still fits.
const KEY_BUF: usize = KEY_MAX + 8;
const VALUE_BUF: usize = VALUE_MAX + 8;
const RECORD_BUF: usize = RECORD_MAX + 64;
const BPF_NOEXIST: u64 = 1;
const NO_SEQ: u64 = u64::MAX;

#[repr(C)]
pub struct Scratch {
    regs: [u64; REGS],
    valid: u64,
    src: [u64; SOURCES],
    src_valid: u64,
    /// While a ring record is built: not 0 when a header could not be copied; the seq field, or NO_SEQ.
    failed: u64,
    seq_at: u64,
    key: [u8; KEY_BUF],
    okey: [u8; KEY_BUF],
    val: [u8; VALUE_BUF],
    rec: [u8; RECORD_BUF],
}

type Key = [u8; KEY_MAX];
type Value = [u8; VALUE_MAX];

#[map]
static SP_SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);
/// States without a key, by slot.
#[map]
static SP_GLOBAL: Array<u64> = Array::with_max_entries(GLOBALS as u32, 0);
/// Per ring: records that did not fit, records it was asked to take.
#[map]
static SP_STATS: Array<u64> = Array::with_max_entries(2 * RINGS as u32, 0);

// wnc-gw sets the entries and the key and value sizes before loading; unused maps get 1 entry.
#[map]
static SP_STATE0: HashMap<Key, u64> = HashMap::with_max_entries(1, 0);
#[map]
static SP_STATE1: HashMap<Key, u64> = HashMap::with_max_entries(1, 0);
#[map]
static SP_STATE2: HashMap<Key, u64> = HashMap::with_max_entries(1, 0);
#[map]
static SP_STATE3: HashMap<Key, u64> = HashMap::with_max_entries(1, 0);
#[map]
static SP_STATE4: HashMap<Key, u64> = HashMap::with_max_entries(1, 0);
#[map]
static SP_STATE5: HashMap<Key, u64> = HashMap::with_max_entries(1, 0);
#[map]
static SP_STATE6: HashMap<Key, u64> = HashMap::with_max_entries(1, 0);
#[map]
static SP_STATE7: HashMap<Key, u64> = HashMap::with_max_entries(1, 0);
#[map]
static SP_RING0: RingBuf = RingBuf::with_byte_size(4096, 0);
#[map]
static SP_RING1: RingBuf = RingBuf::with_byte_size(4096, 0);
#[map]
static SP_RING2: RingBuf = RingBuf::with_byte_size(4096, 0);
#[map]
static SP_RING3: RingBuf = RingBuf::with_byte_size(4096, 0);
#[map]
static SP_TAB0: HashMap<Key, Value> = HashMap::with_max_entries(1, 0);
#[map]
static SP_TAB1: HashMap<Key, Value> = HashMap::with_max_entries(1, 0);
#[map]
static SP_TAB2: HashMap<Key, Value> = HashMap::with_max_entries(1, 0);
#[map]
static SP_TAB3: HashMap<Key, Value> = HashMap::with_max_entries(1, 0);
#[map]
static SP_PTAB0: PerCpuHashMap<Key, Value> = PerCpuHashMap::with_max_entries(1, 0);
#[map]
static SP_PTAB1: PerCpuHashMap<Key, Value> = PerCpuHashMap::with_max_entries(1, 0);
#[map]
static SP_PTAB2: PerCpuHashMap<Key, Value> = PerCpuHashMap::with_max_entries(1, 0);
#[map]
static SP_PTAB3: PerCpuHashMap<Key, Value> = PerCpuHashMap::with_max_entries(1, 0);

/// Runs `$body` once for each listed `$k`, each copy with its own constant.
macro_rules! unroll {
    ($k:ident in [$($n:literal),*] $body:block) => {
        $( { const $k: usize = $n; $body } )*
    };
}

macro_rules! zero {
    ($buf:expr, [$($w:literal),*]) => {
        { $( write_volatile(($buf as *mut u8).add($w * 8) as *mut u64, 0); )* }
    };
}

#[inline(always)]
fn state_map(slot: u8) -> &'static HashMap<Key, u64> {
    match slot {
        0 => &SP_STATE0,
        1 => &SP_STATE1,
        2 => &SP_STATE2,
        3 => &SP_STATE3,
        4 => &SP_STATE4,
        5 => &SP_STATE5,
        6 => &SP_STATE6,
        _ => &SP_STATE7,
    }
}

#[inline(always)]
fn ring_map(slot: u8) -> &'static RingBuf {
    match slot {
        0 => &SP_RING0,
        1 => &SP_RING1,
        2 => &SP_RING2,
        _ => &SP_RING3,
    }
}

/// Runs `$body` with `$map` bound to the table slot's map and `$size` to its value size, read
/// from .rodata at a constant offset so the verifier knows it. Each slot gets its own copy of the
/// body: without CAP_PERFMON one instruction must not move pointers into maps of different sizes.
macro_rules! with_table {
    ($slot:expr, $per_cpu:expr, |$map:ident, $size:ident| $body:block) => {
        match ($slot, $per_cpu) {
            (0, false) => { let $map = &SP_TAB0; let $size = unsafe { read_volatile(&SPEC_PROGRAM.table_value[0]) }; $body }
            (1, false) => { let $map = &SP_TAB1; let $size = unsafe { read_volatile(&SPEC_PROGRAM.table_value[1]) }; $body }
            (2, false) => { let $map = &SP_TAB2; let $size = unsafe { read_volatile(&SPEC_PROGRAM.table_value[2]) }; $body }
            (_, false) => { let $map = &SP_TAB3; let $size = unsafe { read_volatile(&SPEC_PROGRAM.table_value[3]) }; $body }
            (0, true) => { let $map = &SP_PTAB0; let $size = unsafe { read_volatile(&SPEC_PROGRAM.table_value[0]) }; $body }
            (1, true) => { let $map = &SP_PTAB1; let $size = unsafe { read_volatile(&SPEC_PROGRAM.table_value[1]) }; $body }
            (2, true) => { let $map = &SP_PTAB2; let $size = unsafe { read_volatile(&SPEC_PROGRAM.table_value[2]) }; $body }
            (_, true) => { let $map = &SP_PTAB3; let $size = unsafe { read_volatile(&SPEC_PROGRAM.table_value[3]) }; $body }
        }
    };
}

#[inline(always)]
fn insn(pc: usize) -> Insn {
    unsafe { read_volatile(&SPEC_PROGRAM.insns[pc % MAX_INSNS]) }
}

#[inline(always)]
fn fld(i: usize) -> Field {
    unsafe { read_volatile(&SPEC_PROGRAM.fields[i % MAX_FIELDS]) }
}

/// What every step needs: the scratch map value and the packet.
#[repr(C)]
struct Env {
    s: *mut Scratch,
    skb: *mut c_void,
}

#[inline(always)]
fn reg(s: *mut Scratch, r: u8) -> u64 {
    unsafe { (*s).regs[r as usize % REGS] }
}

#[inline(always)]
fn ok(s: *mut Scratch, r: u8) -> bool {
    unsafe { (*s).valid & (1 << (r as usize % REGS)) != 0 }
}

#[inline(always)]
fn arg(s: *mut Scratch, r: u8) -> Option<u64> {
    if ok(s, r) { Some(reg(s, r)) } else { None }
}

#[inline(always)]
fn set(s: *mut Scratch, r: u8, v: Option<u64>) {
    let i = r as usize % REGS;
    unsafe {
        match v {
            Some(v) => {
                (*s).regs[i] = v;
                (*s).valid |= 1 << i;
            }
            None => (*s).valid &= !(1 << i),
        }
    }
}

/// Whether an emit or a state update runs: the registers it needs are there and its condition is not 0.
#[inline(always)]
fn passes(s: *mut Scratch, i: &Insn) -> bool {
    let need = u64::from(i.need);
    if unsafe { (*s).valid } & need != need {
        return false;
    }
    i.a == NONE || (ok(s, i.a) && reg(s, i.a) != 0)
}

/// Writes the low `size` bytes of `v` at `base + offset` (big-endian when `big`); `base` has 8
/// bytes past `limit`, which the offset stays under.
#[inline(always)]
unsafe fn put(base: *mut u8, limit: usize, f: &Field, v: u64) {
    let off = f.offset as usize % limit;
    let big = f.big != 0;
    unsafe {
        match f.size {
            1 => write_volatile(base.add(off), v as u8),
            2 => write_volatile(base.add(off & !1) as *mut u16, if big { (v as u16).to_be() } else { v as u16 }),
            4 => write_volatile(base.add(off & !3) as *mut u32, if big { (v as u32).to_be() } else { v as u32 }),
            8 => write_volatile(base.add(off & !7) as *mut u64, if big { v.to_be() } else { v }),
            _ => {}
        }
    }
}

/// Adds `v` to the 4- or 8-byte field at `offset` of a map value `size` bytes long. The offset is
/// compared with `size - width` itself, so the verifier bounds it before the pointer moves.
#[inline(always)]
unsafe fn add(value: *mut u8, size: u32, offset: usize, width: u8, v: u64, atomic: bool) {
    // black_box: LLVM must not recompute the offset after the check (the verifier bounds the register it checks).
    let size = u64::from(size);
    unsafe {
        match width {
            8 => {
                // Atomic operations need an aligned address; fields are naturally aligned anyway.
                let off = core::hint::black_box((offset % VALUE_MAX) as u64 & !7);
                if size < 8 || off > size - 8 {
                    return;
                }
                let at = value.add(off as usize) as *mut u64;
                if atomic {
                    atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(at, v);
                } else {
                    write_volatile(at, read_volatile(at).wrapping_add(v));
                }
            }
            4 => {
                let off = core::hint::black_box((offset % VALUE_MAX) as u64 & !3);
                if size < 4 || off > size - 4 {
                    return;
                }
                let at = value.add(off as usize) as *mut u32;
                if atomic {
                    atomic_xadd::<u32, u32, { AtomicOrdering::SeqCst }>(at, v as u32);
                } else {
                    write_volatile(at, read_volatile(at).wrapping_add(v as u32));
                }
            }
            _ => {}
        }
    }
}

/// Clears a key buffer and writes the key fields `first..first + n` (registers) into it.
#[inline(always)]
fn build_key(s: *mut Scratch, key: *mut u8, first: u32, n: u8) {
    unsafe { zero!(key, [0, 1, 2, 3, 4, 5, 6, 7, 8]) };
    unroll!(K in [0, 1, 2, 3, 4, 5, 6, 7] {
        if K < n as usize {
            let f = fld(first as usize + K);
            unsafe { put(key, KEY_MAX, &f, reg(s, f.reg)) };
        }
    });
}

#[inline(never)]
fn alu(s: *mut Scratch, i: &Insn) {
    let v = match i.op {
        op::LDI => Some(u64::from(i.imm)),
        op::LDK => Some(unsafe { read_volatile(&SPEC_PROGRAM.consts[i.imm as usize % MAX_CONSTS]) }),
        op::SRC => {
            let n = i.imm as usize % SOURCES;
            if unsafe { (*s).src_valid } & (1 << n) != 0 { Some(unsafe { (*s).src[n] }) } else { None }
        }
        op::NOT => arg(s, i.a).map(|a| u64::from(a == 0)),
        op::BITLEN => arg(s, i.a).map(|a| u64::from(64 - a.leading_zeros())),
        op::PRESENT => Some(u64::from(ok(s, i.a))),
        op::DEFAULT => arg(s, i.a).or_else(|| arg(s, i.b)),
        op::SEL => match arg(s, i.a) {
            None => None,
            Some(0) => arg(s, i.c),
            Some(_) => arg(s, i.b),
        },
        _ => match (arg(s, i.a), arg(s, i.b)) {
            (Some(a), Some(b)) => match i.op {
                op::ADD => Some(a.wrapping_add(b)),
                op::SUB => Some(a.wrapping_sub(b)),
                op::MUL => Some(a.wrapping_mul(b)),
                op::DIV => {
                    if b == 0 { None } else { Some(a / b) }
                }
                op::AND => Some(a & b),
                op::OR => Some(a | b),
                op::SHL => {
                    if b < 64 { Some(a << b) } else { None }
                }
                op::SHR => {
                    if b < 64 { Some(a >> b) } else { None }
                }
                op::EQ => Some(u64::from(a == b)),
                op::NE => Some(u64::from(a != b)),
                op::LT => Some(u64::from(a < b)),
                op::LE => Some(u64::from(a <= b)),
                op::GT => Some(u64::from(a > b)),
                op::GE => Some(u64::from(a >= b)),
                op::ALL2 => Some(u64::from(a != 0 && b != 0)),
                op::ANY2 => Some(u64::from(a != 0 || b != 0)),
                _ => None,
            },
            _ => None,
        },
    };
    set(s, i.dst, v);
}

#[inline(never)]
fn state(s: *mut Scratch, i: &Insn) {
    if !passes(s, i) {
        set(s, i.dst, None);
        return;
    }
    let now = unsafe { (*s).src[src::TIME_NS as usize] };
    if i.b == KEY_GLOBAL {
        let Some(slot) = SP_GLOBAL.get_ptr_mut(u32::from(i.c) % GLOBALS as u32) else {
            set(s, i.dst, None);
            return;
        };
        let v = unsafe {
            if i.d == kind::COUNT {
                Some(atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(slot, 1))
            } else {
                let last = *slot;
                *slot = now;
                if last == 0 { None } else { Some(now.wrapping_sub(last)) }
            }
        };
        set(s, i.dst, v);
        return;
    }
    let key = unsafe { core::ptr::addr_of_mut!((*s).key) } as *mut u8;
    if i.b == KEY_FLOW {
        unsafe {
            zero!(key, [0, 1, 2, 3, 4, 5, 6, 7, 8]);
            let src = &(*s).src;
            let p = super::shared::Pkt {
                saddr: src[src::IP_SRC as usize] as u32,
                daddr: src[src::IP_DST as usize] as u32,
                sport: (src[src::L4_SRC_PORT as usize] as u16).to_be(),
                dport: (src[src::L4_DST_PORT as usize] as u16).to_be(),
                proto: src[src::IP_PROTO as usize] as u8,
                tcp_flags: 0,
                ip_len: 0,
                total_len: 0,
                has_l4: false,
            };
            let fk = flow_key(&p);
            write_volatile(key as *mut u32, fk.a_addr);
            write_volatile(key.add(4) as *mut u32, fk.b_addr);
            write_volatile(key.add(8) as *mut u16, fk.a_port);
            write_volatile(key.add(10) as *mut u16, fk.b_port);
            write_volatile(key.add(12), fk.proto);
        }
    } else {
        build_key(s, key, i.imm, i.b);
    }
    let map = state_map(i.c);
    let k = unsafe { &*(key as *const Key) };
    let v = if i.d == kind::COUNT {
        match map.get_ptr_mut(k) {
            Some(n) => Some(unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(n, 1) }),
            None => match map.insert(k, &1, BPF_NOEXIST) {
                Ok(()) => Some(0),
                Err(_) => map.get_ptr_mut(k).map(|n| unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(n, 1) }),
            },
        }
    } else {
        match map.get_ptr_mut(k) {
            Some(last) => unsafe {
                let gap = now.wrapping_sub(*last);
                *last = now;
                Some(gap)
            },
            None => {
                let _ = map.insert(k, &now, 0);
                None
            }
        }
    };
    set(s, i.dst, v);
}

/// Copies `len` packet bytes from `from` into the record at the field's offset (the field is zero).
#[inline(always)]
fn copy(env: &Env, rec: *mut u8, f: &Field, from: u64, len: u64) -> bool {
    let off = f.offset as usize % RECORD_MAX;
    // black_box keeps LLVM from dropping the checks the verifier needs before the copy.
    let len = core::hint::black_box(len);
    if len == 0 {
        return true;
    }
    if len > u64::from(f.size) || len > 60 {
        return false;
    }
    unsafe { bpf_skb_load_bytes(env.skb, from as u32, rec.add(off).cast(), len as u32) >= 0 }
}

/// One field of a ring record. What happens is written to scratch memory, not kept in locals, so
/// the verifier can merge the paths of each field.
#[inline(never)]
fn ring_field(env: &Env, rec: *mut u8, stats: u32, index: usize) {
    let s = env.s;
    let f = fld(index);
    match f.kind {
        field::REG => unsafe { put(rec, RECORD_MAX, &f, reg(s, f.reg)) },
        field::DROPS => {
            let full = SP_STATS.get(stats).copied().unwrap_or(0);
            unsafe { put(rec, RECORD_MAX, &f, full) };
        }
        field::SEQ => unsafe { (*s).seq_at = index as u64 },
        field::COPY_IP => {
            let ip_len = unsafe { (*s).src[src::IP_HDR_LEN as usize] };
            if !copy(env, rec, &f, ETH_HLEN as u64, ip_len) {
                unsafe { (*s).failed = 1 };
            }
        }
        field::COPY_L4 => {
            let ip_len = unsafe { (*s).src[src::IP_HDR_LEN as usize] };
            let l4_len = unsafe { (*s).src[src::L4_HDR_LEN as usize] };
            let l4_ok = unsafe { (*s).src_valid } & (1 << src::L4_HDR_LEN) != 0;
            if !l4_ok || !copy(env, rec, &f, ETH_HLEN as u64 + ip_len, l4_len) {
                unsafe { (*s).failed = 1 };
            }
        }
        _ => {}
    }
}

#[inline(never)]
fn ring(env: &Env, i: &Insn) {
    let s = env.s;
    if !passes(s, i) {
        return;
    }
    let size = i.imm2 as usize;
    if size == 0 || size > RECORD_MAX {
        return;
    }
    let rec = unsafe { core::ptr::addr_of_mut!((*s).rec) } as *mut u8;
    unsafe {
        zero!(rec, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
            29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
            56, 57, 58, 59, 60, 61, 62, 63]);
        (*s).failed = 0;
        (*s).seq_at = NO_SEQ;
    }
    let stats = u32::from(i.dst) % RINGS as u32 * 2;
    unroll!(K in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
        if K < i.b as usize {
            ring_field(env, rec, stats, i.imm as usize + K);
        }
    });
    if unsafe { (*s).failed } != 0 {
        return;
    }
    let seq_at = unsafe { (*s).seq_at };
    if seq_at != NO_SEQ {
        let f = fld(seq_at as usize);
        let seq = SP_STATS.get_ptr_mut(stats + 1).map(|c| unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(c, 1) });
        unsafe { put(rec, RECORD_MAX, &f, seq.unwrap_or(0)) };
    }
    let len = size % (RECORD_MAX + 1);
    let record = unsafe { core::slice::from_raw_parts(rec as *const u8, len) };
    if ring_map(i.dst).output::<[u8]>(record, 0).is_err() {
        if let Some(full) = SP_STATS.get_ptr_mut(stats) {
            unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(full, 1) };
        }
    }
}

/// Adds to one field of a table slot's map value. A subprogram, so the verifier's paths through
/// the field merge when it returns; one copy per slot, so it only ever points into one map.
#[inline(never)]
fn add_at<const SLOT: u8, const PER_CPU: bool>(value: *mut u8, size: u32, offset: usize, width: u8, v: u64) {
    unsafe { add(value, size, offset, width, v, !PER_CPU) };
}

/// The same, for the value being built in scratch memory before an insert.
#[inline(never)]
fn add_scratch(value: *mut u8, offset: usize, width: u8, v: u64) {
    unsafe { add(value, VALUE_MAX as u32, offset, width, v, false) };
}

#[inline(always)]
fn add_values<const SLOT: u8, const PER_CPU: bool>(s: *mut Scratch, value: *mut u8, size: u32, i: &Insn) {
    unroll!(K in [0, 1, 2, 3, 4, 5, 6, 7] {
        if K < i.c as usize {
            let f = fld(i.imm2 as usize + K);
            add_at::<SLOT, PER_CPU>(value, size, f.offset as usize, f.size, reg(s, f.reg));
        }
    });
}

#[inline(always)]
fn add_scratch_values(s: *mut Scratch, value: *mut u8, i: &Insn) {
    unroll!(K in [0, 1, 2, 3, 4, 5, 6, 7] {
        if K < i.c as usize {
            let f = fld(i.imm2 as usize + K);
            add_scratch(value, f.offset as usize, f.size, reg(s, f.reg));
        }
    });
}

#[inline(never)]
fn tinit(s: *mut Scratch, i: &Insn) {
    let okey = unsafe { core::ptr::addr_of_mut!((*s).okey) } as *mut u8;
    build_key(s, okey, i.imm, i.b);
    let k = unsafe { &*(okey as *const Key) };
    let val = unsafe { core::ptr::addr_of_mut!((*s).val) } as *mut u8;
    with_table!(i.dst, i.e != 0, |map, _size| {
        if map.get_ptr_mut(k).is_none() {
            unsafe { zero!(val, [0, 1, 2, 3, 4, 5, 6, 7, 8]) };
            let _ = map.insert(k, unsafe { &*(val as *const Value) }, BPF_NOEXIST);
        }
    });
}

/// One table slot's update: its own subprogram, so each copy moves pointers into one map only
/// and keeps few values on its stack.
#[inline(never)]
fn tupd_slot<const SLOT: u8, const PER_CPU: bool>(s: *mut Scratch, i: &Insn) {
    let k = unsafe { &*(core::ptr::addr_of!((*s).key) as *const Key) };
    with_table!(SLOT, PER_CPU, |map, size| {
        if let Some(v) = map.get_ptr_mut(k) {
            add_values::<SLOT, PER_CPU>(s, v as *mut u8, size, i);
            return;
        }
        let val = unsafe { core::ptr::addr_of_mut!((*s).val) } as *mut u8;
        unsafe { zero!(val, [0, 1, 2, 3, 4, 5, 6, 7, 8]) };
        add_scratch_values(s, val, i);
        if map.insert(k, unsafe { &*(val as *const Value) }, BPF_NOEXIST).is_ok() {
            return;
        }
        if let Some(v) = map.get_ptr_mut(k) {
            add_values::<SLOT, PER_CPU>(s, v as *mut u8, size, i);
            return;
        }
        if i.f != 0 {
            let okey = unsafe { &*(core::ptr::addr_of!((*s).okey) as *const Key) };
            if let Some(v) = map.get_ptr_mut(okey) {
                add_at::<SLOT, PER_CPU>(v as *mut u8, size, usize::from(i.d), i.f, 1);
            }
        }
    });
}

#[inline(never)]
fn tupd(s: *mut Scratch, i: &Insn) {
    if !passes(s, i) {
        return;
    }
    let key = unsafe { core::ptr::addr_of_mut!((*s).key) } as *mut u8;
    build_key(s, key, i.imm, i.b);
    match (i.dst, i.e != 0) {
        (0, false) => tupd_slot::<0, false>(s, i),
        (1, false) => tupd_slot::<1, false>(s, i),
        (2, false) => tupd_slot::<2, false>(s, i),
        (_, false) => tupd_slot::<3, false>(s, i),
        (0, true) => tupd_slot::<0, true>(s, i),
        (1, true) => tupd_slot::<1, true>(s, i),
        (2, true) => tupd_slot::<2, true>(s, i),
        (_, true) => tupd_slot::<3, true>(s, i),
    }
}

extern "C" fn step(index: u64, env: *mut c_void) -> i64 {
    let env = unsafe { &*(env as *const Env) };
    let s = env.s;
    let i = insn(index as usize);
    match i.op {
        op::END => return 1,
        op::CLEAR => unsafe { (*s).valid &= (1u64 << (i.imm % REGS as u32)) - 1 },
        op::STATE => state(s, &i),
        op::RING => ring(env, &i),
        op::TINIT => tinit(s, &i),
        op::TUPD => tupd(s, &i),
        _ => alu(s, &i),
    }
    0
}

#[inline(always)]
pub fn on() -> bool {
    unsafe { read_volatile(&SPEC_PROGRAM.on) != 0 }
}

/// The TCP or UDP header's length (l4.hdr_len): from the data offset for TCP, 8 for UDP.
#[inline(always)]
pub fn l4_hdr_len(ctx: &TcContext, p: &super::shared::Pkt) -> Option<u64> {
    if !p.has_l4 {
        None
    } else if p.proto == 6 {
        ctx.load::<u8>(ETH_HLEN + p.ip_len as usize + 12).ok().map(|doff| u64::from(doff >> 2) & 0x3c)
    } else {
        Some(8)
    }
}

pub fn run(ctx: &TcContext) {
    let Some(p) = parse(ctx) else { return };
    let Some(s) = SP_SCRATCH.get_ptr_mut(0) else { return };
    let l4_len = l4_hdr_len(ctx, &p);
    let tstamp = unsafe { (*(ctx.as_ptr() as *const __sk_buff)).tstamp };
    unsafe {
        let src = &mut (*s).src;
        src[src::IP_SRC as usize] = u64::from(p.saddr);
        src[src::IP_DST as usize] = u64::from(p.daddr);
        src[src::IP_PROTO as usize] = u64::from(p.proto);
        src[src::IP_TOTAL_LEN as usize] = u64::from(p.total_len);
        src[src::IP_HDR_LEN as usize] = u64::from(p.ip_len);
        src[src::L4_PRESENT as usize] = u64::from(p.has_l4);
        src[src::L4_SRC_PORT as usize] = u64::from(u16::from_be(p.sport));
        src[src::L4_DST_PORT as usize] = u64::from(u16::from_be(p.dport));
        src[src::L4_HDR_LEN as usize] = l4_len.unwrap_or(0);
        src[src::TCP_FLAGS as usize] = u64::from(p.tcp_flags);
        src[src::TIME_NS as usize] = bpf_ktime_get_ns();
        src[src::SKB_TSTAMP as usize] = tstamp;
        let always = (1 << src::IP_SRC)
            | (1 << src::IP_DST)
            | (1 << src::IP_PROTO)
            | (1 << src::IP_TOTAL_LEN)
            | (1 << src::IP_HDR_LEN)
            | (1 << src::L4_PRESENT)
            | (1 << src::L4_SRC_PORT)
            | (1 << src::L4_DST_PORT)
            | (1 << src::TCP_FLAGS)
            | (1 << src::TIME_NS)
            | (1 << src::SKB_TSTAMP);
        (*s).src_valid = always | if l4_len.is_some() { 1 << src::L4_HDR_LEN } else { 0 };
        (*s).valid = 0;
    }
    let mut env = Env { s, skb: ctx.as_ptr() };
    unsafe { bpf_loop(MAX_INSNS as u32, step as *mut c_void, (&mut env as *mut Env).cast(), 0) };
    let _ = (KEY_FIELDS, VALUE_FIELDS, RING_FIELDS, VALUE_BUF);
}

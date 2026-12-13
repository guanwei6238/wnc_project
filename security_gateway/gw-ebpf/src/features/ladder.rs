use aya_ebpf::btf_maps::{Array, HashMap, RingBuf};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::btf_map;
use aya_ebpf::programs::TcContext;

use super::shared::{add32, add64, flow_key, parse, FlowKey};

const BPF_NOEXIST: u64 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LdState {
    pkts: u64,
    sum: u64,
    sumsq: u64,
    ipd_min_ns: u64,
    last_ns: u64,
    size_max: u32,
    size_min: u32,
    bins: [u32; 8],
}

#[repr(C)]
pub struct LdEvent {
    a_addr: u32,
    b_addr: u32,
    a_port: u16,
    b_port: u16,
    proto: u8,
    pkts: u64,
    sum: u64,
    sumsq: u64,
    ipd_min_ns: u64,
    size_max: u32,
    size_min: u32,
    bins: [u32; 8],
    drops: u32,
}

#[btf_map]
static LD_FLOWS: HashMap<FlowKey, LdState, 65536> = HashMap::new();

/// 0: ring buffer full, 1: flow map full.
#[btf_map]
static LD_STATS: Array<u64, 4> = Array::new();

#[btf_map]
static LD_EVENTS: RingBuf<LdEvent, { 1 << 22 }> = RingBuf::new();

/// NetBeacon's size bins: [48,64), [80,96), then 16-byte bins from 96 to 192.
#[inline(always)]
fn bin(size: u32) -> u32 {
    match size {
        48..=63 => 0,
        80..=95 => 1,
        96..=111 => 2,
        112..=127 => 3,
        128..=143 => 4,
        144..=159 => 5,
        160..=175 => 6,
        176..=191 => 7,
        _ => 8,
    }
}

#[inline(always)]
fn count_bin(s: *mut LdState, b: u32) {
    unsafe {
        match b {
            0 => add32(&raw mut (*s).bins[0], 1),
            1 => add32(&raw mut (*s).bins[1], 1),
            2 => add32(&raw mut (*s).bins[2], 1),
            3 => add32(&raw mut (*s).bins[3], 1),
            4 => add32(&raw mut (*s).bins[4], 1),
            5 => add32(&raw mut (*s).bins[5], 1),
            6 => add32(&raw mut (*s).bins[6], 1),
            7 => add32(&raw mut (*s).bins[7], 1),
            _ => 0,
        };
    }
}

#[inline(always)]
/// The flow's packet count after this packet (0 if it was not counted).
fn run(ctx: &TcContext) -> u64 {
    let Some(p) = parse(ctx) else { return 0 };
    if !p.has_l4 {
        return 0;
    }
    let (Some(full), Some(lost)) = (LD_STATS.get_ptr_mut(0), LD_STATS.get_ptr_mut(1)) else { return 0 };
    let key = flow_key(&p);
    let size = p.total_len;
    let now = unsafe { bpf_ktime_get_ns() };
    let b = bin(size);
    let Some(s) = LD_FLOWS.get_ptr_mut(&key) else {
        let first = LdState {
            pkts: 1,
            sum: u64::from(size),
            sumsq: u64::from(size) * u64::from(size),
            ipd_min_ns: u64::MAX,
            last_ns: now,
            size_max: size,
            size_min: size,
            bins: [
                u32::from(b == 0),
                u32::from(b == 1),
                u32::from(b == 2),
                u32::from(b == 3),
                u32::from(b == 4),
                u32::from(b == 5),
                u32::from(b == 6),
                u32::from(b == 7),
            ],
        };
        if LD_FLOWS.insert(&key, &first, BPF_NOEXIST).is_err() {
            add64(lost, 1);
            return 0;
        }
        return 1;
    };
    let n = unsafe {
        let n = add64(&raw mut (*s).pkts, 1) + 1;
        add64(&raw mut (*s).sum, u64::from(size));
        add64(&raw mut (*s).sumsq, u64::from(size) * u64::from(size));
        count_bin(s, b);
        if size > (*s).size_max {
            (*s).size_max = size;
        }
        if size < (*s).size_min {
            (*s).size_min = size;
        }
        let ipd = now.wrapping_sub((*s).last_ns);
        (*s).last_ns = now;
        if ipd < (*s).ipd_min_ns {
            (*s).ipd_min_ns = ipd;
        }
        n
    };
    if n & (n - 1) != 0 {
        return n;
    }
    let Some(mut entry) = LD_EVENTS.reserve(0) else {
        add64(full, 1);
        return n;
    };
    unsafe {
        entry.write(LdEvent {
            a_addr: key.a_addr,
            b_addr: key.b_addr,
            a_port: key.a_port,
            b_port: key.b_port,
            proto: key.proto,
            pkts: n,
            sum: (*s).sum,
            sumsq: (*s).sumsq,
            ipd_min_ns: (*s).ipd_min_ns,
            size_max: (*s).size_max,
            size_min: (*s).size_min,
            bins: (*s).bins,
            drops: *full as u32,
        });
    }
    entry.submit(0);
    n
}

pub fn ladder_count(ctx: &TcContext) -> u64 {
    run(ctx)
}

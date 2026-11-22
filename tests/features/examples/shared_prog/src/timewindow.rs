use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::btf_maps::{HashMap, PerCpuHashMap};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{btf_map, classifier};
use aya_ebpf::programs::TcContext;

use crate::parse;

/// kind 0: the host's total (val 0); 1: dst address; 2: src port; 3: dst port; 4: IPv4 total
/// length; 5: bit length of the gap to the host's previous packet in µs. Key (0, 255, 0) counts
/// inserts that failed because the map was full.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TwKey {
    saddr: u32,
    kind: u8,
    pad8: u8,
    pad16: u16,
    val: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TwVal {
    pkts: u64,
    bytes: u64,
}

#[btf_map]
static TW_COUNTS: PerCpuHashMap<TwKey, TwVal, 131072> = PerCpuHashMap::new();

#[btf_map]
static TW_COUNTS_SMALL: PerCpuHashMap<TwKey, TwVal, 2048> = PerCpuHashMap::new();

#[btf_map]
static TW_LAST: HashMap<u32, u64, 65536> = HashMap::new();

const FAILED: TwKey = TwKey { saddr: 0, kind: 255, pad8: 0, pad16: 0, val: 0 };

#[inline(always)]
fn count<const M: usize>(map: &PerCpuHashMap<TwKey, TwVal, M>, key: &TwKey, len: u64) {
    if let Some(v) = map.get_ptr_mut(key) {
        unsafe {
            (*v).pkts += 1;
            (*v).bytes += len;
        }
        return;
    }
    if map.insert(key, &TwVal { pkts: 1, bytes: len }, 0).is_err() {
        if let Some(f) = map.get_ptr_mut(&FAILED) {
            unsafe { (*f).pkts += 1 };
        }
    }
}

#[inline(always)]
fn run<const M: usize>(ctx: &TcContext, map: &PerCpuHashMap<TwKey, TwVal, M>) {
    let Some(p) = parse(ctx) else { return };
    if map.get_ptr_mut(&FAILED).is_none() {
        let _ = map.insert(&FAILED, &TwVal { pkts: 0, bytes: 0 }, 0);
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let gap = match TW_LAST.get_ptr_mut(&p.saddr) {
        Some(last) => unsafe {
            let gap = now.wrapping_sub(*last);
            *last = now;
            Some(gap)
        },
        None => {
            let _ = TW_LAST.insert(&p.saddr, &now, 0);
            None
        }
    };
    let len = u64::from(p.total_len);
    let key = |kind: u8, val: u32| TwKey { saddr: p.saddr, kind, pad8: 0, pad16: 0, val };
    count(map, &key(0, 0), len);
    count(map, &key(1, p.daddr), len);
    count(map, &key(2, u32::from(u16::from_be(p.sport))), len);
    count(map, &key(3, u32::from(u16::from_be(p.dport))), len);
    count(map, &key(4, p.total_len), len);
    if let Some(gap) = gap {
        let us = gap / 1000;
        count(map, &key(5, 64 - us.leading_zeros()), len);
    }
}

#[classifier]
pub fn timewindow(ctx: TcContext) -> i32 {
    run(&ctx, &TW_COUNTS);
    TCX_NEXT
}

#[classifier]
pub fn timewindow_small(ctx: TcContext) -> i32 {
    run(&ctx, &TW_COUNTS_SMALL);
    TCX_NEXT
}

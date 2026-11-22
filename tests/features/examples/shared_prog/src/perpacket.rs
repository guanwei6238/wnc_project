use aya_ebpf::bindings::__sk_buff;
use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::btf_maps::{Array, HashMap, RingBuf};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{btf_map, classifier};
use aya_ebpf::programs::TcContext;
use aya_ebpf::EbpfContext;

use crate::{add64, parse};

#[repr(C)]
pub struct PpEvent {
    saddr: u32,
    total_len: u16,
    proto: u8,
    tcp_flags: u8,
    proto_code: u16,
    seq: u64,
    ts_ns: u64,
    /// 0 for the first packet of a source address.
    ipd_ns: u64,
    skb_tstamp: u64,
    /// Records this ring buffer could not take before this one.
    drops: u64,
}

#[btf_map]
static PP_LAST: HashMap<u32, u64, 65536> = HashMap::new();

/// 0: packets seen, 1: ring buffer full, 2: PP_LAST full.
#[btf_map]
static PP_STATS: Array<u64, 4> = Array::new();

#[btf_map]
static PP_EVENTS: RingBuf<PpEvent, { 1 << 22 }> = RingBuf::new();

#[btf_map]
static PP_EVENTS_SMALL: RingBuf<PpEvent, 4096> = RingBuf::new();

/// Whisper's proto code (parserWorker.hpp): SYN 1, FIN 40, RST 1, other TCP 1000, UDP 3, other 10.
fn proto_code(proto: u8, flags: u8) -> u16 {
    match proto {
        6 if flags & 0x02 != 0 => 1,
        6 if flags & 0x01 != 0 => 40,
        6 if flags & 0x04 != 0 => 1,
        6 => 1000,
        17 => 3,
        _ => 10,
    }
}

#[inline(always)]
fn stat(i: u32) -> Option<*mut u64> {
    PP_STATS.get_ptr_mut(i)
}

#[inline(always)]
fn run<const N: usize>(ctx: &TcContext, ring: &RingBuf<PpEvent, N>) {
    let Some(p) = parse(ctx) else { return };
    let (Some(seen), Some(full), Some(lost)) = (stat(0), stat(1), stat(2)) else { return };
    let seq = add64(seen, 1);
    let now = unsafe { bpf_ktime_get_ns() };
    let ipd = match PP_LAST.get_ptr_mut(&p.saddr) {
        Some(last) => unsafe {
            let ipd = now.wrapping_sub(*last);
            *last = now;
            ipd
        },
        None => {
            if PP_LAST.insert(&p.saddr, &now, 0).is_err() {
                add64(lost, 1);
            }
            0
        }
    };
    let Some(mut entry) = ring.reserve(0) else {
        add64(full, 1);
        return;
    };
    let skb = ctx.as_ptr() as *const __sk_buff;
    let ev = entry.as_mut_ptr();
    unsafe {
        (*ev).saddr = p.saddr;
        (*ev).total_len = p.total_len as u16;
        (*ev).proto = p.proto;
        (*ev).tcp_flags = p.tcp_flags;
        (*ev).proto_code = proto_code(p.proto, p.tcp_flags);
        (*ev).seq = seq;
        (*ev).ts_ns = now;
        (*ev).ipd_ns = ipd;
        (*ev).skb_tstamp = (*skb).tstamp;
        (*ev).drops = *full;
    }
    entry.submit(0);
}

#[classifier]
pub fn perpacket(ctx: TcContext) -> i32 {
    run(&ctx, &PP_EVENTS);
    TCX_NEXT
}

#[classifier]
pub fn perpacket_small(ctx: TcContext) -> i32 {
    run(&ctx, &PP_EVENTS_SMALL);
    TCX_NEXT
}

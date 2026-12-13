use aya_ebpf::btf_maps::{Array, HashMap, RingBuf};
use aya_ebpf::helpers::bpf_skb_load_bytes;
use aya_ebpf::macros::btf_map;
use aya_ebpf::programs::TcContext;
use aya_ebpf::EbpfContext;

use super::shared::{add32, add64, flow_key, parse, FlowKey, ETH_HLEN};

const N: u32 = 5;
const BPF_NOEXIST: u64 = 1;

#[repr(C)]
pub struct FnEvent {
    saddr: u32,
    daddr: u32,
    sport: u16,
    dport: u16,
    proto: u8,
    /// 0 for the flow's first packet (either direction).
    index: u8,
    ip_len: u8,
    l4_len: u8,
    drops: u32,
    /// The IPv4 header, zero after ip_len.
    ip: [u8; 60],
    /// The TCP or UDP header, zero after l4_len.
    l4: [u8; 60],
}

#[btf_map]
static FN_COUNT: HashMap<FlowKey, u32, 65536> = HashMap::new();

/// 0: ring buffer full, 1: count map full, 2: header could not be read.
#[btf_map]
static FN_STATS: Array<u64, 4> = Array::new();

#[btf_map]
static FN_EVENTS: RingBuf<FnEvent, { 1 << 22 }> = RingBuf::new();

macro_rules! zero32 {
    ($base:expr; $($k:literal)*) => { $( core::ptr::write_volatile($base.add($k * 4) as *mut u32, 0); )* };
}

#[inline(always)]
fn bump(i: u32) {
    if let Some(c) = FN_STATS.get_ptr_mut(i) {
        add64(c, 1);
    }
}

/// The flow's packet index before this packet, or None if the count map is full.
#[inline(always)]
fn next_index<const M: usize>(count: &HashMap<FlowKey, u32, M>, key: &FlowKey) -> Option<u32> {
    if let Some(c) = count.get_ptr_mut(key) {
        return Some(add32(c, 1));
    }
    if count.insert(key, &1, BPF_NOEXIST).is_ok() {
        return Some(0);
    }
    count.get_ptr_mut(key).map(|c| add32(c, 1))
}

#[inline(always)]
fn run<const M: usize>(ctx: &TcContext, count: &HashMap<FlowKey, u32, M>) {
    let Some(p) = parse(ctx) else { return };
    if !p.has_l4 {
        return;
    }
    let Some(index) = next_index(count, &flow_key(&p)) else {
        bump(1);
        return;
    };
    if index >= N {
        return;
    }
    let index = u64::from(index);
    let ip_len = u64::from(p.ip_len) & 0x3c;
    if ip_len < 20 {
        return;
    }
    let l4_off = ETH_HLEN as u64 + ip_len;
    let l4_len: u64 = if p.proto == 6 {
        let Ok(doff) = ctx.load::<u8>(l4_off as usize + 12) else { return };
        let len = u64::from(doff >> 2) & 0x3c;
        if len < 20 {
            return;
        }
        len
    } else {
        8
    };
    let drops = FN_STATS.get(0).copied().unwrap_or(0);
    let Some(mut entry) = FN_EVENTS.reserve(0) else {
        bump(0);
        return;
    };
    let ev = entry.as_mut_ptr();
    let skb = ctx.as_ptr();
    // black_box keeps LLVM from dropping the checks the verifier needs to see before the copies.
    let ip_n = core::hint::black_box(ip_len);
    let l4_n = core::hint::black_box(l4_len);
    if !(20..=60).contains(&ip_n) || !(8..=60).contains(&l4_n) {
        entry.discard(0);
        return;
    }
    unsafe {
        (*ev).saddr = p.saddr;
        (*ev).daddr = p.daddr;
        (*ev).sport = p.sport;
        (*ev).dport = p.dport;
        (*ev).proto = p.proto;
        (*ev).index = index as u8;
        (*ev).ip_len = ip_len as u8;
        (*ev).l4_len = l4_len as u8;
        (*ev).drops = drops as u32;
        let ip = core::ptr::addr_of_mut!((*ev).ip) as *mut u8;
        zero32!(ip; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14);
        let l4 = core::ptr::addr_of_mut!((*ev).l4) as *mut u8;
        zero32!(l4; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14);
        if bpf_skb_load_bytes(skb, ETH_HLEN as u32, ip.cast(), ip_n as u32) < 0
            || bpf_skb_load_bytes(skb, l4_off as u32, l4.cast(), l4_n as u32) < 0 {
            entry.discard(0);
            bump(2);
            return;
        }
    }
    entry.submit(0);
}

pub fn firstn(ctx: &TcContext) {
    run(ctx, &FN_COUNT);
}

#[inline(always)]
fn run_nth(ctx: &TcContext, n: u64) {
    let Some(p) = parse(ctx) else { return };
    if !p.has_l4 {
        return;
    }
    let Some(index) = (if n == 0 { None } else { Some((n - 1) as u32) }) else {
        bump(1);
        return;
    };
    if index >= N {
        return;
    }
    let index = u64::from(index);
    let ip_len = u64::from(p.ip_len) & 0x3c;
    if ip_len < 20 {
        return;
    }
    let l4_off = ETH_HLEN as u64 + ip_len;
    let l4_len: u64 = if p.proto == 6 {
        let Ok(doff) = ctx.load::<u8>(l4_off as usize + 12) else { return };
        let len = u64::from(doff >> 2) & 0x3c;
        if len < 20 {
            return;
        }
        len
    } else {
        8
    };
    let drops = FN_STATS.get(0).copied().unwrap_or(0);
    let Some(mut entry) = FN_EVENTS.reserve(0) else {
        bump(0);
        return;
    };
    let ev = entry.as_mut_ptr();
    let skb = ctx.as_ptr();
    // black_box keeps LLVM from dropping the checks the verifier needs to see before the copies.
    let ip_n = core::hint::black_box(ip_len);
    let l4_n = core::hint::black_box(l4_len);
    if !(20..=60).contains(&ip_n) || !(8..=60).contains(&l4_n) {
        entry.discard(0);
        return;
    }
    unsafe {
        (*ev).saddr = p.saddr;
        (*ev).daddr = p.daddr;
        (*ev).sport = p.sport;
        (*ev).dport = p.dport;
        (*ev).proto = p.proto;
        (*ev).index = index as u8;
        (*ev).ip_len = ip_len as u8;
        (*ev).l4_len = l4_len as u8;
        (*ev).drops = drops as u32;
        let ip = core::ptr::addr_of_mut!((*ev).ip) as *mut u8;
        zero32!(ip; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14);
        let l4 = core::ptr::addr_of_mut!((*ev).l4) as *mut u8;
        zero32!(l4; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14);
        if bpf_skb_load_bytes(skb, ETH_HLEN as u32, ip.cast(), ip_n as u32) < 0
            || bpf_skb_load_bytes(skb, l4_off as u32, l4.cast(), l4_n as u32) < 0 {
            entry.discard(0);
            bump(2);
            return;
        }
    }
    entry.submit(0);
}

/// share, with ladder on: the flow's packet count from ladder's map (n after this packet, 0 if ladder could not count it).
pub fn firstn_nth(ctx: &TcContext, n: u64) {
    run_nth(ctx, n);
}

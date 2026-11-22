#![no_std]
#![no_main]

use core::mem::size_of;

use aya_ebpf::bindings::BPF_NOEXIST;
use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::btf_maps::{Array, HashMap, PerCpuArray, RingBuf};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{btf_map, classifier};
use aya_ebpf::programs::TcContext;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Key {
    a_addr: u32,
    b_addr: u32,
    a_port: u16,
    b_port: u16,
    k_proto: u8,
    pad8: u8,
    pad16: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Flow {
    first_us: u64,
    last_us: u64,
    fwd_last_us: u64,
    bwd_last_us: u64,
    fwd_bytes: u64,
    bwd_bytes: u64,
    fwd_sumsq: u64,
    bwd_sumsq: u64,
    fwd_hdr: u64,
    bwd_hdr: u64,
    first_len: u64,
    iat_sum: i64,
    iat_sumsq: u64,
    iat_min: i64,
    iat_max: i64,
    fiat_sum: i64,
    fiat_sumsq: u64,
    fiat_min: i64,
    fiat_max: i64,
    biat_sum: i64,
    biat_sumsq: u64,
    biat_min: i64,
    biat_max: i64,
    act_start: u64,
    act_end: u64,
    active_sum: i64,
    active_sumsq: u64,
    active_min: i64,
    active_max: i64,
    idle_sum: i64,
    idle_sumsq: u64,
    idle_min: i64,
    idle_max: i64,
    saddr: u32,
    daddr: u32,
    fwd_pkts: u32,
    bwd_pkts: u32,
    fwd_len_min: u32,
    fwd_len_max: u32,
    bwd_len_min: u32,
    bwd_len_max: u32,
    len_min: u32,
    len_max: u32,
    len_n: u32,
    iat_n: u32,
    fiat_n: u32,
    biat_n: u32,
    active_n: u32,
    idle_n: u32,
    act_data_fwd: u32,
    min_seg_fwd: u32,
    fin_all: u32,
    syn_all: u32,
    rst_all: u32,
    psh_all: u32,
    ack_all: u32,
    urg_all: u32,
    cwr_all: u32,
    ece_all: u32,
    fwd_psh_all: u32,
    bwd_psh_all: u32,
    fwd_urg_all: u32,
    bwd_urg_all: u32,
    init_win_fwd: i32,
    init_win_bwd_first: i32,
    init_win_bwd_last: i32,
    sport: u16,
    dport: u16,
    proto: u8,
    reason: u8,
    fin_first: u8,
    syn_first: u8,
    rst_first: u8,
    psh_first: u8,
    ack_first: u8,
    urg_first: u8,
    cwr_first: u8,
    ece_first: u8,
}

#[btf_map]
static FLOWS: HashMap<Key, Flow, 1048576, { aya_ebpf::bindings::BPF_F_NO_PREALLOC as usize }> = HashMap::new();

#[btf_map]
static ENDED: RingBuf<Flow, 4194304> = RingBuf::new();

#[btf_map]
static SCRATCH: PerCpuArray<Flow, 1> = PerCpuArray::new();

/// 0: records the ring buffer had no room for, 1: flows the hash map had no room for.
#[btf_map]
static LOST: Array<u64, 2> = Array::new();

const ETH_HLEN: usize = 14;
const FLOW_TIMEOUT_US: u64 = 120_000_000;
const ACTIVITY_TIMEOUT_US: u64 = 5_000_000;
const PCAP_TS_MAGIC: [u8; 4] = *b"WNCT";

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const URG: u8 = 0x20;
const ECE: u8 = 0x40;
const CWR: u8 = 0x80;

struct Pkt {
    ts: u64,
    saddr: u32,
    daddr: u32,
    sport: u16,
    dport: u16,
    proto: u8,
    flags: u8,
    payload: u32,
    hdr: u32,
    win: i32,
}

fn bit(flags: u8, mask: u8) -> u32 {
    u32::from(flags & mask != 0)
}

/// Payload is what follows the TCP/UDP header up to the IP total length; with `PAD` it runs to
/// the end of the frame, so Ethernet padding counts as payload (as in the CIC-IDS2017 CSV).
#[inline(always)]
fn parse<const PAD: bool>(ctx: &TcContext, ts: u64) -> Option<Pkt> {
    let eth_type = ctx.load::<[u8; 2]>(12).ok()?;
    let ip = ctx.load::<[u8; 20]>(ETH_HLEN).ok()?;
    if eth_type != [0x08, 0x00] || ip[0] >> 4 != 4 {
        return None;
    }
    let l4 = ETH_HLEN + usize::from(ip[0] & 0x0f) * 4;
    let end = if PAD { ctx.skb.len() } else { (ETH_HLEN as u32 + u32::from(u16::from_be_bytes([ip[2], ip[3]]))).min(ctx.skb.len()) };
    let fragment = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff != 0;
    let mut p = Pkt {
        ts,
        saddr: u32::from_ne_bytes([ip[12], ip[13], ip[14], ip[15]]),
        daddr: u32::from_ne_bytes([ip[16], ip[17], ip[18], ip[19]]),
        sport: 0,
        dport: 0,
        proto: 0,
        flags: 0,
        payload: 0,
        hdr: 0,
        win: -1,
    };
    if fragment {
        return Some(p);
    }
    if ip[9] == 6 {
        if let Ok(tcp) = ctx.load::<[u8; 20]>(l4) {
            let hdr = u32::from(tcp[12] >> 4) * 4;
            p.proto = 6;
            p.sport = u16::from_ne_bytes([tcp[0], tcp[1]]);
            p.dport = u16::from_ne_bytes([tcp[2], tcp[3]]);
            p.flags = tcp[13];
            p.win = i32::from(u16::from_be_bytes([tcp[14], tcp[15]]));
            p.hdr = hdr;
            p.payload = end.saturating_sub(l4 as u32 + hdr);
        }
    } else if ip[9] == 17 {
        if let Ok(udp) = ctx.load::<[u8; 8]>(l4) {
            p.proto = 17;
            p.sport = u16::from_ne_bytes([udp[0], udp[1]]);
            p.dport = u16::from_ne_bytes([udp[2], udp[3]]);
            p.hdr = 8;
            p.payload = end.saturating_sub(l4 as u32 + 8);
        }
    }
    Some(p)
}

#[inline(always)]
fn key_of(p: &Pkt) -> Key {
    let forward = (u32::from_be(p.saddr), u16::from_be(p.sport)) <= (u32::from_be(p.daddr), u16::from_be(p.dport));
    let (a_addr, b_addr, a_port, b_port) =
        if forward { (p.saddr, p.daddr, p.sport, p.dport) } else { (p.daddr, p.saddr, p.dport, p.sport) };
    Key { a_addr, b_addr, a_port, b_port, k_proto: p.proto, pad8: 0, pad16: 0 }
}

/// Volatile so that LLVM does not merge the stores into a memset loop, which the verifier rejects
/// without CAP_PERFMON.
macro_rules! set {
    ($f:ident, $field:ident, $v:expr) => {
        core::ptr::write_volatile(&raw mut (*$f).$field, $v)
    };
}

/// Starts a flow at `p`, with p on the forward side.
unsafe fn start(f: *mut Flow, p: &Pkt) {
    let len = u64::from(p.payload);
    let hdr = u64::from(p.hdr);
    let flags = p.flags;
    unsafe {
        set!(f, first_us, p.ts);
        set!(f, last_us, p.ts);
        set!(f, fwd_last_us, p.ts);
        set!(f, bwd_last_us, 0);
        set!(f, fwd_bytes, len);
        set!(f, bwd_bytes, 0);
        set!(f, fwd_sumsq, len * len);
        set!(f, bwd_sumsq, 0);
        set!(f, fwd_hdr, hdr);
        set!(f, bwd_hdr, 0);
        set!(f, first_len, len);
        set!(f, iat_sum, 0);
        set!(f, iat_sumsq, 0);
        set!(f, iat_min, i64::MAX);
        set!(f, iat_max, i64::MIN);
        set!(f, fiat_sum, 0);
        set!(f, fiat_sumsq, 0);
        set!(f, fiat_min, i64::MAX);
        set!(f, fiat_max, i64::MIN);
        set!(f, biat_sum, 0);
        set!(f, biat_sumsq, 0);
        set!(f, biat_min, i64::MAX);
        set!(f, biat_max, i64::MIN);
        set!(f, act_start, p.ts);
        set!(f, act_end, p.ts);
        set!(f, active_sum, 0);
        set!(f, active_sumsq, 0);
        set!(f, active_min, i64::MAX);
        set!(f, active_max, i64::MIN);
        set!(f, idle_sum, 0);
        set!(f, idle_sumsq, 0);
        set!(f, idle_min, i64::MAX);
        set!(f, idle_max, i64::MIN);
        set!(f, saddr, p.saddr);
        set!(f, daddr, p.daddr);
        set!(f, fwd_pkts, 1);
        set!(f, bwd_pkts, 0);
        set!(f, fwd_len_min, p.payload);
        set!(f, fwd_len_max, p.payload);
        set!(f, bwd_len_min, u32::MAX);
        set!(f, bwd_len_max, 0);
        set!(f, len_min, p.payload);
        set!(f, len_max, p.payload);
        set!(f, len_n, 2);
        set!(f, iat_n, 0);
        set!(f, fiat_n, 0);
        set!(f, biat_n, 0);
        set!(f, active_n, 0);
        set!(f, idle_n, 0);
        set!(f, act_data_fwd, 0);
        set!(f, min_seg_fwd, p.hdr);
        set!(f, fin_all, bit(flags, FIN));
        set!(f, syn_all, bit(flags, SYN));
        set!(f, rst_all, bit(flags, RST));
        set!(f, psh_all, bit(flags, PSH));
        set!(f, ack_all, bit(flags, ACK));
        set!(f, urg_all, bit(flags, URG));
        set!(f, cwr_all, bit(flags, CWR));
        set!(f, ece_all, bit(flags, ECE));
        set!(f, fwd_psh_all, bit(flags, PSH));
        set!(f, bwd_psh_all, 0);
        set!(f, fwd_urg_all, bit(flags, URG));
        set!(f, bwd_urg_all, 0);
        set!(f, init_win_fwd, p.win);
        set!(f, init_win_bwd_first, -1);
        set!(f, init_win_bwd_last, -1);
        set!(f, sport, p.sport);
        set!(f, dport, p.dport);
        set!(f, proto, p.proto);
        set!(f, reason, 0);
        set!(f, fin_first, bit(flags, FIN) as u8);
        set!(f, syn_first, bit(flags, SYN) as u8);
        set!(f, rst_first, bit(flags, RST) as u8);
        set!(f, psh_first, bit(flags, PSH) as u8);
        set!(f, ack_first, bit(flags, ACK) as u8);
        set!(f, urg_first, bit(flags, URG) as u8);
        set!(f, cwr_first, bit(flags, CWR) as u8);
        set!(f, ece_first, bit(flags, ECE) as u8);
    }
}

/// Gaps are signed: CICFlowMeter subtracts timestamps as they come, and some pcaps are not in
/// time order.
fn stat(n: &mut u32, sum: &mut i64, sumsq: &mut u64, min: &mut i64, max: &mut i64, v: i64) {
    let a = v.unsigned_abs();
    *n += 1;
    *sum = sum.wrapping_add(v);
    let sq = if a >> 32 == 0 { a * a } else { u64::MAX };
    *sumsq = sumsq.saturating_add(sq);
    if v < *min {
        *min = v;
    }
    if v > *max {
        *max = v;
    }
}

fn gap(later: u64, earlier: u64) -> i64 {
    later.wrapping_sub(earlier) as i64
}

unsafe fn add(f: &mut Flow, p: &Pkt) {
    let len = u64::from(p.payload);
    let flags = p.flags;
    stat(&mut f.iat_n, &mut f.iat_sum, &mut f.iat_sumsq, &mut f.iat_min, &mut f.iat_max, gap(p.ts, f.last_us));
    f.last_us = p.ts;
    f.len_n += 1;
    f.len_min = f.len_min.min(p.payload);
    f.len_max = f.len_max.max(p.payload);
    if p.saddr == f.saddr {
        if p.payload >= 1 {
            f.act_data_fwd += 1;
        }
        f.fwd_pkts += 1;
        f.fwd_bytes += len;
        f.fwd_sumsq += len * len;
        f.fwd_len_min = f.fwd_len_min.min(p.payload);
        f.fwd_len_max = f.fwd_len_max.max(p.payload);
        f.fwd_hdr += u64::from(p.hdr);
        if f.fwd_pkts > 1 {
            let g = gap(p.ts, f.fwd_last_us);
            stat(&mut f.fiat_n, &mut f.fiat_sum, &mut f.fiat_sumsq, &mut f.fiat_min, &mut f.fiat_max, g);
        }
        f.fwd_last_us = p.ts;
        f.min_seg_fwd = f.min_seg_fwd.min(p.hdr);
        f.fwd_psh_all += bit(flags, PSH);
        f.fwd_urg_all += bit(flags, URG);
    } else {
        f.bwd_pkts += 1;
        f.bwd_bytes += len;
        f.bwd_sumsq += len * len;
        f.bwd_len_min = f.bwd_len_min.min(p.payload);
        f.bwd_len_max = f.bwd_len_max.max(p.payload);
        f.bwd_hdr += u64::from(p.hdr);
        if f.bwd_pkts == 1 {
            f.init_win_bwd_first = p.win;
        }
        f.init_win_bwd_last = p.win;
        if f.bwd_pkts > 1 {
            let g = gap(p.ts, f.bwd_last_us);
            stat(&mut f.biat_n, &mut f.biat_sum, &mut f.biat_sumsq, &mut f.biat_min, &mut f.biat_max, g);
        }
        f.bwd_last_us = p.ts;
        f.bwd_psh_all += bit(flags, PSH);
        f.bwd_urg_all += bit(flags, URG);
    }
    f.fin_all += bit(flags, FIN);
    f.syn_all += bit(flags, SYN);
    f.rst_all += bit(flags, RST);
    f.psh_all += bit(flags, PSH);
    f.ack_all += bit(flags, ACK);
    f.urg_all += bit(flags, URG);
    f.cwr_all += bit(flags, CWR);
    f.ece_all += bit(flags, ECE);
}

fn active_idle(f: &mut Flow, ts: u64) {
    let idle = gap(ts, f.act_end);
    if idle > ACTIVITY_TIMEOUT_US as i64 {
        let active = gap(f.act_end, f.act_start);
        if active > 0 {
            stat(&mut f.active_n, &mut f.active_sum, &mut f.active_sumsq, &mut f.active_min, &mut f.active_max, active);
        }
        stat(&mut f.idle_n, &mut f.idle_sum, &mut f.idle_sumsq, &mut f.idle_min, &mut f.idle_max, idle);
        f.act_start = ts;
    }
    f.act_end = ts;
}

fn lost(index: u32) {
    if let Some(n) = LOST.get_ptr_mut(index) {
        unsafe { *n += 1 };
    }
}

fn emit(f: &mut Flow, reason: u8) {
    f.reason = reason;
    if ENDED.output(f, 0).is_err() {
        lost(0);
    }
}

fn handle(p: &Pkt) {
    let key = key_of(p);
    match FLOWS.get_ptr_mut(&key) {
        None => {
            let Some(s) = SCRATCH.get_ptr_mut(0) else { return };
            unsafe {
                start(s, p);
                if FLOWS.insert(&key, &*s, u64::from(BPF_NOEXIST)).is_err() {
                    lost(1);
                }
            }
        }
        Some(f) => unsafe {
            let f = &mut *f;
            if gap(p.ts, f.first_us) > FLOW_TIMEOUT_US as i64 {
                if f.fwd_pkts + f.bwd_pkts > 1 {
                    emit(f, 2);
                }
                // Like the CSVs: a TCP/UDP flow keeps the old direction, but its first packet is
                // counted as forward even when it comes from the other side; Protocol 0 flows
                // take the new packet's direction.
                let (saddr, daddr, sport, dport) = (f.saddr, f.daddr, f.sport, f.dport);
                start(f, p);
                if p.proto != 0 {
                    (f.saddr, f.daddr, f.sport, f.dport) = (saddr, daddr, sport, dport);
                }
            } else if p.flags & FIN != 0 {
                add(f, p);
                emit(f, 1);
                let _ = FLOWS.remove(&key);
            } else {
                active_idle(f, p.ts);
                add(f, p);
            }
        },
    }
}

#[classifier]
pub fn flowend_tc(ctx: TcContext) -> i32 {
    let now_us = unsafe { bpf_ktime_get_ns() } / 1000;
    if let Some(p) = parse::<false>(&ctx, now_us) {
        handle(&p);
    }
    TCX_NEXT
}

/// For `wnc-gw features test`: BPF_PROG_TEST_RUN does not pass the pcap's timestamps, so
/// stamp_pcap.py writes each packet's µs timestamp over the MAC addresses (bytes 0–7, then "WNCT").
#[inline(always)]
fn pcap_run<const PAD: bool>(ctx: &TcContext) {
    let Ok(head) = ctx.load::<[u8; 12]>(0) else { return };
    if [head[8], head[9], head[10], head[11]] != PCAP_TS_MAGIC {
        return;
    }
    let ts = u64::from_le_bytes([head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7]]);
    if let Some(p) = parse::<PAD>(ctx, ts) {
        handle(&p);
    }
}

#[classifier]
pub fn flowend_tc_pcap(ctx: TcContext) -> i32 {
    pcap_run::<false>(&ctx);
    TCX_NEXT
}

#[classifier]
pub fn flowend_tc_pcap_pad(ctx: TcContext) -> i32 {
    pcap_run::<true>(&ctx);
    TCX_NEXT
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

const _: () = assert!(size_of::<Key>() == 16 && size_of::<Flow>() == 416);

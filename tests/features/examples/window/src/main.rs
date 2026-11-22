#![no_std]
#![no_main]

use core::mem::size_of;

use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::btf_maps::{Array, RingBuf};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{btf_map, classifier};
use aya_ebpf::programs::TcContext;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Window {
    seq: u64,
    packets: u32,
    min_len: u32,
    max_len: u32,
    proto_mode: u32,
    len_sum: u64,
    len_sumsq: u64,
    ts_min: u64,
    ts_max: u64,
    iat_sum: i64,
    prev_ns: u64,
    hdr_sum: u32,
    ttl_sum: u32,
    fin: u32,
    syn: u32,
    rst: u32,
    psh: u32,
    ack: u32,
    ece: u32,
    cwr: u32,
    http: u32,
    https: u32,
    dns: u32,
    telnet: u32,
    smtp: u32,
    ssh: u32,
    irc: u32,
    tcp: u32,
    udp: u32,
    dhcp: u32,
    arp: u32,
    icmp: u32,
    igmp: u32,
    ipv: u32,
    p0: u32,
    p1: u32,
    p2: u32,
    p6: u32,
    p17: u32,
    p_other: u32,
    other_proto: u32,
    other_conflict: u32,
}

const ZERO: Window = Window {
    seq: 0,
    packets: 0,
    min_len: 0,
    max_len: 0,
    proto_mode: 0,
    len_sum: 0,
    len_sumsq: 0,
    ts_min: 0,
    ts_max: 0,
    iat_sum: 0,
    prev_ns: 0,
    hdr_sum: 0,
    ttl_sum: 0,
    fin: 0,
    syn: 0,
    rst: 0,
    psh: 0,
    ack: 0,
    ece: 0,
    cwr: 0,
    http: 0,
    https: 0,
    dns: 0,
    telnet: 0,
    smtp: 0,
    ssh: 0,
    irc: 0,
    tcp: 0,
    udp: 0,
    dhcp: 0,
    arp: 0,
    icmp: 0,
    igmp: 0,
    ipv: 0,
    p0: 0,
    p1: 0,
    p2: 0,
    p6: 0,
    p17: 0,
    p_other: 0,
    other_proto: 0,
    other_conflict: 0,
};

#[btf_map]
static WIN: Array<Window, 1> = Array::new();

#[btf_map]
static WINDOWS: RingBuf<Window, 262144> = RingBuf::new();

const ETH_HLEN: usize = 14;

/// What one packet adds to the window: the values pcap2csv computes per packet.
struct Packet {
    len: u32,
    proto: u32,
    ttl: u32,
    hdr: u32,
    flags: u8,
    tcp: bool,
    udp: bool,
    ipv: bool,
    sport: u16,
    dport: u16,
}

#[inline(always)]
fn port(p: &Packet, n: u16) -> u32 {
    u32::from(p.sport == n || p.dport == n)
}

#[inline(always)]
fn parse(ctx: &TcContext, len: u32) -> Option<Packet> {
    let eth: [u8; 2] = ctx.load(12).ok()?;
    let mut p = Packet { len, proto: 0, ttl: 0, hdr: 0, flags: 0, tcp: false, udp: false, ipv: false, sport: 0, dport: 0 };
    match eth {
        [0x08, 0x06] => return Some(p),
        [0x08, 0x00] => {}
        _ => return None,
    }
    let ip: [u8; 20] = ctx.load(ETH_HLEN).ok()?;
    p.ipv = true;
    p.proto = u32::from(ip[9]);
    p.ttl = u32::from(ip[8]);
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let frag_off = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
    if frag_off != 0 || ihl < 20 || ihl > 60 {
        return Some(p);
    }
    let l4 = ETH_HLEN + ihl;
    let ip_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    let room = if ip_len == 0 { usize::MAX } else { ip_len.saturating_sub(ihl) };
    match ip[9] {
        6 if room >= 20 => {
            if let Ok(t) = ctx.load::<[u8; 20]>(l4) {
                let doff = u32::from(t[12] >> 4);
                if doff >= 5 {
                    p.tcp = true;
                    p.sport = u16::from_be_bytes([t[0], t[1]]);
                    p.dport = u16::from_be_bytes([t[2], t[3]]);
                    p.hdr = (doff * 4).min(room as u32);
                    p.flags = t[13];
                }
            }
        }
        17 if room >= 8 => {
            if let Ok(u) = ctx.load::<[u8; 8]>(l4) {
                p.udp = true;
                p.sport = u16::from_be_bytes([u[0], u[1]]);
                p.dport = u16::from_be_bytes([u[2], u[3]]);
                p.hdr = 8;
            }
        }
        _ => {}
    }
    Some(p)
}

/// Volatile so the compiler does not turn a choice between fields into pointer arithmetic, which the
/// verifier rejects without CAP_PERFMON.
#[inline(always)]
fn rd(v: &u32) -> u32 {
    unsafe { core::ptr::read_volatile(v) }
}

#[inline(always)]
fn count_of(w: &Window, proto: u32) -> u32 {
    let (c0, c1, c2, c6, c17, co) = (rd(&w.p0), rd(&w.p1), rd(&w.p2), rd(&w.p6), rd(&w.p17), rd(&w.p_other));
    match proto {
        0 => c0,
        1 => c1,
        2 => c2,
        6 => c6,
        17 => c17,
        _ => co,
    }
}

#[inline(always)]
fn add(w: &mut Window, p: &Packet, ts: u64) {
    let len = u64::from(p.len);
    if w.packets == 0 {
        w.min_len = p.len;
        w.max_len = p.len;
        w.ts_min = ts;
        w.ts_max = ts;
    } else {
        w.min_len = w.min_len.min(p.len);
        w.max_len = w.max_len.max(p.len);
        w.ts_min = w.ts_min.min(ts);
        w.ts_max = w.ts_max.max(ts);
    }
    if w.prev_ns != 0 {
        w.iat_sum += ts as i64 - w.prev_ns as i64;
    }
    w.prev_ns = ts;
    w.packets += 1;
    w.len_sum += len;
    w.len_sumsq += len * len;
    w.hdr_sum += p.hdr;
    w.ttl_sum += p.ttl;
    let (t, u, ip) = (u32::from(p.tcp), u32::from(p.udp), u32::from(p.ipv));
    let f = p.flags;
    w.fin += t & u32::from(f & 0x01 != 0);
    w.syn += t & u32::from(f & 0x02 != 0);
    w.rst += t & u32::from(f & 0x04 != 0);
    w.psh += t & u32::from(f & 0x08 != 0);
    w.ack += t & u32::from(f & 0x10 != 0);
    w.ece += t & u32::from(f & 0x40 != 0);
    w.cwr += t & u32::from(f & 0x80 != 0);
    w.http += t & port(p, 80);
    w.https += t & port(p, 443);
    w.telnet += t & port(p, 23);
    w.smtp += t & port(p, 25);
    w.ssh += t & port(p, 22);
    w.irc += t & port(p, 21);
    w.tcp += t;
    w.dns += u & port(p, 53);
    w.dhcp += u & u32::from((p.sport == 67 && p.dport == 68) || (p.sport == 68 && p.dport == 67));
    w.udp += u;
    w.ipv += ip;
    w.icmp += ip & u32::from(p.proto == 1);
    w.igmp += ip & u32::from(p.proto == 2);
    w.arp += ip ^ 1;
    let q = p.proto;
    let known = matches!(q, 0 | 1 | 2 | 6 | 17);
    w.p0 += u32::from(q == 0);
    w.p1 += u32::from(q == 1);
    w.p2 += u32::from(q == 2);
    w.p6 += u32::from(q == 6);
    w.p17 += u32::from(q == 17);
    if !known {
        if w.p_other == 0 {
            w.other_proto = q;
        } else if w.other_proto != q {
            w.other_conflict += 1;
        }
        w.p_other += 1;
    }
    let p_key = if known { q } else { w.other_proto };
    let (now, best) = (count_of(w, p_key), count_of(w, w.proto_mode));
    if w.packets == 1 || now > best || (now == best && p_key < w.proto_mode) {
        w.proto_mode = p_key;
    }
}

#[inline(always)]
fn handle<const N: u32>(ctx: &TcContext, stamped: bool) -> i32 {
    let ts = if stamped {
        let Ok(ts) = ctx.load::<u64>(0) else { return TCX_NEXT };
        ts
    } else {
        unsafe { bpf_ktime_get_ns() }
    };
    let Some(p) = parse(ctx, ctx.skb.len()) else { return TCX_NEXT };
    let Some(w) = WIN.get_ptr_mut(0) else { return TCX_NEXT };
    let w = unsafe { &mut *w };
    add(w, &p, ts);
    if w.packets >= N {
        let _ = WINDOWS.output(w, 0);
        let (seq, prev_ns) = (w.seq + 1, w.prev_ns);
        *w = ZERO;
        w.seq = seq;
        w.prev_ns = prev_ns;
    }
    TCX_NEXT
}

#[classifier]
pub fn window10_tc(ctx: TcContext) -> i32 {
    handle::<10>(&ctx, false)
}

#[classifier]
pub fn window100_tc(ctx: TcContext) -> i32 {
    handle::<100>(&ctx, false)
}

#[classifier]
pub fn window10_tc_pcapts(ctx: TcContext) -> i32 {
    handle::<10>(&ctx, true)
}

#[classifier]
pub fn window100_tc_pcapts(ctx: TcContext) -> i32 {
    handle::<100>(&ctx, true)
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

const _: () = assert!(size_of::<Window>() == 200);

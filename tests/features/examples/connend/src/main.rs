#![no_std]
#![no_main]

use core::mem::size_of;

use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::btf_maps::{Array, HashMap, PerCpuArray, RingBuf};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{btf_map, classifier};
use aya_ebpf::programs::TcContext;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Key {
    k_orig_h: u32,
    k_resp_h: u32,
    k_orig_p: u16,
    k_resp_p: u16,
    k_proto: u8,
    pad8: u8,
    pad16: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ep {
    pkts: u64,
    ip_bytes: u64,
    payload: u64,
    size: u64,
    start_seq: u64,
    hist_last_syn: u64,
    hist_last_fin: u64,
    hist_last_rst: u64,
    last_seq: u32,
    ack_seq: u32,
    seq_wraps: u32,
    ack_wraps: u32,
    fin_cnt: u32,
    rxmt_cnt: u32,
    rxmt_thresh: u32,
    zw_cnt: u32,
    zw_thresh: u32,
    state: u8,
    prev_state: u8,
    did_close: u8,
    active: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Conn {
    first_ns: u64,
    last_ns: u64,
    pkt_ns: u64,
    close_at: u64,
    attempt_at: u64,
    expire_at: u64,
    reset_at: u64,
    deadline_ns: u64,
    hist_lo: u64,
    hist_hi: u64,
    orig: Ep,
    resp: Ep,
    orig_h: u32,
    resp_h: u32,
    orig_p: u16,
    resp_p: u16,
    hist_len: u32,
    hist_seen: u32,
    proto: u8,
    conn_state: u8,
    reason: u8,
    cause: u8,
    re_state: u8,
    tcp_active: u8,
    inact_on: u8,
    flags: u8,
}

/// The map and ring buffer type: Conn with the two Ep flattened, so the BTF has one member per
/// definition field (definitions cannot describe nested structs). Same layout as Conn.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnFlat {
    first_ns: u64,
    last_ns: u64,
    pkt_ns: u64,
    close_at: u64,
    attempt_at: u64,
    expire_at: u64,
    reset_at: u64,
    deadline_ns: u64,
    hist_lo: u64,
    hist_hi: u64,
    o_pkts: u64,
    o_ip_bytes: u64,
    o_payload: u64,
    o_size: u64,
    o_start_seq: u64,
    o_hist_last_syn: u64,
    o_hist_last_fin: u64,
    o_hist_last_rst: u64,
    o_last_seq: u32,
    o_ack_seq: u32,
    o_seq_wraps: u32,
    o_ack_wraps: u32,
    o_fin_cnt: u32,
    o_rxmt_cnt: u32,
    o_rxmt_thresh: u32,
    o_zw_cnt: u32,
    o_zw_thresh: u32,
    o_state: u8,
    o_prev_state: u8,
    o_did_close: u8,
    o_active: u8,
    r_pkts: u64,
    r_ip_bytes: u64,
    r_payload: u64,
    r_size: u64,
    r_start_seq: u64,
    r_hist_last_syn: u64,
    r_hist_last_fin: u64,
    r_hist_last_rst: u64,
    r_last_seq: u32,
    r_ack_seq: u32,
    r_seq_wraps: u32,
    r_ack_wraps: u32,
    r_fin_cnt: u32,
    r_rxmt_cnt: u32,
    r_rxmt_thresh: u32,
    r_zw_cnt: u32,
    r_zw_thresh: u32,
    r_state: u8,
    r_prev_state: u8,
    r_did_close: u8,
    r_active: u8,
    orig_h: u32,
    resp_h: u32,
    orig_p: u16,
    resp_p: u16,
    hist_len: u32,
    hist_seen: u32,
    proto: u8,
    conn_state: u8,
    reason: u8,
    cause: u8,
    re_state: u8,
    tcp_active: u8,
    inact_on: u8,
    flags: u8,
}

#[btf_map]
static CONNS: HashMap<Key, ConnFlat, 262144> = HashMap::new();

#[btf_map]
static ENDED: RingBuf<ConnFlat, 4194304> = RingBuf::new();

#[btf_map]
static STATS: Array<u64, 8> = Array::new();

#[btf_map]
static BLANK: PerCpuArray<ConnFlat, 1> = PerCpuArray::new();

const ETH_HLEN: usize = 14;
const SEC: u64 = 1_000_000_000;
const TOO_LARGE_SEQ_DELTA: i32 = 1_048_576;

// TCP endpoint states (Zeek's TCP_ENDPOINT_*)
const INACTIVE: u8 = 0;
const SYN_SENT: u8 = 1;
const SYN_ACK_SENT: u8 = 2;
const PARTIAL: u8 = 3;
const ESTABLISHED: u8 = 4;
const CLOSED: u8 = 5;
const RESET: u8 = 6;

// history bits for "once per direction" letters; the responder's are shifted by 16
const H_SYN: u32 = 0x01;
const H_FIN: u32 = 0x02;
const H_RST: u32 = 0x04;
const H_FIN_RST: u32 = 0x08;
const H_DATA: u32 = 0x10;
const H_ACK: u32 = 0x20;
const H_MULTI: u32 = 0x40;
const H_RXMIT: u32 = 0x80;

// Zeek versions differ in the history letters (V): 25 = Bro 2.5 (T once per direction when the segment ends
// before the last seen byte, no W); 26 = Bro 2.6 (T and W counted 1, 10, 100, ...); 30 = Zeek 3.0 and later (T also
// when the segment ends exactly at the last seen byte).

// reason: 1 = snapshot when the TCP close completes (eager), 2 = the connection ended (final record)
// cause of a final record: 1 inactivity, 2 attempt timer, 3 close delay, 4 reset timer, 5 expire timer, 6 reuse,
// 7 DNS analyzer timer
const FLAG_EAGER_SENT: u8 = 1;
const FLAG_HIST_FULL: u8 = 2;
/// base/protocols/conn/inactivity.bro: 1 hour instead of 5 minutes for 21, 22, 23, 513/tcp once established.
const FLAG_LONG_IDLE: u8 = 4;

const ST_PACKETS: u32 = 0;
const ST_NOT_IPV4: u32 = 1;
const ST_FRAGMENT: u32 = 2;
const ST_INSERT_FAILED: u32 = 3;
const ST_OTHER_PROTO: u32 = 4;
const ST_BAD_HEADER: u32 = 5;
const ST_ENDED: u32 = 6;
const ST_RING_FULL: u32 = 7;

struct Pkt {
    src: u32,
    dst: u32,
    sport: u16,
    dport: u16,
    proto: u8,
    one_way: bool,
    ip_len: u32,
    len: u32,
    flags: u8,
    seq: u32,
    ack: u32,
    win: u16,
}

#[inline(always)]
fn count(i: u32) {
    if let Some(v) = STATS.get_ptr_mut(i) {
        unsafe { *v += 1 };
    }
}

#[inline(always)]
fn seq_delta(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

#[inline(always)]
fn icmp_counterpart(t: u8, code: u8) -> (u16, bool) {
    match t {
        8 => (0, false),
        0 => (8, false),
        13 => (14, false),
        14 => (13, false),
        15 => (16, false),
        16 => (15, false),
        10 => (9, false),
        9 => (10, false),
        17 => (18, false),
        18 => (17, false),
        _ => (u16::from(code), true),
    }
}

/// likely_server_ports of Bro 2.6's base scripts (the `redef likely_server_ports += ...` lines; IoT-23 is from 2018-19).
#[inline(always)]
fn likely_server(proto: u8, port: u16) -> bool {
    if proto == 6 {
        matches!(
            port,
            21 | 22 | 25 | 53 | 80 | 81 | 88 | 135 | 139 | 143 | 443 | 445 | 502 | 563 | 585 | 587 | 614 | 631 | 636 | 989
                | 990 | 992 | 993 | 995 | 1080 | 2811 | 3128 | 3389 | 5222 | 5223 | 5269 | 6666..=6669 | 8000 | 8080 | 8888
                | 20000
        )
    } else {
        matches!(
            port,
            53 | 67 | 88 | 137 | 161 | 162 | 443 | 514 | 1812 | 2123 | 2152 | 3544 | 5060 | 5072 | 5353 | 5355 | 20000
        )
    }
}

#[inline(always)]
fn parse(ctx: &TcContext) -> Option<Pkt> {
    let eth: [u8; 2] = ctx.load(12).ok()?;
    if eth != [0x08, 0x00] {
        count(ST_NOT_IPV4);
        return None;
    }
    let ip: [u8; 20] = ctx.load(ETH_HLEN).ok()?;
    let ihl = u32::from(ip[0] & 0x0f) * 4;
    let ip_len = u32::from(u16::from_be_bytes([ip[2], ip[3]]));
    if ip[0] >> 4 != 4 || ihl < 20 || ip_len < ihl {
        count(ST_BAD_HEADER);
        return None;
    }
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
        count(ST_FRAGMENT);
        return None;
    }
    let mut p = Pkt {
        src: u32::from_ne_bytes([ip[12], ip[13], ip[14], ip[15]]),
        dst: u32::from_ne_bytes([ip[16], ip[17], ip[18], ip[19]]),
        sport: 0,
        dport: 0,
        proto: ip[9],
        one_way: false,
        ip_len,
        len: 0,
        flags: 0,
        seq: 0,
        ack: 0,
        win: 0,
    };
    let l4 = ETH_HLEN + ihl as usize;
    let room = ip_len - ihl;
    match ip[9] {
        6 => {
            let t: [u8; 20] = ctx.load(l4).ok()?;
            let doff = u32::from(t[12] >> 4) * 4;
            if doff < 20 || doff > room {
                count(ST_BAD_HEADER);
                return None;
            }
            p.sport = u16::from_be_bytes([t[0], t[1]]);
            p.dport = u16::from_be_bytes([t[2], t[3]]);
            p.seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
            p.ack = u32::from_be_bytes([t[8], t[9], t[10], t[11]]);
            p.flags = t[13];
            p.win = u16::from_be_bytes([t[14], t[15]]);
            p.len = room - doff;
        }
        17 => {
            let u: [u8; 8] = ctx.load(l4).ok()?;
            p.sport = u16::from_be_bytes([u[0], u[1]]);
            p.dport = u16::from_be_bytes([u[2], u[3]]);
            p.len = u32::from(u16::from_be_bytes([u[4], u[5]])).saturating_sub(8);
        }
        1 => {
            let i: [u8; 8] = ctx.load(l4).ok()?;
            let (other, one_way) = icmp_counterpart(i[0], i[1]);
            p.sport = u16::from(i[0]);
            p.dport = other;
            p.one_way = one_way;
            p.len = room.saturating_sub(8);
        }
        _ => {
            count(ST_OTHER_PROTO);
            return None;
        }
    }
    Some(p)
}

#[inline(always)]
fn add_history(c: &mut Conn, orig: bool, code: u8) {
    let code = if orig || !code.is_ascii_uppercase() { code } else { code | 0x20 };
    match c.re_state {
        0 if code == b'^' => c.re_state = 1,
        0 | 1 if code == b'S' => c.re_state = 2,
        0 | 1 => c.re_state = 4,
        2 if code == b'R' => c.re_state = 3,
        2 if matches!(code, b'H' | b'A' | b'F' | b'G' | b'I' | b'Q') => c.re_state = 4,
        _ => {}
    }
    let n = c.hist_len;
    if n >= 16 {
        c.flags |= FLAG_HIST_FULL;
        return;
    }
    let h = (u128::from(c.hist_hi) << 64 | u128::from(c.hist_lo)) | (u128::from(code) << (8 * n));
    c.hist_lo = h as u64;
    c.hist_hi = (h >> 64) as u64;
    c.hist_len = n + 1;
}

/// Session::CheckHistory: the letter is added the first time; true when it was seen before.
#[inline(always)]
fn check_history(c: &mut Conn, orig: bool, mask: u32, code: u8) -> bool {
    let mask = if orig { mask } else { mask << 16 };
    if c.hist_seen & mask == 0 {
        c.hist_seen |= mask;
        add_history(c, orig, code);
        return false;
    }
    true
}

#[inline(always)]
fn scaled_history(c: &mut Conn, orig: bool, cnt: &mut u32, thresh: &mut u32, code: u8) {
    *cnt += 1;
    if *cnt == *thresh {
        add_history(c, orig, code);
        let next = thresh.wrapping_mul(10);
        if next <= *thresh {
            *cnt = 0;
        } else {
            *thresh = next;
        }
    }
}

#[inline(always)]
fn set_state(c: &mut Conn, ep_is_orig: bool, new: u8) {
    let (cur, peer) = if ep_is_orig { (c.orig.state, c.resp.state) } else { (c.resp.state, c.orig.state) };
    if new == cur {
        return;
    }
    let hs = |s: u8| s == INACTIVE || s == SYN_SENT || s == SYN_ACK_SENT;
    if !hs(new) && hs(cur) && hs(peer) {
        c.inact_on = 1;
    }
    if ep_is_orig {
        c.orig.prev_state = cur;
        c.orig.state = new;
    } else {
        c.resp.prev_state = cur;
        c.resp.state = new;
    }
}

/// Volatile so the compiler does not turn a choice between two fields into pointer arithmetic, which the
/// verifier rejects without CAP_PERFMON.
#[inline(always)]
fn vol<T: Copy>(v: &T) -> T {
    unsafe { core::ptr::read_volatile(v) }
}

#[inline(always)]
fn full_seq(seq: u32, wraps: u32) -> u64 {
    (u64::from(wraps) << 32) + u64::from(seq)
}

/// TCP_Endpoint::Size()
#[inline(always)]
fn tcp_size(ep: &Ep, peer: &Ep) -> u64 {
    let last = full_seq(ep.last_seq, ep.seq_wraps);
    let ack = full_seq(ep.ack_seq, ep.ack_wraps);
    let no_data_acked = ack == ep.start_seq || ack == ep.start_seq.wrapping_add(1);
    if ep.prev_state == SYN_SENT && ep.state == RESET && peer.state == INACTIVE && !no_data_acked {
        return 0;
    }
    let mut size = if last > ack { last.wrapping_sub(ep.start_seq) } else { ack.wrapping_sub(ep.start_seq) };
    if size != 0 {
        size -= 1;
    }
    if ep.fin_cnt > 0 && size != 0 {
        size -= 1;
    }
    size
}

/// TCPSessionAdapter::ConnectionClosed. Returns true when the close completes.
#[inline(always)]
fn connection_closed(c: &mut Conn, orig: bool, gen_event: bool) -> bool {
    let (ep, peer) = if orig { (&mut c.orig, &c.resp) } else { (&mut c.resp, &c.orig) };
    if ep.did_close != 0 {
        return false;
    }
    ep.did_close = 1;
    let complete = ep.state == RESET || peer.did_close != 0 || peer.state == INACTIVE;
    let interesting = ep.prev_state != INACTIVE || peer.state != INACTIVE;
    let prev_inactive = ep.prev_state == INACTIVE;
    if complete {
        if interesting && gen_event {
            c.tcp_active = 0;
        }
        c.attempt_at = 0;
        c.expire_at = 0;
        c.reset_at = 0;
        c.close_at = c.last_ns + 5 * SEC;
        return true;
    }
    if !prev_inactive && c.expire_at == 0 {
        c.expire_at = c.last_ns + 6 * SEC;
    }
    false
}

#[inline(always)]
fn count_packet<const ORIG: bool>(c: &mut Conn, p: &Pkt) {
    let ep = if ORIG { &mut c.orig } else { &mut c.resp };
    ep.pkts += 1;
    ep.ip_bytes += u64::from(p.ip_len);
    ep.payload += u64::from(p.len);
}

struct Seg {
    syn: bool,
    fin: bool,
    rst: bool,
    ack: bool,
    len: u32,
    base: u32,
    past: u32,
}

#[inline(always)]
fn seg(p: &Pkt) -> Seg {
    let (syn, fin, rst, ack) = (p.flags & 0x02 != 0, p.flags & 0x01 != 0, p.flags & 0x04 != 0, p.flags & 0x10 != 0);
    let len = p.len;
    let mut seg_len = len + u32::from(syn) + u32::from(fin);
    if rst {
        seg_len -= len;
    }
    Seg { syn, fin, rst, ack, len, base: p.seq, past: p.seq.wrapping_add(seg_len) }
}

#[inline(never)]
#[allow(unused_variables)]
fn tcp_init_endpoint<const ORIG: bool>(c: &mut Conn, p: &Pkt) {
    let Seg { syn, fin, rst, ack, len, base, past } = seg(p);
    // init_endpoint
    {
        let ep = if ORIG { &mut c.orig } else { &mut c.resp };
        match ep.state {
            INACTIVE => {
                let mut last = past;
                if syn {
                    ep.ack_seq = base;
                    ep.start_seq = u64::from(base);
                } else {
                    ep.ack_seq = base.wrapping_sub(1);
                    ep.start_seq = u64::from(base.wrapping_sub(1));
                    last = base;
                }
                ep.last_seq = last;
            }
            SYN_SENT | SYN_ACK_SENT => {
                if syn && u64::from(base) != ep.start_seq {
                    ep.start_seq = u64::from(base);
                    ep.ack_seq = base;
                    ep.last_seq = past;
                }
            }
            ESTABLISHED | PARTIAL => {
                if syn {
                    ep.start_seq = u64::from(base);
                    ep.ack_seq = base;
                    ep.last_seq = past;
                }
            }
            RESET => {
                if syn && ep.prev_state == INACTIVE {
                    ep.start_seq = u64::from(base);
                    ep.ack_seq = base;
                    ep.last_seq = past;
                }
            }
            _ => {}
        }
    }

}

#[inline(never)]
#[allow(unused_variables)]
fn tcp_history<const ORIG: bool, const V: u8>(c: &mut Conn, p: &Pkt) {
    let Seg { syn, fin, rst, ack, len, base, past } = seg(p);
    // get_relative_seq (only used to de-duplicate S/H/F/R in the history)
    let rel_seq = {
        let ep = if ORIG { &c.orig } else { &c.resp };
        let delta = seq_delta(base, ep.last_seq);
        let mut wraps = ep.seq_wraps;
        if delta < 0 {
            if wraps != 0 && base > ep.last_seq {
                wraps -= 1;
            }
        } else if delta > 0 && base < ep.last_seq {
            wraps += 1;
        }
        if wraps == 0 {
            seq_delta(base, ep.start_seq as u32) as i64 as u64
        } else {
            full_seq(base, wraps).wrapping_sub(ep.start_seq)
        }
    };

    // update_history
    let bits = u32::from(syn) + u32::from(fin) + u32::from(rst);
    if bits > 1 {
        if fin && rst {
            check_history(c, ORIG, H_FIN_RST, b'I');
        } else {
            check_history(c, ORIG, H_MULTI, b'Q');
        }
    } else if bits == 1 {
        if syn {
            let code = if ack { b'H' } else { b'S' };
            let last = if ORIG { c.orig.hist_last_syn } else { c.resp.hist_last_syn };
            if check_history(c, ORIG, H_SYN, code) && rel_seq != last {
                add_history(c, ORIG, code);
            }
            if ORIG { c.orig.hist_last_syn = rel_seq } else { c.resp.hist_last_syn = rel_seq }
        }
        if fin {
            let end = rel_seq.wrapping_add(u64::from(len));
            let last = if ORIG { c.orig.hist_last_fin } else { c.resp.hist_last_fin };
            if check_history(c, ORIG, H_FIN, b'F') && end != last {
                add_history(c, ORIG, b'F');
            }
            if ORIG { c.orig.hist_last_fin = end } else { c.resp.hist_last_fin = end }
        }
        if rst {
            let last = if ORIG { c.orig.hist_last_rst } else { c.resp.hist_last_rst };
            if check_history(c, ORIG, H_RST, b'R') && rel_seq != last {
                add_history(c, ORIG, b'R');
            }
            if ORIG { c.orig.hist_last_rst = rel_seq } else { c.resp.hist_last_rst = rel_seq }
        }
    } else if len > 0 {
        check_history(c, ORIG, H_DATA, b'D');
    } else if ack {
        check_history(c, ORIG, H_ACK, b'A');
    }

    // update_window: only the zero window letter
    {
        let (st, peer_st) = if ORIG { (c.orig.state, c.resp.state) } else { (c.resp.state, c.orig.state) };
        if V >= 26 && p.win == 0 && !rst && peer_st != CLOSED && st != RESET {
            let ep = if ORIG { &mut c.orig } else { &mut c.resp };
            let (mut cnt, mut thr) = (ep.zw_cnt, ep.zw_thresh);
            scaled_history(c, ORIG, &mut cnt, &mut thr, b'W');
            let ep = if ORIG { &mut c.orig } else { &mut c.resp };
            ep.zw_cnt = cnt;
            ep.zw_thresh = thr;
        }
    }

}

#[inline(never)]
#[allow(unused_variables)]
fn tcp_acks<const ORIG: bool>(c: &mut Conn, p: &Pkt, t: u64) {
    let Seg { syn, fin, rst, ack, len, base, past } = seg(p);
    if c.orig.did_close == 0 || c.resp.did_close == 0 {
        c.last_ns = t;
    }
    if fin {
        let ep = if ORIG { &mut c.orig } else { &mut c.resp };
        ep.fin_cnt += 1;
    }

    // acks update the peer
    if ack {
        let peer_inactive = if ORIG { c.resp.state == INACTIVE } else { c.orig.state == INACTIVE };
        let peer = if ORIG { &mut c.resp } else { &mut c.orig };
        if peer_inactive {
            let a = p.ack.wrapping_sub(1);
            peer.start_seq = u64::from(a);
            peer.ack_seq = a;
            peer.last_seq = a;
        } else {
            let delta = seq_delta(p.ack, peer.ack_seq);
            let mut wraps = peer.ack_wraps;
            if delta < 0 {
                if wraps != 0 && p.ack > peer.ack_seq {
                    wraps -= 1;
                }
            } else if delta > 0 && p.ack < peer.ack_seq {
                wraps += 1;
            }
            let underflow = wraps == 0 && seq_delta(p.ack, peer.start_seq as u32) < 0;
            if !underflow && !rst {
                let d = seq_delta(p.ack, peer.ack_seq);
                if !(p.ack == 0 && d > TOO_LARGE_SEQ_DELTA) && d > 0 {
                    if p.ack < peer.ack_seq {
                        peer.ack_wraps += 1;
                    }
                    peer.ack_seq = p.ack;
                }
            }
        }
    }

}

#[inline(never)]
#[allow(unused_variables)]
fn tcp_last_seq<const ORIG: bool, const V: u8>(c: &mut Conn, p: &Pkt) {
    let Seg { syn, fin, rst, ack, len, base, past } = seg(p);
    // update_last_seq
    let delta_last = {
        let ep = if ORIG { &mut c.orig } else { &mut c.resp };
        let d = seq_delta(past, ep.last_seq);
        let mut rxmit = false;
        if (syn || rst) && (d > TOO_LARGE_SEQ_DELTA || d < -TOO_LARGE_SEQ_DELTA) {
        } else if fin && u64::from(ep.last_seq) == (ep.start_seq as u32).wrapping_add(1) as u64 {
            if past < ep.last_seq {
                ep.seq_wraps += 1;
            }
            ep.last_seq = past;
        } else if ep.state == RESET {
        } else if d > 0 {
            if past < ep.last_seq {
                ep.seq_wraps += 1;
            }
            ep.last_seq = past;
        } else if len > 0 && (V >= 30 || d < 0) {
            rxmit = true;
        }
        (d, rxmit)
    };
    if delta_last.1 && V == 25 {
        check_history(c, ORIG, H_RXMIT, b'T');
    } else if delta_last.1 {
        let (mut cnt, mut thr) = if ORIG { (c.orig.rxmt_cnt, c.orig.rxmt_thresh) } else { (c.resp.rxmt_cnt, c.resp.rxmt_thresh) };
        scaled_history(c, ORIG, &mut cnt, &mut thr, b'T');
        let ep = if ORIG { &mut c.orig } else { &mut c.resp };
        ep.rxmt_cnt = cnt;
        ep.rxmt_thresh = thr;
    }

}

#[inline(never)]
#[allow(unused_variables)]
fn tcp_state<const ORIG: bool>(c: &mut Conn, p: &Pkt, t: u64) -> bool {
    let Seg { syn, fin, rst, ack, len, base, past } = seg(p);
    // UpdateStateMachine
    let (st, peer_st, peer_prev) =
        if ORIG { (c.orig.state, c.resp.state, c.resp.prev_state) } else { (c.resp.state, c.orig.state, c.orig.prev_state) };
    let mut do_close = false;
    let mut gen_event = false;
    match st {
        INACTIVE => {
            if syn {
                if ORIG {
                    set_state(c, ORIG, if ack { SYN_ACK_SENT } else { SYN_SENT });
                    if c.attempt_at == 0 {
                        c.attempt_at = t + 5 * SEC;
                    }
                } else {
                    if !ack && peer_st == SYN_ACK_SENT && u64::from(base) == c.resp.start_seq {
                        set_state(c, !ORIG, ESTABLISHED);
                    }
                    if peer_st == SYN_SENT {
                        set_state(c, !ORIG, ESTABLISHED);
                    }
                    set_state(c, ORIG, ESTABLISHED);
                    if c.orig.state != PARTIAL {
                        let mut service = c.resp_p;
                        if c.orig.state == INACTIVE && !likely_server(6, service) && likely_server(6, c.orig_p) {
                            service = c.orig_p;
                        }
                        if matches!(service, 21 | 22 | 23 | 513) {
                            c.flags |= FLAG_LONG_IDLE;
                        }
                    }
                }
            }
            if fin {
                set_state(c, ORIG, CLOSED);
                do_close = true;
                gen_event = true;
            }
            if rst {
                set_state(c, ORIG, RESET);
                let peer_now = if ORIG { c.resp.state } else { c.orig.state };
                let reject = if ORIG { peer_now == ESTABLISHED } else { peer_now == SYN_SENT || peer_now == SYN_ACK_SENT };
                do_close = true;
                gen_event = !reject;
            }
            let (st_now, orig_st) = (if ORIG { c.orig.state } else { c.resp.state }, c.orig.state);
            if st_now == INACTIVE {
                let peer_now = if ORIG { c.resp.state } else { c.orig.state };
                if !ORIG && len == 0 && orig_st == SYN_SENT {
                } else if ack && peer_now == ESTABLISHED {
                    set_state(c, ORIG, ESTABLISHED);
                } else {
                    set_state(c, ORIG, PARTIAL);
                }
            }
        }
        SYN_SENT | SYN_ACK_SENT => {
            if fin {
                set_state(c, ORIG, CLOSED);
                do_close = true;
                gen_event = true;
            }
            if rst {
                set_state(c, ORIG, RESET);
                c.tcp_active = 0;
                do_close = true;
            }
        }
        ESTABLISHED | PARTIAL => {
            if syn && st == PARTIAL && peer_st == INACTIVE && !ack {
                set_state(c, ORIG, SYN_SENT);
            }
            if fin && !rst {
                set_state(c, ORIG, CLOSED);
                if peer_st == RESET && peer_prev == CLOSED {
                    set_state(c, !ORIG, CLOSED);
                }
                do_close = true;
                gen_event = true;
            }
            if rst {
                set_state(c, ORIG, RESET);
                do_close = true;
                let (ps, pp) = if ORIG { (c.resp.state, c.resp.prev_state) } else { (c.orig.state, c.orig.prev_state) };
                if ps != RESET || pp != ESTABLISHED {
                    c.tcp_active = 0;
                }
            }
        }
        CLOSED => {
            if rst && peer_st != CLOSED {
                set_state(c, ORIG, RESET);
                let did = if ORIG { c.orig.did_close } else { c.resp.did_close };
                if did == 0 {
                    do_close = true;
                }
                c.reset_at = t + 5 * SEC;
            }
        }
        _ => {}
    }
    let mut complete = false;
    if do_close {
        complete = connection_closed(c, ORIG, gen_event);
    }
    complete
}

/// Split into subprograms so the verifier does not multiply the branches of one step by those of the next:
/// each step leaves its result in the map value, which the verifier does not track.
#[inline(always)]
fn tcp_packet<const ORIG: bool, const V: u8>(c: &mut Conn, p: &Pkt, t: u64) -> bool {
    count_packet::<ORIG>(c, p);
    tcp_init_endpoint::<ORIG>(c, p);
    tcp_history::<ORIG, V>(c, p);
    tcp_acks::<ORIG>(c, p, t);
    tcp_last_seq::<ORIG, V>(c, p);
    tcp_state::<ORIG>(c, p, t)
}

#[inline(always)]
fn conn_state(c: &Conn) -> u8 {
    let (os, rs) = (c.orig.state, c.resp.state);
    match c.proto {
        6 => {
            let o_inactive = os == INACTIVE || os == PARTIAL;
            let r_inactive = rs == INACTIVE || rs == PARTIAL;
            if rs == RESET {
                if os == SYN_SENT || os == SYN_ACK_SENT || (os == RESET && c.orig.size == 0 && c.resp.size == 0) {
                    4
                } else if o_inactive {
                    10
                } else {
                    8
                }
            } else if os == RESET {
                if r_inactive {
                    if c.re_state == 3 { 9 } else { 13 }
                } else {
                    7
                }
            } else if rs == CLOSED && os == CLOSED {
                3
            } else if os == CLOSED {
                if r_inactive { 11 } else { 5 }
            } else if rs == CLOSED {
                if o_inactive { 12 } else { 6 }
            } else if os == SYN_SENT && rs == INACTIVE {
                1
            } else if os == ESTABLISHED && rs == ESTABLISHED {
                2
            } else {
                13
            }
        }
        17 => match (c.orig.active != 0, c.resp.active != 0) {
            (true, true) => 3,
            (true, false) => 1,
            (false, true) => 12,
            (false, false) => 13,
        },
        _ => 13,
    }
}

/// Whether a timer would have removed the connection before time t, or this SYN reuses the 5-tuple.
#[inline(always)]
fn ended(c: &mut Conn, p: &Pkt, t: u64) -> u8 {
    if c.proto != 6 {
        if c.proto == 17 && matches!(c.resp_p, 53 | 137 | 5353 | 5355) {
            // DNS_Analyzer::ExpireTimer: ticks every 10 s from the first packet, removes once idle for 9 s
            let period = 10 * SEC;
            let need = c.last_ns + 9 * SEC - c.first_ns;
            let k = need.div_ceil(period).max(1);
            if t >= c.first_ns + k * period {
                return 7;
            }
        }
        return if t >= c.last_ns + 60 * SEC { 1 } else { 0 };
    }
    if c.close_at != 0 && t >= c.close_at {
        return 3;
    }
    if c.reset_at != 0 && t >= c.reset_at && c.tcp_active != 0 {
        return 4;
    }
    if c.attempt_at != 0 && t >= c.attempt_at {
        let os = c.orig.state;
        if c.tcp_active != 0 && (os == SYN_SENT || os == SYN_ACK_SENT) && c.resp.state == INACTIVE {
            return 2;
        }
        c.attempt_at = 0;
    }
    if c.expire_at != 0 && t >= c.expire_at {
        if c.tcp_active == 0 {
            c.expire_at = 0;
        } else {
            let (o, r) = (&c.orig, &c.resp);
            let gone = ((o.did_close != 0 || r.did_close != 0)
                && ((o.did_close != 0 && r.did_close != 0)
                    || o.state == RESET
                    || r.state == RESET
                    || o.state == INACTIVE
                    || r.state == INACTIVE))
                || (o.state == INACTIVE && r.state == INACTIVE);
            let period = 6 * SEC;
            let first = c.last_ns + 5 * SEC + 1;
            let tick = if first <= c.expire_at {
                c.expire_at
            } else {
                c.expire_at + (first - c.expire_at).div_ceil(period) * period
            };
            if gone && tick <= t {
                return 5;
            }
            c.expire_at += ((t - c.expire_at) / period + 1) * period;
        }
    }
    let idle = if c.flags & FLAG_LONG_IDLE != 0 { 3600 * SEC } else { 300 * SEC };
    if c.inact_on != 0 && t >= c.last_ns + idle {
        return 1;
    }
    if p.proto == 6 && p.flags & 0x02 != 0 {
        let ack = p.flags & 0x10 != 0;
        if ack && c.orig.state != INACTIVE {
            return 0;
        }
        let (rs, os, rst, ost) = (vol(&c.resp.start_seq), vol(&c.orig.start_seq), vol(&c.resp.state), vol(&c.orig.state));
        let start = if ack { rs } else { os } as u32;
        let conn_orig_state = if ack { rst } else { ost };
        if c.orig.did_close == 0 && c.resp.did_close == 0 {
            if p.seq == start {
                return 0;
            }
            if !ack && conn_orig_state == SYN_ACK_SENT && c.resp.state == INACTIVE && p.seq == c.resp.start_seq as u32 {
                return 0;
            }
        }
        return 6;
    }
    0
}

/// The earliest time at which ended() would end the connection if no packet comes: what a user-space scan of
/// the map compares with the clock to output and delete finished connections. 0 = no timer (never ends by itself).
#[inline(always)]
fn deadline(c: &Conn) -> u64 {
    if c.proto != 6 {
        let mut d = c.last_ns + 60 * SEC;
        if c.proto == 17 && matches!(c.resp_p, 53 | 137 | 5353 | 5355) {
            let period = 10 * SEC;
            let k = (c.last_ns + 9 * SEC - c.first_ns).div_ceil(period).max(1);
            d = d.min(c.first_ns + k * period);
        }
        return d;
    }
    let (o, r) = (&c.orig, &c.resp);
    let active = c.tcp_active != 0;
    let mut d = u64::MAX;
    if c.close_at != 0 {
        d = d.min(c.close_at);
    }
    if c.reset_at != 0 && active {
        d = d.min(c.reset_at);
    }
    if c.attempt_at != 0 && active && (o.state == SYN_SENT || o.state == SYN_ACK_SENT) && r.state == INACTIVE {
        d = d.min(c.attempt_at);
    }
    if c.expire_at != 0 && active {
        let gone = ((o.did_close != 0 || r.did_close != 0)
            && ((o.did_close != 0 && r.did_close != 0)
                || o.state == RESET
                || r.state == RESET
                || o.state == INACTIVE
                || r.state == INACTIVE))
            || (o.state == INACTIVE && r.state == INACTIVE);
        if gone {
            let period = 6 * SEC;
            let first = c.last_ns + 5 * SEC + 1;
            let tick = if first <= c.expire_at {
                c.expire_at
            } else {
                c.expire_at + (first - c.expire_at).div_ceil(period) * period
            };
            d = d.min(tick);
        }
    }
    if c.inact_on != 0 {
        let idle = if c.flags & FLAG_LONG_IDLE != 0 { 3600 * SEC } else { 300 * SEC };
        d = d.min(c.last_ns + idle);
    }
    if d == u64::MAX { 0 } else { d }
}

#[inline(always)]
fn emit(c: &mut Conn, reason: u8, cause: u8) {
    c.reason = reason;
    c.cause = cause;
    if ENDED.output(unsafe { &*(c as *const Conn as *const ConnFlat) }, 0).is_err() {
        count(ST_RING_FULL);
    }
}

#[inline(always)]
fn want_flip(p: &Pkt) -> bool {
    if p.dst == u32::MAX {
        return false;
    }
    match p.proto {
        17 => likely_server(17, p.sport) && !likely_server(17, p.dport),
        6 => {
            let (syn, ack) = (p.flags & 0x02 != 0, p.flags & 0x10 != 0);
            if syn && !ack {
                false
            } else if likely_server(6, p.sport) {
                if likely_server(6, p.dport) { !syn && p.sport < p.dport } else { true }
            } else {
                false
            }
        }
        _ => false,
    }
}

#[inline(never)]
fn udp_icmp_packet<const ORIG: bool>(c: &mut Conn, p: &Pkt, t: u64) {
    count_packet::<ORIG>(c, p);
    c.last_ns = t;
    if p.proto == 17 {
        check_history(c, ORIG, H_DATA, b'D');
    }
    let ep = if ORIG { &mut c.orig } else { &mut c.resp };
    ep.active = 1;
    ep.size += u64::from(p.len);
}

#[inline(always)]
fn handle<const V: u8>(ctx: &TcContext, stamped: bool) -> i32 {
    let t = if stamped {
        let Ok(ts) = ctx.load::<u64>(0) else { return TCX_NEXT };
        ts
    } else {
        unsafe { bpf_ktime_get_ns() }
    };
    count(ST_PACKETS);
    let Some(p) = parse(ctx) else { return TCX_NEXT };
    let (src, dst, sport, dport) = (p.src, p.dst, p.sport, p.dport);
    let make = |swap: bool| {
        if swap {
            Key { k_orig_h: dst, k_resp_h: src, k_orig_p: dport, k_resp_p: sport, k_proto: p.proto, pad8: 0, pad16: 0 }
        } else {
            Key { k_orig_h: src, k_resp_h: dst, k_orig_p: sport, k_resp_p: dport, k_proto: p.proto, pad8: 0, pad16: 0 }
        }
    };
    let fwd = make(false);
    let mut found: Option<(*mut Conn, bool)> = CONNS.get_ptr_mut(&fwd).map(|c| (c.cast::<Conn>(), true));
    if found.is_none() && !p.one_way {
        let rev = make(true);
        found = CONNS.get_ptr_mut(&rev).map(|c| (c.cast::<Conn>(), false));
    }
    if let Some((c, is_orig)) = found {
        let c = unsafe { &mut *c };
        let cause = ended(c, &p, t);
        if cause != 0 {
            emit(c, 2, cause);
            count(ST_ENDED);
            let key = make(!is_orig);
            let _ = CONNS.remove(&key);
            found = None;
        }
    }
    let (c, is_orig) = match found {
        Some(f) => f,
        None => {
            let flip = want_flip(&p);
            let key = make(flip);
            let Some(blank) = BLANK.get_ptr(0) else { return TCX_NEXT };
            if CONNS.insert(&key, unsafe { &*blank }, 0).is_err() {
                count(ST_INSERT_FAILED);
                return TCX_NEXT;
            }
            let Some(c) = CONNS.get_ptr_mut(&key) else { return TCX_NEXT };
            let c = c.cast::<Conn>();
            let n = unsafe { &mut *c };
            n.first_ns = t;
            n.last_ns = t;
            n.orig_h = key.k_orig_h;
            n.resp_h = key.k_resp_h;
            n.orig_p = key.k_orig_p;
            n.resp_p = key.k_resp_p;
            n.proto = p.proto;
            n.tcp_active = 1;
            n.orig.rxmt_thresh = 1;
            n.resp.rxmt_thresh = 1;
            n.orig.zw_thresh = 1;
            n.resp.zw_thresh = 1;
            if flip {
                add_history(n, true, b'^');
            }
            (c, !flip)
        }
    };
    let c = unsafe { &mut *c };
    c.pkt_ns = t;
    let complete = if p.proto == 6 {
        if is_orig { tcp_packet::<true, V>(c, &p, t) } else { tcp_packet::<false, V>(c, &p, t) }
    } else {
        if is_orig { udp_icmp_packet::<true>(c, &p, t) } else { udp_icmp_packet::<false>(c, &p, t) }
        false
    };
    if p.proto == 6 {
        c.orig.size = tcp_size(&c.orig, &c.resp);
        c.resp.size = tcp_size(&c.resp, &c.orig);
    }
    c.conn_state = conn_state(c);
    c.deadline_ns = deadline(c);
    if complete && c.flags & FLAG_EAGER_SENT == 0 {
        c.flags |= FLAG_EAGER_SENT;
        emit(c, 1, 0);
    }
    TCX_NEXT
}

#[classifier]
pub fn connend_tc(ctx: TcContext) -> i32 {
    handle::<30>(&ctx, false)
}

#[classifier]
pub fn connend_tc_pcapts(ctx: TcContext) -> i32 {
    handle::<30>(&ctx, true)
}

#[classifier]
pub fn connend_tc_pcapts_bro26(ctx: TcContext) -> i32 {
    handle::<26>(&ctx, true)
}

#[classifier]
pub fn connend_tc_pcapts_bro25(ctx: TcContext) -> i32 {
    handle::<25>(&ctx, true)
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

const _: () = assert!(size_of::<Key>() == 16 && size_of::<Ep>() == 104 && size_of::<Conn>() == 320);
const _: () = assert!(size_of::<ConnFlat>() == size_of::<Conn>());
const _: () = assert!(core::mem::offset_of!(ConnFlat, r_pkts) == core::mem::offset_of!(Conn, resp));
const _: () = assert!(core::mem::offset_of!(ConnFlat, orig_h) == core::mem::offset_of!(Conn, orig_h));
const _: () = assert!(core::mem::offset_of!(ConnFlat, flags) == core::mem::offset_of!(Conn, flags));

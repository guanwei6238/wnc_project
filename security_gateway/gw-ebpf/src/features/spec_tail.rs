//! Hands the packet to the program wnc-gw generated from feature specs (gw-common's `spec::tail`,
//! DECISIONS.md §26, A): the parsed packet goes into `__sk_buff.cb`, then a tail call.

use core::mem::{offset_of, size_of};
use core::ptr::read_volatile;

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::__sk_buff;
use aya_ebpf::macros::map;
use aya_ebpf::maps::ProgramArray;
use aya_ebpf::programs::TcContext;
use gw_common::spec::tail;

use super::shared::{ETH_HLEN, Pkt, parse};
use super::spec_vm::l4_hdr_len;

const _: () = assert!(offset_of!(__sk_buff, cb) == tail::CB as usize);
const _: () = assert!(offset_of!(__sk_buff, tstamp) == tail::TSTAMP as usize);

/// Written by wnc-gw before loading (.rodata): not 0 when there is a generated program.
#[unsafe(no_mangle)]
static SPEC_TAIL: u32 = 0;

#[map]
static SPEC_PROGS: ProgramArray = ProgramArray::with_max_entries(tail::SLOTS, 0);

#[inline(always)]
pub fn on() -> bool {
    unsafe { read_volatile(&SPEC_TAIL) != 0 }
}

#[inline(always)]
fn read<T: Copy>(ctx: &TcContext, offset: usize) -> Option<T> {
    let start = ctx.data();
    if start + offset + size_of::<T>() > ctx.data_end() {
        return None;
    }
    Some(unsafe { ((start + offset) as *const T).read_unaligned() })
}

/// What `parse` and `l4_hdr_len` give, read straight from the packet when the headers are in its
/// linear part and the IPv4 header has no options; None otherwise (then the helpers read it).
#[inline(always)]
fn parse_direct(ctx: &TcContext) -> Option<Option<(Pkt, u32, bool)>> {
    let eth: [u8; 2] = read(ctx, 12)?;
    if eth != [0x08, 0x00] {
        return Some(None);
    }
    let ip: [u8; 20] = read(ctx, ETH_HLEN)?;
    if ip[0] != 0x45 {
        return None;
    }
    let frag_off = u16::from_be_bytes([ip[6] & 0x1f, ip[7]]);
    let proto = ip[9];
    let mut p = Pkt {
        saddr: u32::from_ne_bytes([ip[12], ip[13], ip[14], ip[15]]),
        daddr: u32::from_ne_bytes([ip[16], ip[17], ip[18], ip[19]]),
        sport: 0,
        dport: 0,
        proto,
        tcp_flags: 0,
        ip_len: 20,
        total_len: u32::from(u16::from_be_bytes([ip[2], ip[3]])),
        has_l4: false,
    };
    let (mut l4_len, mut l4_known) = (0u32, false);
    if frag_off == 0 && (proto == 6 || proto == 17) {
        const L4: usize = ETH_HLEN + 20;
        if proto == 6 {
            let tcp: [u8; 14] = read(ctx, L4)?;
            p.sport = u16::from_ne_bytes([tcp[0], tcp[1]]);
            p.dport = u16::from_ne_bytes([tcp[2], tcp[3]]);
            p.tcp_flags = tcp[13];
            l4_len = u32::from(tcp[12] >> 2) & 0x3c;
        } else {
            let ports: [u8; 4] = read(ctx, L4)?;
            p.sport = u16::from_ne_bytes([ports[0], ports[1]]);
            p.dport = u16::from_ne_bytes([ports[2], ports[3]]);
            l4_len = 8;
        }
        p.has_l4 = true;
        l4_known = true;
    }
    Some(Some((p, l4_len, l4_known)))
}

/// Returns only when the packet is not IPv4 or the tail call fails; the caller then goes on as if
/// there were no specs.
#[inline(always)]
pub fn hand_over(ctx: &TcContext) {
    let (p, l4_len, l4_known) = match parse_direct(ctx) {
        Some(Some(parsed)) => parsed,
        Some(None) => return,
        None => {
            let Some(p) = parse(ctx) else { return };
            let l4 = l4_hdr_len(ctx, &p);
            (p, l4.unwrap_or(0) as u32 & 0xff, l4.is_some())
        }
    };
    let skb = ctx.as_ptr() as *mut __sk_buff;
    unsafe {
        (*skb).cb[0] = p.saddr;
        (*skb).cb[1] = p.daddr;
        (*skb).cb[2] = u32::from(u16::from_be(p.sport)) | u32::from(u16::from_be(p.dport)) << 16;
        (*skb).cb[3] = (p.total_len & 0xffff) | u32::from(p.proto) << 16 | u32::from(p.tcp_flags) << 24;
        (*skb).cb[4] = (p.ip_len & 0xff)
            | u32::from(p.has_l4) << 8
            | (l4_len & 0xff) << 16
            | u32::from(l4_known) << 24;
        let _ = SPEC_PROGS.tail_call(ctx, tail::SPEC);
    }
}

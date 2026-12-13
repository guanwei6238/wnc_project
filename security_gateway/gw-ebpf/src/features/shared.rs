use core::intrinsics::{AtomicOrdering, atomic_xadd};

use aya_ebpf::programs::TcContext;

pub const ETH_HLEN: usize = 14;

/// The IPv4 fields every example uses. Addresses and ports stay in network order.
#[derive(Clone, Copy)]
pub struct Pkt {
    pub saddr: u32,
    pub daddr: u32,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub tcp_flags: u8,
    /// IHL × 4.
    pub ip_len: u32,
    /// IPv4 total length (host order).
    pub total_len: u32,
    /// TCP or UDP header present (not a later fragment).
    pub has_l4: bool,
}

/// Ethernet + IPv4 only (no VLAN). Later fragments have no L4 header: ports are 0, has_l4 false.
#[inline(always)]
pub fn parse(ctx: &TcContext) -> Option<Pkt> {
    let eth: [u8; 2] = ctx.load(12).ok()?;
    if eth != [0x08, 0x00] {
        return None;
    }
    let ip: [u8; 20] = ctx.load(ETH_HLEN).ok()?;
    if ip[0] >> 4 != 4 {
        return None;
    }
    let ihl = u32::from(ip[0] & 0x0f);
    if ihl < 5 {
        return None;
    }
    let ip_len = ihl * 4;
    let frag_off = u16::from_be_bytes([ip[6] & 0x1f, ip[7]]);
    let proto = ip[9];
    let mut pkt = Pkt {
        saddr: u32::from_ne_bytes([ip[12], ip[13], ip[14], ip[15]]),
        daddr: u32::from_ne_bytes([ip[16], ip[17], ip[18], ip[19]]),
        sport: 0,
        dport: 0,
        proto,
        tcp_flags: 0,
        ip_len,
        total_len: u32::from(u16::from_be_bytes([ip[2], ip[3]])),
        has_l4: false,
    };
    if frag_off == 0 && (proto == 6 || proto == 17) {
        let l4 = ETH_HLEN + ip_len as usize;
        if let Ok(ports) = ctx.load::<[u8; 4]>(l4) {
            pkt.sport = u16::from_ne_bytes([ports[0], ports[1]]);
            pkt.dport = u16::from_ne_bytes([ports[2], ports[3]]);
            pkt.has_l4 = true;
            if proto == 6 {
                pkt.tcp_flags = ctx.load::<u8>(l4 + 13).unwrap_or(0);
            }
        }
    }
    Some(pkt)
}

/// A 5-tuple with the smaller (address, port) first, so both directions share one key.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowKey {
    pub a_addr: u32,
    pub b_addr: u32,
    pub a_port: u16,
    pub b_port: u16,
    pub proto: u8,
    pub pad8: u8,
    pub pad16: u16,
}

#[inline(always)]
pub fn flow_key(p: &Pkt) -> FlowKey {
    let s = (u32::from_be(p.saddr), u16::from_be(p.sport));
    let d = (u32::from_be(p.daddr), u16::from_be(p.dport));
    let (a, b) = if s <= d { ((p.saddr, p.sport), (p.daddr, p.dport)) } else { ((p.daddr, p.dport), (p.saddr, p.sport)) };
    FlowKey { a_addr: a.0, b_addr: b.0, a_port: a.1, b_port: b.1, proto: p.proto, pad8: 0, pad16: 0 }
}

#[inline(always)]
pub fn add64(p: *mut u64, v: u64) -> u64 {
    unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(p, v) }
}

#[inline(always)]
pub fn add32(p: *mut u32, v: u32) -> u32 {
    unsafe { atomic_xadd::<u32, u32, { AtomicOrdering::SeqCst }>(p, v) }
}

pub mod last {
    use aya_ebpf::btf_maps::HashMap;
    use aya_ebpf::macros::btf_map;

    /// The time of each source address's previous packet, shared by perpacket and timewindow.
    #[btf_map]
    static LAST: HashMap<u32, u64, 65536> = HashMap::new();

    pub const NEW: u64 = u64::MAX;
    pub const FULL: u64 = u64::MAX - 1;
    pub const NONE: u64 = u64::MAX - 2;

    /// timewindow computes the gap itself (perpacket is off).
    pub const ASK: u64 = u64::MAX - 3;

    /// The gap to the source's previous packet, or NEW (first packet) or FULL (could not insert); sets it to now.
    #[inline(always)]
    pub fn gap_of(saddr: u32, now: u64) -> u64 {
        match LAST.get_ptr_mut(&saddr) {
            Some(last) => unsafe {
                let gap = now.wrapping_sub(*last);
                *last = now;
                gap
            },
            None => {
                if LAST.insert(&saddr, &now, 0).is_err() { FULL } else { NEW }
            }
        }
    }
}

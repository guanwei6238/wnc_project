use aya_ebpf::programs::TcContext;

pub const ETH_HLEN: usize = 14;

/// The IPv4 fields the feature specs read. Addresses and ports stay in network order.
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

/// The TCP or UDP header's length (l4.hdr_len): from the data offset for TCP, 8 for UDP.
#[inline(always)]
pub fn l4_hdr_len(ctx: &TcContext, p: &Pkt) -> Option<u64> {
    if !p.has_l4 {
        None
    } else if p.proto == 6 {
        ctx.load::<u8>(ETH_HLEN + p.ip_len as usize + 12).ok().map(|doff| u64::from(doff >> 2) & 0x3c)
    } else {
        Some(8)
    }
}

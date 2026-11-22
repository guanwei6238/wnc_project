use std::net::{IpAddr, SocketAddr};

use super::*;

pub(super) const REDIRECT: u32 = 7;
pub(super) const NEXT: u32 = u32::MAX;
pub(super) const LOOPBACK: u32 = 1;
pub(super) const OTHER_PORT: u32 = 2;

pub(super) const FIN: u8 = 0x01;
pub(super) const SYN: u8 = 0x02;
pub(super) const RST: u8 = 0x04;
pub(super) const ACK: u8 = 0x10;

pub(super) const TCP: u8 = 6;
pub(super) const UDP: u8 = 17;

const ETH: usize = 14;
const PAYLOAD: usize = 16;

/// An Ethernet frame and where its headers start. Fields are written as a NIC would deliver
/// them; L4 checksums are left zero because the core program does not read them.
#[derive(Clone)]
pub(super) struct Frame {
    pub bytes: Vec<u8>,
    pub l3: usize,
    pub l4: usize,
}

impl Frame {
    pub fn tcp(src: &str, dst: &str, flags: u8) -> Self {
        Self::build(src.parse().unwrap(), dst.parse().unwrap(), TCP, flags)
    }

    pub fn udp(src: &str, dst: &str) -> Self {
        Self::build(src.parse().unwrap(), dst.parse().unwrap(), UDP, 0)
    }

    pub fn ip(src: &str, dst: &str, protocol: u8) -> Self {
        Self::build(src.parse().unwrap(), dst.parse().unwrap(), protocol, 0)
    }

    fn build(src: SocketAddr, dst: SocketAddr, protocol: u8, flags: u8) -> Self {
        let l4 = match protocol {
            TCP => {
                let mut h = vec![0u8; 20];
                h[0..2].copy_from_slice(&src.port().to_be_bytes());
                h[2..4].copy_from_slice(&dst.port().to_be_bytes());
                h[4..8].copy_from_slice(&1000u32.to_be_bytes());
                h[12] = 5 << 4;
                h[13] = flags;
                h[14..16].copy_from_slice(&65535u16.to_be_bytes());
                h
            }
            UDP => {
                let mut h = vec![0u8; 8];
                h[0..2].copy_from_slice(&src.port().to_be_bytes());
                h[2..4].copy_from_slice(&dst.port().to_be_bytes());
                h[4..6].copy_from_slice(&((8 + PAYLOAD) as u16).to_be_bytes());
                h
            }
            _ => vec![0u8; 8],
        };
        let mut bytes = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01];
        let l3 = ETH;
        match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                bytes.extend_from_slice(&0x0800u16.to_be_bytes());
                let total = 20 + l4.len() + PAYLOAD;
                let mut h = vec![0u8; 20];
                h[0] = 0x45;
                h[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                h[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
                h[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
                h[8] = 64;
                h[9] = protocol;
                h[12..16].copy_from_slice(&s.octets());
                h[16..20].copy_from_slice(&d.octets());
                bytes.extend_from_slice(&h);
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                bytes.extend_from_slice(&0x86ddu16.to_be_bytes());
                let mut h = vec![0u8; 40];
                h[0] = 0x60;
                h[4..6].copy_from_slice(&((l4.len() + PAYLOAD) as u16).to_be_bytes());
                h[6] = protocol;
                h[7] = 64;
                h[8..24].copy_from_slice(&s.octets());
                h[24..40].copy_from_slice(&d.octets());
                bytes.extend_from_slice(&h);
            }
            _ => panic!("source and destination must be the same IP version"),
        }
        let l4_start = bytes.len();
        bytes.extend_from_slice(&l4);
        bytes.extend((0..PAYLOAD).map(|i| i as u8));
        let mut frame = Self { bytes, l3, l4: l4_start };
        if frame.is_ipv4() {
            frame.fix_ipv4_checksum();
        }
        frame
    }

    pub fn is_ipv4(&self) -> bool {
        self.bytes[12..14] == 0x0800u16.to_be_bytes()
    }

    pub fn ttl(&self) -> u8 {
        if self.is_ipv4() { self.bytes[self.l3 + 8] } else { self.bytes[self.l3 + 7] }
    }

    pub fn set_ttl(&mut self, ttl: u8) {
        if self.is_ipv4() {
            self.bytes[self.l3 + 8] = ttl;
            self.fix_ipv4_checksum();
        } else {
            self.bytes[self.l3 + 7] = ttl;
        }
    }

    /// Writes the first IPv4 header byte (version and header length) as given, without moving
    /// anything, so the header length no longer matches where the L4 header really is.
    pub fn set_version_and_ihl(&mut self, byte: u8) {
        self.bytes[self.l3] = byte;
        self.fix_ipv4_checksum();
    }

    pub fn set_ipv4_total_length(&mut self, length: u16) {
        self.bytes[self.l3 + 2..self.l3 + 4].copy_from_slice(&length.to_be_bytes());
        self.fix_ipv4_checksum();
    }

    pub fn ipv4_total_length(&self) -> u16 {
        u16::from_be_bytes([self.bytes[self.l3 + 2], self.bytes[self.l3 + 3]])
    }

    pub fn set_ipv4_fragment(&mut self, field: u16) {
        self.bytes[self.l3 + 6..self.l3 + 8].copy_from_slice(&field.to_be_bytes());
        self.fix_ipv4_checksum();
    }

    pub fn set_ipv6_payload_length(&mut self, length: u16) {
        self.bytes[self.l3 + 4..self.l3 + 6].copy_from_slice(&length.to_be_bytes());
    }

    pub fn ipv6_payload_length(&self) -> u16 {
        u16::from_be_bytes([self.bytes[self.l3 + 4], self.bytes[self.l3 + 5]])
    }

    pub fn set_ipv6_next_header(&mut self, next: u8) {
        self.bytes[self.l3 + 6] = next;
    }

    /// Inserts `words` 4-byte rows of NOP options after the IPv4 header.
    pub fn add_ipv4_options(&mut self, words: usize) {
        let at = self.l3 + 20;
        self.bytes.splice(at..at, std::iter::repeat_n(1u8, words * 4));
        self.bytes[self.l3] = 0x40 | (5 + words as u8);
        let total = self.ipv4_total_length() + (words * 4) as u16;
        self.l4 += words * 4;
        self.set_ipv4_total_length(total);
    }

    pub fn add_vlan_tag(&mut self, vid: u16) {
        self.bytes.splice(12..12, 0x8100u16.to_be_bytes().into_iter().chain(vid.to_be_bytes()));
        self.l3 += 4;
        self.l4 += 4;
    }

    pub fn set_multicast_destination(&mut self) {
        self.bytes[0..6].copy_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
    }

    pub fn ipv4_checksum_is_valid(&self) -> bool {
        let header_len = (self.bytes[self.l3] & 0x0f) as usize * 4;
        checksum(&self.bytes[self.l3..self.l3 + header_len]) == 0
    }

    fn fix_ipv4_checksum(&mut self) {
        let header_len = ((self.bytes[self.l3] & 0x0f) as usize * 4).max(20);
        self.bytes[self.l3 + 10..self.l3 + 12].fill(0);
        let sum = checksum(&self.bytes[self.l3..self.l3 + header_len]);
        self.bytes[self.l3 + 10..self.l3 + 12].copy_from_slice(&sum.to_be_bytes());
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The core program loaded but not attached, with LAN and WAN on the loopback interface (where
/// BPF_PROG_TEST_RUN delivers packets) and interface 2.
pub(super) fn core(mode: Mode) -> CoreProgram {
    CoreProgram::load(&[LOOPBACK, OTHER_PORT], mode).unwrap()
}

pub(super) fn run(core: &CoreProgram, frame: &Frame) -> (u32, Vec<u8>) {
    core.program.test_run(&frame.bytes).unwrap()
}

pub(super) fn trust(core: &mut CoreProgram, protocol: Protocol, src: &str, dst: &str) -> FiveTuple {
    let t = tuple(protocol, src, dst);
    core.trust(&t).unwrap();
    t
}

pub(super) fn flow(core: &mut CoreProgram, t: &FiveTuple) -> Option<TrustedFlow> {
    core.trusted().unwrap().into_iter().find(|f| f.tuple == *t)
}

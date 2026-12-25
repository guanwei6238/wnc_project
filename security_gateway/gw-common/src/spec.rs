//! The intermediate program wnc-gw compiles feature specs into, which it then generates eBPF
//! instructions from (DECISIONS.md §26), and how the core program hands a packet over to them.

pub const MAX_INSNS: usize = 1024;
pub const MAX_FIELDS: usize = 512;
pub const MAX_CONSTS: usize = 64;
pub const REGS: usize = 32;
/// Keyed states (one hash map each) and states without a key (one array slot each).
pub const STATES: usize = 8;
pub const GLOBALS: usize = 8;
pub const RINGS: usize = 4;
pub const TABLES: usize = 4;
pub const KEY_MAX: usize = 64;
pub const VALUE_MAX: usize = 64;
pub const RECORD_MAX: usize = 512;
/// A record spec's map value: the lock, the status, then the record, then its key (so a program
/// that waited for the lock can tell the record is still the one it looked up).
pub const RECORD_HEADER: usize = 8;
/// The status is the low 16 bits; the high 16 are not 0 when the record is not to be sent if it expires.
pub const RECORD_NEW: u32 = 0;
pub const RECORD_LIVE: u32 = 1;
pub const RECORD_RESET: u32 = 2;
/// About to be deleted by the CPU that set it.
pub const RECORD_REMOVED: u32 = 3;
/// The fields one ring record has; the key and value fields one table update or state has.
pub const RING_FIELDS: usize = 16;
pub const KEY_FIELDS: usize = 8;
pub const VALUE_FIELDS: usize = 8;
/// No register: an emit or a state without a condition.
pub const NONE: u8 = 0xff;
/// A state's key: one value for every packet, or the 5-tuple with both directions one key.
pub const KEY_GLOBAL: u8 = 0xfe;
pub const KEY_FLOW: u8 = 0xfd;
pub const FLOW_KEY_LEN: usize = 16;

pub mod op {
    pub const END: u8 = 0;
    /// Every register from imm on missing (the start of each spec; the ones below hold the states
    /// several specs share).
    pub const CLEAR: u8 = 1;
    /// dst = imm.
    pub const LDI: u8 = 2;
    /// dst = consts[imm].
    pub const LDK: u8 = 3;
    /// dst = the packet value numbered imm (`src`).
    pub const SRC: u8 = 4;
    pub const ADD: u8 = 10;
    pub const SUB: u8 = 11;
    pub const MUL: u8 = 12;
    pub const DIV: u8 = 13;
    pub const AND: u8 = 14;
    pub const OR: u8 = 15;
    pub const SHL: u8 = 16;
    pub const SHR: u8 = 17;
    pub const EQ: u8 = 18;
    pub const NE: u8 = 19;
    pub const LT: u8 = 20;
    pub const LE: u8 = 21;
    pub const GT: u8 = 22;
    pub const GE: u8 = 23;
    /// dst = a and b are both not 0.
    pub const ALL2: u8 = 24;
    pub const ANY2: u8 = 25;
    pub const NOT: u8 = 26;
    pub const BITLEN: u8 = 27;
    /// dst = a, or b when a is missing.
    pub const DEFAULT: u8 = 28;
    pub const PRESENT: u8 = 29;
    /// dst = a ? b : c.
    pub const SEL: u8 = 30;
    /// dst = a - b, or 0 when b is larger.
    pub const SUBS: u8 = 31;
    /// dst = a state's value: a cond, b key fields (or KEY_GLOBAL, KEY_FLOW), c slot, d kind, imm first field.
    pub const STATE: u8 = 40;
    /// A ring record: dst ring, a cond, b fields, imm first field, imm2 record size.
    pub const RING: u8 = 50;
    /// The table's overflow key, made ready for this packet: dst table, b key fields, imm first field,
    /// imm2 value size, e per-CPU.
    pub const TINIT: u8 = 60;
    /// A table update: dst table, a cond, b key fields, c value fields, imm first key field, imm2
    /// first value field, e per-CPU, f overflow count size (0: none), d its offset.
    pub const TUPD: u8 = 61;
    /// Start of a spec: imm 0 leaves ARP frames out (goes on at the spec's SPECEND).
    pub const SEE: u8 = 70;
    pub const SPECEND: u8 = 71;
    /// Finds or makes the record and locks it; ends one that expired. dst record slot, c ring, a
    /// cond, b key fields (or KEY_GLOBAL, KEY_FLOW), imm first key field, imm2 record size, d has
    /// expire, pad its offset.
    pub const ROPEN: u8 = 80;
    /// The "before" rules follow: skipped unless the record has packets.
    pub const RBEFORE: u8 = 81;
    /// A rule: a cond, c before, d reason, e send, f then (`then`).
    pub const REND: u8 = 82;
    /// End of the "before" rules; a record without packets gets its first values: imm first field, imm2 fields.
    pub const RINIT: u8 = 83;
    /// dst = the record's field as it was before this packet: imm offset, b size, c carry.
    pub const FLD: u8 = 84;
    /// dst = the record's field as it is now: imm offset, b size.
    pub const FLDN: u8 = 85;
    /// Updates a field: a cond, b value, c `how`, d carry, e size, imm offset.
    pub const RUPD: u8 = 86;
    /// The packet is in: the record has packets; d has expire, b its register, imm its offset;
    /// e has "expire_send", c its register.
    pub const RLIVE: u8 = 87;
    /// Unlocks the record, sends what the rules took, removes it when they say so.
    pub const RCLOSE: u8 = 88;
}

pub mod how {
    pub const ADD: u8 = 0;
    pub const MIN: u8 = 1;
    pub const MAX: u8 = 2;
    pub const FIRST: u8 = 3;
    pub const LAST: u8 = 4;
}

pub mod then {
    pub const KEEP: u8 = 0;
    pub const RESET: u8 = 1;
    pub const REMOVE: u8 = 2;
}

/// The generated program (DECISIONS.md §26, A): the core program puts the parsed packet in
/// `__sk_buff.cb` and tail-calls slot SPEC of `SPEC_PROGS`; the generated program tail-calls slot
/// AFTER, the core program's rest.
pub mod tail {
    pub const SPEC: u32 = 0;
    pub const AFTER: u32 = 1;
    pub const SLOTS: u32 = 2;
    /// Offsets in `__sk_buff` (checked against aya's bindings in gw-ebpf).
    pub const CB: i16 = 48;
    pub const TSTAMP: i16 = 152;
    /// cb[0]: ip.src, cb[1]: ip.dst (as in the packet); cb[2]: l4.src_port | l4.dst_port << 16;
    /// cb[3]: ip.total_len | ip.proto << 16 | tcp.flags << 24; cb[4]: ip.hdr_len | l4.present << 8 |
    /// l4.hdr_len << 16 | (l4.hdr_len known) << 24 | ARP << 25 (then everything else is 0).
    pub const ARP_BIT: u32 = 25;
    pub const CB_WORDS: usize = 5;
}

pub mod kind {
    pub const COUNT: u8 = 0;
    pub const SINCE: u8 = 1;
}

pub mod field {
    /// Write the register's low `size` bytes (big-endian when `big`).
    pub const REG: u8 = 0;
    /// Copy the IPv4 header, or the TCP/UDP header (up to `size`), zero after it.
    pub const COPY_IP: u8 = 1;
    pub const COPY_L4: u8 = 2;
    /// The ring's records that did not fit before this one; the records it took before this one.
    pub const DROPS: u8 = 3;
    pub const SEQ: u8 = 4;
    /// Add the register to the value field.
    pub const ADD: u8 = 5;
    /// A record field's first value: `reg` 1 for the largest it holds, else 0; `big` 1 when it is carried.
    pub const INIT: u8 = 6;
}

/// The packet values, by number (the order of wnc-gw's `spec::SOURCES`).
pub mod src {
    pub const IP_SRC: u32 = 0;
    pub const IP_DST: u32 = 1;
    pub const IP_PROTO: u32 = 2;
    pub const IP_TOTAL_LEN: u32 = 3;
    pub const IP_HDR_LEN: u32 = 4;
    pub const L4_PRESENT: u32 = 5;
    pub const L4_SRC_PORT: u32 = 6;
    pub const L4_DST_PORT: u32 = 7;
    pub const L4_HDR_LEN: u32 = 8;
    pub const TCP_FLAGS: u32 = 9;
    pub const BYTES_IP: u32 = 10;
    pub const BYTES_L4: u32 = 11;
    pub const TIME_NS: u32 = 12;
    pub const SKB_TSTAMP: u32 = 13;
    pub const RING_DROPS: u32 = 14;
    pub const RING_SEQ: u32 = 15;
    pub const IP_TTL: u32 = 16;
    pub const FRAME_LEN: u32 = 17;
    pub const TCP_WINDOW: u32 = 18;
    pub const L4_PAYLOAD_LEN: u32 = 19;
    pub const ETH_ARP: u32 = 20;
}

#[repr(C)]
#[derive(Clone, Copy)]
#[cfg_attr(feature = "user", derive(Debug, PartialEq, Eq, Default))]
pub struct Insn {
    pub op: u8,
    pub dst: u8,
    pub a: u8,
    pub b: u8,
    pub c: u8,
    pub d: u8,
    pub e: u8,
    pub f: u8,
    pub imm: u32,
    pub imm2: u32,
    /// The registers that must not be missing for an emit or a state update to happen.
    pub need: u32,
    pub pad: u32,
}

impl Insn {
    pub const ZERO: Self = Self { op: 0, dst: 0, a: 0, b: 0, c: 0, d: 0, e: 0, f: 0, imm: 0, imm2: 0, need: 0, pad: 0 };
}

#[repr(C)]
#[derive(Clone, Copy)]
#[cfg_attr(feature = "user", derive(Debug, PartialEq, Eq, Default))]
pub struct Field {
    pub kind: u8,
    pub reg: u8,
    pub size: u8,
    pub big: u8,
    pub offset: u16,
    pub pad: u16,
}

impl Field {
    pub const ZERO: Self = Self { kind: 0, reg: 0, size: 0, big: 0, offset: 0, pad: 0 };
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Program {
    pub insns: [Insn; MAX_INSNS],
    pub fields: [Field; MAX_FIELDS],
    pub consts: [u64; MAX_CONSTS],
}

impl Program {
    pub const EMPTY: Self = Self {
        insns: [Insn::ZERO; MAX_INSNS],
        fields: [Field::ZERO; MAX_FIELDS],
        consts: [0; MAX_CONSTS],
    };
}

#[cfg(feature = "user")]
impl core::fmt::Debug for Program {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = self.insns.iter().take_while(|i| i.op != op::END).count();
        f.debug_struct("Program").field("insns", &&self.insns[..n]).finish()
    }
}

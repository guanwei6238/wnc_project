//! The program wnc-gw compiles feature specs into, which the core program's spec interpreter runs
//! (DECISIONS.md §26), one instruction per bpf_loop step.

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
/// A ring record is built in scratch memory of this size, then copied into the ring.
pub const RECORD_MAX: usize = 512;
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
/// Not 0, so the program stays in .rodata (read only, so the verifier knows a value read at a
/// constant offset, as the table value sizes are).
pub const MAGIC: u32 = 0x5350_4543;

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
    /// l4.hdr_len << 16 | (l4.hdr_len known) << 24.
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
    pub magic: u32,
    /// Not 0 when there is a program to run.
    pub on: u32,
    /// Each table slot's value size (the map's), which value offsets are checked against.
    pub table_value: [u32; TABLES],
    pub insns: [Insn; MAX_INSNS],
    pub fields: [Field; MAX_FIELDS],
    pub consts: [u64; MAX_CONSTS],
}

impl Program {
    pub const EMPTY: Self = Self {
        magic: MAGIC,
        on: 0,
        table_value: [0; TABLES],
        insns: [Insn::ZERO; MAX_INSNS],
        fields: [Field::ZERO; MAX_FIELDS],
        consts: [0; MAX_CONSTS],
    };
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Program {}

#[cfg(feature = "user")]
impl core::fmt::Debug for Program {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = self.insns.iter().take_while(|i| i.op != op::END).count();
        f.debug_struct("Program").field("on", &self.on).field("insns", &&self.insns[..n]).finish()
    }
}

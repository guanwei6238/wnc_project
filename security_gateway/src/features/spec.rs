use std::{borrow::Cow, net::Ipv4Addr};

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;
use serde_json::{Map, Value as Json, json};
use thiserror::Error;

use super::definition::{self, Definition, DefinitionError, Endian, Field, FileDerived, Kind, Label, Merge, NAME_PATTERN, Name, Scalar};

#[cfg(test)]
pub(crate) mod model;
pub mod codegen;

pub mod compile;
pub mod connection;
mod record;

pub const DEFAULT_RING_SIZE: u32 = 1 << 22;
pub const DEFAULT_ENTRIES: u32 = 65536;
/// Hash maps are allocated whole when created; past these the kernel refuses them (or memory runs out).
pub const MAX_ENTRIES: u32 = 1 << 24;
pub const MAX_RING_SIZE: u32 = 1 << 30;
/// Tells `features init` where the schema it writes next to the spec is.
pub const SCHEMA_FILE: &str = "feature_spec.schema.json";
pub const SCHEMA: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/feature_spec_schema.json"));
const GROUP_TYPE: Scalar = Scalar::U8;

/// What `features init --ring` writes.
pub const TEMPLATE_RING: &str = r#"{
  "$schema": "feature_spec.schema.json",
  "ring": {},
  "value": [
    {"name": "saddr", "from": "ip.src"},
    {"name": "daddr", "from": "ip.dst"},
    {"name": "proto", "from": "ip.proto"},
    {"name": "len", "from": "ip.total_len"},
    {"name": "seq", "from": "ring.seq"}
  ]
}
"#;

/// What `features init --table` writes.
pub const TEMPLATE_TABLE: &str = r#"{
  "$schema": "feature_spec.schema.json",
  "table": {},
  "key": [{"name": "saddr", "from": "ip.src"}],
  "value": [
    {"name": "pkts", "add": 1},
    {"name": "bytes", "add": "ip.total_len"}
  ]
}
"#;

/// Example specs to start from, by name (`features init --from`): features of earlier datasets'
/// tools (Whisper's per-packet record, the first packets of a flow, per-host counts in a window).
pub const EXAMPLE_SPECS: [(&str, &str); 7] = [
    ("perpacket", include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/spec_examples/perpacket.json"))),
    ("firstn", include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/spec_examples/firstn.json"))),
    ("timewindow", include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/spec_examples/timewindow.json"))),
    ("ladder", include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/spec_examples/ladder.json"))),
    ("window", include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/spec_examples/window.json"))),
    ("flowend", include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/spec_examples/flowend.json"))),
    ("connend", include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/spec_examples/connend.json"))),
];

/// An example spec to start from: its map name is left out (it then follows the new feature's
/// name) and it points at the schema.
pub fn template_from(example: &str) -> Option<String> {
    let (_, text) = EXAMPLE_SPECS.iter().find(|(n, _)| *n == example)?;
    let kept: Vec<&str> = text.lines().filter(|l| !l.trim_start().starts_with("\"map\":")).collect();
    let body = kept.join("\n");
    Some(body.replacen('{', "{\n  \"$schema\": \"feature_spec.schema.json\",", 1) + "\n")
}
const MAX_MAP_NAME: usize = 15;
const IPV4_PATTERN: &str = r"^([0-9]{1,3}\.){3}[0-9]{1,3}$";

#[derive(Debug, Error)]
pub enum SpecError {
    #[error("invalid spec: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Definition(#[from] DefinitionError),
    #[error("a spec has exactly one of \"ring\", \"table\", \"record\" and \"connection\"")]
    Mode,
    #[error("{0:?} is defined twice")]
    Duplicate(String),
    #[error("{at}: unknown name {name:?}")]
    Unknown { at: String, name: String },
    #[error("{at}: {message}")]
    Invalid { at: String, message: String },
}

/// What a packet field or expression evaluates to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Int,
    Addr,
    Bytes,
}

/// The values the framework reads from a packet (Ethernet + IPv4; other packets are not seen).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    IpSrc,
    IpDst,
    IpProto,
    IpTotalLen,
    IpHdrLen,
    L4Present,
    L4SrcPort,
    L4DstPort,
    L4HdrLen,
    TcpFlags,
    BytesIp,
    BytesL4,
    TimeNs,
    SkbTstamp,
    RingDrops,
    RingSeq,
    IpTtl,
    FrameLen,
    TcpWindow,
    L4PayloadLen,
    EthArp,
}

/// A source's name, the type a field gets when it does not say one, and what it is.
pub struct SourceInfo {
    pub name: &'static str,
    pub source: Source,
    pub scalar: Scalar,
    pub len: Option<u32>,
    pub about: &'static str,
}

const fn src(name: &'static str, source: Source, scalar: Scalar, len: Option<u32>, about: &'static str) -> SourceInfo {
    SourceInfo { name, source, scalar, len, about }
}

pub const SOURCES: [SourceInfo; 21] = [
    src("ip.src", Source::IpSrc, Scalar::Ipv4, None, "IPv4 source address"),
    src("ip.dst", Source::IpDst, Scalar::Ipv4, None, "IPv4 destination address"),
    src("ip.proto", Source::IpProto, Scalar::U8, None, "IPv4 protocol (6 TCP, 17 UDP, 1 ICMP)"),
    src("ip.total_len", Source::IpTotalLen, Scalar::U16, None, "IPv4 total length field (header and payload, bytes)"),
    src("ip.hdr_len", Source::IpHdrLen, Scalar::U8, None, "IPv4 header length in bytes (IHL x 4)"),
    src("l4.present", Source::L4Present, Scalar::U8, None, "1 when the packet has a TCP or UDP header (not a later fragment)"),
    src("l4.src_port", Source::L4SrcPort, Scalar::U16, None, "TCP or UDP source port; 0 without an L4 header"),
    src("l4.dst_port", Source::L4DstPort, Scalar::U16, None, "TCP or UDP destination port; 0 without an L4 header"),
    src("l4.hdr_len", Source::L4HdrLen, Scalar::U8, None, "TCP header length (data offset x 4) or 8 for UDP; missing without an L4 header"),
    src("tcp.flags", Source::TcpFlags, Scalar::U8, None, "TCP flags byte (FIN 1, SYN 2, RST 4, PSH 8, ACK 16); 0 for other protocols"),
    src("bytes.ip", Source::BytesIp, Scalar::U8, Some(60), "the IPv4 header bytes (up to 60), zero after its length"),
    src("bytes.l4", Source::BytesL4, Scalar::U8, Some(60), "the TCP or UDP header bytes (up to 60), zero after its length"),
    src("time.ns", Source::TimeNs, Scalar::U64, None, "kernel monotonic time when the packet is seen (ns)"),
    src("skb.tstamp", Source::SkbTstamp, Scalar::U64, None, "the packet's skb timestamp (ns, 0 when the NIC sets none)"),
    src("ring.drops", Source::RingDrops, Scalar::U64, None, "records this ring could not take before this one (ring only)"),
    src("ring.seq", Source::RingSeq, Scalar::U64, None, "records this ring took before this one (ring only)"),
    src("ip.ttl", Source::IpTtl, Scalar::U8, None, "IPv4 time to live; 0 for ARP"),
    src("frame.len", Source::FrameLen, Scalar::U32, None, "the whole frame's length with its Ethernet header (bytes)"),
    src("tcp.window", Source::TcpWindow, Scalar::U16, None, "TCP window field, not scaled; missing for other protocols"),
    src("l4.payload_len", Source::L4PayloadLen, Scalar::U16, None, "bytes after the TCP or UDP header (without Ethernet padding); missing without an L4 header"),
    src("eth.arp", Source::EthArp, Scalar::U8, None, "1 for an ARP frame, seen only with \"frames\": [\"ipv4\", \"arp\"]"),
];

impl Source {
    pub fn info(self) -> &'static SourceInfo {
        SOURCES.iter().find(|s| s.source == self).expect("every source is listed")
    }

    pub fn ty(self) -> Ty {
        match self {
            Self::IpSrc | Self::IpDst => Ty::Addr,
            Self::BytesIp | Self::BytesL4 => Ty::Bytes,
            _ => Ty::Int,
        }
    }

    fn by_name(name: &str) -> Option<Self> {
        SOURCES.iter().find(|s| s.name == name).map(|s| s.source)
    }

    fn ring_only(self) -> bool {
        matches!(self, Self::RingDrops | Self::RingSeq)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add,
    Sub,
    Mul,
    Div,
    BitAnd,
    BitOr,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    All,
    Any,
    Not,
    BitLength,
    Default,
    Present,
    SubSat,
}

/// An op's name, its arguments (None: two or more), and what it gives.
pub const OPS: [(&str, Op, Option<usize>, &str); 21] = [
    ("add", Op::Add, Some(2), "a + b (wrapping)"),
    ("sub", Op::Sub, Some(2), "a - b (wrapping)"),
    ("mul", Op::Mul, Some(2), "a * b (wrapping)"),
    ("div", Op::Div, Some(2), "a / b, rounded down; missing when b is 0"),
    ("bit_and", Op::BitAnd, Some(2), "bitwise a AND b"),
    ("bit_or", Op::BitOr, Some(2), "bitwise a OR b"),
    ("shl", Op::Shl, Some(2), "a shifted left by b bits"),
    ("shr", Op::Shr, Some(2), "a shifted right by b bits"),
    ("eq", Op::Eq, Some(2), "1 when a equals b (integers or addresses), else 0"),
    ("ne", Op::Ne, Some(2), "1 when a differs from b, else 0"),
    ("lt", Op::Lt, Some(2), "1 when a < b, else 0"),
    ("le", Op::Le, Some(2), "1 when a <= b, else 0"),
    ("gt", Op::Gt, Some(2), "1 when a > b, else 0"),
    ("ge", Op::Ge, Some(2), "1 when a >= b, else 0"),
    ("all", Op::All, None, "1 when every argument is not 0, else 0"),
    ("any", Op::Any, None, "1 when some argument is not 0, else 0"),
    ("not", Op::Not, Some(1), "1 when the argument is 0, else 0"),
    ("bit_length", Op::BitLength, Some(1), "the number of bits the value needs (0 for 0)"),
    ("default", Op::Default, Some(2), "a, or b when a is missing"),
    ("present", Op::Present, Some(1), "1 when the value is not missing, else 0"),
    ("sub_sat", Op::SubSat, Some(2), "a - b, or 0 when b is larger"),
];

/// An expression: integers are u64 with wrapping arithmetic; a missing value (a state that has
/// none for this packet, a header that is not there) makes the whole expression missing, except
/// under "present" and "default".
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Int(u64),
    Addr([u8; 4]),
    Source(Source),
    State(usize),
    /// A record's "let", by position: computed once per packet.
    Let(usize),
    /// A record's value field, by position. In "let" and "value": as it was before this packet
    /// (missing when the record is new). In an "end" rule and "expire": as this packet left it.
    Field(usize),
    Op(Op, Vec<Expr>),
    Case(Vec<(Expr, Expr)>, Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum StateKind {
    /// The number of earlier packets with this key (0 for the first), then one more.
    Count,
    /// The nanoseconds since the previous packet with this key (missing for the first), then now.
    Since,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StateKey {
    /// One value for every packet.
    Global,
    /// The 5-tuple with the smaller (address, port) first, so both directions are one key.
    Flow,
    Fields(Vec<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct State {
    pub name: String,
    pub kind: StateKind,
    pub key: StateKey,
    /// Keys the state can hold; a new key that does not fit leaves the value missing.
    pub entries: u32,
    /// Only packets that pass update the state; for the others its value is missing.
    pub when: Option<Expr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Ring {
    pub size: u32,
    pub when: Option<Expr>,
    /// One per field of the definition's value, in order.
    pub values: Vec<Expr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Update {
    /// One per field of the definition's key, in order.
    pub key: Vec<Expr>,
    pub when: Option<Expr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Overflow {
    pub key: Vec<Expr>,
    /// The value field that counts the updates that did not fit.
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Table {
    pub entries: u32,
    pub per_cpu: bool,
    /// What each update adds, one per field of the definition's value.
    pub add: Vec<Expr>,
    pub updates: Vec<Update>,
    pub overflow: Option<Overflow>,
}

/// How a packet changes a record's field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// Starts at 0.
    Add,
    /// Starts at the largest value the field holds, which is read as null.
    Min,
    /// Starts at 0.
    Max,
    /// Set by the record's first packet only (a "carry" field: by the first since the record was made).
    First,
    Last,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordField {
    pub how: How,
    /// Cut to the field's width first; a missing value leaves the field as it is.
    pub value: Expr,
    pub when: Option<Expr>,
    /// Keeps its value when the record is reset.
    pub carry: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Then {
    /// The record goes on.
    Keep,
    /// The record starts again; "carry" fields keep their values.
    Reset,
    /// The record is deleted.
    Remove,
}

/// When a record is sent. The first rule that holds is the only one taken, among those with
/// `before` and again among the others.
#[derive(Debug, Clone, PartialEq)]
pub struct End {
    pub name: String,
    /// Checked on the record as it was before this packet; the packet then starts it again.
    pub before: bool,
    pub when: Expr,
    pub send: bool,
    pub then: Then,
}

/// One record per key, which each packet updates under a lock.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub key: StateKey,
    pub entries: u32,
    pub ring_size: u32,
    pub when: Option<Expr>,
    pub lets: Vec<(String, Expr)>,
    /// One per field the spec lists; the definition's value has these first, in the same order.
    pub fields: Vec<RecordField>,
    pub ends: Vec<End>,
    /// The time.ns from which the record is over; 0 or missing: never.
    pub expire: Option<Expr>,
    /// Whether an expired record is sent; missing: not. None: always.
    pub expire_send: Option<Expr>,
    /// The fields wnc-gw adds, by position in the definition's value.
    pub reason: usize,
    pub drops: usize,
    pub expire_at: Option<usize>,
}

/// `reason` of a record that expired; the "end" rules are numbered from 1.
pub const REASON_EXPIRED: u8 = 0;

#[derive(Debug, Clone, PartialEq)]
pub enum Emit {
    Ring(Ring),
    Table(Table),
    Record(Record),
    Connection(connection::Connection),
}

/// A feature described in JSON: what to read from each packet, what to keep, and what to emit.
/// `definition` is the map it fills, in the same form as a [[features]] definition file.
#[derive(Debug, Clone, PartialEq)]
pub struct Spec {
    pub state: Vec<State>,
    pub emit: Emit,
    pub definition: Definition,
    /// Whether the spec also sees ARP frames (every IPv4 field is 0 for them).
    pub arp: bool,
    /// What the spec left out and the framework filled in, one line each.
    pub filled: Vec<String>,
}

/// A feature spec: a [[features]] definition whose fields also say where their values come
/// from, so wnc-gw builds the eBPF side itself. Fields left out get the defaults described here.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "FeatureSpec")]
struct FileSpec {
    #[serde(rename = "$schema")]
    _schema: Option<String>,
    /// The map's name (up to 15 characters). Default: the feature's name in capitals.
    map: Option<String>,
    /// Send a record for each packet that passes "when" (a BPF ring buffer). Give exactly one of ring, table and record.
    ring: Option<FileRing>,
    /// Add up values per key; wnc-gw reads the table every second. Give exactly one of ring, table and record.
    table: Option<FileTable>,
    /// Keep one record per key, which every packet updates, and send it when an "end" rule holds or it expires. Give exactly one of ring, table and record.
    record: Option<FileRecord>,
    /// One record per connection, sent when it ends, with the fields of Zeek's conn.log. "value" only picks among the conn. fields; without it, conn.log's columns.
    connection: Option<FileConnection>,
    /// The frames the spec sees. Default ["ipv4"].
    frames: Option<Vec<FileFrame>>,
    /// Record only: named values, computed once per packet, that "value" and later lets can use.
    #[serde(default, rename = "let")]
    lets: Vec<FileLet>,
    /// Record only: when to send the record, and what happens to it then.
    #[serde(default)]
    end: Vec<FileEnd>,
    /// Record only: the time.ns from which the record is over: wnc-gw then sends and deletes it.
    #[schemars(with = "Option<ExprDoc>")]
    expire: Option<Json>,
    /// Record only: whether an expired record is sent (0: only deleted), decided at its last packet. Default 1.
    #[schemars(with = "Option<ExprDoc>")]
    expire_send: Option<Json>,
    /// Values kept per key between packets, in order; later states and fields can use them by name.
    #[serde(default)]
    state: Vec<FileState>,
    /// Only packets that pass are emitted (a ring record, or a table update). Default: every packet.
    #[schemars(with = "Option<ExprDoc>")]
    when: Option<Json>,
    /// The table's key fields (table only). Each needs "from", unless "group" adds the rest.
    #[serde(default)]
    key: Vec<FileKeyField>,
    /// Table only: update the table once per entry of "by", under the key fields plus the entry's number and value.
    group: Option<FileGroup>,
    /// A ring's or a connection's fields ("from"), a table's value fields ("add"), or a record's ("add", "min", "max", "first" or "last"). Only a connection can leave it out.
    #[serde(default)]
    value: Vec<FileValueField>,
    /// Table only: a constant key whose value field "count" counts the updates that did not fit.
    overflow: Option<FileOverflow>,
    /// Values computed in user space when records are read, as in a [[features]] definition.
    #[serde(default)]
    #[schemars(with = "Vec<FileDerived>")]
    derived: Vec<Json>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Record")]
struct FileRecord {
    /// "flow" (the 5-tuple, both directions one key), or a list of values. Default: one record for all packets.
    #[schemars(with = "Option<StateKeyDoc>")]
    key: Option<Json>,
    /// Records kept at once (with a key only), 1 to 2^24. Default 65536.
    #[schemars(range(min = 1, max = 16777216))]
    entries: Option<u32>,
    /// The bytes of the ring buffer sent records go through, as a ring's size.
    #[schemars(range(min = 4096, max = 1073741824))]
    ring_size: Option<u32>,
}

/// Whose history letters: they changed in Bro 2.6 and in Zeek 3.0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
pub enum Zeek {
    #[serde(rename = "2.5")]
    V25,
    #[serde(rename = "2.6")]
    V26,
    #[default]
    #[serde(rename = "3.0")]
    V30,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Connection")]
struct FileConnection {
    /// Connections followed at once, 1 to 2^24. Default 262144.
    #[schemars(range(min = 1, max = 16777216))]
    entries: Option<u32>,
    /// The bytes of the ring buffer ended connections go through, as a ring's size.
    #[schemars(range(min = 4096, max = 1073741824))]
    ring_size: Option<u32>,
    /// Which version's history letters. Default "3.0" (Zeek 3.0 and later).
    zeek: Option<Zeek>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(rename = "Frame")]
enum FileFrame {
    Ipv4,
    Arp,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Let")]
struct FileLet {
    #[schemars(with = "Name")]
    name: String,
    #[schemars(with = "ExprDoc")]
    value: Json,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "End")]
struct FileEnd {
    /// Shown in the derived field reason_name.
    #[schemars(with = "Label")]
    name: String,
    /// Check the record as it was before this packet, which then starts it again ("then" is "reset"). Default false.
    #[serde(default)]
    before: bool,
    #[schemars(with = "ExprDoc")]
    when: Json,
    /// Whether the record is sent. Default true.
    send: Option<bool>,
    then: Then,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Ring")]
struct FileRing {
    /// Bytes; a power of two, at least 4096 (at least the kernel's page size), at most 2^30. Default 4194304 (4 MiB).
    #[schemars(range(min = 4096, max = 1073741824))]
    size: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Table")]
struct FileTable {
    /// Keys the table holds, 1 to 2^24. Default 65536.
    #[schemars(range(min = 1, max = 16777216))]
    entries: Option<u32>,
    /// One copy per CPU, added up when read (no atomic operations on the packet path). Default true.
    per_cpu: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "State")]
struct FileState {
    #[schemars(with = "Name")]
    name: String,
    kind: StateKind,
    /// "flow" (the 5-tuple, both directions one key), or a list of values. Default: one value for all packets.
    #[schemars(with = "Option<StateKeyDoc>")]
    key: Option<Json>,
    /// Keys the state holds (states with a key only), 1 to 2^24. Default 65536.
    #[schemars(range(min = 1, max = 16777216))]
    entries: Option<u32>,
    /// Only packets that pass update the state; for the others its value is missing.
    #[schemars(with = "Option<ExprDoc>")]
    when: Option<Json>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "KeyField")]
struct FileKeyField {
    #[schemars(with = "Name")]
    name: String,
    /// Default: the type of a packet field named in "from".
    #[serde(rename = "type")]
    scalar: Option<Scalar>,
    len: Option<u32>,
    endian: Option<Endian>,
    /// Where the value comes from.
    #[schemars(with = "Option<ExprDoc>")]
    from: Option<Json>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "ValueField")]
struct FileValueField {
    #[schemars(with = "Name")]
    name: String,
    /// Default: the type of a packet field named in "from"; u64 for "add".
    #[serde(rename = "type")]
    scalar: Option<Scalar>,
    len: Option<u32>,
    endian: Option<Endian>,
    /// How per-CPU copies combine (table). Default sum.
    merge: Option<Merge>,
    /// Ring: where the value comes from.
    #[schemars(with = "Option<ExprDoc>")]
    from: Option<Json>,
    /// Table and record: what each update adds.
    #[schemars(with = "Option<ExprDoc>")]
    add: Option<Json>,
    /// Record: the smallest value so far (null when there was none). The largest value of the field's
    /// type also reads as null, so give a type larger than the value.
    #[schemars(with = "Option<ExprDoc>")]
    min: Option<Json>,
    /// Record: the largest value so far.
    #[schemars(with = "Option<ExprDoc>")]
    max: Option<Json>,
    /// Record: the value of the record's first packet.
    #[schemars(with = "Option<ExprDoc>")]
    first: Option<Json>,
    /// Record: the value of the latest packet.
    #[schemars(with = "Option<ExprDoc>")]
    last: Option<Json>,
    /// Record: only packets that pass update this field.
    #[schemars(with = "Option<ExprDoc>")]
    when: Option<Json>,
    /// Record: keep the value when the record is reset. Default false.
    carry: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Group")]
struct FileGroup {
    /// The key field that holds the entry's number (u8, 0 for the first entry of "by").
    #[schemars(with = "Name")]
    name: String,
    /// The key field that holds the entry's value.
    #[schemars(with = "Name")]
    value: String,
    /// The value field's type. Default u32 (an address keeps the packet's byte order).
    #[serde(rename = "type")]
    scalar: Option<Scalar>,
    by: Vec<FileGroupEntry>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "GroupEntry")]
struct FileGroupEntry {
    /// Shown in the derived field <group name>_name.
    #[schemars(with = "Label")]
    name: String,
    #[schemars(with = "ExprDoc")]
    from: Json,
    /// Only packets that pass update this entry.
    #[schemars(with = "Option<ExprDoc>")]
    when: Option<Json>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Overflow")]
struct FileOverflow {
    /// A constant for every key field.
    key: Map<String, Json>,
    /// The value field that counts the updates that did not fit.
    #[schemars(with = "Name")]
    count: String,
}

struct ExprDoc;

impl JsonSchema for ExprDoc {
    fn schema_name() -> Cow<'static, str> {
        "Expr".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let sources: Vec<Json> = SOURCES.iter().map(|s| json!({"const": s.name, "description": s.about})).collect();
        let ops: Vec<Json> = OPS
            .iter()
            .map(|(name, _, arity, about)| {
                let args = match arity {
                    Some(n) => json!({"type": "array", "items": {"$ref": "#/$defs/Expr"}, "minItems": n, "maxItems": n}),
                    None => json!({"type": "array", "items": {"$ref": "#/$defs/Expr"}, "minItems": 2}),
                };
                json!({"type": "object", "description": about, "properties": {"op": {"const": name}, "args": args},
                       "required": ["op", "args"], "additionalProperties": false})
            })
            .collect();
        json_schema!({
            "description": "A packet field, the name of a state, a let or a record's field, an IPv4 address, an integer, an operation or a case.",
            "anyOf": [
                {"oneOf": sources},
                {"type": "string", "pattern": NAME_PATTERN, "description": "the name of a state, a let or a record's field"},
                {"type": "string", "pattern": IPV4_PATTERN, "description": "an IPv4 address"},
                {"type": "integer", "minimum": 0},
                {"oneOf": ops},
                {"type": "object", "description": "the value of the first condition that is not 0, else \"else\"",
                 "properties": {"case": {"type": "array", "minItems": 1,
                    "items": {"type": "array", "items": {"$ref": "#/$defs/Expr"}, "minItems": 2, "maxItems": 2}},
                    "else": {"$ref": "#/$defs/Expr"}},
                 "required": ["case", "else"], "additionalProperties": false}
            ]
        })
    }
}

struct StateKeyDoc;

impl JsonSchema for StateKeyDoc {
    fn schema_name() -> Cow<'static, str> {
        "StateKey".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let expr = generator.subschema_for::<ExprDoc>();
        json_schema!({"anyOf": [{"const": "flow"}, {"type": "array", "minItems": 1, "items": expr}]})
    }
}

impl Spec {
    /// `name` is the feature's name: the map is named after it when the spec does not say.
    pub fn parse(text: &str, name: &str) -> Result<Self, SpecError> {
        let file: FileSpec = serde_json::from_str(text)?;
        let mut filled = Vec::new();
        let ring = match (&file.ring, &file.table, &file.record, &file.connection) {
            (Some(_), None, None, None) => true,
            (None, Some(_), None, None) | (None, None, Some(_), None) | (None, None, None, Some(_)) => false,
            _ => return Err(SpecError::Mode),
        };
        if file.record.is_none() {
            record::refuse_record_only(&file)?;
        }
        let arp = file.frames.as_ref().is_some_and(|f| f.contains(&FileFrame::Arp));
        if file.frames.as_ref().is_some_and(|f| !f.contains(&FileFrame::Ipv4)) {
            return Err(invalid("frames", "ipv4 is always in the list"));
        }
        let map = match &file.map {
            Some(m) => m.clone(),
            None => {
                let m: String = name.to_uppercase().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(MAX_MAP_NAME).collect();
                filled.push(format!("map {m} (default)"));
                m
            }
        };
        if map.is_empty() || map.len() > MAX_MAP_NAME {
            return Err(invalid("map", "the map's name has 1 to 15 characters"));
        }
        if file.connection.is_some() {
            let (c, definition) = connection::parse(&file, &map, &mut filled)?;
            return Ok(Self { state: Vec::new(), emit: Emit::Connection(c), definition, arp: false, filled });
        }
        let shape = match (ring, &file.record) {
            (true, _) => Shape::ring(&file, &mut filled)?,
            (false, None) => Shape::table(&file, &mut filled)?,
            (false, Some(_)) => Shape::Record(record::RecordShape::new(&file, &mut filled)?),
        };
        let mut definition = Definition::parse(&shape.definition(&map, &file.derived).to_string())?;

        let mut scope = Scope { states: Vec::new(), lets: Vec::new(), fields: Vec::new(), ring };
        let mut state = Vec::new();
        for s in &file.state {
            if !definition::valid_name(&s.name) {
                return Err(invalid(&s.name, "names are lowercase letters, digits and _ and start with a letter"));
            }
            if scope.states.iter().any(|n| n == &s.name) {
                return Err(SpecError::Duplicate(s.name.clone()));
            }
            let at = format!("state {}", s.name);
            let key = match &s.key {
                None => StateKey::Global,
                Some(Json::String(k)) if k == "flow" => StateKey::Flow,
                Some(Json::Array(fields)) if !fields.is_empty() => {
                    StateKey::Fields(fields.iter().map(|f| scope.expr(f, &at)).collect::<Result<_, _>>()?)
                }
                Some(_) => return Err(invalid(&at, "key is \"flow\" or a list of values")),
            };
            let entries = match (&key, s.entries) {
                (StateKey::Global, None) => 1,
                (StateKey::Global, Some(_)) => return Err(invalid(&at, "a state without a key has no entries")),
                (_, Some(n)) if n == 0 || n > MAX_ENTRIES => return Err(invalid(&at, "entries is 1 to 16777216 (2^24)")),
                (_, Some(n)) => n,
                (_, None) => {
                    filled.push(format!("state {}: entries {DEFAULT_ENTRIES} (default)", s.name));
                    DEFAULT_ENTRIES
                }
            };
            let when = s.when.as_ref().map(|w| scope.condition(w, &at)).transpose()?;
            if let Some(w) = &when {
                whole_only(w, &at)?;
            }
            if let StateKey::Fields(fields) = &key {
                fields.iter().try_for_each(|f| whole_only(f, &at))?;
            }
            scope.states.push(s.name.clone());
            state.push(State { name: s.name.clone(), kind: s.kind, key, entries, when });
        }
        let when = file.when.as_ref().map(|w| scope.condition(w, "when")).transpose()?;
        if let Some(w) = &when {
            whole_only(w, "when")?;
        }
        let emit = match shape {
            Shape::Ring { size, values, .. } => {
                let values: Vec<Expr> = values
                    .iter()
                    .zip(&definition.value.fields)
                    .map(|((name, from), field)| scope.typed(from, field, &format!("value {name}")))
                    .collect::<Result<_, _>>()?;
                for (e, f) in values.iter().zip(&definition.value.fields) {
                    if !matches!(e, Expr::Source(_)) {
                        whole_only(e, &format!("value {}", f.name))?;
                    }
                }
                if values.iter().filter(|e| **e == Expr::Source(Source::RingSeq)).count() > 1 {
                    return Err(invalid("ring", "ring.seq is in at most one field"));
                }
                Emit::Ring(Ring { size, when, values })
            }
            Shape::Table(t) => Emit::Table(scope.table(t, when, &file, &definition)?),
            Shape::Record(r) => Emit::Record(r.finish(scope, when, &file, &mut definition)?),
        };
        Ok(Self { state, emit, definition, arp, filled })
    }

    pub fn ring(&self) -> Option<&Ring> {
        match &self.emit {
            Emit::Ring(ring) => Some(ring),
            Emit::Table(_) | Emit::Record(_) | Emit::Connection(_) => None,
        }
    }

    pub fn table(&self) -> Option<&Table> {
        match &self.emit {
            Emit::Table(table) => Some(table),
            Emit::Ring(_) | Emit::Record(_) | Emit::Connection(_) => None,
        }
    }

    pub fn record(&self) -> Option<&Record> {
        match &self.emit {
            Emit::Record(record) => Some(record),
            Emit::Ring(_) | Emit::Table(_) | Emit::Connection(_) => None,
        }
    }

    #[cfg(test)]
    fn schema() -> serde_json::Value {
        schemars::schema_for!(FileSpec).to_value()
    }
}

/// A field as it goes into the definition, with its default type filled in.
struct DefField {
    name: String,
    scalar: Scalar,
    len: Option<u32>,
    endian: Option<Endian>,
    merge: Option<Merge>,
}

impl DefField {
    fn json(&self) -> Json {
        let mut f = Map::new();
        f.insert("name".into(), json!(self.name));
        f.insert("type".into(), serde_json::to_value(self.scalar).expect("a scalar serializes"));
        if let Some(len) = self.len {
            f.insert("len".into(), json!(len));
        }
        if let Some(e) = self.endian {
            f.insert("endian".into(), serde_json::to_value(e).expect("an endian serializes"));
        }
        if let Some(m) = self.merge {
            f.insert("merge".into(), serde_json::to_value(m).expect("a merge serializes"));
        }
        Json::Object(f)
    }
}

struct TableShape {
    entries: u32,
    per_cpu: bool,
    key: Vec<DefField>,
    /// The key fields that have "from", by position.
    key_from: Vec<Option<Json>>,
    value: Vec<DefField>,
    group: Option<(String, String, Vec<String>)>,
}

enum Shape {
    Ring { size: u32, fields: Vec<DefField>, values: Vec<(String, Json)> },
    Table(TableShape),
    Record(record::RecordShape),
}

/// The type a field gets: its own, else the packet field's in "from", else `fallback`.
fn field_type(at: &str, scalar: Option<Scalar>, len: Option<u32>, from: Option<&Json>, fallback: Option<Scalar>, filled: &mut Vec<String>) -> Result<(Scalar, Option<u32>), SpecError> {
    if let Some(s) = scalar {
        return Ok((s, len));
    }
    if let Some(Json::String(name)) = from {
        unknown_field(at, name)?;
        if let Some(source) = Source::by_name(name) {
            let info = source.info();
            let len = len.or(info.len);
            filled.push(format!("{at}: type {} (from {name})", type_name(info.scalar, len)));
            return Ok((info.scalar, len));
        }
    }
    match fallback {
        Some(s) => {
            filled.push(format!("{at}: type {} (default)", type_name(s, len)));
            Ok((s, len))
        }
        None => Err(invalid(at, "needs \"type\": only a packet field in \"from\" gives one")),
    }
}

/// bytes.ip, bytes.l4, ring.drops and ring.seq are only a ring field's whole value (the eBPF side
/// writes them straight into the record).
fn whole_only(e: &Expr, at: &str) -> Result<(), SpecError> {
    let bad = |s: &Source| matches!(s, Source::BytesIp | Source::BytesL4 | Source::RingDrops | Source::RingSeq);
    match e {
        Expr::Source(s) if bad(s) => Err(invalid(at, &format!("{} is only a ring field's whole value", s.info().name))),
        Expr::Op(_, args) => args.iter().try_for_each(|a| whole_only(a, at)),
        Expr::Case(arms, other) => {
            arms.iter().try_for_each(|(c, v)| whole_only(c, at).and_then(|()| whole_only(v, at)))?;
            whole_only(other, at)
        }
        _ => Ok(()),
    }
}

/// A dotted name that is no packet field (state names have no dot).
fn unknown_field(at: &str, name: &str) -> Result<(), SpecError> {
    if name.contains('.') && Source::by_name(name).is_none() && name.parse::<Ipv4Addr>().is_err() {
        return Err(invalid(at, &format!("unknown packet field {name:?} (wnc-gw features sources lists them)")));
    }
    Ok(())
}

fn type_name(scalar: Scalar, len: Option<u32>) -> String {
    let s = serde_json::to_value(scalar).expect("a scalar serializes").as_str().expect("a string").to_string();
    match len {
        Some(n) => format!("{s}[{n}]"),
        None => s,
    }
}

impl Shape {
    fn ring(file: &FileSpec, filled: &mut Vec<String>) -> Result<Self, SpecError> {
        if !file.key.is_empty() || file.group.is_some() || file.overflow.is_some() {
            return Err(invalid("ring", "a ring has no key, group or overflow"));
        }
        let size = match file.ring.as_ref().and_then(|r| r.size) {
            Some(s) if s.is_power_of_two() && (4096..=MAX_RING_SIZE).contains(&s) => s,
            Some(_) => return Err(invalid("ring", "size is a power of two from 4096 to 1073741824 (2^30)")),
            None => {
                filled.push(format!("ring size {DEFAULT_RING_SIZE} (default)"));
                DEFAULT_RING_SIZE
            }
        };
        let mut fields = Vec::new();
        let mut values = Vec::new();
        for v in &file.value {
            let at = format!("value {}", v.name);
            if v.add.is_some() || v.merge.is_some() {
                return Err(invalid(&at, "a ring's fields take \"from\", not \"add\" or \"merge\""));
            }
            let from = v.from.as_ref().ok_or_else(|| invalid(&at, "needs \"from\""))?;
            let (scalar, len) = field_type(&at, v.scalar, v.len, Some(from), None, filled)?;
            fields.push(DefField { name: v.name.clone(), scalar, len, endian: v.endian, merge: None });
            values.push((v.name.clone(), from.clone()));
        }
        if !values.iter().any(|(_, from)| from == &json!("ring.drops")) {
            let name = if fields.iter().any(|f| f.name == "drops") { "ring_drops" } else { "drops" };
            fields.push(DefField { name: name.into(), scalar: Scalar::U64, len: None, endian: None, merge: None });
            values.push((name.into(), json!("ring.drops")));
            filled.push(format!("value {name}: u64 from ring.drops (added: records the ring could not take)"));
        }
        Ok(Self::Ring { size, fields, values })
    }

    fn table(file: &FileSpec, filled: &mut Vec<String>) -> Result<Self, SpecError> {
        let t = file.table.as_ref().expect("a table");
        let entries = match t.entries {
            Some(n) if n == 0 || n > MAX_ENTRIES => return Err(invalid("table", "entries is 1 to 16777216 (2^24)")),
            Some(n) => n,
            None => {
                filled.push(format!("table entries {DEFAULT_ENTRIES} (default)"));
                DEFAULT_ENTRIES
            }
        };
        let per_cpu = t.per_cpu.unwrap_or_else(|| {
            filled.push("table per_cpu true (default)".into());
            true
        });
        if file.key.is_empty() && file.group.is_none() {
            return Err(invalid("table", "a table needs key fields or a group"));
        }
        let mut key = Vec::new();
        let mut key_from = Vec::new();
        for k in &file.key {
            let at = format!("key {}", k.name);
            if k.from.is_none() {
                return Err(invalid(&at, "needs \"from\""));
            }
            let (scalar, len) = field_type(&at, k.scalar, k.len, k.from.as_ref(), None, filled)?;
            key.push(DefField { name: k.name.clone(), scalar, len, endian: k.endian, merge: None });
            key_from.push(k.from.clone());
        }
        let group = match &file.group {
            None => None,
            Some(g) => {
                if g.by.is_empty() || g.by.len() > 256 {
                    return Err(invalid("group", "by has 1 to 256 entries"));
                }
                let scalar = g.scalar.unwrap_or_else(|| {
                    filled.push(format!("key {}: type u32 (default)", g.value));
                    Scalar::U32
                });
                filled.push(format!("key {}: type u8 (group: the entry's number, 0 for {:?})", g.name, g.by[0].name));
                key.push(DefField { name: g.name.clone(), scalar: GROUP_TYPE, len: None, endian: None, merge: None });
                key.push(DefField { name: g.value.clone(), scalar, len: None, endian: None, merge: None });
                filled.push(format!("derived {}_name: the entry's name (group)", g.name));
                Some((g.name.clone(), g.value.clone(), g.by.iter().map(|e| e.name.clone()).collect()))
            }
        };
        let mut value = Vec::new();
        for v in &file.value {
            let at = format!("value {}", v.name);
            if v.from.is_some() {
                return Err(invalid(&at, "a table's fields take \"add\", not \"from\""));
            }
            if v.add.is_none() {
                return Err(invalid(&at, "needs \"add\""));
            }
            let (scalar, len) = field_type(&at, v.scalar, v.len, None, Some(Scalar::U64), filled)?;
            if !matches!(scalar, Scalar::U32 | Scalar::U64 | Scalar::I32 | Scalar::I64) || len.is_some() || v.endian == Some(Endian::Big) {
                return Err(invalid(&at, "a table's value is a little-endian 32- or 64-bit integer (eBPF adds to it atomically)"));
            }
            let merge = match (v.merge, per_cpu) {
                (Some(m), _) => Some(m),
                (None, true) => {
                    filled.push(format!("{at}: merge sum (default)"));
                    Some(Merge::Sum)
                }
                (None, false) => None,
            };
            value.push(DefField { name: v.name.clone(), scalar, len, endian: v.endian, merge });
        }
        Ok(Self::Table(TableShape { entries, per_cpu, key, key_from, value, group }))
    }

    fn definition(&self, map: &str, derived: &[Json]) -> Json {
        let mut def = Map::new();
        def.insert("map".into(), json!(map));
        let mut derived = derived.to_vec();
        match self {
            Self::Ring { fields, .. } => {
                def.insert("value".into(), Json::Array(fields.iter().map(DefField::json).collect()));
            }
            Self::Table(t) => {
                def.insert("key".into(), Json::Array(t.key.iter().map(DefField::json).collect()));
                def.insert("value".into(), Json::Array(t.value.iter().map(DefField::json).collect()));
                if let Some((name, _, entries)) = &t.group {
                    let values: Map<String, Json> = entries.iter().enumerate().map(|(i, e)| (i.to_string(), json!(e))).collect();
                    derived.push(json!({"name": format!("{name}_name"), "op": "enum", "of": name, "values": values, "other": "other"}));
                }
            }
            Self::Record(r) => r.definition(&mut def, &mut derived),
        }
        if !derived.is_empty() {
            def.insert("derived".into(), Json::Array(derived));
        }
        Json::Object(def)
    }
}

fn invalid(at: &str, message: &str) -> SpecError {
    SpecError::Invalid { at: at.to_string(), message: message.to_string() }
}

/// Whether a field holds a value of this kind: integers, an IPv4 address, or bytes (u8 arrays). A
/// 32-bit integer field also takes an address, which keeps the packet's byte order (so no "endian").
fn accepts(field: &Field, ty: Ty) -> bool {
    match (field.kind(), ty) {
        (Kind::Int, Ty::Int) => true,
        (Kind::Address, Ty::Addr) => field.scalar == Scalar::Ipv4,
        (Kind::Int, Ty::Addr) => (field.scalar == Scalar::U32 || field.scalar == Scalar::I32) && field.endian != Endian::Big,
        (Kind::List(_), Ty::Bytes) => field.scalar == Scalar::U8,
        _ => false,
    }
}

fn all(a: Option<Expr>, b: Option<Expr>) -> Option<Expr> {
    match (a, b) {
        (Some(a), Some(b)) => Some(Expr::Op(Op::All, vec![a, b])),
        (a, b) => a.or(b),
    }
}

struct Scope {
    states: Vec<String>,
    lets: Vec<String>,
    /// The record's fields and their types, once they can be used.
    fields: Vec<(String, Ty)>,
    ring: bool,
}

impl Scope {
    fn table(&self, t: TableShape, when: Option<Expr>, file: &FileSpec, definition: &Definition) -> Result<Table, SpecError> {
        let key_fields = &definition.key.as_ref().expect("a table has a key").fields;
        let add: Vec<Expr> = file
            .value
            .iter()
            .zip(&definition.value.fields)
            .map(|(v, field)| {
                let at = format!("value {}", v.name);
                let e = self.expr(v.add.as_ref().expect("checked"), &at)?;
                if field.kind() != Kind::Int || self.ty(&e, &at)? != Ty::Int {
                    return Err(invalid(&at, "add takes an integer and goes into an integer field"));
                }
                Ok(e)
            })
            .collect::<Result<_, _>>()?;
        let shared: Vec<Expr> = t
            .key_from
            .iter()
            .zip(key_fields)
            .map(|(from, field)| self.typed(from.as_ref().expect("checked"), field, &format!("key {}", field.name)))
            .collect::<Result<_, _>>()?;
        let updates = match &file.group {
            None => vec![Update { key: shared, when }],
            Some(g) => {
                let value_field = &key_fields[shared.len() + 1];
                g.by
                    .iter()
                    .enumerate()
                    .map(|(i, e)| {
                        let at = format!("group {}", e.name);
                        let v = self.typed(&e.from, value_field, &at)?;
                        let mut key = shared.clone();
                        key.extend([Expr::Int(i as u64), v]);
                        let own = e.when.as_ref().map(|w| self.condition(w, &at)).transpose()?;
                        Ok(Update { key, when: all(when.clone(), own) })
                    })
                    .collect::<Result<_, SpecError>>()?
            }
        };
        let overflow = file
            .overflow
            .as_ref()
            .map(|o| {
                let at = "overflow";
                if let Some(extra) = o.key.keys().find(|k| !key_fields.iter().any(|f| &f.name == *k)) {
                    return Err(SpecError::Unknown { at: at.into(), name: extra.clone() });
                }
                let key = key_fields
                    .iter()
                    .map(|f| match o.key.get(&f.name) {
                        Some(v) => self.typed(v, f, &format!("{at} {}", f.name)),
                        None => Err(invalid(at, &format!("no value for key field {:?}", f.name))),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if key.iter().any(|e| !matches!(e, Expr::Int(_) | Expr::Addr(_))) {
                    return Err(invalid(at, "the key is constants"));
                }
                for (f, e) in key_fields.iter().zip(&key) {
                    if let Expr::Int(v) = e {
                        if f.size() < 8 && *v >> (8 * f.size()) != 0 {
                            return Err(invalid(&format!("{at} {}", f.name), &format!("{v} does not fit in the field ({} bytes)", f.size())));
                        }
                    }
                }
                let count = definition
                    .value
                    .fields
                    .iter()
                    .position(|f| f.name == o.count)
                    .ok_or_else(|| SpecError::Unknown { at: at.into(), name: o.count.clone() })?;
                Ok(Overflow { key, count })
            })
            .transpose()?;
        for u in &updates {
            u.key.iter().chain(u.when.iter()).try_for_each(|e| whole_only(e, "table"))?;
        }
        add.iter().try_for_each(|e| whole_only(e, "table"))?;
        Ok(Table { entries: t.entries, per_cpu: t.per_cpu, add, updates, overflow })
    }

    fn typed(&self, value: &Json, field: &Field, at: &str) -> Result<Expr, SpecError> {
        let e = self.expr(value, at)?;
        let ty = self.ty(&e, at)?;
        if !accepts(field, ty) {
            let why = match (ty, field.scalar) {
                (Ty::Addr, Scalar::Ipv6) => "ip.src, ip.dst and address constants are IPv4; this field is ipv6".to_string(),
                (Ty::Addr, Scalar::U32 | Scalar::I32) => "an address keeps the packet's byte order: leave out \"endian\"".to_string(),
                _ => format!("this field cannot hold a value of kind {ty:?}"),
            };
            return Err(invalid(at, &why));
        }
        Ok(e)
    }

    fn condition(&self, value: &Json, at: &str) -> Result<Expr, SpecError> {
        let e = self.expr(value, at)?;
        if self.ty(&e, at)? != Ty::Int {
            return Err(invalid(at, "a condition is an integer (0 is false)"));
        }
        Ok(e)
    }

    fn expr(&self, value: &Json, at: &str) -> Result<Expr, SpecError> {
        match value {
            Json::Number(n) => n.as_u64().map(Expr::Int).ok_or_else(|| invalid(at, "numbers are integers from 0 to 2^64 - 1")),
            Json::String(name) => {
                if let Ok(addr) = name.parse::<Ipv4Addr>() {
                    return Ok(Expr::Addr(addr.octets()));
                }
                if let Some(s) = Source::by_name(name) {
                    if s.ring_only() && !self.ring {
                        return Err(invalid(at, &format!("{name} is only in a ring")));
                    }
                    return Ok(Expr::Source(s));
                }
                unknown_field(at, name)?;
                let states = self.states.iter().position(|n| n == name).map(Expr::State);
                let lets = || self.lets.iter().position(|n| n == name).map(Expr::Let);
                let fields = || self.fields.iter().position(|(n, _)| n == name).map(Expr::Field);
                match states.or_else(lets).or_else(fields) {
                    Some(e) => Ok(e),
                    None => Err(SpecError::Unknown { at: at.to_string(), name: name.clone() }),
                }
            }
            Json::Object(o) if o.contains_key("case") => {
                if o.keys().any(|k| k != "case" && k != "else") {
                    return Err(invalid(at, "a case has only \"case\" and \"else\""));
                }
                let arms = o["case"].as_array().filter(|a| !a.is_empty()).ok_or_else(|| invalid(at, "case is a list of [condition, value]"))?;
                let arms = arms
                    .iter()
                    .map(|arm| match arm.as_array().map(Vec::as_slice) {
                        Some([c, v]) => Ok((self.condition(c, at)?, self.expr(v, at)?)),
                        _ => Err(invalid(at, "each case is [condition, value]")),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let other = o.get("else").ok_or_else(|| invalid(at, "a case needs \"else\""))?;
                Ok(Expr::Case(arms, Box::new(self.expr(other, at)?)))
            }
            Json::Object(o) => {
                if o.keys().any(|k| k != "op" && k != "args") {
                    return Err(invalid(at, "an operation has only \"op\" and \"args\""));
                }
                let name = o.get("op").and_then(Json::as_str).ok_or_else(|| invalid(at, "an operation needs \"op\""))?;
                let (_, op, arity, _) = OPS
                    .iter()
                    .find(|(n, ..)| *n == name)
                    .ok_or_else(|| SpecError::Unknown { at: at.to_string(), name: name.to_string() })?;
                let args = o.get("args").and_then(Json::as_array).ok_or_else(|| invalid(at, "an operation needs \"args\""))?;
                let fits = match arity {
                    Some(n) => args.len() == *n,
                    None => args.len() >= 2,
                };
                if !fits {
                    let wanted = arity.map_or("two or more arguments".to_string(), |n| format!("{n} argument(s)"));
                    return Err(invalid(at, &format!("{name} takes {wanted}")));
                }
                Ok(Expr::Op(*op, args.iter().map(|a| self.expr(a, at)).collect::<Result<_, _>>()?))
            }
            _ => Err(invalid(at, "a value is a number, a name or an object")),
        }
    }

    fn ty(&self, e: &Expr, at: &str) -> Result<Ty, SpecError> {
        let int = |e: &Expr| -> Result<(), SpecError> {
            match self.ty(e, at)? {
                Ty::Int => Ok(()),
                other => Err(invalid(at, &format!("this operation takes integers, not {other:?}"))),
            }
        };
        Ok(match e {
            Expr::Int(_) => Ty::Int,
            Expr::Addr(_) => Ty::Addr,
            Expr::Source(s) => s.ty(),
            Expr::State(_) | Expr::Let(_) => Ty::Int,
            Expr::Field(i) => self.fields[*i].1,
            Expr::Op(Op::Present, args) => {
                self.ty(&args[0], at)?;
                Ty::Int
            }
            Expr::Op(Op::Default | Op::Eq | Op::Ne, args) => {
                let (a, b) = (self.ty(&args[0], at)?, self.ty(&args[1], at)?);
                if a != b {
                    return Err(invalid(at, &format!("{a:?} and {b:?} do not compare")));
                }
                if matches!(e, Expr::Op(Op::Default, _)) { a } else { Ty::Int }
            }
            Expr::Op(_, args) => {
                args.iter().try_for_each(int)?;
                Ty::Int
            }
            Expr::Case(arms, other) => {
                let ty = self.ty(other, at)?;
                for (_, v) in arms {
                    if self.ty(v, at)? != ty {
                        return Err(invalid(at, "every case gives the same kind of value"));
                    }
                }
                ty
            }
        })
    }
}

#[cfg(test)]
mod tests;

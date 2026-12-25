//! The "connection" mode of a feature spec: one record per connection, with the fields of Zeek's
//! conn.log. The core's connection program (gw-ebpf's `conn`) makes them; a spec only picks fields.

use std::collections::BTreeMap;
use std::mem::{offset_of, size_of};

use gw_common::conn::Conn;
use serde_json::{Map, Value as Json, json};

use super::{DEFAULT_RING_SIZE, FileSpec, MAX_ENTRIES, MAX_RING_SIZE, SpecError, Zeek, invalid};
use crate::features::definition::Definition;

/// More than a record spec's default: a scan opens a connection per port.
pub const DEFAULT_CONNECTIONS: u32 = 262_144;

/// The names the framework gives fields a spec does not show.
const HIDDEN: &str = "conn__";

#[derive(Debug, Clone, PartialEq)]
pub struct Connection {
    pub entries: u32,
    pub ring_size: u32,
    pub zeek: Zeek,
}

macro_rules! raw {
    ($($field:ident: $ty:literal),* $(,)?) => {
        /// The record's fields as the program lays them out; the history letters are one field.
        const RAW: &[(&str, &str, usize)] = &[$((stringify!($field), $ty, offset_of!(Conn, $field))),*];
    };
}

raw! {
    first_ns: "u64", last_ns: "u64", drops: "u64", close_at: "u64", attempt_at: "u64", expire_at: "u64", reset_at: "u64",
    deadline_ns: "u64", hist_lo: "history", o_pkts: "u64", o_ip_bytes: "u64", o_payload: "u64", o_size: "u64", o_start_seq: "u64",
    o_hist_last_syn: "u64", o_hist_last_fin: "u64", o_hist_last_rst: "u64", o_last_seq: "u32", o_ack_seq: "u32", o_seq_wraps: "u32",
    o_ack_wraps: "u32", o_fin_cnt: "u32", o_rxmt_cnt: "u32", o_rxmt_thresh: "u32", o_zw_cnt: "u32", o_zw_thresh: "u32", o_state: "u8",
    o_prev_state: "u8", o_did_close: "u8", o_active: "u8", r_pkts: "u64", r_ip_bytes: "u64", r_payload: "u64", r_size: "u64",
    r_start_seq: "u64", r_hist_last_syn: "u64", r_hist_last_fin: "u64", r_hist_last_rst: "u64", r_last_seq: "u32", r_ack_seq: "u32",
    r_seq_wraps: "u32", r_ack_wraps: "u32", r_fin_cnt: "u32", r_rxmt_cnt: "u32", r_rxmt_thresh: "u32", r_zw_cnt: "u32",
    r_zw_thresh: "u32", r_state: "u8", r_prev_state: "u8", r_did_close: "u8", r_active: "u8", orig_h: "ipv4", resp_h: "ipv4",
    orig_p: "u16", resp_p: "u16", hist_len: "u32", hist_seen: "u32", proto: "u8", conn_state: "u8", reason: "u8", cause: "u8",
    re_state: "u8", tcp_active: "u8", inact_on: "u8", flags: "u8",
}

/// Where a connection field comes from.
enum From {
    Raw(&'static str),
    Seconds,
    Names(&'static str, &'static [(u32, &'static str)]),
}

const PROTOCOLS: &[(u32, &str)] = &[(1, "icmp"), (6, "tcp"), (17, "udp")];
const CONN_STATES: &[(u32, &str)] = &[
    (1, "S0"), (2, "S1"), (3, "SF"), (4, "REJ"), (5, "S2"), (6, "S3"), (7, "RSTO"), (8, "RSTR"), (9, "RSTOS0"), (10, "RSTRH"),
    (11, "SH"), (12, "SHR"), (13, "OTH"),
];
const CAUSES: &[(u32, &str)] = &[
    (0, "timer"), (1, "inactivity"), (2, "attempt"), (3, "close"), (4, "reset"), (5, "half_close"), (6, "reuse"), (7, "dns"),
];

/// A connection field's name, its source and what it is.
pub struct ConnSource {
    pub name: &'static str,
    from: From,
    pub about: &'static str,
}

const fn conn(name: &'static str, from: From, about: &'static str) -> ConnSource {
    ConnSource { name, from, about }
}

pub const CONN_SOURCES: &[ConnSource] = &[
    conn("conn.first_ns", From::Raw("first_ns"), "the first packet's time.ns (conn.log's ts)"),
    conn("conn.last_ns", From::Raw("last_ns"), "the last packet's time.ns"),
    conn("conn.duration", From::Seconds, "seconds from the first packet to the last"),
    conn("conn.orig_h", From::Raw("orig_h"), "the originator's address"),
    conn("conn.orig_p", From::Raw("orig_p"), "the originator's port (ICMP: the type)"),
    conn("conn.resp_h", From::Raw("resp_h"), "the responder's address"),
    conn("conn.resp_p", From::Raw("resp_p"), "the responder's port (ICMP: the reply's type, or the code)"),
    conn("conn.proto", From::Raw("proto"), "the IPv4 protocol number"),
    conn("conn.proto_name", From::Names("proto", PROTOCOLS), "icmp, tcp or udp"),
    conn("conn.state", From::Raw("conn_state"), "conn_state as a number: 1 S0, 2 S1, 3 SF, 4 REJ, 5 S2, 6 S3, 7 RSTO, 8 RSTR, 9 RSTOS0, 10 RSTRH, 11 SH, 12 SHR, 13 OTH"),
    conn("conn.state_name", From::Names("conn_state", CONN_STATES), "conn_state as Zeek writes it"),
    conn("conn.history", From::Raw("hist_lo"), "the history letters, at most 16"),
    conn("conn.orig_pkts", From::Raw("o_pkts"), "packets the originator sent"),
    conn("conn.orig_ip_bytes", From::Raw("o_ip_bytes"), "their IPv4 total lengths together"),
    conn("conn.orig_bytes", From::Raw("o_size"), "payload bytes the originator sent (TCP: from the sequence numbers, as Zeek does)"),
    conn("conn.orig_payload", From::Raw("o_payload"), "payload bytes added up packet by packet (counts retransmissions again)"),
    conn("conn.resp_pkts", From::Raw("r_pkts"), "packets the responder sent"),
    conn("conn.resp_ip_bytes", From::Raw("r_ip_bytes"), "their IPv4 total lengths together"),
    conn("conn.resp_bytes", From::Raw("r_size"), "payload bytes the responder sent"),
    conn("conn.resp_payload", From::Raw("r_payload"), "payload bytes added up packet by packet"),
    conn("conn.cause", From::Raw("cause"), "why it ended, as a number (see conn.cause_name)"),
    conn("conn.cause_name", From::Names("cause", CAUSES), "timer (wnc-gw found it past its time), or when the next packet came: inactivity, attempt, close, reset, half_close, reuse, dns"),
    conn("conn.drops", From::Raw("drops"), "records the ring could not take before this one (0 when wnc-gw read it from the map)"),
];

/// What a spec without "value" gets: conn.log's columns by Zeek's names.
const DEFAULT_VALUE: &[(&str, &str)] = &[
    ("first_ns", "conn.first_ns"), ("orig_h", "conn.orig_h"), ("orig_p", "conn.orig_p"), ("resp_h", "conn.resp_h"),
    ("resp_p", "conn.resp_p"), ("proto", "conn.proto_name"), ("duration", "conn.duration"), ("orig_bytes", "conn.orig_bytes"),
    ("resp_bytes", "conn.resp_bytes"), ("conn_state", "conn.state_name"), ("history", "conn.history"), ("orig_pkts", "conn.orig_pkts"),
    ("orig_ip_bytes", "conn.orig_ip_bytes"), ("resp_pkts", "conn.resp_pkts"), ("resp_ip_bytes", "conn.resp_ip_bytes"),
    ("ended_by", "conn.cause_name"), ("drops", "conn.drops"),
];

pub(super) fn parse(file: &FileSpec, map: &str, filled: &mut Vec<String>) -> Result<(Connection, Definition), SpecError> {
    let c = file.connection.as_ref().expect("a connection spec");
    let only = |what: &str| Err(invalid("connection", &format!("a connection spec has no {what}: it only picks fields")));
    if !file.state.is_empty() || file.when.is_some() {
        return only("state or when");
    }
    if !file.key.is_empty() || file.group.is_some() || file.overflow.is_some() {
        return only("key, group or overflow");
    }
    if file.frames.is_some() {
        return only("frames");
    }
    let entries = match c.entries {
        Some(n) if (1..=MAX_ENTRIES).contains(&n) => n,
        Some(_) => return Err(invalid("connection", "entries is 1 to 16777216 (2^24)")),
        None => {
            filled.push(format!("connection entries {DEFAULT_CONNECTIONS} (default)"));
            DEFAULT_CONNECTIONS
        }
    };
    let ring_size = match c.ring_size {
        Some(s) if s.is_power_of_two() && (4096..=MAX_RING_SIZE).contains(&s) => s,
        Some(_) => return Err(invalid("connection", "ring_size is a power of two from 4096 to 1073741824 (2^30)")),
        None => {
            filled.push(format!("connection ring_size {DEFAULT_RING_SIZE} (default)"));
            DEFAULT_RING_SIZE
        }
    };
    let mut picked: Vec<(String, String)> = Vec::new();
    for v in &file.value {
        let at = format!("value {}", v.name);
        let extra = v.scalar.is_some() || v.len.is_some() || v.endian.is_some() || v.merge.is_some() || v.add.is_some();
        match &v.from {
            Some(Json::String(from)) if !extra => picked.push((v.name.clone(), from.clone())),
            _ => return Err(invalid(&at, "a connection's field is only a name and \"from\", one of the conn. fields (wnc-gw features sources)")),
        }
    }
    if picked.is_empty() {
        picked = DEFAULT_VALUE.iter().map(|(n, f)| (n.to_string(), f.to_string())).collect();
        filled.push("value: conn.log's columns (default)".into());
    }

    let mut names: BTreeMap<&str, String> = RAW.iter().map(|(raw, _, _)| (*raw, format!("{HIDDEN}{raw}"))).collect();
    let mut sources = Vec::new();
    for (name, from) in &picked {
        let at = format!("value {name}");
        if name.starts_with(HIDDEN) {
            return Err(invalid(&at, "names starting with conn__ are wnc-gw's own"));
        }
        let source = CONN_SOURCES.iter().find(|s| s.name == from).ok_or_else(|| invalid(&at, &format!("no connection field named {from:?}")))?;
        if let From::Raw(raw) = source.from {
            let slot = names.get_mut(raw).expect("a raw field");
            if !slot.starts_with(HIDDEN) {
                return Err(invalid(&at, &format!("{from} is already the field {slot}")));
            }
            *slot = name.clone();
        }
        sources.push((name, source));
    }
    let mut derived = Vec::new();
    for (name, source) in &sources {
        match source.from {
            From::Raw(_) => {}
            From::Seconds => {
                let ns = format!("{HIDDEN}{name}_ns");
                derived.push(json!({"name": ns, "op": "sub", "args": [names["last_ns"], names["first_ns"]]}));
                derived.push(json!({"name": name, "op": "scale", "of": ns, "by": 1e-9}));
            }
            From::Names(raw, values) => {
                let values: Map<String, Json> = values.iter().map(|(v, n)| (v.to_string(), json!(n))).collect();
                derived.push(json!({"name": name, "op": "enum", "of": names[raw], "values": values, "other": "other"}));
            }
        }
    }
    let mut shown: Vec<String> = picked.iter().map(|(name, _)| name.clone()).collect();
    for d in &file.derived {
        shown.extend(d.get("name").and_then(Json::as_str).map(str::to_string));
        derived.push(d.clone());
    }
    let value: Vec<Json> = RAW
        .iter()
        .map(|(raw, ty, _)| match *ty {
            "history" => json!({"name": names[raw], "type": "u8", "len": 16}),
            ty => json!({"name": names[raw], "type": ty}),
        })
        .collect();
    let mut def = json!({"map": map, "value": value, "expire": names["deadline_ns"]});
    if !derived.is_empty() {
        def["derived"] = Json::Array(derived);
    }
    let mut definition = Definition::parse(&def.to_string())?;
    debug_assert_eq!(definition.value.size, size_of::<Conn>());
    let history = RAW.iter().position(|(raw, _, _)| *raw == "hist_lo").expect("the history");
    definition.value.fields[history].text = true;
    definition.shown = Some(shown);
    let zeek = c.zeek.unwrap_or_default();
    if c.zeek.is_none() {
        filled.push("connection zeek \"3.0\" (default): the history letters of Zeek 3.0 and later".into());
    }
    Ok((Connection { entries, ring_size, zeek }, definition))
}

#[cfg(test)]
mod tests;

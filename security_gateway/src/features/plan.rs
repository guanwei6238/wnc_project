use std::io::Write;
use std::net::Ipv6Addr;
use std::time::Instant;

use super::definition::{Definition, FEATURE, TS_MS};
use super::derive::Deriver;
use super::record::{Columns, Decoder, Records, Value};

struct Output {
    prefix: Vec<u8>,
    start: usize,
    list: Option<usize>,
    text: bool,
}

/// A definition compiled once into where every field goes, so that each read is decoded,
/// merged, derived and written into buffers that keep their capacity, with no allocation per
/// record.
pub struct Plan {
    columns: Columns,
    decoder: Decoder,
    deriver: Deriver,
    outputs: Vec<Output>,
    /// `{"ts_ms":` and `,"feature":"<name>"`, the start of every line.
    ts_ms: Vec<u8>,
    feature: Vec<u8>,
    labels: Vec<Vec<u8>>,
    rows: Vec<Value>,
    from: Vec<u32>,
}

impl Plan {
    pub fn new(definition: &Definition, feature: &str, per_cpu: bool, skip_zero: bool) -> Self {
        let columns = Columns::new(definition);
        let decoder = Decoder::new(definition, &columns, per_cpu, skip_zero);
        let deriver = Deriver::new(definition, &columns);
        let keys = definition.key.as_ref().map_or(0, |k| k.fields.len());
        let output = |(i, name): (usize, &str)| {
            let text = i.checked_sub(keys).and_then(|v| definition.value.fields.get(v)).is_some_and(|f| f.text);
            Output { prefix: format!(",\"{name}\":").into_bytes(), start: columns.start[i], list: columns.list[i], text }
        };
        let outputs = match &definition.shown {
            None => definition.names().enumerate().map(output).collect(),
            Some(shown) => shown.iter().filter_map(|s| definition.names().enumerate().find(|(_, n)| n == s)).map(output).collect(),
        };
        let json = |text: &str| serde_json::to_string(text).unwrap_or_default().into_bytes();
        let labels = deriver.labels().iter().map(|l| json(l)).collect();
        let ts_ms = format!("{{\"{TS_MS}\":").into_bytes();
        let feature = [format!(",\"{FEATURE}\":").into_bytes(), json(feature)].concat();
        Self { columns, decoder, deriver, outputs, ts_ms, feature, labels, rows: Vec::new(), from: Vec::new() }
    }

    pub fn value_size(&self) -> usize {
        self.decoder.value_size()
    }

    pub fn expires(&self) -> bool {
        self.decoder.expires()
    }

    /// Whether record `n` has passed the definition's expire field at `now_ns` (CLOCK_MONOTONIC).
    pub fn expired<R: Records + ?Sized>(&self, records: &R, n: usize, now_ns: u64) -> bool {
        self.decoder.expired(records, n, now_ns)
    }

    /// Decodes and derives one read. Returns how many records did not match the definition's
    /// size and were dropped.
    pub fn round<R: Records + ?Sized>(&mut self, records: &R, now: Instant) -> u64 {
        let width = self.columns.width;
        self.rows.clear();
        self.from.clear();
        let mut bad = 0;
        for n in 0..records.len() {
            let at = self.rows.len();
            self.rows.resize(at + width, Value::Null);
            match self.decoder.decode(records, n, &mut self.rows[at..]) {
                Ok(true) => self.from.push(n as u32),
                Ok(false) => self.rows.truncate(at),
                Err(_) => {
                    self.rows.truncate(at);
                    bad += 1;
                }
            }
        }
        self.deriver.round(records, &self.from, &mut self.rows, width, now);
        bad
    }

    pub fn len(&self) -> usize {
        self.from.len()
    }

    pub fn is_empty(&self) -> bool {
        self.from.is_empty()
    }

    /// Row `i` of the last read: key, value and derived columns in the definition's order, an
    /// array taking one column per element.
    pub fn row(&self, i: usize) -> &[Value] {
        let w = self.columns.width;
        &self.rows[i * w..(i + 1) * w]
    }

    pub fn label(&self, index: u32) -> &str {
        &self.deriver.labels()[index as usize]
    }

    /// Appends one JSON object per row: ts_ms, feature, then each field by name in the
    /// definition's order. Field names come from the definition, which only allows lowercase
    /// letters, digits and _, so they need no escaping.
    pub fn json(&self, out: &mut Vec<u8>, ts_ms: u64) {
        let mut int = itoa::Buffer::new();
        for i in 0..self.len() {
            let row = self.row(i);
            out.extend_from_slice(&self.ts_ms);
            out.extend_from_slice(int.format(ts_ms).as_bytes());
            out.extend_from_slice(&self.feature);
            for o in &self.outputs {
                out.extend_from_slice(&o.prefix);
                match o.list {
                    None => self.json_value(row[o.start], out),
                    Some(len) if o.text => {
                        let letters = row[o.start..o.start + len].iter().map_while(|v| match v {
                            Value::Unsigned(c) if (0x20..0x7f).contains(c) && !matches!(*c as u8, b'"' | b'\\') => Some(*c as u8),
                            _ => None,
                        });
                        out.push(b'"');
                        out.extend(letters);
                        out.push(b'"');
                    }
                    Some(len) => {
                        out.push(b'[');
                        for (k, v) in row[o.start..o.start + len].iter().enumerate() {
                            if k > 0 {
                                out.push(b',');
                            }
                            self.json_value(*v, out);
                        }
                        out.push(b']');
                    }
                }
            }
            out.extend_from_slice(b"}\n");
        }
    }

    fn json_value(&self, value: Value, out: &mut Vec<u8>) {
        match value {
            Value::Unsigned(v) => out.extend_from_slice(itoa::Buffer::new().format(v).as_bytes()),
            Value::Signed(v) => out.extend_from_slice(itoa::Buffer::new().format(v).as_bytes()),
            Value::Float(v) => out.extend_from_slice(zmij::Buffer::new().format_finite(v).as_bytes()),
            Value::Ipv4(a) => {
                out.push(b'"');
                for (k, octet) in a.iter().enumerate() {
                    if k > 0 {
                        out.push(b'.');
                    }
                    out.extend_from_slice(itoa::Buffer::new().format(*octet).as_bytes());
                }
                out.push(b'"');
            }
            Value::Ipv6(a) => {
                let _ = write!(out, "\"{}\"", Ipv6Addr::from(a));
            }
            Value::Label(i) => out.extend_from_slice(&self.labels[i as usize]),
            Value::Null => out.extend_from_slice(b"null"),
        }
    }
}

#[cfg(test)]
mod tests;

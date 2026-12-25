//! The "record" mode of a feature spec: its fields, rules and defaults.

use serde_json::{Map, Value as Json, json};

use super::{
    DEFAULT_ENTRIES, DEFAULT_RING_SIZE, DefField, End, FileSpec, FileValueField, How, MAX_ENTRIES, MAX_RING_SIZE, Record, RecordField, Scope,
    SpecError, StateKey, Then, Ty, field_type, invalid, whole_only,
};
use crate::features::definition::{Definition, Endian, Scalar};

const REASON: &str = "reason";
const DROPS: &str = "drops";
const EXPIRE_AT: &str = "expire_at";

pub(super) struct RecordShape {
    entries: u32,
    ring_size: u32,
    fields: Vec<DefField>,
    hows: Vec<(How, Json)>,
    ends: Vec<String>,
    expires: bool,
}

/// Ring and table specs take none of what only a record has.
pub(super) fn refuse_record_only(file: &FileSpec) -> Result<(), SpecError> {
    let only = |what: &str| Err(invalid(what, "is only in a \"record\" spec"));
    if !file.lets.is_empty() {
        return only("let");
    }
    if !file.end.is_empty() {
        return only("end");
    }
    if file.expire.is_some() {
        return only("expire");
    }
    if file.expire_send.is_some() {
        return only("expire_send");
    }
    for v in &file.value {
        if v.min.is_some() || v.max.is_some() || v.first.is_some() || v.last.is_some() || v.when.is_some() || v.carry.is_some() {
            return Err(invalid(&format!("value {}", v.name), "min, max, first, last, when and carry are only in a \"record\" spec"));
        }
    }
    Ok(())
}

fn how(v: &FileValueField, at: &str) -> Result<(How, Json), SpecError> {
    let given: Vec<(How, &Json)> =
        [(How::Add, &v.add), (How::Min, &v.min), (How::Max, &v.max), (How::First, &v.first), (How::Last, &v.last)]
            .into_iter()
            .filter_map(|(h, j)| j.as_ref().map(|j| (h, j)))
            .collect();
    match given[..] {
        [(h, j)] if v.from.is_none() && v.merge.is_none() => Ok((h, j.clone())),
        _ => Err(invalid(at, "a record's field takes exactly one of \"add\", \"min\", \"max\", \"first\" and \"last\" (no \"from\" or \"merge\")")),
    }
}

impl RecordShape {
    pub(super) fn new(file: &FileSpec, filled: &mut Vec<String>) -> Result<Self, SpecError> {
        let r = file.record.as_ref().expect("a record");
        if !file.key.is_empty() || file.group.is_some() || file.overflow.is_some() {
            return Err(invalid("record", "a record has no top-level key, group or overflow (its key is record.key)"));
        }
        let entries = match (&r.key, r.entries) {
            (None, None) => 1,
            (None, Some(_)) => return Err(invalid("record", "one record for all packets has no entries")),
            (_, Some(n)) if n == 0 || n > MAX_ENTRIES => return Err(invalid("record", "entries is 1 to 16777216 (2^24)")),
            (_, Some(n)) => n,
            (_, None) => {
                filled.push(format!("record entries {DEFAULT_ENTRIES} (default)"));
                DEFAULT_ENTRIES
            }
        };
        let ring_size = match r.ring_size {
            Some(s) if s.is_power_of_two() && (4096..=MAX_RING_SIZE).contains(&s) => s,
            Some(_) => return Err(invalid("record", "ring_size is a power of two from 4096 to 1073741824 (2^30)")),
            None => {
                filled.push(format!("record ring_size {DEFAULT_RING_SIZE} (default)"));
                DEFAULT_RING_SIZE
            }
        };
        if file.value.is_empty() {
            return Err(invalid("record", "needs \"value\""));
        }
        if file.end.is_empty() && file.expire.is_none() {
            return Err(invalid("record", "needs \"end\" or \"expire\": otherwise it is never sent"));
        }
        if file.expire_send.is_some() && file.expire.is_none() {
            return Err(invalid("expire_send", "is only with \"expire\""));
        }
        if file.end.is_empty() && file.expire_send == Some(json!(0)) {
            return Err(invalid("expire_send", "is 0 and there is no \"end\": the record is never sent"));
        }
        if file.end.len() > 254 {
            return Err(invalid("end", "at most 254 rules"));
        }
        let (mut fields, mut hows) = (Vec::new(), Vec::new());
        for v in &file.value {
            let at = format!("value {}", v.name);
            if [REASON, DROPS, EXPIRE_AT].contains(&v.name.as_str()) {
                return Err(invalid(&at, "wnc-gw adds a field of this name to every record"));
            }
            let (h, value) = how(v, &at)?;
            let from = if h == How::Add { None } else { Some(&value) };
            let fallback = (h == How::Add).then_some(Scalar::U64);
            let said = filled.len();
            let (mut scalar, len) = field_type(&at, v.scalar, v.len, from, fallback, filled)?;
            // The largest value of the type says that there is none yet, and a window of 65535 or a TTL of 255 is common.
            let wider = match scalar {
                Scalar::U8 => Some((Scalar::U16, "u16")),
                Scalar::U16 => Some((Scalar::U32, "u32")),
                _ => None,
            };
            if let (How::Min, None, Some((wide, name))) = (h, v.scalar, wider) {
                scalar = wide;
                filled.truncate(said);
                filled.push(format!("{at}: type {name} (one size up: a min's largest value means none yet)"));
            }
            let int = matches!(scalar, Scalar::U8 | Scalar::U16 | Scalar::U32 | Scalar::U64);
            let addr = scalar == Scalar::Ipv4 && matches!(h, How::First | How::Last);
            if !(int || addr) || len.is_some() || v.endian == Some(Endian::Big) {
                return Err(invalid(&at, "a record's field is a little-endian u8, u16, u32 or u64 (or ipv4 with first or last)"));
            }
            fields.push(DefField { name: v.name.clone(), scalar, len, endian: None, merge: None });
            hows.push((h, value));
        }
        let mut added = |name: &str, scalar, what: &str| {
            fields.push(DefField { name: name.into(), scalar, len: None, endian: None, merge: None });
            filled.push(format!("value {name}: {what} (added)"));
        };
        added(REASON, Scalar::U8, "u8, why the record was sent: 0 it expired, then the \"end\" rules in order");
        added(DROPS, Scalar::U64, "u64, records the ring could not take before this one (0 when wnc-gw took it after it expired)");
        if file.expire.is_some() {
            added(EXPIRE_AT, Scalar::U64, "u64, the time.ns from which the record is over");
        }
        filled.push("derived reason_name: the \"end\" rule's name, or \"expired\"".into());
        let mut ends = Vec::new();
        for e in &file.end {
            if e.name == "expired" || ends.contains(&e.name) {
                return Err(SpecError::Duplicate(e.name.clone()));
            }
            ends.push(e.name.clone());
        }
        Ok(Self { entries, ring_size, fields, hows, ends, expires: file.expire.is_some() })
    }

    pub(super) fn definition(&self, def: &mut Map<String, Json>, derived: &mut Vec<Json>) {
        def.insert("value".into(), Json::Array(self.fields.iter().map(DefField::json).collect()));
        if self.expires {
            def.insert("expire".into(), json!(EXPIRE_AT));
        }
        let names = std::iter::once("expired").chain(self.ends.iter().map(String::as_str));
        let values: Map<String, Json> = names.enumerate().map(|(i, n)| (i.to_string(), json!(n))).collect();
        derived.push(json!({"name": "reason_name", "op": "enum", "of": REASON, "values": values, "other": "other"}));
    }

    pub(super) fn finish(self, mut scope: Scope, when: Option<super::Expr>, file: &FileSpec, definition: &mut Definition) -> Result<Record, SpecError> {
        let plain = |e: super::Expr, at: &str| whole_only(&e, at).map(|()| e);
        let key = match &file.record.as_ref().expect("a record").key {
            None => StateKey::Global,
            Some(Json::String(k)) if k == "flow" => StateKey::Flow,
            Some(Json::Array(parts)) if !parts.is_empty() => {
                StateKey::Fields(parts.iter().map(|p| plain(scope.expr(p, "record key")?, "record key")).collect::<Result<_, _>>()?)
            }
            Some(_) => return Err(invalid("record key", "key is \"flow\" or a list of values")),
        };
        for v in &file.value {
            if scope.states.contains(&v.name) {
                return Err(SpecError::Duplicate(v.name.clone()));
            }
            let ipv4 = definition.value.fields.iter().any(|f| f.name == v.name && f.scalar == Scalar::Ipv4);
            scope.fields.push((v.name.clone(), if ipv4 { Ty::Addr } else { Ty::Int }));
        }
        let mut lets = Vec::new();
        for l in &file.lets {
            let at = format!("let {}", l.name);
            if !crate::features::definition::valid_name(&l.name) {
                return Err(invalid(&at, "names are lowercase letters, digits and _ and start with a letter"));
            }
            let taken = scope.states.contains(&l.name) || scope.lets.contains(&l.name) || scope.fields.iter().any(|(n, _)| *n == l.name);
            if taken {
                return Err(SpecError::Duplicate(l.name.clone()));
            }
            let e = plain(scope.condition(&l.value, &at)?, &at)?;
            scope.lets.push(l.name.clone());
            lets.push((l.name.clone(), e));
        }
        let mut fields = Vec::new();
        for ((v, (how, value)), field) in file.value.iter().zip(self.hows).zip(&definition.value.fields) {
            let at = format!("value {}", v.name);
            let value = plain(scope.typed(&value, field, &at)?, &at)?;
            if !matches!(how, How::First | How::Last) && scope.ty(&value, &at)? != Ty::Int {
                return Err(invalid(&at, "an address has no order and no sum: use first or last"));
            }
            let when = v.when.as_ref().map(|w| plain(scope.condition(w, &at)?, &at)).transpose()?;
            fields.push(RecordField { how, value, when, carry: v.carry.unwrap_or(false) });
        }
        let mut ends = Vec::new();
        for e in &file.end {
            let at = format!("end {}", e.name);
            if e.before && e.then != Then::Reset {
                return Err(invalid(&at, "a rule with \"before\" starts the record again: \"then\" is \"reset\""));
            }
            if e.then == Then::Remove && key == StateKey::Global {
                return Err(invalid(&at, "one record for all packets is not removed: use \"reset\""));
            }
            // A "before" rule comes before the lets are computed.
            let lets = if e.before { std::mem::take(&mut scope.lets) } else { Vec::new() };
            let when = plain(scope.condition(&e.when, &at)?, &at)?;
            if e.before {
                scope.lets = lets;
            }
            ends.push(End { name: e.name.clone(), before: e.before, when, send: e.send.unwrap_or(true), then: e.then });
        }
        let expire = file.expire.as_ref().map(|e| plain(scope.condition(e, "expire")?, "expire")).transpose()?;
        let expire_send = file.expire_send.as_ref().map(|e| plain(scope.condition(e, "expire_send")?, "expire_send")).transpose()?;
        for (f, field) in fields.iter().zip(&mut definition.value.fields) {
            if f.how == How::Min {
                field.unset = Some(u64::MAX >> (64 - 8 * field.size()));
            }
        }
        let n = fields.len();
        let expire_at = expire.is_some().then_some(n + 2);
        Ok(Record { key, entries: self.entries, ring_size: self.ring_size, when, lets, fields, ends, expire, expire_send, reason: n, drops: n + 1, expire_at })
    }
}

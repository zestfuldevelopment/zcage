//! What the store reads from a record: who made it, where it stands, and which
//! intent it names. Nothing else in a record matters here.

use crate::format::{MAX_NUMBER, RECORD_SCHEMA};
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::fmt;

/// The longest name or ID that is read. The schema allows none longer.
const LONGEST_NAME: usize = 128;

pub(crate) struct Facts {
    pub event_id: String,
    pub event_type: String,
    pub intent: Option<String>,
    pub producer: String,
    pub role: String,
    pub epoch: String,
    pub sequence: u64,
    pub position: u64,
    /// SHA-256 of the record without `ingestion`, so the same when sent again.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub content: [u8; 32],
}

pub(crate) enum Bad {
    /// Of another schema version.
    Version,
    /// Not a record.
    Not(&'static str),
}

pub(crate) fn facts(bytes: &[u8]) -> Result<Facts, Bad> {
    let Strict(mut record) =
        serde_json::from_slice(bytes).map_err(|_| Bad::Not("not JSON, or a member is repeated"))?;
    match record.get("schema_version").and_then(Value::as_str) {
        Some(RECORD_SCHEMA) => {}
        Some(_) => return Err(Bad::Version),
        None => return Err(Bad::Not("schema_version")),
    }
    let name = |value: &Value, what| match value.as_str() {
        Some(s) if !s.is_empty() && s.len() <= LONGEST_NAME => Ok(s.to_owned()),
        _ => Err(Bad::Not(what)),
    };
    let number = |value: &Value, what| match value.as_u64() {
        Some(n) if (1..=MAX_NUMBER).contains(&n) => Ok(n),
        _ => Err(Bad::Not(what)),
    };
    let producer = &record["producer"];
    let mut facts = Facts {
        event_id: name(&record["event_id"], "event_id")?,
        event_type: name(&record["event_type"], "event_type")?,
        intent: match record.get("intent_event_id") {
            Some(id) => Some(name(id, "intent_event_id")?),
            None => None,
        },
        producer: name(&producer["id"], "producer.id")?,
        role: name(&producer["role"], "producer.role")?,
        epoch: name(&producer["epoch"], "producer.epoch")?,
        sequence: number(&producer["sequence"], "producer.sequence")?,
        position: number(
            &record["ingestion"]["log_position"],
            "ingestion.log_position",
        )?,
        content: [0; 32],
    };
    // Members are written in the order of their names, whatever order they came in.
    if let Some(members) = record.as_object_mut() {
        members.remove("ingestion");
    }
    facts.content = Sha256::digest(record.to_string()).into();
    Ok(facts)
}

/// JSON in which no object repeats a member, because readers differ on which
/// one counts.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Unrepeated).map(Strict)
    }
}

struct Unrepeated;

impl<'de> Visitor<'de> for Unrepeated {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON with no repeated member")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("not a number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut all = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            all.push(v);
        }
        Ok(Value::Array(all))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut all = Map::new();
        while let Some((name, Strict(v))) = map.next_entry::<String, Strict>()? {
            if all.insert(name, v).is_some() {
                return Err(A::Error::custom("a member is repeated"));
            }
        }
        Ok(Value::Object(all))
    }
}

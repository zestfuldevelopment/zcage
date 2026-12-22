//! One JSON object, with every member kept. `serde_json::Value` alone keeps only
//! the last of two members with the same name.

use crate::Refusal;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt;

/// Member names are unescaped, so two spellings of one name are the same name.
pub(crate) struct Object(Vec<(String, Value)>);

/// The parser's own message can quote the request, so it is not passed on.
pub(crate) fn parse(document: &[u8]) -> Result<Object, Refusal> {
    let object: Object = serde_json::from_slice(document)
        .map_err(|_| Refusal::malformed("", "not exactly one JSON object"))?;
    let mut seen = BTreeSet::new();
    if object.0.iter().any(|(name, _)| !seen.insert(name)) {
        return Err(Refusal::DuplicateMember);
    }
    Ok(object)
}

impl Object {
    pub fn member(&self, name: &str) -> Result<&Value, Refusal> {
        let found = self.0.iter().find(|(n, _)| n == name);
        found
            .map(|(_, value)| value)
            .ok_or_else(|| Refusal::MissingMember {
                at: format!("/{name}"),
            })
    }

    /// Refuses any member that is not in `names`.
    pub fn only(&self, names: &[&str]) -> Result<(), Refusal> {
        if self.0.iter().all(|(n, _)| names.contains(&n.as_str())) {
            Ok(())
        } else {
            Err(Refusal::UnknownMember)
        }
    }
}

impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(Members)
    }
}

struct Members;

impl<'de> Visitor<'de> for Members {
    type Value = Object;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an object")
    }

    /// A value that is itself an object may lose a repeated member here. The
    /// format has no such value, so it is refused whatever it holds.
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Object, A::Error> {
        let mut members = Vec::new();
        while let Some(member) = map.next_entry()? {
            members.push(member);
        }
        Ok(Object(members))
    }
}

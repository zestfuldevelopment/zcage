//! Strict JSON. A repeated member name is an error, and an object must have
//! exactly the members its reader asks for. Derived `serde` structs would also
//! accept an array in place of an object.

use crate::Rejection;
use serde::Deserialize;
use serde::de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use std::fmt;

pub enum Node {
    Object(Vec<(String, Node)>),
    Array(Vec<Node>),
    Text(String),
    /// A whole number from 0 up. A policy uses none.
    Number(u64),
    /// A null, a boolean or any other number. No format uses them.
    Other,
}

/// Reads any document. The owner's other stores are read with it too.
pub fn node(document: &[u8]) -> Result<Node, serde_json::Error> {
    serde_json::from_slice(document)
}

pub(crate) fn parse(document: &[u8]) -> Result<Node, Rejection> {
    node(document).map_err(|e| Rejection::malformed("", e.to_string()))
}

impl Node {
    pub(crate) fn text(&self, at: &str) -> Result<&str, Rejection> {
        match self {
            Node::Text(text) => Ok(text),
            _ => Err(Rejection::malformed(at, "expected a string")),
        }
    }

    pub(crate) fn items(&self, at: &str) -> Result<&[Node], Rejection> {
        match self {
            Node::Array(items) => Ok(items),
            _ => Err(Rejection::malformed(at, "expected an array")),
        }
    }

    pub(crate) fn member(&self, at: &str, name: &str) -> Result<&Node, Rejection> {
        let found = self.object(at)?.iter().find(|(n, _)| n == name);
        found
            .map(|(_, node)| node)
            .ok_or_else(|| Rejection::malformed(&format!("{at}/{name}"), "missing"))
    }

    /// The named members, in the order asked for. Any other member is refused.
    pub(crate) fn members<const N: usize>(
        &self,
        at: &str,
        names: [&str; N],
    ) -> Result<[&Node; N], Rejection> {
        for (name, _) in self.object(at)? {
            if !names.contains(&name.as_str()) {
                return Err(Rejection::UnknownMember {
                    at: format!("{at}/{}", escape(&excerpt(name))),
                });
            }
        }
        let mut found = [self; N];
        for (slot, name) in found.iter_mut().zip(names) {
            *slot = self.member(at, name)?;
        }
        Ok(found)
    }

    fn object(&self, at: &str) -> Result<&[(String, Node)], Rejection> {
        match self {
            Node::Object(members) => Ok(members),
            _ => Err(Rejection::malformed(at, "expected an object")),
        }
    }
}

/// Text from the document, short enough to report.
pub(crate) fn excerpt(text: &str) -> String {
    const MAX: usize = 64;
    if text.chars().count() <= MAX {
        return text.to_owned();
    }
    text.chars().take(MAX).chain(['…']).collect()
}

/// A member name as one step of a JSON Pointer.
pub(crate) fn escape(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NodeVisitor)
    }
}

struct NodeVisitor;

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = Node;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_u64<E>(self, number: u64) -> Result<Node, E> {
        Ok(Node::Number(number))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_str<E>(self, text: &str) -> Result<Node, E> {
        Ok(Node::Text(text.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(Node::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut seen = std::collections::BTreeSet::new();
        let mut members = Vec::new();
        while let Some((name, node)) = map.next_entry::<String, Node>()? {
            if !seen.insert(name.clone()) {
                return Err(A::Error::custom("repeated member name"));
            }
            members.push((name, node));
        }
        Ok(Node::Object(members))
    }
}

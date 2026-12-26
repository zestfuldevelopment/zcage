//! Which store a store follows, and whether the two fit (SEC-AUD-005). The
//! collector's first records in a store that replaces another have one that says
//! it: `store.began`.
//!
//! This is no signature. Root and the collector's user can change both stores.

use crate::{Error, identity, read};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

/// The type of the record that says which store came before.
pub const BEGAN: &str = "store.began";

/// The last record that a store had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Last {
    pub position: u64,
    /// [`record_digest`] of it.
    pub digest: [u8; 32],
}

/// What a store says of the one before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Previous {
    /// `None` if nobody could say which it was.
    pub store: Option<[u8; 16]>,
    /// The old store's last record when the new one was made. `None` if the
    /// old one couldn't be read, or had no record.
    pub last: Option<Last>,
}

/// How a store and the one that should be before it fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Follows {
    /// The newer store says of none that came before it.
    NotSaid,
    /// It says that nobody knew which, or how it ended.
    Unknown,
    /// It follows a store with another ID.
    OtherStore,
    /// The older one does not have the record that was its last.
    Missing,
    /// After that record it has more than the collector's sessions that end it.
    More,
    /// It has all that it had then, and after it only its end. Without `ended`
    /// that end is not there: the command was killed before it wrote it.
    Yes { ended: bool },
}

/// The SHA-256 of a record as the store holds it.
pub fn record_digest(record: &[u8]) -> [u8; 32] {
    Sha256::digest(record).into()
}

/// `value`, if it is `digits` lowercase hex digits.
fn hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    let plain = value.len() == 2 * N
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut out = [0; N];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(value.get(at * 2..at * 2 + 2)?, 16).ok()?;
    }
    plain.then_some(out)
}

fn said(body: &Value) -> Previous {
    let store = body["previous_store"]["value"].as_str().and_then(hex);
    let position = body["last_position"]["value"].as_u64();
    let digest = body["last_digest"]["value"].as_str();
    let digest = digest.and_then(|d| d.strip_prefix("sha256:")).and_then(hex);
    let last = position
        .zip(digest)
        .map(|(position, digest)| Last { position, digest });
    Previous { store, last }
}

/// Which store the one in `dir` follows, if it says: what the first
/// `store.began` of the collector's in it holds.
pub fn previous(dir: &Path) -> Result<Option<Previous>, Error> {
    let mut found = None;
    read(dir, |_, record| {
        if found.is_none()
            && let Ok(record) = serde_json::from_slice::<Value>(record)
            && record["event_type"] == BEGAN
            && record["producer"]["role"] == "collector"
        {
            found = Some(said(&record["body"]));
        }
    })?;
    Ok(found)
}

/// Whether the store in `old` is the one that the store in `new` follows, and
/// still has all that it had.
pub fn follows(new: &Path, old: &Path) -> Result<Follows, Error> {
    let Some(Previous { store, last }) = previous(new)? else {
        return Ok(Follows::NotSaid);
    };
    let Some(store) = store else {
        return Ok(Follows::Unknown);
    };
    if store != identity(old)? {
        return Ok(Follows::OtherStore);
    }
    let Some(last) = last else {
        return Ok(Follows::Unknown);
    };
    let (mut there, mut more, mut ended) = (false, false, false);
    read(old, |_, bytes| {
        let Ok(record) = serde_json::from_slice::<Value>(bytes) else {
            return;
        };
        let position = record["ingestion"]["log_position"].as_u64();
        if position == Some(last.position) {
            there = record_digest(bytes) == last.digest;
            return;
        }
        if position.is_none_or(|p| p < last.position) {
            return;
        }
        let collector = record["producer"]["role"] == "collector";
        match record["event_type"].as_str() {
            Some("producer.epoch_started") if collector => {}
            Some("producer.epoch_closed")
                if collector && record["body"]["reason"]["value"] == "new_store" =>
            {
                ended = true;
            }
            _ => more = true,
        }
    })?;
    Ok(match (there, more) {
        (false, _) => Follows::Missing,
        (true, true) => Follows::More,
        (true, false) => Follows::Yes { ended },
    })
}

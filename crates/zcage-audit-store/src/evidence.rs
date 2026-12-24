//! Whether the evidence that intents name is still there (SEC-AUD-006).
//!
//! A record holds the digest and size of the stored, encrypted file, so this
//! needs no key and reads nothing that is protected.

use crate::Error;
use crate::format::FORMAT_FILE;
use crate::scan;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, TryLockError};
use std::io::{self, Read};
use std::path::Path;

/// Longer than any evidence file is.
const LONGEST_FILE: u64 = 2 << 20;

/// What a `launch.intent` says of its evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Referred {
    /// The evidence ID, which is the name of the file.
    pub object: String,
    /// SHA-256 of the file.
    pub digest: [u8; 32],
    pub size: u64,
}

/// The evidence that `record` names, if it is an intent that names one. An ID
/// that is not 32 lowercase hex digits is not taken, so it never leads outside
/// the folder.
pub fn referred(record: &Value) -> Option<Referred> {
    if record["event_type"] != "launch.intent" {
        return None;
    }
    let value = &record["body"]["command"]["value"];
    Some(Referred {
        object: value["object"]
            .as_str()
            .filter(|id| id.len() == 32 && hex(id).is_some())?
            .to_owned(),
        digest: hex(value["digest"].as_str()?.strip_prefix("sha256:")?)?
            .try_into()
            .ok()?,
        size: value["size_bytes"].as_u64()?,
    })
}

fn hex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, odd) = text.as_bytes().as_chunks::<2>();
    if !odd.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[high, low]| Some(digit(high)? << 4 | digit(low)?))
        .collect()
}

/// An intent that names evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    /// The user that sent the intent.
    pub sender: u32,
    /// The intent's event ID.
    pub event_id: String,
    pub object: String,
}

/// What a folder of evidence holds, against the intents of a store. Lost and
/// damaged evidence is beside the sessions: it makes none of them incomplete.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// Files that are what their records say.
    pub kept: u64,
    /// No file is there.
    pub lost: Vec<Named>,
    /// The file is not the one that the record says.
    pub damaged: Vec<Named>,
    /// Names in the folder that no record holds, such as what a crash left.
    pub unnamed: Vec<String>,
    /// The file could not be looked at, with the error.
    pub unread: Vec<(Named, String)>,
}

impl Held {
    /// Every file that a record names is there and right.
    pub fn intact(&self) -> bool {
        self.lost.is_empty() && self.damaged.is_empty() && self.unread.is_empty()
    }
}

/// The names in the folder of evidence.
pub fn names(folder: &Path) -> io::Result<Vec<String>> {
    fs::read_dir(folder)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect()
}

/// Reads the folder of evidence and changes nothing in it. `intents` are each
/// intent's sender and event ID, with what it names.
pub fn compare(
    folder: &Path,
    intents: impl IntoIterator<Item = (u32, String, Referred)>,
) -> io::Result<Held> {
    let listed = names(folder)?;
    let held = compare_listed(folder, listed, intents, || true)?;
    Ok(held.expect("nothing stops it"))
}

/// Like [`compare`], for a folder that is written to meanwhile: only the files
/// in `listed` can be unnamed, so list them before anybody can add one, and
/// after `intents` are all read. Asks `go_on` before each file that it reads,
/// and gives `None` if that says no.
pub fn compare_listed(
    folder: &Path,
    listed: Vec<String>,
    intents: impl IntoIterator<Item = (u32, String, Referred)>,
    mut go_on: impl FnMut() -> bool,
) -> io::Result<Option<Held>> {
    let mut named: BTreeMap<String, Vec<(u32, String, Referred)>> = BTreeMap::new();
    for intent in intents {
        named
            .entry(intent.2.object.clone())
            .or_default()
            .push(intent);
    }
    let unnamed = listed
        .into_iter()
        .filter(|name| !named.contains_key(name))
        .collect();
    let mut held = Held {
        unnamed,
        ..Held::default()
    };
    held.unnamed.sort();
    for (object, intents) in named {
        if !go_on() {
            return Ok(None);
        }
        // An error with one file never ends the check.
        let found = digest(&folder.join(&object));
        for (sender, event_id, says) in intents {
            let of = Named {
                sender,
                event_id,
                object: object.clone(),
            };
            match &found {
                Err(e) => held.unread.push((of, e.to_string())),
                Ok(None) => held.lost.push(of),
                Ok(Some(found)) if *found != Some((says.digest, says.size)) => {
                    held.damaged.push(of);
                }
                Ok(Some(_)) => held.kept += 1,
            }
        }
    }
    Ok(Some(held))
}

/// The digest and length of a file, or `None` if nothing is there. The inner
/// `None` is something that no evidence could be.
#[expect(clippy::type_complexity)]
fn digest(path: &Path) -> io::Result<Option<Option<([u8; 32], u64)>>> {
    digest_between(path, || ())
}

/// As [`digest`]. `between` runs between the look and the opening, where a test
/// takes the file away.
#[expect(clippy::type_complexity)]
fn digest_between(
    path: &Path,
    between: impl FnOnce(),
) -> io::Result<Option<Option<([u8; 32], u64)>>> {
    let Some(found) = there(fs::symlink_metadata(path))? else {
        return Ok(None);
    };
    if !found.is_file() || found.len() > LONGEST_FILE {
        return Ok(Some(None));
    }
    between();
    let Some(file) = there(File::open(path))? else {
        return Ok(None);
    };
    let mut content = Vec::new();
    file.take(LONGEST_FILE).read_to_end(&mut content)?;
    let length = content.len() as u64;
    Ok(Some(Some((Sha256::digest(&content).into(), length))))
}

/// `None` if nothing is there, which it can stop being at any time.
fn there<T>(found: io::Result<T>) -> io::Result<Option<T>> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Checks a store, or a copy of one, and its folder of evidence.
pub fn check_evidence(store: &Path, evidence: &Path) -> Result<(crate::Report, Held), Error> {
    let mut intents = Vec::new();
    let mut note = |sender, record: &[u8]| {
        // It was read as a record, so it is JSON.
        let Ok(record) = serde_json::from_slice::<Value>(record) else {
            return;
        };
        if let (Some(says), Some(event_id)) = (referred(&record), record["event_id"].as_str()) {
            intents.push((sender, event_id.to_owned(), says));
        }
    };
    let scanned = scan::scan_with(store, &mut note)?;
    Ok((crate::check::report(&scanned), compare(evidence, intents)?))
}

/// How many records a store has, and how many pieces of evidence are in its
/// folder, while nobody writes to the store. Changes nothing and opens no key or
/// piece. **A number is given only if both can be read:** an uninstall says with
/// them what it keeps or removes.
pub fn count(store: &Path, evidence: &Path) -> Result<(u64, u64), Error> {
    scan::identity(store)?;
    // A writer holds this file alone. Shared, and until both are counted.
    let lock = File::open(store.join(FORMAT_FILE))?;
    lock.try_lock_shared().map_err(|e| match e {
        TryLockError::WouldBlock => Error::InUse,
        TryLockError::Error(e) => e.into(),
    })?;
    let records = crate::check(store)?.records;
    Ok((records, pieces(evidence)?))
}

/// How many files of `folder` have a piece's name. Anything that is not evidence
/// is refused, as in a store. No piece is opened.
pub fn pieces(folder: &Path) -> Result<u64, Error> {
    let unreadable = |e| Error::Unreadable(format!("the folder of evidence {folder:?}: {e}"));
    let is_name = |name: &str| name.len() == 32 && hex(name).is_some();
    let mut count = 0;
    for entry in fs::read_dir(folder).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        let name = entry.file_name();
        let name = name.to_str().unwrap_or_default();
        // What a write that was cut off left. No record can name it.
        let half = name.strip_suffix(".new").is_some_and(is_name);
        if !(is_name(name) || half) || !entry.file_type().map_err(unreadable)?.is_file() {
            let at = entry.path();
            return Err(Error::Unknown(format!("{at:?} is not a piece of evidence")));
        }
        count += u64::from(!half);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn intent(object: &str, digest: &str) -> Value {
        json!({
            "event_type": "launch.intent",
            "body": { "command": { "value": {
                "object": object, "digest": digest, "size_bytes": 3,
            } } },
        })
    }

    #[test]
    fn a_name_that_could_lead_elsewhere_is_not_taken() {
        let id = "0".repeat(32);
        let digest = format!("sha256:{}", "a0".repeat(32));
        let good = intent(&id, &digest);
        let wanted = Referred {
            object: id.clone(),
            digest: [0xa0; 32],
            size: 3,
        };
        assert_eq!(referred(&good), Some(wanted));
        let upper = "A".repeat(32);
        let up = format!("../{}", "0".repeat(29));
        for object in ["", "..", &up, &upper, &id[1..], &format!("{id}0")] {
            assert_eq!(referred(&intent(object, &digest)), None, "{object:?}");
        }
        for digest in ["", "sha256:", &digest[7..], &digest[..69]] {
            assert_eq!(referred(&intent(&id, digest)), None, "{digest:?}");
        }
        let mut other = good;
        other["event_type"] = json!("execution.outcome");
        assert_eq!(referred(&other), None);
    }

    /// What was not there when the folder was listed is not called unnamed, and
    /// a no before any file ends it.
    #[test]
    fn only_what_was_listed_can_be_unnamed_and_a_no_ends_it() {
        let folder = std::env::temp_dir().join(format!("zc-l-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("before"), "abc").unwrap();
        let listed = names(&folder).unwrap();
        fs::write(folder.join("after"), "abc").unwrap();
        let named = |object: &str| {
            let says = Referred {
                object: object.to_owned(),
                digest: Sha256::digest(b"abc").into(),
                size: 3,
            };
            (0, object.to_owned(), says)
        };
        let all = [named("a"), named("b")];
        let held = compare_listed(&folder, listed.clone(), all.clone(), || true);
        assert_eq!(held.unwrap().unwrap().unnamed, ["before"]);
        let mut asked = 0;
        let held = compare_listed(&folder, listed, all, || {
            asked += 1;
            asked < 2
        });
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!((held.unwrap(), asked), (None, 2));
    }

    #[test]
    fn what_is_not_a_file_of_evidence_is_damaged() {
        let folder = std::env::temp_dir().join(format!("zc-e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        let named = |object: &str, size| {
            let says = Referred {
                object: object.to_owned(),
                digest: Sha256::digest(b"abc").into(),
                size,
            };
            (0, object.to_owned(), says)
        };
        fs::write(folder.join("kept"), "abc").unwrap();
        fs::write(folder.join("changed"), "abd").unwrap();
        fs::write(folder.join("length"), "abc").unwrap();
        fs::create_dir(folder.join("folder")).unwrap();
        let all = [
            named("kept", 3),
            named("kept", 3),
            named("changed", 3),
            named("length", 4),
            named("folder", 3),
            named("gone", 3),
        ];
        let held = compare(&folder, all).unwrap();
        fs::remove_dir_all(&folder).unwrap();
        let ids = |all: &[Named]| all.iter().map(|n| n.object.clone()).collect::<Vec<_>>();
        assert_eq!(held.kept, 2);
        assert_eq!(ids(&held.damaged), ["changed", "folder", "length"]);
        assert_eq!(ids(&held.lost), ["gone"]);
        assert!(held.unnamed.is_empty() && !held.intact());
    }

    #[test]
    fn a_file_that_goes_while_it_is_looked_at_is_gone() {
        let path = std::env::temp_dir().join(format!("zc-g-{}", std::process::id()));
        fs::write(&path, "abc").unwrap();
        let found = digest_between(&path, || fs::remove_file(&path).unwrap());
        assert_eq!(found.unwrap(), None);
    }

    /// SEC-AUD-006: what is wrong with one file hides nothing about another.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_is_named_and_the_check_goes_on() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!("zc-u-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        let named = |object: &str| {
            let says = Referred {
                object: object.to_owned(),
                digest: Sha256::digest(b"abc").into(),
                size: 3,
            };
            (0, object.to_owned(), says)
        };
        fs::write(folder.join("a"), "abc").unwrap();
        fs::write(folder.join("b"), "abc").unwrap();
        // The tests do not run as root, which could read it.
        fs::set_permissions(folder.join("a"), fs::Permissions::from_mode(0o000)).unwrap();
        let held = compare(&folder, [named("a"), named("b"), named("c")]).unwrap();
        fs::remove_dir_all(&folder).unwrap();
        let unread: Vec<_> = held.unread.iter().map(|(n, _)| n.object.as_str()).collect();
        assert_eq!(unread, ["a"]);
        assert_eq!((held.kept, held.lost.len()), (1, 1));
        assert!(!held.intact());
    }
}

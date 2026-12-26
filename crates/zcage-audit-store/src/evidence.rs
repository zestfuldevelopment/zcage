//! Whether the evidence that intents name is still there (SEC-AUD-006).
//!
//! A record holds the digest and size of the stored, encrypted file, so this
//! needs no key and reads nothing that is protected.

use crate::Error;
use crate::ages::{self, Ages};
use crate::format::FORMAT_FILE;
use crate::scan;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, TryLockError};
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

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

/// What a store says of evidence that expired. Records are noted in the order in
/// which they are stored, so an intent comes before the expiry of what it names.
#[derive(Clone, Debug, Default)]
pub struct Expiries {
    ages: Ages,
    /// The place and time of each intent that names each piece.
    got: HashMap<String, Vec<(usize, Duration)>>,
    /// The pieces whose expiry is recorded, and whether that was too early: the
    /// evidence was younger than the time that the record states.
    stated: HashMap<String, bool>,
}

impl Expiries {
    pub fn note(&mut self, record: &Value) {
        let place = self.ages.note(record);
        let at = || ages::ingested_at(record);
        if let Some(says) = referred(record) {
            if let Some(at) = at() {
                self.got.entry(says.object).or_default().push((place, at));
            }
            return;
        }
        if record["event_type"] != "evidence.expired" {
            return;
        }
        let body = &record["body"];
        let Some(object) = body["evidence"]["value"]["object"].as_str() else {
            return;
        };
        let kept = || {
            let days = body["retention_days"]["value"].as_u64()?;
            Some(Duration::from_secs(days.checked_mul(86_400)?))
        };
        // Without one of the three nobody can say that it was too early. An
        // intent whose age is not known yet was not due, unless the computer
        // has been on for long enough since.
        let early = || {
            let (named, kept, at) = (self.got.get(object)?, kept()?, at()?);
            let due = |&(intent, got)| {
                let from = self.ages.counts_from(intent, got);
                let due = from.and_then(|from| from.checked_add(kept));
                self.ages.passed(intent) >= kept || due.is_some_and(|due| at >= due)
            };
            Some(!named.iter().all(due))
        };
        let early = early() == Some(true);
        *self.stated.entry(object.to_owned()).or_default() |= early;
    }
}

/// A time as the collector writes it, in UTC with up to nine digits after the
/// point, since 1970. The days are Howard Hinnant's `days_from_civil`.
pub(crate) fn moment(text: &str) -> Option<Duration> {
    let (whole, part) = match text.strip_suffix('Z')?.split_once('.') {
        Some((whole, part)) => (whole, part),
        None => (text.strip_suffix('Z')?, "0"),
    };
    let shape = b"0000-00-00T00:00:00";
    let digit = |c: u8| c.is_ascii_digit();
    let fits = |(&c, &s): (&u8, &u8)| if s == b'0' { digit(c) } else { c == s };
    let is_time = whole.len() == shape.len() && whole.as_bytes().iter().zip(shape).all(fits);
    let is_part = (1..=9).contains(&part.len()) && part.bytes().all(digit);
    if !is_time || !is_part {
        return None;
    }
    let number = |from: usize, to: usize| whole[from..to].parse::<u64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let in_range = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if year < 1970 || !in_range {
        return None;
    }
    let year = year - u64::from(month <= 2);
    let (era, year) = (year / 400, year % 400);
    let day = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + year * 365 + year / 4 - year / 100 + day - 719_468;
    let nanos = format!("{part:0<9}").parse().ok()?;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    Some(Duration::new(seconds, nanos))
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
    /// No file is there, and it is recorded that it expired.
    pub expired: u64,
    /// No file is there, and nothing says why.
    pub lost: Vec<Named>,
    /// The file is not the one that the record says, also if it expired.
    pub damaged: Vec<Named>,
    /// It is recorded that it expired, and the file is still there.
    pub unfinished: Vec<Named>,
    /// It is recorded that it expired when it was younger than the time that the
    /// same record states.
    pub early: Vec<Named>,
    /// Names in the folder that no record holds, such as what a crash left.
    pub unnamed: Vec<String>,
    /// The file could not be looked at, with the error.
    pub unread: Vec<(Named, String)>,
}

impl Held {
    /// Every file that a record names is there and right, or expired when it was
    /// old enough.
    pub fn intact(&self) -> bool {
        self.lost.is_empty()
            && self.damaged.is_empty()
            && self.early.is_empty()
            && self.unread.is_empty()
    }
}

/// The names in the folder of evidence.
pub fn names(folder: &Path) -> io::Result<Vec<String>> {
    fs::read_dir(folder)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect()
}

/// Reads the folder of evidence and changes nothing in it. `intents` are each
/// intent's sender and event ID, with what it names. `expiries` has noted the
/// same records.
pub fn compare(
    folder: &Path,
    intents: impl IntoIterator<Item = (u32, String, Referred)>,
    expiries: &Expiries,
) -> io::Result<Held> {
    let listed = names(folder)?;
    let held = compare_listed(folder, listed, intents, expiries, || true)?;
    Ok(held.expect("nothing stops it"))
}

/// Like [`compare`], for a folder that is written to meanwhile: only the files
/// in `listed` can be unnamed, so list them before anybody can add one, and
/// after `intents` are all read. Asks `go_on` before each file that it reads,
/// and gives `None` if that says no. **A folder that goes away meanwhile is an
/// error:** its files are not called lost.
pub fn compare_listed(
    folder: &Path,
    listed: Vec<String>,
    intents: impl IntoIterator<Item = (u32, String, Referred)>,
    expiries: &Expiries,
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
        let expired = expiries.stated.get(&object);
        // Looked at after the file, so that a file is called lost only while its
        // folder is still there.
        if matches!(found, Ok(None)) && expired.is_none() && !folder.is_dir() {
            let why = "the folder of evidence went away during the check";
            return Err(io::Error::new(io::ErrorKind::NotFound, why));
        }
        for (sender, event_id, says) in intents {
            let of = Named {
                sender,
                event_id,
                object: object.clone(),
            };
            if expired == Some(&true) {
                held.early.push(of.clone());
            }
            match &found {
                Err(e) => held.unread.push((of, e.to_string())),
                Ok(None) if expired.is_some() => held.expired += 1,
                Ok(None) => held.lost.push(of),
                Ok(Some(found)) if *found != Some((says.digest, says.size)) => {
                    held.damaged.push(of);
                }
                Ok(Some(_)) if expired.is_some() => held.unfinished.push(of),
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
    let Some(file) = there(open(path))? else {
        return Ok(None);
    };
    // Something else can have taken its place since the look.
    if !file.metadata()?.is_file() {
        return Ok(Some(None));
    }
    let mut content = Vec::new();
    file.take(LONGEST_FILE).read_to_end(&mut content)?;
    let length = content.len() as u64;
    Ok(Some(Some((Sha256::digest(&content).into(), length))))
}

/// Opens a file of evidence without following a link and without waiting for
/// whoever would write into a pipe.
#[cfg(unix)]
fn open(path: &Path) -> io::Result<File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
}

#[cfg(not(unix))]
fn open(path: &Path) -> io::Result<File> {
    File::open(path)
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
    let mut expiries = Expiries::default();
    let mut note = |sender, record: &[u8]| {
        // It was read as a record, so it is JSON.
        let Ok(record) = serde_json::from_slice::<Value>(record) else {
            return;
        };
        expiries.note(&record);
        if let (Some(says), Some(event_id)) = (referred(&record), record["event_id"].as_str()) {
            intents.push((sender, event_id.to_owned(), says));
        }
    };
    let scanned = scan::scan_with(store, &mut note)?;
    Ok((
        crate::check::report(&scanned),
        compare(evidence, intents, &expiries)?,
    ))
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
        let held = compare_listed(
            &folder,
            listed.clone(),
            all.clone(),
            &Expiries::default(),
            || true,
        );
        assert_eq!(held.unwrap().unwrap().unnamed, ["before"]);
        let mut asked = 0;
        let held = compare_listed(&folder, listed, all, &Expiries::default(), || {
            asked += 1;
            asked < 2
        });
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!((held.unwrap(), asked), (None, 2));
    }

    /// SEC-AUD-006: it was moved in the middle of the check. A file that was
    /// gone before is lost only as long as the folder is there.
    #[test]
    fn a_folder_that_goes_away_fails_the_check_and_loses_no_file() {
        let top = std::env::temp_dir().join(format!("zc-w-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        let [folder, moved] = ["ev", "moved"].map(|name| top.join(name));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("b"), "abc").unwrap();
        fs::write(folder.join("c"), "abc").unwrap();
        let named = |object: &str| {
            let says = Referred {
                object: object.to_owned(),
                digest: Sha256::digest(b"abc").into(),
                size: 3,
            };
            (0, object.to_owned(), says)
        };
        // "a" is gone from the start.
        let all = ["a", "b", "c"].map(named);
        let check = |move_at: u32| {
            let mut asked = 0;
            let listed = names(&folder).unwrap();
            compare_listed(&folder, listed, all.clone(), &Expiries::default(), || {
                asked += 1;
                if asked == move_at {
                    fs::rename(&folder, &moved).unwrap();
                }
                true
            })
        };
        // All there is: one file is lost.
        let held = check(0).unwrap().unwrap();
        assert_eq!((held.lost.len(), held.kept), (1, 2), "{held:?}");
        let failed = check(3);
        fs::remove_dir_all(&top).unwrap();
        let why = failed.as_ref().err().map(ToString::to_string);
        assert!(
            why.is_some_and(|why| why.contains("went away")),
            "{failed:?}"
        );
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
        let held = compare(&folder, all, &Expiries::default()).unwrap();
        fs::remove_dir_all(&folder).unwrap();
        let ids = |all: &[Named]| all.iter().map(|n| n.object.clone()).collect::<Vec<_>>();
        assert_eq!(held.kept, 2);
        assert_eq!(ids(&held.damaged), ["changed", "folder", "length"]);
        assert_eq!(ids(&held.lost), ["gone"]);
        assert!(held.unnamed.is_empty() && !held.intact());
    }

    fn expiry(object: &str, at: &str, days: u64) -> Value {
        json!({
            "event_type": "evidence.expired",
            "ingestion": { "ingested_at": at },
            "body": {
                "evidence": { "value": { "object": object } },
                "retention_days": { "value": days },
            },
        })
    }

    /// SEC-AUD-006: two records name one file. An expiry was too early unless
    /// both were due, in whichever order the log has them.
    #[test]
    fn an_expiry_of_a_file_that_two_intents_name_waits_for_both() {
        let id = "0".repeat(32);
        let digest = format!("sha256:{}", "a0".repeat(32));
        let early = |days: [u8; 2], at: &str| {
            let mut expiries = Expiries::default();
            for day in days {
                let mut record = intent(&id, &digest);
                let got = format!("2026-01-{day:02}T00:00:00Z");
                record["ingestion"] = json!({ "ingested_at": got });
                expiries.note(&record);
            }
            expiries.note(&expiry(&id, at, 1));
            expiries.stated[&id]
        };
        for days in [[1, 3], [3, 1]] {
            assert!(early(days, "2026-01-02T12:00:00Z"), "{days:?}");
            assert!(!early(days, "2026-01-04T00:00:00Z"), "{days:?}");
        }
    }

    /// What a correction of the clock makes younger is due later, and an expiry
    /// before that was too early.
    #[test]
    fn an_expiry_counts_from_where_the_clock_readings_put_the_intent() {
        let id = "0".repeat(32);
        let reading = |at, since: u64| {
            json!({
                "event_type": "clock.read",
                "producer": { "role": "collector" },
                "ingestion": { "ingested_at": at },
                "body": {
                    "boot_id": { "value": id },
                    "since_boot_ms": { "value": since },
                },
            })
        };
        let early = |expired_at| {
            let mut expiries = Expiries::default();
            expiries.note(&reading("2026-01-01T00:00:00Z", 0));
            let digest = format!("sha256:{}", "a0".repeat(32));
            let mut record = intent(&id, &digest);
            record["ingestion"] = json!({ "ingested_at": "2026-01-01T00:01:00Z" });
            expiries.note(&record);
            expiries.note(&reading("2026-03-01T00:00:00Z", 3_600_000));
            expiries.note(&expiry(&id, expired_at, 1));
            expiries.stated[&id]
        };
        assert!(early("2026-03-01T23:59:59Z"));
        assert!(!early("2026-03-02T00:00:00Z"));
    }

    /// Where the time of day says too little, the time that the computer was on
    /// counts, and only up to the expiry: what it ran afterwards must not make
    /// an early expiry look right.
    #[test]
    fn the_time_on_counts_only_up_to_the_expiry() {
        let id = "0".repeat(32);
        let reading = |since: u64| {
            json!({
                "event_type": "clock.read",
                "producer": { "role": "collector" },
                "ingestion": { "ingested_at": "2026-01-01T00:00:00Z" },
                "body": {
                    "boot_id": { "value": id },
                    "since_boot_ms": { "value": since * 1000 },
                },
            })
        };
        let early = |on_before_it: u64| {
            let mut expiries = Expiries::default();
            let digest = format!("sha256:{}", "a0".repeat(32));
            let mut record = intent(&id, &digest);
            record["ingestion"] = json!({ "ingested_at": "2026-01-01T00:00:00Z" });
            expiries.note(&record);
            expiries.note(&reading(0));
            expiries.note(&reading(on_before_it));
            expiries.note(&expiry(&id, "2026-01-01T00:00:00Z", 1));
            expiries.note(&reading(100_000));
            expiries.stated[&id]
        };
        assert!(early(86_399));
        assert!(!early(86_400));
    }

    /// The table of the design: what the file is, against what the store says.
    #[test]
    fn expired_lost_damaged_and_unfinished_are_told_apart() {
        let folder = std::env::temp_dir().join(format!("zc-x-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        let ids: Vec<_> = (0..6).map(|n| format!("{n:032x}")).collect();
        let [kept, gone, lost, still, changed, early] = &ids[..] else {
            unreachable!()
        };
        let sum = Sha256::digest(b"abc");
        let digest: String = sum.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut expiries = Expiries::default();
        let mut intents = Vec::new();
        for id in &ids {
            let mut record = intent(id, &format!("sha256:{digest}"));
            record["ingestion"] = json!({ "ingested_at": "2026-01-01T00:00:00.5Z" });
            expiries.note(&record);
            intents.push((0, id.clone(), referred(&record).unwrap()));
        }
        for id in [gone, still, changed] {
            expiries.note(&expiry(id, "2026-01-02T00:00:00.500000000Z", 1));
        }
        expiries.note(&expiry(early, "2026-01-02T00:00:00.499999999Z", 1));
        for (id, content) in [(kept, "abc"), (still, "abc"), (changed, "abd")] {
            fs::write(folder.join(id), content).unwrap();
        }
        let held = compare(&folder, intents.clone(), &expiries).unwrap();
        let named = |all: &[Named]| all.iter().map(|n| n.object.clone()).collect::<Vec<_>>();
        assert_eq!((held.kept, held.expired), (1, 2));
        assert_eq!(named(&held.lost), std::slice::from_ref(lost));
        assert_eq!(named(&held.unfinished), std::slice::from_ref(still));
        assert_eq!(named(&held.damaged), std::slice::from_ref(changed));
        assert_eq!(named(&held.early), std::slice::from_ref(early));

        // What expired when it should, or is about to be deleted, is no fault.
        // What went too early is.
        let only = |ids: &[&String]| {
            let some = intents.iter().filter(|(_, id, _)| ids.contains(&id));
            compare(&folder, some.cloned(), &expiries).unwrap().intact()
        };
        assert!(only(&[kept, gone, still]));
        for wrong in [lost, changed, early] {
            assert!(!only(&[wrong]), "{wrong}");
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_time_is_read_as_it_was_written_and_nothing_else_is() {
        for (text, seconds, nanos) in [
            ("1970-01-01T00:00:00Z", 0, 0),
            ("2000-02-29T23:59:59.000000001Z", 951_868_799, 1),
            ("2026-01-01T00:00:00.5Z", 1_767_225_600, 500_000_000),
            ("2100-03-01T00:00:00.000Z", 4_107_542_400, 0),
        ] {
            assert_eq!(moment(text), Some(Duration::new(seconds, nanos)), "{text}");
        }
        for wrong in [
            "",
            "Z",
            "2026-01-01T00:00:00",
            "2026-01-01 00:00:00Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00.0000000001Z",
            "2026-01-01T00:00:00.+1Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "1969-12-31T23:59:59Z",
            "+026-01-01T00:00:00Z",
        ] {
            assert_eq!(moment(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_file_that_goes_while_it_is_looked_at_is_gone() {
        let path = std::env::temp_dir().join(format!("zc-g-{}", std::process::id()));
        fs::write(&path, "abc").unwrap();
        let found = digest_between(&path, || fs::remove_file(&path).unwrap());
        assert_eq!(found.unwrap(), None);
    }

    /// Neither is read, and a pipe with nobody to write into it is not waited
    /// for.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pipe_or_a_link_that_takes_a_files_place_is_not_read() {
        use rustix::fs::{CWD, FileType, Mode, mknodat};
        let folder = std::env::temp_dir().join(format!("zc-p-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        let [path, other] = ["a", "b"].map(|name| folder.join(name));
        fs::write(&path, "abc").unwrap();
        fs::write(&other, "abc").unwrap();
        let found = digest_between(&path, || {
            fs::remove_file(&path).unwrap();
            mknodat(CWD, &path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        });
        assert_eq!(found.unwrap(), Some(None));
        fs::remove_file(&path).unwrap();
        fs::write(&path, "abc").unwrap();
        let found = digest_between(&path, || {
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&other, &path).unwrap();
        });
        fs::remove_dir_all(&folder).unwrap();
        assert!(found.is_err(), "{found:?}");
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
        let held = compare(
            &folder,
            [named("a"), named("b"), named("c")],
            &Expiries::default(),
        )
        .unwrap();
        fs::remove_dir_all(&folder).unwrap();
        let unread: Vec<_> = held.unread.iter().map(|(n, _)| n.object.as_str()).collect();
        assert_eq!(unread, ["a"]);
        assert_eq!((held.kept, held.lost.len()), (1, 1));
        assert!(!held.intact());
    }
}

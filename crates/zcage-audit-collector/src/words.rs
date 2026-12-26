//! The four words with which the installer puts a new store in the place of the
//! one in use, and says what a store holds (SEC-AUD-005, SEC-RES-004).
//! [The design](../../../docs/design/zb-m1-new-store.md) says what each reads,
//! prints and returns.
//!
//! **Each change goes through `step`**, which may end the work there. So a test
//! can stop before every one of them, as a kill would.

use crate::records::{LastRecord, Own};
use crate::service::random;
use crate::usage;
use serde_json::Value;
use std::fs::File;
use std::io;
use std::num::NonZeroU64;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zcage_audit_store::{Error, Lock, Store};

/// What a new store needs on the disk: two segments that are allocated whole,
/// and a MiB for the rest.
pub const NEEDED: u64 = 129 << 20;
/// What the old store keeps behind the end of its last segment until its last
/// records are written.
const KEPT: u64 = 64 << 10;

/// Why a word was not done. [`code`](Stop::code) is the number that the program
/// returns.
#[derive(Debug)]
pub enum Stop {
    Failed(String),
    /// The old store can't be read.
    Unread(String),
    NoSpace(String),
}

impl Stop {
    pub fn code(&self) -> u8 {
        match self {
            Stop::Failed(_) => 1,
            Stop::Unread(_) => 3,
            Stop::NoSpace(_) => 4,
        }
    }

    pub fn why(&self) -> &str {
        match self {
            Stop::Failed(why) | Stop::Unread(why) | Stop::NoSpace(why) => why,
        }
    }
}

/// Before each change. An error ends the work there, and nothing is undone.
pub type Step<'a> = &'a mut dyn FnMut() -> io::Result<()>;

fn full(e: &io::Error) -> bool {
    use io::ErrorKind::{QuotaExceeded, StorageFull};
    matches!(e.kind(), StorageFull | QuotaExceeded)
}

fn lost(what: &str, e: io::Error) -> Stop {
    let why = format!("{what}: {e}");
    match full(&e) {
        true => Stop::NoSpace(why),
        false => Stop::Failed(why),
    }
}

fn of_store(what: &str, e: Error) -> Stop {
    match e {
        Error::Io(e) => lost(what, e),
        e @ (Error::Unknown(_) | Error::Unreadable(_)) => Stop::Unread(format!("{what}: {e}")),
        e => Stop::Failed(format!("{what}: {e}")),
    }
}

/// `<free> <back> <needed>` in bytes: what this user can still write below
/// `place`, what the store in `old` could give back, and what a new one needs.
/// Only names and sizes are read, and nothing changes. A quota is not seen.
pub fn space(old: &Path, place: &Path) -> Result<String, Stop> {
    let found = rustix::fs::statvfs(place).map_err(|e| lost("the space", e.into()))?;
    let free = found.f_bavail.saturating_mul(found.f_frsize);
    let back = zcage_audit_store::spare(old, KEPT);
    Ok(format!("{free} {back} {NEEDED}"))
}

/// A run of the collector's that writes a few records and ends.
struct Run {
    store: Store,
    epoch: u128,
    sequence: u64,
}

impl Run {
    fn of(store: Store) -> Result<Run, Stop> {
        Ok(Run {
            store,
            epoch: random().map_err(|e| lost("a random number", e))?,
            sequence: 0,
        })
    }

    /// Writes one record. `end` says that it may use what is set aside.
    fn say(
        &mut self,
        step: Step,
        end: bool,
        build: impl FnOnce(&Own) -> Value,
    ) -> Result<(), Stop> {
        self.sequence += 1;
        let at = SystemTime::now().duration_since(UNIX_EPOCH);
        let record = build(&Own {
            event_id: random().map_err(|e| lost("a random number", e))?,
            epoch: self.epoch,
            sequence: self.sequence,
            at: at.unwrap_or_default(),
            log_position: self.store.next_position(),
        });
        step().map_err(|e| lost("a record", e))?;
        let kept = match end {
            true => self.store.append_end(user(), &record),
            false => self.store.append(user(), &record),
        };
        kept.map(drop).map_err(|e| of_store("a record", e))
    }
}

fn user() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A new store is made, and the old one is locked until this is dropped.
pub struct Made {
    /// `<new ID> <read|unread> <kept|empty>`.
    pub line: String,
    _old: Option<Lock>,
}

/// What `next` found in the old store.
struct Found {
    last: LastRecord,
    /// The log position of the last record, 0 without one.
    end: u64,
    /// The file of usage doesn't have what the store does: a record that counts
    /// against a member is not taken off, or it has taken off more than there
    /// is.
    behind: bool,
}

/// Whether a record may count against a member's allowance: each but those of
/// the collector's about nobody, with which it begins and ends its runs, reads
/// its clocks and says that evidence expired.
fn of_a_member(record: &Value) -> bool {
    let kind = record["event_type"].as_str().unwrap_or_default();
    let own = [
        "producer.epoch_started",
        "producer.epoch_closed",
        "store.began",
        "clock.read",
        "evidence.expired",
    ];
    !(record["producer"]["role"] == "collector" && own.contains(&kind))
}

/// Reads the old store to its end. The file of usage counts for the store with
/// its ID up to a position, and says nothing of another.
fn look(old: &Path, taken: Option<(u128, u64)>) -> Result<Found, Error> {
    let id = u128::from_be_bytes(zcage_audit_store::identity(old)?);
    let through = taken.filter(|&(store, _)| store == id).map_or(0, |t| t.1);
    let mut found = Found {
        last: LastRecord::None,
        end: 0,
        behind: false,
    };
    zcage_audit_store::read(old, |_, bytes| {
        // The store takes only records with a position.
        let record: Value = serde_json::from_slice(bytes).unwrap_or_default();
        let position = record["ingestion"]["log_position"]
            .as_u64()
            .unwrap_or_default();
        found.behind |= position > through && of_a_member(&record);
        found.last = LastRecord::At {
            position,
            digest: zcage_audit_store::record_digest(bytes),
        };
    })?;
    if let LastRecord::At { position, .. } = found.last {
        found.end = position;
    }
    found.behind |= through > found.end;
    Ok(found)
}

/// Makes the new store in the empty folders `records` and `evidence`, after the
/// one in `old`, which stays as it is. `give_back` has the old one give its
/// unused space back first. `broken` goes on if it can't be read. **The last
/// change** is to the file of usage in `usage`, if allowances have to begin
/// empty.
pub fn next(
    old: &Path,
    records: &Path,
    evidence: &Path,
    usage: &Path,
    give_back: bool,
    broken: bool,
    step: Step,
) -> Result<Made, Stop> {
    let lock = match zcage_audit_store::lock(old) {
        Ok(lock) => Some(lock),
        Err(Error::InUse) => return Err(Stop::Failed("the old store is in use".into())),
        // What can't be opened has no writer of this user's.
        Err(_) if broken => None,
        Err(e) => return Err(Stop::Unread(format!("the old store: {e}"))),
    };
    let taken = usage::taken(usage);
    let found = match look(old, taken) {
        Ok(found) => Some(found),
        Err(_) if broken => None,
        Err(e) => return Err(Stop::Unread(format!("the old store: {e}"))),
    };
    // The collector opens its store to write to it. One that it can't is as
    // broken as one that it can't read, although its end is known.
    let good = match &found {
        Some(found) => match zcage_audit_store::goes_on(old, found.end) {
            Ok(()) => true,
            Err(_) if broken => false,
            Err(e) => {
                let why = format!("the old store can't be written to: {e}");
                return Err(Stop::Unread(why));
            }
        },
        None => false,
    };
    let previous = zcage_audit_store::identity(old).ok();
    let previous = previous.map(u128::from_be_bytes);
    if give_back {
        step().map_err(|e| lost("the old store's space", e))?;
        let given = zcage_audit_store::give_back(old, KEPT);
        if let Err(e) = given
            && !broken
        {
            return Err(lost("the old store's space", e));
        }
    }

    step().map_err(|e| lost("the new store", e))?;
    Store::init(records).map_err(|e| of_store("the new store", e))?;
    step().map_err(|e| lost("the new evidence", e))?;
    crate::evidence::Files::init(evidence)
        .map_err(|e| Stop::Failed(format!("the new evidence: {e}")))?;
    step().map_err(|e| lost("the new store", e))?;
    let (store, _) = Store::open(records).map_err(|e| of_store("the new store", e))?;
    let mut run = Run::of(store)?;
    run.say(step, false, |own| own.started(None))?;
    let last = found.as_ref().map_or(LastRecord::Unknown, |f| f.last);
    run.say(step, false, |own| own.began(previous, last))?;
    run.say(step, true, Own::closed)?;
    // The next segment has to be there, or the collector starts without room.
    if !run.store.room() {
        return Err(Stop::NoSpace("there is no space for the new store".into()));
    }
    let id = u128::from_be_bytes(run.store.id());
    drop(run);
    for folder in [records, evidence] {
        let synced = File::open(folder).and_then(|folder| folder.sync_all());
        synced.map_err(|e| lost("the new store", e))?;
    }

    let behind = found.as_ref().is_none_or(|f| f.behind);
    // A file that is missing or not understood stays, and is empty as it is.
    let kept = taken.is_some() && !behind;
    if taken.is_some() && behind {
        step().map_err(|e| lost("the file of usage", e))?;
        usage::empty_all(usage).map_err(|e| lost("the file of usage", e))?;
    }
    let read = if good { "read" } else { "unread" };
    let kept = if kept { "kept" } else { "empty" };
    Ok(Made {
        line: format!("{id:032x} {read} {kept}"),
        _old: lock,
    })
}

/// Writes the last records of a store that was replaced and gives back the space
/// that it doesn't use. It can be done again: a store that ends like this gets
/// no further run.
pub fn close(old: &Path, step: Step) -> Result<(), Stop> {
    let mut ended = false;
    step().map_err(|e| lost("the old store", e))?;
    let (store, report) = Store::open_replaced(old, |_, bytes| {
        let record: Value = serde_json::from_slice(bytes).unwrap_or_default();
        // Of the last record, when all are read.
        ended = record["event_type"] == "producer.epoch_closed"
            && record["producer"]["role"] == "collector"
            && record["body"]["reason"]["value"] == "new_store";
    })
    .map_err(|e| of_store("the old store", e))?;
    let latest = report.sessions.iter().rev().find(|s| s.role == "collector");
    let whole = latest.is_some_and(|run| run.complete());
    if !(ended && whole) {
        let previous = latest.and_then(|run| {
            let epoch = u128::from_str_radix(&run.epoch.replace('-', ""), 16).ok()?;
            Some((epoch, NonZeroU64::new(run.last)?))
        });
        let mut run = Run::of(store)?;
        run.say(step, false, |own| own.started(previous))?;
        run.say(step, true, Own::replaced)?;
    }
    step().map_err(|e| lost("the old store's space", e))?;
    zcage_audit_store::give_back(old, 0).map_err(|e| lost("the old store's space", e))
}

/// `<records> <first day> <last day> <pieces of evidence>`, with `-` for no day.
/// Nothing is locked or changed, so the store may be in use.
pub fn about(records: &Path, evidence: &Path) -> Result<String, Stop> {
    let unread = |e: Error| Stop::Unread(e.to_string());
    let mut many = 0u64;
    let mut days: Option<(String, String)> = None;
    zcage_audit_store::read(records, |_, bytes| {
        many += 1;
        let record: Value = serde_json::from_slice(bytes).unwrap_or_default();
        let at = record["ingestion"]["ingested_at"].as_str();
        let Some(day) = at.and_then(|at| at.get(..10)).filter(|day| is_day(day)) else {
            return;
        };
        // Not the first and the last record's: a clock can be set back.
        let (first, last) = days.get_or_insert_with(|| (day.to_owned(), day.to_owned()));
        if day < first.as_str() {
            day.clone_into(first);
        }
        if day > last.as_str() {
            day.clone_into(last);
        }
    })
    .map_err(unread)?;
    let pieces = zcage_audit_store::pieces(evidence).map_err(unread)?;
    let (first, last) = match (many, days) {
        (0, _) => ("-".to_owned(), "-".to_owned()),
        (_, Some(days)) => days,
        (_, None) => return Err(Stop::Unread("no record says when it came".into())),
    };
    Ok(format!("{many} {first} {last} {pieces}"))
}

fn is_day(text: &str) -> bool {
    text.len() == 10
        && text.bytes().enumerate().all(|(at, b)| match at {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
}

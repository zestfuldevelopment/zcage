//! The one writer of a store.
//!
//! It writes one record at a time and syncs it before the next, so only the last
//! record of a store can be unfinished. It never cuts or rewrites a segment.

use crate::format::{self, FORMAT_FILE, HEADER, Header, MAX_NUMBER, MAX_RECORD, NEW_FILE};
use crate::record::{self, Bad};
use crate::scan::{self, Scanned};
use crate::{Error, Report, check};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// What became of a record. Each but [`Appended::Refused`] gives its log
/// position and says that the record is on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appended {
    Stored(u64),
    /// The sender had sent it before. Nothing was written.
    Again(u64),
    /// The sender has another record under this event ID. Both are kept.
    Conflicting(u64),
    /// Only from [`Store::append_if`]: the store does not have the record, and
    /// the caller did not allow it. Nothing was written.
    Refused,
}

/// A record's digest without `ingestion`, and its log position.
type Held = ([u8; 32], u64);

pub struct Store {
    dir: PathBuf,
    /// Held so that one process writes the store.
    _lock: File,
    id: [u8; 16],
    segment: Option<Segment>,
    next_position: u64,
    /// Every record, by sender and event ID.
    held: HashMap<(u32, String), Vec<Held>>,
    /// A sync failed.
    stopped: bool,
    limit: u64,
    #[cfg(test)]
    fault: Option<tests::Fault>,
}

struct Segment {
    number: u64,
    file: File,
    /// Where its good data ends.
    length: u64,
    /// It may have bytes past `length`, so nothing more may be written to it.
    cut: bool,
}

/// Which half of making a change durable failed.
enum Failed {
    Write(io::Error),
    Sync(io::Error),
}

impl Store {
    /// Makes an empty store in `dir`, which must be absent or empty. Only an
    /// installation does this. Nothing else creates a store, so a deleted one
    /// does not come back empty.
    pub fn init(dir: &Path) -> Result<(), Error> {
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {
                let parent = dir.parent().filter(|p| !p.as_os_str().is_empty());
                sync_folder(parent.unwrap_or(Path::new(".")))?;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if fs::read_dir(dir)?.next().is_some() {
                    return Err(Error::Unknown(format!("{dir:?} is not empty")));
                }
                fs::set_permissions(dir, Permissions::from_mode(0o700))?;
            }
            Err(e) => return Err(e.into()),
        }
        let mut id = [0; 16];
        File::open("/dev/urandom")?.read_exact(&mut id)?;
        match create(dir, FORMAT_FILE, format::format_file(&id).as_bytes()) {
            Ok(_) => Ok(()),
            Err(Failed::Write(e) | Failed::Sync(e)) => Err(e.into()),
        }
    }

    /// Opens the store to write to it, and says what it holds. The whole store is
    /// read first, and nothing is written to one that is not understood
    /// (SEC-CFG-002).
    pub fn open(dir: &Path) -> Result<(Store, Report), Error> {
        Store::open_with(dir, |_, _| {})
    }

    /// As [`open`](Store::open), and hands each record to `visit`, with its
    /// sender, in the order of the log. What it was given counts only if the
    /// store opens.
    pub fn open_with(
        dir: &Path,
        mut visit: impl FnMut(u32, &[u8]),
    ) -> Result<(Store, Report), Error> {
        scan::identity(dir)?;
        let lock = File::open(dir.join(FORMAT_FILE))?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::InUse,
            TryLockError::Error(e) => e.into(),
        })?;
        let scanned = scan::scan_with(dir, &mut visit)?;
        let report = check::report(&scanned);
        let Scanned {
            store: id,
            records,
            last,
            ..
        } = scanned;
        let after = records.iter().map(|(_, r)| r.position.saturating_add(1));
        let first = last.as_ref().map(|l| l.first);
        let next_position = after.chain(first).max().unwrap_or(1);
        let segment = match last {
            None => None,
            Some(last) => {
                let path = dir.join(format::segment_name(last.number));
                let file = OpenOptions::new().append(true).open(path)?;
                // What was just read may not be on disk yet, and a record that is
                // sent again is acknowledged from it.
                file.sync_all()?;
                Some(Segment {
                    number: last.number,
                    file,
                    length: last.end,
                    cut: last.cut,
                })
            }
        };
        sync_folder(dir)?;
        let mut held: HashMap<_, Vec<_>> = HashMap::new();
        for (sender, record) in records {
            let same_id = held.entry((sender, record.event_id)).or_default();
            same_id.push((record.content, record.position));
        }
        let store = Store {
            dir: dir.to_owned(),
            _lock: lock,
            id,
            segment,
            next_position,
            held,
            stopped: false,
            limit: format::SEGMENT_LIMIT,
            #[cfg(test)]
            fault: None,
        };
        Ok((store, report))
    }

    /// Whether a sync has failed. The store takes nothing more until it is
    /// opened again.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// The store's own ID, as in its `format` file.
    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    /// The log position that the next new record must carry.
    pub fn next_position(&self) -> u64 {
        self.next_position
    }

    /// Whether the store has two records of `sender` under this event ID, so
    /// that neither can be taken for what happened.
    pub fn disputed(&self, sender: u32, event_id: &str) -> bool {
        let key = (sender, event_id.to_owned());
        self.held.get(&key).is_some_and(|all| all.len() > 1)
    }

    /// Whether this record of `sender`'s is here already, so that
    /// [`append`](Store::append) would not write it again.
    pub fn holds(&self, sender: u32, record: &Value) -> bool {
        let bytes = record.to_string().into_bytes();
        record::facts(&bytes).is_ok_and(|facts| {
            let key = (sender, facts.event_id);
            self.position(&key, &facts.content).is_some()
        })
    }

    fn position(&self, key: &(u32, String), content: &[u8; 32]) -> Option<u64> {
        let same = self.held.get(key)?.iter().find(|(c, _)| c == content);
        same.map(|&(_, position)| position)
    }

    /// Keeps a record that the user `sender` sent. It is on disk when this
    /// returns `Ok`.
    ///
    /// Its `ingestion.log_position` must be [`next_position`](Store::next_position),
    /// unless the same sender sent it before. Two records are the same when they
    /// differ in `ingestion` only.
    pub fn append(&mut self, sender: u32, record: &Value) -> Result<Appended, Error> {
        self.append_if(sender, record, |_| true)
    }

    /// As [`append`](Store::append), but a record that the store does not have
    /// is written only if `allowed` says so. It is not asked about one that is
    /// there, nor by a store that can take nothing, so a refusal always means
    /// that the record is nowhere in the store.
    pub fn append_if(
        &mut self,
        sender: u32,
        record: &Value,
        allowed: impl FnOnce(&Store) -> bool,
    ) -> Result<Appended, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if self.next_position > MAX_NUMBER {
            return Err(Error::Record("no log position is left".into()));
        }
        let bytes = record.to_string().into_bytes();
        if bytes.len() > MAX_RECORD {
            return Err(Error::Record("it is too long".into()));
        }
        let facts = record::facts(&bytes).map_err(|bad| {
            Error::Record(match bad {
                Bad::Version => "another schema version".into(),
                Bad::Not(what) => what.into(),
            })
        })?;
        let key = (sender, facts.event_id);
        if let Some(position) = self.position(&key, &facts.content) {
            return Ok(Appended::Again(position));
        }
        let conflicting = self.held.contains_key(&key);
        let position = self.next_position;
        if facts.position != position {
            return Err(Error::Record("its log position is not the next one".into()));
        }
        if !allowed(self) {
            return Ok(Appended::Refused);
        }
        self.write(&format::frame(sender, &bytes))?;
        self.next_position += 1;
        let same_id = self.held.entry(key).or_default();
        same_id.push((facts.content, position));
        Ok(match conflicting {
            true => Appended::Conflicting(position),
            false => Appended::Stored(position),
        })
    }

    /// Writes one frame and syncs it.
    fn write(&mut self, frame: &[u8]) -> Result<(), Error> {
        let takes = |s: &Segment| {
            let fits = s.length + frame.len() as u64 <= self.limit;
            !s.cut && (fits || s.length == HEADER as u64)
        };
        let mut segment = match self.segment.take() {
            Some(segment) if takes(&segment) => segment,
            before => match self.start_segment(before.as_ref()) {
                Ok(segment) => segment,
                Err(e) => {
                    self.segment = before;
                    return Err(e);
                }
            },
        };
        let result = match self.put(&mut segment.file, frame) {
            // Part of the frame may be there. The next one goes elsewhere.
            Err(e) => {
                segment.cut = true;
                Err(e.into())
            }
            Ok(()) => match self.sync(&segment.file) {
                Err(e) => {
                    self.stopped = true;
                    Err(e.into())
                }
                Ok(()) => {
                    segment.length += frame.len() as u64;
                    Ok(())
                }
            },
        };
        self.segment = Some(segment);
        result
    }

    /// Makes the segment after `before`, whose header says where the good data of
    /// `before` ends and how long it is.
    fn start_segment(&mut self, before: Option<&Segment>) -> Result<Segment, Error> {
        let number = before.map_or(1, |s| s.number + 1);
        if number > MAX_NUMBER {
            return Err(Error::Record("no segment number is left".into()));
        }
        let previous_length = match before {
            None => 0,
            Some(before) => {
                // The length that the header gives must be on disk before it is.
                if before.cut
                    && let Err(e) = self.sync(&before.file)
                {
                    self.stopped = true;
                    return Err(e.into());
                }
                before.file.metadata()?.len()
            }
        };
        let header = format::header(&Header {
            store: self.id,
            number,
            first: self.next_position,
            previous_end: before.map_or(0, |s| s.length),
            previous_length,
        });
        match create(&self.dir, &format::segment_name(number), &header) {
            Ok(file) => Ok(Segment {
                number,
                file,
                length: HEADER as u64,
                cut: false,
            }),
            Err(Failed::Write(e)) => Err(e.into()),
            Err(Failed::Sync(e)) => {
                self.stopped = true;
                Err(e.into())
            }
        }
    }

    fn put(&mut self, file: &mut File, frame: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(tests::Fault::HalfWritten) = self.fault {
            file.write_all(&frame[..frame.len() / 2])?;
            return Err(io::Error::other("the disk is full"));
        }
        file.write_all(frame)
    }

    fn sync(&mut self, file: &File) -> io::Result<()> {
        #[cfg(test)]
        if let Some(tests::Fault::NoSync) = self.fault {
            return Err(io::Error::other("the sync failed"));
        }
        file.sync_data()
    }
}

/// Makes a file that appears under `name` whole or not at all.
fn create(dir: &Path, name: &str, content: &[u8]) -> Result<File, Failed> {
    let making = dir.join(NEW_FILE);
    match fs::remove_file(&making) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(Failed::Write(e)),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(&making).map_err(Failed::Write)?;
    file.write_all(content).map_err(Failed::Write)?;
    file.sync_all().map_err(Failed::Sync)?;
    fs::rename(&making, dir.join(name)).map_err(Failed::Write)?;
    sync_folder(dir).map_err(Failed::Sync)?;
    Ok(file)
}

fn sync_folder(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[derive(Clone, Copy)]
    pub(super) enum Fault {
        HalfWritten,
        NoSync,
    }

    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn made() -> (Folder, Store) {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("zcage-audit-unit-{}-{n}", std::process::id());
        let dir = Folder(std::env::temp_dir().join(name));
        Store::init(&dir.0).unwrap();
        let (store, _) = Store::open(&dir.0).unwrap();
        (dir, store)
    }

    fn record(event: u64, position: u64) -> Value {
        json!({
            "schema_version": crate::RECORD_SCHEMA,
            "event_id": format!("event-{event}"),
            "event_type": "authorization.decision",
            "producer": { "id": "p", "role": "launcher", "epoch": "e", "sequence": event },
            "ingestion": { "log_position": position },
        })
    }

    fn keep(store: &mut Store, event: u64) -> Result<Appended, Error> {
        store.append(1, &record(event, store.next_position()))
    }

    #[test]
    fn a_full_segment_is_followed_by_the_next() {
        let (dir, mut store) = made();
        store.limit = 600;
        for event in 1..=10 {
            keep(&mut store, event).unwrap();
        }
        drop(store);
        let count = fs::read_dir(&dir.0).unwrap().count();
        assert!(count > 3, "{count}");
        let (mut store, report) = Store::open(&dir.0).unwrap();
        assert_eq!(report.records, 10);
        assert!(report.missing.is_empty() && report.interrupted.is_empty());
        assert_eq!(keep(&mut store, 1).unwrap(), Appended::Again(1));
        assert_eq!(keep(&mut store, 11).unwrap(), Appended::Stored(11));
    }

    #[test]
    fn a_failed_write_is_never_followed_in_the_same_segment() {
        let (dir, mut store) = made();
        keep(&mut store, 1).unwrap();
        store.fault = Some(Fault::HalfWritten);
        assert!(matches!(keep(&mut store, 2), Err(Error::Io(_))));
        store.fault = None;
        // It was not acknowledged, so it is not held.
        assert_eq!(keep(&mut store, 2).unwrap(), Appended::Stored(2));
        drop(store);
        let report = check(&dir.0).unwrap();
        assert_eq!((report.records, report.interrupted.len()), (2, 1));
        assert!(report.missing.is_empty());
        assert_eq!(report.interrupted[0].segment, 1);
    }

    fn check(dir: &Path) -> Result<Report, Error> {
        crate::check(dir)
    }

    #[test]
    fn after_a_failed_sync_nothing_more_is_written_or_acknowledged() {
        let (dir, mut store) = made();
        keep(&mut store, 1).unwrap();
        store.fault = Some(Fault::NoSync);
        assert!(matches!(keep(&mut store, 2), Err(Error::Io(_))));
        store.fault = None;
        assert!(store.stopped());
        let size = || {
            fs::metadata(dir.0.join("segment-0000000000000001"))
                .unwrap()
                .len()
        };
        let before = size();
        // Not even a record that is already on disk.
        for event in [1, 2, 3] {
            assert!(matches!(keep(&mut store, event), Err(Error::Stopped)));
        }
        assert_eq!(size(), before);
    }

    /// A record of one of two runs: the collector's (role `collector`) or a
    /// launcher's inside it.
    fn of_run(run: u64, role: &str, sequence: u64, kind: &str, position: u64) -> Value {
        let number = run * 100 + u64::from(role == "launcher") * 10 + sequence;
        json!({
            "schema_version": crate::RECORD_SCHEMA,
            "event_id": format!("event-{number}"),
            "event_type": kind,
            "producer": {
                "id": role,
                "role": role,
                "epoch": format!("run-{run}"),
                "sequence": sequence,
            },
            "ingestion": { "log_position": position },
        })
    }

    struct Written {
        /// The segment and length after each record, in order.
        records: Vec<(u64, u64)>,
        /// How many records there were at the end of each collector session.
        ends: Vec<usize>,
        /// The segment with an interrupted write, and where it starts there.
        junk: Option<(u64, u64)>,
    }

    fn two_runs(store: &mut Store, interrupt: bool) -> Written {
        let mut written = Written {
            records: Vec::new(),
            ends: Vec::new(),
            junk: None,
        };
        let at = |store: &Store| {
            let segment = store.segment.as_ref().unwrap();
            (segment.number, segment.length)
        };
        for run in 1..=2 {
            let steps = [
                ("collector", 1, "producer.epoch_started"),
                ("launcher", 1, "producer.epoch_started"),
                ("launcher", 2, "authorization.decision"),
                ("launcher", 3, "producer.epoch_closed"),
                ("collector", 2, "producer.epoch_closed"),
            ];
            for (role, sequence, kind) in steps {
                let record = of_run(run, role, sequence, kind, store.next_position());
                if interrupt && run == 2 && kind == "authorization.decision" {
                    written.junk = Some(at(store));
                    store.fault = Some(Fault::HalfWritten);
                    assert!(store.append(1, &record).is_err());
                    store.fault = None;
                }
                store.append(1, &record).unwrap();
                written.records.push(at(store));
            }
            written.ends.push(written.records.len());
        }
        written
    }

    /// Each file is taken away, and each segment is cut at each byte, alone and
    /// with all that follows it. The check may call what is left complete only
    /// where `README.md` says that a cut is not seen: all that follows the end
    /// of a session of the collector's is gone.
    #[test]
    fn a_store_is_called_complete_only_where_a_cut_is_not_seen() {
        // Two records to a segment, and one, so that a session ends inside a
        // segment and at the end of one.
        for (limit, interrupt) in [(700, false), (700, true), (400, false), (400, true)] {
            let (dir, mut store) = made();
            store.limit = limit;
            let written = two_runs(&mut store, interrupt);
            drop(store);
            let files: BTreeMap<String, Vec<u8>> = fs::read_dir(&dir.0)
                .unwrap()
                .map(|e| e.unwrap())
                .map(|e| {
                    let name = e.file_name().into_string().unwrap();
                    (name, fs::read(e.path()).unwrap())
                })
                .collect();
            let segments = files.len() as u64 - 1;
            assert!(segments >= 4, "{segments}");
            let length = |s: u64| files[&format::segment_name(s)].len() as u64;

            // What is left is all up to `len` of segment `s`.
            let unseen = |s: u64, len: u64| {
                let kept = written.records.iter();
                let kept = kept.filter(|r| **r <= (s, len)).count();
                // A header alone is not such a place: it shows.
                let boundary = written.records.contains(&(s, len));
                let junk = written.junk.is_some_and(|(at, from)| (s, len) > (at, from));
                boundary && !junk && written.ends.contains(&kept)
            };

            let copy = Folder(dir.0.with_extension("copy"));
            let complete = |changed: &BTreeMap<String, Vec<u8>>| {
                let _ = fs::remove_dir_all(&copy.0);
                fs::create_dir(&copy.0).unwrap();
                for (name, bytes) in changed {
                    fs::write(copy.0.join(name), bytes).unwrap();
                }
                crate::check(&copy.0).is_ok_and(|report| report.complete())
            };
            assert_eq!(complete(&files), !interrupt);

            let mut without_format = files.clone();
            without_format.remove(FORMAT_FILE);
            assert!(!complete(&without_format));

            let mut seen_as_complete = 0;
            for s in 1..=segments {
                let name = format::segment_name(s);
                let mut gone = files.clone();
                gone.remove(&name);
                // Taking the last segment away cuts all that follows the one before.
                let expected = s == segments && unseen(s - 1, length(s - 1));
                assert_eq!(complete(&gone), expected, "without segment {s}");

                for len in 0..=length(s) {
                    let mut cut = files.clone();
                    cut.get_mut(&name).unwrap().truncate(len as usize);
                    if s < segments && len < length(s) {
                        assert!(!complete(&cut), "segment {s} cut at {len}");
                    }
                    cut.retain(|n, _| *n <= name);
                    let expected = unseen(s, len);
                    assert_eq!(complete(&cut), expected, "all after {len} of segment {s}");
                    seen_as_complete += u32::from(expected);
                }
            }
            // The first run's end is one such place, and the store's own end is
            // another if nothing was interrupted.
            assert!(seen_as_complete >= if interrupt { 1 } else { 2 });
        }
    }

    /// SEC-AUD-005: a refusal says that nothing of the record is there, so a
    /// store that cannot know that does not ask.
    #[test]
    fn a_store_that_takes_nothing_refuses_nothing() {
        let asked = |store: &mut Store, event| {
            let record = record(event, store.next_position());
            store.append_if(1, &record, |_| panic!("it was asked"))
        };
        // The whole record may be in the file.
        let (_dir, mut store) = made();
        store.fault = Some(Fault::NoSync);
        assert!(keep(&mut store, 1).is_err());
        store.fault = None;
        assert!(matches!(asked(&mut store, 1), Err(Error::Stopped)));

        let (_dir, mut store) = made();
        store.next_position = MAX_NUMBER + 1;
        assert!(matches!(asked(&mut store, 1), Err(Error::Record(_))));
    }

    #[test]
    fn at_the_largest_number_nothing_more_is_taken() {
        let (dir, mut store) = made();
        keep(&mut store, 9).unwrap();
        store.next_position = MAX_NUMBER;
        assert_eq!(keep(&mut store, 1).unwrap(), Appended::Stored(MAX_NUMBER));
        let refused = |result: Result<Appended, Error>| match result {
            Err(Error::Record(why)) => why,
            other => panic!("{other:?}"),
        };
        assert!(refused(keep(&mut store, 2)).contains("no log position"));
        drop(store);
        let (mut store, _) = Store::open(&dir.0).unwrap();
        assert!(refused(keep(&mut store, 2)).contains("no log position"));
        // Not even a record that is there already.
        assert!(refused(keep(&mut store, 1)).contains("no log position"));

        // The last segment number there is, and it is full.
        let (_dir, mut store) = made();
        keep(&mut store, 1).unwrap();
        store.segment.as_mut().unwrap().number = MAX_NUMBER;
        store.limit = 1;
        assert!(refused(keep(&mut store, 2)).contains("no segment number"));
    }

    /// The next header gives the length of a segment that a write was cut off
    /// in, so that length is made durable first.
    #[test]
    fn a_segment_after_a_failed_write_is_synced_before_its_length_is_given() {
        let (dir, mut store) = made();
        keep(&mut store, 1).unwrap();
        store.fault = Some(Fault::HalfWritten);
        assert!(keep(&mut store, 2).is_err());
        store.fault = Some(Fault::NoSync);
        assert!(matches!(keep(&mut store, 2), Err(Error::Io(_))));
        store.fault = None;
        assert!(matches!(keep(&mut store, 2), Err(Error::Stopped)));
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }
}

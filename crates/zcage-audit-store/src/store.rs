//! The one writer of a store.
//!
//! It writes one record at a time and syncs it before the next, so only the last
//! record of a store can be unfinished. It never cuts or rewrites a segment.
//!
//! **Space is taken before it is written to** (SEC-RES-004): the segment that is
//! written to and the next one are allocated whole, and the next one waits under
//! the name of a file being made. So what was [set aside](Store::set_aside) has
//! its place on a disk that others fill.

use crate::format::{self, FORMAT_FILE, Header, MAX_NUMBER, MAX_RECORD, NEW_FILE};
use crate::record::{self, Bad};
use crate::scan::{self, Scanned};
use crate::space::{self, Space};
use crate::{Error, Report, check};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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

/// As many records go between two tries for a next segment that could not be had.
const AGAIN: u32 = 256;
/// And how long after a try that failed, the next one that a request can cause.
const AGAIN_AFTER: Duration = Duration::from_secs(5);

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
    /// The next segment, allocated and empty.
    ready: Option<File>,
    /// Bytes that only [`append_end`](Store::append_end) writes into.
    aside: u64,
    /// The filesystem cannot allocate, so there is no promise to keep.
    cannot: bool,
    /// How many records still go into the segment before a next one is tried for
    /// again, after a try that found no space.
    wait: u32,
    /// What `wait` starts at.
    again: u32,
    /// When a try for the next segment last failed, and how long after that a
    /// request causes none.
    failed: Option<Instant>,
    again_after: Duration,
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
    /// All of it is allocated.
    whole: bool,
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
    pub fn open_with(dir: &Path, visit: impl FnMut(u32, &[u8])) -> Result<(Store, Report), Error> {
        Store::opened(dir, visit, true)
    }

    /// As [`open_with`](Store::open_with), for a store that a new one has
    /// replaced and that gets its last records. **No space is taken** for a next
    /// segment, so it gets none back that it gave.
    pub fn open_replaced(
        dir: &Path,
        visit: impl FnMut(u32, &[u8]),
    ) -> Result<(Store, Report), Error> {
        Store::opened(dir, visit, false)
    }

    fn opened(
        dir: &Path,
        mut visit: impl FnMut(u32, &[u8]),
        takes_space: bool,
    ) -> Result<(Store, Report), Error> {
        scan::identity(dir)?;
        let lock = File::open(dir.join(FORMAT_FILE))?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::InUse,
            TryLockError::Error(e) => e.into(),
        })?;
        let scanned = scan::scan_with(dir, &mut visit)?;
        let report = check::report(&scanned);
        let next_position = scanned.next_position();
        let Scanned {
            store: id,
            records,
            segments,
            last,
            ..
        } = scanned;
        let segment = match last {
            None => None,
            Some(last) => {
                let path = dir.join(format::segment_name(last.number));
                let file = OpenOptions::new().append(true).open(path)?;
                // What was just read may not be on disk yet, and a record that is
                // sent again is acknowledged from it.
                file.sync_all()?;
                let taken = file.metadata()?.blocks() * 512;
                Some(Segment {
                    number: last.number,
                    file,
                    length: last.end,
                    cut: last.cut,
                    whole: taken >= format::SEGMENT_LIMIT,
                })
            }
        };
        sync_folder(dir)?;
        let mut held: HashMap<_, Vec<_>> = HashMap::new();
        for (sender, record) in records {
            let same_id = held.entry((sender, record.event_id)).or_default();
            same_id.push((record.content, record.position));
        }
        let mut store = Store {
            dir: dir.to_owned(),
            _lock: lock,
            id,
            segment,
            next_position,
            held,
            stopped: false,
            limit: format::SEGMENT_LIMIT,
            ready: None,
            aside: 0,
            // What it cannot do it does not try.
            cannot: !takes_space,
            wait: 0,
            again: AGAIN,
            failed: None,
            again_after: AGAIN_AFTER,
            #[cfg(test)]
            fault: None,
        };
        // Those that were left, in case a crash came before this.
        let last = store.segment.as_ref().map_or(0, |s| s.number);
        // Only those that are there: a number can be far past them.
        for number in segments.into_iter().filter(|&number| number < last) {
            store.give_back(number);
        }
        store.prepare();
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

    /// Keeps `bytes` of a segment for [`append_end`](Store::append_end): another
    /// record goes into a segment only while they still fit behind it.
    pub fn set_aside(&mut self, bytes: u64) {
        self.aside = bytes;
    }

    /// Whether what is set aside has its place: the next segment is there,
    /// allocated. A filesystem that cannot allocate gives no such promise, and
    /// the answer is yes. A full disk or a quota says no.
    ///
    /// Anybody can cause this to be asked, so a try that failed is not made
    /// again for a few seconds, and the answer stays until then.
    pub fn room(&mut self) -> bool {
        self.prepare_if_due();
        !self.stopped && (self.cannot || self.ready.is_some())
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
        self.keep(sender, record, self.aside, allowed)
    }

    /// As [`append`](Store::append), for a record that what was
    /// [set aside](Store::set_aside) is for.
    pub fn append_end(&mut self, sender: u32, record: &Value) -> Result<Appended, Error> {
        self.append_end_if(sender, record, |_| true)
    }

    /// As [`append_end`](Store::append_end), with the question of
    /// [`append_if`](Store::append_if).
    pub fn append_end_if(
        &mut self,
        sender: u32,
        record: &Value,
        allowed: impl FnOnce(&Store) -> bool,
    ) -> Result<Appended, Error> {
        self.keep(sender, record, 0, allowed)
    }

    fn keep(
        &mut self,
        sender: u32,
        record: &Value,
        aside: u64,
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
        self.write(&format::frame(sender, &bytes), aside)?;
        self.next_position += 1;
        let same_id = self.held.entry(key).or_default();
        same_id.push((facts.content, position));
        Ok(match conflicting {
            true => Appended::Conflicting(position),
            false => Appended::Stored(position),
        })
    }

    /// Writes one frame and syncs it, and leaves `aside` bytes of the segment
    /// behind it.
    fn write(&mut self, frame: &[u8], aside: u64) -> Result<(), Error> {
        let takes = |s: &Segment| {
            let fits = s.length + frame.len() as u64 + aside <= self.limit;
            // One that is not allocated is left for one that is. While something
            // is set aside, only what may use it goes into such a one.
            let other = self.ready.is_none() && (aside == 0 || self.cannot);
            !s.cut && fits && (s.whole || other)
        };
        let mut segment = match self.segment.take() {
            Some(segment) if takes(&segment) => segment,
            before => {
                return match self.start_segment(before.as_ref(), frame, aside) {
                    Ok(segment) => {
                        let left = before.map(|before| before.number);
                        self.segment = Some(segment);
                        if let Some(left) = left {
                            self.give_back(left);
                        }
                        self.prepare();
                        Ok(())
                    }
                    Err(e) => {
                        self.segment = before;
                        Err(e)
                    }
                };
            }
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
        self.prepare_later();
        result
    }

    /// Makes the segment after `before`, whose header says where the good data of
    /// `before` ends and how long it is, with `frame` as its first record. It
    /// gets its name only with both in it, so a crash leaves none without a
    /// record.
    fn start_segment(
        &mut self,
        before: Option<&Segment>,
        frame: &[u8],
        aside: u64,
    ) -> Result<Segment, Error> {
        let number = before.map_or(1, |s| s.number + 1);
        if number > MAX_NUMBER {
            return Err(Error::Record("no segment number is left".into()));
        }
        self.prepare_if_due();
        // A sync of the next segment or of the folder may have failed just now.
        if self.stopped {
            return Err(Error::Stopped);
        }
        // With something set aside, only what may use it moves on to a segment
        // that is not allocated, also after a write that failed.
        if self.ready.is_none() && !self.cannot && aside > 0 {
            return Err(Error::Io(io::ErrorKind::StorageFull.into()));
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
        let mut content = format::header(&Header {
            store: self.id,
            number,
            first: self.next_position,
            previous_end: before.map_or(0, |s| s.length),
            previous_length,
        })
        .to_vec();
        content.extend_from_slice(frame);
        let whole = self.ready.is_some();
        let mut file = match self.ready.take() {
            Some(file) => file,
            None => new_file(&self.dir).map_err(Error::Io)?,
        };
        if let Err(e) = self.put(&mut file, &content) {
            // Its space is given back with it.
            let _ = fs::remove_file(self.dir.join(NEW_FILE));
            return Err(e.into());
        }
        if let Err(e) = self.sync(&file) {
            self.stopped = true;
            return Err(e.into());
        }
        match name(&self.dir, &format::segment_name(number)) {
            Ok(()) => Ok(Segment {
                number,
                file,
                length: content.len() as u64,
                cut: false,
                whole,
            }),
            Err(Failed::Write(e)) => Err(e.into()),
            Err(Failed::Sync(e)) => {
                self.stopped = true;
                Err(e.into())
            }
        }
    }

    /// After a record that went into the segment, a next one that could not be
    /// had is tried for only now and then. On a disk that is nearly full, one try
    /// can take all that is left for a moment, from every other program too.
    fn prepare_later(&mut self) {
        match self.wait {
            0 => self.prepare(),
            _ => self.wait -= 1,
        }
    }

    /// As [`prepare`](Store::prepare), unless a try failed only just now.
    fn prepare_if_due(&mut self) {
        let just = |then: Instant| then.elapsed() < self.again_after;
        if !self.failed.is_some_and(just) {
            self.prepare();
        }
    }

    /// Makes the next segment ready, if it is not and the disk allows.
    fn prepare(&mut self) {
        if self.ready.is_some() || self.cannot || self.stopped {
            return;
        }
        let Ok(file) = new_file(&self.dir) else {
            self.put_off();
            return;
        };
        match self.take(&file) {
            Space::Taken => {
                match self.sync_next(&file) {
                    Ok(()) => self.ready = Some(file),
                    Err(_) => self.stopped = true,
                }
                return;
            }
            Space::Cannot => self.cannot = true,
            Space::Full => self.put_off(),
        }
        // Part of the space may be taken, and goes with the file.
        let _ = fs::remove_file(self.dir.join(NEW_FILE));
    }

    fn put_off(&mut self) {
        self.wait = self.again;
        self.failed = Some(Instant::now());
    }

    /// Makes a next segment durable: the file, and its name in the folder.
    fn sync_next(&self, file: &File) -> io::Result<()> {
        #[cfg(test)]
        if let Some(tests::Fault::NoSyncOfTheNext) = self.fault {
            return Err(io::Error::other("the sync failed"));
        }
        file.sync_all()?;
        sync_folder(&self.dir)
    }

    fn take(&mut self, file: &File) -> Space {
        #[cfg(test)]
        match self.fault {
            Some(tests::Fault::NoSpace) => {
                // As one that fails halfway.
                space::take(file, self.limit / 2);
                return Space::Full;
            }
            Some(tests::Fault::CannotAllocate) => return Space::Cannot,
            _ => {}
        }
        space::take(file, self.limit)
    }

    /// Gives back what was taken behind the end of segment `number`, which is
    /// not written to again. If that fails, the space stays taken.
    fn give_back(&self, number: u64) {
        let path = self.dir.join(format::segment_name(number));
        if let Ok(file) = OpenOptions::new().write(true).open(path) {
            let _ = space::give_back(&file);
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
fn create(dir: &Path, to: &str, content: &[u8]) -> Result<(), Failed> {
    let mut file = new_file(dir).map_err(Failed::Write)?;
    file.write_all(content).map_err(Failed::Write)?;
    file.sync_all().map_err(Failed::Sync)?;
    name(dir, to)
}

/// An empty file being made, in place of one that a crash left.
fn new_file(dir: &Path) -> io::Result<File> {
    let making = dir.join(NEW_FILE);
    match fs::remove_file(&making) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    options.open(&making)
}

/// Gives the file being made, which is on disk, its name.
fn name(dir: &Path, to: &str) -> Result<(), Failed> {
    fs::rename(dir.join(NEW_FILE), dir.join(to)).map_err(Failed::Write)?;
    sync_folder(dir).map_err(Failed::Sync)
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
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) enum Fault {
        HalfWritten,
        NoSync,
        /// The sync of a next segment that is being made fails.
        NoSyncOfTheNext,
        /// The disk is full when space is to be taken.
        NoSpace,
        CannotAllocate,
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
                    let before = at(store);
                    store.fault = Some(Fault::HalfWritten);
                    assert!(store.append(1, &record).is_err());
                    store.fault = None;
                    // Half of it stays in the segment that is there, and none of
                    // it if the write was to start the next.
                    let cut = store.segment.as_ref().is_some_and(|s| s.cut);
                    written.junk = cut.then_some(before);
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
                .filter(|e| e.file_name() != NEW_FILE)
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
            assert_eq!(written.junk.is_some(), interrupt && limit == 700);
            assert_eq!(complete(&files), written.junk.is_none());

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
            let junk = written.junk.is_some();
            assert!(seen_as_complete >= if junk { 1 } else { 2 });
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
        assert!(!dir.0.join(format::segment_name(2)).exists());
        // It was the sync of the cut segment that failed: nothing went into the
        // next one.
        let next = fs::metadata(dir.0.join(NEW_FILE));
        assert_eq!(next.map_or(0, |file| file.len()), 0);
    }

    /// What space is taken before it is written to (SEC-RES-004).
    #[cfg(target_os = "linux")]
    mod space_taken {
        use super::*;
        use crate::format::HEADER;

        const WHOLE: u64 = format::SEGMENT_LIMIT;
        /// More than any of these tests writes, and far less than a segment.
        const LITTLE: u64 = 1 << 20;

        fn taken(dir: &Folder, name: &str) -> u64 {
            fs::metadata(dir.0.join(name)).unwrap().blocks() * 512
        }

        fn segment(dir: &Folder, number: u64) -> String {
            assert!(dir.0.join(format::segment_name(number)).exists());
            format::segment_name(number)
        }

        fn current(store: &Store) -> (u64, u64) {
            let segment = store.segment.as_ref().unwrap();
            (segment.number, segment.length)
        }

        /// The segment holds one record, and has room for one more and a little:
        /// not for both that and what is set aside.
        fn nearly_full(store: &mut Store) {
            let (_, length) = current(store);
            store.limit = length + (length - HEADER as u64) + 50;
            store.set_aside(100);
        }

        fn nothing_wrong(dir: &Folder, records: u64) {
            let report = crate::check(&dir.0).unwrap();
            assert_eq!(report.records, records, "{report:?}");
            assert!(
                report.missing.is_empty()
                    && report.interrupted.is_empty()
                    && report.missing_segments.is_empty()
                    && report.short_segments.is_empty()
                    && report.empty_segments.is_empty(),
                "{report:?}"
            );
        }

        fn no_space(result: Result<Appended, Error>) {
            match result {
                Err(Error::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::StorageFull),
                other => panic!("{other:?}"),
            }
        }

        #[test]
        fn a_segment_and_the_next_are_taken_whole_and_a_left_one_is_given_back() {
            let (dir, mut store) = made();
            // The first one waits before there is a record.
            assert!(taken(&dir, NEW_FILE) >= WHOLE);
            keep(&mut store, 1).unwrap();
            let first = segment(&dir, 1);
            assert!(taken(&dir, &first) >= WHOLE && taken(&dir, NEW_FILE) >= WHOLE);
            // What is taken is not part of what a file holds.
            let held = fs::read(dir.0.join(&first)).unwrap();
            assert_eq!(held.len() as u64, current(&store).1);
            assert_eq!(fs::metadata(dir.0.join(NEW_FILE)).unwrap().len(), 0);
            store.limit = 1;
            keep(&mut store, 2).unwrap();
            assert!(taken(&dir, &segment(&dir, 2)) >= WHOLE);
            assert!(taken(&dir, &first) < LITTLE);
            assert_eq!(fs::read(dir.0.join(&first)).unwrap(), held);
            nothing_wrong(&dir, 2);
        }

        /// What a kill can leave at each step of making the next segment and
        /// giving back the last.
        #[test]
        fn a_kill_at_any_step_leaves_a_store_that_opens_with_every_record() {
            let (dir, mut store) = made();
            keep(&mut store, 1).unwrap();
            store.limit = 1;
            keep(&mut store, 2).unwrap();
            drop(store);
            let second = fs::read(dir.0.join(segment(&dir, 2))).unwrap();
            let making = dir.0.join(NEW_FILE);
            let allocated = |path: &Path| {
                let file = OpenOptions::new().write(true).open(path).unwrap();
                assert_eq!(space::take(&file, WHOLE), Space::Taken);
            };
            let opened = |records: u64| {
                let (mut store, report) = Store::open(&dir.0).unwrap();
                assert_eq!(report.records, records);
                assert_eq!(fs::metadata(&making).unwrap().len(), 0);
                assert!(taken(&dir, NEW_FILE) >= WHOLE);
                nothing_wrong(&dir, records);
                keep(&mut store, 9).unwrap();
                nothing_wrong(&dir, records + 1);
            };
            // The old one is not yet given back.
            let kept = fs::read_dir(&dir.0).unwrap();
            let kept: Vec<_> = kept.map(|e| e.unwrap().path()).collect();
            let kept: Vec<_> = kept.iter().map(|p| (p, fs::read(p).unwrap())).collect();
            let as_before = || {
                fs::remove_dir_all(&dir.0).unwrap();
                fs::create_dir(&dir.0).unwrap();
                for (path, content) in &kept {
                    fs::write(path, content).unwrap();
                }
            };
            allocated(&dir.0.join(segment(&dir, 1)));
            opened(2);
            assert!(taken(&dir, &segment(&dir, 1)) < LITTLE);
            // The file that is made is there, empty, and not yet allocated, and
            // then allocated.
            for take in [false, true] {
                as_before();
                fs::write(&making, "").unwrap();
                if take {
                    allocated(&making);
                }
                opened(2);
            }
            // The next segment holds its header and record and has no name yet.
            // That record was not acknowledged.
            as_before();
            fs::rename(dir.0.join(segment(&dir, 2)), &making).unwrap();
            assert_eq!(fs::read(&making).unwrap(), second);
            opened(1);
        }

        /// One from before, or one that a full disk left without its space.
        #[test]
        fn a_segment_that_is_not_taken_is_left_for_one_that_is() {
            let (dir, mut store) = made();
            keep(&mut store, 1).unwrap();
            drop(store);
            let first = dir.0.join(segment(&dir, 1));
            let file = OpenOptions::new().write(true).open(&first).unwrap();
            space::give_back(&file).unwrap();
            fs::remove_file(dir.0.join(NEW_FILE)).unwrap();
            let (mut store, _) = Store::open(&dir.0).unwrap();
            // Opening takes nothing for it.
            assert!(taken(&dir, &segment(&dir, 1)) < LITTLE);
            keep(&mut store, 2).unwrap();
            assert!(taken(&dir, &segment(&dir, 2)) >= WHOLE);
            nothing_wrong(&dir, 2);
        }

        #[test]
        fn what_is_set_aside_stays_behind_every_record_but_an_end() {
            for end in [false, true] {
                let (_dir, mut store) = made();
                keep(&mut store, 1).unwrap();
                nearly_full(&mut store);
                let record = record(2, store.next_position());
                match end {
                    true => store.append_end(1, &record).unwrap(),
                    false => store.append(1, &record).unwrap(),
                };
                assert_eq!(current(&store).0, if end { 1 } else { 2 });
            }
        }

        #[test]
        fn on_a_full_disk_there_is_no_room_and_the_ends_have_their_place() {
            let (dir, mut store) = made();
            store.again_after = Duration::ZERO;
            keep(&mut store, 1).unwrap();
            store.fault = Some(Fault::NoSpace);
            // The next one was taken before the disk was full.
            assert!(store.room());
            nearly_full(&mut store);
            keep(&mut store, 2).unwrap();
            assert_eq!(current(&store).0, 2);
            // There is no next one now, and nothing of one is left.
            assert!(!store.room() && !dir.0.join(NEW_FILE).exists());
            nearly_full(&mut store);
            let next = store.next_position();
            no_space(keep(&mut store, 3));
            assert_eq!((store.next_position(), current(&store).0), (next, 2));
            assert!(!dir.0.join(format::segment_name(3)).exists());
            let end = record(3, next);
            store.append_end(1, &end).unwrap();
            assert_eq!(current(&store).0, 2);
            // With no place left an end still goes into a new one, if the disk
            // takes it.
            store.limit = current(&store).1;
            store
                .append_end(1, &record(4, store.next_position()))
                .unwrap();
            assert_eq!(current(&store).0, 3);
            nothing_wrong(&dir, 4);
            // With room again, the one that is not taken is left.
            store.fault = None;
            store.limit = WHOLE;
            assert!(store.room());
            keep(&mut store, 5).unwrap();
            assert_eq!(current(&store).0, 4);
            assert!(taken(&dir, &segment(&dir, 4)) >= WHOLE);
            nothing_wrong(&dir, 5);
        }

        /// With nothing set aside, a full disk stops no more than it did.
        #[test]
        fn a_full_disk_alone_refuses_no_record() {
            let (dir, mut store) = made();
            store.ready = None;
            store.fault = Some(Fault::NoSpace);
            for event in 1..=3 {
                store.limit = 1;
                keep(&mut store, event).unwrap();
            }
            assert_eq!(current(&store).0, 3);
            nothing_wrong(&dir, 3);
        }

        #[test]
        fn a_full_disk_is_tried_again_only_now_and_then() {
            let (dir, mut store) = made();
            store.again = 3;
            store.again_after = Duration::ZERO;
            keep(&mut store, 1).unwrap();
            let next = dir.0.join(NEW_FILE);
            let full = |store: &mut Store| {
                store.ready = None;
                store.fault = Some(Fault::NoSpace);
                assert!(!store.room() && !next.exists());
                store.fault = None;
            };
            // The disk has room again at once, and three records do not ask it.
            full(&mut store);
            for event in 2..=4 {
                keep(&mut store, event).unwrap();
                assert!(!next.exists(), "{event}");
            }
            keep(&mut store, 5).unwrap();
            assert!(taken(&dir, NEW_FILE) >= WHOLE);
            // `room` does not count records.
            full(&mut store);
            assert!(store.room() && next.exists());
        }

        /// SEC-RES-004: a member who asks in a loop does not make the disk be
        /// tried each time.
        #[test]
        fn a_try_that_a_request_causes_comes_only_some_seconds_after_one_that_failed() {
            let (dir, mut store) = made();
            let next = dir.0.join(NEW_FILE);
            keep(&mut store, 1).unwrap();
            store.ready = None;
            store.fault = Some(Fault::NoSpace);
            assert!(!store.room());
            // The disk has room again, and nothing looks yet.
            store.fault = None;
            assert!(!store.room() && !next.exists());
            // Nor does a record that needs the next segment.
            store.set_aside(100);
            store.fault = Some(Fault::HalfWritten);
            assert!(keep(&mut store, 2).is_err());
            store.fault = None;
            no_space(keep(&mut store, 2));
            assert!(!next.exists() && !dir.0.join(format::segment_name(2)).exists());
            store.again_after = Duration::ZERO;
            assert!(store.room());
            keep(&mut store, 2).unwrap();
        }

        /// What is left in a segment with a broken end is lost, and what was set
        /// aside with it.
        #[test]
        fn after_a_write_that_failed_on_a_full_disk_only_an_end_goes_on() {
            let (dir, mut store) = made();
            keep(&mut store, 1).unwrap();
            store.set_aside(100);
            store.fault = Some(Fault::HalfWritten);
            assert!(keep(&mut store, 2).is_err());
            store.ready = None;
            store.fault = Some(Fault::NoSpace);
            let next = store.next_position();
            no_space(keep(&mut store, 2));
            assert_eq!((store.next_position(), current(&store).0), (next, 1));
            assert!(!dir.0.join(format::segment_name(2)).exists());
            store.append_end(1, &record(2, next)).unwrap();
            assert_eq!(current(&store).0, 2);
            assert_eq!(crate::check(&dir.0).unwrap().records, 2);
        }

        #[test]
        fn a_filesystem_that_cannot_allocate_works_without_the_promise() {
            let (dir, mut store) = made();
            store.ready = None;
            store.fault = Some(Fault::CannotAllocate);
            assert!(store.room() && !dir.0.join(NEW_FILE).exists());
            keep(&mut store, 1).unwrap();
            nearly_full(&mut store);
            keep(&mut store, 2).unwrap();
            assert_eq!(current(&store).0, 2);
            nothing_wrong(&dir, 2);
        }

        #[test]
        fn after_a_write_that_failed_the_next_record_has_its_place() {
            let (dir, mut store) = made();
            keep(&mut store, 1).unwrap();
            // In the segment that is there, and then in the one being made.
            store.fault = Some(Fault::HalfWritten);
            assert!(keep(&mut store, 2).is_err());
            store.fault = None;
            keep(&mut store, 2).unwrap();
            assert!(taken(&dir, &segment(&dir, 2)) >= WHOLE);
            assert!(taken(&dir, &segment(&dir, 1)) < LITTLE);
            store.limit = current(&store).1;
            store.fault = Some(Fault::HalfWritten);
            assert!(keep(&mut store, 3).is_err());
            store.fault = None;
            assert!(!dir.0.join(format::segment_name(3)).exists());
            assert!(!dir.0.join(NEW_FILE).exists());
            keep(&mut store, 3).unwrap();
            assert_eq!(current(&store).0, 3);
            assert_eq!(crate::check(&dir.0).unwrap().records, 3);
        }

        fn append_end(store: &mut Store, event: u64) -> Result<Appended, Error> {
            store.append_end(1, &record(event, store.next_position()))
        }

        /// The disk has no space for a next segment from here on.
        fn full(dir: &Folder, store: &mut Store) {
            store.ready = None;
            let _ = fs::remove_file(dir.0.join(NEW_FILE));
            store.fault = Some(Fault::NoSpace);
        }

        /// SEC-AUD-004: nothing is acknowledged after a failed sync, also when it
        /// was the sync of a next segment that was being made.
        #[test]
        fn a_failed_sync_of_the_next_segment_stops_the_store() {
            let takes_nothing = |store: &mut Store| {
                store.fault = None;
                assert!(store.stopped());
                assert!(matches!(keep(store, 1), Err(Error::Stopped)));
                assert!(matches!(keep(store, 2), Err(Error::Stopped)));
                assert!(!store.room());
            };
            // It fails when a segment is begun: nothing of the record is written.
            let (dir, mut store) = made();
            store.again_after = Duration::ZERO;
            store.fault = Some(Fault::NoSpace);
            keep(&mut store, 1).unwrap();
            store.limit = 1;
            store.fault = Some(Fault::NoSyncOfTheNext);
            assert!(matches!(keep(&mut store, 2), Err(Error::Stopped)));
            takes_nothing(&mut store);
            assert!(!dir.0.join(format::segment_name(2)).exists());
            // Nor is a next segment tried for.
            assert!(store.ready.is_none());

            // It fails after a record that is on disk already. That one is
            // acknowledged, and nothing after it.
            let (_dir, mut store) = made();
            store.fault = Some(Fault::NoSyncOfTheNext);
            assert_eq!(keep(&mut store, 1).unwrap(), Appended::Stored(1));
            takes_nothing(&mut store);

            // And a next segment that waits is no room in a store that stopped.
            let (_dir, mut store) = made();
            keep(&mut store, 1).unwrap();
            assert!(store.room());
            store.fault = Some(Fault::NoSync);
            assert!(keep(&mut store, 2).is_err());
            takes_nothing(&mut store);
        }

        /// What is set aside keeps its place: an ordinary record does not use up
        /// a segment that has no space behind it.
        #[test]
        fn an_ordinary_record_is_refused_in_a_segment_without_space() {
            // After a write that failed on a full disk.
            let (_dir, mut store) = made();
            store.fault = Some(Fault::NoSpace);
            keep(&mut store, 1).unwrap();
            store.set_aside(100);
            store.fault = Some(Fault::HalfWritten);
            assert!(keep(&mut store, 2).is_err());
            store.fault = Some(Fault::NoSpace);
            assert_eq!(append_end(&mut store, 2).unwrap(), Appended::Stored(2));
            no_space(keep(&mut store, 3));
            assert_eq!(append_end(&mut store, 3).unwrap(), Appended::Stored(3));
            assert_eq!(current(&store).0, 2);

            // A store from before, opened on a full disk.
            let (dir, mut store) = made();
            keep(&mut store, 1).unwrap();
            drop(store);
            let first = dir.0.join(segment(&dir, 1));
            let file = OpenOptions::new().write(true).open(first).unwrap();
            space::give_back(&file).unwrap();
            let (mut store, _) = Store::open(&dir.0).unwrap();
            full(&dir, &mut store);
            store.set_aside(100);
            no_space(keep(&mut store, 2));
            assert_eq!(append_end(&mut store, 2).unwrap(), Appended::Stored(2));
            assert_eq!(current(&store).0, 1);

            // Where nothing can be allocated, there is nothing to keep free.
            let (dir, mut store) = made();
            full(&dir, &mut store);
            store.fault = Some(Fault::CannotAllocate);
            store.set_aside(100);
            keep(&mut store, 1).unwrap();
            keep(&mut store, 2).unwrap();
            assert_eq!(current(&store).0, 1);
            // It is not asked again, also when it could answer otherwise.
            store.fault = None;
            assert!(store.room());
            assert!(store.ready.is_none());
        }

        /// Where no file for a next segment can be made, it is tried for again
        /// only now and then, as on a full disk.
        #[test]
        fn a_next_segment_whose_file_cannot_be_made_waits_too() {
            let (dir, mut store) = made();
            store.again_after = Duration::ZERO;
            store.fault = Some(Fault::NoSpace);
            keep(&mut store, 1).unwrap();
            store.fault = None;
            store.wait = 0;
            // A folder stands where the file would be made.
            let making = dir.0.join(NEW_FILE);
            fs::create_dir(&making).unwrap();
            assert!(!store.room());
            fs::remove_dir(&making).unwrap();
            keep(&mut store, 2).unwrap();
            assert!(store.ready.is_none());
        }

        /// A store with a gap opens, and its highest number can be any.
        #[test]
        fn opening_goes_through_the_segments_that_are_there() {
            const FAR: u64 = 1 << 40;
            let (dir, mut store) = made();
            keep(&mut store, 1).unwrap();
            let id = store.id;
            let length = current(&store).1;
            drop(store);
            let first = segment(&dir, 1);
            assert!(taken(&dir, &first) >= WHOLE);
            let far = dir.0.join(format::segment_name(FAR));
            let header = format::header(&Header {
                store: id,
                number: FAR,
                first: 2,
                previous_end: length,
                previous_length: length,
            });
            fs::write(&far, header).unwrap();
            let file = OpenOptions::new().write(true).open(&far).unwrap();
            assert_eq!(space::take(&file, WHOLE), Space::Taken);

            let (opened, result) = std::sync::mpsc::channel();
            let path = dir.0.clone();
            std::thread::spawn(move || opened.send(Store::open(&path).map(drop).is_ok()));
            let limit = std::time::Duration::from_secs(60);
            assert_eq!(result.recv_timeout(limit), Ok(true));
            assert!(taken(&dir, &first) < LITTLE);
            // The last one is not given back.
            assert!(taken(&dir, &format::segment_name(FAR)) >= WHOLE);
        }
    }
}

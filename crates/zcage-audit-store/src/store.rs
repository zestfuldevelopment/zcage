//! The one writer of a store.
//!
//! It writes one record at a time and syncs it before the next, so only the last
//! record of a store can be unfinished. It never cuts or rewrites a segment.

use crate::format::{self, FORMAT_FILE, HEADER, Header, MAX_RECORD, NEW_FILE};
use crate::record::{self, Bad};
use crate::scan::{self, Scanned};
use crate::{Error, Report, check};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// What became of a record. Each gives its log position, and each says that the
/// record is on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appended {
    Stored(u64),
    /// The sender had sent it before. Nothing was written.
    Again(u64),
    /// The sender has another record under this event ID. Both are kept.
    Conflicting(u64),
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
        scan::identity(dir)?;
        let lock = File::open(dir.join(FORMAT_FILE))?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::InUse,
            TryLockError::Error(e) => e.into(),
        })?;
        let scanned = scan::scan(dir)?;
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

    /// The log position that the next new record must carry.
    pub fn next_position(&self) -> u64 {
        self.next_position
    }

    /// Keeps a record that the user `sender` sent. It is on disk when this
    /// returns `Ok`.
    ///
    /// Its `ingestion.log_position` must be [`next_position`](Store::next_position),
    /// unless the same sender sent it before. Two records are the same when they
    /// differ in `ingestion` only.
    pub fn append(&mut self, sender: u32, record: &Value) -> Result<Appended, Error> {
        if self.stopped {
            return Err(Error::Stopped);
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
        let same_id = self.held.get(&key);
        let same = same_id.and_then(|all| all.iter().find(|(c, _)| *c == facts.content));
        if let Some(&(_, position)) = same {
            return Ok(Appended::Again(position));
        }
        let conflicting = same_id.is_some();
        let position = self.next_position;
        if facts.position != position {
            return Err(Error::Record("its log position is not the next one".into()));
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
    /// `before` ends.
    fn start_segment(&mut self, before: Option<&Segment>) -> Result<Segment, Error> {
        let number = before.map_or(1, |s| s.number + 1);
        let header = format::header(&Header {
            store: self.id,
            number,
            first: self.next_position,
            previous_end: before.map_or(0, |s| s.length),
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
}

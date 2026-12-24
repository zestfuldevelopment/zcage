//! Deletes evidence that is older than the administrator lets it get
//! (SEC-AUD-006), as [the design](../../../docs/design/zb-m1-evidence.md#6-retention)
//! has it.
//!
//! **The record comes first.** Only when it is on disk that a piece expired is its
//! file deleted. So a file that is gone without a record is lost, and one that is
//! there with a record is deleted in the next round, without a second record.
//!
//! A round is told the time, the folder and where to record. It knows nothing of
//! the store that is in use, so that another folder can have rounds too.

use crate::evidence::{Error, Files, name_of};
use std::fmt::Debug;
use std::time::{Duration, UNIX_EPOCH};

/// How far the collector's clock may gain on the one that nobody sets, between
/// two rounds.
const STEP: Duration = Duration::from_secs(3600);

/// The computer's two clocks, or a test's.
pub trait Clocks: Debug + Sync {
    /// The time of day since 1970, and the time on a clock that nobody sets and
    /// that also runs while the computer sleeps. Read once for each round.
    fn read(&self) -> (Duration, Duration);

    /// The same, for the log: at the start and between rounds.
    fn look(&self) -> (Duration, Duration);

    /// Which start of the computer it is.
    fn boot(&self) -> u128;
}

/// Whether the time of day can be believed, as far as can be seen.
#[derive(Default)]
pub(crate) struct Watch {
    /// Both clocks at the round before.
    last: Option<(Duration, Duration)>,
    /// The time of day jumped ahead. Nothing expires until the next start.
    jumped: bool,
}

impl Watch {
    /// Whether a round may run at this reading of the two clocks. **The first one
    /// has nothing to compare with.**
    pub(crate) fn allows(&mut self, now: Duration, uptime: Duration) -> bool {
        if let Some((then, before)) = self.last.replace((now, uptime)) {
            let moved = now.saturating_sub(then);
            let passed = uptime.saturating_sub(before);
            if moved.saturating_sub(passed) > STEP && !self.jumped {
                self.jumped = true;
                eprintln!(
                    "the clock jumped ahead by {} seconds: no evidence expires until the \
                     collector starts again",
                    (moved - passed).as_secs()
                );
            }
        }
        !self.jumped
    }
}

/// A piece of evidence that is old enough.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Piece {
    pub object: u128,
    /// The event ID of the latest intent that names it.
    pub intent: u128,
}

/// What the records say of the files in a folder.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Due {
    /// Old enough, and nothing recorded yet.
    pub expired: Vec<Piece>,
    /// Their expiry is recorded.
    pub recorded: Vec<u128>,
    /// No record names them.
    pub unnamed: Vec<u128>,
}

/// The records behind a folder of evidence.
pub(crate) trait Book {
    /// Of these files, those that are due.
    fn due(&mut self, files: &[u128]) -> Result<Due, String>;
    /// Records that a piece expired. It is on disk when this returns `Ok`.
    fn expire(&mut self, piece: Piece) -> Result<(), String>;
    /// Asked before each file.
    fn go_on(&self) -> bool;
}

/// What a round deleted.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Round {
    pub expired: u64,
    /// Files whose expiry an earlier round recorded.
    pub finished: u64,
    pub unnamed: u64,
    /// Old files that records name and that the round did not get to.
    pub waiting: u64,
}

impl Round {
    pub fn deleted(&self) -> u64 {
        self.expired + self.finished + self.unnamed
    }
}

/// Deletes what is due in `files` at `now`, with a file that no record names once
/// it has been there for more than `kept`. **The first thing that fails ends the
/// round,** so that no record is written for a file that then stays. What was
/// deleted before is told with the error, and the next round does the rest.
pub(crate) fn round(
    files: &Files,
    now: Duration,
    kept: Duration,
    book: &mut impl Book,
) -> (Round, Result<(), String>) {
    let mut done = Round::default();
    let ended = delete(files, now, kept, book, &mut done);
    if done.deleted() == 0 {
        return (done, ended);
    }
    // Once for all: a file that comes back after a power cut has its record, or
    // is still one that no record names.
    let synced = files.sync().map_err(|e| of_folder(&e));
    (done, ended.and(synced))
}

fn of_folder(e: &Error) -> String {
    format!("the folder of evidence: {e}")
}

fn delete(
    files: &Files,
    now: Duration,
    kept: Duration,
    book: &mut impl Book,
    done: &mut Round,
) -> Result<(), String> {
    // Listed first, so whatever names one of them is in the book by the time
    // that this is asked.
    let there = files.there().map_err(|e| of_folder(&e))?;
    let due = book.due(&there.pieces)?;
    done.waiting = (due.recorded.len() + due.expired.len()) as u64;
    let remove = |name: &str| {
        let removed = files.remove(name);
        removed
            .map(u64::from)
            .map_err(|e| format!("evidence {name} was not deleted: {e}"))
    };
    for object in due.recorded {
        if !book.go_on() {
            return Ok(());
        }
        done.finished += remove(&name_of(object))?;
        done.waiting -= 1;
    }
    for piece in due.expired {
        if !book.go_on() {
            return Ok(());
        }
        let name = name_of(piece.object);
        // Nobody saw a file expire that somebody else took away meanwhile.
        if files.modified(&name).is_some() {
            book.expire(piece)?;
            done.expired += remove(&name)?;
        }
        done.waiting -= 1;
    }
    let unnamed = due.unnamed.into_iter().map(name_of).chain(there.halves);
    for name in unnamed {
        if !book.go_on() {
            return Ok(());
        }
        let since = files.modified(&name);
        let since = since.and_then(|at| at.duration_since(UNIX_EPOCH).ok());
        if since.is_some_and(|since| now.saturating_sub(since) > kept) {
            done.unnamed += remove(&name)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs::{self, File, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const HOUR: Duration = Duration::from_secs(3600);
    const TICK: Duration = Duration::from_nanos(1);
    const NOW: Duration = Duration::from_secs(1_767_225_600);
    const KEPT: Duration = Duration::from_secs(86_400);

    /// Whether each reading is allowed, one after the other.
    fn allowed<const N: usize>(readings: [(Duration, Duration); N]) -> [bool; N] {
        let mut watch = Watch::default();
        readings.map(|(now, uptime)| watch.allows(now, uptime))
    }

    #[test]
    fn a_clock_that_gains_more_than_an_hour_ends_expiry_until_the_next_start() {
        let up = Duration::from_secs(500);
        // An hour more is taken, and not a moment beyond it.
        let next = (NOW + 2 * HOUR, up + HOUR);
        assert_eq!(allowed([(NOW, up), next]), [true, true]);
        let jumped = (NOW + 2 * HOUR + TICK, up + HOUR);
        assert_eq!(allowed([(NOW, up), jumped]), [true, false]);
        // Also once the clock is right again, or goes on as it should.
        let back = (NOW + 2 * HOUR, up + 2 * HOUR);
        let later = (NOW + 3 * HOUR, up + 3 * HOUR);
        assert_eq!(
            allowed([(NOW, up), jumped, back, later]),
            [true, false, false, false]
        );
        // The first round has nothing to compare with.
        assert_eq!(allowed([jumped]), [true]);
    }

    #[test]
    fn sleep_and_a_clock_that_is_set_back_are_no_jump() {
        let up = Duration::from_secs(500);
        let slept = (NOW + 1000 * HOUR, up + 1000 * HOUR);
        assert_eq!(allowed([(NOW, up), slept]), [true, true]);
        let back = (NOW - 1000 * HOUR, up + HOUR);
        let on = (NOW - 999 * HOUR, up + 2 * HOUR);
        assert_eq!(allowed([(NOW, up), back, on]), [true, true, true]);
    }

    /// Made-up records. It looks at the folder whenever it records something.
    struct Made<'a> {
        files: &'a Files,
        due: Due,
        recorded: Vec<Piece>,
        /// How many records there is room for.
        room: usize,
        /// Before how many files it says yes.
        go_on: std::cell::Cell<usize>,
    }

    impl Made<'_> {
        fn of(files: &Files, due: Due) -> Made<'_> {
            Made {
                files,
                due,
                recorded: Vec::new(),
                room: usize::MAX,
                go_on: usize::MAX.into(),
            }
        }
    }

    impl Book for Made<'_> {
        fn due(&mut self, _: &[u128]) -> Result<Due, String> {
            Ok(std::mem::take(&mut self.due))
        }

        fn expire(&mut self, piece: Piece) -> Result<(), String> {
            // The file is still there while its record is written.
            assert!(self.files.modified(&name_of(piece.object)).is_some());
            if self.recorded.len() == self.room {
                return Err("there is no room".into());
            }
            self.recorded.push(piece);
            Ok(())
        }

        fn go_on(&self) -> bool {
            let left = self.go_on.get();
            self.go_on.set(left.saturating_sub(1));
            left > 0
        }
    }

    struct Folder(PathBuf);

    impl Folder {
        /// With files written so long before [`NOW`].
        fn with(name: &str, all: &[(&str, Duration)]) -> (Folder, Files) {
            let path = std::env::temp_dir().join(format!("zc-x-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            let files = Files::init(&path).unwrap();
            for (name, age) in all {
                let file = File::create(path.join(name)).unwrap();
                file.set_modified(UNIX_EPOCH + NOW - *age).unwrap();
            }
            (Folder(path), files)
        }

        fn names(&self) -> BTreeSet<String> {
            let all = fs::read_dir(&self.0).unwrap();
            all.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn piece(object: u128) -> Piece {
        Piece {
            object,
            intent: object + 100,
        }
    }

    fn named(all: &[u128]) -> BTreeSet<String> {
        all.iter().map(|&object| name_of(object)).collect()
    }

    #[test]
    fn a_file_goes_after_its_record_and_one_that_was_recorded_gets_no_second() {
        let [a, b, c] = [1, 2, 3].map(name_of);
        let all = [&a, &b, &c].map(|name| (name.as_str(), KEPT));
        let (folder, files) = Folder::with("order", &all);
        let due = Due {
            // The last of them is gone: nobody saw it expire.
            expired: vec![piece(1), piece(9)],
            recorded: vec![2, 8],
            unnamed: vec![],
        };
        let mut book = Made::of(&files, due);
        let (done, ended) = round(&files, NOW, KEPT, &mut book);
        assert_eq!(ended, Ok(()));
        let wanted = Round {
            expired: 1,
            finished: 1,
            ..Round::default()
        };
        assert_eq!(done, wanted);
        assert_eq!(book.recorded, [piece(1)]);
        assert_eq!(folder.names(), named(&[3]));
    }

    #[test]
    fn a_file_that_no_record_names_goes_by_its_own_age() {
        let half = |object| format!("{}.new", name_of(object));
        let odd = format!("{}.old", name_of(7));
        let [a, b, c, d] = [name_of(1), name_of(2), half(3), half(4)];
        let old = KEPT + TICK;
        let all = [
            (&*a, KEPT),
            (&*b, old),
            (&*c, KEPT),
            (&*d, old),
            // None of these is a name of evidence.
            (&*odd, old),
            ("readme", old),
            ("+0000000000000000000000000000001", old),
            ("0000000000000000000000000000000A", old),
        ];
        let (folder, files) = Folder::with("unnamed", &all);
        // A folder is not evidence, whatever its name is.
        fs::create_dir(folder.0.join(name_of(5))).unwrap();
        let there = files.there().unwrap();
        assert_eq!(BTreeSet::from_iter(there.pieces), BTreeSet::from([1, 2]));
        let due = Due {
            unnamed: vec![1, 2],
            ..Due::default()
        };
        let mut book = Made::of(&files, due);
        let (done, ended) = round(&files, NOW, KEPT, &mut book);
        assert_eq!((done.unnamed, ended), (2, Ok(())));
        let stay = [0, 2, 4, 5, 6, 7].map(|n| all[n].0.to_owned());
        let mut wanted = BTreeSet::from(stay);
        wanted.insert(name_of(5));
        assert_eq!(folder.names(), wanted);
    }

    /// Without a record the file stays, and nothing after it is tried.
    #[test]
    fn a_record_that_is_not_written_ends_the_round() {
        let names = [1, 2, 3, 4].map(name_of);
        let all = names.each_ref().map(|name| (name.as_str(), 2 * KEPT));
        let (folder, files) = Folder::with("room", &all);
        let due = Due {
            expired: vec![piece(1), piece(2), piece(3)],
            recorded: vec![],
            unnamed: vec![4],
        };
        let mut book = Made::of(&files, due);
        book.room = 1;
        let (done, ended) = round(&files, NOW, KEPT, &mut book);
        assert_eq!((done.expired, done.waiting), (1, 2));
        assert_eq!(ended, Err("there is no room".into()));
        assert_eq!(folder.names(), named(&[2, 3, 4]));
    }

    /// So no more than one file has a record and is still there.
    #[test]
    fn a_file_that_cannot_be_deleted_ends_the_round() {
        let names = [1, 2].map(name_of);
        let all = names.each_ref().map(|name| (name.as_str(), KEPT));
        let (folder, files) = Folder::with("stuck", &all);
        fs::set_permissions(&folder.0, Permissions::from_mode(0o500)).unwrap();
        // Root could delete it all the same.
        if File::create(folder.0.join("probe")).is_ok() {
            return;
        }
        let due = Due {
            expired: vec![piece(1), piece(2)],
            ..Due::default()
        };
        let mut book = Made::of(&files, due);
        let (done, ended) = round(&files, NOW, KEPT, &mut book);
        assert_eq!((done.deleted(), done.waiting), (0, 2));
        assert!(ended.is_err());
        assert_eq!(book.recorded, [piece(1)]);
        assert_eq!(folder.names(), named(&[1, 2]));
    }

    #[test]
    fn a_folder_that_others_can_reach_is_left_alone() {
        let name = name_of(1);
        let (folder, files) = Folder::with("open", &[(&name, 2 * KEPT)]);
        fs::set_permissions(&folder.0, Permissions::from_mode(0o750)).unwrap();
        let due = Due {
            expired: vec![piece(1)],
            ..Due::default()
        };
        let mut book = Made::of(&files, due);
        let (_, ended) = round(&files, NOW, KEPT, &mut book);
        assert!(ended.is_err() && book.recorded.is_empty());
        assert_eq!(folder.names(), named(&[1]));
    }

    /// A stop waits for one file at most, whatever is due.
    #[test]
    fn a_stop_is_looked_for_before_each_file() {
        let all = |due: [&[u128]; 3]| Due {
            recorded: due[0].to_vec(),
            expired: due[1].iter().map(|&object| piece(object)).collect(),
            unnamed: due[2].to_vec(),
        };
        let halves = [5, 6].map(|object| format!("{}.new", name_of(object)));
        for (due, halves) in [
            (all([&[1, 2], &[], &[]]), &[][..]),
            (all([&[], &[1, 2], &[]]), &[]),
            (all([&[], &[], &[1, 2]]), &[]),
            (all([&[], &[], &[]]), &halves),
        ] {
            let mut names = vec![];
            if halves.is_empty() {
                names.extend([1, 2].map(name_of));
            }
            names.extend_from_slice(halves);
            let files: Vec<_> = names.iter().map(|n| (n.as_str(), 2 * KEPT)).collect();
            let (folder, files) = Folder::with("stop", &files);
            let mut book = Made::of(&files, due);
            book.go_on = 1.into();
            let (_, ended) = round(&files, NOW, KEPT, &mut book);
            assert_eq!(ended, Ok(()));
            assert_eq!(folder.names().len(), 1);
        }
    }
}

//! Reads the input folders with the caller's own rights and sends them (SEC-ISO-005,
//! SEC-PLAT-004, SEC-AUTH-001).
//!
//! Everything is opened from the folder that was authorized, one name at a time.
//! No link is followed and no mount point is crossed. What cannot be copied
//! whole refuses the launch and is named. Nothing is left out silently.
//!
//! A hard link is another name for the same file, and the kernel tells only how
//! many names a file has. So a file with more names than the folder holds may
//! also be something that nobody granted, and is refused.
//!
//! A change is seen by the time that the kernel gives it. That time comes from a
//! clock with coarse ticks, so two changes in one tick can look like one. So what
//! has only just changed is looked at again after a tick ([`Patience`]).

use rustix::fs::{Dir, FileType, Mode, OFlags, ResolveFlags, Stat, fstat, openat2, readlinkat};
use rustix::io::Errno;
use rustix::time::{ClockId, Timespec, clock_gettime};
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_authorize::Others;
use zcage_protocol::message::Label;
use zcage_protocol::stream::{Caps, Name, NotSent, Sender, Target};

/// How long the copies of all inputs together wait for files that have only just changed. More than two
/// seconds, for file systems that show no less.
const PATIENCE: Duration = Duration::from_secs(3);
/// Between two looks. The kernel's ticks last 1 to 10 milliseconds.
const PAUSE: Duration = Duration::from_millis(1);

/// Why an input was not sent. The stream is unfinished, so the writer refuses it.
#[derive(Debug)]
pub struct Unsent {
    /// The input's name in the policy.
    pub input: String,
    /// The entry, by its path below the input. Empty for the input itself.
    pub entry: Vec<u8>,
    pub why: Why,
}

impl Unsent {
    /// What the owner reads. Names of entries are untrusted bytes, so they are escaped.
    pub fn text(&self, required: bool) -> String {
        let (input, entry) = (&self.input, self.entry.escape_ascii());
        let at = match self.entry.is_empty() {
            true => "its folder".to_owned(),
            false => format!("\"{entry}\""),
        };
        let what = match &self.why {
            Why::Unreadable => "you may not read it".to_owned(),
            Why::Special => "it is a socket, a pipe or a device".to_owned(),
            Why::MountPoint => "something else is mounted there".to_owned(),
            Why::NamedOutside => format!("it also has a name outside input {input:?}"),
            Why::Another(name) => format!("it is your resource {name:?}"),
            Why::Changed => "it changed while it was read".to_owned(),
            Why::TooManyEntries => "the inputs have more entries than the limit".to_owned(),
            Why::TooDeep => "its folders are too deep".to_owned(),
            Why::TooLarge => "the inputs are larger than the limit".to_owned(),
            Why::NotTaken(_) => "the copy could not be written".to_owned(),
            Why::Failed(kind) => format!("it could not be read: {kind}"),
        };
        let ways = match required {
            true => "Correct that and start again.",
            false => {
                "It is optional, but the policy allows it, so the task would miss something \
                 it was granted. Correct that, or start again without this input."
            }
        };
        format!("nothing was started. Input {input:?}, {at}: {what}. {ways}")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Why {
    /// The caller may not read it.
    Unreadable,
    /// A socket, pipe or device.
    Special,
    /// Another filesystem is mounted there.
    MountPoint,
    /// It also has a name outside this input, and be it in another one, so it may not have been granted.
    NamedOutside,
    /// It is this other resource of the owner's, which nobody may read through this
    /// input.
    Another(String),
    /// It changed while it was read.
    Changed,
    TooManyEntries,
    TooDeep,
    TooLarge,
    /// The writer went away.
    NotTaken(io::ErrorKind),
    /// Any other failure to read it.
    Failed(io::ErrorKind),
}

/// One input, as it is sent.
#[derive(Clone, Copy)]
pub struct Source<'a> {
    /// The copy's folder gets this name.
    pub name: &'a Label,
    pub folder: BorrowedFd<'a>,
    /// If one of these lies in it, the copy stops.
    pub others: &'a Others,
}

/// Sends the inputs one after the other, and stops at the first that cannot be sent
/// whole. `left` is what the whole stream may still hold, and this lowers it.
pub fn send(inputs: &[Source], left: &mut Caps, to: &mut Sender<impl Write>) -> Result<(), Unsent> {
    send_by(&ticks, Patience(PATIENCE), inputs, left, to)
}

/// [`send`], with the clock that it reads and how long it may wait.
fn send_by(
    clock: &dyn Fn() -> Timespec,
    mut patience: Patience,
    inputs: &[Source],
    left: &mut Caps,
    to: &mut Sender<impl Write>,
) -> Result<(), Unsent> {
    inputs
        .iter()
        .try_for_each(|input| send_one(*input, left, clock, &mut patience, to))
}

fn send_one(
    input: Source,
    left: &mut Caps,
    clock: &dyn Fn() -> Timespec,
    patience: &mut Patience,
    to: &mut Sender<impl Write>,
) -> Result<(), Unsent> {
    let Source {
        name,
        folder,
        others,
    } = input;
    // Listed through a handle of its own, so that no other reader moves it.
    let mut walk = Walk {
        others,
        left,
        to,
        path: Vec::new(),
        named: HashMap::new(),
        clock,
        patience,
    };
    let look = || {
        let own = open(folder, c".", OFlags::RDONLY | OFlags::DIRECTORY).map_err(why)?;
        let facts = fstat(&own).map_err(why)?;
        Ok((own, facts))
    };
    let own = walk.patience.first_look(clock, look);
    // A policy's name is never a path, so it is always one name here.
    let one = Name::new(name.as_str().as_bytes()).ok_or(Why::Failed(io::ErrorKind::InvalidInput));
    own.and_then(|(own, facts)| walk.folder(own, &facts, one?))
        .and_then(|()| walk.all_names_seen())
        .map_err(|why| Unsent {
            input: name.as_str().to_owned(),
            entry: walk.path.join(&b'/'),
            why,
        })
}

struct Walk<'a, W> {
    others: &'a Others,
    left: &'a mut Caps,
    to: &'a mut Sender<W>,
    /// Where it is, below the input. After an error it names the entry at fault.
    path: Vec<Vec<u8>>,
    /// Every file with several names, by its device and inode.
    named: HashMap<(u64, u64), Named>,
    clock: &'a dyn Fn() -> Timespec,
    patience: &'a mut Patience,
}

/// How much longer the whole copy may wait.
struct Patience(Duration);

impl Patience {
    /// Looks at an entry so that **every later change shows**. If it has only just
    /// changed, all of it is looked at again, because the wait is also time in which
    /// something else can take its place.
    ///
    /// This rests on the source of Linux up to 6.12: `inode_set_ctime_current` takes
    /// the time of the last tick, and this clock shows the same. Later kernels give a
    /// finer time to a change after a look, on file systems that take part.
    fn first_look<T>(
        &mut self,
        clock: impl Fn() -> Timespec,
        mut look: impl FnMut() -> Result<(T, Stat), Why>,
    ) -> Result<(T, Stat), Why> {
        loop {
            // First the clock. A change after the look then gets this time or a
            // later one.
            let now = clock();
            let (found, facts) = look()?;
            if is_settled(changed(&facts), (now.tv_sec, now.tv_nsec)) {
                return Ok((found, facts));
            }
            let since = Instant::now();
            sleep(PAUSE);
            self.0 = self.0.checked_sub(since.elapsed()).ok_or(Why::Changed)?;
        }
    }
}

struct Named {
    first: Stat,
    /// The path of the first name.
    path: Vec<Vec<u8>>,
    /// How many names were found.
    found: u64,
}

impl<W: Write> Walk<'_, W> {
    /// `before` is the first look at it.
    fn folder(&mut self, folder: OwnedFd, before: &Stat, name: Name) -> Result<(), Why> {
        self.count()?;
        let another = self
            .others
            .is_one(folder.as_fd(), before.st_dev, before.st_ino);
        if let Some(another) = another {
            return Err(Why::Another(another.to_owned()));
        }
        self.left.depth = self.left.depth.checked_sub(1).ok_or(Why::TooDeep)?;
        self.to.enter(name).map_err(not_taken)?;
        for name in list(folder.as_fd(), self.left.entries)? {
            self.path.push(name.to_bytes().to_vec());
            self.entry(folder.as_fd(), &name)?;
            self.path.pop();
        }
        // Another entry, or one less, changes the folder's own times.
        if !same(before, &fstat(&folder).map_err(why)?) {
            return Err(Why::Changed);
        }
        self.left.depth += 1;
        self.to.leave().map_err(not_taken)
    }

    fn entry(&mut self, folder: BorrowedFd, name: &CStr) -> Result<(), Why> {
        let (found, facts) = self.patience.first_look(self.clock, || {
            // This opens nothing for reading, so a pipe or a device does nothing.
            let found = open(folder, name, OFlags::PATH).map_err(why)?;
            let facts = fstat(&found).map_err(why)?;
            Ok((found, facts))
        })?;
        let sent = Name::new(name.to_bytes()).ok_or(Why::Failed(io::ErrorKind::InvalidData))?;
        match FileType::from_raw_mode(facts.st_mode) {
            FileType::Directory => {
                let flags = OFlags::RDONLY | OFlags::DIRECTORY;
                self.folder(self.reopen(folder, name, flags, &facts)?, &facts, sent)
            }
            FileType::RegularFile => {
                self.count()?;
                self.name(&facts)?;
                let size = u64::try_from(facts.st_size).map_err(|_| Why::TooLarge)?;
                self.left.bytes = self.left.bytes.checked_sub(size).ok_or(Why::TooLarge)?;
                let flags = OFlags::RDONLY | OFlags::NONBLOCK;
                let mut file = File::from(self.reopen(folder, name, flags, &facts)?);
                let again = file.try_clone().map_err(|e| Why::Failed(e.kind()))?;
                let unchanged = || fstat(&again).is_ok_and(|after| same(&facts, &after));
                let executable = facts.st_mode & 0o111 != 0;
                self.to
                    .file(sent, executable, size, &mut file, unchanged)
                    .map_err(|e| match e {
                        NotSent::Changed => Why::Changed,
                        NotSent::Read(e) => Why::Failed(e.kind()),
                        NotSent::Write(e) => not_taken(e),
                    })
            }
            FileType::Symlink => {
                self.count()?;
                self.name(&facts)?;
                let target = readlinkat(&found, c"", Vec::new()).map_err(why)?;
                let target = Target::new(target.to_bytes())
                    .ok_or(Why::Failed(io::ErrorKind::InvalidData))?;
                self.to.link(sent, target).map_err(not_taken)
            }
            _ => Err(Why::Special),
        }
    }

    /// Opens for reading what `facts` describe, and nothing that took its place.
    fn reopen(
        &self,
        folder: BorrowedFd,
        name: &CStr,
        flags: OFlags,
        facts: &Stat,
    ) -> Result<OwnedFd, Why> {
        let opened = open(folder, name, flags).map_err(why)?;
        let now = fstat(&opened).map_err(why)?;
        same(facts, &now).then_some(opened).ok_or(Why::Changed)
    }

    /// Notes one name of the file that `facts` describe.
    fn name(&mut self, facts: &Stat) -> Result<(), Why> {
        if facts.st_nlink == 1 {
            return Ok(());
        }
        let path = &self.path;
        let file = self
            .named
            .entry((facts.st_dev, facts.st_ino))
            .or_insert_with(|| Named {
                first: *facts,
                path: path.clone(),
                found: 0,
            });
        file.found += 1;
        // Renaming a file changes its `ctime`. Without this, one name that is
        // moved ahead of the walk would count twice and hide one outside.
        same(&file.first, facts).then_some(()).ok_or(Why::Changed)
    }

    /// Whether each file has been met as often as it has names. This can be
    /// said only at the end.
    fn all_names_seen(&mut self) -> Result<(), Why> {
        let outside = |f: &&Named| !is_count(&f.first, f.found);
        // The first one by its path, so that one tree always names one entry.
        match self.named.values().filter(outside).map(|f| &f.path).min() {
            None => Ok(()),
            Some(path) => {
                self.path.clone_from(path);
                Err(Why::NamedOutside)
            }
        }
    }

    fn count(&mut self) -> Result<(), Why> {
        let left = self.left.entries.checked_sub(1);
        self.left.entries = left.ok_or(Why::TooManyEntries)?;
        Ok(())
    }
}

/// Opens one name in `folder`: beneath it, through no link and on the same mount.
fn open(folder: BorrowedFd, name: &CStr, flags: OFlags) -> Result<OwnedFd, Errno> {
    let stay = ResolveFlags::BENEATH
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_XDEV;
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    loop {
        match openat2(folder, name, flags, Mode::empty(), stay) {
            // The kernel could not be sure while something else was renamed.
            Err(Errno::AGAIN | Errno::INTR) => {}
            other => return other,
        }
    }
}

/// The names in `folder`, sorted, so that one tree always gives one stream. It
/// stops early if there are more than `most`.
fn list(folder: BorrowedFd, most: u64) -> Result<Vec<std::ffi::CString>, Why> {
    let mut names = Vec::new();
    for entry in Dir::read_from(folder).map_err(why)? {
        let entry = entry.map_err(why)?;
        if matches!(entry.file_name().to_bytes(), b"." | b"..") {
            continue;
        }
        if names.len() as u64 >= most {
            return Err(Why::TooManyEntries);
        }
        names.push(entry.file_name().to_owned());
    }
    names.sort();
    Ok(names)
}

/// The clock that the kernel takes the time of a change from.
fn ticks() -> Timespec {
    clock_gettime(ClockId::RealtimeCoarse)
}

/// When a file last changed. The type of the second part differs between the two CPUs.
#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
fn changed(facts: &Stat) -> (i64, i64) {
    (facts.st_ctime as i64, facts.st_ctime_nsec as i64)
}

/// Whether a change from `now` on gets another time than the last one had. A time in
/// whole seconds may be rounded, and FAT rounds to two of them.
fn is_settled(changed: (i64, i64), now: (i64, i64)) -> bool {
    match changed {
        (seconds, 0) => seconds.saturating_add(2) <= now.0,
        _ => changed < now,
    }
}

/// Whether a file has exactly `found` names. The type of the count differs
/// between the two CPUs.
#[allow(clippy::useless_conversion)]
fn is_count(facts: &Stat, found: u64) -> bool {
    u64::from(facts.st_nlink) == found
}

/// Whether two looks at a file saw the same one, unchanged. `ctime` moves with
/// every change and cannot be set back by the file's owner.
fn same(a: &Stat, b: &Stat) -> bool {
    let facts = |s: &Stat| {
        (
            (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_nlink),
            (s.st_mtime, s.st_mtime_nsec, s.st_ctime, s.st_ctime_nsec),
        )
    };
    facts(a) == facts(b)
}

fn why(e: Errno) -> Why {
    match e {
        Errno::ACCESS | Errno::PERM => Why::Unreadable,
        Errno::XDEV => Why::MountPoint,
        // It was there a moment ago, or it was no link.
        Errno::NOENT | Errno::LOOP | Errno::NOTDIR => Why::Changed,
        other => Why::Failed(other.kind()),
    }
}

fn not_taken(e: io::Error) -> Why {
    Why::NotTaken(e.kind())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mount_point_is_not_entered() {
        let above = File::open("/sys/fs").unwrap();
        let opened = open(above.as_fd(), c"cgroup", OFlags::PATH);
        assert_eq!(opened.map_err(why).unwrap_err(), Why::MountPoint);
    }

    #[test]
    fn what_took_the_place_of_a_file_is_not_read() {
        let mut caps = Caps {
            entries: 1,
            depth: 1,
            bytes: 1,
        };
        let walk = Walk {
            others: &Others::none(),
            left: &mut caps,
            to: &mut Sender::new(Vec::new()),
            path: Vec::new(),
            named: HashMap::new(),
            clock: &ticks,
            patience: &mut Patience(PATIENCE),
        };
        let above = File::open("/proc/self").unwrap();
        let facts = |name| fstat(open(above.as_fd(), name, OFlags::PATH).unwrap()).unwrap();
        let reopen = |facts| walk.reopen(above.as_fd(), c"status", OFlags::RDONLY, facts);
        let (right, wrong) = (facts(c"status"), facts(c"limits"));
        assert!(reopen(&right).is_ok());
        assert_eq!(reopen(&wrong).unwrap_err(), Why::Changed);
    }

    #[test]
    fn no_name_leads_out() {
        let above = File::open("/usr/bin").unwrap();
        for out in [c"..", c"/etc", c"../lib"] {
            assert!(open(above.as_fd(), out, OFlags::PATH).is_err(), "{out:?}");
        }
    }

    #[test]
    fn only_an_older_change_is_told_apart_from_the_next_one() {
        for (changed, now, wanted) in [
            // Older, the same tick, and newer than the clock.
            ((100, 5), (100, 6), true),
            ((99, 999), (100, 0), true),
            ((100, 5), (100, 5), false),
            ((100, 6), (100, 5), false),
            ((101, 5), (100, 6), false),
            // Whole seconds, which may stand for two.
            ((100, 0), (100, 999), false),
            ((100, 0), (101, 999), false),
            ((100, 0), (102, 0), true),
            ((i64::MAX, 0), (100, 0), false),
        ] {
            assert_eq!(is_settled(changed, now), wanted, "{changed:?} at {now:?}");
        }
    }

    /// The facts of some file, with a made-up time of its last change.
    fn changed_at(seconds: i64, nanos: i64) -> Stat {
        let mut facts = fstat(File::open("/proc/self/status").unwrap()).unwrap();
        facts.st_ctime = seconds as _;
        facts.st_ctime_nsec = nanos as _;
        facts
    }

    #[test]
    fn after_a_wait_the_whole_look_is_taken_again() {
        let clock = std::cell::Cell::new(5);
        let ticks = || Timespec {
            tv_sec: 100,
            tv_nsec: clock.replace(clock.get() + 1),
        };
        // It changes once more after the first look.
        let mut looks = [("old", 5), ("new", 6), ("new", 6)].into_iter();
        let look = || {
            let (what, nanos) = looks.next().unwrap();
            Ok((what, changed_at(100, nanos)))
        };
        let mut patience = Patience(PATIENCE);
        let (what, facts) = patience.first_look(ticks, look).unwrap();
        assert_eq!((what, changed(&facts)), ("new", (100, 6)));
        assert_eq!(looks.next(), None);
        // What vanished in the meantime is not taken from the first look.
        let mut looks = [Ok(((), changed_at(200, 5))), Err(Why::Changed)].into_iter();
        let gone = patience.first_look(ticks, || looks.next().unwrap());
        assert_eq!(gone.err(), Some(Why::Changed));
    }

    #[test]
    fn a_clock_that_stands_still_ends_in_changed() {
        let ticks = || Timespec {
            tv_sec: 100,
            tv_nsec: 5,
        };
        let mut patience = Patience(Duration::from_millis(20));
        let mut at = |nanos| patience.first_look(ticks, || Ok(((), changed_at(100, nanos))));
        assert!(at(4).is_ok());
        assert_eq!(at(5).err(), Some(Why::Changed));
        // The limit is for all entries together.
        assert_eq!(at(6).err(), Some(Why::Changed));
        assert!(at(4).is_ok());
    }

    /// Each input alone could wait long enough. Together they can't.
    #[test]
    fn all_inputs_wait_out_of_one_time() {
        // It stands still for a while at each look, and then all is old enough.
        let since = std::cell::Cell::new(None::<Instant>);
        let clock = || {
            let began = since.get().unwrap_or_else(Instant::now);
            let over = began.elapsed() >= Duration::from_millis(600);
            since.set((!over).then_some(began));
            Timespec {
                tv_sec: if over { i64::MAX } else { 0 },
                tv_nsec: 0,
            }
        };
        let at = std::env::temp_dir().join(format!("zcage-together-{}", std::process::id()));
        std::fs::create_dir(&at).unwrap();
        let folder = File::open(&at).unwrap();
        std::fs::remove_dir(&at).unwrap();
        let names = ["first", "second"].map(|name| Label::new(name).unwrap());
        let others = Others::none();
        let inputs = names.each_ref().map(|name| Source {
            name,
            folder: folder.as_fd(),
            others: &others,
        });
        let sent = |inputs| {
            let mut caps = Caps {
                entries: 2,
                depth: 1,
                bytes: 0,
            };
            let patience = Patience(Duration::from_secs(1));
            let to = &mut Sender::new(Vec::new());
            send_by(&clock, patience, inputs, &mut caps, to).map_err(|e| (e.input, e.why))
        };
        assert_eq!(sent(&inputs[..1]), Ok(()));
        since.set(None);
        assert_eq!(sent(&inputs), Err(("second".into(), Why::Changed)));
    }

    /// All of them are old enough after one tick, so this waits about once and not once
    /// for each file.
    #[test]
    fn thousands_of_fresh_files_wait_together() {
        const FILES: u64 = 4000;
        let at = std::env::temp_dir().join(format!("zcage-fresh-{}", std::process::id()));
        std::fs::create_dir(&at).unwrap();
        for n in 0..FILES {
            std::fs::write(at.join(n.to_string()), "").unwrap();
        }
        let mut caps = Caps {
            entries: FILES + 1,
            depth: 1,
            bytes: 1,
        };
        let mut walk = Walk {
            others: &Others::none(),
            left: &mut caps,
            to: &mut Sender::new(Vec::new()),
            path: Vec::new(),
            named: HashMap::new(),
            clock: &ticks,
            patience: &mut Patience(PATIENCE),
        };
        let folder = OwnedFd::from(File::open(&at).unwrap());
        let look = || {
            let facts = fstat(&folder).unwrap();
            Ok((folder.try_clone().unwrap(), facts))
        };
        let (own, facts) = walk.patience.first_look(ticks, look).unwrap();
        let sent = walk.folder(own, &facts, Name::new(b"source").unwrap());
        let waited = PATIENCE - walk.patience.0;
        std::fs::remove_dir_all(&at).unwrap();
        assert_eq!(sent, Ok(()));
        // At one tick for each file it would be four seconds or more.
        assert!(waited < Duration::from_millis(500), "{waited:?}");
    }
}

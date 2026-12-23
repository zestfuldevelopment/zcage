//! Reads one input folder with the caller's own rights and sends it (SEC-ISO-005,
//! SEC-PLAT-004, SEC-AUTH-001).
//!
//! Everything is opened from the folder that was authorized, one name at a time.
//! No link is followed and no mount point is crossed. What cannot be copied
//! whole refuses the launch and is named. Nothing is left out silently.
//!
//! A hard link is another name for the same file, and the kernel tells only how
//! many names a file has. So a file with more names than the folder holds may
//! also be something that nobody granted, and is refused.

use rustix::fs::{Dir, FileType, Mode, OFlags, ResolveFlags, Stat, fstat, openat2, readlinkat};
use rustix::io::Errno;
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use zcage_protocol::stream::{Caps, Name, NotSent, Sender, Target};

/// Why an input was not sent. The stream is unfinished, so the writer refuses it.
#[derive(Debug)]
pub struct Unsent {
    /// The entry, by its path below the input. Empty for the input itself.
    pub entry: Vec<u8>,
    pub why: Why,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Why {
    /// The caller may not read it.
    Unreadable,
    /// A socket, pipe or device.
    Special,
    /// Another filesystem is mounted there.
    MountPoint,
    /// It also has a name outside the input, so it may not have been granted.
    NamedOutside,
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

/// Sends `folder` as one folder called `name`. `left` is what the whole stream
/// may still hold, and this lowers it.
pub fn send(
    folder: BorrowedFd,
    name: Name,
    left: &mut Caps,
    to: &mut Sender<impl Write>,
) -> Result<(), Unsent> {
    // Listed through a handle of its own, so that no other reader moves it.
    let mut walk = Walk {
        left,
        to,
        path: Vec::new(),
        named: HashMap::new(),
    };
    let own = open(folder, c".", OFlags::RDONLY | OFlags::DIRECTORY);
    own.map_err(why)
        .and_then(|own| walk.folder(own, name))
        .and_then(|()| walk.all_names_seen())
        .map_err(|why| Unsent {
            entry: walk.path.join(&b'/'),
            why,
        })
}

struct Walk<'a, W> {
    left: &'a mut Caps,
    to: &'a mut Sender<W>,
    /// Where it is, below the input. After an error it names the entry at fault.
    path: Vec<Vec<u8>>,
    /// Every file with several names, by its device and inode.
    named: HashMap<(u64, u64), Named>,
}

struct Named {
    first: Stat,
    /// The path of the first name.
    path: Vec<Vec<u8>>,
    /// How many names were found.
    found: u64,
}

impl<W: Write> Walk<'_, W> {
    fn folder(&mut self, folder: OwnedFd, name: Name) -> Result<(), Why> {
        self.count()?;
        self.left.depth = self.left.depth.checked_sub(1).ok_or(Why::TooDeep)?;
        let before = fstat(&folder).map_err(why)?;
        self.to.enter(name).map_err(not_taken)?;
        for name in list(folder.as_fd(), self.left.entries)? {
            self.path.push(name.to_bytes().to_vec());
            self.entry(folder.as_fd(), &name)?;
            self.path.pop();
        }
        // Another entry, or one less, changes the folder's own times.
        if !same(&before, &fstat(&folder).map_err(why)?) {
            return Err(Why::Changed);
        }
        self.left.depth += 1;
        self.to.leave().map_err(not_taken)
    }

    fn entry(&mut self, folder: BorrowedFd, name: &CStr) -> Result<(), Why> {
        // This opens nothing for reading, so a pipe or a device does nothing.
        let found = open(folder, name, OFlags::PATH).map_err(why)?;
        let facts = fstat(&found).map_err(why)?;
        let sent = Name::new(name.to_bytes()).ok_or(Why::Failed(io::ErrorKind::InvalidData))?;
        match FileType::from_raw_mode(facts.st_mode) {
            FileType::Directory => {
                let flags = OFlags::RDONLY | OFlags::DIRECTORY;
                self.folder(self.reopen(folder, name, flags, &facts)?, sent)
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
            left: &mut caps,
            to: &mut Sender::new(Vec::new()),
            path: Vec::new(),
            named: HashMap::new(),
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
}

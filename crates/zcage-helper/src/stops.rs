//! That a user wants one of their launches to end (SEC-PLAT-007, SEC-RES-002).
//!
//! The one who is asked is not the one who can end it: each launch has a helper of its
//! own. So the first leaves a mark, and the launch's own helper looks for it: while it
//! prepares, right before the start and then every second.
//!
//! A mark is an empty file with the launch's name, in a folder that only root can write
//! in and that is gone after a restart. **The name has the user who asked in it,** so a
//! mark never counts for another user's launch. A request ID is used only once, so the
//! mark of a launch never meets a later one.
//!
//! One who dies right after leaving a mark can leave it for a launch that there is not.
//! It then counts for a launch of the same user that takes that ID before a restart,
//! and that user had asked for it to be stopped.

use crate::launch_file::Name;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, openat, statat, unlinkat};
use rustix::io::Errno;
use rustix::path::Arg;
use std::ffi::CString;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

#[derive(Debug)]
pub struct Stops(OwnedFd);

/// Where the mark of one launch would be. **A look takes no memory and reads no disk,**
/// because the folder is open, the name is made and the folder is in memory.
#[derive(Debug)]
pub struct Mark {
    folder: OwnedFd,
    name: CString,
}

impl Mark {
    /// Whether the mark is there. **An error is no "no".** `INVAL`: something else is in
    /// its place.
    pub fn there(&self) -> Result<bool, Errno> {
        look(&self.folder, self.name.as_c_str())
    }

    /// A second handle on the same, for another thread.
    pub fn try_clone(&self) -> io::Result<Mark> {
        Ok(Mark {
            folder: self.folder.try_clone()?,
            name: self.name.clone(),
        })
    }
}

fn look(folder: &OwnedFd, name: impl Arg) -> Result<bool, Errno> {
    match statat(folder, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(facts) if FileType::from_raw_mode(facts.st_mode) == FileType::RegularFile => Ok(true),
        Ok(_) => Err(Errno::INVAL),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

impl Stops {
    pub fn open(path: &Path) -> io::Result<Stops> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(Stops(openat(CWD, path, flags, Mode::empty())?))
    }

    /// Leaves the mark. One that is there already is as good. `true` if it was not.
    pub fn ask(&self, name: Name) -> io::Result<bool> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        match openat(&self.0, name.text(), flags, Mode::RUSR | Mode::WUSR) {
            Ok(_) => Ok(true),
            Err(Errno::EXIST) if self.asked(name)? => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the mark is there. **An error is no "no".**
    pub fn asked(&self, name: Name) -> io::Result<bool> {
        match look(&self.0, name.text()) {
            Err(Errno::INVAL) => Err(io::Error::other("something else is in the mark's place")),
            there => Ok(there?),
        }
    }

    /// The mark of one launch, ready to be looked for again and again.
    pub fn mark(&self, name: Name) -> io::Result<Mark> {
        Ok(Mark {
            folder: self.0.try_clone()?,
            name: CString::new(name.text())?,
        })
    }

    /// Takes the mark away. **Whoever settles a launch does it after `Settled` is
    /// written.** Whoever leaves a mark looks at the launch afterwards, and takes it away
    /// if that is over by then, or was never there. So one of the two always sees the
    /// other, and none stays. Two who leave one see to each other in
    /// [`answers`](crate::answers).
    pub fn clear(&self, name: Name) -> io::Result<()> {
        match unlinkat(&self.0, name.text(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

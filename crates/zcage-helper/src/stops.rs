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
//! A mark is made only for a launch that has its file ([`answers`](crate::answers)). One
//! who dies at the wrong moment can leave it behind after that launch is over. It meets
//! no other one, and is gone with the next restart.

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

    /// Leaves the mark. One that is there already is as good.
    ///
    /// Somebody may [clear](Stops::clear) it between the two looks here, and then it is
    /// made again. That needs no limit of time: a mark is cleared only once its launch is
    /// over, so only that user's own stops of it keep this going.
    pub fn ask(&self, name: Name) -> io::Result<()> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        loop {
            match openat(&self.0, name.text(), flags, Mode::RUSR | Mode::WUSR) {
                Ok(_) => return Ok(()),
                Err(Errno::EXIST) if self.asked(name)? => return Ok(()),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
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
    /// written.** Whoever leaves a mark reads the launch afterwards, and takes it away if
    /// that is over by then. So one of the two always sees the other, and none stays.
    pub fn clear(&self, name: Name) -> io::Result<()> {
        match unlinkat(&self.0, name.text(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

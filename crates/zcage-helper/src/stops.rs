//! That a user wants one of their launches to end (SEC-PLAT-007, SEC-RES-002).
//!
//! The one who is asked is not the one who can end it: each launch has a helper of its
//! own. So the first leaves a mark, and the launch's own helper looks for it, once
//! before the start and then every second.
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
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use zcage_protocol::message::Reason;

#[derive(Debug)]
pub struct Stops(OwnedFd);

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
        match statat(&self.0, name.text(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(facts) if FileType::from_raw_mode(facts.st_mode) == FileType::RegularFile => {
                Ok(true)
            }
            Ok(_) => Err(io::Error::other("something else is in the mark's place")),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The last look right before the start. A stop that was accepted before this look
    /// keeps the workload from starting. A later one is found a second later. If it
    /// cannot look, nothing starts.
    pub fn may_start(&self, name: Name) -> Result<(), Reason> {
        match self.asked(name) {
            Ok(false) => Ok(()),
            Ok(true) => Err(Reason::Stopped),
            Err(_) => Err(Reason::HostFailure),
        }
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

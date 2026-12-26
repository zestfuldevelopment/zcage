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
//! A mark is made only for a launch that has its file ([`answers`](crate::answers)). One
//! who dies at the wrong moment can leave it behind after that launch is over. It meets
//! no other one, and is gone with the next restart.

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
    /// written.** Whoever leaves a mark reads the launch afterwards, and takes it away if
    /// that is over by then. So one of the two always sees the other, and none stays.
    pub fn clear(&self, name: Name) -> io::Result<()> {
        match unlinkat(&self.0, name.text(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

//! Makes the copies from the input stream (SEC-ISO-005, SEC-FS-001).
//!
//! **Root never calls this.** The program `zcage-copy-writer` does, as a user of
//! this task alone.

use rustix::fs::{Mode, OFlags, mkdirat, openat, symlinkat};
use rustix::io::Errno;
use std::fs::{File, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use zcage_protocol::stream::{Caps, Name, Refused, Sink, Target, receive};

/// Folders inside each other. The writer holds one descriptor for each.
pub const DEPTH: u32 = 64;

/// Writes one whole stream into the empty folder `into`. After an error, what is
/// there must be thrown away.
pub fn write(
    from: &mut impl Read,
    into: OwnedFd,
    entries: u64,
    bytes: u64,
) -> Result<(), Refused<io::Error>> {
    let caps = Caps {
        entries,
        depth: DEPTH,
        bytes,
    };
    let mut copies = Copies {
        top: into,
        entered: Vec::new(),
        open: None,
    };
    receive(from, caps, &mut copies)
}

struct Copies {
    top: OwnedFd,
    entered: Vec<OwnedFd>,
    open: Option<(File, bool)>,
}

impl Copies {
    fn here(&self) -> BorrowedFd<'_> {
        self.entered.last().unwrap_or(&self.top).as_fd()
    }
}

/// Every entry is made by a call that fails if the name exists, link or not.
impl Sink for Copies {
    type Error = io::Error;

    fn enter(&mut self, name: Name) -> io::Result<()> {
        let folder = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        mkdirat(self.here(), name.as_bytes(), Mode::from(0o700))?;
        let entered = openat(self.here(), name.as_bytes(), folder, Mode::empty())?;
        self.entered.push(entered);
        Ok(())
    }

    fn leave(&mut self) -> io::Result<()> {
        // The file server is another user, so the mode is set whatever the umask.
        let left = self.entered.pop().ok_or(Errno::INVAL)?;
        File::from(left).set_permissions(Permissions::from_mode(0o755))
    }

    fn file(&mut self, name: Name, executable: bool, _: u64) -> io::Result<()> {
        let new = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW;
        let file = openat(
            self.here(),
            name.as_bytes(),
            new | OFlags::CLOEXEC,
            Mode::from(0o600),
        )?;
        self.open = Some((file.into(), executable));
        Ok(())
    }

    fn content(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.open.as_mut().ok_or(Errno::INVAL)?.0.write_all(bytes)
    }

    fn file_done(&mut self) -> io::Result<()> {
        let (file, executable) = self.open.take().ok_or(Errno::INVAL)?;
        let mode = if executable { 0o555 } else { 0o444 };
        file.set_permissions(Permissions::from_mode(mode))
    }

    fn link(&mut self, name: Name, target: Target) -> io::Result<()> {
        Ok(symlinkat(target.as_bytes(), self.here(), name.as_bytes())?)
    }
}

/// Whether `folder` has nothing in it.
pub fn is_empty(folder: BorrowedFd) -> io::Result<bool> {
    for entry in rustix::fs::Dir::read_from(folder)? {
        if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
            return Ok(false);
        }
    }
    Ok(true)
}

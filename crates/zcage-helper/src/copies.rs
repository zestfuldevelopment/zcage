//! Makes the copies from the input stream (SEC-ISO-005, SEC-FS-001).
//!
//! **Root never calls this.** The program `zcage-copy-writer` does, as a user of
//! this task alone.

use rustix::fs::{Mode, OFlags, mkdirat, openat, symlinkat};
use rustix::io::Errno;
use std::collections::VecDeque;
use std::fs::{File, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use zcage_protocol::message::{INPUTS_MAX, Label};
use zcage_protocol::stream::{Caps, Name, Refused, Sink, Target, receive};

/// Folders inside each other. The writer holds one descriptor for each.
pub const DEPTH: u32 = 64;

/// What the helper puts before the stream: the name of each input, in the order in
/// which they follow. Their number (1), then each as its length (2) and its bytes.
///
/// It is short enough for an empty pipe, so nobody waits when it is written.
pub fn names<'a>(inputs: impl ExactSizeIterator<Item = &'a Label>) -> io::Result<Vec<u8>> {
    if inputs.len() > INPUTS_MAX {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = vec![inputs.len() as u8];
    for name in inputs {
        let name = name.as_str().as_bytes();
        bytes.extend((name.len() as u16).to_be_bytes());
        bytes.extend(name);
    }
    Ok(bytes)
}

/// Reads [`names`]. `None` if there is none, one is no name or something is missing.
fn read_names(from: &mut impl Read) -> Option<VecDeque<Label>> {
    let mut count = [0; 1];
    from.read_exact(&mut count).ok()?;
    let one = |from: &mut _| {
        let mut length = [0; 2];
        Read::read_exact(from, &mut length).ok()?;
        let mut name = vec![0; u16::from_be_bytes(length).into()];
        Read::read_exact(from, &mut name).ok()?;
        Label::new(std::str::from_utf8(&name).ok()?)
    };
    let count = usize::from(count[0]);
    let expected = (1..=INPUTS_MAX).contains(&count);
    expected.then(|| (0..count).map(|_| one(from)).collect())?
}

/// Why there are no whole copies.
#[derive(Debug)]
pub enum NotCopied {
    /// The helper's names could not be read.
    Names,
    /// Something at the top is not the input that comes next, or one is missing.
    NotAsNamed,
    Stream(Refused<io::Error>),
}

/// Writes the inputs that the helper names, and nothing else, into the empty folder
/// `into`. After an error, what is there must be thrown away.
pub fn write(
    from: &mut impl Read,
    into: OwnedFd,
    entries: u64,
    bytes: u64,
) -> Result<(), NotCopied> {
    let expected = read_names(from).ok_or(NotCopied::Names)?;
    let caps = Caps {
        entries,
        depth: DEPTH,
        bytes,
    };
    let mut copies = Copies {
        top: into,
        expected,
        not_as_named: false,
        entered: Vec::new(),
        open: None,
    };
    let received = receive(from, caps, &mut copies);
    if copies.not_as_named || (received.is_ok() && !copies.expected.is_empty()) {
        return Err(NotCopied::NotAsNamed);
    }
    received.map_err(NotCopied::Stream)
}

struct Copies {
    top: OwnedFd,
    /// The inputs that are still to come.
    expected: VecDeque<Label>,
    not_as_named: bool,
    entered: Vec<OwnedFd>,
    open: Option<(File, bool)>,
}

impl Copies {
    fn here(&self) -> BorrowedFd<'_> {
        self.entered.last().unwrap_or(&self.top).as_fd()
    }

    /// At the top there is only a folder for the next input.
    fn may_be_here(&mut self, folder: Option<Name>) -> io::Result<()> {
        if !self.entered.is_empty() {
            return Ok(());
        }
        let next = self.expected.pop_front();
        let as_named = folder
            .zip(next)
            .is_some_and(|(is, next)| is.as_bytes() == next.as_str().as_bytes());
        self.not_as_named = !as_named;
        as_named.then_some(()).ok_or_else(|| Errno::INVAL.into())
    }
}

/// Every entry is made by a call that fails if the name exists, link or not.
impl Sink for Copies {
    type Error = io::Error;

    fn enter(&mut self, name: Name) -> io::Result<()> {
        self.may_be_here(Some(name))?;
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
        self.may_be_here(None)?;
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
        self.may_be_here(None)?;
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

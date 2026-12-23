//! The input files of one launch, as one stream of bytes (SEC-PLAT-004,
//! SEC-ISO-005).
//!
//! The launcher reads the files as the caller and sends them with [`Sender`]. An
//! unprivileged writer calls [`receive`] and makes the copies. **Root reads none
//! of it.**
//!
//! No entry carries a path. Each has one [`Name`], and it goes into the folder
//! that was entered last. So a stream cannot say `..`, name a place outside the
//! copy or reach through a link.
//!
//! | Entry | Bytes after its kind |
//! | --- | --- |
//! | `1` enter a new folder | name |
//! | `2` file | name, `0` or `1` for executable, size (8), content, `1` |
//! | `3` link | name, target |
//! | `4` leave the folder | |
//! | `5` end | nothing may follow |
//!
//! A name or target is its length (2) and then its bytes. Numbers are big-endian.
//! The `1` after the content says that the file did not change while it was read.

use std::io::{self, Read, Write};

const ENTER: u8 = 1;
const FILE: u8 = 2;
const LINK: u8 = 3;
const LEAVE: u8 = 4;
const END: u8 = 5;
const UNCHANGED: u8 = 1;

/// The longest name that Linux accepts.
pub const NAME_MAX: usize = 255;
/// The longest link target that Linux accepts.
pub const TARGET_MAX: usize = 4095;

/// The name of one entry in one folder. Never a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name<'a>(&'a [u8]);

impl<'a> Name<'a> {
    /// `None` if it is empty, `.`, `..` or too long, or holds `/` or a zero byte.
    pub fn new(bytes: &'a [u8]) -> Option<Name<'a>> {
        let one_step = !matches!(bytes, b"" | b"." | b"..");
        let plain = !bytes.iter().any(|b| matches!(b, b'/' | 0));
        (one_step && plain && bytes.len() <= NAME_MAX).then_some(Name(bytes))
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// Where a link points. It is copied and never followed, so it may be any path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target<'a>(&'a [u8]);

impl<'a> Target<'a> {
    /// `None` if it is empty or too long, or holds a zero byte.
    pub fn new(bytes: &'a [u8]) -> Option<Target<'a>> {
        let usable = !bytes.is_empty() && !bytes.contains(&0);
        (usable && bytes.len() <= TARGET_MAX).then_some(Target(bytes))
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// What one stream may hold.
#[derive(Clone, Copy, Debug)]
pub struct Caps {
    /// Folders, files and links together.
    pub entries: u64,
    /// Folders inside each other.
    pub depth: u32,
    /// The content of all files together.
    pub bytes: u64,
}

/// Makes the copies. Every call is about the folder entered last. Each entry
/// must be made anew, and an entry that already exists is an error.
pub trait Sink {
    type Error;
    fn enter(&mut self, name: Name) -> Result<(), Self::Error>;
    fn leave(&mut self) -> Result<(), Self::Error>;
    /// Starts a file of `size` bytes. Exactly that many follow in `content`.
    fn file(&mut self, name: Name, executable: bool, size: u64) -> Result<(), Self::Error>;
    fn content(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
    /// The file is whole and did not change while it was read.
    fn file_done(&mut self) -> Result<(), Self::Error>;
    fn link(&mut self, name: Name, target: Target) -> Result<(), Self::Error>;
}

/// Why a stream was refused. Whatever was made from it must be thrown away.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused<E> {
    /// It stopped before `end`.
    CutShort,
    /// Reading it failed.
    Unreadable(io::ErrorKind),
    UnknownKind(u8),
    BadName,
    BadTarget,
    /// A flag that is neither `0` nor `1`.
    BadFlag,
    /// The launcher did not confirm that the file stayed the same.
    Changed,
    /// It left more folders than it entered.
    LeftTooFar,
    /// It ended inside a folder.
    EndedInside,
    /// Something came after `end`.
    AfterEnd,
    TooManyEntries,
    TooDeep,
    TooLarge,
    /// The copy could not be made.
    Sink(E),
}

/// Reads one whole stream into `sink`. It holds no more than one small piece in
/// memory, whatever the stream claims.
pub fn receive<S: Sink>(
    from: &mut impl Read,
    caps: Caps,
    sink: &mut S,
) -> Result<(), Refused<S::Error>> {
    let mut left = caps;
    let mut depth = 0u32;
    let mut buffer = [0u8; 8192];
    loop {
        let [kind] = take(from)?;
        if matches!(kind, ENTER | FILE | LINK) {
            left.entries = left.entries.checked_sub(1).ok_or(Refused::TooManyEntries)?;
        }
        match kind {
            ENTER => {
                let name = text(from, &mut buffer, NAME_MAX, Refused::BadName)?;
                let name = Name::new(name).ok_or(Refused::BadName)?;
                if depth >= caps.depth {
                    return Err(Refused::TooDeep);
                }
                depth += 1;
                sink.enter(name).map_err(Refused::Sink)?;
            }
            FILE => {
                let name = text(from, &mut buffer, NAME_MAX, Refused::BadName)?;
                let name = Name::new(name).ok_or(Refused::BadName)?;
                let executable = match take(from)? {
                    [0] => false,
                    [1] => true,
                    _ => return Err(Refused::BadFlag),
                };
                let size = u64::from_be_bytes(take(from)?);
                // Before a byte of it is written.
                left.bytes = left.bytes.checked_sub(size).ok_or(Refused::TooLarge)?;
                sink.file(name, executable, size).map_err(Refused::Sink)?;
                let mut rest = size;
                while rest > 0 {
                    let piece = usize::try_from(rest).map_or(buffer.len(), |r| r.min(buffer.len()));
                    fill(from, &mut buffer[..piece])?;
                    sink.content(&buffer[..piece]).map_err(Refused::Sink)?;
                    rest -= piece as u64;
                }
                if take(from)? != [UNCHANGED] {
                    return Err(Refused::Changed);
                }
                sink.file_done().map_err(Refused::Sink)?;
            }
            LINK => {
                let (names, targets) = buffer.split_at_mut(NAME_MAX);
                let name = text(from, names, NAME_MAX, Refused::BadName)?;
                let name = Name::new(name).ok_or(Refused::BadName)?;
                let target = text(from, targets, TARGET_MAX, Refused::BadTarget)?;
                let target = Target::new(target).ok_or(Refused::BadTarget)?;
                sink.link(name, target).map_err(Refused::Sink)?;
            }
            LEAVE => {
                depth = depth.checked_sub(1).ok_or(Refused::LeftTooFar)?;
                sink.leave().map_err(Refused::Sink)?;
            }
            END if depth > 0 => return Err(Refused::EndedInside),
            END => {
                return match take::<1, S::Error>(from) {
                    Err(Refused::CutShort) => Ok(()),
                    Err(other) => Err(other),
                    Ok(_) => Err(Refused::AfterEnd),
                };
            }
            other => return Err(Refused::UnknownKind(other)),
        }
    }
}

fn fill<E>(from: &mut impl Read, into: &mut [u8]) -> Result<(), Refused<E>> {
    from.read_exact(into).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => Refused::CutShort,
        other => Refused::Unreadable(other),
    })
}

fn take<const N: usize, E>(from: &mut impl Read) -> Result<[u8; N], Refused<E>> {
    let mut bytes = [0; N];
    fill(from, &mut bytes)?;
    Ok(bytes)
}

/// A length, then that many bytes. A length over `max` is refused unread.
fn text<'b, E>(
    from: &mut impl Read,
    buffer: &'b mut [u8],
    max: usize,
    too_long: Refused<E>,
) -> Result<&'b [u8], Refused<E>> {
    let length = usize::from(u16::from_be_bytes(take(from)?));
    if length > max {
        return Err(too_long);
    }
    let bytes = &mut buffer[..length];
    fill(from, bytes)?;
    Ok(bytes)
}

/// Why a file could not be sent. The stream is then unfinished, so the receiver
/// refuses all of it. Nothing more should be sent.
#[derive(Debug)]
pub enum NotSent {
    /// It had fewer bytes than its size, more, or other facts afterwards.
    Changed,
    Read(io::Error),
    Write(io::Error),
}

/// The launcher's side. Dropping it without [`end`](Self::end) leaves a stream
/// that is refused.
pub struct Sender<W>(W);

impl<W: Write> Sender<W> {
    pub fn new(to: W) -> Self {
        Sender(to)
    }

    pub fn enter(&mut self, name: Name) -> io::Result<()> {
        self.0.write_all(&[ENTER])?;
        self.text(name.0)
    }

    pub fn leave(&mut self) -> io::Result<()> {
        self.0.write_all(&[LEAVE])
    }

    pub fn link(&mut self, name: Name, target: Target) -> io::Result<()> {
        self.0.write_all(&[LINK])?;
        self.text(name.0)?;
        self.text(target.0)
    }

    /// Sends a file that had `size` bytes when it was opened. `unchanged` is
    /// asked once the content has been read, and must compare the file's facts
    /// with those from before.
    pub fn file(
        &mut self,
        name: Name,
        executable: bool,
        size: u64,
        content: &mut impl Read,
        unchanged: impl FnOnce() -> bool,
    ) -> Result<(), NotSent> {
        self.0.write_all(&[FILE]).map_err(NotSent::Write)?;
        self.text(name.0).map_err(NotSent::Write)?;
        self.0
            .write_all(&[executable.into()])
            .map_err(NotSent::Write)?;
        self.0
            .write_all(&size.to_be_bytes())
            .map_err(NotSent::Write)?;
        let mut buffer = [0u8; 8192];
        let mut rest = size;
        while rest > 0 {
            let piece = usize::try_from(rest).map_or(buffer.len(), |r| r.min(buffer.len()));
            let read = read_some(content, &mut buffer[..piece])?;
            if read == 0 {
                return Err(NotSent::Changed);
            }
            self.0.write_all(&buffer[..read]).map_err(NotSent::Write)?;
            rest -= read as u64;
        }
        if read_some(content, &mut buffer[..1])? != 0 || !unchanged() {
            return Err(NotSent::Changed);
        }
        self.0.write_all(&[UNCHANGED]).map_err(NotSent::Write)
    }

    /// Ends the stream and gives back what it was written to. Close that too:
    /// the receiver waits for the end of the input.
    pub fn end(mut self) -> io::Result<W> {
        self.0.write_all(&[END])?;
        self.0.flush()?;
        Ok(self.0)
    }

    fn text(&mut self, bytes: &[u8]) -> io::Result<()> {
        // A `Name` or `Target` always fits.
        let length = u16::try_from(bytes.len()).map_err(io::Error::other)?;
        self.0.write_all(&length.to_be_bytes())?;
        self.0.write_all(bytes)
    }
}

fn read_some(from: &mut impl Read, into: &mut [u8]) -> Result<usize, NotSent> {
    loop {
        match from.read(into) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other.map_err(NotSent::Read),
        }
    }
}

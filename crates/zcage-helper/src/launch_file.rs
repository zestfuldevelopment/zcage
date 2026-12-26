//! One file for each launch, on disk before each step (SEC-FS-002, SEC-AUD-005).
//! `launch_state` says what the entries mean.
//!
//! The file is a header and then entries. All numbers have their highest byte first.
//!
//! - Header: 8 fixed bytes, the version of the format (4), and the same with every
//!   bit turned (4). **Every later version has to keep this header.** Otherwise one
//!   damaged byte could look like another version, and that stops everything.
//! - Entry: the length of its body (4), the same with every bit turned (4), the body,
//!   and a SHA-256 (32). A body is one byte for its kind and the fields. The sum is
//!   over the sum of the entry before, or 32 zeros, and the body. So an entry that is
//!   missing in the middle is found: without `Starting`, a task that ran would seem
//!   never to have run.
//!
//! A write that was cut off leaves a last entry that is too short. It is ignored,
//! because its step was never taken. Anything else that is not as written here is
//! damage. **A changed length is damage too,** and never looks like a cut.
//!
//! When all is settled and delivered, the header changes to that of a launch that is
//! over, how it ended (2) and a SHA-256 (32) over the file's name and that. All of this
//! is one write. Then the rest is cut off. The name stays, so that nobody uses it again.
//!
//! **A launch gets all the disk that its file may need before anything runs**
//! ([`RESERVE`]), so that a disk that fills up meanwhile does not keep its end from
//! being written (SEC-RES-004). The file's length says nothing of it.

use crate::launch_state::{Entry, Kind, Message, Misplaced, Opened, State, UnitGroup};
use rustix::fs::{
    AtFlags, CWD, Dir, FallocateFlags, Mode, OFlags, fallocate, linkat, openat, statat,
};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::fs::{File, TryLockError};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{Duration, Instant};
use zcage_protocol::message::own::Fate;
use zcage_protocol::message::{Label, MESSAGE_MAX, Reason};

const OPEN: &[u8; 8] = b"zcagerun";
/// Differs from [`OPEN`] in many bits, so that no small change makes one the other.
const OVER: &[u8; 8] = b"ZCAGE-OK";
pub const VERSION: u32 = 1;
const HEADER: usize = 16;
const LENGTHS: usize = 8;
const SUM: usize = 32;
/// The whole file of a launch that is over. No other undamaged file is so short.
const OVER_LENGTH: usize = HEADER + 2 + SUM;
/// Room for a message with its own length, and for the fields before it.
const BODY_MAX: usize = MESSAGE_MAX + 64;
/// Set aside for the file of one launch: more than its messages take, of which the
/// intent is the only long one.
pub const RESERVE: u64 = 256 * 1024;
/// Far more than the longest launch that `State` allows. A longer file is not read.
const FILE_MAX: u64 = 1 << 20;

const OPENED: u8 = 1;
const STARTING: u8 = 2;
const MESSAGE: u8 = 3;
const DELIVERED: u8 = 4;
const REFUSED: u8 = 5;
const SETTLED: u8 = 6;

/// In the order of their codes, from 1.
const KINDS: [Kind; 9] = [
    Kind::SessionStarted,
    Kind::Intent,
    Kind::WorkloadStarted,
    Kind::TimeLimit,
    Kind::LauncherGone,
    Kind::Stop,
    Kind::Unresolved,
    Kind::Outcome,
    Kind::SessionClosed,
];

/// The name of a launch and of its file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name {
    pub user: u32,
    pub request_id: u128,
}

impl Name {
    pub fn text(self) -> String {
        format!("{}-{:032x}", self.user, self.request_id)
    }

    /// Only exactly what [`text`](Name::text) writes.
    pub fn parse(text: &str) -> Option<Name> {
        let (user, id) = text.split_once('-')?;
        let name = Name {
            user: user.parse().ok()?,
            request_id: u128::from_str_radix(id, 16).ok()?,
        };
        (name.text() == text).then_some(name)
    }
}

impl From<&Opened> for Name {
    fn from(opened: &Opened) -> Name {
        Name {
            user: opened.user,
            request_id: opened.request_id,
        }
    }
}

/// Behind the last whole entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub at: u64,
    /// The sum of that entry.
    pub sum: [u8; SUM],
}

/// What the bytes of a file say.
#[derive(Debug, PartialEq, Eq)]
pub enum Content {
    /// A launch that may not be over, and where its next entry goes.
    Open { state: Box<State>, next: Place },
    /// It is over. `whole`: the rest has not been cut off yet.
    Over { fate: Fate, whole: bool },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Fault {
    /// Of another version. **Nothing may be changed then, in any file.**
    Version(u32),
    /// What is wrong, and at which byte.
    Damaged { at: usize, why: Misplaced },
}

/// Reads a whole file. `name` is the one that it has.
pub fn read(bytes: &[u8], name: Name) -> Result<Content, Fault> {
    let damaged = |at, why| Fault::Damaged { at, why };
    let over = is_over(bytes)?;
    if over {
        let fate = fate_in(bytes, name).ok_or(damaged(HEADER, "no way it ended"))?;
        let whole = bytes.len() > OVER_LENGTH;
        return Ok(Content::Over { fate, whole });
    }
    let mut state: Option<State> = None;
    let mut at = HEADER;
    let mut sum = [0; SUM];
    loop {
        let (entry, length) = match entry_at(&bytes[at..], &mut sum) {
            Ok(Some(found)) => found,
            // The end, or a cut. The first entry is there before the file has a name.
            Ok(None) => {
                let state = state.ok_or(damaged(at, "no first entry"))?;
                let state = Box::new(state);
                let next = Place { at: at as u64, sum };
                return Ok(Content::Open { state, next });
            }
            Err(why) => return Err(damaged(at, why)),
        };
        match (&mut state, entry) {
            (Some(state), entry) => state.add(&entry).map_err(|why| damaged(at, why))?,
            (None, Entry::Opened(opened)) => {
                // Another launch's file under this name would give back its slot.
                if Name::from(&opened) != name {
                    return Err(damaged(at, "the file of another launch"));
                }
                state = Some(State::new(opened));
            }
            (None, _) => return Err(damaged(at, "the first entry is another")),
        }
        at += length;
    }
}

/// Reads the header: whether this launch is over.
fn is_over(bytes: &[u8]) -> Result<bool, Fault> {
    let damaged = |why| Fault::Damaged { at: 0, why };
    let (magic, rest) = bytes.split_first_chunk::<8>().ok_or(damaged("no header"))?;
    let versions = rest.first_chunk().ok_or(damaged("no header"))?;
    if magic != OPEN && magic != OVER {
        return Err(damaged("not a launch's file"));
    }
    let versions = u64::from_be_bytes(*versions);
    let (version, turned) = ((versions >> 32) as u32, versions as u32);
    if version != !turned {
        return Err(damaged("a wrong version"));
    }
    match version {
        VERSION => Ok(magic == OVER),
        other => Err(Fault::Version(other)),
    }
}

/// How a launch that is over ended.
fn fate_in(bytes: &[u8], name: Name) -> Option<Fate> {
    let (code, rest) = bytes.get(HEADER..)?.split_first_chunk::<2>()?;
    let sum = rest.first_chunk::<SUM>()?;
    let right = *sum == sum_of_fate(name, code);
    Fate::from_code(*code).filter(|_| right)
}

fn sum_of_fate(name: Name, code: &[u8; 2]) -> [u8; SUM] {
    Sha256::new()
        .chain_update(name.text())
        .chain_update(code)
        .finalize()
        .into()
}

/// The entry that `bytes` begin with, and its length. `None` if they end before it
/// does. `sum` is that of the entry before, and then its own.
fn entry_at(bytes: &[u8], sum: &mut [u8; SUM]) -> Result<Option<(Entry, usize)>, Misplaced> {
    let Some((lengths, rest)) = bytes.split_first_chunk::<LENGTHS>() else {
        return Ok(None);
    };
    let lengths = u64::from_be_bytes(*lengths);
    let (length, turned) = ((lengths >> 32) as u32, lengths as u32);
    if length != !turned || length as usize > BODY_MAX {
        return Err("a wrong length");
    }
    let length = length as usize;
    let Some((body, theirs)) = rest.get(..length + SUM).map(|b| b.split_at(length)) else {
        return Ok(None);
    };
    *sum = sum_of(sum, body);
    if sum != theirs {
        return Err("a wrong sum");
    }
    let entry = decode(body).ok_or("not an entry")?;
    Ok(Some((entry, LENGTHS + length + SUM)))
}

fn sum_of(before: &[u8; SUM], body: &[u8]) -> [u8; SUM] {
    Sha256::new()
        .chain_update(before)
        .chain_update(body)
        .finalize()
        .into()
}

/// The entry as it is written, and its sum.
fn frame(entry: &Entry, before: &[u8; SUM]) -> io::Result<(Vec<u8>, [u8; SUM])> {
    let body = encode(entry)?;
    if body.len() > BODY_MAX {
        return Err(io::Error::other("the entry is too long"));
    }
    let length = u32::try_from(body.len()).map_err(io::Error::other)?;
    let sum = sum_of(before, &body);
    let lengths = [length.to_be_bytes(), (!length).to_be_bytes()].concat();
    Ok(([&lengths[..], &body, &sum].concat(), sum))
}

fn header(magic: &[u8; 8]) -> Vec<u8> {
    [
        &magic[..],
        &VERSION.to_be_bytes(),
        &(!VERSION).to_be_bytes(),
    ]
    .concat()
}

fn encode(entry: &Entry) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let text = |out: &mut Vec<u8>, text: &str| -> io::Result<()> {
        out.push(u8::try_from(text.len()).map_err(io::Error::other)?);
        out.extend(text.as_bytes());
        Ok(())
    };
    match entry {
        Entry::Opened(o) => {
            out.push(OPENED);
            out.extend(o.user.to_be_bytes());
            out.extend(o.request_id.to_be_bytes());
            text(&mut out, o.session.as_str())?;
            out.extend(o.slot.to_be_bytes());
            text(&mut out, &o.group.unit)?;
            out.extend(o.group.boot_id.to_be_bytes());
            out.extend(o.group.inode.to_be_bytes());
        }
        Entry::Starting(at) => {
            out.push(STARTING);
            out.extend(at.as_secs().to_be_bytes());
            out.extend(at.subsec_nanos().to_be_bytes());
        }
        Entry::Message(m) => {
            let code = KINDS.iter().position(|k| *k == m.kind);
            out.extend([MESSAGE, code.map_or(0, |at| at as u8 + 1)]);
            out.extend(m.sequence.to_be_bytes());
            out.extend(m.event_id.to_be_bytes());
            out.extend(&m.bytes);
        }
        Entry::Delivered(sequence) => {
            out.push(DELIVERED);
            out.extend(sequence.to_be_bytes());
        }
        Entry::Refused(sequence) => {
            out.push(REFUSED);
            out.extend(sequence.to_be_bytes());
        }
        Entry::Settled => out.push(SETTLED),
    }
    Ok(out)
}

fn decode(body: &[u8]) -> Option<Entry> {
    let mut f = Fields(body);
    let entry = match f.byte()? {
        OPENED => Entry::Opened(Opened {
            user: u32::from_be_bytes(f.array()?),
            request_id: u128::from_be_bytes(f.array()?),
            session: Label::new(f.text()?)?,
            slot: u16::from_be_bytes(f.array()?),
            group: UnitGroup {
                unit: f.text()?.to_owned(),
                boot_id: u128::from_be_bytes(f.array()?),
                inode: f.number()?,
            },
        }),
        STARTING => {
            let (seconds, nanos) = (f.number()?, u32::from_be_bytes(f.array()?));
            let time = (nanos < 1_000_000_000).then(|| Duration::new(seconds, nanos));
            Entry::Starting(time?)
        }
        MESSAGE => Entry::Message(Message {
            kind: *KINDS.get(usize::from(f.byte()?).checked_sub(1)?)?,
            sequence: f.number()?,
            event_id: u128::from_be_bytes(f.array()?),
            bytes: std::mem::take(&mut f.0).to_vec(),
        }),
        DELIVERED => Entry::Delivered(f.number()?),
        REFUSED => Entry::Refused(f.number()?),
        SETTLED => Entry::Settled,
        _ => return None,
    };
    f.0.is_empty().then_some(entry)
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*first)
    }

    fn byte(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }

    fn number(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn text(&mut self) -> Option<&'a str> {
        let length = self.byte()?.into();
        let (text, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        std::str::from_utf8(text).ok()
    }
}

/// What the file is written through, so that a test can make each step fail.
pub trait Disk {
    fn put(&self, bytes: &[u8], at: u64) -> io::Result<()>;
    fn cut(&self, length: u64) -> io::Result<()>;
    /// Everything before is on disk when this returns.
    fn sync(&self) -> io::Result<()>;
    /// Sets [`RESERVE`] aside again, after a cut has given some of it back.
    fn reserve(&self) -> io::Result<()> {
        Ok(())
    }
}

/// For a test that looks at a launch again after it has let go of it.
///
/// The lock is a `flock`, which belongs to the open file and not to one handle. A test that
/// starts a program in another thread of the same process copies every handle into the
/// child, and the child holds its copy until its `exec`. So the lock can stay for a moment
/// after the file is dropped. Unlocking by name frees it for every copy.
#[cfg(test)]
impl LaunchFile {
    pub(crate) fn let_go(self) -> io::Result<()> {
        self.disk.unlock()
    }
}

impl Disk for File {
    fn put(&self, bytes: &[u8], at: u64) -> io::Result<()> {
        self.write_all_at(bytes, at)
    }

    fn cut(&self, length: u64) -> io::Result<()> {
        // Setting the length that it has would give back what was set aside.
        match self.metadata()?.len() == length {
            true => Ok(()),
            false => self.set_len(length),
        }
    }

    fn sync(&self) -> io::Result<()> {
        self.sync_all()
    }

    fn reserve(&self) -> io::Result<()> {
        set_aside(self, RESERVE)
    }
}

/// A filesystem that cannot do this goes without.
fn set_aside(file: &File, bytes: u64) -> io::Result<()> {
    let flags = FallocateFlags::KEEP_SIZE;
    match rustix::io::retry_on_intr(|| fallocate(file, flags, 0, bytes)) {
        Err(Errno::OPNOTSUPP | Errno::NOSYS) => Ok(()),
        other => Ok(other?),
    }
}

/// The file of a launch that is not over. Whoever has it holds its lock.
#[derive(Debug)]
pub struct LaunchFile<D = File> {
    disk: D,
    state: State,
    next: Place,
    /// Something may be behind `next` that is no whole entry.
    ragged: bool,
    /// Nobody knows what is on the disk.
    broken: bool,
    /// Keeps the kernel from dropping the file's name from memory, so that whoever is
    /// asked to stop the launch [finds it](Folder::has) although the disk hangs. The
    /// file itself was opened before it had a name, and holds none.
    name: Option<OwnedFd>,
}

impl LaunchFile {
    /// A second handle of the file. **The lock stays while either one is open,** so
    /// nobody else takes the launch until both are closed, also after it was cut down.
    pub fn keep_lock(&self) -> io::Result<File> {
        self.disk.try_clone()
    }
}

impl<D: Disk> LaunchFile<D> {
    /// `disk` says `state` up to `next`, and has perhaps a cut entry behind it.
    pub fn new(disk: D, state: State, next: Place) -> LaunchFile<D> {
        LaunchFile {
            disk,
            state,
            next,
            ragged: true,
            broken: false,
            name: None,
        }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Writes one entry. **Its step may be taken only after `Ok`.** After an error the
    /// step must not be taken, although the entry may be there: that is the same as a
    /// death between the two.
    pub fn add(&mut self, entry: &Entry) -> io::Result<()> {
        // Never writes what could not be read again.
        let mut state = self.state.clone();
        state.add(entry).map_err(io::Error::other)?;
        let (bytes, sum) = frame(entry, &self.next.sum)?;
        let at = self.next.at + bytes.len() as u64;
        self.even_out()?;
        self.ragged = true;
        self.disk.put(&bytes, self.next.at)?;
        self.sync()?;
        self.ragged = false;
        self.next = Place { at, sum };
        self.state = state;
        Ok(())
    }

    /// Removes a cut entry. Another one behind it would make it damage.
    fn even_out(&mut self) -> io::Result<()> {
        if self.broken {
            return Err(io::Error::other("a write to the launch's file was lost"));
        }
        if self.ragged {
            self.disk.cut(self.next.at)?;
            // What it has of it is still there. Without the rest, the write that
            // follows says whether there is room.
            let _ = self.disk.reserve();
            self.sync()?;
            self.ragged = false;
        }
        Ok(())
    }

    /// After a failed sync, a later one can succeed although bytes were lost.
    fn sync(&mut self) -> io::Result<()> {
        self.disk.sync().inspect_err(|_| self.broken = true)
    }

    /// Leaves only the name and a header. An error if something is still to do.
    pub fn cut_down(mut self) -> io::Result<()> {
        if !self.state.to_do().cut_down {
            return Err(io::Error::other("the launch is not over"));
        }
        self.even_out()?;
        let name = Name::from(&self.state.opened);
        cut_down(&self.disk, name, self.state.fate())
    }
}

/// First the header and how it ended, which alone say that the launch is over.
fn cut_down(disk: &impl Disk, name: Name, fate: Fate) -> io::Result<()> {
    let code = fate.code().ok_or(io::ErrorKind::InvalidInput)?;
    let start = [
        header(OVER),
        code.to_vec(),
        sum_of_fate(name, &code).to_vec(),
    ]
    .concat();
    disk.put(&start, 0)?;
    disk.sync()?;
    disk.cut(OVER_LENGTH as u64)?;
    disk.sync()
}

/// The folder of all launch files, held open. Only root can write in it.
#[derive(Debug)]
pub struct Folder(OwnedFd, u64);

/// What [`Folder::take`] finds.
#[derive(Debug)]
pub enum Taken {
    /// Somebody holds the lock, so this launch is running or is being settled.
    Running,
    Open(Box<LaunchFile>),
    Over,
    Fault(Fault),
    /// The system did not let it be read, or finished. **That says nothing about the
    /// file,** which may be good, and nothing about any other.
    Failed(io::Error),
}

/// Why a launch has no file, and so must not go on.
#[derive(Debug)]
pub enum NotBegun {
    /// This user has used the request ID, at any time since zcage was installed.
    Used,
    Failed(io::Error),
}

impl NotBegun {
    pub fn reason(&self) -> Reason {
        match self {
            NotBegun::Used => Reason::RequestIdUsed,
            NotBegun::Failed(_) => Reason::HostFailure,
        }
    }
}

impl<E: Into<io::Error>> From<E> for NotBegun {
    fn from(e: E) -> NotBegun {
        NotBegun::Failed(e.into())
    }
}

/// What [`Folder::look`] finds.
#[derive(Debug, PartialEq, Eq)]
pub enum Look {
    Nothing,
    /// What the file says. **Nobody knows whether its helper lives.**
    Open(Box<State>),
    Over(Fate),
    Fault(Fault),
}

/// Which files `recover` has to take, one by one.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Choice {
    /// Every launch that is not known to be over. Only [`Folder::take`] can say, under
    /// the lock, which of them run and which are damaged.
    pub work: Vec<Name>,
    /// Not a launch's name. Nobody touches these.
    pub strange: Vec<String>,
}

/// Why nothing may be done with any file.
#[derive(Debug)]
pub enum Stopped {
    /// A newer or older zcage wrote this one.
    Version(Name, u32),
    Io(io::Error),
}

impl From<io::Error> for Stopped {
    fn from(e: io::Error) -> Stopped {
        Stopped::Io(e)
    }
}

impl Folder {
    pub fn open(path: &Path) -> io::Result<Folder> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(Folder(openat(CWD, path, flags, Mode::empty())?, RESERVE))
    }

    /// Sets this much aside for a new file in place of [`RESERVE`], so that a test
    /// can ask for more than any disk has.
    pub fn reserving(self, bytes: u64) -> Folder {
        Folder(self.0, bytes)
    }

    /// Makes the file of a new launch, with its first entry and its lock.
    ///
    /// It gets its name last. So nobody ever sees one without its first entry, or
    /// finds it unlocked while its helper lives.
    pub fn begin(&self, opened: Opened) -> Result<LaunchFile, NotBegun> {
        let flags = OFlags::RDWR | OFlags::TMPFILE | OFlags::CLOEXEC;
        let file = File::from(openat(&self.0, ".", flags, Mode::RUSR | Mode::WUSR)?);
        file.try_lock()?;
        let (first, sum) = frame(&Entry::Opened(opened.clone()), &[0; SUM])?;
        let bytes = [header(OPEN), first].concat();
        file.put(&bytes, 0)?;
        // Before it has a name, so a disk without this much room starts nothing.
        set_aside(&file, self.1)?;
        file.sync()?;
        let name = Name::from(&opened).text();
        // The other way to give it a name needs `CAP_DAC_READ_SEARCH`.
        let itself = format!("/proc/self/fd/{}", file.as_raw_fd());
        match linkat(CWD, itself, &self.0, &name, AtFlags::SYMLINK_FOLLOW) {
            Err(Errno::EXIST) => return Err(NotBegun::Used),
            other => other?,
        }
        rustix::fs::fsync(&self.0)?;
        let held = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let held = openat(&self.0, &name, held, Mode::empty())?;
        let next = Place {
            at: bytes.len() as u64,
            sum,
        };
        let mut launch = LaunchFile::new(file, State::new(opened), next);
        launch.name = Some(held);
        Ok(launch)
    }

    /// Takes the lock of a launch's file and reads it. Changes nothing, unless the
    /// launch is over and its rest was not cut off. **Whoever gets `Open` settles it,**
    /// because everybody else leaves it alone meanwhile.
    ///
    /// The kernel frees the lock when the last handle is closed. A child has a copy only
    /// until its `exec` (`CLOEXEC`), so a child that survives that never keeps the lock of
    /// a dead helper.
    pub fn take(&self, name: Name) -> Taken {
        self.try_take(name).unwrap_or_else(Taken::Failed)
    }

    fn try_take(&self, name: Name) -> io::Result<Taken> {
        let file = self.file(&name.text(), OFlags::RDWR)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(Taken::Running),
            Err(TryLockError::Error(e)) => return Err(e),
        }
        let bytes = all_of(&file)?;
        if bytes.len() as u64 > FILE_MAX {
            return Ok(Taken::Fault(too_long(&bytes)));
        }
        Ok(match read(&bytes, name) {
            Ok(Content::Open { state, next }) => {
                Taken::Open(Box::new(LaunchFile::new(file, *state, next)))
            }
            Ok(Content::Over { fate, whole }) => {
                if whole {
                    cut_down(&file, name, fate)?;
                }
                Taken::Over
            }
            Err(fault) => Taken::Fault(fault),
        })
    }

    /// Looks at the header of every file. It changes nothing and takes no lock, so it
    /// never keeps anybody from settling one. The version of a running launch's file
    /// counts too.
    ///
    /// A file that cannot be read now is among the work. If [`take`](Folder::take) then
    /// finds another version, everything has to stop there.
    pub fn choose(&self) -> Result<Choice, Stopped> {
        let mut choice = Choice::default();
        for entry in Dir::read_from(&self.0).map_err(io::Error::from)? {
            let entry = entry.map_err(io::Error::from)?;
            let text = entry.file_name().to_string_lossy().into_owned();
            let Some(name) = Name::parse(&text) else {
                if text != "." && text != ".." {
                    choice.strange.push(text);
                }
                continue;
            };
            let over = self.file(&text, OFlags::RDONLY).and_then(|file| {
                let mut start = [0; HEADER];
                file.read_exact_at(&mut start, 0)?;
                Ok((
                    is_over(&start),
                    file.metadata()?.len() == OVER_LENGTH as u64,
                ))
            });
            match over {
                Ok((Err(Fault::Version(other)), _)) => return Err(Stopped::Version(name, other)),
                Ok((Ok(true), true)) => {}
                _ => choice.work.push(name),
            }
        }
        choice.work.sort();
        choice.strange.sort();
        Ok(choice)
    }

    /// Reads one launch's file for a question. It takes no lock, because a `settle` that
    /// finds the lock held gives up. Its helper may write meanwhile, so this reads again
    /// until two readings are the same.
    pub fn look(&self, name: Name, until: Instant) -> io::Result<Look> {
        let file = match self.file(&name.text(), OFlags::RDONLY) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Look::Nothing),
            other => other?,
        };
        let mut bytes = all_of(&file)?;
        loop {
            let again = all_of(&file)?;
            if again == bytes {
                break;
            }
            if Instant::now() >= until {
                return Err(io::ErrorKind::TimedOut.into());
            }
            bytes = again;
        }
        if bytes.len() as u64 > FILE_MAX {
            return Ok(Look::Fault(too_long(&bytes)));
        }
        Ok(match read(&bytes, name) {
            Ok(Content::Open { state, .. }) => Look::Open(state),
            Ok(Content::Over { fate, .. }) => Look::Over(fate),
            Err(fault) => Look::Fault(fault),
        })
    }

    /// Whether there is a launch of this name. **Only the name is looked at,** and
    /// nothing of the file is read. A launch file is never taken away, so a name that is
    /// there stays.
    pub fn has(&self, name: Name) -> io::Result<bool> {
        match statat(&self.0, name.text(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The launches of one user whose files have not the length of one that is over. It
    /// opens no file, and of other users' it sees the names only. `false`: there may be
    /// more, because `most` were found or the time was over.
    ///
    /// **The length is enough here.** A file gets its name after its first entry, which
    /// alone is longer, and only `cut_down` makes it shorter, once its new start is on disk.
    /// So a launch that runs has this length only if something else damaged its file. Then a
    /// list leaves it out, but a question about its ID is not answered, and `recover`, which
    /// reads the start, names it. To read each file here would cost a disk access for every
    /// launch that this user ever had.
    pub fn of(&self, user: u32, most: usize, until: Instant) -> io::Result<(Vec<Name>, bool)> {
        let mut found = Vec::new();
        for entry in Dir::read_from(&self.0)? {
            let entry = entry?;
            if Instant::now() >= until {
                return Ok((found, false));
            }
            let name = entry.file_name().to_str().ok().and_then(Name::parse);
            let Some(name) = name.filter(|name| name.user == user) else {
                continue;
            };
            let facts = statat(&self.0, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)?;
            if facts.st_size == OVER_LENGTH as i64 {
                continue;
            }
            if found.len() == most {
                return Ok((found, false));
            }
            found.push(name);
        }
        Ok((found, true))
    }

    /// Opens a file of this folder. A link is not followed. A folder or a pipe in its
    /// place does not hold this up, and cannot be read then.
    fn file(&self, name: &str, access: OFlags) -> io::Result<File> {
        let flags = access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        Ok(File::from(openat(&self.0, name, flags, Mode::empty())?))
    }
}

/// From its start, and one byte more than a launch's file can have.
fn all_of(file: &File) -> io::Result<Vec<u8>> {
    let mut file = file;
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take(FILE_MAX + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn too_long(bytes: &[u8]) -> Fault {
    let why = "longer than any launch's file";
    is_over(bytes)
        .err()
        .unwrap_or(Fault::Damaged { at: 0, why })
}

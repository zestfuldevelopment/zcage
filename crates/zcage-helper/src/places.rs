//! How many launches there may be, and how much memory they may take together
//! (SEC-RES-002, SEC-RES-004).
//!
//! **Every member has an equal part, and nobody gets more than it.** So one member who
//! starts all they can keeps nobody else from starting something. [`Shares::allow`] is the
//! whole rule and touches nothing.
//!
//! A launch that is there has a **slot**: a symbolic link in one folder, whose name is a
//! number and whose target says whose launch it is and how much memory is set aside for
//! it. Nothing follows the link. All helpers count by these links, one at a time behind a
//! lock. The kernel frees the lock if a helper dies. **A slot goes only when nothing of its
//! launch is left,** so a launch that cannot be ended goes on counting.
//!
//! The IDs of a slot are three of each range of the tasks' account
//! ([`ranges`](zcage_protocol::ranges)).

use crate::facts::memory;
use crate::launch_file::Name;
use crate::mount::{room, writer_memory};
use crate::order::CAPS;
use crate::unit_group::number;
use rustix::fs::{AtFlags, CWD, Dir, FlockOperation, Mode, OFlags};
use rustix::fs::{flock, openat, readlinkat, symlinkat, unlinkat};
use rustix::io::Errno;
use rustix::param::page_size;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_protocol::message::{self, Reason};
use zcage_protocol::setting::{self, Limits};

/// How many slots there are. Each has three user IDs and three group IDs.
pub const SLOTS: u16 = Limits::MOST_LAUNCHES as u16;
/// The most launches of one member, however few members there are.
pub const OF_ONE: u32 = 16;
/// What the questions of one member can take: 8 at a time with 8 MiB each.
const QUESTIONS: u64 = 64 << 20;
/// gVisor and the image, which each launch reads into memory.
const PROGRAMS: u64 = 25 << 20;

/// What all members share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shares {
    pub members: u32,
    /// Launches of all members at the same time.
    pub launches: u32,
    /// Memory for all launches and questions.
    pub memory: u64,
    /// What the largest launch needs that an order may ask for.
    pub largest: u64,
}

/// What is there already.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    pub launches: u32,
    pub memory: u64,
}

impl Shares {
    /// What `limits.json` gives to this many members, on a machine with this much memory
    /// and pages of this size.
    pub fn of(limits: &Limits, members: u32, machine: u64, page: u64) -> Shares {
        Shares {
            members,
            launches: limits.launches,
            // More than the machine has would promise what nobody can give.
            memory: limits.memory_bytes.unwrap_or(machine / 2).min(machine),
            largest: needs(&CAPS, page),
        }
    }

    /// The same from the machine itself: the settings at `settings`, which have to belong to
    /// `owner`, and the memory that the kernel shows in `proc`. The helper gives
    /// [`Limits::PATH`], 0 and `/proc`, and a launch and a question about the machine both
    /// use this.
    ///
    /// **An error says why nothing new may start.** Nothing takes the place of a setting that
    /// is missing or cannot be used. It is for the log, because only an administrator can
    /// change that. A stop does not come here.
    pub fn read(settings: &Path, owner: u32, proc: &Path, members: u32) -> Result<Shares, String> {
        let why = |what: String| format!("{}: {what}", settings.display());
        let text = setting::read(settings, owner).map_err(|e| why(e.to_string()))?;
        let text = text.ok_or_else(|| why("not there".to_owned()))?;
        let limits = Limits::parse(&text).ok_or_else(|| why("not understood".to_owned()))?;
        let machine = memory(proc).ok_or("the machine's memory cannot be read")?;
        Ok(Shares::of(&limits, members, machine, page_size() as u64))
    }

    /// The launches of one member. Never less than one.
    pub fn launches_of_one(&self) -> u32 {
        (self.launches / self.members.max(1)).clamp(1, OF_ONE)
    }

    /// What launches can have, after the questions. Those never get more than a quarter.
    fn for_launches(&self) -> u64 {
        let questions = QUESTIONS.saturating_mul(self.members.into());
        self.memory - questions.min(self.memory / 4)
    }

    /// The memory for one member's launches.
    pub fn memory_of_one(&self) -> u64 {
        self.for_launches() / u64::from(self.members.max(1))
    }

    fn memory_adds_up(&self) -> bool {
        self.memory_of_one() >= self.largest
    }

    /// Whether every member can have their whole part at the same time, whatever the others
    /// do. **If not, others can be in the way,** and `check` has to say so.
    pub fn add_up(&self) -> bool {
        self.members <= self.launches && self.memory_adds_up()
    }

    /// Whether a member who has `theirs` may have one more launch that needs `needs`, while
    /// all members together have `all`.
    ///
    /// **Nobody gets more than their part,** with one exception: where the parts are too
    /// small for the largest launch, a member's only launch may be larger than theirs, if
    /// there is room. Otherwise nobody could start such a launch.
    pub fn allow(&self, needs: u64, theirs: Held, all: Held) -> Result<(), Reason> {
        if theirs.launches >= self.launches_of_one() {
            return Err(Reason::TooManyLaunches);
        }
        let more = |held: Held| held.memory.checked_add(needs);
        let within = |held, most| more(held).is_some_and(|sum| sum <= most);
        if needs > self.for_launches()
            || (theirs.launches > 0 || self.memory_adds_up())
                && !within(theirs, self.memory_of_one())
        {
            return Err(Reason::NoMemoryLeft);
        }
        // Their part has room, so others are in the way. With equal parts that only
        // happens where these are smaller than one launch, or after the group changed.
        if all.launches >= self.launches || !within(all, self.for_launches()) {
            return Err(Reason::Busy);
        }
        Ok(())
    }
}

/// The memory to set aside for a launch with these limits, which
/// [`order::check`](crate::order::check) has let pass. It has all that the task and the
/// writer may use, with the copies. **The writer's own 32 MiB also have to do for the
/// helper, which is an estimate.**
pub fn needs(limits: &message::Limits, page: u64) -> u64 {
    limits.memory_bytes + writer_memory(room(limits, page)) + PROGRAMS
}

/// The folder with the slots.
#[derive(Debug)]
pub struct Places(OwnedFd);

/// A slot that is free, and stays so while this exists. **Its number goes into the
/// launch's file first,** and then [`take`](Free::take) makes the slot.
#[derive(Debug)]
pub struct Free<'a> {
    // Dropped with this, and with it the lock.
    lock: Lock<'a>,
    number: u16,
    target: String,
}

#[derive(Debug)]
struct Lock<'a>(&'a Places);

impl Drop for Lock<'_> {
    fn drop(&mut self) {
        // If this fails, the end of the process frees it.
        let _ = flock(&self.0.0, FlockOperation::Unlock);
    }
}

impl Places {
    pub fn open(path: &Path) -> io::Result<Places> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(Places(openat(CWD, path, flags, Mode::empty())?))
    }

    /// A place for this launch, or why there is none. It waits for other helpers until
    /// `until` at most.
    ///
    /// It takes `&mut`, because the lock is one of the open folder: two threads with the
    /// same one would both get it.
    pub fn find(
        &mut self,
        name: Name,
        needs: u64,
        shares: &Shares,
        until: Instant,
    ) -> Result<Free<'_>, Reason> {
        let lock = self.lock(until)?;
        // What cannot be read could be a launch, so nothing may start beside it.
        let slots = self.slots().map_err(|_| Reason::HostFailure)?;
        let (mut theirs, mut all) = (Held::default(), Held::default());
        for (_, held, memory) in &slots {
            for sum in [
                Some(&mut all),
                (held.user == name.user).then_some(&mut theirs),
            ] {
                let Some(sum) = sum else { continue };
                sum.launches += 1;
                sum.memory = sum.memory.saturating_add(*memory);
            }
        }
        shares.allow(needs, theirs, all)?;
        // Not always the lowest, so that IDs do not come again at once.
        let first = (name.request_id % u128::from(SLOTS)) as u16;
        let mut numbers = (0..SLOTS).map(|n| (first + n) % SLOTS);
        let number = numbers.find(|n| slots.iter().all(|(taken, ..)| taken != n));
        Ok(Free {
            lock,
            number: number.ok_or(Reason::NoIdentity)?,
            target: format!("{}:{needs}", name.text()),
        })
    }

    /// Gives the slot back **if it names this launch**. Otherwise another launch has it, or
    /// nobody, and that is no error.
    ///
    /// **Whoever calls it holds the lock of this launch's file,** as `settle` does. It does
    /// not wait for the lock of the folder, so a cleanup never waits for a new launch.
    pub fn give_back(&self, slot: u16, name: Name) -> io::Result<()> {
        // So nobody else gives it back between the two steps, and nobody takes one that is
        // still there.
        match self.read(slot)? {
            Some((theirs, _)) if theirs == name => {
                match unlinkat(&self.0, slot.to_string(), AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => Ok(()),
                    Err(e) => Err(e.into()),
                }
            }
            _ => Ok(()),
        }
    }

    fn lock(&self, until: Instant) -> Result<Lock<'_>, Reason> {
        loop {
            match flock(&self.0, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Lock(self)),
                Err(Errno::WOULDBLOCK | Errno::INTR) if Instant::now() < until => {
                    sleep(Duration::from_millis(2));
                }
                Err(Errno::WOULDBLOCK | Errno::INTR) => return Err(Reason::Busy),
                Err(_) => return Err(Reason::HostFailure),
            }
        }
    }

    /// The launches that have a slot now.
    pub fn taken(&self) -> io::Result<Vec<Name>> {
        Ok(self.slots()?.into_iter().map(|(_, name, _)| name).collect())
    }

    /// Every slot that is taken. One that says nothing, or anything else in the folder, is
    /// an error.
    fn slots(&self) -> io::Result<Vec<(u16, Name, u64)>> {
        let mut all = Vec::new();
        for entry in Dir::read_from(&self.0)? {
            let entry = entry?;
            let text = entry.file_name().to_str().map_err(io::Error::other)?;
            if text == "." || text == ".." {
                continue;
            }
            let slot = number::<u16>(text).filter(|n| *n < SLOTS);
            let slot = slot.ok_or_else(|| io::Error::other("no slot has this name"))?;
            // It may have been given back meanwhile.
            if let Some((name, memory)) = self.read(slot)? {
                all.push((slot, name, memory));
            }
        }
        Ok(all)
    }

    fn read(&self, slot: u16) -> io::Result<Option<(Name, u64)>> {
        let target = match readlinkat(&self.0, slot.to_string(), Vec::new()) {
            Ok(target) => target,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let parsed = target.to_str().ok().and_then(|text| {
            let (name, memory) = text.split_once(':')?;
            Some((Name::parse(name)?, number(memory)?))
        });
        let parsed = parsed.ok_or_else(|| io::Error::other("the slot says nothing"))?;
        Ok(Some(parsed))
    }
}

impl Free<'_> {
    pub fn number(&self) -> u16 {
        self.number
    }

    /// Makes the slot. From here on it counts, until somebody gives it back.
    pub fn take(self) -> io::Result<u16> {
        symlinkat(&self.target, &self.lock.0.0, self.number.to_string())?;
        Ok(self.number)
    }
}

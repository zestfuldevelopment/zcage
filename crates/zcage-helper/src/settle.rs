//! Ends a launch whose helper is gone, whoever died and whenever (SEC-RES-002,
//! SEC-AUD-005).
//!
//! `settle` does it for one launch and `recover` for all that need it. Both start from
//! names in root's own folder and never from what runs on the machine.
//!
//! **Each step is in the launch's file before the next one begins, and can be done
//! twice.** So `settle` can die anywhere, and the next one goes on from there.
//!
//! All rules are here. What touches the machine is behind [`Host`], so a test can take
//! its place. The real one is [`machine`](crate::machine). The end of the records is
//! also the end of the helper's own launch ([`audit`](crate::audit)).

use crate::delivery::NotSaid;
use crate::launch_file::{Disk, Fault, Folder, LaunchFile, Look, Name, Stopped, Taken};
use crate::launch_state::{Entry, Kind, Message, UnitGroup, Word};
use crate::stops::Stops;
use rustix::rand::{GetRandomFlags, getrandom};
use std::io;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zcage_protocol::message::audit::{Event, Outcome, Said, encode};
use zcage_protocol::time::{EMPTY, RECORD, RECORD_SETTLED, left};

/// How many launches of others the next launch settles before its own.
pub const BEFORE_A_LAUNCH: usize = 4;

/// The line of `recover` once the collector has been told that the old rooms are free.
/// The sandbox tests count it.
pub const OLD_ROOMS_FREE: &str = "helper: recover: the old rooms are free";

/// What `settle` does to the machine.
pub trait Host {
    /// A held control group. What it stands for cannot change any more.
    type Group;

    /// This start of the machine.
    fn boot_id(&self) -> io::Result<u128>;
    /// The control group that this unit has now, and its inode number. `None`: there is
    /// none of this name.
    fn group(&self, unit: &str) -> io::Result<Option<(Self::Group, u64)>>;
    /// Ends what the helper of this unit has started, and the helper. It returns the
    /// processes that were still there at the deadline.
    fn end(&self, group: &Self::Group, until: Instant) -> io::Result<Vec<u32>>;
    /// Gives the slot back **if it names this launch**. Otherwise another launch has it,
    /// or nobody, and that is no error.
    fn give_back(&self, slot: u16, name: Name) -> io::Result<()>;
    /// Sends what the file holds and the collector does not have yet, as
    /// [`Collector::send`](crate::delivery::Collector::send) does.
    fn send<D: Disk>(&self, file: &mut LaunchFile<D>, within: Duration) -> Result<(), NotSaid>;
    /// Tells the collector that the rooms of launches from before this start of the
    /// machine are free, as
    /// [`Collector::recovered`](crate::delivery::Collector::recovered) does.
    fn recovered(&self) -> Result<(), NotSaid>;
}

/// How far `settle` came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Nothing is left to do.
    Over,
    /// Its helper lives, or somebody else is settling it.
    Running,
    /// Nothing of it is left on the machine. Its records still wait for the collector.
    Records,
    /// A process or its slot may still be there. `settle` has to come again.
    Remains,
    /// The file is damaged, or could not be read or written. Its slot is kept.
    Unusable,
    /// Another zcage wrote the file. **Nothing may be done with any launch.**
    Version(u32),
}

/// For the helper's log.
pub type Log = Vec<String>;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// What became of each launch that needed something, in this order.
    pub done: Vec<(Name, End)>,
    /// Nobody has looked at these, because of a limit.
    pub left: Vec<Name>,
    pub log: Log,
    /// The collector was told that the rooms of launches from before this start
    /// are free (SEC-RES-004). If not, they stay taken until a later
    /// [`Settler::recover`] tells it, and `log` says why.
    pub rooms_freed: bool,
}

/// Why [`Settler::recover`] stopped. **No launch may be accepted.**
#[derive(Debug)]
pub struct Halted {
    pub why: Stopped,
    /// What it had already done. The launch that stopped it is unchanged and not in here.
    pub before: Recovered,
}

pub struct Settler<'a, H> {
    pub launches: &'a Folder,
    pub stops: &'a Stops,
    pub host: &'a H,
}

impl<H: Host> Settler<'_, H> {
    /// For a unit's stop command. **Once nothing of the launch is left, the collector gets
    /// less time.** The unit is there until this has ended, and the records can wait.
    pub fn settle(&self, name: Name, log: &mut Log) -> End {
        self.take(name, &mut RECORD.clone(), RECORD_SETTLED, log)
    }

    /// The launch of a unit, for that unit's own stop command, which knows no request ID.
    /// `Ok(None)` is sure. If a file could not be read, it may have been the one.
    pub fn launch_of(
        &self,
        user: u32,
        group: &UnitGroup,
        until: Instant,
    ) -> io::Result<Option<Name>> {
        let (names, whole) = self.launches.of(user, usize::MAX, until)?;
        let mut unread = None;
        for name in names {
            match self.launches.look(name, until) {
                Ok(Look::Open(state)) if state.opened.group == *group => return Ok(Some(name)),
                Ok(Look::Fault(_)) | Err(_) => unread = Some(name),
                Ok(Look::Nothing | Look::Open(_) | Look::Over(_)) => {}
            }
        }
        match unread {
            Some(name) => Err(io::Error::other(format!("{}: not read", name.text()))),
            None if !whole => Err(io::ErrorKind::TimedOut.into()),
            None => Ok(None),
        }
    }

    /// Settles up to `most` launches, beginning after `from` and going round. So a few that
    /// cannot be settled do not always take the places of all others. After an
    /// error it changes nothing more, and says what it had changed before.
    ///
    /// `before` is called before each. A helper reports to its watchdog there.
    ///
    /// Then, **only if it looked at every launch and each one from before this start
    /// of the machine is over,** it says so to the collector (SEC-RES-004). That is
    /// for `recover`, which has no `from`. The run before a launch has no time for
    /// it, and `recover` comes again at every start of the collector.
    pub fn recover(
        &self,
        from: Option<Name>,
        most: usize,
        until: Instant,
        mut before: impl FnMut(),
    ) -> Result<Recovered, Box<Halted>> {
        let mut all = Recovered::default();
        let choice = match self.launches.choose() {
            Ok(choice) => choice,
            Err(why) => return Err(Box::new(Halted { why, before: all })),
        };
        for text in choice.strange {
            all.log.push(format!("not a launch: {text:?}"));
        }
        let mut names = choice.work;
        let first = names.partition_point(|name| Some(*name) <= from);
        names.rotate_left(first);
        // One that does not answer would cost each launch the whole time.
        let mut within = RECORD;
        let mut names = names.into_iter();
        let mut running = Vec::new();
        while all.done.len() < most && Instant::now() < until {
            let Some(name) = names.next() else { break };
            before();
            let end = self.take(name, &mut within, RECORD, &mut all.log);
            match end {
                End::Version(other) => {
                    all.left = names.collect();
                    let why = Stopped::Version(name, other);
                    return Err(Box::new(Halted { why, before: all }));
                }
                End::Running => {
                    running.push(name);
                    continue;
                }
                End::Over | End::Records | End::Remains | End::Unusable => {}
            }
            all.done.push((name, end));
        }
        all.left = names.collect();
        if from.is_none() {
            match self.free_rooms(&all, &running, until) {
                Ok(()) => all.rooms_freed = true,
                Err(why) => all.log.push(format!("the old rooms stay taken: {why}")),
            }
        }
        Ok(all)
    }

    fn free_rooms(&self, all: &Recovered, running: &[Name], until: Instant) -> Result<(), String> {
        if let Some(name) = all.left.first() {
            return Err(format!("{} was not looked at", name.text()));
        }
        let not_over = all.done.iter().filter(|(_, end)| *end != End::Over);
        for name in not_over
            .map(|(name, _)| *name)
            .chain(running.iter().copied())
        {
            if self.may_still_end(name, until) {
                return Err(format!("{} is not over", name.text()));
            }
        }
        let said = self.host.recovered();
        said.map_err(|why| format!("the collector was not told: {why:?}"))
    }

    /// Whether an end can still be written for a launch from before this start of
    /// the machine.
    fn may_still_end(&self, name: Name, until: Instant) -> bool {
        match self.launches.look(name, until) {
            Ok(Look::Open(state)) => {
                let now = self.host.boot_id();
                now.map_or(true, |now| now != state.opened.group.boot_id)
            }
            // A damaged one never gets one.
            Ok(Look::Nothing | Look::Over(_) | Look::Fault(_)) => false,
            Err(_) => true,
        }
    }

    fn take(&self, name: Name, within: &mut Duration, gone: Duration, log: &mut Log) -> End {
        let (end, why) = match self.launches.take(name) {
            Taken::Running => return End::Running,
            Taken::Over => return End::Over,
            Taken::Open(file) => return self.finish(*file, within, gone, log),
            Taken::Fault(Fault::Version(other)) => {
                (End::Version(other), format!("of version {other}"))
            }
            Taken::Fault(Fault::Damaged { at, why }) => {
                (End::Unusable, format!("damaged at {at}: {why}"))
            }
            Taken::Failed(e) => (End::Unusable, e.to_string()),
        };
        log.push(format!("{}: {why}", name.text()));
        end
    }

    /// The rest of a launch, for whoever holds its file. `within` is for the collector, and
    /// zero afterwards if that did not answer. If nothing of the launch is left, it is `gone`
    /// at most.
    pub fn finish<D: Disk>(
        &self,
        mut file: LaunchFile<D>,
        within: &mut Duration,
        gone: Duration,
        log: &mut Log,
    ) -> End {
        let name = Name::from(&file.state().opened);
        let mut end = match self.clean(&mut file, name, log) {
            Ok(true) => {
                *within = gone.min(*within);
                End::Over
            }
            Ok(false) => End::Remains,
            Err(e) => {
                log.push(format!("{}: {e}", name.text()));
                return End::Unusable;
            }
        };
        // Last, so that a collector that does not answer holds up nothing else.
        let send = |file: &mut LaunchFile<D>, left| self.host.send(file, left);
        match hand_over(&mut file, within, log, send) {
            Ok(true) => {}
            Ok(false) if end == End::Over => end = End::Records,
            Ok(false) => {}
            Err(e) => {
                log.push(format!("{}: {e}", name.text()));
                return End::Unusable;
            }
        }
        if end == End::Over
            && let Err(e) = file.cut_down()
        {
            log.push(format!("{}: {e}", name.text()));
            return End::Unusable;
        }
        end
    }

    /// Ends what runs, writes what became of it and gives the slot back. `false`: something
    /// may be left.
    fn clean<D: Disk>(
        &self,
        file: &mut LaunchFile<D>,
        name: Name,
        log: &mut Log,
    ) -> io::Result<bool> {
        let to_do = file.state().to_do();
        let (missing, slot) = (to_do.outcome, to_do.slot);
        if let Some(group) = to_do.end {
            let ended = self.end(group);
            let gone = ended.is_ok();
            if let Err(why) = ended {
                log.push(format!("{}: {why}", name.text()));
            }
            // Before the slot is free, and before anything is sent.
            if let Some(word) = missing.and_then(|missing| missing.word(gone)) {
                write_outcome(file, outcome_of(word))?;
            }
            if !gone {
                return Ok(false);
            }
        }
        if let Some(slot) = slot {
            if let Err(e) = self.host.give_back(slot, name) {
                log.push(format!("{}: slot {slot} stays: {e}", name.text()));
                return Ok(false);
            }
            file.add(&Entry::Settled)?;
        }
        // Also if an earlier `settle` died right here.
        if let Err(e) = self.stops.clear(name) {
            log.push(format!("{}: the mark of a stop stays: {e}", name.text()));
            return Ok(false);
        }
        Ok(true)
    }

    /// Ends the group **if it is still the one that the file names.** An error says why
    /// something of it may still run.
    fn end(&self, group: &UnitGroup) -> Result<(), String> {
        let host = |e: io::Error| format!("the unit's group: {e}");
        if self.host.boot_id().map_err(host)? != group.boot_id {
            return Ok(());
        }
        match self.host.group(&group.unit).map_err(host)? {
            Some((held, inode)) if inode == group.inode => {
                let until = Instant::now() + EMPTY;
                let rest = self.host.end(&held, until).map_err(host)?;
                match rest.is_empty() {
                    true => Ok(()),
                    false => Err(format!("processes that could not be ended: {rest:?}")),
                }
            }
            // Another launch's, or none.
            _ => Ok(()),
        }
    }
}

/// The end of a launch's records: the end of the session and what waits, by
/// `send`. `within` is for all of it, and zero afterwards if the collector did not
/// answer. `false`: it does not have all.
pub(crate) fn hand_over<D: Disk>(
    file: &mut LaunchFile<D>,
    within: &mut Duration,
    log: &mut Log,
    mut send: impl FnMut(&mut LaunchFile<D>, Duration) -> Result<(), NotSaid>,
) -> io::Result<bool> {
    let name = Name::from(&file.state().opened).text();
    let deadline = Instant::now() + *within;
    loop {
        if file.state().to_do().close {
            write(file, Kind::SessionClosed, Event::SessionClosed)?;
        }
        if file.state().to_do().send.is_empty() {
            return Ok(true);
        }
        let Some(left) = left(deadline) else {
            return Ok(false);
        };
        // Each of the first three takes something away from what waits.
        match send(file, left) {
            Ok(()) => {}
            Err(NotSaid::Refused(_)) => log.push(format!("{name}: the intent was refused")),
            Err(NotSaid::OverQuota) => {
                log.push(format!(
                    "{name}: the workload's start is over the audit quota"
                ));
            }
            Err(NotSaid::Disputed) => log.push(format!("{name}: a record says something else")),
            Err(NotSaid::NotYet(e)) => {
                log.push(format!("{name}: records wait: {e}"));
                *within = Duration::ZERO;
                return Ok(false);
            }
            Err(NotSaid::File(e)) => return Err(e),
        }
    }
}

/// Writes what became of the launch. The intent names everything that a record of
/// it needs.
pub(crate) fn write_outcome<D: Disk>(file: &mut LaunchFile<D>, outcome: Outcome) -> io::Result<()> {
    let lost = || io::Error::other("the intent cannot be read");
    let intent = file.state().said(Kind::Intent).ok_or_else(lost)?;
    let Event::Intent { launch, .. } = intent.event else {
        return Err(lost());
    };
    let kind = match outcome {
        Outcome::Unresolved { .. } => Kind::Unresolved,
        _ => Kind::Outcome,
    };
    let event = Event::Outcome {
        launch,
        intent: intent.event_id,
        outcome,
    };
    write(file, kind, event)
}

/// What `word` says, as of now.
fn outcome_of(word: Word) -> Outcome {
    match word {
        Word::NotStarted => Outcome::NotStarted(None),
        Word::Unknown { started } => {
            // When it was found gone. The clock may have been set back since the start.
            let ended = now().max(started);
            Outcome::Unknown { started, ended }
        }
        Word::Unresolved {
            started,
            cancellation,
        } => Outcome::Unresolved {
            started,
            cancellation,
        },
    }
}

/// Into the file, as the next message of the helper's own run.
fn write<D: Disk>(file: &mut LaunchFile<D>, kind: Kind, event: Event) -> io::Result<()> {
    let first = file.state().said(Kind::SessionStarted);
    let first = first.ok_or_else(|| io::Error::other("the session's start cannot be read"))?;
    let mut event_id = [0; 16];
    getrandom(&mut event_id, GetRandomFlags::empty())?;
    let said = Said {
        event_id: u128::from_ne_bytes(event_id),
        epoch: first.epoch,
        sequence: file.state().next_sequence(),
        at: now(),
        event,
    };
    file.add(&Entry::Message(Message {
        kind,
        sequence: said.sequence,
        event_id: said.event_id,
        bytes: encode(&said)?,
    }))
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

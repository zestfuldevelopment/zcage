//! What the helper says about one launch, and when (SEC-AUD-003, SEC-AUD-005).
//!
//! Each word goes into the launch's file first, and from there to the collector
//! ([`delivery`](crate::delivery)). **No sandbox is created until the
//! collector has the intent.** Once the task runs, nothing waits for the collector
//! before it is ended.
//!
//! What the launch acts on comes from the launcher. The collector takes the intent
//! only for a decision that it has kept from the same user.

use crate::delivery::{Collector, NotSaid, Room, write};
use crate::launch_file::{Disk, LaunchFile, Name};
use crate::launch_state::Entry;
use crate::release;
use crate::settle::{Log, hand_over, write_outcome};
use crate::stops::Stops;
use std::fs::File;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zcage_protocol::message::audit::{Event, Launched, Outcome, Redacted};
use zcage_protocol::message::{Label, Launch, Reason};
use zcage_protocol::time::left;

/// The collector's socket for the helper, as its unit makes it.
pub const SOCKET: &str = "/run/zcage/audit/helper.sock";
/// The launches' files, which only root can read.
pub const LAUNCHES: &str = "/var/lib/zcage/launches";

/// Checks that only root can replace `path`, which holds what the helper says or
/// takes it. A collector that never ran, or has stopped, leaves no socket there.
pub fn only_roots(path: &Path) -> Result<(), Reason> {
    release::only_root_can_replace(path).map_err(|_| Reason::AuditUnavailable)
}

/// A new random ID.
pub(crate) fn fresh_id() -> io::Result<u128> {
    let mut bytes = [0u8; 16];
    let got = rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())?;
    if got == bytes.len() {
        Ok(u128::from_ne_bytes(bytes))
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// The first of `ids` that is none of `theirs`. A record that names itself as its
/// cause is not valid.
fn other_than(theirs: &[u128], mut ids: impl FnMut() -> io::Result<u128>) -> io::Result<u128> {
    loop {
        let id = ids()?;
        if !theirs.contains(&id) {
            return Ok(id);
        }
    }
}

/// The launcher's event IDs, one for each input in order. No record that is made
/// here may have one of them.
fn decisions(order: &Launch) -> Vec<u128> {
    order.granted.iter().map(|g| g.event_id).collect()
}

/// The time since 1970.
pub(crate) fn now() -> io::Result<Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)
}

/// The words of one launch, which are one session of the helper's.
#[derive(Debug)]
pub struct Audit<'a, D = File> {
    collector: Collector<'a>,
    file: LaunchFile<D>,
    epoch: u128,
    order: &'a Launch,
    launch: Launched,
    /// The ID of the intent, whether or not it has been said.
    intent: u128,
}

impl<'a, D: Disk> Audit<'a, D> {
    /// `file` is the launch's, with nothing said yet. `caller` is the kernel's
    /// word for who asked.
    pub fn new(
        collector: Collector<'a>,
        file: LaunchFile<D>,
        order: &'a Launch,
        caller: u32,
        gvisor: &str,
    ) -> io::Result<Audit<'a, D>> {
        let granted = &order.granted;
        // An authority is named only if it is behind all of the inputs.
        let parent = granted.first().map(|g| g.parent);
        let parent = parent.filter(|&one| granted.iter().all(|g| g.parent == one));
        let launch = Launched {
            request_id: order.request_id,
            caller,
            parent,
            workload: order.recipient.subject,
            sandbox: order.recipient.sandbox,
            gvisor: Label::new(gvisor).ok_or(io::ErrorKind::InvalidInput)?,
            policy_revision: order.policy_revision,
            rules: granted.iter().flat_map(|g| g.rules.clone()).collect(),
        };
        Ok(Audit {
            collector,
            file,
            epoch: fresh_id()?,
            order,
            launch,
            intent: other_than(&decisions(order), fresh_id)?,
        })
    }

    pub fn file(&self) -> &LaunchFile<D> {
        &self.file
    }

    /// Says that the session starts, on the connection that holds the launch's
    /// room, so that the launch's user pays for it. A collector that has
    /// restarted has forgotten the room, and is asked for it again. **Nothing of
    /// the launch may go on unless this is `Ok`.**
    pub fn begin(&mut self, mut room: Room) -> Result<(), NotSaid> {
        self.epoch = room.epoch();
        let (id, at) = self.stamp()?;
        let event = Event::SessionStarted;
        write(&mut self.file, id, self.epoch, at, event)?;
        match room.start(&mut self.file, self.collector.within) {
            Err(NotSaid::NotYet(_)) => {
                let deadline = Instant::now() + self.collector.within;
                let user = self.launch.caller;
                let mut again = self.collector.room_for(user, self.epoch, deadline)?;
                again.start(&mut self.file, left(deadline).unwrap_or_default())
            }
            other => other,
        }
    }

    /// Says what is about to run, after [`begin`](Audit::begin). **No sandbox may
    /// be created unless this is `Ok`.**
    pub fn intend(&mut self) -> Result<(), NotSaid> {
        let event = Event::Intent {
            launch: self.launch.clone(),
            profile: self.order.profile.clone(),
            decisions: decisions(self.order),
            // What runs gets the real arguments. The collector never does.
            command: Redacted::of(&self.order.command),
            limits: self.order.limits,
        };
        let at = now().map_err(NotSaid::File)?;
        self.collector
            .say(&mut self.file, self.intent, self.epoch, at, event)
    }

    /// Notes that the workload is about to be started. **It may not be unless
    /// this is `Ok`,** which needs an intent that the collector has.
    pub fn starting(&mut self, at: Duration) -> Result<(), NotSaid> {
        self.file.add(&Entry::Starting(at)).map_err(NotSaid::File)
    }

    /// Says that the workload runs, and waits `within` at most. What does not
    /// arrive by then goes out with the next word. After
    /// [`NotSaid::OverQuota`] the launch is ended.
    pub fn started(&mut self, at: Duration, within: Duration) -> Result<(), NotSaid> {
        let (id, said) = self.stamp()?;
        let event = Event::WorkloadStarted {
            launch: self.launch.clone(),
            intent: self.intent,
            started: at,
        };
        let quick = Collector {
            within,
            ..self.collector
        };
        quick.say(&mut self.file, id, self.epoch, said, event)
    }

    /// Writes that the task ran past its time, and was ended for it at `at`, and gives
    /// the record's ID. It is sent with the next word, so that nothing waits.
    pub fn time_limit(&mut self, at: Duration) -> Result<u128, NotSaid> {
        let (launch, intent) = (self.launch.clone(), self.intent);
        self.cancelled(at, Event::TimeLimit { launch, intent })
    }

    /// The same for a task whose launcher is gone.
    pub fn launcher_gone(&mut self) -> Result<u128, NotSaid> {
        let (launch, intent) = (self.launch.clone(), self.intent);
        let at = now().map_err(NotSaid::File)?;
        self.cancelled(at, Event::LauncherGone { launch, intent })
    }

    /// The same for a launch that its user has stopped, started or not. It needs an
    /// intent, see [`intended`](Audit::intended).
    pub fn stop(&mut self) -> Result<u128, NotSaid> {
        let (launch, intent) = (self.launch.clone(), self.intent);
        let at = now().map_err(NotSaid::File)?;
        self.cancelled(at, Event::Stop { launch, intent })
    }

    /// Whether there is an intent that waits for its outcome.
    pub fn intended(&self) -> bool {
        self.file.state().to_do().outcome.is_some()
    }

    fn cancelled(&mut self, at: Duration, event: Event) -> Result<u128, NotSaid> {
        let (id, _) = self.stamp()?;
        write(&mut self.file, id, self.epoch, at, event)?;
        Ok(id)
    }

    /// The last words, in the order of [`settle`](crate::settle): what became of
    /// the intent, if there is one; that the launch is settled, if `gone` says that
    /// nothing of it is left on this machine, and then the mark of a stop is taken from
    /// `stops`; then the end of the session and what waits, unless the true outcome may
    /// still follow. `Ok(true)` means that the collector has everything, and the file is
    /// then cut down. Its name stays, so the request ID is not taken again.
    ///
    /// The collector gets `within` for all of it.
    pub fn end(
        mut self,
        outcome: Outcome,
        gone: bool,
        mut within: Duration,
        stops: &Stops,
        log: &mut Log,
    ) -> io::Result<bool> {
        if self.file.state().to_do().outcome.is_some() {
            write_outcome(&mut self.file, outcome)?;
        }
        // **Before anything is sent,** so that a collector that does not answer
        // holds up nothing else.
        if gone && self.file.state().to_do().outcome.is_none() {
            self.file.add(&Entry::Settled)?;
            // Right after it, as [`Stops::clear`] says.
            if let Err(e) = stops.clear(Name::from(&self.file.state().opened)) {
                log.push(format!("the mark of a stop stays: {e}"));
            }
        }
        let collector = self.collector;
        let send = |file: &mut LaunchFile<D>, within| {
            let collector = Collector {
                within,
                ..collector
            };
            collector.send(file)
        };
        let all = hand_over(&mut self.file, &mut within, log, send)?;
        if self.file.state().to_do().cut_down {
            self.file.cut_down()?;
        }
        Ok(all)
    }

    /// An ID and the time for one record.
    fn stamp(&self) -> Result<(u128, Duration), NotSaid> {
        let id = other_than(&decisions(self.order), fresh_id).map_err(NotSaid::File)?;
        Ok((id, now().map_err(NotSaid::File)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_event_gets_the_launchers_id() {
        let mut ids = [7, 9, 7, 8].into_iter();
        let next = || ids.next().ok_or_else(|| io::ErrorKind::Other.into());
        assert_eq!(other_than(&[7, 9], next).unwrap(), 8);
        let none = || Err(io::ErrorKind::Other.into());
        assert!(other_than(&[7], none).is_err());
    }
}

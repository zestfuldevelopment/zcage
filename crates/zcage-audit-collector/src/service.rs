//! Takes messages from two sockets and writes the store (SEC-AUD-002,
//! SEC-AUD-004). A thread for each connection, one writer for the store.
//!
//! The command of an intent goes to protected evidence before its record is
//! written, so without evidence there is no intent, and nothing starts
//! (SEC-AUD-006).
//!
//! The caller makes the sockets, so their folder, owners and modes are its
//! work. Nothing is read from a connection until the user behind it is known to
//! be one that its socket takes.

use crate::allowance::{self, Counted, Need};
use crate::answers::Answers;
use crate::commands::{self, Commands, Intent, evidence_text, number};
use crate::evidence::{Bound, Evidence};
use crate::expiry::{self, Book, Clocks, Due, Piece, Watch};
use crate::grants::Grants;
use crate::random;
use crate::records::{self, Own, Received, Socket, admit, record, uuid};
use crate::setting;
use crate::turns::{Turn, Turns, Who};
use crate::usage::{Account, Allowances};
use crate::watched::Watched;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::num::NonZeroU64;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zcage_audit_store::{Appended, Error, Expiries, Held, Reading, Referred, Report, Store};
use zcage_protocol::message::audit::{
    Answer, Argument, Checked, Content, Event, Found, Said, Sent, Why, encode_answer,
    encode_checked, encode_reply, encode_shown, read_sent,
};
use zcage_protocol::message::{Label, Unread, read_greeting, write_greeting};
use zcage_protocol::time::{self, Until};
use zeroize::{Zeroize, Zeroizing};

/// What one side can make the collector hold, and for how long.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The sender's whole greeting, from when its connection is taken.
    pub greeting: Duration,
    /// From the first byte of a message to its last, and for a write.
    pub message: Duration,
    /// How long a launcher's connection may say nothing. The helper's may for as
    /// long as its task runs.
    pub launcher_idle: Duration,
    /// Open connections of the helper's socket, which no user can take.
    pub helpers: usize,
    /// Open connections of the launcher's socket.
    pub launchers: usize,
    /// And of them for one user.
    pub each_user: usize,
    /// How long a launcher's connection is used at most. Its user was looked up
    /// when it was made, so somebody taken out of the group since is refused
    /// after this (SEC-AUTH-002).
    pub launcher_age: Duration,
    /// How long a connection is held open, taking nothing more, after a result
    /// that was refused. Then it ends. It keeps its place meanwhile, so one
    /// user can have only so many refusals recorded in a time. That is no limit
    /// on how many; that is the plan's P10.
    pub refused: Duration,
    /// How long a record or a question waits for its user's turn. Then it is
    /// refused as [`Why::Busy`], and nothing of it is kept. The sender waits no
    /// longer either.
    pub turn: Duration,
    /// The start's check of the evidence reads no file while this says true,
    /// so that a test decides when it goes on. `None` but in tests.
    pub check_waits: Option<&'static AtomicBool>,
    /// The time from one round of expiry to the next. The first one follows the
    /// check of the evidence.
    pub round: Duration,
    /// Where a round reads the time. `None` but in tests: the computer's.
    pub clocks: Option<&'static dyn Clocks>,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            greeting: time::GREETING,
            message: Duration::from_secs(5),
            launcher_idle: Duration::from_secs(5),
            helpers: 256,
            launchers: 64,
            each_user: 8,
            launcher_age: Duration::from_secs(60),
            refused: Duration::from_millis(100),
            turn: time::RECORD,
            check_waits: None,
            round: Duration::from_secs(3600),
            clocks: None,
        }
    }
}

pub struct Sockets {
    pub helper: UnixListener,
    pub launcher: UnixListener,
}

/// Who is at the other end of a connection.
pub type UserOf = Box<dyn Fn(&UnixStream) -> io::Result<u32> + Send>;

/// The kernel's word for it, as of when the peer connected.
#[cfg(target_os = "linux")]
pub fn user_of(peer: &UnixStream) -> io::Result<u32> {
    Ok(rustix::net::sockopt::socket_peercred(peer)?.uid.as_raw())
}

/// A collector that is taking messages.
pub struct Running {
    shared: Arc<Shared>,
    accepting: JoinHandle<()>,
    /// Compares the evidence with the records, and then lets it expire.
    comparing: Option<JoinHandle<()>>,
    /// Writes the file of usage and the daily counts, if there are allowances.
    keeping: Option<JoinHandle<()>>,
    /// What the store held at the start. `None` if it could not be understood,
    /// and then nothing is written and every message is refused.
    pub found: Option<Report>,
    /// What the folder of evidence held at the start, against the store. It is
    /// filled in while connections are taken, at the latest by
    /// [`stop`](Running::stop). `None` if the store could not be understood.
    pub compared: Option<Arc<OnceLock<Compared>>>,
}

/// What the check of the evidence at the start came to.
#[derive(Debug)]
pub enum Compared {
    /// Each file that an intent of the start names was looked at.
    Done(Held),
    /// The collector was stopped first.
    Stopped,
    Failed(io::Error),
}

struct Shared {
    writer: Turns<Option<Writer>>,
    stopping: AtomicBool,
    /// The store takes nothing more. Read without waiting for the writer, which
    /// a sender that never pauses can keep busy.
    stopped: AtomicBool,
    /// Numbers for the connections that ask for room.
    asking: AtomicU64,
    /// Held while the file of usage is written, from the picture on. So an
    /// older picture never takes the place of a newer one.
    filing: Mutex<()>,
    /// The file of usage does not have where in the log this start of the
    /// computer began. Until it does, nothing may begin (SEC-RES-004).
    unplaced: AtomicBool,
    evidence: Evidence,
    host: Label,
    limits: Limits,
    /// Which start of the computer it is.
    boot: u128,
}

struct Writer {
    store: Watched,
    /// The collector's own session.
    epoch: u128,
    sequence: u64,
    /// The user that the collector runs as.
    user: u32,
    grants: Grants,
    answers: Answers,
    commands: Commands,
    /// `None`: there is no limit on what a member has recorded.
    account: Option<Account>,
}

/// Opens the store, writes the start of the collector's session and what its
/// clocks are, and takes messages until [`stop`](Running::stop). The evidence is
/// checked against the store while connections are taken, and after that it
/// expires. A folder or key that cannot be used does not stop the start: it
/// refuses the intents that would need it.
///
/// A store that is missing or not understood is left as it is, and the collector
/// still answers, so that senders are told why (SEC-CFG-002). Another error,
/// such as a second collector, is returned.
pub fn start(
    store: &Path,
    evidence: Evidence,
    sockets: Sockets,
    host: Label,
    user_of: UserOf,
    limits: Limits,
) -> Result<Running, Error> {
    start_limited(store, evidence, sockets, host, user_of, limits, None)
}

/// As [`start`], with each member's allowances if they are given (SEC-RES-004).
/// **The program gives none yet:** nothing makes the folder of the file, and
/// nothing reads the store's size and the group (ZCAG-84).
pub fn start_limited(
    store: &Path,
    evidence: Evidence,
    sockets: Sockets,
    host: Label,
    user_of: UserOf,
    limits: Limits,
    allowances: Option<Allowances>,
) -> Result<Running, Error> {
    let limited = allowances.is_some();
    let mut account = match allowances {
        Some(allowances) => account_of(zcage_audit_store::identity(store), allowances)?,
        None => None,
    };
    let mut answers = Answers::default();
    let mut commands = Commands::default();
    let mut intents = Vec::new();
    let mut expiries = Expiries::default();
    let note = |sender, record: &[u8]| {
        // The store took it as a record, so it reads as JSON.
        if let Ok(record) = serde_json::from_slice::<Value>(record) {
            answers.note(sender, &record);
            commands.note(sender, &record);
            expiries.note(&record);
            if let Some((account, through)) = &mut account {
                let position = record["ingestion"]["log_position"].as_u64();
                let charged = position.is_none_or(|position| position > *through);
                account.note(sender, &record, charged);
            }
            let id = record["event_id"].as_str();
            if let (Some(says), Some(id)) = (zcage_audit_store::referred(&record), id) {
                intents.push((sender, id.to_owned(), says));
            }
        }
    };
    let mut to_compare = None;
    let boot = match limits.clocks {
        Some(clocks) => clocks.boot(),
        None => boot_id()?,
    };
    let mut followed = Followed::default();
    let mut unplaced = false;
    let stopped = AtomicBool::new(false);
    let (writer, found) = match Store::open_with(store, note) {
        Ok((store, found)) => {
            limits_hold(limited, account.is_some())?;
            answers.lost = found.may_have_lost();
            // Before any connection is taken, so that no file of a new intent
            // is among them.
            let listed = zcage_audit_store::names(evidence.files.folder());
            to_compare = Some((listed, intents, expiries));
            let mut writer = Writer {
                store: Watched::new(store),
                epoch: random()?,
                sequence: 0,
                user: rustix::process::geteuid().as_raw(),
                grants: Grants::default(),
                answers,
                commands,
                account: account.map(|(account, _)| account),
            };
            if let Some(account) = &mut writer.account {
                account.opened(writer.store.next_position());
                // It is from the file, so it is on disk.
                writer.answers.recovered(account.freed());
            }
            let latest = found.sessions.iter().rev().find(|s| s.role == "collector");
            let previous = latest.and_then(|s| {
                let epoch = u128::from_str_radix(&s.epoch.replace('-', ""), 16).ok()?;
                Some((epoch, NonZeroU64::new(s.last)?))
            });
            // Neither counts anything as set aside. A restart on a full disk
            // must not fail on what is kept for the ends of open launches.
            writer.write(&stopped, 0, now(), |own| own.started(previous))?;
            // By this a wrong time of day is corrected later (SEC-AUD-006). It
            // is stored before anybody is served.
            let (time, since_boot) = look(&limits);
            writer.write(&stopped, 0, time, |own| own.clock_read(boot, since_boot))?;
            // Handed over, so that nobody takes a turn to learn it.
            followed.reference = writer.commands.ages.reference();
            followed.next = writer.commands.ages.next_reading();
            // Where this start of the computer began is on file before anybody
            // is served. Otherwise a crash would put it later than it was.
            let through = writer.store.next_position().saturating_sub(1);
            if let Some(account) = &mut writer.account
                && let Some(picture) = account.picture(through)
                && let Err(e) = Account::save(&account.folder(), &picture)
            {
                eprintln!("the file of usage was not written: {e}");
                account.behind();
                // Otherwise a crash would put this start later than it was, and
                // `Recovered` could then free the room of a launch that runs.
                unplaced = account.file_lacks_start();
                if unplaced {
                    let folder = account.folder();
                    eprintln!(
                        "no launch can begin until it is: make room on the disk of {} and \
                         see that the collector can write in it. It is tried again by itself",
                        folder.display()
                    );
                }
            }
            (Some(writer), Some(found))
        }
        Err(Error::Unknown(_) | Error::Unreadable(_)) => (None, None),
        Err(e) => return Err(e),
    };
    sockets.helper.set_nonblocking(true)?;
    sockets.launcher.set_nonblocking(true)?;
    let keeps = writer.as_ref().and_then(|w| w.account.as_ref());
    let keeps = keeps.map(|account| (account.folder(), account.every()));
    let shared = Arc::new(Shared {
        writer: Turns::new(writer),
        stopping: AtomicBool::new(false),
        stopped,
        asking: AtomicU64::new(0),
        filing: Mutex::new(()),
        unplaced: AtomicBool::new(unplaced),
        evidence,
        host,
        limits,
        boot,
    });
    let keeping = keeps
        .map(|(folder, every)| {
            let shared = shared.clone();
            thread::Builder::new()
                .name("usage".into())
                .spawn(move || keep_usage(&shared, &folder, every))
        })
        .transpose()?;
    let compared = to_compare.as_ref().map(|_| Arc::default());
    let comparing = to_compare
        .zip(compared.clone())
        .map(
            |((listed, intents, expiries), compared): (_, Arc<OnceLock<_>>)| {
                let shared = shared.clone();
                thread::Builder::new()
                    .name("evidence".into())
                    .spawn(move || {
                        let mut followed = followed;
                        let found = compare(&shared, listed, intents, &expiries, &mut followed);
                        drop(expiries);
                        let _ = compared.set(found);
                        // Only now, so that the check meets no file that is about
                        // to go.
                        expire(&shared, &mut followed);
                    })
            },
        )
        .transpose()?;
    let accepting = thread::Builder::new().name("accept".into()).spawn({
        let shared = shared.clone();
        move || accept(&shared, &sockets, &user_of)
    })?;
    Ok(Running {
        shared,
        accepting,
        comparing,
        keeping,
        found,
        compared,
    })
}

impl Running {
    /// Whether it can do no more: the store failed to sync, or the thread that
    /// takes connections, the one that writes the file of usage or the one that
    /// checks the evidence and lets it expire has ended.
    pub fn failed(&self) -> bool {
        let keeping = self.keeping.as_ref();
        let comparing = self.comparing.as_ref();
        self.shared.stopped.load(Ordering::SeqCst)
            || self.accepting.is_finished()
            || keeping.is_some_and(JoinHandle::is_finished)
            || comparing.is_some_and(JoinHandle::is_finished)
    }

    /// Takes no more messages, lets a record that is being written finish and
    /// its sender be told, and then ends the collector's session. That is the
    /// last record, also if a thread has failed, which is said afterwards.
    pub fn stop(self) -> Result<(), Error> {
        self.shared.stopping.store(true, Ordering::SeqCst);
        // It has joined every connection when it returns.
        let mut sound = self.accepting.join().is_ok();
        if let Some(keeping) = self.keeping {
            keeping.thread().unpark();
            sound &= keeping.join().is_ok();
        }
        if let Some(comparing) = self.comparing {
            comparing.thread().unpark();
            sound &= comparing.join().is_ok();
        }
        // Every connection has ended, so nobody waits.
        let mut writer = self.shared.writer.take(Who::End);
        let closed = match writer.as_mut() {
            Some(writer) => writer.own(&self.shared.stopped, |own| own.closed()),
            None => Ok(()),
        };
        let account = writer.as_mut().and_then(|w| w.account.as_mut());
        let folder = account.map(|account| {
            account.behind();
            account.folder()
        });
        drop(writer);
        if let Some(folder) = folder
            && let Err(e) = save(&self.shared, &folder)
        {
            eprintln!("the file of usage was not written: {e}");
        }
        closed?;
        match sound {
            true => Ok(()),
            false => Err(io::Error::other("a thread of the collector failed").into()),
        }
    }
}

impl Shared {
    /// The writer, at `who`'s turn.
    fn writer(&self, who: Who) -> Result<Turn<'_, Option<Writer>>, Why> {
        self.writer
            .take_within(who, self.limits.turn)
            .ok_or(Why::Busy)
    }
}

impl Writer {
    /// Writes the next record of the collector's session.
    fn own(
        &mut self,
        stopped: &AtomicBool,
        build: impl FnOnce(&Own) -> serde_json::Value,
    ) -> Result<(), Error> {
        self.own_at(stopped, now(), build)
    }

    /// As [`own`](Self::own), with a time that was read before.
    fn own_at(
        &mut self,
        stopped: &AtomicBool,
        at: Duration,
        build: impl FnOnce(&Own) -> serde_json::Value,
    ) -> Result<(), Error> {
        let aside = aside(self.account.as_ref());
        self.write(stopped, aside, at, build)
    }

    /// As [`own_at`](Self::own_at), with what is to stay free besides.
    fn write(
        &mut self,
        stopped: &AtomicBool,
        aside: u64,
        at: Duration,
        build: impl FnOnce(&Own) -> serde_json::Value,
    ) -> Result<(), Error> {
        let own = Own {
            event_id: random()?,
            epoch: self.epoch,
            sequence: self.sequence + 1,
            at,
            log_position: self.store.next_position(),
        };
        let record = build(&own);
        let ends = record["event_type"] == "producer.epoch_closed";
        self.store
            .append_if(stopped, ends, aside, self.user, &record, |_| true)?;
        self.sequence += 1;
        self.commands.note(self.user, &record);
        if let Some(account) = &mut self.account {
            account.note(self.user, &record, true);
        }
        Ok(())
    }
}

/// What the launches with room may still write, which the store keeps free.
fn aside(account: Option<&Account>) -> u64 {
    account.map_or(0, |account| account.ledger().aside())
}

/// Compares the files that were listed at the start with the intents that were
/// stored then. **It holds no turn while it reads files,** and a stop waits for
/// one file at most.
fn compare(
    shared: &Shared,
    listed: io::Result<Vec<String>>,
    intents: Vec<(u32, String, Referred)>,
    expiries: &Expiries,
    followed: &mut Followed,
) -> Compared {
    let go_on = || {
        let stopping = || shared.stopping.load(Ordering::SeqCst);
        let waits = shared.limits.check_waits;
        loop {
            followed.between(shared);
            if stopping() || !waits.is_some_and(|waits| waits.load(Ordering::SeqCst)) {
                return !stopping();
            }
            thread::sleep(Duration::from_millis(10));
        }
    };
    let folder = shared.evidence.files.folder();
    let found = listed.and_then(|listed| {
        zcage_audit_store::compare_listed(folder, listed, intents, expiries, go_on)
    });
    match found {
        Ok(Some(held)) => Compared::Done(held),
        Ok(None) => Compared::Stopped,
        Err(e) => Compared::Failed(e),
    }
}

/// What the evidence's thread knows of the log's word on the collector's clock.
#[derive(Default)]
struct Followed {
    /// The reading that the next one is compared with.
    reference: Option<Reading>,
    /// Since the computer started: when the clocks are due again, though they
    /// have not jumped. `None` while the log is in no doubt.
    next: Option<Duration>,
    /// The clocks could not be recorded. It is tried again before the next round.
    failed: bool,
}

impl Followed {
    /// Records the clocks if they jumped since the log last said what they are,
    /// and once an hour while the log is in doubt (SEC-AUD-006). `false` if a
    /// jump is not stored, so that no round may run.
    fn follow(&mut self, shared: &Shared, (time, since_boot): (Duration, Duration)) -> bool {
        let now = Reading {
            boot: shared.boot,
            time,
            since_boot,
        };
        let same = |then: &Reading| then.boot == now.boot && !now.jumped_from(then);
        let due = |next: Option<Duration>| next.is_some_and(|next| since_boot >= next);
        if self.reference.as_ref().is_some_and(same) && !due(self.next) {
            return true;
        }
        let mut turn = shared.writer.take(Who::Member(None));
        let Ok(writer) = can_take(shared, &mut turn) else {
            return false;
        };
        let known = writer.commands.ages.reference().as_ref().is_some_and(same);
        if (!known || due(writer.commands.ages.next_reading()))
            && let Err(e) = writer.own_at(&shared.stopped, time, |own| {
                own.clock_read(now.boot, since_boot)
            })
        {
            if !self.failed {
                match known {
                    true => eprintln!(
                        "the time that the computer has been on was not recorded, so none of \
                         it is counted: {e}"
                    ),
                    false => {
                        eprintln!(
                            "a jump of the clock was not recorded, so no evidence expires: {e}"
                        )
                    }
                }
            }
            self.failed = true;
            return known;
        }
        self.failed = false;
        self.reference = writer.commands.ages.reference();
        self.next = writer.commands.ages.next_reading();
        true
    }

    /// Looks between rounds, so that a jump is on file soon after it happens.
    fn between(&mut self, shared: &Shared) {
        if !self.failed {
            self.follow(shared, look(&shared.limits));
        }
    }
}

/// The computer's clocks, or the test's, outside of a round.
fn look(limits: &Limits) -> (Duration, Duration) {
    match limits.clocks {
        Some(clocks) => clocks.look(),
        None => (now(), uptime()),
    }
}

/// One round of expiry now, and then one each hour, until the stop.
fn expire(shared: &Shared, followed: &mut Followed) {
    let mut watch = Watch::default();
    while !shared.stopping.load(Ordering::SeqCst) {
        let (now, uptime) = match shared.limits.clocks {
            Some(clocks) => clocks.read(),
            None => (now(), uptime()),
        };
        // No round runs before the log says what the clock does.
        if followed.follow(shared, (now, uptime)) && watch.allows(now, uptime) {
            round(shared, now);
        }
        let ended = Instant::now();
        while !shared.stopping.load(Ordering::SeqCst) {
            followed.between(shared);
            let remains = shared.limits.round.saturating_sub(ended.elapsed());
            if remains.is_zero() {
                break;
            }
            thread::park_timeout(remains.min(Duration::from_millis(100)));
        }
    }
}

/// One round over the evidence of the store that is in use.
fn round(shared: &Shared, now: Duration) {
    let evidence = &shared.evidence;
    // No default takes the place of a setting that cannot be read.
    let Some(days) = setting::evidence_days(&evidence.setting, evidence.owner) else {
        eprintln!("the audit setting cannot be read: no evidence expires");
        return;
    };
    let mut book = InUse { shared, now, days };
    let (done, ended) = expiry::round(&evidence.files, now, commands::kept(days), &mut book);
    if done.deleted() > 0 {
        eprintln!(
            "deleted from the evidence: {} older than {days} days, {} that had expired \
             before, and {} older ones that no record names",
            done.expired, done.finished, done.unnamed
        );
    }
    // A stop ends one too, and the next start goes on with it.
    if let Err(e) = ended
        && !shared.stopping.load(Ordering::SeqCst)
    {
        eprintln!(
            "a round of expiry did not end, and {} files older than {days} days are still \
             there: {e}",
            done.waiting
        );
    }
}

/// The records of the store that is in use, for a round.
struct InUse<'a> {
    shared: &'a Shared,
    /// The one reading of the clock, for every age and every record.
    now: Duration,
    days: u32,
}

impl Book for InUse<'_> {
    /// At one turn, which reads no file.
    fn due(&mut self, files: &[u128]) -> Result<Due, String> {
        let oldest = commands::oldest(self.now, self.days);
        let mut turn = self.shared.writer.take(Who::Member(None));
        let writer = can_take(self.shared, &mut turn).map_err(|why| format!("{why:?}"))?;
        Ok(writer
            .commands
            .due(files, oldest, commands::kept(self.days)))
    }

    /// Each at a turn of its own, so that a launch waits for one at most.
    fn expire(&mut self, piece: Piece) -> Result<(), String> {
        let mut turn = self.shared.writer.take(Who::Member(None));
        let writer = can_take(self.shared, &mut turn).map_err(|why| format!("{why:?}"))?;
        let store = u128::from_be_bytes(writer.store.id());
        let written = writer.own_at(&self.shared.stopped, self.now, |own| {
            own.expired(store, piece.object, piece.intent, self.days)
        });
        written.map_err(|e| format!("no record: {e}"))
    }

    fn go_on(&self) -> bool {
        !self.shared.stopping.load(Ordering::SeqCst)
    }
}

/// Now and then, until the stop: one record for each count that is a day old,
/// and the file of usage.
fn keep_usage(shared: &Shared, folder: &Path, every: Duration) {
    let mut last = Instant::now();
    while !shared.stopping.load(Ordering::SeqCst) {
        let remains = every.saturating_sub(last.elapsed());
        if !remains.is_zero() {
            thread::park_timeout(remains.min(Duration::from_millis(100)));
            continue;
        }
        write_counts(shared);
        if let Err(e) = save(shared, folder) {
            eprintln!("the file of usage was not written: {e}");
        }
        last = Instant::now();
    }
}

/// A store that was not there when its ID was read, and is now, has no account.
/// A collector that is to limit its members does not run on it.
fn limits_hold(limited: bool, account: bool) -> Result<(), Error> {
    match limited && !account {
        true => Err(Error::Unreadable(
            "it was made while the collector started: start it again".into(),
        )),
        false => Ok(()),
    }
}

/// The account of a collector that is to limit its members. A store whose ID
/// cannot be read because it is not understood takes no record anyway. Any
/// other error stops the start: the collector never runs without limits because
/// of one.
fn account_of(
    id: Result<[u8; 16], Error>,
    allowances: Allowances,
) -> Result<Option<(Account, u64)>, Error> {
    match id {
        Ok(id) => Ok(Some(Account::open(allowances, u128::from_be_bytes(id)))),
        Err(Error::Unknown(_) | Error::Unreadable(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// One record for each count that is due, each at a turn of its own, so that
/// whoever waits comes first.
fn write_counts(shared: &Shared) {
    let mut from = Some(0);
    while let Some(next) = from
        && !shared.stopping.load(Ordering::SeqCst)
    {
        let mut turn = shared.writer.take(Who::Member(None));
        let Some(writer) = turn.as_mut() else {
            return;
        };
        let account = writer.account.as_ref();
        let Some((user, counted, since)) = account.and_then(|account| account.due(next)) else {
            return;
        };
        let Counted {
            launches,
            results,
            reads,
        } = counted;
        // It stays in the file until a record has it.
        let said = writer.own(&shared.stopped, |own| {
            own.counted(user, since, launches, results, reads)
        });
        if let Err(e) = said {
            eprintln!("a count of refused requests was not recorded: {e}");
            return;
        }
        from = user.checked_add(1);
    }
}

/// Writes the file of usage if it is behind. The picture is taken at a turn of
/// its own and written after it.
fn save(shared: &Shared, folder: &Path) -> io::Result<()> {
    let _one = shared.filing.lock().unwrap_or_else(PoisonError::into_inner);
    let picture = shared
        .writer
        .take(Who::Member(None))
        .as_mut()
        .and_then(|writer| {
            let through = writer.store.next_position().saturating_sub(1);
            writer.account.as_mut()?.picture(through)
        });
    let Some(picture) = picture else {
        return Ok(());
    };
    let saved = Account::save(folder, &picture);
    // Every picture has the position.
    if saved.is_ok() && shared.unplaced.swap(false, Ordering::SeqCst) {
        eprintln!("the file of usage is written: launches can begin");
    }
    if saved.is_err() {
        let mut turn = shared.writer.take(Who::Member(None));
        if let Some(account) = turn.as_mut().and_then(|w| w.account.as_mut()) {
            account.behind();
        }
    }
    saved
}

struct Connection {
    socket: Socket,
    user: u32,
    stream: UnixStream,
    serving: JoinHandle<()>,
}

fn accept(shared: &Arc<Shared>, sockets: &Sockets, user_of: &UserOf) {
    let mut open: VecDeque<Connection> = VecDeque::new();
    let listeners = [
        (Socket::Helper, &sockets.helper),
        (Socket::Launcher, &sockets.launcher),
    ];
    while !shared.stopping.load(Ordering::SeqCst) {
        let mut waiting = listeners.map(|(_, l)| PollFd::new(l, PollFlags::IN));
        let wait = Timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        };
        // A failed wait is retried. The accepts below do not block.
        if poll(&mut waiting, Some(&wait)).is_err() {
            thread::sleep(Duration::from_millis(100));
        }
        // Each round, not only after an accept: an accept that fails for want of
        // a descriptor must not keep those of connections that have ended.
        open.retain(|c| !c.serving.is_finished());
        for (socket, listener) in listeners {
            // One from each in turn, so neither socket holds up the other.
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) => {
                    // Such as no descriptor left, which the next wait would not
                    // wait for.
                    if e.kind() != io::ErrorKind::WouldBlock {
                        thread::sleep(Duration::from_millis(100));
                    }
                    continue;
                }
            };
            if let Some(connection) = welcome(shared, socket, stream, user_of, &open) {
                open.push_back(connection);
            }
        }
    }
    for connection in &open {
        // Wakes a thread that is waiting for a message. It can still answer.
        let _ = connection.stream.shutdown(Shutdown::Read);
    }
    for connection in open {
        let _ = connection.serving.join();
    }
}

/// Starts serving a connection, or tells the peer why not.
fn welcome(
    shared: &Arc<Shared>,
    socket: Socket,
    mut stream: UnixStream,
    user_of: &UserOf,
    open: &VecDeque<Connection>,
) -> Option<Connection> {
    // Some systems hand on the listener's mode.
    stream.set_nonblocking(false).ok()?;
    stream.set_write_timeout(Some(shared.limits.message)).ok()?;
    // A peer whose user cannot be known is not answered.
    let user = user_of(&stream).ok()?;
    let limits = &shared.limits;
    let here = || open.iter().filter(|c| c.socket == socket);
    let full = match socket {
        Socket::Helper => here().count() >= limits.helpers,
        Socket::Launcher => {
            here().count() >= limits.launchers
                || here().filter(|c| c.user == user).count() >= limits.each_user
        }
    };
    let refusal = admit(socket, user)
        .err()
        .or_else(|| full.then_some(Why::Busy));
    if let Some(why) = refusal {
        // Too small to fill the socket's buffer, so this cannot block.
        let _ = write_greeting(&mut stream);
        let _ = stream.write_all(&encode_answer(Answer::Refused(why)));
        return None;
    }
    let kept = stream.try_clone().ok()?;
    let shared = shared.clone();
    let serving = thread::Builder::new()
        .spawn(move || {
            serve(&shared, socket, user, &stream);
            // The accept thread still holds the socket open.
            let _ = stream.shutdown(Shutdown::Both);
        })
        .ok()?;
    Some(Connection {
        socket,
        user,
        stream: kept,
        serving,
    })
}

/// Reads the sender's word and version, and sends ours. Nothing more is read
/// from one that does not speak this version.
fn greet(shared: &Shared, mut stream: &UnixStream) -> bool {
    // However slowly it comes, byte by byte.
    let mut theirs = Until::new(stream, Instant::now() + shared.limits.greeting);
    match read_greeting(&mut theirs) {
        Ok(()) => write_greeting(&mut stream).is_ok(),
        // It learns which version this is, and may understand nothing else.
        Err(Unread::Version(_)) => {
            let _ = write_greeting(&mut stream);
            false
        }
        Err(_) => false,
    }
}

/// Answers the messages of one connection until it ends.
fn serve(shared: &Shared, socket: Socket, user: u32, stream: &UnixStream) {
    if !greet(shared, stream) {
        return;
    }
    let idle = match socket {
        Socket::Helper => None,
        Socket::Launcher => Some(shared.limits.launcher_idle),
    };
    // Room that this connection has and no session yet.
    let mut held: Option<Asking> = None;
    let since = Instant::now();
    loop {
        let mut message = Timed {
            stream,
            idle,
            limit: shared.limits.message,
            until: None,
        };
        let mut pause = None;
        let sent = read_sent(&mut message);
        // Nothing of it is done. The sender connects again, and is looked up again.
        if socket == Socket::Launcher && since.elapsed() >= shared.limits.launcher_age {
            return;
        }
        // A refused question ends its connection.
        let (answer, more) = match sent {
            Ok(Sent::Record(said)) => {
                // The helper's session names nobody, but its connection may
                // have asked for its room.
                let whose = held.as_ref().and_then(|held| held.of(said.epoch));
                let answer = keep(shared, socket, user, &said, whose);
                // As after a refused question.
                let over = matches!(
                    answer,
                    Answer::Refused(
                        Why::Busy | Why::OverLimit(_) | Why::StorePartFull | Why::AuditQuota
                    )
                );
                pause = over.then_some(shared.limits.refused);
                (encode_answer(answer), !over)
            }
            Ok(Sent::Result(request)) => {
                let found = result(shared, socket, user, request);
                // Either a record was written or one was tried.
                let cost = matches!(
                    found,
                    Err(Why::NoResult
                        | Why::NotKept
                        | Why::Busy
                        | Why::OverLimit(_)
                        | Why::StorePartFull)
                );
                pause = cost.then_some(shared.limits.refused);
                let ok = found.is_ok();
                (encode_reply(found.as_ref().map_err(|&why| why)), ok)
            }
            Ok(Sent::Room {
                user: caller,
                session,
            }) => {
                // Only the helper's connection holds anything, so only its
                // end takes a turn.
                let asking = match socket {
                    Socket::Helper => Some(held.get_or_insert_with(|| Asking::new(shared))),
                    Socket::Launcher => None,
                };
                let connection = asking.as_ref().map_or(0, |asking| asking.connection);
                let answer = room(shared, socket, caller, session, connection);
                let given = answer == Answer::Granted;
                if let (Some(asking), true) = (asking, given) {
                    asking.asked = Some((session, caller));
                }
                pause = (!given).then_some(shared.limits.refused);
                (encode_answer(answer), given)
            }
            Ok(Sent::Recovered) => {
                let answer = recovered(shared, socket);
                let done = answer == Answer::Granted;
                pause = (!done).then_some(shared.limits.refused);
                (encode_answer(answer), done)
            }
            Ok(Sent::AskRoom) => {
                let answer = ask_room(shared, socket, user);
                let given = answer == Answer::Granted;
                pause = (!given).then_some(shared.limits.refused);
                (encode_answer(answer), given)
            }
            Ok(Sent::Check) => {
                let checked = check(shared, socket, user);
                let checked = checked.as_ref().map_err(|&why| why);
                (encode_checked(checked), checked.is_ok())
            }
            Ok(Sent::Read(request)) => {
                let shown = read(shared, socket, user, request);
                // Each read ends its connection, and one that was recorded or
                // tried holds it first.
                let cost = matches!(
                    shown,
                    Ok(_)
                        | Err(Why::NoResult
                            | Why::NotKept
                            | Why::Busy
                            | Why::OverLimit(_)
                            | Why::StorePartFull)
                );
                pause = cost.then_some(shared.limits.refused);
                let reply = encode_shown(shown.as_ref().map_err(|&why| why));
                if let Ok(content) = shown {
                    wipe(content);
                }
                (reply, false)
            }
            // What follows cannot be told apart from it.
            Err(Unread::Invalid) => (encode_answer(Answer::Refused(Why::Invalid)), false),
            Err(_) => return,
        };
        // It may hold a command.
        let answer = Zeroizing::new(answer);
        // The writer is free while the reply waits for its reader.
        let mut stream = stream;
        let written = stream.write_all(&answer).is_ok();
        if let Some(pause) = pause {
            thread::sleep(pause);
        }
        if !written || !more {
            return;
        }
    }
}

/// A connection that has asked for room. What it has for a session that never
/// started is free when it ends.
struct Asking<'a> {
    shared: &'a Shared,
    connection: u64,
    /// The session and user of the room that it got last.
    asked: Option<(u128, u32)>,
}

impl<'a> Asking<'a> {
    fn new(shared: &'a Shared) -> Asking<'a> {
        let connection = shared.asking.fetch_add(1, Ordering::Relaxed);
        let asked = None;
        Asking {
            shared,
            connection,
            asked,
        }
    }

    /// Whose launch the session `epoch` is, if this connection asked.
    fn of(&self, epoch: u128) -> Option<u32> {
        let asked = self.asked.filter(|&(session, _)| session == epoch);
        asked.map(|(_, user)| user)
    }
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        let mut turn = self.shared.writer.take(Who::End);
        if let Some(account) = turn.as_mut().and_then(|writer| writer.account.as_mut()) {
            account.release(self.connection);
        }
    }
}

/// Sets room aside for a launch of `caller`'s, which the helper asks before it
/// makes anything of it (SEC-RES-004). Without allowances there is no limit.
fn room(shared: &Shared, socket: Socket, caller: u32, session: u128, connection: u64) -> Answer {
    if socket != Socket::Helper {
        return Answer::Refused(Why::WrongSocket);
    }
    let mut turn = match shared.writer(Who::Member(Some(caller))) {
        Ok(turn) => turn,
        Err(why) => return Answer::Refused(why),
    };
    let writer = match can_take(shared, &mut turn) {
        Ok(writer) => writer,
        Err(why) => return Answer::Refused(why),
    };
    let Some(account) = &mut writer.account else {
        return Answer::Granted;
    };
    if shared.unplaced.load(Ordering::SeqCst) {
        return Answer::Refused(Why::NotKept);
    }
    // A launch whose room was given back is from before the computer's start,
    // and nothing of it can run.
    if account.ledger().given_back(session) {
        return Answer::Refused(Why::Invalid);
    }
    // A session is one member's.
    if account
        .ledger()
        .whose(session)
        .is_some_and(|user| user != caller)
    {
        return Answer::Refused(Why::Invalid);
    }
    // The same session asking again has the one that it has.
    match account.ledger().has_room(session) {
        Some(_) => {}
        None => {
            // More than the store sets aside is not given.
            if account.ledger().no_more_rooms() {
                return Answer::Refused(Why::Busy);
            }
            if !writer.store.room(&shared.stopped) {
                return Answer::Refused(Why::NotKept);
            }
            if let Err(why) = account.room(caller, Need::Room) {
                return Answer::Refused(why);
            }
        }
    }
    account.set_room(session, caller, connection);
    Answer::Granted
}

/// The helper has recovered from a start of the computer (SEC-RES-004).
fn recovered(shared: &Shared, socket: Socket) -> Answer {
    if socket != Socket::Helper {
        return Answer::Refused(Why::WrongSocket);
    }
    let mut turn = match shared.writer(Who::Member(None)) {
        Ok(turn) => turn,
        Err(why) => return Answer::Refused(why),
    };
    let writer = match can_take(shared, &mut turn) {
        Ok(writer) => writer,
        Err(why) => return Answer::Refused(why),
    };
    let Some(account) = &mut writer.account else {
        return Answer::Granted;
    };
    account.recovered();
    let freed = account.freed();
    let folder = account.folder();
    drop(turn);
    // The helper says it once. So it is on disk before it is answered, and it
    // is said again if it is not.
    match save(shared, &folder) {
        Ok(()) => {
            // Only now: a position that a crash could take back would end a
            // launch as lost and then call it open again.
            if let Some(writer) = shared.writer.take(Who::Member(None)).as_mut() {
                writer.answers.recovered(freed);
            }
            Answer::Granted
        }
        Err(e) => {
            eprintln!("the file of usage was not written: {e}");
            Answer::Refused(Why::NotKept)
        }
    }
}

/// Whether there is room for a launch of the asker's, before the policy is
/// asked. Nothing is set aside and nothing recorded.
fn ask_room(shared: &Shared, socket: Socket, user: u32) -> Answer {
    let mut turn = match shared.writer(Who::Member(Some(user))) {
        Ok(turn) => turn,
        Err(why) => return Answer::Refused(why),
    };
    let writer = match asked(shared, socket, &mut turn) {
        Ok(writer) => writer,
        Err(why) => return Answer::Refused(why),
    };
    if let Some(account) = &mut writer.account {
        if shared.unplaced.load(Ordering::SeqCst) {
            return Answer::Refused(Why::NotKept);
        }
        if account.ledger().no_more_rooms() {
            return Answer::Refused(Why::Busy);
        }
        if !writer.store.room(&shared.stopped) {
            return Answer::Refused(Why::NotKept);
        }
        if let Err(why) = account.room(user, Need::Room) {
            return Answer::Refused(why);
        }
    }
    Answer::Granted
}

/// Whose turn a record takes. Only the helper's socket is believed to end a
/// launch: what is said on it has passed [`admit`], and a member who sends an
/// end on theirs waits like for anything else, and is then refused. `whose` is
/// the member whose launch the sender's session is, if that is known.
fn turn_of(socket: Socket, sender: u32, event: &Event, whose: Option<u32>) -> Who {
    if socket != Socket::Helper {
        return Who::Member(Some(sender));
    }
    if is_end(event) {
        return Who::End;
    }
    match event {
        Event::Intent { launch, .. } | Event::WorkloadStarted { launch, .. } => {
            Who::Member(Some(launch.caller))
        }
        // The others name nobody.
        _ => Who::Member(whose),
    }
}

/// Whether it ends a launch or says why it is ended. **Such a record waits for nobody and
/// has no most,** or a launch could run on because its user has recorded too much. Each
/// kind is named here, so that a new one has to be thought of.
fn is_end(event: &Event) -> bool {
    match event {
        Event::TimeLimit { .. }
        | Event::LauncherGone { .. }
        | Event::Stop { .. }
        | Event::Outcome { .. }
        | Event::SessionClosed => true,
        Event::SessionStarted
        | Event::Intent { .. }
        | Event::WorkloadStarted { .. }
        | Event::Decision(_)
        | Event::Refusal(_) => false,
    }
}

/// `whose` is as for [`turn_of`].
fn keep(shared: &Shared, socket: Socket, sender: u32, said: &Said, whose: Option<u32>) -> Answer {
    let mut writer = match shared.writer(turn_of(socket, sender, &said.event, whose)) {
        Ok(writer) => writer,
        Err(why) => return Answer::Refused(why),
    };
    // What had arrived when the stop began is not kept, so it does not put the
    // end off.
    if shared.stopping.load(Ordering::SeqCst) {
        return Answer::Refused(Why::Stopping);
    }
    let Some(writer) = writer.as_mut() else {
        return Answer::Refused(Why::StoreUnknown);
    };
    // One reading of the clock. Before 1970 there is no time to judge a grant by.
    let clock = SystemTime::now().duration_since(UNIX_EPOCH).ok();
    let from = Received {
        socket,
        sender,
        at: clock.unwrap_or_default(),
        log_position: writer.store.next_position(),
        host: &shared.host,
        arch: std::env::consts::ARCH,
        member: writer
            .account
            .as_ref()
            .and_then(|account| account.ledger().has_room(said.epoch))
            .map(|room| room.user),
    };
    let now_ms = clock.map(|at| u64::try_from(at.as_millis()).unwrap_or(u64::MAX));
    let mut record = match record(said, &from) {
        Ok(record) => record,
        Err(why) => return Answer::Refused(why),
    };
    // After the socket was checked, so the message is the helper's. The store
    // asks only about a record that it does not have: what is stored was checked
    // when it was written, and a refusal says that nothing of it is there.
    let Writer {
        store,
        grants,
        answers,
        commands,
        account,
        ..
    } = writer;
    let allows = |grants: &Grants, store: &Store| {
        let disputed = |user, decision| store.disputed(user, &uuid(decision));
        grants.allow(&said.event, now_ms, uptime(), disputed)
    };
    // What a member has left is asked only of what would be new, so what is
    // stored is acknowledged whatever is left.
    let length = record.to_string().len();
    let mut unasked = account
        .as_ref()
        .and_then(|account| asks(account, socket, sender, said, length));
    let mut over = None;
    // A launch with room has the space for its records, and what ends one may
    // always use it.
    let launch = account
        .as_ref()
        .filter(|_| socket == Socket::Helper)
        .filter(|account| account.ledger().has_room(said.epoch).is_some());
    let ends = match (socket, &said.event) {
        (Socket::Helper, event) => is_end(event) || launch.is_some(),
        // A member can leave many sessions open, so their ends use nothing of
        // what is set aside for other people's launches.
        (Socket::Launcher, _) => false,
    };
    // What a launch has recorded has its most, but for what ends it.
    let over_quota = !is_end(&said.event)
        && launch.is_some_and(|account| account.ledger().over_quota(said.epoch, length));
    // It waits for the position of this start. What ends a launch does not, and
    // what is stored already is acknowledged as ever.
    let waits = shared.unplaced.load(Ordering::SeqCst) && begins(&said.event);
    // Something new needs a next segment to be had.
    let new = matches!(unasked, Some((_, Need::Session | Need::Intent { .. })));
    if new && !store.holds(sender, &record) && !store.room(&shared.stopped) {
        return Answer::Refused(Why::NotKept);
    }
    // The record of an intent names its evidence, which is on disk first.
    if let Event::Intent {
        launch, command, ..
    } = &said.event
    {
        let of = Bound {
            store: u128::from_be_bytes(store.id()),
            evidence: 0,
            intent: said.event_id,
            user: launch.caller,
        };
        let content = evidence_text(command);
        let earlier = commands.of_intent(sender, said.event_id);
        let is_stored = |member: &Value| {
            let mut with = record.clone();
            with["body"]["command"] = member.clone();
            store.holds(sender, &with)
        };
        let member = match as_before(&shared.evidence, &earlier, of, &content, is_stored) {
            Some(member) => member,
            None => {
                // Nothing is written for an intent that would be refused.
                if store.stopped() || waits {
                    return Answer::Refused(Why::NotKept);
                }
                if !allows(grants, store) {
                    return Answer::Refused(Why::NotDecided);
                }
                // Before the evidence, so that nothing is written.
                if let (Some(account), Some((user, need))) = (account.as_mut(), unasked.take())
                    && let Err(why) = account.room_for_intent(user, need)
                {
                    return Answer::Refused(why);
                }
                let written = shared.evidence.keep(of.store, of.intent, of.user, &content);
                match written {
                    Ok(w) => records::reference(of.store, w.evidence, &w.digest, w.size, command),
                    Err(e) => {
                        eprintln!("the evidence of an intent was not written: {e}");
                        // `EvidenceUnavailable` says that nothing of the intent
                        // is stored, which is not so if one has this ID.
                        return Answer::Refused(match earlier.is_empty() {
                            false => Why::NotKept,
                            true => Why::EvidenceUnavailable,
                        });
                    }
                }
            }
        };
        record["body"]["command"] = member;
    }
    let aside = aside(account.as_ref());
    let allowed = |store: &Store| {
        if waits {
            over = Some(Why::NotKept);
            return false;
        }
        if !allows(grants, store) {
            return false;
        }
        if over_quota {
            over = Some(Why::AuditQuota);
        } else if let (Some(account), Some((user, need))) = (account.as_mut(), unasked) {
            // An intent that has its command's evidence already is asked here,
            // by the same question as any other.
            let asked = match said.event {
                Event::Intent { .. } => account.room_for_intent(user, need),
                _ => account.room(user, need),
            };
            over = asked.err();
        }
        over.is_none()
    };
    let appended = store.append_if(&shared.stopped, ends, aside, sender, &record, allowed);
    if let Ok(Appended::Stored(_) | Appended::Conflicting(_)) = appended
        && let Some(account) = account
    {
        account.note(sender, &record, true);
    }
    match appended {
        Ok(Appended::Stored(_)) => {
            answers.note(sender, &record);
            commands.note(sender, &record);
            grants.kept(sender, said, now_ms, uptime());
            Answer::Kept
        }
        Ok(Appended::Again(_)) => {
            grants.kept(sender, said, now_ms, uptime());
            Answer::Kept
        }
        Ok(Appended::Conflicting(_)) => {
            answers.note(sender, &record);
            commands.note(sender, &record);
            Answer::Conflicting
        }
        Ok(Appended::Refused) => Answer::Refused(over.unwrap_or(Why::NotDecided)),
        Err(_) => Answer::Refused(Why::NotKept),
    }
}

/// Whether a launch begins with it, or can begin after it.
fn begins(event: &Event) -> bool {
    matches!(
        event,
        Event::SessionStarted | Event::Decision(_) | Event::Intent { .. }
    )
}

/// What `said` asks of a member's allowance before it is written. `None`: it is
/// always taken. That is every end, everything of a launch after its intent, and
/// what the helper records without naming a member.
fn asks(
    account: &Account,
    socket: Socket,
    sender: u32,
    said: &Said,
    length: usize,
) -> Option<(u32, Need)> {
    let launch = Need::Launch(allowance::charge(length));
    match (&said.event, socket) {
        (
            Event::Intent {
                launch, command, ..
            },
            Socket::Helper,
        ) => {
            let evidence = evidence_text(command).len() as u64;
            let need = match account.ledger().has_room(said.epoch) {
                // Its room holds evidence of the ordinary size.
                Some(_) => {
                    let over = evidence.checked_sub(allowance::charge(0));
                    Need::Launch(over.filter(|&over| over > 0)?)
                }
                None => allowance::intent_need(length, evidence),
            };
            Some((launch.caller, need))
        }
        (_, Socket::Helper) => None,
        (Event::SessionStarted, Socket::Launcher) => Some((sender, Need::Session)),
        // Its start paid for it, once.
        (Event::SessionClosed, Socket::Launcher) if account.is_paid(sender, said.epoch) => None,
        (_, Socket::Launcher) => Some((sender, launch)),
    }
}

/// The command of an intent that may be stored already, as its record has it: of
/// a stored one whose evidence holds `content`, or of one whose evidence cannot
/// be opened, for whatever reason, so that only the rest is compared. Of those,
/// the one is taken with which the record `is_stored`. `None` for a command that
/// is none of those stored. `of` is what the evidence is bound to, but for its
/// ID.
fn as_before(
    evidence: &Evidence,
    stored: &[&Intent],
    of: Bound,
    content: &[u8],
    is_stored: impl Fn(&Value) -> bool,
) -> Option<Value> {
    let (mut same, mut unread) = (None, None);
    for intent in stored {
        // Another user's launch is another intent.
        if intent.user != of.user {
            continue;
        }
        let member = &intent.command;
        let object = member["value"]["object"].as_str();
        let id = object.and_then(number);
        let held = id.and_then(|id| {
            let bound = Bound { evidence: id, ..of };
            evidence.read(&bound).ok().map(Zeroizing::new)
        });
        let opened = held.is_some();
        if held.is_some_and(|held| held.as_slice() != content) {
            continue;
        }
        if is_stored(&intent.command) {
            return Some(intent.command.clone());
        }
        match opened {
            true => same = same.or(Some(&intent.command)),
            false => unread = Some(&intent.command),
        }
    }
    same.or(unread).cloned()
}

/// The writer, if it can take something new.
fn can_take<'a>(shared: &Shared, writer: &'a mut Option<Writer>) -> Result<&'a mut Writer, Why> {
    if shared.stopping.load(Ordering::SeqCst) {
        return Err(Why::Stopping);
    }
    if shared.stopped.load(Ordering::SeqCst) {
        return Err(Why::NotKept);
    }
    writer.as_mut().ok_or(Why::StoreUnknown)
}

/// The writer, for a question that `socket` may ask of it. A collector that can
/// take no record answers no read, because a refused one could not be kept.
fn asked<'a>(
    shared: &Shared,
    socket: Socket,
    writer: &'a mut Option<Writer>,
) -> Result<&'a mut Writer, Why> {
    // The helper has nothing to ask, and root reads a copy of the store.
    if socket != Socket::Launcher {
        return Err(Why::WrongSocket);
    }
    can_take(shared, writer)
}

/// Answers a user about one of their own requests. A user's own result is not
/// protected, so only a refused read is recorded (SEC-AUD-004): that of an ID
/// that is another's like that of one that nobody has used.
fn result(shared: &Shared, socket: Socket, user: u32, request: u128) -> Result<Found, Why> {
    let mut writer = shared.writer(Who::Member(Some(user)))?;
    let writer = asked(shared, socket, &mut writer)?;
    if let Some(found) = writer.answers.result(user, request) {
        return Ok(found);
    }
    // Another's ID and an unused one alike.
    if let Some(account) = &mut writer.account {
        if !writer.store.room(&shared.stopped) {
            return Err(Why::NotKept);
        }
        account.room(user, Need::Result)?;
    }
    match writer.own(&shared.stopped, |own| own.read_refused(user, request)) {
        Ok(()) => Err(Why::NoResult),
        Err(_) => Err(Why::NotKept),
    }
}

/// Gives a user the command of one of their own requests. The record of the
/// read is on disk before anything is given (SEC-AUD-004), and a request that is
/// another's takes the same steps as an ID that nobody has used.
fn read(shared: &Shared, socket: Socket, user: u32, request: u128) -> Result<Content, Why> {
    let mut writer = shared.writer(Who::Member(Some(user)))?;
    let writer = asked(shared, socket, &mut writer)?;
    // Before anything is looked up: nothing is shown without a record.
    if let Some(account) = &mut writer.account {
        if !writer.store.room(&shared.stopped) {
            return Err(Why::NotKept);
        }
        account.room(user, Need::Read)?;
    }
    let (content, what) = match writer.answers.result(user, request) {
        None => (None, records::Shown::Denied),
        Some(_) => {
            let store = u128::from_be_bytes(writer.store.id());
            let clock = SystemTime::now().duration_since(UNIX_EPOCH).ok();
            let commands = &writer.commands;
            let (content, what) = commands.read(&shared.evidence, store, user, request, clock);
            (Some(content), what)
        }
    };
    match writer.own(&shared.stopped, |own| own.read(user, request, what)) {
        Ok(()) => content.ok_or(Why::NoResult),
        Err(_) => {
            if let Some(content) = content {
                wipe(content);
            }
            Err(Why::NotKept)
        }
    }
}

/// Overwrites the text of a command that was read.
fn wipe(content: Content) {
    if let Content::Given(arguments) = content {
        for argument in arguments {
            if let Argument::Given(mut text) = argument {
                text.zeroize();
            }
        }
    }
}

/// Answers a user about their own sessions. It names none of another's, so
/// there is nothing to refuse.
fn check(shared: &Shared, socket: Socket, user: u32) -> Result<Checked, Why> {
    let mut writer = shared.writer(Who::Member(Some(user)))?;
    let writer = asked(shared, socket, &mut writer)?;
    Ok(writer.answers.check(user))
}

/// Reads one message within its time: a byte now and then does not put it off.
struct Timed<'a> {
    stream: &'a UnixStream,
    /// How long to wait for the first byte. `None`: for ever.
    idle: Option<Duration>,
    limit: Duration,
    until: Option<Instant>,
}

impl Read for Timed<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let wait = match self.until {
            None => self.idle,
            Some(until) => {
                let left = until.checked_duration_since(Instant::now());
                match left.filter(|left| !left.is_zero()) {
                    Some(left) => Some(left),
                    None => return Err(io::ErrorKind::TimedOut.into()),
                }
            }
        };
        self.stream.set_read_timeout(wait)?;
        let mut stream = self.stream;
        let got = stream.read(into)?;
        self.until
            .get_or_insert_with(|| Instant::now() + self.limit);
        Ok(got)
    }
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// The time on a clock that nobody sets, which also runs while the computer
/// sleeps.
#[cfg(target_os = "linux")]
fn uptime() -> Duration {
    let at = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    // This clock starts at zero and counts up.
    Duration::new(at.tv_sec.unsigned_abs(), at.tv_nsec.unsigned_abs() as u32)
}

/// Elsewhere it stands still during sleep. The collector knows no peer's user
/// there.
#[cfg(not(target_os = "linux"))]
fn uptime() -> Duration {
    static FIRST: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    FIRST.get_or_init(Instant::now).elapsed()
}

/// Which start of the computer it is, as the kernel says it.
#[cfg(target_os = "linux")]
fn boot_id() -> io::Result<u128> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    u128::from_str_radix(&text.trim().replace('-', ""), 16)
        .map_err(|_| io::Error::other("the boot ID cannot be read"))
}

/// Elsewhere each run of the collector counts as one. No program runs there.
#[cfg(not(target_os = "linux"))]
fn boot_id() -> io::Result<u128> {
    static ONE: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    match ONE.get() {
        Some(&one) => Ok(one),
        None => {
            let one = random()?;
            Ok(*ONE.get_or_init(|| one))
        }
    }
}

pub(crate) fn random() -> io::Result<u128> {
    let mut bytes = [0; 16];
    random::fill(&mut bytes)?;
    Ok(u128::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use zcage_protocol::message::audit::{
        Launched, Outcome, encode, encode_check, encode_room, read_answer,
    };

    #[test]
    fn a_stopped_collector_answers_no_question() {
        let shared = Shared {
            writer: Turns::new(None),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(true),
            asking: AtomicU64::new(0),
            filing: Mutex::new(()),
            unplaced: AtomicBool::new(false),
            evidence: Evidence::at(Path::new("none"), Path::new("none"), Path::new("none")),
            host: Label::new("host-fixture").unwrap(),
            limits: Limits::default(),
            boot: 1,
        };
        // As after a failed sync, which leaves the writer in place.
        let mut writer = None;
        let why = asked(&shared, Socket::Launcher, &mut writer).err();
        assert_eq!(why, Some(Why::NotKept));
    }

    fn launch() -> Launched {
        Launched {
            request_id: 1,
            caller: 1001,
            parent: None,
            workload: 2,
            sandbox: 3,
            gvisor: Label::new("release-fixture").unwrap(),
            policy_revision: [0xa1; 32],
            rules: Vec::new(),
        }
    }

    fn said(event: Event) -> Said {
        Said {
            event_id: 4,
            epoch: 5,
            sequence: 6,
            at: Duration::from_secs(7),
            event,
        }
    }

    /// An end goes before every member (SEC-RES-004), so no member can claim to
    /// be one.
    #[test]
    fn only_the_helpers_socket_ends_a_launch() {
        let ends = [
            Event::SessionClosed,
            Event::TimeLimit {
                launch: launch(),
                intent: 8,
            },
            Event::LauncherGone {
                launch: launch(),
                intent: 8,
            },
            Event::Stop {
                launch: launch(),
                intent: 8,
            },
            Event::Outcome {
                launch: launch(),
                intent: 8,
                outcome: Outcome::NotStarted(None),
            },
        ];
        for event in ends {
            assert_eq!(turn_of(Socket::Helper, 0, &event, Some(1001)), Who::End);
            let member = Who::Member(Some(1002));
            assert_eq!(turn_of(Socket::Launcher, 1002, &event, None), member);
        }
        let started = Event::WorkloadStarted {
            launch: launch(),
            intent: 8,
            started: Duration::from_secs(7),
        };
        let theirs = Who::Member(Some(1001));
        assert_eq!(turn_of(Socket::Helper, 0, &started, None), theirs);
        let started = |whose| turn_of(Socket::Helper, 0, &Event::SessionStarted, whose);
        assert_eq!(started(None), Who::Member(None));
        // SEC-RES-004: a session that has room waits in its user's turn.
        assert_eq!(started(Some(1001)), Who::Member(Some(1001)));
        let launchers = turn_of(Socket::Launcher, 1002, &Event::SessionStarted, Some(1001));
        assert_eq!(launchers, Who::Member(Some(1002)));
    }

    #[test]
    fn a_record_and_each_question_wait_for_their_users_turn() {
        let shared = Arc::new(Shared {
            writer: Turns::new(None),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            asking: AtomicU64::new(0),
            filing: Mutex::new(()),
            unplaced: AtomicBool::new(false),
            evidence: Evidence::at(Path::new("none"), Path::new("none"), Path::new("none")),
            host: Label::new("host-fixture").unwrap(),
            limits: Limits::default(),
            boot: 1,
        });
        let holds = shared.writer.take(Who::End);
        type Ask = fn(&Shared);
        let asks: [Ask; 5] = [
            // An end by a launcher's word is no end.
            |s| {
                keep(s, Socket::Launcher, 1002, &said(Event::SessionClosed), None);
            },
            |s| {
                let _ = result(s, Socket::Launcher, 1003, 1);
            },
            |s| {
                let _ = read(s, Socket::Launcher, 1004, 1);
            },
            |s| {
                let _ = check(s, Socket::Launcher, 1005);
            },
            |s| {
                keep(s, Socket::Helper, 0, &said(Event::SessionClosed), None);
            },
        ];
        let started = Instant::now();
        let threads: Vec<_> = asks
            .into_iter()
            .enumerate()
            .map(|(before, ask)| {
                let other = shared.clone();
                let thread = thread::spawn(move || ask(&other));
                loop {
                    let (ends, members) = shared.writer.lined_up();
                    if ends + members.len() > before {
                        break thread;
                    }
                    assert!(started.elapsed() < Duration::from_secs(10));
                    thread::yield_now();
                }
            })
            .collect();
        let members = [1002, 1003, 1004, 1005].map(|user| (Some(user), 1));
        assert_eq!(shared.writer.lined_up(), (1, members.to_vec()));
        drop(holds);
        for thread in threads {
            thread.join().unwrap();
        }
    }

    /// A turn that does not come in time is refused, and nothing is done.
    #[test]
    fn who_waits_too_long_for_a_turn_is_told_that_the_collector_is_busy() {
        let limits = Limits {
            turn: Duration::from_millis(1),
            ..Limits::default()
        };
        let shared = Shared {
            writer: Turns::new(None),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            asking: AtomicU64::new(0),
            filing: Mutex::new(()),
            unplaced: AtomicBool::new(false),
            evidence: Evidence::at(Path::new("none"), Path::new("none"), Path::new("none")),
            host: Label::new("host-fixture").unwrap(),
            limits,
            boot: 1,
        };
        let _holds = shared.writer.take(Who::End);
        let kept = keep(
            &shared,
            Socket::Launcher,
            1001,
            &said(Event::SessionStarted),
            None,
        );
        assert_eq!(kept, Answer::Refused(Why::Busy));
        assert_eq!(result(&shared, Socket::Launcher, 1001, 1), Err(Why::Busy));
        assert_eq!(read(&shared, Socket::Launcher, 1001, 1), Err(Why::Busy));
        assert_eq!(check(&shared, Socket::Launcher, 1001), Err(Why::Busy));
        assert_eq!(shared.writer.lined_up(), (0, Vec::new()));
    }

    /// Its record would still be kept, if it were one, so a sender that leaves
    /// keeps its place until its turn, and no longer.
    #[test]
    fn a_connection_that_ends_leaves_no_place_behind() {
        let shared = Arc::new(Shared {
            writer: Turns::new(None),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            asking: AtomicU64::new(0),
            filing: Mutex::new(()),
            unplaced: AtomicBool::new(false),
            evidence: Evidence::at(Path::new("none"), Path::new("none"), Path::new("none")),
            host: Label::new("host-fixture").unwrap(),
            limits: Limits::default(),
            boot: 1,
        });
        let holds = shared.writer.take(Who::End);
        let (mut mine, theirs) = UnixStream::pair().unwrap();
        let serving = thread::spawn({
            let shared = shared.clone();
            move || serve(&shared, Socket::Launcher, 1001, &theirs)
        });
        write_greeting(&mut mine).unwrap();
        read_greeting(&mut mine).unwrap();
        mine.write_all(&encode_check()).unwrap();
        let started = Instant::now();
        while shared.writer.lined_up().1.is_empty() {
            assert!(started.elapsed() < Duration::from_secs(10));
            thread::yield_now();
        }
        drop(mine);
        drop(holds);
        serving.join().unwrap();
        assert_eq!(shared.writer.lined_up(), (0, Vec::new()));
        let next = shared
            .writer
            .take_within(Who::Member(Some(1002)), Duration::ZERO);
        assert!(next.is_some());
    }

    fn until(mut what: impl FnMut() -> bool) {
        let started = Instant::now();
        while !what() {
            assert!(started.elapsed() < Duration::from_secs(10));
            thread::yield_now();
        }
    }

    /// A record that arrived whole is kept, whether or not its sender still
    /// waits, and until its turn it counts as one of its user's connections. So
    /// nobody fills the queue by hanging up and connecting again (SEC-RES-004).
    #[test]
    fn who_hangs_up_keeps_its_place_and_its_connection_until_its_turn() {
        let folder = std::env::temp_dir().join(format!("zc-turns-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir(&folder).unwrap();
        let store = folder.join("s");
        Store::init(&store).unwrap();
        let path = folder.join("launcher");
        let sockets = Sockets {
            helper: UnixListener::bind(folder.join("helper")).unwrap(),
            launcher: UnixListener::bind(&path).unwrap(),
        };
        let limits = Limits {
            each_user: 2,
            turn: Duration::from_secs(60),
            ..Limits::default()
        };
        let none = Path::new("none");
        let running = start(
            &store,
            Evidence::at(none, none, none),
            sockets,
            Label::new("host-fixture").unwrap(),
            Box::new(|_| Ok(1001)),
            limits,
        )
        .unwrap();
        let send = |number: u128| {
            let mut stream = UnixStream::connect(&path).unwrap();
            // One that is refused is not read from, so writing to it may fail.
            let _ = write_greeting(&mut stream);
            read_greeting(&mut stream).unwrap();
            let record = Said {
                event_id: number,
                epoch: number,
                sequence: 1,
                ..said(Event::SessionStarted)
            };
            let _ = stream.write_all(&encode(&record).unwrap());
            stream
        };
        let holds = running.shared.writer.take(Who::End);
        for number in 1..=2 {
            let gone = send(number);
            until(|| running.shared.writer.lined_up().1 == [(Some(1001), number as usize)]);
            drop(gone);
        }
        let refused = read_answer(&mut send(3)).unwrap();
        assert_eq!(refused, Answer::Refused(Why::Busy));
        drop(holds);
        // The places get free, and what was sent is kept.
        until(|| read_answer(&mut send(4)).unwrap() == Answer::Kept);
        running.stop().unwrap();
        let report = zcage_audit_store::check(&store).unwrap();
        let mut kept: Vec<u128> = report
            .sessions
            .iter()
            .filter(|session| session.role == "launcher")
            .map(|session| u128::from_str_radix(&session.epoch.replace('-', ""), 16).unwrap())
            .collect();
        kept.sort();
        assert_eq!(kept, [1, 2, 4]);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Half a record is none. It takes no place in the queue, and its sender's
    /// connection ends when the sender goes, however long the turn takes.
    #[test]
    fn half_a_record_takes_no_place() {
        let shared = Arc::new(Shared {
            writer: Turns::new(None),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            asking: AtomicU64::new(0),
            filing: Mutex::new(()),
            unplaced: AtomicBool::new(false),
            evidence: Evidence::at(Path::new("none"), Path::new("none"), Path::new("none")),
            host: Label::new("host-fixture").unwrap(),
            limits: Limits {
                turn: Duration::from_secs(60),
                ..Limits::default()
            },
            boot: 1,
        });
        let _holds = shared.writer.take(Who::End);
        let (mut mine, theirs) = UnixStream::pair().unwrap();
        let serving = thread::spawn({
            let shared = shared.clone();
            move || serve(&shared, Socket::Launcher, 1001, &theirs)
        });
        write_greeting(&mut mine).unwrap();
        read_greeting(&mut mine).unwrap();
        let first = Said {
            sequence: 1,
            ..said(Event::SessionStarted)
        };
        let record = encode(&first).unwrap();
        mine.write_all(&record[..record.len() - 1]).unwrap();
        drop(mine);
        until(|| serving.is_finished());
        serving.join().unwrap();
        assert_eq!(shared.writer.lined_up(), (0, Vec::new()));
    }

    /// Allowances with no file yet, so that everybody starts with nothing.
    fn empty(folder: &Path, clock: &Arc<AtomicU64>) -> Allowances {
        let clock = clock.clone();
        Allowances {
            folder: folder.to_owned(),
            audit_bytes: 1 << 30,
            members: 2,
            boot: 1,
            clock: Box::new(move || Duration::from_secs(clock.load(Ordering::SeqCst))),
            every: Duration::from_secs(1),
        }
    }

    fn folder(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("zc-u-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        path
    }

    /// SEC-RES-004: the collector never runs without limits because of an error.
    #[test]
    fn a_store_whose_id_cannot_be_read_stops_the_start() {
        let clock = Arc::default();
        let none = Path::new("none");
        let of = |id| account_of(id, empty(none, &clock));
        let failed = of(Err(Error::Io(io::ErrorKind::Other.into())));
        assert!(matches!(failed, Err(Error::Io(_))));
        // Such a store takes nothing, and is left as it is.
        let unknown = of(Err(Error::Unknown("made up".into())));
        assert!(matches!(unknown, Ok(None)));
        assert!(matches!(of(Ok([0; 16])), Ok(Some(_))));
    }

    /// SEC-RES-004: whoever waits comes between two counts.
    #[test]
    fn each_count_is_written_at_a_turn_of_its_own() {
        let dir = folder("counts");
        Store::init(&dir.join("s")).unwrap();
        let (store, _) = Store::open(&dir.join("s")).unwrap();
        let clock = Arc::default();
        let (mut account, _) = Account::open(empty(&dir, &clock), 1);
        for user in [1001, 1002] {
            assert!(account.room(user, Need::Session).is_err());
        }
        clock.store(86_400, Ordering::SeqCst);
        let writer = Writer {
            store: Watched::new(store),
            epoch: 1,
            sequence: 0,
            user: 0,
            grants: Grants::default(),
            answers: Answers::default(),
            commands: Commands::default(),
            account: Some(account),
        };
        let shared = Arc::new(Shared {
            writer: Turns::new(Some(writer)),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            asking: AtomicU64::new(0),
            filing: Mutex::new(()),
            unplaced: AtomicBool::new(false),
            evidence: Evidence::at(Path::new("none"), Path::new("none"), Path::new("none")),
            host: Label::new("host-fixture").unwrap(),
            limits: Limits::default(),
            boot: 1,
        });
        let lined_up = |count| {
            let started = Instant::now();
            while shared.writer.lined_up().1.len() < count {
                assert!(started.elapsed() < Duration::from_secs(10));
                thread::yield_now();
            }
        };
        let holds = shared.writer.take(Who::End);
        let other = shared.clone();
        let counting = thread::spawn(move || write_counts(&other));
        lined_up(1);
        let other = shared.clone();
        let member = thread::spawn(move || {
            let turn = other.writer.take(Who::Member(Some(1003)));
            turn.as_ref().map(|writer| writer.sequence)
        });
        lined_up(2);
        drop(holds);
        assert_eq!(member.join().unwrap(), Some(1));
        counting.join().unwrap();
        let turn = shared.writer.take(Who::End);
        assert_eq!(turn.as_ref().map(|writer| writer.sequence), Some(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// How many records of the collector's there were at the turn of `user`, and
    /// at those of the members after it, who line up behind the round of expiry
    /// that waits meanwhile. The third one stops the collector.
    fn member(shared: &Arc<Shared>, user: u32) -> Vec<u64> {
        let turn = shared.writer.take(Who::Member(Some(user)));
        let mut written: Vec<_> = turn.iter().map(|writer| writer.sequence).collect();
        until(|| shared.writer.lined_up().1 == [(None, 1)]);
        if user == 1003 {
            shared.stopping.store(true, Ordering::SeqCst);
            return written;
        }
        let next = thread::spawn({
            let shared = shared.clone();
            move || member(&shared, user + 1)
        });
        until(|| shared.writer.lined_up().1.len() == 2);
        drop(turn);
        written.extend(next.join().unwrap());
        written
    }

    /// SEC-RES-004: whoever waits comes between two records of expiry. A stop,
    /// and a store that takes nothing more, end the round and keep the files.
    #[test]
    fn each_expiry_is_recorded_at_a_turn_of_its_own() {
        const OLD: Duration = Duration::from_secs(1000);
        let dir = folder("expiry");
        Store::init(&dir.join("s")).unwrap();
        let (store, _) = Store::open(&dir.join("s")).unwrap();
        let files = crate::evidence::Files::init(&dir.join("ev")).unwrap();
        let mut commands = Commands::default();
        for object in 1..=5 {
            files.write(object, b"made up").unwrap();
            let object = format!("{object:032x}");
            commands.note(
                0,
                &serde_json::json!({
                    "event_type": "launch.intent",
                    "event_id": uuid(9),
                    "request_id": uuid(8),
                    "who": { "caller": { "value": { "id": "uid-1001" } } },
                    "ingestion": { "ingested_at": records::utc(OLD) },
                    "body": { "command": {
                        "status": "present",
                        "value": { "object": object },
                    } },
                }),
            );
        }
        let writer = Writer {
            store: Watched::new(store),
            epoch: 1,
            sequence: 0,
            user: 0,
            grants: Grants::default(),
            answers: Answers::default(),
            commands,
            account: None,
        };
        let shared = Arc::new(Shared {
            writer: Turns::new(Some(writer)),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            asking: AtomicU64::new(0),
            filing: Mutex::new(()),
            unplaced: AtomicBool::new(false),
            evidence: Evidence::at(&dir.join("ev"), &dir.join("none"), &dir.join("none")),
            host: Label::new("host-fixture").unwrap(),
            limits: Limits::default(),
            boot: 1,
        });
        let left = || files.there().unwrap().pieces.len();
        let now = OLD + commands::kept(30) + Duration::from_secs(1);
        let mut book = InUse {
            shared: &shared,
            now,
            days: 30,
        };

        // As after a failed sync.
        shared.stopped.store(true, Ordering::SeqCst);
        let (done, ended) = expiry::round(&files, now, commands::kept(30), &mut book);
        // Nobody could say what is due.
        assert_eq!((done, ended.is_err()), (expiry::Round::default(), true));
        shared.stopped.store(false, Ordering::SeqCst);
        assert_eq!(left(), 5);

        let holds = shared.writer.take(Who::End);
        let round = thread::spawn({
            let (shared, files) = (shared.clone(), files.clone());
            move || {
                let mut book = InUse {
                    shared: &shared,
                    now,
                    days: 30,
                };
                expiry::round(&files, now, commands::kept(30), &mut book)
            }
        });
        until(|| shared.writer.lined_up().1.len() == 1);
        let member = thread::spawn({
            let shared = shared.clone();
            move || member(&shared, 1001)
        });
        until(|| shared.writer.lined_up().1.len() == 2);
        drop(holds);
        // The first came after the round had asked what is due.
        assert_eq!(member.join().unwrap(), [0, 1, 2]);
        let (done, ended) = round.join().unwrap();
        assert_eq!((done.expired, ended.is_err()), (2, true));
        assert_eq!(done.waiting, 3);
        assert_eq!(left(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SEC-RES-004: a helper's session start names nobody. The connection that
    /// got the session's room says whose turn it takes.
    #[test]
    fn a_session_with_room_starts_in_its_users_turn() {
        let folder = std::env::temp_dir().join(format!("zc-whose-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir(&folder).unwrap();
        Store::init(&folder.join("s")).unwrap();
        let (store, _) = Store::open(&folder.join("s")).unwrap();
        crate::usage::init(&folder, &folder.join("s")).unwrap();
        let allowances = Allowances {
            folder: folder.clone(),
            audit_bytes: 1 << 30,
            members: 2,
            boot: 1,
            clock: Box::new(|| Duration::ZERO),
            every: Duration::from_secs(1),
        };
        let writer = Writer {
            store: Watched::new(store),
            epoch: 1,
            sequence: 0,
            user: 0,
            grants: Grants::default(),
            answers: Answers::default(),
            commands: Commands::default(),
            account: Some(Account::open(allowances, 1).0),
        };
        let shared = Arc::new(Shared {
            writer: Turns::new(Some(writer)),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            asking: AtomicU64::new(0),
            filing: Mutex::new(()),
            unplaced: AtomicBool::new(false),
            evidence: Evidence::at(Path::new("none"), Path::new("none"), Path::new("none")),
            host: Label::new("host-fixture").unwrap(),
            limits: Limits::default(),
            boot: 1,
        });
        let (mut mine, theirs) = UnixStream::pair().unwrap();
        let serving = thread::spawn({
            let shared = shared.clone();
            move || serve(&shared, Socket::Helper, 0, &theirs)
        });
        write_greeting(&mut mine).unwrap();
        read_greeting(&mut mine).unwrap();
        mine.write_all(&encode_room(1001, 5)).unwrap();
        assert_eq!(read_answer(&mut mine).unwrap(), Answer::Granted);
        let holds = shared.writer.take(Who::End);
        let start = Said {
            sequence: 1,
            ..said(Event::SessionStarted)
        };
        mine.write_all(&encode(&start).unwrap()).unwrap();
        until(|| !shared.writer.lined_up().1.is_empty());
        assert_eq!(shared.writer.lined_up().1, [(Some(1001), 1)]);
        drop(holds);
        assert!(matches!(read_answer(&mut mine).unwrap(), Answer::Kept));
        drop(mine);
        serving.join().unwrap();
        let _ = std::fs::remove_dir_all(&folder);
    }
}

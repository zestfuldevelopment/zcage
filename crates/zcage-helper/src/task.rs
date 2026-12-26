//! One launch, from the order to the last thing removed (SEC-ISO-001,
//! SEC-ISO-005, SEC-RES-001, SEC-RES-002, SEC-AUD-005).
//!
//! **This runs as root and has only the test-only mode.** It never opens, reads
//! or lists a copy. Everything it makes is noted in [`Task`] before it is used,
//! so that [`Task::clean`] can remove it after any failure. If the helper itself
//! dies, the unit's stop command goes on from the launch's file
//! ([`settle`](crate::settle)).

use crate::asked::{self, refuse};
use crate::audit::{self, Audit, LAUNCHES, fresh_id, now};
use crate::channel::Channel;
use crate::delivery::{Collector, NotSaid, Room};
use crate::ender::{self, Alarm, Boot, Due, Ender, Why};
use crate::evaluated::SYSTEMS;
use crate::group::{self, Group};
use crate::identity::{self, Seen};
use crate::launch_file::{Disk, Folder, LaunchFile, Name};
use crate::launch_state::{Opened, UnitGroup};
use crate::machine::{Groups, Held, STOPS, boot_id};
use crate::own_view::{self, View, WORK};
use crate::places::{self, Free, Places, SLOTS, Shares};
use crate::preflight::{Facts, judge, may_go_on};
use crate::question::{Answer, Question, Status};
use crate::runsc::{Runsc, Streams};
use crate::settle::BEFORE_A_LAUNCH;
use crate::spec::{self, Ids, Place};
use crate::stops::{Mark, Stops};
use crate::unit_group::{Part, Unit};
use crate::watchdog::{Deadline, Watchdog};
use crate::{copies, mount, order, release};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use serde_json::Value;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_artifacts::list::GVISOR;
use zcage_protocol::message::audit::Outcome;
use zcage_protocol::message::{Ask, Ending, Label, Launch, Left, Reason, Reply, Unread};
use zcage_protocol::ranges::{IDS, Lists};
use zcage_protocol::setting::Limits;
use zcage_protocol::time::{
    COPY, CREATE, DELETE, GONE, MESSAGE, NOTE, OTHERS, QUESTION, READY, RECORD, RECORD_UNHEARD,
};

/// Everything that root or the sandbox runs. Only root can change any of it.
pub const INSTALLED: &str = "/opt/zcage";
/// What exists only while a task runs.
pub const RUNNING: &str = "/run/zcage";

// Each slot has three user IDs and three group IDs, and the ranges have them all.
const _: () = assert!(3 * SLOTS as u32 <= IDS);

/// Prints what the helper did. The caller of the helper sees it, never the
/// workload or the launcher.
pub(crate) fn note(what: &str, more: impl std::fmt::Display) {
    eprintln!("helper: {what}: {more}");
}

/// The facts in a process's status that say what it may do, on one line.
fn shown(status: &str) -> String {
    let facts = [
        "Name",
        "State",
        "NSpid",
        "Uid",
        "Gid",
        "Groups",
        "CapPrm",
        "CapEff",
        "NoNewPrivs",
        "Seccomp",
    ];
    let lines: Vec<String> = status
        .lines()
        .filter(|l| l.split(':').next().is_some_and(|n| facts.contains(&n)))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    lines.join(", ")
}

/// Any failure of the host that has no reason of its own.
fn host(what: &'static str) -> impl FnOnce(io::Error) -> Reason {
    move |e| {
        note(what, e);
        Reason::HostFailure
    }
}

fn now_ms() -> Result<u64, Reason> {
    now().map(rounded_up_ms).map_err(host("the time"))
}

/// **Rounded up,** so that a time limit that is counted from here never ends after a
/// grant does.
fn rounded_up_ms(time: Duration) -> u64 {
    u64::try_from(time.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
}

/// What a test changes, to see when a status gets lost. The default changes
/// nothing. **This has to go before the helper is more than a test build.**
#[derive(Clone, Copy, Debug, Default)]
pub struct Trial {
    /// Asks with `runsc wait`, and holds no connection.
    pub old_way: bool,
    /// How long the helper waits between the start and its question.
    pub late: Duration,
    /// Takes `runsc start` as failed, although it has started the task.
    pub start_fails: bool,
    /// Never closes the connection to the Sentry.
    pub keep_open: bool,
    /// How long the write of the record of the start takes on top, as on a slow disk.
    /// It only holds up the helper's own write.
    pub slow_note: Duration,
    /// How long the helper waits right before its last look, which is after the launch's
    /// file says that the task starts. A test stops the launch in that time.
    pub slow_start: Duration,
    /// The filter for a profile, and not the helper's own.
    #[cfg(feature = "other-calls")]
    pub calls: Option<fn(&str) -> serde_json::Value>,
}

/// For a wait that is the same whether or not anybody waits for the task.
fn wanted() -> io::Result<bool> {
    Ok(false)
}

/// Nothing more is begun for a launch that its user has stopped, or for a launcher that
/// is gone. **In this order.** If it cannot look for a stop, nothing starts.
fn still_wanted(channel: &Channel) -> Result<(), Reason> {
    if channel
        .is_stopped()
        .map_err(|e| host("the mark of a stop")(e.into()))?
    {
        return Err(Reason::Stopped);
    }
    match channel.is_gone().map_err(host("the launcher"))? {
        true => Err(Reason::LauncherGone),
        false => Ok(()),
    }
}

/// What came of the copies, by the writer's exit status. **A launcher that is gone counts
/// first:** it leaves a cut input behind, and the writer refuses that.
fn copied(status: Option<i32>, channel: &Channel) -> Result<(), Reason> {
    still_wanted(channel)?;
    match status {
        Some(0) => Ok(()),
        Some(1) => Err(Reason::InputRefused),
        other => {
            note("the writer failed", format!("{other:?}"));
            Err(Reason::HostFailure)
        }
    }
}

/// Everything that one launch made, noted before it is used.
struct Task {
    id: String,
    /// Whose launch it is.
    name: Name,
    /// Holds the task's users for as long as it exists.
    slot: u16,
    /// Whether the slot was made.
    taken: bool,
    ids: Ids,
    folder: PathBuf,
    /// The name of the helper's unit.
    unit: String,
    /// The mounts that only the helper sees.
    view: View,
    /// The unit's own group, which is the top of what the helper sees.
    top: Group,
    /// The helper itself is in here. systemd removes it with the unit.
    helper: Group,
    /// For every `runsc` that the helper runs.
    setup: Group,
    writer: Group,
    sandbox: Group,
    mounted: bool,
    created: bool,
    /// `runsc create` did not end by itself. See [`Task::remove_state`].
    cut_off: bool,
    /// The thread that ends the task at its time limit, from before the start.
    ender: Option<Ender>,
    trial: Trial,
}

/// When a task starts, and when it has to be over. `begin` and `deadline` are on the
/// clock of the alarm, which goes on while the computer sleeps.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// When it is about to be started, by the day. This is what the records say.
    pub started: Duration,
    /// The same moment by the alarm's clock, from which its run is counted.
    pub begin: Duration,
    /// When it has to be over, by the alarm's clock.
    pub deadline: Duration,
}

impl Timing {
    /// The time of the day at `at` by the alarm's clock: the start, and what that clock
    /// has counted since. So setting the day's clock in between changes nothing.
    pub fn by_the_day(&self, at: Duration) -> Duration {
        self.started + at.saturating_sub(self.begin)
    }

    /// An error if no time is left, and then nothing may be started.
    fn in_time(&self, clock: &impl Alarm) -> Result<(), Reason> {
        if clock.now() >= self.deadline {
            note(
                "no time is left",
                "what came before the start took all of it",
            );
            return Err(Reason::HostFailure);
        }
        Ok(())
    }
}

/// The last check before the start (SEC-AUTH-004): the order is checked again,
/// `wanted` says whether the launcher is still there (SEC-RES-002), and the launch's
/// file notes that the workload is about to be started. **If any of them says no,
/// nothing is noted and nothing may be started.**
///
/// All times are read before the note, in this order. First the deadline, before
/// the checks, so that it is not after the grant's expiry. Then `begin`, and right
/// after it `started`, so that an end that is counted from them is not before the
/// real one.
///
/// The note waits for the disk, and that comes out of the task's own time. If none
/// is left after it, this is an error, and nothing may be started.
pub fn last_check<D: Disk>(
    order: &Launch,
    audit: &mut Audit<'_, D>,
    clock: &impl Alarm,
    wanted: impl FnOnce() -> Result<(), Reason>,
) -> Result<Timing, Reason> {
    let deadline = clock.now() + Duration::from_millis(order.limits.wall_ms.into());
    order::check(order, now_ms()?)?;
    wanted()?;
    let begin = clock.now();
    let started = now().map_err(host("the time"))?;
    audit.starting(started).map_err(unrecorded)?;
    let timing = Timing {
        started,
        begin,
        deadline,
    };
    timing.in_time(clock)?;
    Ok(timing)
}

/// What there is once `runsc start` has been called, for [`see_to_the_end`].
pub struct Begun<'a, A> {
    pub timing: Timing,
    /// The clock that the deadline is on.
    pub clock: &'a A,
    /// The second thread, which ends the task at the deadline.
    pub ender: &'a Ender,
    pub sandbox: &'a Group,
    pub channel: &'a Channel,
    /// Whether `runsc start` said that it worked.
    pub done: bool,
    pub trial: Trial,
}

/// Records the start, waits for the task's end and says how it ended. The second
/// thread ends the task at its time limit, whatever this one waits for. `question` is
/// the open connection to the Sentry, and `old_way` waits without one, for a test.
pub fn see_to_the_end<D: Disk, A: Alarm>(
    begun: Begun<'_, A>,
    mut question: Option<Question>,
    audit: &mut Audit<'_, D>,
    watch: &mut Watchdog,
    old_way: impl FnOnce(&mut Watchdog) -> Answer,
) -> Outcome {
    let Begun {
        timing,
        clock,
        ender,
        sandbox,
        channel,
        done,
        trial,
    } = begun;
    let due = Due(clock, timing.deadline);
    let started = timing.started;
    // As late as a test asks.
    let _ = watch.until::<()>(Instant::now() + trial.late, || Ok(None));
    // **The question goes out before anything is written,** so that a slow disk neither
    // moves the end that is recorded nor loses the status.
    let asked = question
        .as_mut()
        .map_or(Ok(()), |question| question.put(due));
    if done {
        // Only a test makes this take long.
        sleep(trial.slow_note);
        if let Err(why) = audit.started(started, NOTE) {
            note("the start is not with the collector", format!("{why:?}"));
            // It would run without a record that it did.
            if matches!(why, NotSaid::OverQuota) {
                drop(question.take());
                // **One reason, the first:** the second thread may have ended it before.
                let before = ender.ended_it();
                let ended = timing.by_the_day(end_now(ender, sandbox, clock, watch));
                return match before {
                    Some(why) => ended_for(why, None, audit, started, ended),
                    None => Outcome::AuditQuota { started, ended },
                };
            }
        }
    }
    let unwanted = || channel.is_unwanted();
    let mut answer = match (&mut question, asked) {
        (_, Err(answer)) => answer,
        (Some(question), Ok(())) => question.answer(due, watch, unwanted),
        (None, Ok(())) => old_way(watch),
    };
    // **The user has stopped it, or zcage's own launcher is gone, and not the program
    // that started it.** The reason is in the file before this thread ends anything.
    // The second thread may have ended it already. If the task has ended by itself,
    // its own end counts.
    let mut recorded = None;
    let mut cancellation = None;
    if answer == Answer::Unwanted {
        let why = ender.why().unwrap_or_else(|| look(channel, due));
        if why != Why::TimeLimit {
            cancellation = record(audit, why);
            recorded = Some(why);
            if let Some(status) = question.as_mut().and_then(Question::after_all) {
                answer = Answer::Status(status);
            }
        }
    }
    if ender.was_blind() {
        note(
            "a stop could not be looked for",
            "at least once, and it was looked for again",
        );
    }
    let read_at = clock.now();
    let took = read_at.saturating_sub(timing.begin);
    note("answer", format!("{answer:?} after {took:?}"));
    // When the task ended by itself, if it did before it was ended at its limit.
    let own = ender.own_end(read_at);
    if trial.keep_open {
        std::mem::forget(question.take());
    }
    // The Sentry waits for this before it ends.
    drop(question);
    let (status, end) = match (answer, own) {
        (Answer::Status(status), Some(end)) => (status, timing.by_the_day(end)),
        (Answer::Unknown(_), Some(end)) => {
            let ended = timing.by_the_day(end);
            return Outcome::Unknown { started, ended };
        }
        // Ended here, if the second thread has not done it.
        _ => {
            let ended = timing.by_the_day(end_now(ender, sandbox, clock, watch));
            // **The first record is the reason.** Without one, it is what the second
            // thread saw, and else the time limit.
            let why = recorded.or_else(|| ender.why()).unwrap_or(Why::TimeLimit);
            let recorded = recorded.map(|_| cancellation);
            return ended_for(why, recorded, audit, started, ended);
        }
    };
    // `clean` ends what is still there, and at once if nobody waits for it.
    let since = Instant::now();
    let _ = watch.until(since + GONE, || {
        Ok((sandbox.is_empty()? || channel.is_gone()?).then_some(()))
    });
    let there = match sandbox.is_empty() {
        Ok(true) => "gone",
        _ => "still there",
    };
    note(
        "the sandbox",
        format!("{there} after {:?}", since.elapsed()),
    );
    match status {
        Status::Exited(code) => Outcome::Exited {
            started,
            ended: end,
            code,
        },
        Status::Signalled {
            signal,
            core_dumped,
        } => Outcome::Signalled {
            started,
            ended: end,
            signal,
            core_dumped,
        },
    }
}

/// The outcome of a task that was ended for `why`. `recorded`: what came of the record of
/// that reason, if it has been written already. Without that it is written here.
fn ended_for<D: Disk>(
    why: Why,
    recorded: Option<Option<u128>>,
    audit: &mut Audit<'_, D>,
    started: Duration,
    ended: Duration,
) -> Outcome {
    let cancellation = match why {
        // **The record comes after the end,** with its time.
        Why::TimeLimit => kept("the time limit", audit.time_limit(ended)),
        why => recorded.unwrap_or_else(|| record(audit, why)),
    };
    match why {
        Why::TimeLimit => Outcome::TimeLimit {
            started,
            ended,
            cancellation,
        },
        Why::Stop => Outcome::Stopped {
            started,
            ended,
            cancellation,
        },
        Why::LauncherGone => Outcome::LauncherGone {
            started,
            ended,
            cancellation,
        },
    }
}

/// One look at a task that is waited for no more, when the second thread has not ended
/// it: the deadline has passed, else its user has stopped it, else its launcher is gone.
fn look(channel: &Channel, due: impl Deadline) -> Why {
    if due.left().is_none() {
        Why::TimeLimit
    } else if matches!(channel.is_stopped(), Ok(true)) {
        Why::Stop
    } else {
        Why::LauncherGone
    }
}

/// The record of a stop or of the launcher's end. That of the time limit has the time of
/// the end, so it is made there.
fn record<D: Disk>(audit: &mut Audit<'_, D>, why: Why) -> Option<u128> {
    match why {
        Why::Stop => kept("the stop", audit.stop()),
        Why::LauncherGone => kept("the launcher's end", audit.launcher_gone()),
        Why::TimeLimit => None,
    }
}

/// Ends what the second thread has not ended, and names what stays. Gives when the task
/// was first told to end, by the alarm's clock.
fn end_now(ender: &Ender, sandbox: &Group, clock: &impl Alarm, watch: &mut Watchdog) -> Duration {
    let now = clock.now();
    if let Some(e) = ender.failed() {
        note("the second thread could not end the sandbox", e);
    }
    if let Err(e) = sandbox.end_all(watch) {
        note("the sandbox was not ended", e);
    }
    ender.killed().map_or(now, |killed| killed.min(now))
}

/// A record that the launch cannot do without.
fn unrecorded(why: NotSaid) -> Reason {
    note("the records", format!("{why:?}"));
    why.reason()
}

/// Serves one launcher and removes everything. `Err` means that something may be
/// left on this machine, or that the collector does not have all the records.
/// `members` is how many users share the machine's places.
pub fn serve(
    mut channel: Channel,
    trial: Trial,
    unit: &Unit,
    members: u32,
    lists: &Lists,
    watch: &mut Watchdog,
) -> io::Result<()> {
    let caller = channel.caller()?.user;
    let Some(launch) = asked::first(&mut channel, own_launches)? else {
        return Ok(());
    };
    let checked = now_ms().and_then(|now| order::check(&launch, now));
    if let Err(reason) = checked {
        return refuse(&channel, reason);
    }
    // Step 3: every file that will run is the listed one, on a system that was tested.
    // The ranges are from the same reading that let this caller in, and the numbers that
    // are used below are the ones that are judged here.
    let facts = Facts {
        user_ids: Some(lists.user_range()),
        group_ids: Some(lists.group_range()),
        ..Facts::of_files_and_system(Path::new(INSTALLED), launch.profile.as_str())
    };
    for (which, range) in [("user", facts.user_ids), ("group", facts.group_ids)] {
        if let Some(Err(wrong)) = range {
            note("the tasks' IDs", format!("{which}: {}", wrong.name()));
        }
    }
    let found = judge(&facts, SYSTEMS);
    for (condition, reason) in found.failed() {
        note(
            "refused",
            format!("{}: {}", condition.name(), reason.name()),
        );
    }
    if !may_go_on(found.answer()) {
        return channel.reply(Reply::NotReady(found), &[]);
    }
    // A range that did not pass has refused above, in every build.
    let (Some(Ok(users)), Some(Ok(groups))) = (facts.user_ids, facts.group_ids) else {
        return refuse(&channel, Reason::NoIdentity);
    };
    let name = Name {
        user: caller,
        request_id: launch.request_id,
    };
    // While the whole machine is still seen.
    let mut held = match settle_others(name, watch) {
        Ok(held) => held,
        Err(reason) => return refuse(&channel, reason),
    };
    // Looked for from when this launch holds its ID. A stop of the same ID before that
    // was for another launch, or for none.
    let mark = match held.stops().mark(name) {
        Ok(mark) => mark,
        Err(e) => {
            return refuse(&channel, host("the mark of a stop")(e));
        }
    };

    // That can take long, and nothing is asked for on behalf of nobody.
    if let Err(reason) = still_wanted(&channel) {
        // It may well be gone, and nothing is left either way.
        if let Err(e) = refuse(&channel, reason) {
            note("the launcher was not told", e);
        }
        return Ok(());
    }
    // **The settings, the slot and the room come before anything is made.** A no
    // at any of them leaves nothing, and gives back what was taken before.
    let free = match find_place(&mut held.places, name, &launch, members) {
        Ok(free) => free,
        Err(reason) => return refuse(&channel, reason),
    };
    // The waits for the slot, the room and the session's start are each shorter than
    // the watchdog's time, and all of them together are not.
    report(watch);
    // The collector's answer counts, so only root may be able to put a socket
    // there.
    let socket = Path::new(audit::SOCKET);
    if let Err(reason) = audit::only_roots(socket) {
        note("refused", "the collector's socket is not there to use");
        drop(free);
        return refuse(&channel, reason);
    }
    let collector = Collector {
        socket,
        within: RECORD,
    };
    // Room for the launch in what its user may have recorded (SEC-RES-004). The
    // slot's lock is held for the answer, so other launches wait that long.
    let room = match collector.room(caller) {
        Ok(room) => room,
        Err(why) => {
            note("no room", format!("{why:?}"));
            drop(free);
            return refuse(&channel, why.reason());
        }
    };
    report(watch);
    let Some(ids) = Ids::of(users, groups, free.number()) else {
        drop(free);
        return refuse(&channel, Reason::NoIdentity);
    };
    let mut task = match Task::prepare(unit, name, free.number(), ids) {
        Ok(task) => task,
        Err(reason) => {
            drop(free);
            return refuse(&channel, reason);
        }
    };

    task.trial = trial;

    let mut audit = None;
    let result = task.run(
        &mut channel,
        &launch,
        (free, collector, room, mark),
        &mut audit,
        watch,
    );
    let (mut left, result) = task.clean(&held.places, watch, result);
    // Kept until the launcher has its answer.
    let mut lock = None;
    if let Some(mut audit) = audit {
        // Without it, a launch of which something is left could be settled by another
        // one, which ends this helper, before the launcher has been told.
        lock = audit
            .file()
            .keep_lock()
            .inspect_err(|e| note("the launch's lock is not kept", e))
            .ok();
        // Of the machine, whatever becomes of the records.
        let gone = left == Left::NOTHING;
        let mut log = Vec::new();
        // With why, if it did not start.
        let outcome = result.unwrap_or_else(|why| never_started(&mut audit, why));
        // The launcher waits for the answer, and the unit goes only after it.
        let within = match channel.is_gone() {
            Ok(false) => RECORD,
            Ok(true) | Err(_) => RECORD_UNHEARD,
        };
        let ended = audit.end(outcome, gone, within, held.stops(), &mut log);
        for line in log {
            note("the records", line);
        }
        match ended {
            Ok(true) => {}
            Ok(false) => left = left.and(Left::RECORDS),
            Err(e) => {
                note("the launch's file", e);
                left = left.and(Left::RECORDS);
            }
        }
    }
    let reply = match result {
        Ok(outcome) => reply_for(outcome, left),
        Err(reason) => Reply::Refused(reason, left),
    };
    note("result", format!("{reply:?}"));
    // The launcher may be gone. The task has ended all the same.
    if let Err(e) = channel.reply(reply, &[]) {
        note("the launcher was not told", e);
    }
    drop(lock);
    (left == Left::NOTHING)
        .then_some(())
        .ok_or_else(|| io::Error::other(format!("left behind: {}", left.names().join(", "))))
}

/// The outcome of a launch whose workload was not started for `why`. A stop has a record
/// of its own, which comes before the outcome that names it. Without an intent there is
/// no outcome to write, and only the refusal is recorded.
pub fn never_started<D: Disk>(audit: &mut Audit<'_, D>, why: Reason) -> Outcome {
    match why {
        Reason::Stopped if audit.intended() => Outcome::StoppedBeforeStart {
            cancellation: record(audit, Why::Stop),
        },
        why => Outcome::NotStarted(Some(why)),
    }
}

/// The launch files and the marks of stops, in folders that only root can change.
fn own_launches() -> io::Result<(Folder, Stops)> {
    let (running, launches) = (Path::new(RUNNING), Path::new(LAUNCHES));
    for folder in [running, launches] {
        release::only_root_can_replace(folder)
            .map_err(|_| io::Error::other("others can change a folder of the launches"))?;
    }
    Ok((Folder::open(launches)?, Stops::open(&running.join(STOPS))?))
}

/// What the launcher is told about a launch that was recorded.
fn reply_for(outcome: Outcome, left: Left) -> Reply {
    let ending = match outcome {
        Outcome::NotStarted(_) => return Reply::Refused(Reason::HostFailure, left),
        Outcome::StoppedBeforeStart { .. } => return Reply::Refused(Reason::Stopped, left),
        Outcome::Exited { code, .. } => Ending::Exited(code),
        Outcome::Signalled { signal, .. } => Ending::Signalled(signal),
        Outcome::TimeLimit { .. } => Ending::TimeLimit,
        Outcome::LauncherGone { .. } => Ending::LauncherGone,
        Outcome::Stopped { .. } => Ending::Stopped,
        Outcome::Unknown { .. } => Ending::Unknown,
        Outcome::Unresolved { .. } => Ending::Unresolved,
        Outcome::AuditQuota { .. } => Ending::AuditQuota,
    };
    Reply::Ended(ending, left)
}

/// Settles a few launches of others whose helpers are gone. **It ends processes of theirs,**
/// so it comes before anything of this launch exists. If it could not look at them all, or
/// another zcage wrote one of them, nothing may start.
fn settle_others(own: Name, watch: &mut Watchdog) -> Result<Held, Reason> {
    let launches = Path::new(LAUNCHES);
    audit::only_roots(launches)?;
    let held = Groups::open()
        .and_then(|groups| Held::open(groups, Path::new(RUNNING), launches))
        .map_err(host("the launches of others"))?;
    let until = Instant::now() + OTHERS;
    let socket = Path::new(audit::SOCKET);
    // Every wait of one launch is shorter than the watchdog's time after a report.
    let before = || report(watch);
    let done = held.recover(socket, Some(own), BEFORE_A_LAUNCH, until, before);
    let (done, halted) = match done {
        Ok(done) => (done, None),
        Err(halted) => (halted.before, Some(halted.why)),
    };
    for line in done.log {
        note("others", line);
    }
    for (name, end) in done.done {
        note("settled", format!("{}: {end:?}", name.text()));
    }
    match halted {
        None => Ok(held),
        Some(why) => {
            note("the launches of others", format!("{why:?}"));
            Err(Reason::HostFailure)
        }
    }
}

/// To systemd, between two waits that have no look of their own at what they wait for.
fn report(watch: &mut Watchdog) {
    let _ = watch.until(Instant::now(), || Ok(Some(())));
}

/// A place for this launch among those of all members. It is not made yet.
fn find_place<'a>(
    places: &'a mut Places,
    name: Name,
    launch: &Launch,
    members: u32,
) -> Result<Free<'a>, Reason> {
    let shares = Shares::read(Path::new(Limits::PATH), 0, Path::new("/proc"), members);
    let shares = shares.map_err(|why| {
        note("the limits", why);
        Reason::SettingsUnusable
    })?;
    let needs = places::needs(&launch.limits, rustix::param::page_size() as u64);
    places.find(name, needs, &shares, Instant::now() + MESSAGE)
}

/// The same launch, if its sandbox may still be there.
fn unresolved(outcome: Outcome) -> Outcome {
    let (started, cancellation) = match outcome {
        Outcome::NotStarted(_) | Outcome::StoppedBeforeStart { .. } => return outcome,
        Outcome::Exited { started, .. }
        | Outcome::Signalled { started, .. }
        | Outcome::Unknown { started, .. }
        | Outcome::AuditQuota { started, .. } => (started, None),
        Outcome::TimeLimit {
            started,
            cancellation,
            ..
        }
        | Outcome::LauncherGone {
            started,
            cancellation,
            ..
        }
        | Outcome::Stopped {
            started,
            cancellation,
            ..
        }
        | Outcome::Unresolved {
            started,
            cancellation,
        } => (started, cancellation),
    };
    Outcome::Unresolved {
        started,
        cancellation,
    }
}

impl Task {
    /// Names everything. Nothing exists yet but the helper's own mounts.
    fn prepare(unit: &Unit, name: Name, slot: u16, ids: Ids) -> Result<Task, Reason> {
        // First, because its own view needs it as well and could not name the reason.
        mount::can_do_without_swap()?;
        let view = own_view::enter(unit).map_err(|why| {
            match &why {
                own_view::Refused::Failed(what, why) => note(what, why),
                _ => note("its own view of the machine", format!("{why:?}")),
            }
            match why {
                own_view::Refused::OtherGroup => Reason::ControlGroups,
                _ => Reason::HostFailure,
            }
        })?;
        Task::named(unit, name, slot, ids, view.clone()).inspect_err(|_| {
            if let Err(e) = view.leave() {
                note("unmount its own view", e);
            }
        })
    }

    fn named(unit: &Unit, whose: Name, slot: u16, ids: Ids, view: View) -> Result<Task, Reason> {
        let states = Path::new(WORK).join("state");
        let made = DirBuilder::new().mode(0o755).create(states);
        made.map_err(host("a folder"))?;
        release::only_root_can_replace(Path::new(WORK))?;
        let name = unit.path().file_name().and_then(|name| name.to_str());
        let name = name.ok_or(Reason::ControlGroups)?.to_owned();
        let part = |part| Group::at(unit.seen_from_inside(part));

        let random = fresh_id().map_err(host("an ID"))?;
        Ok(Task {
            id: format!("{random:032x}"),
            name: whose,
            slot,
            taken: false,
            ids,
            folder: Path::new(WORK).join("task"),
            unit: name,
            view,
            top: Group::at(group::ROOT.into()),
            helper: part(Part::Helper),
            setup: part(Part::Setup),
            writer: part(Part::Writer),
            sandbox: part(Part::Sandbox),
            mounted: false,
            created: false,
            cut_off: false,
            ender: None,
            trial: Trial::default(),
        })
    }

    fn copies(&self) -> PathBuf {
        self.folder.join("copies")
    }

    /// Makes the launch's file, with the unit that this launch runs in.
    fn open_launch(&self) -> Result<LaunchFile, Reason> {
        let unavailable = |e| {
            note("the launch's file", e);
            Reason::AuditUnavailable
        };
        let group = self.top.path().metadata().map_err(unavailable)?;
        let opened = Opened {
            user: self.name.user,
            request_id: self.name.request_id,
            // The order does not name the caller's session yet.
            session: Label::new("unnamed").ok_or(Reason::HostFailure)?,
            slot: self.slot,
            group: UnitGroup {
                unit: self.unit.clone(),
                boot_id: boot_id().map_err(unavailable)?,
                inode: group.ino(),
            },
        };
        let folder = Folder::open(Path::new(LAUNCHES)).map_err(unavailable)?;
        folder.begin(opened).map_err(|why| {
            note("the launch's file", format!("{why:?}"));
            why.reason()
        })
    }

    fn run<'a>(
        &mut self,
        channel: &mut Channel,
        launch: &'a Launch,
        (free, collector, room, mark): (Free, Collector<'a>, Room, Mark),
        audit: &mut Option<Audit<'a>>,
        watch: &mut Watchdog,
    ) -> Result<Outcome, Reason> {
        self.make_groups()?;
        // With the slot's number, so that whoever settles this knows it before it is taken.
        let file = self.open_launch()?;
        // The ID is this launch's now, so a stop of it is meant for this launch.
        channel.watch(mark);
        free.take().map_err(host("a slot"))?;
        self.taken = true;
        let opened = Audit::new(collector, file, launch, self.name.user, GVISOR);
        let audit = audit.insert(opened.map_err(host("the records"))?);
        // The groups, the launch's file and the slot wait for a disk, and the two records
        // below can take most of the watchdog's time.
        report(watch);
        // Before the copies, so that the room is not held over them.
        audit.begin(room).map_err(unrecorded)?;
        report(watch);
        self.copy(channel, launch, watch)?;

        still_wanted(channel)?;
        audit.intend().map_err(unrecorded)?;

        let output = self.create(channel, launch, watch)?;
        self.read_back(channel, launch, watch)?;
        self.start(channel, launch, output, audit, watch)
    }

    /// Step 4: the control groups. The helper leaves the unit's own group, because one
    /// with processes cannot hand out limits. From here on it and every `runsc` that it
    /// calls are limited themselves (GV6).
    fn make_groups(&mut self) -> Result<(), Reason> {
        let failed = |e| {
            note("control groups", e);
            Reason::ControlGroups
        };
        self.helper = Group::make(self.helper.path().to_owned()).map_err(failed)?;
        self.helper.add(std::process::id()).map_err(failed)?;
        self.top.share_controllers().map_err(failed)?;
        self.setup = Group::make(self.setup.path().to_owned()).map_err(failed)?;
        let limits = [
            ("cpu.max", "100000 100000".to_owned()),
            ("memory.max", (1u64 << 30).to_string()),
            ("memory.swap.max", "0".to_owned()),
            ("pids.max", "256".to_owned()),
        ];
        for group in [&self.helper, &self.setup] {
            if !group.limit(&limits).map_err(failed)? {
                return Err(Reason::LimitDiffers);
            }
        }
        Ok(())
    }

    /// Starts `command` in the group for setup. A new process is where its parent is,
    /// so the helper goes there for just that long.
    fn in_setup(&self, command: &mut Command) -> io::Result<Child> {
        let own = std::process::id();
        self.setup.add(own)?;
        let child = command.spawn();
        let back = self.helper.add(own);
        let mut child = child?;
        if let Err(e) = back {
            // Its group could not be ended without ending the helper.
            child.kill()?;
            child.wait()?;
            return Err(e);
        }
        Ok(child)
    }

    /// Runs one short `runsc` command until `deadline` or `unwanted`, as [`step`].
    fn step(
        &self,
        mut command: Command,
        deadline: impl Deadline,
        name: &'static str,
        watch: &mut Watchdog,
        unwanted: impl FnMut() -> io::Result<bool>,
    ) -> Option<(bool, Vec<u8>)> {
        step(self.in_setup(&mut command), deadline, name, watch, unwanted)
    }

    /// Ends what a `runsc` may have left, and never the helper itself.
    fn end_setup(&self, watch: &mut Watchdog) -> io::Result<()> {
        if !self.setup.exists() {
            return Ok(());
        }
        self.helper.add(std::process::id())?;
        self.setup.end_all(watch)
    }

    /// Steps 5 to 8: the copies, made by the writer and then sealed.
    fn copy(
        &mut self,
        channel: &Channel,
        launch: &Launch,
        watch: &mut Watchdog,
    ) -> Result<(), Reason> {
        // Only root and the file server's group get past this folder.
        let mut private = DirBuilder::new();
        private.mode(0o750);
        private.create(&self.folder).map_err(host("a folder"))?;
        chown(&self.folder, Some(0), Some(self.ids.files.group)).map_err(host("a folder"))?;
        fs::create_dir(self.copies()).map_err(host("a folder"))?;

        let page = rustix::param::page_size() as u64;
        let room = mount::room(&launch.limits, page);
        mount::make(&self.copies(), self.ids.writer, room)?;
        self.mounted = true;
        self.is_mounted_as_asked(room, false)?;

        self.writer = Group::make(self.writer.path().to_owned()).map_err(host("a group"))?;
        let limits = [
            ("cpu.max", "100000 100000".to_owned()),
            ("memory.max", mount::writer_memory(room).to_string()),
            ("memory.swap.max", "0".to_owned()),
            ("pids.max", "1".to_owned()),
        ];
        let limited = self.writer.limit(&limits).map_err(host("a group"))?;
        if !limited {
            return Err(Reason::LimitDiffers);
        }

        // The writer starts in the helper's folder, which is the copies for just
        // that long. Changing to a folder opens nothing, and only root can change
        // what this path leads to.
        let (input, to_writer) = io::pipe().map_err(host("a pipe"))?;
        let entries = launch.limits.input_entries.to_string();
        let bytes = launch.limits.input_bytes.to_string();
        std::env::set_current_dir(self.copies()).map_err(host("the copies"))?;
        let spawned = Command::new(Path::new(INSTALLED).join("own/zcage-copy-writer"))
            .args([entries, bytes])
            .env_clear()
            // This also empties the groups, because the helper is root.
            .uid(self.ids.writer.user)
            .gid(self.ids.writer.group)
            .stdin(input)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        std::env::set_current_dir("/").map_err(host("a folder"))?;
        let writer = spawned.map_err(host("the writer"))?;

        // Before the launcher has the sending end, so the names are the helper's.
        let names = copies::names(launch.granted.iter().map(|g| &g.input));
        let names = names.map_err(host("the names"))?;
        let send = |mut to_writer: &PipeWriter| {
            to_writer.write_all(&names)?;
            channel.reply(Reply::SendInput, &[to_writer.as_fd()])
        };
        let status = attend(&self.writer, &limits, writer, to_writer, send, watch)?;
        copied(status.and_then(|status| status.code()), channel)?;
        mount::seal(&self.copies())?;
        self.is_mounted_as_asked(room, true)
    }

    fn is_mounted_as_asked(&self, room: mount::Room, sealed: bool) -> Result<(), Reason> {
        let text = own_view::mountinfo().map_err(host("the mounts"))?;
        let as_asked = mount::is_as_asked(&text, &self.copies(), self.ids.writer, room, sealed);
        let reason = if sealed {
            Reason::CopiesNotSealed
        } else {
            Reason::LimitDiffers
        };
        as_asked.then_some(()).ok_or(reason)
    }

    fn runsc(&self) -> Runsc {
        Runsc {
            program: Path::new(INSTALLED).join("gvisor/runsc"),
            states: Path::new(WORK).join("state"),
        }
    }

    /// Step 10: the sandbox, with nothing running in it. Returns the reading ends
    /// of the workload's output.
    fn create(
        &mut self,
        channel: &Channel,
        launch: &Launch,
        watch: &mut Watchdog,
    ) -> Result<[PipeReader; 2], Reason> {
        // From the top of what the helper sees.
        let cgroup = "/sandbox";
        let image = Path::new(INSTALLED).join("own/image");
        let place = Place {
            image: &image,
            copies: &self.copies(),
            cgroup,
            ids: self.ids,
        };
        if self.sandbox.exists() {
            return Err(Reason::ControlGroups);
        }
        let config = self.specification(launch, place).to_string();
        let path = self.folder.join("config.json");
        fs::write(&path, config).map_err(host("the specification"))?;
        fs::set_permissions(&path, Permissions::from_mode(0o644))
            .map_err(host("the specification"))?;

        let pipe = || io::pipe().map_err(host("a pipe"));
        let ((stdin, no_input), (output, stdout), (errors, stderr)) = (pipe()?, pipe()?, pipe()?);
        // The workload's input is at its end from the beginning.
        drop(no_input);
        let streams = Streams {
            stdin,
            stdout,
            stderr,
        };
        fs::create_dir(self.runsc().state(&self.id)).map_err(host("a folder"))?;
        self.created = true;
        self.cut_off = true;
        let mut command = self.runsc().create(&self.id, &self.folder, streams);
        let child = self.in_setup(&mut command);
        // It holds the writing ends of the output.
        drop(command);
        let mut child = child.map_err(host("runsc create"))?;
        let status = finish(&mut child, Instant::now() + CREATE, watch, || {
            channel.is_unwanted()
        });
        let status = status.map_err(host("runsc create"))?;
        self.cut_off = status.is_none();
        // `runsc create` shares these two with the workload, which has not run
        // yet. So all that is in them now is from `runsc`, and it has ended.
        let mut output = [output, errors];
        for pipe in &mut output {
            let said = drain(pipe).map_err(host("a pipe"))?;
            if !said.is_empty() {
                note("runsc create", said.escape_ascii());
            }
        }
        match status {
            Some(status) if status.success() => Ok(output),
            _ => {
                still_wanted(channel)?;
                Err(Reason::SandboxFailed)
            }
        }
    }

    #[cfg(not(feature = "other-calls"))]
    #[expect(clippy::unused_self, reason = "the tests' own program has a choice")]
    fn specification(&self, launch: &Launch, place: Place) -> serde_json::Value {
        spec::config(launch, place)
    }

    #[cfg(feature = "other-calls")]
    fn specification(&self, launch: &Launch, place: Place) -> serde_json::Value {
        match self.trial.calls {
            Some(filter) => {
                note("the filter of system calls", spec::OTHER_CALLS);
                spec::config_with(launch, place, filter(launch.profile.as_str()))
            }
            None => spec::config(launch, place),
        }
    }

    /// Step 11: what the host really did, before anything of the workload runs.
    fn read_back(
        &self,
        channel: &Channel,
        launch: &Launch,
        watch: &mut Watchdog,
    ) -> Result<(), Reason> {
        let limits = spec::expected_limits(launch);
        for (file, _) in &limits {
            let value = fs::read_to_string(self.sandbox.path().join(file));
            note(file, value.as_deref().unwrap_or("missing").trim_end());
        }
        if !self.sandbox.has(&limits).map_err(host("the limits"))? {
            return Err(Reason::LimitDiffers);
        }
        self.wait_until_ready(channel, watch)
    }

    /// `runsc create` can end before its file server and the Sentry have given up
    /// what they have to. Nothing starts until they have (GV22).
    fn wait_until_ready(&self, channel: &Channel, watch: &mut Watchdog) -> Result<(), Reason> {
        let since = Instant::now();
        let (mut again, mut zombies) = (0, 0);
        let mut last = (Seen::NotReady, Vec::new());
        let done = watch.until(since + READY, || {
            let processes = self.sandbox.processes()?;
            let mut facts = Vec::new();
            let seen = identity::look(&processes, self.ids, |process, status| {
                facts.push(format!("{process} {}", shown(status)));
            });
            let wait = matches!(seen, Seen::NotReady | Seen::Zombie);
            again += u32::from(wait);
            zombies += u32::from(seen == Seen::Zombie);
            last = (seen, facts);
            Ok((!wait || channel.is_unwanted()?).then_some(()))
        });
        done.map_err(host("the processes"))?;
        let (seen, facts) = last;
        for fact in facts {
            note("process", fact);
        }
        note("ready after", format!("{:?}: {seen:?}", since.elapsed()));
        if again > 0 {
            let text = format!("{again} times, {zombies} of them for a zombie");
            note("looked again", text);
        }
        match seen {
            Seen::Planned => Ok(()),
            Seen::NotReady | Seen::Zombie => {
                still_wanted(channel)?;
                Err(Reason::IdentityDiffers)
            }
            Seen::Wrong => Err(Reason::IdentityDiffers),
        }
    }

    /// Steps 12 and 13.
    fn start(
        &mut self,
        channel: &mut Channel,
        launch: &Launch,
        [output, errors]: [PipeReader; 2],
        audit: &mut Audit,
        watch: &mut Watchdog,
    ) -> Result<Outcome, Reason> {
        // Before the task can run, so that the Sentry cannot end unasked (GV12).
        let socket = self.runsc().control_socket(&self.id);
        let within = Instant::now() + QUESTION;
        let question = match self.trial.old_way {
            true => None,
            false => Some(
                Question::open(&socket, &self.id, within, watch, || channel.is_unwanted())
                    .or_else(|e| {
                        note("the Sentry was not asked", e);
                        still_wanted(channel)?;
                        Err(Reason::SandboxFailed)
                    })?,
            ),
        };

        let handles = [output.as_fd(), errors.as_fd()];
        channel
            .reply(Reply::Ready, &handles)
            .map_err(|_| Reason::LauncherGone)?;
        drop((output, errors));
        match channel.ask() {
            Ok(Ask::Go) => {}
            Err(Unread::Closed | Unread::Broken) => return Err(Reason::LauncherGone),
            Ok(Ask::Launch(_)) | Err(_) => return Err(Reason::InvalidOrder),
        }
        let timing = last_check(launch, audit, &Boot, || still_wanted(channel))?;
        // **Before the start,** so that nothing runs without the thread that ends it.
        let second = "the thread that ends the task";
        let answers = question.as_ref().map(Question::watched).transpose();
        let answers = answers.map_err(host(second))?;
        let watched = channel.watched().map_err(host(second))?;
        let ender = Ender::watching(self.sandbox.path(), answers, timing.deadline, Boot, watched);
        self.ender = Some(ender.map_err(host(second))?);
        ender::hold_in_memory().map_err(host("keeping the helper in memory"))?;
        // Both can wait, also for a disk.
        timing.in_time(&Boot)?;
        let ender = self.ender.as_ref().ok_or(Reason::HostFailure)?;
        // Only a test makes this take long.
        sleep(self.trial.slow_start);
        // **The last look.** A stop that was accepted before it keeps the task from
        // starting. A later one ends it.
        still_wanted(channel)?;

        // From here on the workload may have run, so nothing is "refused". The
        // question is asked even if the start failed, because it may have ended.
        let due = Due(&Boot, timing.deadline);
        let start = self.runsc().start(&self.id);
        let start = self.step(start, due, "runsc start", watch, || channel.is_unwanted());
        let done = matches!(start, Some((true, _))) && !self.trial.start_fails;
        note("start", if done { "done" } else { "failed" });
        let begun = Begun {
            timing,
            clock: &Boot,
            ender,
            sandbox: &self.sandbox,
            channel,
            done,
            trial: self.trial,
        };
        let old_way = |watch: &mut Watchdog| self.wait(channel, due, watch);
        Ok(see_to_the_end(begun, question, audit, watch, old_way))
    }

    /// As it was before the connection: `runsc wait` asks on one of its own. It
    /// says 128 and the number for a signal.
    fn wait(
        &self,
        channel: &Channel,
        deadline: impl Deadline + Copy,
        watch: &mut Watchdog,
    ) -> Answer {
        let unwanted = || channel.is_unwanted();
        let said = self.runsc().wait(&self.id);
        let said = self.step(said, deadline, "runsc wait", watch, unwanted);
        let code = said.and_then(|(ok, text)| exit_code(&self.id, &text).filter(|_| ok));
        match code {
            Some(code) => Answer::Status(Status::Exited(code)),
            None if matches!(channel.is_unwanted(), Ok(true)) => Answer::Unwanted,
            None if deadline.left().is_none() => Answer::TooLate,
            None => Answer::Unknown("runsc wait failed".to_owned()),
        }
    }

    /// Step 14: ends and removes everything, in the opposite order. It goes on
    /// after a failure, and says at the end what is left, and what `result` is now:
    /// a task whose sandbox may still be there has not ended.
    fn clean(
        &mut self,
        places: &Places,
        watch: &mut Watchdog,
        result: Result<Outcome, Reason>,
    ) -> (Left, Result<Outcome, Reason>) {
        let ender = self.ender.take();
        self.clean_then(places, watch, result, ender, || self.view.leave())
    }

    /// [`clean`](Task::clean), with the step that leaves the helper's own view.
    fn clean_then(
        &self,
        places: &Places,
        watch: &mut Watchdog,
        result: Result<Outcome, Reason>,
        ender: Option<Ender>,
        leave: impl FnOnce() -> io::Result<()>,
    ) -> (Left, Result<Outcome, Reason>) {
        let (left, gone) = self.remove_all(places, watch, ender, leave);
        let result = match result {
            // Without this, a sandbox that is still there would count as ended.
            Ok(outcome) if !gone => Ok(unresolved(outcome)),
            other => other,
        };
        (left, result)
    }

    /// Removes `runsc`'s folder for this task, after `delete`. **It has to be empty by
    /// then.** Anything in it would be news, and the log names it.
    ///
    /// The one exception is a `create` that was cut off. `delete` knows nothing of a task
    /// that `runsc` has not saved yet, and removes nothing of it. So what `create` writes
    /// before that is removed here, **and only once nothing runs that could still write
    /// there.**
    fn remove_state(
        &self,
        runsc: &Runsc,
        watch: &mut Watchdog,
        did: &mut impl FnMut(&'static str, Left, io::Result<()>),
    ) {
        if self.cut_off {
            let ended = self.end_setup(watch);
            let ended = ended.and_then(|()| self.sandbox.end_all(watch));
            let quiet = ended.is_ok();
            did("end what `runsc create` left", Left::PROCESSES, ended);
            if quiet {
                for file in runsc.unsaved(&self.id) {
                    // A link is removed, and never followed.
                    let removed = gone(fs::remove_file(file));
                    did("remove what `runsc create` began", Left::FILES, removed);
                }
            }
        }
        let state = runsc.state(&self.id);
        let removed = gone(fs::remove_dir(&state));
        if removed.is_err()
            && let Ok(there) = names(&state)
        {
            note("still in runsc's state", there);
        }
        did("remove runsc's state", Left::FILES, removed);
    }

    /// What is left, and whether the sandbox's group is gone. **That is asked before
    /// the view is left:** its path is one in that view, and after it there is never
    /// anything there.
    fn remove_all(
        &self,
        places: &Places,
        watch: &mut Watchdog,
        ender: Option<Ender>,
        leave: impl FnOnce() -> io::Result<()>,
    ) -> (Left, bool) {
        let mut left = Left::NOTHING;
        let mut did = |what: &'static str, part: Left, result: io::Result<()>| {
            if let Err(e) = result {
                note(what, e);
                left = left.and(part);
            }
        };
        did(
            "end the sandbox",
            Left::PROCESSES,
            self.sandbox.end_all(watch),
        );
        if self.created {
            let deadline = Instant::now() + DELETE;
            let deleted = self.step(
                self.runsc().delete(&self.id),
                deadline,
                "runsc delete",
                watch,
                wanted,
            );
            let ok = matches!(deleted, Some((true, _)));
            did(
                "delete the sandbox",
                Left::FILES,
                ok.then_some(()).ok_or(io::ErrorKind::Other.into()),
            );
        }
        // `runsc` mounts an empty network namespace here for its file server and
        // leaves it to its caller to unmount.
        let state = self.runsc().state(&self.id);
        let network = state.join("null-netns");
        did(
            "unmount runsc's namespace",
            Left::MOUNTS,
            mount::remove_all(&network).map_err(Into::into),
        );
        did("remove it", Left::FILES, gone(fs::remove_file(&network)));
        self.remove_state(&self.runsc(), watch, &mut did);
        // The launch is over. **Before the group and the view go,** of which the second
        // thread holds two files.
        drop(ender);
        did(
            "remove the sandbox's group",
            Left::GROUPS,
            self.sandbox.remove(),
        );
        did(
            "end the writer",
            Left::PROCESSES,
            self.writer.end_all(watch),
        );
        did(
            "remove the writer's group",
            Left::GROUPS,
            self.writer.remove(),
        );
        if self.mounted {
            did(
                "unmount the copies",
                Left::MOUNTS,
                mount::remove(&self.copies()).map_err(Into::into),
            );
        }
        // Not `remove_dir_all`: if the copies are still there, root must not
        // walk through them.
        did(
            "remove the mount point",
            Left::FILES,
            gone(fs::remove_dir(self.copies())),
        );
        did(
            "remove the specification",
            Left::FILES,
            gone(fs::remove_file(self.folder.join("config.json"))),
        );
        did(
            "remove the task's folder",
            Left::FILES,
            gone(fs::remove_dir(&self.folder)),
        );
        did("end the setup", Left::PROCESSES, self.end_setup(watch));
        did("remove the setup group", Left::GROUPS, self.setup.remove());
        let gone = self.sandbox.is_gone();
        did("unmount its own view", Left::MOUNTS, leave());
        // Looked up and not only assumed.
        let mounts = own_view::mountinfo().and_then(|mounts| {
            let any = mount::any_left(&mounts, WORK);
            (!any)
                .then_some(())
                .ok_or_else(|| io::Error::other("one of this task is still there"))
        });
        did("look at the mounts", Left::MOUNTS, mounts);
        // Last, so that no other task gets these users while any of it is left.
        if left != Left::NOTHING {
            return (left.and(Left::USERS), gone);
        }
        // A slot that was never made has nothing to give back.
        let given = if self.taken {
            places.give_back(self.slot, self.name)
        } else {
            Ok(())
        };
        if let Err(e) = given {
            note("give the users back", e);
            return (Left::USERS, gone);
        }
        note("clean", "nothing is left");
        (Left::NOTHING, gone)
    }
}

/// The first names in `folder`, for the log.
fn names(folder: &Path) -> io::Result<String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(folder)? {
        if names.len() == 5 {
            names.push("and more".to_owned());
            break;
        }
        let name = entry?.file_name();
        names.push(name.as_encoded_bytes().escape_ascii().to_string());
    }
    Ok(names.join(", "))
}

fn gone(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Puts the writer into `group`, has its input sent, and waits for it. It has ended
/// afterwards, unless its group cannot be ended, which is an error.
fn attend<E>(
    group: &Group,
    limits: &[(&str, String)],
    mut writer: Child,
    to_writer: PipeWriter,
    send: impl FnOnce(&PipeWriter) -> Result<(), E>,
    watch: &mut Watchdog,
) -> Result<Option<ExitStatus>, Reason> {
    // The helper still has the only sending end, so the writer has nothing
    // to work on until it is where its limits are.
    let inside = group
        .add(writer.id())
        .and_then(|()| Ok(group.processes()? == [writer.id()]))
        .and_then(|there| Ok(there && group.has(limits)?));
    let result = if let Ok(true) = inside {
        note("writer", "limited, and has had no input yet");
        let sent = send(&to_writer);
        drop(to_writer);
        match sent {
            Ok(()) => finish(&mut writer, Instant::now() + COPY, watch, wanted)
                .map_err(host("the writer")),
            Err(_) => Err(Reason::LauncherGone),
        }
    } else {
        // It may be outside its group, and then ending the group would leave it
        // waiting for input, and the helper waiting for it.
        drop(to_writer);
        if let Err(e) = writer.kill() {
            note("the writer was not ended", e);
        }
        match inside {
            Ok(_) => Err(Reason::LimitDiffers),
            Err(e) => Err(host("the writer")(e)),
        }
    };
    // Whatever it left is ended before the copies are sealed.
    group.end_all(watch).map_err(host("the writer"))?;
    let _ = writer.wait();
    result
}

/// Waits for `child`, and ends it if it takes longer or if it is `unwanted`. `None` then.
fn finish(
    child: &mut Child,
    deadline: impl Deadline,
    watch: &mut Watchdog,
    mut unwanted: impl FnMut() -> io::Result<bool>,
) -> io::Result<Option<ExitStatus>> {
    let ended = watch.until(deadline, || match child.try_wait()? {
        Some(status) => Ok(Some(Some(status))),
        None => Ok(unwanted()?.then_some(None)),
    });
    // Also if the look failed, so that it is never left.
    if !matches!(ended, Ok(Some(Some(_)))) {
        child.kill()?;
        child.wait()?;
    }
    Ok(ended?.flatten())
}

/// Waits for one short command until `deadline` or `unwanted`: whether it succeeded, and what
/// it printed. What it says on its error stream is noted.
fn step(
    child: io::Result<Child>,
    deadline: impl Deadline,
    name: &'static str,
    watch: &mut Watchdog,
    unwanted: impl FnMut() -> io::Result<bool>,
) -> Option<(bool, Vec<u8>)> {
    let result = child.and_then(|mut child| {
        let (out, err) = (child.stdout.take(), child.stderr.take());
        let status = finish(&mut child, deadline, watch, unwanted)?;
        // A few lines at most, which fit in a pipe. The sandbox can hold the
        // other end of neither.
        let mut said = [Vec::new(), Vec::new()];
        if status.is_some() {
            out.map(|mut p| p.read_to_end(&mut said[0])).transpose()?;
            err.map(|mut p| p.read_to_end(&mut said[1])).transpose()?;
        }
        Ok((status, said))
    });
    match result {
        Ok((status, [out, err])) => {
            if !err.is_empty() {
                note(name, err.escape_ascii());
            }
            let status = status?;
            Some((status.success(), out))
        }
        Err(e) => {
            note(name, e);
            None
        }
    }
}

/// The ID of a reason that was written, before the task is ended for it.
fn kept(what: &'static str, written: Result<u128, NotSaid>) -> Option<u128> {
    written
        .inspect_err(|why| note(what, format!("not written: {why:?}")))
        .ok()
}

/// Takes everything that is in the pipe now, without waiting for more.
fn drain(pipe: &mut PipeReader) -> io::Result<Vec<u8>> {
    let before = fcntl_getfl(&*pipe)?;
    fcntl_setfl(&*pipe, before | OFlags::NONBLOCK)?;
    let mut said = Vec::new();
    let result = pipe.read_to_end(&mut said);
    // The launcher gets this same open pipe and expects reads to wait.
    fcntl_setfl(&*pipe, before)?;
    match result {
        Err(e) if e.kind() != io::ErrorKind::WouldBlock => Err(e),
        _ => Ok(said),
    }
}

/// The exit code in what `runsc wait` printed for the sandbox `id`: exactly these
/// two members and nothing else.
fn exit_code(id: &str, printed: &[u8]) -> Option<u8> {
    let answer: Value = serde_json::from_slice(printed).ok()?;
    let members = answer.as_object()?;
    if members.len() != 2 || members.get("id")?.as_str()? != id {
        return None;
    }
    members.get("exitStatus")?.as_u64()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    /// Some numbers, for a task that none is taken from.
    fn ids() -> Ids {
        let id = |number| spec::Id {
            user: number,
            group: number,
        };
        Ids {
            writer: id(1),
            files: id(2),
            workload: id(3),
        }
    }

    /// SEC-RES-002: a launcher that was killed in the middle of its input is not told
    /// that the input was bad.
    #[test]
    fn a_cut_input_of_a_launcher_that_is_gone_is_not_the_inputs_fault() {
        let (ours, launcher) = std::os::unix::net::UnixStream::pair().unwrap();
        let channel = Channel::new(ours).unwrap();
        assert_eq!(copied(Some(0), &channel), Ok(()));
        assert_eq!(copied(Some(1), &channel), Err(Reason::InputRefused));
        assert_eq!(copied(Some(2), &channel), Err(Reason::HostFailure));
        assert_eq!(copied(None, &channel), Err(Reason::HostFailure));
        drop(launcher);
        for status in [Some(0), Some(1), Some(2), None] {
            assert_eq!(copied(status, &channel), Err(Reason::LauncherGone));
        }
    }

    /// Needs no root: there is no such group, so nothing can be put into it.
    #[test]
    fn a_writer_that_cannot_enter_its_group_is_ended() {
        // One waits for its input, and one does not care about it.
        for command in [&["cat"][..], &["sleep", "600"]] {
            let (input, to_writer) = io::pipe().unwrap();
            let writer = Command::new(command[0])
                .args(&command[1..])
                .stdin(input)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let process = PathBuf::from(format!("/proc/{}", writer.id()));
            assert!(process.exists());
            let (done, wait) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let group = Group::at("/nonexistent/zcage".into());
                let mut asked = false;
                let send = |_: &PipeWriter| {
                    asked = true;
                    Ok::<(), ()>(())
                };
                let watch = &mut Watchdog::unheard();
                let result = attend(&group, &[], writer, to_writer, send, watch);
                done.send((result, asked))
            });
            let (result, asked) = wait.recv_timeout(Duration::from_secs(20)).unwrap();
            assert_eq!(result, Err(Reason::HostFailure));
            assert!(!asked, "its input was asked for");
            assert!(!process.exists(), "{command:?} is still there");
        }
    }

    /// SEC-AUD-003, SEC-RES-002: a sandbox that could not be ended is seen as one that
    /// is still there, although its path is gone once the helper has left its view.
    #[test]
    fn a_sandbox_that_is_still_there_is_seen_before_the_view_is_left() {
        let root = std::env::temp_dir().join(format!("zc-clean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // Stands for the helper's view: the groups are below it until it is left.
        let [view, left] = ["view", "left"].map(|name| root.join(name));
        for there in [true, false] {
            fs::create_dir_all(&view).unwrap();
            if there {
                // Not empty, so it can be neither ended nor removed.
                fs::create_dir(view.join("sandbox")).unwrap();
                fs::write(view.join("sandbox").join("cgroup.procs"), "1").unwrap();
            }
            let group = |name: &str| Group::at(view.join(name));
            let task = Task {
                id: format!("{:032x}", fresh_id().unwrap()),
                name: Name {
                    user: 1000,
                    request_id: 1,
                },
                slot: 0,
                taken: false,
                ids: ids(),
                folder: root.join("task"),
                unit: "made-up".to_owned(),
                view: View::default(),
                top: group(""),
                helper: group("helper"),
                setup: group("setup"),
                writer: group("writer"),
                sandbox: group("sandbox"),
                mounted: false,
                created: false,
                cut_off: false,
                ender: None,
                trial: Trial::default(),
            };
            let places = Places::open(&root).unwrap();
            let watch = &mut Watchdog::unheard();
            // As the real one: nothing of the view is at its place afterwards.
            let leave = || fs::rename(&view, &left);
            let started = Duration::from_secs(1);
            let exited = Outcome::Exited {
                started,
                ended: started,
                code: 0,
            };
            let (kept, result) = task.clean_then(&places, watch, Ok(exited), None, leave);
            assert!(!task.sandbox.exists(), "the view was not left");
            let unresolved = Outcome::Unresolved {
                started,
                cancellation: None,
            };
            let said = if there { unresolved } else { exited };
            assert_eq!(result, Ok(said), "{kept:?}");
            assert!(!there || kept != Left::NOTHING);
            fs::remove_dir_all(&root).unwrap();
        }
    }

    /// SEC-AUTH-004: a part of a millisecond counts as a whole one, so that a time limit
    /// counted from the time of day does not end after a grant.
    #[test]
    fn the_time_of_day_is_rounded_up_to_a_millisecond() {
        for (nanos, ms) in [(0, 0), (1, 1), (999_999, 1), (1_000_000, 1), (1_000_001, 2)] {
            assert_eq!(rounded_up_ms(Duration::from_nanos(nanos)), ms, "{nanos}");
        }
    }

    #[test]
    fn only_a_whole_answer_for_this_sandbox_is_a_status() {
        let code = |text: &str| exit_code("a", text.as_bytes());
        assert_eq!(code("{\"id\":\"a\",\"exitStatus\":0}\n"), Some(0));
        assert_eq!(code("{\"id\":\"a\",\"exitStatus\":137}"), Some(137));
        for bad in [
            "",
            "0",
            "{}",
            "{\"id\":\"b\",\"exitStatus\":0}",
            "{\"id\":\"a\"}",
            "{\"id\":\"a\",\"exitStatus\":256}",
            "{\"id\":\"a\",\"exitStatus\":-1}",
            "{\"id\":\"a\",\"exitStatus\":null}",
            "{\"id\":\"a\",\"exitStatus\":0,\"more\":1}",
            "{\"id\":\"a\",\"exitStatus\":0}{}",
        ] {
            assert_eq!(code(bad), None, "{bad}");
        }
    }

    /// Needs no root: there is only a folder with a file that nobody expects, which
    /// cannot be removed as empty.
    #[test]
    fn what_stays_is_said_and_keeps_the_users() {
        let base = std::env::temp_dir().join(format!("zcage-clean-{}", std::process::id()));
        let (folder, slots) = (base.join("task"), base.join("ids"));
        fs::create_dir_all(&slots).unwrap();
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("unexpected"), "").unwrap();
        let nowhere = || Group::at("/nonexistent/zcage".into());
        let name = Name {
            user: 1000,
            request_id: 7,
        };
        let shares = Shares {
            members: 1,
            launches: 1,
            memory: 1 << 30,
            largest: 1 << 20,
        };
        let mut places = Places::open(&slots).unwrap();
        let free = places.find(name, 1, &shares, Instant::now() + MESSAGE);
        let slot = free.unwrap().take().unwrap();
        let mut task = Task {
            id: "a-test".to_owned(),
            name,
            slot,
            taken: true,
            ids: ids(),
            folder,
            unit: "a-test.service".to_owned(),
            view: View::default(),
            top: nowhere(),
            helper: nowhere(),
            setup: nowhere(),
            writer: nowhere(),
            sandbox: nowhere(),
            mounted: false,
            created: false,
            cut_off: false,
            ender: None,
            trial: Trial::default(),
        };
        let refused = Err(Reason::HostFailure);
        let (left, result) = task.clean(&places, &mut Watchdog::unheard(), refused);
        assert_eq!(result, refused);
        assert!(left.has(Left::FILES.and(Left::USERS)), "{left:?}");
        assert!(!left.has(Left::PROCESSES), "{left:?}");
        let there = fs::symlink_metadata(slots.join(slot.to_string()));
        assert!(there.is_ok(), "another task could get the users");
        fs::remove_dir_all(&base).unwrap();
    }

    /// SEC-RES-002: what a `create` that was cut off had begun is removed, and nothing
    /// else, and only once nothing runs. After a `create` that ended by itself, anything
    /// in `runsc`'s folder stays and is said. Needs no root: the folders are made up.
    #[test]
    fn what_a_cut_off_create_began_is_removed_and_nothing_else() {
        let base = std::env::temp_dir().join(format!("zcage-cut-{}", std::process::id()));
        let runsc = Runsc {
            program: "/nonexistent/runsc".into(),
            states: base.join("state"),
        };
        let id = "a-test";
        let state = runsc.state(id);
        let unsaved = runsc.unsaved(id);
        let outside = base.join("outside");
        // A group whose processes cannot be ended: the file that ends them is a folder.
        let stuck = base.join("stuck");
        for (cut_off, extra, ends, stays) in [
            (false, false, true, true),
            (true, false, true, false),
            (true, true, true, true),
            (true, false, false, true),
        ] {
            fs::create_dir_all(&state).unwrap();
            fs::create_dir_all(stuck.join("cgroup.kill")).unwrap();
            fs::write(&outside, "kept").unwrap();
            fs::write(&unsaved[0], "").unwrap();
            fs::write(&unsaved[1], "{").unwrap();
            symlink(&outside, &unsaved[2]).unwrap();
            if extra {
                fs::create_dir(state.join("unexpected")).unwrap();
            }
            let nowhere = || Group::at("/nonexistent/zcage".into());
            let task = Task {
                id: id.to_owned(),
                name: Name {
                    user: 1000,
                    request_id: 7,
                },
                slot: 0,
                taken: false,
                ids: ids(),
                folder: base.join("task"),
                unit: "a-test.service".to_owned(),
                view: View::default(),
                top: nowhere(),
                helper: nowhere(),
                setup: nowhere(),
                writer: nowhere(),
                sandbox: match ends {
                    true => nowhere(),
                    false => Group::at(stuck.clone()),
                },
                mounted: false,
                created: true,
                cut_off,
                ender: None,
                trial: Trial::default(),
            };
            let mut left = Left::NOTHING;
            task.remove_state(&runsc, &mut Watchdog::unheard(), &mut |_, part, done| {
                if done.is_err() {
                    left = left.and(part);
                }
            });
            let case = (cut_off, extra, ends);
            assert_eq!(state.exists(), stays, "{case:?}");
            assert_eq!(left.has(Left::FILES), stays, "{case:?}: {left:?}");
            assert_eq!(left.has(Left::PROCESSES), !ends, "{case:?}: {left:?}");
            let began = unsaved.iter().filter(|f| fs::symlink_metadata(f).is_ok());
            let removed = cut_off && ends;
            assert_eq!(began.count(), if removed { 0 } else { 3 }, "{case:?}");
            assert_eq!(fs::read_to_string(&outside).unwrap(), "kept", "{case:?}");
            if extra {
                assert_eq!(names(&state).unwrap(), "unexpected");
            }
            fs::remove_dir_all(&base).unwrap();
        }
    }

    #[test]
    fn a_pipe_is_drained_without_waiting_and_waits_again() {
        let (mut from, mut to) = io::pipe().unwrap();
        assert_eq!(drain(&mut from).unwrap(), b"");
        to.write_all(b"of runsc").unwrap();
        assert_eq!(drain(&mut from).unwrap(), b"of runsc");
        assert!(!fcntl_getfl(&from).unwrap().contains(OFlags::NONBLOCK));
        to.write_all(b"later").unwrap();
        drop(to);
        assert_eq!(io::read_to_string(from).unwrap(), "later");
    }

    #[test]
    fn a_step_that_takes_too_long_is_ended() {
        let watch = &mut Watchdog::unheard();
        let mut slow = Command::new("sleep").arg("60").spawn().unwrap();
        let within = Duration::from_millis(50);
        let until = Instant::now() + within;
        assert_eq!(finish(&mut slow, until, watch, wanted).unwrap(), None);
        // At once if nobody waits for it, and also if that can't be seen. It is never left.
        let looks: [fn() -> io::Result<bool>; 2] =
            [|| Ok(true), || Err(io::ErrorKind::OutOfMemory.into())];
        for unwanted in looks {
            let mut slow = Command::new("sleep").arg("60").spawn().unwrap();
            let since = Instant::now();
            let until = since + Duration::from_secs(50);
            let ended = finish(&mut slow, until, watch, unwanted);
            assert_eq!(ended.ok().flatten(), None);
            assert!(since.elapsed() < Duration::from_secs(20));
            assert!(slow.try_wait().unwrap().is_some());
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut quick = Command::new("sh");
        quick.args(["-c", "echo out; echo err >&2; exit 3"]);
        quick.stdout(Stdio::piped()).stderr(Stdio::piped());
        assert_eq!(
            step(quick.spawn(), deadline, "sh", watch, wanted),
            Some((false, b"out\n".to_vec()))
        );
        let missing = Command::new("/nothing/here").spawn();
        assert_eq!(step(missing, deadline, "missing", watch, wanted), None);
    }

    #[test]
    fn a_sandbox_that_is_still_there_is_never_a_success() {
        let (started, ended) = (Duration::ZERO, Duration::ZERO);
        let time_limit = Outcome::TimeLimit {
            started,
            ended,
            cancellation: Some(1),
        };
        let launcher_gone = Outcome::LauncherGone {
            started,
            ended,
            cancellation: Some(2),
        };
        let exited = Outcome::Exited {
            started,
            ended,
            code: 0,
        };
        let signalled = Outcome::Signalled {
            started,
            ended,
            signal: 9,
            core_dumped: false,
        };
        let unknown = Outcome::Unknown { started, ended };
        for (outcome, before) in [
            (exited, Ending::Exited(0)),
            (signalled, Ending::Signalled(9)),
            (time_limit, Ending::TimeLimit),
            (launcher_gone, Ending::LauncherGone),
            (unknown, Ending::Unknown),
        ] {
            let left = Left::GROUPS;
            assert_eq!(reply_for(outcome, left), Reply::Ended(before, left));
            let after = reply_for(unresolved(outcome), left);
            assert_eq!(after, Reply::Ended(Ending::Unresolved, left));
        }
        // Why it was to be ended stays on record.
        for (outcome, why) in [(time_limit, 1), (launcher_gone, 2)] {
            let Outcome::Unresolved { cancellation, .. } = unresolved(outcome) else {
                panic!("it is unresolved");
            };
            assert_eq!(cancellation, Some(why));
        }
        let refused = Reply::Refused(Reason::HostFailure, Left::NOTHING);
        let not_started = unresolved(Outcome::NotStarted(None));
        assert_eq!(reply_for(not_started, Left::NOTHING), refused);
    }

    /// A connection whose launch has a mark to be looked for, in a folder of its own.
    fn marked(name: &str) -> (Channel, std::os::unix::net::UnixStream, Stops, PathBuf) {
        let folder = std::env::temp_dir().join(format!("zc-look-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        let stops = Stops::open(&folder).unwrap();
        let (ours, launcher) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut channel = Channel::new(ours).unwrap();
        channel.watch(stops.mark(STOPPED).unwrap());
        (channel, launcher, stops, folder)
    }

    const STOPPED: Name = Name {
        user: 1000,
        request_id: 1,
    };

    /// SEC-RES-002: one look sees the stop first, and then the launcher.
    #[test]
    fn a_look_sees_a_stop_before_the_launcher_that_is_gone() {
        let (channel, launcher, stops, folder) = marked("order");
        let later = Instant::now() + Duration::from_secs(60);
        assert_eq!(still_wanted(&channel), Ok(()));
        assert!(!channel.is_unwanted().unwrap());
        stops.ask(STOPPED).unwrap();
        assert_eq!(still_wanted(&channel), Err(Reason::Stopped));
        assert_eq!(copied(Some(0), &channel), Err(Reason::Stopped));
        assert!(channel.is_unwanted().unwrap());
        assert_eq!(look(&channel, later), Why::Stop);
        drop(launcher);
        assert_eq!(still_wanted(&channel), Err(Reason::Stopped));
        assert_eq!(look(&channel, later), Why::Stop);
        // The deadline comes before both.
        assert_eq!(look(&channel, Instant::now()), Why::TimeLimit);
        stops.clear(STOPPED).unwrap();
        assert_eq!(still_wanted(&channel), Err(Reason::LauncherGone));
        assert_eq!(look(&channel, later), Why::LauncherGone);
        fs::remove_dir_all(folder).unwrap();
    }

    /// Before the start nothing starts then. While the task runs it is no stop.
    #[test]
    fn a_look_for_a_stop_that_fails_starts_nothing_and_ends_nothing() {
        let (channel, launcher, _stops, folder) = marked("blind");
        fs::create_dir(folder.join(STOPPED.text())).unwrap();
        assert_eq!(still_wanted(&channel), Err(Reason::HostFailure));
        assert!(!channel.is_unwanted().unwrap());
        drop(launcher);
        assert!(channel.is_unwanted().unwrap());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_stop_is_told_to_the_launcher_as_what_it_was() {
        let (started, ended) = (Duration::ZERO, Duration::ZERO);
        let ran = Outcome::Stopped {
            started,
            ended,
            cancellation: Some(3),
        };
        let left = Left::GROUPS;
        assert_eq!(reply_for(ran, left), Reply::Ended(Ending::Stopped, left));
        let stays = unresolved(ran);
        let after = Reply::Ended(Ending::Unresolved, left);
        assert_eq!(reply_for(stays, left), after);
        assert!(matches!(
            stays,
            Outcome::Unresolved {
                cancellation: Some(3),
                ..
            }
        ));
        let never = Outcome::StoppedBeforeStart {
            cancellation: Some(4),
        };
        assert_eq!(unresolved(never), never);
        assert_eq!(
            reply_for(never, left),
            Reply::Refused(Reason::Stopped, left)
        );
    }
}

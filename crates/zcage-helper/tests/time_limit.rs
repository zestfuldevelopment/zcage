//! SEC-AUTH-004 and SEC-RES-002: a task is ended at its time limit, whatever the
//! helper's disk does. What the helper does after `runsc start` runs here against a
//! real collector, with a disk that is slow at one sync. Plain files stand for the
//! group's two, and a socket for gVisor. Nothing here runs as root.
#![cfg(all(target_os = "linux", feature = "test-only"))]

mod collector;
mod common;

use collector::{Ground, PATIENT, USER, no_marks, now};
use common::order;
use rustix::event::{EventfdFlags, eventfd};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};
use zcage_audit_collector::service::Running;
use zcage_helper::audit::Audit;
use zcage_helper::channel::Channel;
use zcage_helper::delivery::Collector;
use zcage_helper::ender::{Alarm, Boot, Ender};
use zcage_helper::group::Group;
use zcage_helper::launch_file::{Disk, LaunchFile, Place};
use zcage_helper::question::{Answer, Question};
use zcage_helper::task::{Begun, Timing, Trial, last_check, see_to_the_end};
use zcage_helper::watchdog::Watchdog;
use zcage_protocol::message::audit::Outcome;
use zcage_protocol::message::{Launch, Reason};
use zcage_protocol::time::WATCHDOG;

/// How long the slow sync takes. It is longer than the task's time.
const SLOW: Duration = Duration::from_secs(2);
/// The task's time limit.
const WALL: Duration = Duration::from_millis(1000);
/// **The group is told to end this long after its deadline at most.**
const MARGIN: Duration = Duration::from_millis(500);
/// What the task's own end is late by at most, on a busy machine.
const NEAR: Duration = Duration::from_millis(300);
const SENTRY_ID: &str = "abc";

/// The syncs after the start, counted from 1: the record of the start, the note that
/// the collector has it, and the record of why the task was ended.
const START_RECORD: usize = 1;
const START_DELIVERED: usize = 2;
const REASON_RECORD: usize = 3;

/// What the syncs of the launch's file do from when [`Disk::arm`] was called.
#[derive(Clone, Default)]
struct Plan(Arc<Mutex<Planned>>);

#[derive(Default)]
struct Planned {
    /// Which sync from now on, counted from 1.
    at: usize,
    /// What it does before it syncs.
    what: Option<Box<dyn FnOnce() + Send>>,
}

impl Plan {
    fn arm(&self, at: usize, what: impl FnOnce() + Send + 'static) {
        *self.0.lock().unwrap() = Planned {
            at,
            what: Some(Box::new(what)),
        };
    }

    /// Whether the sync that was to be slow came.
    fn came(&self) -> bool {
        self.0.lock().unwrap().what.is_none()
    }
}

struct Planful {
    file: File,
    plan: Plan,
}

impl Disk for Planful {
    fn put(&self, bytes: &[u8], at: u64) -> io::Result<()> {
        self.file.put(bytes, at)
    }

    fn cut(&self, length: u64) -> io::Result<()> {
        self.file.cut(length)
    }

    fn sync(&self) -> io::Result<()> {
        let what = {
            let mut planned = self.plan.0.lock().unwrap();
            planned.at = planned.at.wrapping_sub(1);
            (planned.at == 0).then(|| planned.what.take()).flatten()
        };
        if let Some(what) = what {
            what();
        }
        Disk::sync(&self.file)
    }
}

/// What the fake Sentry does after the helper's second question.
#[derive(Clone, Copy)]
enum Sentry {
    /// It never answers, and goes when it is told to end.
    Silent,
    /// It never answers, and the kill does not end it.
    Stays,
    /// The task ends with 7 this long after the question.
    Ends(Duration),
    /// The answer comes after it was told to end. A real one could not.
    AnswersAfterTheKill,
}

const REFUSED: &str = r#"{"success":false,"err":"container \"abc\" not started","result":null}"#;
/// Exit status 7.
const SEVEN: &str = r#"{"success":true,"err":"","result":1792}"#;

fn killed(group: &Path) -> bool {
    fs::metadata(group.join("cgroup.kill")).is_ok_and(|m| m.len() > 0)
}

fn serve(listener: UnixListener, group: PathBuf, does: Sentry) -> JoinHandle<()> {
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut question = [0; 1000];
        assert!(stream.read(&mut question).unwrap() > 0);
        stream.write_all(REFUSED.as_bytes()).unwrap();
        // The second question, or the helper has given up.
        if stream.read(&mut question).unwrap_or(0) == 0 {
            return;
        }
        let since = Instant::now();
        let mut said = false;
        // Until the helper closes its end.
        stream.set_nonblocking(true).unwrap();
        while since.elapsed() < PATIENT {
            if stream.read(&mut question).is_ok_and(|read| read == 0) {
                return;
            }
            if let Sentry::Ends(after) = does
                && !said
                && since.elapsed() >= after
            {
                stream.write_all(SEVEN.as_bytes()).unwrap();
                said = true;
            }
            if killed(&group) && !matches!(does, Sentry::Stays) {
                if matches!(does, Sentry::AnswersAfterTheKill) {
                    let _ = stream.write_all(SEVEN.as_bytes());
                    // Open, so that the helper can read it.
                    sleep(PATIENT.min(Duration::from_secs(3)));
                }
                return;
            }
            sleep(Duration::from_millis(1));
        }
    })
}

/// When the group was first told to end, by the clock that the deadline is on.
fn first_told(group: &Path) -> JoinHandle<Option<Duration>> {
    let group = group.to_owned();
    thread::spawn(move || {
        let since = Instant::now();
        while since.elapsed() < PATIENT {
            if killed(&group) {
                return Some(Boot.now());
            }
            sleep(Duration::from_millis(1));
        }
        None
    })
}

fn watchdog(folder: &Path) -> (Watchdog, UnixDatagram) {
    let socket = folder.join("notify");
    let heard = UnixDatagram::bind(&socket).unwrap();
    let process = std::process::id();
    let variable = |name: &str| match name {
        "WATCHDOG_PID" => Some(process.to_string().into()),
        "WATCHDOG_USEC" => Some(WATCHDOG.as_micros().to_string().into()),
        "NOTIFY_SOCKET" => Some(socket.clone().into_os_string()),
        _ => None,
    };
    (Watchdog::new(variable, process, WATCHDOG).unwrap(), heard)
}

/// A clock that stands still unless the test moves it.
#[derive(Clone)]
struct MadeUp(Arc<(Mutex<Duration>, OwnedFd)>);

impl MadeUp {
    fn new() -> MadeUp {
        let due = eventfd(0, EventfdFlags::CLOEXEC).unwrap();
        // Far from the real clock, whatever the machine's age, so that the two are
        // never taken for each other.
        let begin = Duration::from_secs(1_000_000_000);
        MadeUp(Arc::new((Mutex::new(begin), due)))
    }

    fn jump(&self, by: Duration) {
        *self.0.0.lock().unwrap() += by;
        rustix::io::write(&self.0.1, &1u64.to_ne_bytes()).unwrap();
    }
}

impl Alarm for MadeUp {
    fn now(&self) -> Duration {
        *self.0.0.lock().unwrap()
    }

    fn set(&self, _at: Duration) -> io::Result<OwnedFd> {
        self.0.1.try_clone()
    }
}

/// An order whose grant lasts a minute from now, for a task of `wall`.
fn fresh_order(wall: Duration) -> Launch {
    let mut order = order();
    let now_ms = u64::try_from(now().as_millis()).unwrap();
    let granted = &mut order.granted[0];
    granted.decided_at_ms = now_ms;
    granted.requested_expires_at_ms = now_ms + 700_000;
    granted.expires_at_ms = now_ms + 700_000;
    order.limits.wall_ms = u32::try_from(wall.as_millis()).unwrap();
    order
}

struct World {
    ground: Ground,
    socket: PathBuf,
    order: Launch,
    plan: Plan,
    running: Running,
    /// The two files of the sandbox's group.
    group: PathBuf,
}

fn world(wall: Duration) -> World {
    let ground = Ground::new();
    let running = ground.collector();
    ground.decide();
    let group = ground.0.join("group");
    fs::create_dir(&group).unwrap();
    fs::write(group.join("cgroup.kill"), "").unwrap();
    fs::write(group.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
    World {
        socket: ground.helper(),
        order: fresh_order(wall),
        plan: Plan::default(),
        ground,
        running,
        group,
    }
}

impl World {
    /// The launch's words, over the planned disk, up to the intent.
    fn audit(&self) -> Audit<'_, Planful> {
        let collector = Collector {
            socket: &self.socket,
            within: PATIENT,
        };
        let disk = Planful {
            file: File::create(self.ground.0.join("launch")).unwrap(),
            plan: self.plan.clone(),
        };
        let state = self.ground.file().state().clone();
        let file = LaunchFile::new(
            disk,
            state,
            Place {
                at: 0,
                sum: [0; 32],
            },
        );
        let mut audit =
            Audit::new(collector, file, &self.order, USER, "release-20261222.0").unwrap();
        audit.begin(collector.room(USER).unwrap()).unwrap();
        audit.intend().unwrap();
        audit
    }
}

/// What a case gives.
struct Ran {
    outcome: Outcome,
    timing: Timing,
    /// When the group was first told to end, if it was.
    told: Option<Duration>,
    records: Vec<Value>,
}

/// What a case changes.
struct Case {
    sentry: Sentry,
    /// Which sync after the start is slow.
    slow: Option<usize>,
    /// The launcher goes this long after the start.
    launcher_goes: Option<Duration>,
}

const PLAIN: Case = Case {
    sentry: Sentry::Silent,
    slow: None,
    launcher_goes: None,
};

/// From the last check on, as `Task::start` does it, without the sandbox.
fn run(case: Case) -> Ran {
    let at = world(WALL);
    let listener = UnixListener::bind(at.ground.0.join("sentry")).unwrap();
    let sentry = serve(listener, at.group.clone(), case.sentry);
    let (mut watch, _heard) = watchdog(&at.ground.0);
    let soon = Instant::now() + PATIENT;
    let question = Question::open(
        &at.ground.0.join("sentry"),
        SENTRY_ID,
        soon,
        &mut watch,
        || Ok(false),
    )
    .unwrap();
    let mut audit = at.audit();
    let timing = last_check(&at.order, &mut audit, &Boot, || Ok(())).unwrap();
    let answers = Some(question.watched().unwrap());
    let ender = Ender::start(&at.group, answers, timing.deadline, Boot).unwrap();
    let told = first_told(&at.group);
    let (ours, launcher) = UnixStream::pair().unwrap();
    let channel = Channel::new(ours).unwrap();
    // One that does not go is held until the case is over.
    let (gone, _held) = match case.launcher_goes {
        Some(after) => {
            let goes = thread::spawn(move || {
                sleep(after);
                drop(launcher);
            });
            (Some(goes), None)
        }
        None => (None, Some(launcher)),
    };
    if let Some(sync) = case.slow {
        at.plan.arm(sync, || sleep(SLOW));
    }
    let sandbox = Group::at(at.group.clone());
    let begun = Begun {
        timing,
        clock: &Boot,
        ender: &ender,
        sandbox: &sandbox,
        channel: &channel,
        done: true,
        trial: Trial::default(),
    };
    let outcome = see_to_the_end(begun, Some(question), &mut audit, &mut watch, |_| {
        Answer::Unknown("no old way here".to_owned())
    });
    assert!(case.slow.is_none() || at.plan.came(), "no sync was slow");
    // The thread lives on until the launch is over, also after an answer.
    let told = told.join().unwrap();
    drop(ender);
    let marks = no_marks();
    assert!(
        audit
            .end(outcome, true, PATIENT, &marks, &mut Vec::new())
            .unwrap()
    );
    sentry.join().unwrap();
    if let Some(gone) = gone {
        gone.join().unwrap();
    }
    let records = at.ground.stored();
    at.running.stop().unwrap();
    Ran {
        outcome,
        timing,
        told,
        records,
    }
}

impl Ran {
    /// The kill came at the deadline.
    fn told_at_the_deadline(&self) {
        let told = self.told.expect("never told to end");
        let deadline = self.timing.deadline;
        assert!(told >= deadline, "{:?} early", deadline - told);
        assert!(told < deadline + MARGIN, "{:?} late", told - deadline);
    }

    fn record(&self, event: &str) -> Option<&Value> {
        self.records.iter().find(|r| r["event_type"] == event)
    }

    /// How long the record of the end says that the task ran.
    fn elapsed(&self) -> Duration {
        let body = &self.record("execution.outcome").unwrap()["body"];
        Duration::from_micros(body["elapsed_us"]["value"].as_u64().unwrap())
    }

    /// The records say that it ran until it was told to end at its limit.
    fn says_the_time_limit(&self) {
        assert!(
            matches!(self.outcome, Outcome::TimeLimit { .. }),
            "{:?}",
            self.outcome
        );
        let body = &self.record("execution.outcome").unwrap()["body"];
        assert_eq!(body["cause"]["value"], "cancelled", "{body}");
        let reason = self.record("cancellation.request").expect("no reason");
        assert_eq!(reason["body"]["trigger"]["value"], "wall_time_limit");
        assert_eq!(body["cancellation_event_id"]["value"], reason["event_id"]);
        let ran = self.elapsed();
        assert!(ran > WALL - NEAR && ran < WALL + MARGIN, "{ran:?}");
        // The reason has the time of the kill, and not the time when it was written.
        let Outcome::TimeLimit { ended, .. } = self.outcome else {
            unreachable!();
        };
        let written = seconds_of_the_day(reason["event_time"].as_str().unwrap());
        let ended = ended.as_secs_f64() % 86_400.0;
        assert!((written - ended).abs() < 0.01, "{written} and {ended}");
    }

    fn says_exit_seven(&self, after: Duration) {
        assert!(
            matches!(self.outcome, Outcome::Exited { code: 7, .. }),
            "{:?}",
            self.outcome
        );
        assert!(self.record("cancellation.request").is_none());
        let ran = self.elapsed();
        assert!(ran >= after && ran < after + NEAR, "{ran:?}");
    }
}

/// `2026-12-26T01:02:03.5Z` as seconds since midnight.
fn seconds_of_the_day(time: &str) -> f64 {
    let clock = time.split_once('T').unwrap().1.strip_suffix('Z').unwrap();
    clock
        .split(':')
        .map(|part| part.parse::<f64>().unwrap())
        .fold(0.0, |all, part| all * 60.0 + part)
}

#[test]
fn a_slow_sync_at_the_start_does_not_move_the_end() {
    for slow in [START_RECORD, START_DELIVERED, REASON_RECORD] {
        let ran = run(Case {
            slow: Some(slow),
            ..PLAIN
        });
        ran.told_at_the_deadline();
        ran.says_the_time_limit();
    }
}

#[test]
fn a_task_that_ends_in_time_keeps_its_status_while_the_disk_is_busy() {
    let after = Duration::from_millis(300);
    let ran = run(Case {
        sentry: Sentry::Ends(after),
        slow: Some(START_RECORD),
        ..PLAIN
    });
    ran.says_exit_seven(after);
    // An answer does not stop the kill: the group is told to end all the same.
    ran.told_at_the_deadline();
}

#[test]
fn a_task_that_ends_just_before_the_deadline_keeps_its_status() {
    let after = WALL - Duration::from_millis(150);
    for slow in [None, Some(START_RECORD)] {
        let ran = run(Case {
            sentry: Sentry::Ends(after),
            slow,
            ..PLAIN
        });
        ran.says_exit_seven(after);
    }
}

#[test]
fn an_answer_after_the_kill_is_not_the_tasks_own() {
    let ran = run(Case {
        sentry: Sentry::AnswersAfterTheKill,
        slow: Some(START_RECORD),
        ..PLAIN
    });
    ran.told_at_the_deadline();
    ran.says_the_time_limit();
}

/// SEC-RES-002: the reason for a launcher that is gone is written first, and a disk
/// that hangs there does not hold the task past its limit.
#[test]
fn a_slow_record_of_a_gone_launcher_does_not_move_the_end() {
    let ran = run(Case {
        slow: Some(REASON_RECORD),
        launcher_goes: Some(Duration::from_millis(300)),
        ..PLAIN
    });
    ran.told_at_the_deadline();
    assert!(
        matches!(ran.outcome, Outcome::LauncherGone { .. }),
        "{:?}",
        ran.outcome
    );
    let reason = ran.record("cancellation.request").unwrap();
    assert_eq!(reason["body"]["trigger"]["value"], "launcher_gone");
    let ended = ran.elapsed();
    assert!(ended < WALL + MARGIN, "{ended:?}");
}

/// SEC-AUTH-004: the clock of the deadline goes on while the computer sleeps. Here it
/// is made up, and no test shows the real timer through a sleep. The kill does not end
/// this Sentry, so that the helper's own wait has to notice the time as well.
#[test]
fn a_clock_that_jumps_past_the_deadline_ends_the_task_at_once() {
    let at = world(Duration::from_secs(600));
    let listener = UnixListener::bind(at.ground.0.join("sentry")).unwrap();
    let sentry = serve(listener, at.group.clone(), Sentry::Stays);
    let (mut watch, _heard) = watchdog(&at.ground.0);
    let soon = Instant::now() + PATIENT;
    let question = Question::open(
        &at.ground.0.join("sentry"),
        SENTRY_ID,
        soon,
        &mut watch,
        || Ok(false),
    )
    .unwrap();
    let mut audit = at.audit();
    let clock = MadeUp::new();
    let timing = last_check(&at.order, &mut audit, &clock, || Ok(())).unwrap();
    let answers = Some(question.watched().unwrap());
    let ender = Ender::start(&at.group, answers, timing.deadline, clock.clone()).unwrap();
    let (ours, _launcher) = UnixStream::pair().unwrap();
    let channel = Channel::new(ours).unwrap();
    let slept = Duration::from_secs(3600);
    let jumps = {
        let clock = clock.clone();
        thread::spawn(move || {
            sleep(Duration::from_millis(300));
            clock.jump(slept);
        })
    };
    let sandbox = Group::at(at.group.clone());
    let begun = Begun {
        timing,
        clock: &clock,
        ender: &ender,
        sandbox: &sandbox,
        channel: &channel,
        done: true,
        trial: Trial::default(),
    };
    let since = Instant::now();
    let outcome = see_to_the_end(begun, Some(question), &mut audit, &mut watch, |_| {
        Answer::Unknown("no old way here".to_owned())
    });
    assert!(since.elapsed() < PATIENT / 2, "{:?}", since.elapsed());
    let Outcome::TimeLimit { started, ended, .. } = outcome else {
        panic!("{outcome:?}");
    };
    // The sleep counts.
    assert_eq!(ended - started, slept);
    jumps.join().unwrap();
    drop(ender);
    sentry.join().unwrap();
}

/// SEC-AUTH-004: and so does the last check, whose note of the start a sleep falls into.
#[test]
fn a_sleep_during_the_note_of_the_start_starts_nothing() {
    let at = world(Duration::from_secs(5));
    let mut audit = at.audit();
    let clock = MadeUp::new();
    let sleeps = clock.clone();
    at.plan.arm(1, move || sleeps.jump(Duration::from_secs(5)));
    let checked = last_check(&at.order, &mut audit, &clock, || Ok(()));
    assert!(at.plan.came());
    assert_eq!(checked.err(), Some(Reason::HostFailure));
}

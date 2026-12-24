//! SEC-AUD-003 and SEC-AUD-005: what the helper says about a launch, against a
//! real collector. Nothing here runs as root.
#![cfg(target_os = "linux")]

mod collector;
mod common;

use collector::{Ground, PATIENT, USER, made_up, now};
use common::order;
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use zcage_helper::audit::{Audit, SOCKET, only_roots};
use zcage_helper::delivery::{Collector, NotSaid};
use zcage_helper::launch_file::{Folder, Name, Taken};
use zcage_protocol::message::audit::{Answer, Outcome, encode_answer};
use zcage_protocol::message::{Launch, Reason};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/audit/accept");

struct Launching {
    ground: Ground,
    socket: PathBuf,
    order: Launch,
}

impl Launching {
    fn new() -> Launching {
        let ground = Ground::new();
        Launching {
            socket: ground.helper(),
            ground,
            order: order(),
        }
    }

    fn audit(&self, within: Duration) -> Audit<'_> {
        let collector = Collector {
            socket: &self.socket,
            within,
        };
        let file = self.ground.file();
        Audit::new(collector, file, &self.order, USER, "release-20261222.0").unwrap()
    }

    /// Whether the launch's file says only that the launch is over. Its name
    /// stays either way.
    fn cut_down(&self) -> bool {
        let folder = self.ground.0.join("launches");
        let launches = Folder::open(&folder).unwrap();
        let mut names = fs::read_dir(&folder).unwrap();
        let only = names.next().unwrap().unwrap().file_name();
        assert!(names.next().is_none());
        let name = Name::parse(only.to_str().unwrap()).unwrap();
        match launches.take(name) {
            Taken::Over => true,
            Taken::Open(_) => false,
            other => panic!("{other:?}"),
        }
    }

    fn kinds(&self) -> Vec<String> {
        let kind = |r: &Value| r["event_type"].as_str().unwrap().to_owned();
        self.ground.stored().iter().map(kind).collect()
    }
}

fn exited() -> Outcome {
    Outcome::Exited {
        started: now(),
        ended: now(),
        code: 7,
    }
}

#[test]
fn a_launch_that_ran_is_kept_and_its_file_cut_down() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    audit.intend().unwrap();
    let started = now();
    audit.starting(started).unwrap();
    audit.started(started, PATIENT).unwrap();
    audit.end(exited()).unwrap();
    audit.settle().unwrap();
    running.stop().unwrap();

    assert!(launch.cut_down());
    assert_eq!(
        launch.kinds(),
        [
            "producer.epoch_started",
            "launch.intent",
            "execution.started",
            "execution.outcome",
            "producer.epoch_closed",
        ]
    );
    let report = launch.ground.report();
    assert!(report.open_intents.is_empty(), "{report:?}");
    assert!(report.missing.is_empty(), "{report:?}");
}

/// The order gives the record what the fixture of the helper's intent has.
#[test]
fn the_intent_says_what_the_order_says() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    audit.intend().unwrap();
    running.stop().unwrap();

    let records = launch.ground.stored();
    let mut built = records[1].clone();
    let text = fs::read(Path::new(FIXTURES).join("helper-intent.json")).unwrap();
    let fixture: Value = serde_json::from_slice(&text).unwrap();
    // The fixture is from an x86_64 machine.
    let arch = &mut built["where"]["backend"]["value"]["guest_arch"];
    assert_eq!(*arch, json!(std::env::consts::ARCH));
    *arch = json!("x86_64");
    for member in ["body", "caused_by", "request_id", "who", "where", "why"] {
        assert_eq!(built[member], fixture[member], "{member}");
    }
    assert_eq!(built["producer"]["id"], fixture["producer"]["id"]);
    assert_ne!(built["event_id"], built["caused_by"]["value"]);
}

#[test]
fn without_a_collector_no_start_can_be_noted() {
    let launch = Launching::new();
    let mut audit = launch.audit(PATIENT);
    let said = audit.intend();
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    assert!(audit.starting(now()).is_err());
    // The end of the session waits in the file behind its start.
    let said = audit.end(Outcome::NotStarted);
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    assert_eq!(audit.file().state().to_do().send.len(), 2);
    audit.settle().unwrap();
    assert!(!launch.cut_down(), "it holds what did not arrive");
}

#[test]
fn a_launch_with_no_decision_kept_has_no_intent() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    let mut audit = launch.audit(PATIENT);
    let said = audit.intend();
    assert!(matches!(said, Err(NotSaid::Refused)), "{said:?}");
    assert!(audit.starting(now()).is_err());
    audit.end(Outcome::NotStarted).unwrap();
    audit.settle().unwrap();
    running.stop().unwrap();
    assert!(launch.cut_down());
    assert_eq!(
        launch.kinds(),
        ["producer.epoch_started", "producer.epoch_closed"]
    );
}

#[test]
fn a_time_limit_is_written_at_once_and_sent_with_the_outcome() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    audit.intend().unwrap();
    let started = now();
    audit.starting(started).unwrap();
    let cancellation = audit.time_limit().unwrap();
    // Ending the task does not wait for the collector.
    assert_eq!(audit.file().state().to_do().send.len(), 1);
    audit
        .end(Outcome::TimeLimit {
            started,
            ended: now(),
            cancellation: Some(cancellation),
        })
        .unwrap();
    running.stop().unwrap();
    let records = launch.ground.stored();
    assert_eq!(records[2]["event_type"], "cancellation.request");
    assert_eq!(records[3]["event_type"], "execution.outcome");
    assert_eq!(
        records[3]["body"]["cancellation_event_id"]["value"],
        records[2]["event_id"]
    );
}

#[test]
fn an_unresolved_launch_keeps_its_session_and_cannot_be_settled() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    audit.intend().unwrap();
    let started = now();
    audit.starting(started).unwrap();
    audit
        .end(Outcome::Unresolved {
            started,
            cancellation: None,
        })
        .unwrap();
    assert!(audit.settle().is_err());
    running.stop().unwrap();
    assert_eq!(launch.kinds().last().unwrap(), "execution.outcome");
}

#[test]
fn a_collector_lost_while_the_task_runs_leaves_the_outcome_in_the_file() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    audit.intend().unwrap();
    let started = now();
    audit.starting(started).unwrap();
    running.stop().unwrap();
    assert!(audit.started(started, PATIENT).is_err());
    let said = audit.end(exited());
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    // The start, the outcome and the end of the session.
    assert_eq!(audit.file().state().to_do().send.len(), 3);
    audit.settle().unwrap();
    assert!(!launch.cut_down());
}

/// The question for the task's end comes after this, and the Sentry waits for it
/// only so long.
#[test]
fn the_word_of_the_start_waits_no_longer_than_it_is_given() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    audit.intend().unwrap();
    let started = now();
    audit.starting(started).unwrap();
    running.stop().unwrap();
    // Somebody who takes the connection and never greets.
    fs::remove_file(&launch.socket).unwrap();
    let silent = UnixListener::bind(&launch.socket).unwrap();
    let since = Instant::now();
    let short = Duration::from_millis(300);
    assert!(audit.started(started, short).is_err());
    let waited = since.elapsed();
    assert!(waited >= short && waited < PATIENT / 2, "{waited:?}");
    drop(silent);
}

/// What the sandbox tests ask of the store after `fail.sink-lost`.
#[test]
fn a_collector_stopped_and_started_again_leaves_no_gap_and_one_open_intent() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    audit.intend().unwrap();
    audit.starting(now()).unwrap();
    running.stop().unwrap();
    assert!(audit.end(exited()).is_err());
    launch.ground.collector().stop().unwrap();

    let report = launch.ground.report();
    assert_eq!(report.open_intents.len(), 1, "{report:?}");
    assert!(report.conflicts.is_empty(), "{report:?}");
    assert!(report.missing.is_empty(), "{report:?}");
    assert!(report.misplaced.is_empty(), "{report:?}");
    assert!(report.missing_segments.is_empty(), "{report:?}");
    assert!(report.short_segments.is_empty(), "{report:?}");
    assert!(report.uncovered.is_empty(), "{report:?}");
}

/// The collector may well have kept the intent, and have said so too late. A
/// resend then gets through, in the same launch and whenever that is, and still
/// nothing may start.
#[test]
fn an_intent_that_arrives_on_a_resend_starts_nothing() {
    let launch = Launching::new();
    // Every answer comes but that to the intent, which is the second message.
    let answered = AtomicUsize::new(0);
    let messages = made_up(&launch.ground, move |stream| {
        if answered.fetch_add(1, Ordering::Relaxed) == 1 {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        stream.write_all(&encode_answer(Answer::Kept))
    });
    let mut audit = launch.audit(PATIENT);
    let said = audit.intend();
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    assert!(audit.starting(now()).is_err());

    audit.end(Outcome::NotStarted).unwrap();

    assert!(audit.file().state().to_do().send.is_empty());
    assert!(audit.starting(now()).is_err());
    assert!(audit.started(now(), PATIENT).is_err());
    let sent: Vec<_> = messages.try_iter().collect();
    // The session, the intent twice, byte for byte, then the outcome and the end.
    assert_eq!(sent.len(), 5);
    assert_eq!(sent[1], sent[2]);
}

#[test]
fn a_socket_that_is_not_there_or_that_others_can_replace_is_no_collector() {
    assert_eq!(only_roots(Path::new("/usr/bin")), Ok(()));
    let unavailable = Err(Reason::AuditUnavailable);
    // As after a boot on which the collector never ran.
    assert_eq!(
        only_roots(Path::new("/usr/no-such/helper.sock")),
        unavailable
    );
    // Anybody can make names in `/tmp`.
    assert_eq!(only_roots(Path::new("/tmp")), unavailable);
}

#[test]
fn the_socket_is_the_one_that_the_unit_makes() {
    let unit = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/units/zcage-audit-helper.socket"
    );
    let unit = fs::read_to_string(unit).unwrap();
    let listens = format!("ListenStream={SOCKET}");
    assert!(unit.lines().any(|line| line == listens), "{unit}");
}

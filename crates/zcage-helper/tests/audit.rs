//! SEC-AUD-003 and SEC-AUD-005: what the helper says about a launch, against a
//! real collector. Nothing here runs as root.
#![cfg(target_os = "linux")]

mod collector;
mod common;

use collector::{Ground, PATIENT, USER, made_up, made_up_of_all, no_marks, now};
use common::{label, order};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use zcage_audit_collector::evidence::{Bound, Evidence};
use zcage_helper::audit::{Audit, SOCKET, only_roots};
use zcage_helper::delivery::{Collector, NotSaid};
use zcage_helper::launch_file::{Disk, Folder, Look, Name, Taken};
use zcage_helper::launch_state::State;
use zcage_helper::stops::Stops;
use zcage_protocol::message::audit::{
    Answer, Event, Outcome, Said, Sent, Why, encode_answer, read_sent,
};
use zcage_protocol::message::{Launch, Reason};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/audit/accept");

/// What the one launch's file in `folder` says now.
fn look(folder: &Path) -> Look {
    let launches = Folder::open(folder).unwrap();
    let mut names = fs::read_dir(folder).unwrap();
    let only = names.next().unwrap().unwrap().file_name();
    assert!(names.next().is_none());
    let name = Name::parse(only.to_str().unwrap()).unwrap();
    launches.look(name, Instant::now() + PATIENT).unwrap()
}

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

    fn collector(&self) -> Collector<'_> {
        Collector {
            socket: &self.socket,
            within: PATIENT,
        }
    }

    /// As the helper does: the room, the start of the session, the intent.
    fn intend<D: Disk>(&self, audit: &mut Audit<'_, D>) -> Result<(), NotSaid> {
        audit.begin(self.collector().room(USER)?)?;
        audit.intend()
    }

    /// What the launch's file says now.
    fn look(&self) -> Look {
        look(&self.ground.0.join("launches"))
    }

    /// Whether the file says only that the launch is over. Its name stays either
    /// way.
    fn cut_down(&self) -> bool {
        matches!(self.look(), Look::Over(_))
    }

    /// All that the file holds of a launch that is not cut down.
    fn state(&self) -> Box<State> {
        match self.look() {
            Look::Open(state) => state,
            other => panic!("{other:?}"),
        }
    }

    fn kinds(&self) -> Vec<String> {
        let kind = |r: &Value| r["event_type"].as_str().unwrap().to_owned();
        self.ground.stored().iter().map(kind).collect()
    }
}

/// The end of a launch of which nothing is left on the machine. Whether the
/// collector has everything.
fn end(audit: Audit<'_>, outcome: Outcome) -> bool {
    let ended = audit.end(outcome, true, PATIENT, &no_marks(), &mut Vec::new());
    ended.unwrap()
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
    launch.intend(&mut audit).unwrap();
    let started = now();
    audit.starting(started).unwrap();
    audit.started(started, PATIENT).unwrap();
    assert!(end(audit, exited()));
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

/// An order for two inputs, whose grants come from two authorities.
fn two_inputs() -> Launch {
    let mut order = order();
    let mut second = order.granted[0].clone();
    second.event_id = 0x106;
    second.input = label("notes");
    (second.parent, second.grant_id, second.resource) = (0x303, 0x304, 0x402);
    second.rules = vec![label("rule-notes")];
    order.granted.push(second);
    order
}

/// SEC-AUD-002: the intent names a decision for each input, and the collector
/// takes it only if it has every one.
#[test]
fn an_intent_for_several_inputs_needs_every_decision() {
    for all in [false, true] {
        let mut launch = Launching::new();
        launch.order = two_inputs();
        let running = launch.ground.collector();
        launch.ground.decide();
        if all {
            let notes = [0x303, 0x304, 0x402];
            launch
                .ground
                .decide_as(3, 0x106, "notes", notes, "rule-notes");
        }
        let mut audit = launch.audit(PATIENT);
        let said = launch.intend(&mut audit);
        if !all {
            assert!(matches!(said, Err(NotSaid::Refused(_))), "{said:?}");
            assert!(audit.starting(now()).is_err());
            assert!(end(audit, Outcome::NotStarted(None)));
            running.stop().unwrap();
            continue;
        }
        said.unwrap();
        running.stop().unwrap();

        let intent = launch.ground.stored().remove(1);
        let named = &intent["body"]["authorization_event_ids"]["value"];
        let first = "00000000-0000-0000-0000-000000000101";
        let second = "00000000-0000-0000-0000-000000000106";
        assert_eq!(*named, json!([first, second]));
        assert_eq!(intent["caused_by"]["value"], first);
        let rules = &intent["why"]["policy_rules"]["value"];
        assert_eq!(*rules, json!(["rule-read", "rule-notes"]));
        // Two authorities are behind it, so it names none.
        let none = json!({ "status": "absent", "reason": "not_applicable" });
        assert_eq!(intent["who"]["parent"], none);
        assert_eq!(intent["why"]["delegation_chain"], none);
    }
}

/// SEC-AUD-002: an authority that is behind all of the inputs is named.
#[test]
fn the_intent_names_a_parent_that_all_inputs_share() {
    let mut launch = Launching::new();
    launch.order = two_inputs();
    launch.order.granted[1].parent = launch.order.granted[0].parent;
    let running = launch.ground.collector();
    launch.ground.decide();
    let notes = [0x301, 0x304, 0x402];
    launch
        .ground
        .decide_as(3, 0x106, "notes", notes, "rule-notes");
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    running.stop().unwrap();

    let intent = launch.ground.stored().remove(1);
    let parent = format!("{:0>32}", "301");
    assert_eq!(intent["who"]["parent"]["value"], parent, "{intent}");
}

/// The order gives the record what the fixture of the helper's intent has.
#[test]
fn the_intent_says_what_the_order_says() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    running.stop().unwrap();

    let records = launch.ground.stored();
    let mut built = records[1].clone();
    let text = fs::read(Path::new(FIXTURES).join("helper-intent.json")).unwrap();
    let fixture: Value = serde_json::from_slice(&text).unwrap();
    // The fixture is from an x86_64 machine.
    let arch = &mut built["where"]["backend"]["value"]["guest_arch"];
    assert_eq!(*arch, json!(std::env::consts::ARCH));
    *arch = json!("x86_64");
    // The collector names the evidence that it wrote. The fixture is of a launch
    // whose command was not captured.
    let command = &mut built["body"]["command"];
    assert_eq!(command["status"], "present", "{command}");
    *command = fixture["body"]["command"].clone();
    for member in ["body", "caused_by", "request_id", "who", "where", "why"] {
        assert_eq!(built[member], fixture[member], "{member}");
    }
    assert_eq!(built["producer"]["id"], fixture["producer"]["id"]);
    assert_ne!(built["event_id"], built["caused_by"]["value"]);
}

/// SEC-AUD-006: what runs gets the arguments of the order, and the collector
/// gets them only after the credential rules.
#[test]
fn an_argument_that_looks_like_a_credential_never_reaches_the_collector() {
    let mut launch = Launching::new();
    launch.order.command = common::command(&["/probe", "--token", "made-up-value", "kept"]);
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    running.stop().unwrap();

    let intent = launch.ground.stored()[1].clone();
    let command = &intent["body"]["command"]["value"];
    assert_eq!(command["omissions"], json!(["suspected_credential"]));
    // What the collector got is what it keeps as evidence.
    let number = |id: &Value| u128::from_str_radix(&id.as_str().unwrap().replace('-', ""), 16);
    let bound = Bound {
        store: number(&command["store"]).unwrap(),
        evidence: number(&command["object"]).unwrap(),
        intent: number(&intent["event_id"]).unwrap(),
        user: USER,
    };
    let folders = [launch.ground.0.join("ev"), launch.ground.0.join("keys")];
    let kept = Evidence::at(&folders[0], &folders[1], Path::new("none"))
        .read(&bound)
        .unwrap();
    assert!(!String::from_utf8_lossy(&kept).contains("made-up-value"));
    let kept: Value = serde_json::from_slice(&kept).unwrap();
    let vector = &kept["arguments"]["value"]["vector"];
    let withheld = json!({ "encoding": "withheld", "withheld_reason": "suspected_credential" });
    assert_eq!(vector[2], withheld);
    assert_eq!(vector[3], json!({ "encoding": "utf8", "data": "kept" }));
    assert!(!intent.to_string().contains("made-up-value"));
    // Nor is it in the helper's own file of the launch.
    for entry in fs::read_dir(launch.ground.0.join("launches")).unwrap() {
        let held = fs::read(entry.unwrap().path()).unwrap();
        assert!(!String::from_utf8_lossy(&held).contains("made-up-value"));
    }
}

#[test]
fn without_a_collector_no_start_can_be_noted() {
    let launch = Launching::new();
    let mut audit = launch.audit(PATIENT);
    let said = launch.intend(&mut audit);
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    assert!(audit.starting(now()).is_err());
    // Nothing was said, so nothing waits.
    assert!(end(audit, Outcome::NotStarted(None)));
    assert!(launch.cut_down());
}

#[test]
fn a_collector_lost_after_the_room_leaves_the_start_and_the_end_waiting() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    let mut audit = launch.audit(PATIENT);
    let room = launch.collector().room(USER).unwrap();
    running.stop().unwrap();
    let said = audit.begin(room);
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    // The end of the session waits in the file behind its start.
    assert!(!end(audit, Outcome::NotStarted(None)));
    let state = launch.state();
    let to_do = state.to_do();
    assert_eq!(to_do.send.len(), 2);
    // Settled all the same: what waits is all that is left.
    assert_eq!(to_do.slot, None);
    assert!(!launch.cut_down(), "it holds what did not arrive");
}

#[test]
fn a_launch_with_no_decision_kept_has_no_intent() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    let mut audit = launch.audit(PATIENT);
    let said = launch.intend(&mut audit);
    assert!(matches!(said, Err(NotSaid::Refused(_))), "{said:?}");
    assert!(audit.starting(now()).is_err());
    assert!(end(audit, Outcome::NotStarted(None)));
    running.stop().unwrap();
    assert!(launch.cut_down());
    assert_eq!(
        launch.kinds(),
        ["producer.epoch_started", "producer.epoch_closed"]
    );
}

#[test]
fn a_reason_to_end_it_is_written_at_once_and_sent_with_the_outcome() {
    for gone in [false, true] {
        reason_and_outcome(gone);
    }
}

fn reason_and_outcome(gone: bool) {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    let started = now();
    audit.starting(started).unwrap();
    let cancellation = match gone {
        true => audit.launcher_gone(),
        false => audit.time_limit(now()),
    };
    let cancellation = Some(cancellation.unwrap());
    // Ending the task does not wait for the collector.
    assert_eq!(audit.file().state().to_do().send.len(), 1);
    let ended = now();
    let (outcome, trigger, detail) = match gone {
        true => (
            Outcome::LauncherGone {
                started,
                ended,
                cancellation,
            },
            "launcher_gone",
            "launcher_gone",
        ),
        false => (
            Outcome::TimeLimit {
                started,
                ended,
                cancellation,
            },
            "wall_time_limit",
            "wall_ms",
        ),
    };
    assert!(end(audit, outcome));
    running.stop().unwrap();
    let records = launch.ground.stored();
    assert_eq!(records[2]["event_type"], "cancellation.request");
    assert_eq!(records[2]["body"]["trigger"]["value"], trigger);
    assert_eq!(records[3]["event_type"], "execution.outcome");
    assert_eq!(records[3]["body"]["cause"]["value"], "cancelled");
    assert_eq!(records[3]["body"]["detail"]["value"], detail);
    assert_eq!(
        records[3]["body"]["cancellation_event_id"]["value"],
        records[2]["event_id"]
    );
}

#[test]
fn an_unresolved_launch_keeps_its_session_and_is_not_settled() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    let started = now();
    audit.starting(started).unwrap();
    let unresolved = Outcome::Unresolved {
        started,
        cancellation: None,
    };
    // Even if it were said to be gone: its true outcome may still follow.
    assert!(end(audit, unresolved));
    assert!(launch.state().to_do().slot.is_some());
    running.stop().unwrap();
    assert_eq!(launch.kinds().last().unwrap(), "execution.outcome");
}

/// SEC-RES-002: a task that exited and left something on the machine, such as a
/// mount or a group. It is for a later `settle`, which needs the file.
#[test]
fn a_launch_of_which_something_is_left_is_not_settled() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    let started = now();
    audit.starting(started).unwrap();
    audit.started(started, PATIENT).unwrap();
    assert!(
        audit
            .end(exited(), false, PATIENT, &no_marks(), &mut Vec::new())
            .unwrap()
    );
    running.stop().unwrap();

    assert!(!launch.cut_down());
    assert!(launch.state().to_do().slot.is_some());
    assert_eq!(launch.kinds().last().unwrap(), "producer.epoch_closed");
}

/// SEC-RES-002: the helper keeps the lock of a launch's file until the launcher has
/// its answer, also of one that is not settled, so that no other launch takes it.
#[test]
fn a_kept_lock_outlives_the_end_of_a_launch() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    let started = now();
    audit.starting(started).unwrap();
    audit.started(started, PATIENT).unwrap();
    let lock = audit.file().keep_lock().unwrap();
    assert!(
        audit
            .end(exited(), false, PATIENT, &no_marks(), &mut Vec::new())
            .unwrap()
    );
    running.stop().unwrap();

    let folder = Folder::open(&launch.ground.0.join("launches")).unwrap();
    let name = Name {
        user: USER,
        request_id: launch.order.request_id,
    };
    assert!(matches!(folder.take(name), Taken::Running));
    drop(lock);
    assert!(matches!(folder.take(name), Taken::Open(_)));

    // The usual end: settled and cut down, and still not for others while the lock is kept.
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    let started = now();
    audit.starting(started).unwrap();
    audit.started(started, PATIENT).unwrap();
    let lock = audit.file().keep_lock().unwrap();
    assert!(end(audit, exited()));
    running.stop().unwrap();
    assert!(launch.cut_down());

    let folder = Folder::open(&launch.ground.0.join("launches")).unwrap();
    let name = Name {
        user: USER,
        request_id: launch.order.request_id,
    };
    assert!(matches!(folder.take(name), Taken::Running));
    drop(lock);
    assert!(matches!(folder.take(name), Taken::Over));
}

/// Only with `test-only`, as `task` is.
#[cfg(feature = "test-only")]
mod at_the_last_check {
    use super::*;
    use std::fs::File;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::thread;
    use zcage_helper::ender::{Alarm, Boot};
    use zcage_helper::launch_file::{LaunchFile, Place};
    use zcage_helper::launch_state::Missing;
    use zcage_helper::task::last_check;

    /// A launch's file whose every sync waits as long as `slow` says, in
    /// milliseconds. It notes that the file was cut down.
    struct Slow {
        file: File,
        slow: Arc<AtomicU64>,
        cut: Arc<AtomicBool>,
    }

    impl Disk for Slow {
        fn put(&self, bytes: &[u8], at: u64) -> io::Result<()> {
            self.file.put(bytes, at)
        }

        fn cut(&self, length: u64) -> io::Result<()> {
            self.cut.store(true, Ordering::SeqCst);
            self.file.cut(length)
        }

        fn sync(&self) -> io::Result<()> {
            thread::sleep(Duration::from_millis(self.slow.load(Ordering::SeqCst)));
            Disk::sync(&self.file)
        }
    }

    /// SEC-AUTH-004: the task's time is counted from before the last check of its
    /// grant, so a disk that is slow at the note of the start takes from it. If that
    /// takes all of it, nothing is started.
    #[test]
    fn a_slow_note_of_the_start_uses_up_the_tasks_own_time() {
        for (wall_ms, sync_ms) in [(20_000, 300), (100, 300)] {
            let mut launch = Launching::new();
            let now_ms = u64::try_from(now().as_millis()).unwrap();
            let granted = &mut launch.order.granted[0];
            granted.decided_at_ms = now_ms;
            granted.requested_expires_at_ms = now_ms + 60_000;
            granted.expires_at_ms = now_ms + 60_000;
            launch.order.limits.wall_ms = wall_ms;
            let running = launch.ground.collector();
            launch.ground.decide();

            let (slow, cut) = (
                Arc::new(AtomicU64::new(0)),
                Arc::new(AtomicBool::new(false)),
            );
            let disk = Slow {
                file: File::create(launch.ground.0.join("slow")).unwrap(),
                slow: slow.clone(),
                cut: cut.clone(),
            };
            let state = launch.ground.file().state().clone();
            let place = Place {
                at: 0,
                sum: [0; 32],
            };
            let collector = Collector {
                socket: &launch.socket,
                within: PATIENT,
            };
            let file = LaunchFile::new(disk, state, place);
            let mut audit =
                Audit::new(collector, file, &launch.order, USER, "release-20261222.0").unwrap();
            launch.intend(&mut audit).unwrap();
            slow.store(sync_ms, Ordering::SeqCst);
            let before = Boot.now();
            let checked = last_check(&launch.order, &mut audit, &Boot, || Ok(()));
            let after = Boot.now();
            slow.store(0, Ordering::SeqCst);
            let wall = Duration::from_millis(wall_ms.into());
            if sync_ms < u64::from(wall_ms) {
                let timing = checked.ok().unwrap();
                let note = Duration::from_millis(sync_ms);
                assert!(timing.deadline >= before + wall);
                assert!(timing.deadline <= after + wall - note);
                assert!(timing.begin <= after - note);
                audit.started(timing.started, PATIENT).unwrap();
                // As `start` counts the end: not before the real one, so not
                // before the record of the start either, and not much after it.
                let real = now();
                let ended = timing.by_the_day(Boot.now());
                assert!(ended >= real, "{:?} early", real - ended);
                assert!(ended < real + note / 2, "{:?} late", ended - real);
                running.stop().unwrap();
                continue;
            }
            assert_eq!(checked.err(), Some(Reason::HostFailure));
            // As `serve` ends it.
            let outcome = Outcome::NotStarted(Some(Reason::HostFailure));
            // A file is also cut before its first entry.
            cut.store(false, Ordering::SeqCst);
            assert!(
                audit
                    .end(outcome, true, PATIENT, &no_marks(), &mut Vec::new())
                    .unwrap()
            );
            running.stop().unwrap();

            // Settled, or the file would not be cut down.
            assert!(cut.load(Ordering::SeqCst));
            let records = launch.ground.stored();
            let outcome = records
                .iter()
                .find(|r| r["event_type"] == "execution.outcome");
            let body = &outcome.unwrap()["body"];
            assert_eq!(body["result"]["value"], "not_started", "{body}");
            assert!(launch.ground.report().open_intents.is_empty());
        }
    }

    /// SEC-RES-002: a launcher that is gone by the last check stops the start, and
    /// it is asked after the order's own check.
    #[test]
    fn a_launcher_that_is_gone_at_the_last_check_starts_nothing() {
        let mut launch = Launching::new();
        let now_ms = u64::try_from(now().as_millis()).unwrap();
        let granted = &mut launch.order.granted[0];
        granted.decided_at_ms = now_ms;
        granted.requested_expires_at_ms = now_ms + 60_000;
        granted.expires_at_ms = now_ms + 60_000;
        let running = launch.ground.collector();
        launch.ground.decide();
        let mut audit = launch.audit(PATIENT);
        launch.intend(&mut audit).unwrap();
        let gone = || Err(Reason::LauncherGone);
        let checked = last_check(&launch.order, &mut audit, &Boot, gone);
        assert_eq!(checked.err(), Some(Reason::LauncherGone));
        let to_do = audit.file().state().to_do().outcome;
        assert!(matches!(to_do, Some(Missing::NotStarted)), "{to_do:?}");
        running.stop().unwrap();
    }

    /// SEC-AUTH-004: a grant that has expired since the order was taken stops the
    /// start.
    #[test]
    fn a_grant_that_has_expired_by_the_last_check_starts_nothing() {
        let mut launch = Launching::new();
        let now_ms = u64::try_from(now().as_millis()).unwrap();
        let granted = &mut launch.order.granted[0];
        granted.decided_at_ms = now_ms - 2000;
        granted.requested_expires_at_ms = now_ms - 1;
        granted.expires_at_ms = now_ms - 1;
        let running = launch.ground.collector();
        launch.ground.decide();
        let mut audit = launch.audit(PATIENT);
        launch.intend(&mut audit).unwrap();
        let checked = last_check(&launch.order, &mut audit, &Boot, || Ok(()));
        assert_eq!(checked.err(), Some(Reason::Expired));
        // Nothing notes a start, so nothing is started.
        let to_do = audit.file().state().to_do().outcome;
        assert!(matches!(to_do, Some(Missing::NotStarted)), "{to_do:?}");
        running.stop().unwrap();
    }
}

/// The order of [`settle`](zcage_helper::settle): a collector that does not answer
/// then holds up nothing, and a helper that dies while sending leaves only that.
#[test]
fn the_launch_is_noted_as_settled_before_its_last_words_are_sent() {
    let launch = Launching::new();
    let folder = launch.ground.0.join("launches");
    let (seen, settled) = mpsc::channel();
    let _messages = made_up(&launch.ground, move |stream| {
        let Look::Open(state) = look(&folder) else {
            panic!("cut down early");
        };
        seen.send(state.to_do().slot.is_none()).unwrap();
        stream.write_all(&encode_answer(Answer::Kept))
    });
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    audit.starting(now()).unwrap();

    assert!(end(audit, exited()));

    // The session and the intent, and then the outcome and the end of the session.
    let settled: Vec<bool> = settled.try_iter().collect();
    assert_eq!(settled, [false, false, true, true]);
}

/// SEC-PLAT-007: the mark of a stop goes when the launch is settled, also while the
/// records still wait for the collector. A launch of which something is left keeps it.
#[test]
fn the_end_of_a_launch_that_is_settled_takes_its_mark_away() {
    for gone in [true, false] {
        let launch = Launching::new();
        let running = launch.ground.collector();
        launch.ground.decide();
        let mut audit = launch.audit(PATIENT);
        launch.intend(&mut audit).unwrap();
        audit.starting(now()).unwrap();
        running.stop().unwrap();
        let folder = launch.ground.0.join("stop");
        fs::create_dir(&folder).unwrap();
        let stops = Stops::open(&folder).unwrap();
        let name = Name {
            user: USER,
            request_id: launch.order.request_id,
        };
        let other = Name {
            user: USER,
            request_id: name.request_id + 1,
        };
        stops.ask(name).unwrap();
        stops.ask(other).unwrap();
        let mut log = Vec::new();
        assert!(
            !audit
                .end(exited(), gone, PATIENT, &stops, &mut log)
                .unwrap()
        );
        assert_eq!(stops.asked(name).unwrap(), !gone, "{gone}: {log:?}");
        assert!(stops.asked(other).unwrap());
    }
}

#[test]
fn a_collector_lost_while_the_task_runs_leaves_the_outcome_in_the_file() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    let started = now();
    audit.starting(started).unwrap();
    running.stop().unwrap();
    assert!(audit.started(started, PATIENT).is_err());
    let mut log = Vec::new();
    assert!(
        !audit
            .end(exited(), true, PATIENT, &no_marks(), &mut log)
            .unwrap()
    );
    assert!(log[0].contains("records wait"), "{log:?}");
    // The start, the outcome and the end of the session.
    assert_eq!(launch.state().to_do().send.len(), 3);
    assert!(!launch.cut_down());
}

/// Nobody waits for the last words of a launch whose launcher is gone, and they aren't lost.
#[test]
fn a_collector_that_only_listens_holds_the_end_no_longer_than_it_is_given() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    // Long, so that the shorter time is seen to count.
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
    audit.starting(now()).unwrap();
    audit.launcher_gone().unwrap();
    running.stop().unwrap();
    fs::remove_file(&launch.socket).unwrap();
    let _silent = UnixListener::bind(&launch.socket).unwrap();
    let short = Duration::from_millis(300);
    let since = Instant::now();
    assert!(
        !audit
            .end(exited(), true, short, &no_marks(), &mut Vec::new())
            .unwrap()
    );
    let waited = since.elapsed();
    assert!(waited >= short && waited < PATIENT / 2, "{waited:?}");
    // The reason, the outcome and the end of the session. Nothing holds the users.
    let state = launch.state();
    assert_eq!(state.to_do().send.len(), 3);
    assert!(state.to_do().slot.is_none());
}

/// The helper looks at nothing else while this waits.
#[test]
fn the_word_of_the_start_waits_no_longer_than_it_is_given() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    launch.intend(&mut audit).unwrap();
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
    launch.intend(&mut audit).unwrap();
    audit.starting(now()).unwrap();
    running.stop().unwrap();
    assert!(!end(audit, exited()));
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
    let said = launch.intend(&mut audit);
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    assert!(audit.starting(now()).is_err());
    assert!(audit.started(now(), PATIENT).is_err());

    // The only resend is the end, which takes the launch's words with it.
    assert!(end(audit, Outcome::NotStarted(None)));

    assert!(launch.cut_down());
    let sent: Vec<_> = messages.try_iter().collect();
    // The session, the intent twice, byte for byte, then the outcome and the end.
    assert_eq!(sent.len(), 5);
    assert_eq!(sent[1], sent[2]);
}

#[test]
fn an_intent_that_is_refused_when_it_is_sent_again_leaves_a_closed_session() {
    let launch = Launching::new();
    // The session is kept, the first answer to the intent is lost, and the second
    // is that there is no decision for it.
    let answered = AtomicUsize::new(0);
    let messages = made_up(&launch.ground, move |stream| {
        let answer = match answered.fetch_add(1, Ordering::Relaxed) {
            1 => return Err(io::ErrorKind::ConnectionReset.into()),
            2 => Answer::Refused(Why::NotDecided),
            _ => Answer::Kept,
        };
        stream.write_all(&encode_answer(answer))
    });
    let mut audit = launch.audit(PATIENT);
    assert!(launch.intend(&mut audit).is_err());

    assert!(end(audit, Outcome::NotStarted(None)));

    assert!(launch.cut_down());
    // The session, the intent twice, and the end of the session, which takes the
    // number that the intent leaves.
    assert_eq!(messages.try_iter().count(), 4);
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

/// SEC-RES-004: the start of a session goes out on the connection that holds the
/// launch's room. A collector that restarted has forgotten the room, so it is
/// asked for the same session again, and a no then ends the launch.
#[test]
fn a_room_forgotten_is_asked_for_again_before_the_start_is_sent_again() {
    for (second, given) in [
        (Answer::Granted, true),
        (Answer::Refused(Why::OverLimit(70)), false),
    ] {
        let launch = Launching::new();
        let messages = made_up_of_all(&launch.ground, move |connection, sent| {
            match (connection, sent) {
                // It hangs up on the first start, as one that stops does.
                (0, Sent::Record(_)) => None,
                (1, Sent::Room { .. }) => Some(second),
                (_, Sent::Room { .. }) => Some(Answer::Granted),
                _ => Some(Answer::Kept),
            }
        });
        let mut audit = launch.audit(PATIENT);
        let room = launch.collector().room(USER).unwrap();
        let said = audit.begin(room);
        let sent: Vec<_> = messages.try_iter().collect();
        let on: Vec<usize> = sent.iter().map(|(n, _)| *n).collect();
        if given {
            said.unwrap();
            assert_eq!(on, [0, 0, 1, 1]);
            assert_eq!(sent[1].1, sent[3].1);
            assert_eq!(audit.file().state().to_do().send.len(), 0);
        } else {
            let why = said.unwrap_err();
            assert_eq!(why.reason(), Reason::OverLimit, "{why:?}");
            assert_eq!(on, [0, 0, 1]);
        }
        // The same session both times, for the same user.
        assert_eq!(sent[0].1, sent[2].1);
    }
}

/// A start that did not arrive is sent with room for its launch. Without room it
/// is sent all the same: it may have arrived.
#[test]
fn a_start_that_waits_is_sent_with_room_and_without_if_none_is_given() {
    for (room, on) in [
        (Answer::Granted, vec![2, 2, 3]),
        (Answer::Refused(Why::StorePartFull), vec![2, 3, 4]),
    ] {
        let launch = Launching::new();
        let lost = Arc::new(AtomicBool::new(true));
        let away = lost.clone();
        let messages = made_up_of_all(&launch.ground, move |connection, sent| {
            let away = away.load(Ordering::SeqCst);
            match sent {
                // The launch's own room.
                Sent::Room { .. } if connection == 0 => Some(Answer::Granted),
                _ if away => None,
                Sent::Room { .. } => Some(room),
                _ => Some(Answer::Kept),
            }
        });
        let mut audit = launch.audit(PATIENT);
        let held = launch.collector().room(USER).unwrap();
        assert!(audit.begin(held).is_err());
        assert_eq!(messages.try_iter().count(), 3);
        lost.store(false, Ordering::SeqCst);
        assert!(end(audit, Outcome::NotStarted(None)));
        // The room, then the start and the end of the session.
        let sent: Vec<usize> = messages.try_iter().map(|(n, _)| n).collect();
        assert_eq!(sent, on);
    }
}

/// SEC-RES-004: a workload's start that is refused over the audit quota of one
/// launch is given up. What follows takes its number, and the outcome says why
/// the launch ended. It holds up nothing, also if the refusal comes late.
#[test]
fn a_start_over_the_audit_quota_is_given_up_and_the_outcome_says_why() {
    for late in [false, true] {
        let launch = Launching::new();
        let tried = AtomicBool::new(false);
        let messages = made_up_of_all(&launch.ground, move |_, sent| {
            let starts = |said: &Said| matches!(said.event, Event::WorkloadStarted { .. });
            match sent {
                // Late: the first try gets no answer.
                Sent::Record(said) if starts(said) => {
                    let lost = late && !tried.swap(true, Ordering::SeqCst);
                    (!lost).then_some(Answer::Refused(Why::AuditQuota))
                }
                Sent::Record(_) => Some(Answer::Kept),
                _ => Some(Answer::Granted),
            }
        });
        let mut audit = launch.audit(PATIENT);
        launch.intend(&mut audit).unwrap();
        let started = now();
        audit.starting(started).unwrap();
        let said = audit.started(started, PATIENT);
        let outcome = if late {
            assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
            audit.time_limit(now()).unwrap();
            exited()
        } else {
            assert!(matches!(said, Err(NotSaid::OverQuota)), "{said:?}");
            Outcome::AuditQuota {
                started,
                ended: now(),
            }
        };
        assert!(end(audit, outcome), "late: {late}");
        assert!(launch.cut_down());

        let records: Vec<Said> = messages
            .try_iter()
            .filter_map(|(_, m)| match read_sent(&mut &m[..]).unwrap() {
                Sent::Record(said) => Some(*said),
                _ => None,
            })
            .collect();
        // Nothing is left out after the two that were kept first.
        let numbers: Vec<u64> = records.iter().map(|said| said.sequence).collect();
        let wanted = match late {
            false => vec![1, 2, 3, 3, 4],
            true => vec![1, 2, 3, 3, 3, 4, 5],
        };
        assert_eq!(numbers, wanted, "late: {late}");
        let said_why = records.iter().any(|said| {
            matches!(
                said.event,
                Event::Outcome {
                    outcome: Outcome::AuditQuota { .. },
                    ..
                }
            )
        });
        assert_eq!(said_why, !late);
    }
}

/// SEC-RES-004: a launch that is refused room has nothing made of it, so the
/// same order works once there is room. This holds the collector's side. That
/// the helper asks before it makes anything is in `task.rs`, which needs root.
#[test]
fn a_refused_room_is_given_once_there_is_room_again() {
    let launch = Launching::new();
    let running = launch.ground.limited(Arc::new(AtomicU64::new(1000)));
    launch.ground.decide();
    let collector = launch.collector();
    // Launches that are open hold all the room there is.
    let mut held = Vec::new();
    let refused = loop {
        match collector.room(USER) {
            Ok(room) => held.push(room),
            Err(why) => break why.reason(),
        }
        assert!(held.len() < 100, "there is no limit");
    };
    assert_eq!(refused, Reason::Busy);
    drop(held);
    // The collector gives a room back when it has seen its connection end.
    let since = Instant::now();
    let room = loop {
        match collector.room(USER) {
            Ok(room) => break room,
            Err(why) => assert!(since.elapsed() < PATIENT, "{why:?}"),
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut audit = launch.audit(PATIENT);
    audit.begin(room).unwrap();
    audit.intend().unwrap();
    assert!(end(audit, Outcome::NotStarted(None)));
    running.stop().unwrap();
}

/// A restart of the collector between the start of the session and the intent
/// forgets the room and the decisions. The intent is refused, nothing starts,
/// and the session ends.
#[test]
fn a_collector_started_again_before_the_intent_starts_nothing() {
    let launch = Launching::new();
    let running = launch.ground.collector();
    launch.ground.decide();
    let mut audit = launch.audit(PATIENT);
    audit.begin(launch.collector().room(USER).unwrap()).unwrap();
    running.stop().unwrap();
    let again = launch.ground.collector();
    let said = audit.intend();
    assert!(matches!(said, Err(NotSaid::Refused(_))), "{said:?}");
    assert!(audit.starting(now()).is_err());
    assert!(end(audit, Outcome::NotStarted(None)));
    assert!(launch.cut_down());
    again.stop().unwrap();
    assert_eq!(
        launch.kinds(),
        ["producer.epoch_started", "producer.epoch_closed"]
    );
}

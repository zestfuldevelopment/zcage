//! SEC-PLAT-007, SEC-AUTH-002: what a user learns about launches, and how they stop one.
//! The files are real. The users are made up, and no launch runs.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use zcage_helper::answers::{Answered, Desk, READS_MAX};
use zcage_helper::caller::Caller;
use zcage_helper::launch_file::{Folder, LaunchFile, Name, NotBegun, Taken};
use zcage_helper::launch_state::{Entry, Kind, Message, Opened, UnitGroup};
use zcage_helper::stops::Stops;
use zcage_protocol::message::audit::{self, Event, Launched, Outcome, Said};
use zcage_protocol::message::own::{
    Answer, Fate, LIST_MAX, Listed, Question, Stage, encode_answer,
};
use zcage_protocol::message::{Ending, Label, Left, Reason};
use zcage_protocol::time::ANSWER;

const ANN: u32 = 1000;
const BOB: u32 = 1001;
const STARTED: Duration = Duration::from_millis(5_006);

struct World {
    at: PathBuf,
    launches: Folder,
    stops: Stops,
}

impl World {
    fn new(name: &str) -> World {
        let at = std::env::temp_dir().join(format!("zcage-own-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&at);
        fs::create_dir_all(at.join("launches")).unwrap();
        fs::create_dir(at.join("stop")).unwrap();
        World {
            launches: Folder::open(&at.join("launches")).unwrap(),
            stops: Stops::open(&at.join("stop")).unwrap(),
            at,
        }
    }

    fn ask(&self, user: u32, question: Question) -> Answered {
        self.ask_until(user, question, Instant::now() + ANSWER)
    }

    fn ask_until(&self, user: u32, question: Question, until: Instant) -> Answered {
        let desk = Desk {
            launches: &self.launches,
            stops: &self.stops,
        };
        desk.answer(Caller { user, group: user }, question, until)
    }

    fn told(&self, user: u32, question: Question) -> Answer {
        self.ask(user, question).answer
    }

    /// A stop of ANN's, with something else happening between its mark and its reading.
    fn stop_while(&self, request_id: u128, marked: impl FnOnce()) -> Answer {
        let desk = Desk {
            launches: &self.launches,
            stops: &self.stops,
        };
        let caller = Caller {
            user: ANN,
            group: ANN,
        };
        let until = Instant::now() + ANSWER;
        desk.stop_watched(caller, request_id, until, marked).answer
    }

    fn begin(&self, user: u32, request_id: u128) -> LaunchFile {
        self.launches.begin(opened(user, request_id)).unwrap()
    }

    /// A launch that has come as far as `upto` entries of [`life`].
    fn launch(&self, user: u32, request_id: u128, upto: usize) -> LaunchFile {
        let mut file = self.begin(user, request_id);
        for entry in &life(EXITED)[..upto] {
            file.add(entry).unwrap();
        }
        file
    }

    fn path(&self, user: u32, request_id: u128) -> PathBuf {
        self.at.join("launches").join(name(user, request_id).text())
    }

    fn marks(&self) -> Vec<String> {
        let all = fs::read_dir(self.at.join("stop")).unwrap();
        let mut all: Vec<String> = all
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        all.sort();
        all
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.at);
    }
}

/// Making a launch waits for the disk most of the time.
fn side_by_side(count: u128, each: impl Fn(u128) + Sync) {
    let each = &each;
    thread::scope(|scope| {
        for first in 0..8 {
            scope.spawn(move || (first..count).step_by(8).for_each(each));
        }
    });
}

fn name(user: u32, request_id: u128) -> Name {
    Name { user, request_id }
}

fn opened(user: u32, request_id: u128) -> Opened {
    Opened {
        user,
        request_id,
        session: Label::new("a-session").unwrap(),
        slot: 0,
        group: UnitGroup {
            unit: format!("zcage-helper@7-1234-{user}.service"),
            boot_id: 1,
            inode: 2,
        },
    }
}

const EXITED: Outcome = Outcome::Exited {
    started: STARTED,
    ended: Duration::from_secs(9),
    code: 3,
};

fn says(sequence: u64, kind: Kind, bytes: Vec<u8>) -> Entry {
    Entry::Message(Message {
        kind,
        sequence,
        event_id: sequence.into(),
        bytes,
    })
}

fn outcome(sequence: u64, outcome: Outcome) -> Entry {
    let said = Said {
        event_id: sequence.into(),
        epoch: 1,
        sequence,
        at: Duration::from_secs(10),
        event: Event::Outcome {
            launch: Launched {
                request_id: 7,
                caller: ANN,
                parent: Some(1),
                workload: 2,
                sandbox: 3,
                gvisor: Label::new("release-1").unwrap(),
                policy_revision: [0; 32],
                rules: Vec::new(),
            },
            intent: 2,
            outcome,
        },
    };
    says(sequence, Kind::Outcome, audit::encode(&said).unwrap())
}

const PREPARING: usize = 4;
const RUNNING: usize = 5;
const ENDING: usize = 6;
const SETTLED: usize = 8;

/// From the first message to the last delivery.
fn life(end: Outcome) -> Vec<Entry> {
    // Long, so that a file is read in several parts.
    let long = || vec![7; 60_000];
    vec![
        says(1, Kind::SessionStarted, Vec::new()),
        Entry::Delivered(1),
        says(2, Kind::Intent, long()),
        Entry::Delivered(2),
        Entry::Starting(STARTED),
        outcome(3, end),
        says(4, Kind::SessionClosed, long()),
        Entry::Settled,
        Entry::Delivered(3),
        Entry::Delivered(4),
    ]
}

fn listed(request_id: u128, stage: Stage, started: Option<Duration>) -> Listed {
    Listed {
        request_id,
        stage,
        started_ms: started.map(|at| at.as_millis() as u64),
    }
}

#[test]
fn a_list_has_ones_own_launches_that_are_not_over() {
    let w = World::new("list");
    let _running = w.launch(ANN, 5, RUNNING);
    let _preparing = w.launch(ANN, 2, PREPARING);
    let _ending = w.launch(ANN, 4, ENDING);
    // Settled, and its last records still wait.
    let _settled = w.launch(ANN, 1, SETTLED);
    w.launch(ANN, 3, 10).cut_down().unwrap();
    let _bobs = w.launch(BOB, 6, RUNNING);
    let _bobs_with_the_same_id = w.launch(BOB, 5, PREPARING);

    let list = |launches| Answer::Listed {
        launches,
        whole: true,
    };
    let anns = vec![
        listed(4, Stage::Ending, Some(STARTED)),
        listed(5, Stage::Running, Some(STARTED)),
        listed(2, Stage::Preparing, None),
    ];
    let told = w.ask(ANN, Question::List);
    assert_eq!((told.answer, told.log), (list(anns), Vec::new()));
    let bobs = vec![
        listed(6, Stage::Running, Some(STARTED)),
        listed(5, Stage::Preparing, None),
    ];
    assert_eq!(w.told(BOB, Question::List), list(bobs));
    assert_eq!(w.told(1002, Question::List), list(Vec::new()));
}

#[test]
fn ended_says_how_and_what_waits_also_after_the_file_was_cut_down() {
    let w = World::new("ended");
    for (id, end, ending) in [
        (1, EXITED, Ending::Exited(3)),
        (
            2,
            Outcome::Signalled {
                started: STARTED,
                ended: STARTED,
                signal: 9,
                core_dumped: false,
            },
            Ending::Signalled(9),
        ),
        (
            3,
            Outcome::TimeLimit {
                started: STARTED,
                ended: STARTED,
                cancellation: None,
            },
            Ending::TimeLimit,
        ),
        (
            8,
            Outcome::LauncherGone {
                started: STARTED,
                ended: STARTED,
                cancellation: None,
            },
            Ending::LauncherGone,
        ),
        (
            4,
            Outcome::Unknown {
                started: STARTED,
                ended: STARTED,
            },
            Ending::Unknown,
        ),
    ] {
        let mut file = w.begin(ANN, id);
        let entries = life(end);
        let mut told = Vec::new();
        for entry in &entries {
            file.add(entry).unwrap();
            told.push(w.told(ANN, Question::Ended(id)));
        }
        let over = |left| Answer::Over(Fate::Ran(ending), left);
        let mut wanted = vec![Answer::There(Stage::Preparing); PREPARING];
        wanted.push(Answer::There(Stage::Running));
        wanted.extend([Answer::There(Stage::Ending), Answer::There(Stage::Ending)]);
        // The last records wait, one after the other.
        wanted.extend([
            over(Left::RECORDS),
            over(Left::RECORDS),
            over(Left::NOTHING),
        ]);
        assert_eq!(told, wanted);
        file.cut_down().unwrap();
        assert_eq!(w.told(ANN, Question::Ended(id)), over(Left::NOTHING));
    }

    // A launch that never started, one whose intent was refused, and one with an outcome
    // that cannot be read.
    let mut file = w.begin(ANN, 5);
    file.add(&Entry::Settled).unwrap();
    let never = Answer::Over(Fate::NotStarted, Left::NOTHING);
    assert_eq!(w.told(ANN, Question::Ended(5)), never);
    file.cut_down().unwrap();
    assert_eq!(w.told(ANN, Question::Ended(5)), never);
    let mut file = w.launch(ANN, 6, 3);
    file.add(&Entry::Refused(2)).unwrap();
    let ending = Answer::There(Stage::Ending);
    assert_eq!(w.told(ANN, Question::Ended(6)), ending);
    file.add(&Entry::Settled).unwrap();
    // The end of its session is not written yet.
    let waits = Answer::Over(Fate::NotStarted, Left::RECORDS);
    assert_eq!(w.told(ANN, Question::Ended(6)), waits);
    let mut file = w.launch(ANN, 7, RUNNING);
    file.add(&says(3, Kind::Outcome, b"nonsense".to_vec()))
        .unwrap();
    file.add(&Entry::Settled).unwrap();
    let unknown = Answer::Over(Fate::Ran(Ending::Unknown), Left::RECORDS);
    assert_eq!(w.told(ANN, Question::Ended(7)), unknown);
}

#[test]
fn a_launch_that_was_told_to_end_is_ending_and_one_that_stays_is_unresolved() {
    let w = World::new("stages");
    for (id, upto, kind, wanted) in [
        (1, RUNNING, Kind::TimeLimit, Stage::Ending),
        (2, RUNNING, Kind::Stop, Stage::Ending),
        (3, PREPARING, Kind::LauncherGone, Stage::Ending),
        (4, RUNNING, Kind::WorkloadStarted, Stage::Running),
        (5, RUNNING, Kind::Unresolved, Stage::Unresolved),
        (6, 2, Kind::SessionClosed, Stage::Ending),
        (7, RUNNING, Kind::LauncherGone, Stage::Ending),
    ] {
        let mut file = w.launch(ANN, id, upto);
        let next = file.state().next_sequence();
        file.add(&says(next, kind, Vec::new())).unwrap();
        // Its helper may be dead by now. That alone does not make it over.
        drop(file);
        assert_eq!(w.told(ANN, Question::Ended(id)), Answer::There(wanted));
    }
}

/// Compared as the bytes that the caller gets.
#[test]
fn a_foreign_and_a_missing_launch_look_the_same() {
    let w = World::new("same");
    let _running = w.launch(ANN, 1, RUNNING);
    w.launch(ANN, 2, 10).cut_down().unwrap();
    // A damaged one of another user is no more to see than a good one.
    drop(w.launch(ANN, 3, RUNNING));
    fs::write(w.path(ANN, 3), "").unwrap();
    for make in [Question::Stop, Question::Ended] {
        for id in [1, 2, 3, 99] {
            let told = w.ask(BOB, make(id));
            let bytes = encode_answer(&told.answer).unwrap();
            assert_eq!(bytes, encode_answer(&Answer::Unknown).unwrap(), "{id}");
            // Even the helper itself has not looked at them.
            let log = format!("{}: no such file", name(BOB, id).text());
            assert_eq!(told.log, [log]);
        }
    }
    assert!(w.marks().is_empty());
    let whole = Answer::There(Stage::Running);
    assert_eq!(w.told(ANN, Question::Ended(1)), whole);
}

/// It may still run, so nobody may say that there is nothing to stop.
#[test]
fn a_damaged_launch_of_ones_own_is_no_answer() {
    let w = World::new("damaged");
    // In the header, in an entry, all of it, in how it ended, and another launch's file.
    for id in 10..13 {
        drop(w.launch(BOB, id, RUNNING));
    }
    let change = |id, at: usize| {
        let mut bytes = fs::read(w.path(BOB, id)).unwrap();
        bytes[at] ^= 1;
        fs::write(w.path(BOB, id), bytes).unwrap();
    };
    change(10, 0);
    change(11, 200);
    fs::write(w.path(BOB, 12), "").unwrap();
    w.launch(BOB, 13, 10).cut_down().unwrap();
    change(13, 17);
    w.launch(BOB, 14, 10).cut_down().unwrap();
    fs::copy(w.path(BOB, 14), w.path(BOB, 15)).unwrap();
    for id in [10, 11, 12, 13, 15] {
        for question in [Question::Stop(id), Question::Ended(id)] {
            let told = w.ask(BOB, question);
            assert_eq!(told.answer, Answer::NotAnswered, "{id}");
            let start = format!("{}: damaged at ", name(BOB, id).text());
            assert!(told.log[0].starts_with(&start), "{:?}", told.log);
        }
    }

    // Any byte of a launch that is over, and any part of its file.
    let path = w.path(BOB, 14);
    let good = fs::read(&path).unwrap();
    let is_damaged = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        w.told(BOB, Question::Ended(14)) == Answer::NotAnswered
    };
    for at in 0..good.len() {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        assert!(is_damaged(&bytes), "byte {at}");
        assert!(is_damaged(&good[..at]), "cut at {at}");
    }
    assert!(!is_damaged(&good));
    // Each may still run, so its mark stays. The one of which only the end was asked has
    // none.
    let stopped = [10, 11, 12, 13, 15].map(|id| name(BOB, id).text());
    assert_eq!(w.marks(), stopped);
    // No later launch meets such a mark, because the ID stays used.
    for id in [10, 11, 12, 13, 15] {
        let again = w.launches.begin(opened(BOB, id));
        assert!(matches!(again, Err(NotBegun::Used)), "{id}");
    }

    // The list is not whole.
    let told = w.ask(BOB, Question::List);
    let nothing = Answer::Listed {
        launches: Vec::new(),
        whole: false,
    };
    assert_eq!(told.answer, nothing);
    assert_eq!(told.log.len(), 3, "{:?}", told.log);

    // A launch that runs, cut to exactly the length of one that is over. A list leaves it
    // out, but everything that names it finds the damage.
    drop(w.launch(BOB, 20, RUNNING));
    let cut = fs::read(w.path(BOB, 20)).unwrap()[..50].to_vec();
    fs::write(w.path(BOB, 20), cut).unwrap();
    for question in [Question::Stop(20), Question::Ended(20)] {
        assert_eq!(w.told(BOB, question), Answer::NotAnswered);
    }
    let work = w.launches.choose().unwrap().work;
    assert!(work.contains(&name(BOB, 20)));
    assert!(matches!(w.launches.take(name(BOB, 20)), Taken::Fault(_)));
}

#[test]
fn another_version_or_an_unreadable_file_is_no_answer() {
    let w = World::new("version");
    drop(w.launch(ANN, 1, RUNNING));
    let _good = w.launch(ANN, 2, RUNNING);
    let mut bytes = fs::read(w.path(ANN, 1)).unwrap();
    bytes[8..16].copy_from_slice(&[0, 0, 0, 9, 255, 255, 255, 246]);
    fs::write(w.path(ANN, 1), &bytes).unwrap();
    fs::create_dir(w.path(ANN, 3)).unwrap();
    for id in [1, 3] {
        for question in [Question::Ended(id), Question::Stop(id)] {
            assert_eq!(w.told(ANN, question), Answer::NotAnswered);
        }
    }
    assert_eq!(w.marks(), [1, 3].map(|id| name(ANN, id).text()));
    let told = w.ask(ANN, Question::List);
    let one = Answer::Listed {
        launches: vec![listed(2, Stage::Running, Some(STARTED))],
        whole: false,
    };
    assert_eq!(told.answer, one);
    assert!(told.log.iter().any(|log| log.ends_with("of version 9")));
    // No file was changed, and nobody else is told.
    assert_eq!(fs::read(w.path(ANN, 1)).unwrap(), bytes);
    let empty = Answer::Listed {
        launches: Vec::new(),
        whole: true,
    };
    assert_eq!(w.told(BOB, Question::List), empty);
}

#[test]
fn a_stop_is_only_accepted_and_reaches_only_ones_own_launch() {
    let w = World::new("stop");
    let mut anns = w.launch(ANN, 1, RUNNING);
    let _bobs = w.launch(BOB, 1, RUNNING);
    let _other = w.launch(ANN, 2, RUNNING);
    let asked = |user, id| w.stops.asked(name(user, id)).unwrap();
    // Twice is the same as once.
    for _ in 0..2 {
        assert_eq!(w.told(ANN, Question::Stop(1)), Answer::Accepted);
        assert_eq!(w.marks(), [name(ANN, 1).text()]);
    }
    assert!(asked(ANN, 1) && !asked(BOB, 1) && !asked(ANN, 2));
    // It has not ended, and nobody says so.
    let running = Answer::There(Stage::Running);
    assert_eq!(w.told(ANN, Question::Ended(1)), running);

    // The helper has seen it. Now it is ending, and a further stop changes nothing: its
    // mark stays until the launch is settled, like the first one.
    anns.add(&says(3, Kind::Stop, Vec::new())).unwrap();
    assert_eq!(w.told(ANN, Question::Stop(1)), Answer::Accepted);
    assert_eq!(w.marks(), [name(ANN, 1).text()]);
    assert_eq!(
        w.told(ANN, Question::Ended(1)),
        Answer::There(Stage::Ending)
    );
    w.stops.clear(name(ANN, 1)).unwrap();

    // After the end, it says how it ended.
    w.launch(ANN, 3, 10).cut_down().unwrap();
    let _waits = w.launch(ANN, 4, SETTLED);
    for (id, left) in [(3, Left::NOTHING), (4, Left::RECORDS)] {
        let over = Answer::Over(Fate::Ran(Ending::Exited(3)), left);
        assert_eq!(w.told(ANN, Question::Stop(id)), over);
    }
    assert!(w.marks().is_empty());
}

#[test]
fn a_stop_before_the_start_keeps_the_workload_from_starting() {
    let w = World::new("before");
    let mine = name(ANN, 1);
    let mut file = w.launch(ANN, 1, PREPARING);
    assert!(!w.stops.asked(mine).unwrap());
    assert_eq!(w.told(BOB, Question::Stop(1)), Answer::Unknown);
    assert!(!w.stops.asked(mine).unwrap());
    assert_eq!(w.told(ANN, Question::Stop(1)), Answer::Accepted);
    assert!(w.stops.asked(mine).unwrap());
    assert!(!w.stops.asked(name(BOB, 1)).unwrap());
    // Right at the start: the look was before the stop, and the entry comes after it. The
    // next look finds it.
    w.stops.clear(mine).unwrap();
    assert!(!w.stops.asked(mine).unwrap());
    assert_eq!(w.told(ANN, Question::Stop(1)), Answer::Accepted);
    file.add(&Entry::Starting(STARTED)).unwrap();
    assert!(w.stops.asked(mine).unwrap());
}

#[test]
fn a_mark_that_cannot_be_read_or_made_is_no_no() {
    let w = World::new("marks");
    let _file = w.launch(ANN, 1, PREPARING);
    let place = w.at.join("stop").join(name(ANN, 1).text());
    for kind in ["link", "folder"] {
        match kind {
            "link" => symlink("/nonexistent", &place).unwrap(),
            _ => fs::create_dir(&place).unwrap(),
        }
        assert!(w.stops.asked(name(ANN, 1)).is_err(), "{kind}");
        let told = w.ask(ANN, Question::Stop(1));
        assert_eq!(told.answer, Answer::NotAnswered, "{kind}");
        assert_eq!(told.log.len(), 1);
        fs::remove_file(&place)
            .or_else(|_| fs::remove_dir(&place))
            .unwrap();
    }
    if !rustix::process::geteuid().is_root() {
        let closed = |mode| {
            let mode = fs::Permissions::from_mode(mode);
            fs::set_permissions(w.at.join("stop"), mode).unwrap();
        };
        closed(0o500);
        assert_eq!(w.told(ANN, Question::Stop(1)), Answer::NotAnswered);
        closed(0o700);
    }
}

#[test]
fn a_request_id_is_used_once_for_each_user_also_after_a_restart() {
    let w = World::new("used");
    w.launch(ANN, 1, 10).cut_down().unwrap();
    let before = fs::read(w.path(ANN, 1)).unwrap();
    let running = w.launch(ANN, 2, RUNNING);
    // After a restart: another boot, another unit, and the folder opened again.
    let again = Folder::open(&w.at.join("launches")).unwrap();
    for id in [1, 2] {
        let mut later = opened(ANN, id);
        later.group.boot_id = 77;
        let refused = again.begin(later).unwrap_err();
        assert!(matches!(refused, NotBegun::Used));
        assert_eq!(refused.reason(), Reason::RequestIdUsed);
    }
    assert_eq!(Reason::RequestIdUsed.name(), "request_id_used");
    assert_eq!(fs::read(w.path(ANN, 1)).unwrap(), before);
    assert!(matches!(w.launches.take(name(ANN, 2)), Taken::Running));
    drop(running);
    // Another user learns nothing of it.
    assert!(again.begin(opened(BOB, 1)).is_ok());
    // A failure of the disk is not a used ID.
    fs::remove_dir_all(w.at.join("launches")).unwrap();
    let failed = again.begin(opened(ANN, 3)).unwrap_err();
    assert_eq!(failed.reason(), Reason::HostFailure);
}

/// Somebody asks all the time while launches go through their whole life.
#[test]
fn a_launch_that_ends_meanwhile_is_never_unknown_and_never_goes_back() {
    let w = World::new("meanwhile");
    let step = |answer: &Answer| match answer {
        Answer::There(Stage::Preparing) => 0,
        Answer::There(Stage::Running) => 1,
        Answer::There(Stage::Ending) => 2,
        Answer::Over(Fate::Ran(Ending::Exited(3)), Left::RECORDS) => 3,
        Answer::Over(Fate::Ran(Ending::Exited(3)), _) => 4,
        other => panic!("{other:?}"),
    };
    let entries = life(EXITED);
    side_by_side(40, |id| {
        let mut file = w.begin(ANN, id);
        let over = AtomicBool::new(false);
        thread::scope(|scope| {
            let (asked, first) = mpsc::channel();
            let (w, step, over) = (&w, &step, &over);
            let asks = scope.spawn(move || {
                let mut last = 0;
                let mut seen = 0;
                loop {
                    let was_over = over.load(Ordering::SeqCst);
                    let told = w.ask(ANN, Question::Ended(id));
                    let now = step(&told.answer);
                    assert!(now >= last, "from {last} to {now}");
                    last = now;
                    seen += 1;
                    if seen == 1 {
                        asked.send(()).unwrap();
                    }
                    if was_over {
                        return (last, seen);
                    }
                }
            });
            // The launch goes on once there is an answer from before its end.
            // If the asking thread fails first, this does not wait for it.
            let _ = first.recv();
            for entry in &entries {
                file.add(entry).unwrap();
            }
            file.cut_down().unwrap();
            over.store(true, Ordering::SeqCst);
            let (last, seen) = asks.join().unwrap();
            assert_eq!(last, 4);
            assert!(seen > 1);
        });
    });
}

/// Whoever settled it has cleared the mark, or will not look again. So the stop that
/// comes then takes its own mark away.
#[test]
fn a_stop_that_comes_too_late_takes_its_mark_away() {
    let w = World::new("late");
    let mut file = w.launch(ANN, 1, SETTLED);
    let over = |left| Answer::Over(Fate::Ran(Ending::Exited(3)), left);
    assert_eq!(w.told(ANN, Question::Stop(1)), over(Left::RECORDS));
    assert!(w.marks().is_empty());
    for entry in &life(EXITED)[SETTLED..] {
        file.add(entry).unwrap();
    }
    file.cut_down().unwrap();
    assert_eq!(w.told(ANN, Question::Stop(1)), over(Left::NOTHING));
    assert!(w.marks().is_empty());
}

/// A helper that dies at the wrong moment can leave a mark after its launch is over. It
/// counts for its own name and no other, and a further stop takes it away.
#[test]
fn a_mark_that_was_left_behind_touches_only_its_own_name() {
    let w = World::new("stray");
    w.launch(ANN, 5, 10).cut_down().unwrap();
    w.stops.ask(name(ANN, 5)).unwrap();
    let _next = w.launch(ANN, 6, PREPARING);
    assert!(!w.stops.asked(name(ANN, 6)).unwrap());
    assert!(!w.stops.asked(name(BOB, 5)).unwrap());
    let over = Answer::Over(Fate::Ran(Ending::Exited(3)), Left::NOTHING);
    assert_eq!(w.told(ANN, Question::Stop(5)), over);
    assert!(w.marks().is_empty());
}

/// Without a launch there is nothing to stop. **No mark is made,** not even for a moment,
/// so none can be left behind and nobody can fill the folder with made-up IDs.
#[test]
fn a_stop_of_an_id_without_a_launch_makes_no_mark() {
    let w = World::new("none");
    let mut marked = false;
    assert_eq!(w.stop_while(7, || marked = true), Answer::Unknown);
    assert!(!marked);
    assert!(w.marks().is_empty());
    let _file = w.launch(ANN, 7, PREPARING);
    assert_eq!(w.stop_while(7, || marked = true), Answer::Accepted);
    assert!(marked);
}

/// Whether there is a launch cannot be seen. It may be there, so the mark is made.
#[test]
fn a_stop_that_cannot_look_leaves_its_mark() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let w = World::new("blind");
    let _file = w.launch(ANN, 1, RUNNING);
    let launches = w.path(ANN, 1).parent().unwrap().to_owned();
    let mode = |mode| fs::set_permissions(&launches, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o600);
    let told = w.told(ANN, Question::Stop(1));
    mode(0o700);
    assert_eq!(told, Answer::NotAnswered);
    assert_eq!(w.marks(), [name(ANN, 1).text()]);
}

/// Several stop one ID again and again while its launch begins. **From the moment one of
/// them is told `accepted` until the launch is settled, every look finds the mark.**
#[test]
fn an_accepted_stop_keeps_its_mark_until_the_launch_is_settled() {
    let w = World::new("beside");
    for id in 0..200u128 {
        let accepted = AtomicBool::new(false);
        let (too_early, done) = (AtomicU32::new(0), AtomicU32::new(0));
        let mut file = thread::scope(|scope| {
            // They only report, and give up in time, so that a failure does not hang.
            let stops: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        let patient = Instant::now() + ANSWER;
                        let first = w.told(ANN, Question::Stop(id));
                        too_early.fetch_add(1, Ordering::SeqCst);
                        let mut told = first.clone();
                        while told == Answer::Unknown && Instant::now() < patient {
                            told = w.told(ANN, Question::Stop(id));
                        }
                        accepted.fetch_or(told == Answer::Accepted, Ordering::SeqCst);
                        done.fetch_add(1, Ordering::SeqCst);
                        (first, told)
                    })
                })
                .collect();
            while too_early.load(Ordering::SeqCst) < 4 {
                thread::yield_now();
            }
            // Now they all go on asking.
            let file = w.begin(ANN, id);
            loop {
                let (owed, last) = (
                    accepted.load(Ordering::SeqCst),
                    done.load(Ordering::SeqCst) == 4,
                );
                let there = w.stops.asked(name(ANN, id)).unwrap();
                assert!(there || !owed, "{id}: accepted, and no mark");
                if last {
                    break;
                }
            }
            for stop in stops {
                let (first, then) = stop.join().unwrap();
                let wanted = (Answer::Unknown, Answer::Accepted);
                assert_eq!((first, then), wanted, "{id}");
            }
            file
        });
        file.add(&Entry::Settled).unwrap();
        w.stops.clear(name(ANN, id)).unwrap();
    }
    assert!(w.marks().is_empty());
}

/// A mark is made while others take it away, as stops of a launch that is over do to each
/// other. It is made all the same, and none of them is left without an answer.
#[test]
fn a_mark_that_is_taken_away_while_it_is_made_is_made_again() {
    let w = World::new("again");
    let mine = name(ANN, 1);
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                w.stops.clear(mine).unwrap();
            }
        });
        let failed = (0..100_000).find_map(|_| w.stops.ask(mine).err());
        done.store(true, Ordering::Relaxed);
        assert!(failed.is_none(), "{failed:?}");
    });
}

/// The helper settles while a stop comes in. However the two meet, no mark stays.
#[test]
fn no_mark_outlives_its_launch() {
    let w = World::new("meet");
    let entries = life(EXITED);
    let accepted = AtomicU32::new(0);
    let _other = w.launch(ANN, 9_999, SETTLED - 1);
    let start = Instant::now();
    w.told(ANN, Question::Stop(9_999));
    let takes = start.elapsed();
    w.stops.clear(name(ANN, 9_999)).unwrap();
    side_by_side(200, |id| {
        let mut file = w.launch(ANN, id, SETTLED - 1);
        let both = Barrier::new(2);
        thread::scope(|scope| {
            let stop = scope.spawn(|| {
                both.wait();
                w.told(ANN, Question::Stop(id))
            });
            both.wait();
            // From right away to a little after the stop is done.
            let until = Instant::now() + takes * id as u32 / 150;
            while Instant::now() < until {}
            file.add(&entries[SETTLED - 1]).unwrap();
            w.stops.clear(name(ANN, id)).unwrap();
            let told = stop.join().unwrap();
            accepted.fetch_add(u32::from(told == Answer::Accepted), Ordering::SeqCst);
        });
        assert!(!w.stops.asked(name(ANN, id)).unwrap(), "{id}");
    });
    assert!(w.marks().is_empty());
    assert!(accepted.into_inner() > 0);
}

/// A lock that is held for a look would make a `settle` give up.
#[test]
fn asking_takes_no_lock_and_needs_none() {
    let w = World::new("lock");
    drop(w.launch(ANN, 1, RUNNING));
    let done = AtomicBool::new(false);
    let rounds = AtomicU32::new(0);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::SeqCst) {
                for question in [Question::List, Question::Ended(1), Question::Stop(1)] {
                    w.told(ANN, question);
                }
                rounds.fetch_add(1, Ordering::SeqCst);
            }
        });
        // Not before somebody asks, and not without questions in between.
        while rounds.load(Ordering::SeqCst) == 0 {
            thread::yield_now();
        }
        let mut taken = 0;
        while taken < 500 || rounds.load(Ordering::SeqCst) < 50 {
            taken += 1;
            let taken = w.launches.take(name(ANN, 1));
            if !matches!(taken, Taken::Open(_)) {
                done.store(true, Ordering::SeqCst);
                panic!("{taken:?}");
            }
        }
        done.store(true, Ordering::SeqCst);
    });
    let _held = match w.launches.take(name(ANN, 1)) {
        Taken::Open(file) => file,
        other => panic!("{other:?}"),
    };
    let running = Answer::There(Stage::Running);
    assert_eq!(w.told(ANN, Question::Ended(1)), running);
}

#[test]
fn a_list_that_reaches_a_limit_says_so() {
    let w = World::new("limits");
    assert_eq!((LIST_MAX, READS_MAX), (64, 256));
    let list = || match w.told(ANN, Question::List) {
        Answer::Listed { launches, whole } => (launches.len(), whole),
        other => panic!("{other:?}"),
    };
    side_by_side(LIST_MAX as u128, |id| drop(w.begin(ANN, id)));
    assert_eq!(list(), (LIST_MAX, true));
    drop(w.begin(ANN, 9_999));
    assert_eq!(list(), (LIST_MAX, false));

    // Files of launches that are over cost no reading, however many there are.
    let over = World::new("limits-over");
    side_by_side(READS_MAX as u128 + 10, |id| {
        let mut file = over.begin(ANN, id);
        file.add(&Entry::Settled).unwrap();
        file.cut_down().unwrap();
    });
    let _one = over.launch(ANN, 9_999, RUNNING);
    let told = Answer::Listed {
        launches: vec![listed(9_999, Stage::Running, Some(STARTED))],
        whole: true,
    };
    assert_eq!(over.told(ANN, Question::List), told);

    // Those that still wait for the collector do.
    let waits = World::new("limits-waits");
    let settled = |id| {
        let mut file = waits.begin(ANN, id);
        file.add(&says(1, Kind::SessionStarted, Vec::new()))
            .unwrap();
        file.add(&Entry::Settled).unwrap();
    };
    side_by_side(READS_MAX as u128, settled);
    let none = |whole| Answer::Listed {
        launches: Vec::new(),
        whole,
    };
    assert_eq!(waits.told(ANN, Question::List), none(true));
    settled(READS_MAX as u128);
    assert_eq!(waits.told(ANN, Question::List), none(false));

    // The time is over.
    let past = Instant::now();
    let told = w.ask_until(ANN, Question::List, past);
    assert_eq!(told.answer, none(false));
}

/// The launch is settled after the mark and before the reading, and `settle` takes the
/// mark away. The stop reads that it is over, and leaves nothing.
#[test]
fn a_launch_that_is_settled_during_a_stop_keeps_no_mark() {
    let w = World::new("meet-settle");
    let mut file = w.launch(ANN, 1, RUNNING);
    let told = w.stop_while(1, || {
        for entry in &life(EXITED)[RUNNING..SETTLED] {
            file.add(entry).unwrap();
        }
        w.stops.clear(name(ANN, 1)).unwrap();
    });
    let over = Answer::Over(Fate::Ran(Ending::Exited(3)), Left::RECORDS);
    assert_eq!(told, over);
    assert!(w.marks().is_empty(), "{:?}", w.marks());
}

/// SEC-RES-002, SEC-PLAT-007: `ended` says that its user stopped it, or that it never ran.
#[test]
fn ended_says_that_a_launch_was_stopped() {
    let w = World::new("stopped");
    let ran = Outcome::Stopped {
        started: STARTED,
        ended: STARTED,
        cancellation: Some(9),
    };
    let never = Outcome::StoppedBeforeStart {
        cancellation: Some(9),
    };
    for (id, end, fate) in [
        (1, ran, Fate::Ran(Ending::Stopped)),
        (2, never, Fate::NotStarted),
    ] {
        let mut file = w.begin(ANN, id);
        for entry in life(end) {
            file.add(&entry).unwrap();
        }
        let answer = Answer::Over(fate, Left::NOTHING);
        assert_eq!(w.told(ANN, Question::Ended(id)), answer, "{id}");
    }
}

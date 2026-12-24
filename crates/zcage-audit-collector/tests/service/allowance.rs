//! SEC-RES-004: what each member may still have recorded. The clock of the
//! allowances is handed in, so nothing here waits for time to pass.

use super::*;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use zcage_audit_collector::service::start_limited;
use zcage_audit_collector::usage::{Allowances, init};
use zcage_protocol::message::audit::{encode_answer, encode_read};

/// A part of 800 KiB for each member, so an allowance of 100 KiB for launches
/// and 12.5 KiB for questions.
fn store_of(members: u32) -> u64 {
    (64 << 20) + u64::from(members) * (800 << 10)
}

/// A session is charged with 8 KiB, and each record with 4 KiB. So 100 KiB hold
/// one session and this many decisions.
const DECISIONS: usize = 23;
/// And 12.5 KiB hold this many refused questions.
const QUESTIONS: usize = 3;
/// How long it takes until there is room for a launch again: 44 of 100 KiB, of
/// a day.
const LAUNCH_AGAIN: u32 = 38_016;
const DAY: u64 = 86_400;

/// How one collector of a test is started.
struct Start {
    members: u32,
    boot: u128,
    clock: Arc<AtomicU64>,
    every: Duration,
}

impl Start {
    fn new(members: u32) -> Start {
        Start {
            members,
            boot: 1,
            clock: Arc::new(AtomicU64::new(1000)),
            // The file is written at the stop only.
            every: Duration::from_secs(3600),
        }
    }

    fn pass(&self, seconds: u64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    fn on(&self, folder: &Folder) -> Collector {
        let (sockets, helper, launcher) = sockets(folder);
        let user = Arc::new(AtomicU32::new(ROOT));
        let next = user.clone();
        let user_of: UserOf = Box::new(move |_| Ok(next.load(Ordering::SeqCst)));
        let clock = self.clock.clone();
        let allowances = Allowances {
            folder: usage(folder),
            audit_bytes: store_of(self.members),
            members: self.members,
            boot: self.boot,
            clock: Box::new(move || Duration::from_secs(clock.load(Ordering::SeqCst))),
            every: self.every,
        };
        let running = start_limited(
            &folder.store(),
            folder.evidence(),
            sockets,
            Label::new("host-fixture").unwrap(),
            user_of,
            roomy(),
            Some(allowances),
        )
        .unwrap();
        Collector {
            running,
            helper,
            launcher,
            user,
        }
    }
}

fn usage(folder: &Folder) -> PathBuf {
    folder.0.join("usage")
}

/// A new folder whose file of usage says that nothing is used.
fn installed() -> Folder {
    let folder = Folder::new();
    fs::create_dir(usage(&folder)).unwrap();
    init(&usage(&folder)).unwrap();
    folder
}

fn over(answer: Answer) -> u32 {
    match answer {
        Answer::Refused(Why::OverLimit(seconds)) => seconds,
        other => panic!("not over the limit: {other:?}"),
    }
}

/// A new session of `user` that records decisions until one is refused. How many
/// were kept, and what the one after them got.
fn flood(collector: &Collector, user: u32, run: u64) -> (usize, Answer) {
    let mut launcher = Producer::new(collector, user, run);
    let started = launcher.send(1, Event::SessionStarted);
    if started != KEPT {
        return (0, started);
    }
    for sequence in 2..100 {
        let answer = launcher.send(sequence, decided());
        if answer != KEPT {
            // A refused one ends its connection.
            assert!(closed(&mut launcher.stream));
            return (usize::try_from(sequence).unwrap() - 2, answer);
        }
    }
    panic!("no limit");
}

/// `user`'s launch is refused at its first record.
fn used_up(collector: &Collector, user: u32, run: u64) {
    let refused = Answer::Refused(Why::OverLimit(LAUNCH_AGAIN));
    assert_eq!(flood(collector, user, run), (0, refused), "{user}");
}

/// A session of `user` with so many decisions.
fn send(collector: &Collector, user: u32, run: u64, decisions: u64) {
    let mut launcher = Producer::start(collector, user, run);
    for sequence in 0..decisions {
        launcher.keep(2 + sequence, decided());
    }
}

fn of_type(folder: &Folder, kind: &str) -> Vec<Value> {
    let mut records = folder.records();
    records.retain(|r| r["event_type"] == kind);
    records
}

fn until(what: impl Fn() -> bool) {
    let started = Instant::now();
    while !what() {
        assert!(started.elapsed() < Duration::from_secs(30));
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_allowance_ends_a_flood_and_another_members_launch_gets_all_its_records() {
    let folder = installed();
    let start = Start {
        every: Duration::from_millis(20),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    let (kept, refused) = flood(&collector, USER, 1);
    assert_eq!((kept, over(refused)), (DECISIONS, LAUNCH_AGAIN));
    // Its next launch is refused at its first record.
    used_up(&collector, USER, 2);
    for _ in 0..QUESTIONS {
        assert_eq!(collector.result(USER, UNUSED), Err(Why::NoResult));
    }
    let asked = collector.result(USER, UNUSED);
    assert!(matches!(asked, Err(Why::OverLimit(_))), "{asked:?}");
    // `check` needs no record, and what is stored is acknowledged again.
    collector.checked(USER);
    let mut again = Producer::new(&collector, USER, 1);
    again.keep(1, Event::SessionStarted);
    again.keep(2, decided());

    assert_eq!(flood(&collector, OTHER, 3).0, DECISIONS);
    assert_eq!(
        of_type(&folder, "authorization.decision").len(),
        2 * DECISIONS
    );
    assert_eq!(of_type(&folder, "audit.read").len(), QUESTIONS);
    // A day later, what was refused becomes one record for each member.
    assert!(of_type(&folder, "requests.counted").is_empty());
    start.pass(DAY);
    until(|| of_type(&folder, "requests.counted").len() == 2);
    thread::sleep(Duration::from_millis(100));
    collector.stop();
    let counted = of_type(&folder, "requests.counted");
    let counts: Vec<_> = counted
        .iter()
        .map(|r| {
            let body = &r["body"];
            let counts = &body["counts"]["value"];
            (
                body["requester"]["value"]["id"].as_str().unwrap(),
                [&counts["launches"], &counts["results"], &counts["reads"]]
                    .map(|n| n.as_u64().unwrap()),
            )
        })
        .collect();
    assert_eq!(counts, [("uid-1001", [2, 1, 0]), ("uid-1002", [1, 0, 0])]);
    assert!(folder.report().conflicts.is_empty());
}

#[test]
fn allowances_are_equal_and_seven_empty_ones_do_not_stop_the_eighth() {
    let folder = installed();
    let collector = Start::new(8).on(&folder);
    for (run, user) in (1..).zip(USER..USER + 8) {
        assert_eq!(flood(&collector, user, run).0, DECISIONS, "{user}");
    }
    collector.stop();
}

#[test]
fn over_the_limit_anothers_id_and_an_unused_one_get_the_same_bytes() {
    let folder = installed();
    let collector = Start::new(2).on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let mut helper = Producer::start(&collector, ROOT, 2);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    for user in [USER, OTHER] {
        for _ in 0..QUESTIONS {
            assert_eq!(collector.result(user, UNUSED), Err(Why::NoResult));
        }
    }
    let records = folder.records().len();
    for question in [encode_question, encode_read] {
        let another = raw(&collector, OTHER, &question(REQUEST));
        assert_eq!(another, raw(&collector, OTHER, &question(UNUSED)));
        assert_eq!(another, encode_answer(over_now(&collector))[4..]);
    }
    // One's own result needs no record. A read does, so nothing is shown.
    assert!(collector.result(USER, REQUEST).is_ok());
    assert!(matches!(
        collector.asker(USER).read(REQUEST).unwrap(),
        Err(Why::OverLimit(_))
    ));
    assert_eq!(folder.records().len(), records);
    collector.stop();
}

/// What a member with no question left is told while the clock stands.
fn over_now(collector: &Collector) -> Answer {
    match collector.result(OTHER, UNUSED) {
        Err(why @ Why::OverLimit(_)) => Answer::Refused(why),
        other => panic!("{other:?}"),
    }
}

/// The store and the file of usage, as they are now.
fn copy(from: &Path, to: &Path) {
    let _ = fs::remove_dir_all(to);
    fs::create_dir(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn neither_a_restart_nor_a_kill_while_the_file_is_replaced_gives_anything_back() {
    let folder = installed();
    let start = Start::new(2);
    let file = usage(&folder).join("usage");
    let new = usage(&folder).join("usage.new");
    let collector = start.on(&folder);
    send(&collector, USER, 1, 5);
    collector.stop();
    let collector = start.on(&folder);
    send(&collector, USER, 2, 3);
    // Not written since the first stop, so the last records are only in the
    // store.
    let old = fs::read(&file).unwrap();
    collector.stop();
    let written = fs::read(&file).unwrap();
    assert_ne!(old, written);
    let store = folder.0.join("stored");
    copy(&folder.store(), &store);

    // 28 and 20 KiB are used, and a new session takes 8.
    let left = 11;
    let length = written.len();
    let mut states = vec![(Some(&old[..]), None), (Some(&written[..]), None)];
    for cut in [0, 1, length / 2, length - 1, length] {
        states.push((Some(&old[..]), Some(&written[..cut])));
    }
    let restore = |current: Option<&[u8]>, next: Option<&[u8]>| {
        copy(&store, &folder.store());
        for (path, bytes) in [(&file, current), (&new, next)] {
            let _ = fs::remove_file(path);
            if let Some(bytes) = bytes {
                fs::write(path, bytes).unwrap();
            }
        }
    };
    for (current, next) in states {
        restore(current, next);
        let collector = start.on(&folder);
        assert_eq!(flood(&collector, USER, 3).0, left, "{next:?}");
        collector.stop();
    }

    // Without the file, or with one that is not understood, all is used up.
    for (current, next) in [
        (None, None),
        (None, Some(&written[..])),
        (Some(&written[..length - 1]), None),
        (Some(&b"{}"[..]), None),
    ] {
        restore(current, next);
        let collector = start.on(&folder);
        used_up(&collector, USER, 3);
        collector.stop();
        // Also after another restart, and for one who has not asked yet.
        let collector = start.on(&folder);
        used_up(&collector, OTHER, 4);
        collector.stop();
    }
}

#[test]
fn what_a_full_allowance_could_not_take_in_is_not_given_after_a_kill() {
    let folder = installed();
    let start = Start::new(2);
    let file = usage(&folder).join("usage");
    let collector = start.on(&folder);
    send(&collector, USER, 1, 5);
    collector.stop();
    let old = fs::read(&file).unwrap();
    // A day later all of it is there again, and then some of it is used.
    start.pass(DAY);
    let collector = start.on(&folder);
    send(&collector, USER, 2, 3);
    collector.stop();
    // As after a kill before the file was written.
    fs::write(&file, old).unwrap();
    let collector = start.on(&folder);
    // 20 of 100 KiB are used, and a new session takes 8.
    assert_eq!(flood(&collector, USER, 3).0, 18);
    collector.stop();
}

#[test]
fn a_new_start_of_the_computer_counts_none_of_the_time_it_was_off() {
    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    assert_eq!(flood(&collector, USER, 1).0, DECISIONS);
    collector.stop();
    // The clock of the allowances starts again, and may show anything.
    for (boot, at) in [(2, 5), (3, 100_000_000)] {
        start.boot = boot;
        start.clock.store(at, Ordering::SeqCst);
        let collector = start.on(&folder);
        used_up(&collector, USER, 1 + boot as u64);
        collector.stop();
    }
    // Time that passes while only the collector is stopped does count.
    start.pass(u64::from(LAUNCH_AGAIN));
    let collector = start.on(&folder);
    assert_eq!(flood(&collector, USER, 3).0, 9);
    collector.stop();
}

#[test]
fn a_kill_loses_only_the_counts_that_are_not_written_and_counts_none_twice() {
    let folder = installed();
    let start = Start {
        every: Duration::from_millis(20),
        ..Start::new(2)
    };
    let file = usage(&folder).join("usage");
    let collector = start.on(&folder);
    flood(&collector, USER, 1);
    until(|| {
        let now: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        now["members"][0]["counted"]["launches"] == 1
    });
    let counted = fs::read(&file).unwrap();
    collector.stop();
    // As after a kill: the file from before the stop.
    fs::write(&file, &counted).unwrap();
    let collector = start.on(&folder);
    start.pass(DAY);
    until(|| of_type(&folder, "requests.counted").len() == 1);
    collector.stop();
    // And after a kill between that record and the next file.
    fs::write(&file, &counted).unwrap();
    let collector = start.on(&folder);
    thread::sleep(Duration::from_millis(200));
    collector.stop();
    assert_eq!(of_type(&folder, "requests.counted").len(), 1);
}

#[test]
fn what_follows_an_intent_is_taken_with_nothing_left() {
    let folder = installed();
    let collector = Start::new(2).on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let mut helper = Producer::start(&collector, ROOT, 2);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    let intent = helper.event_id(2);
    assert!(flood(&collector, USER, 3).0 > 0);
    helper.keep(
        3,
        Event::WorkloadStarted {
            launch: launched(USER),
            intent,
            started: Duration::from_secs(1_767_225_600),
        },
    );
    helper.keep(4, exited(USER, intent, 0));
    helper.keep(5, Event::SessionClosed);
    // The session's start paid for its end.
    launcher.keep(3, Event::SessionClosed);
    // For one end. Nobody records ends without end.
    let mut other = Producer::new(&collector, USER, 4);
    over(other.send(2, Event::SessionClosed));
    collector.stop();
}

#[test]
fn an_intent_that_does_not_fit_writes_nothing_and_keeps_its_number() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    // All but 4 KiB.
    for sequence in 2..2 + DECISIONS as u64 - 1 {
        launcher.keep(sequence, decided());
    }
    let mut helper = Producer::start(&collector, ROOT, 2);
    let intent = || intended(USER, launcher.event_id(2));
    let evidence = || fs::read_dir(folder.0.join("ev")).unwrap().count();
    let before = (evidence(), folder.records().len());
    over(helper.send(2, intent()));
    assert_eq!((evidence(), folder.records().len()), before);
    // A refused one ends its connection, and the number is still free.
    start.pass(DAY);
    let mut helper = Producer::new(&collector, ROOT, 2);
    helper.keep(2, intent());
    assert_eq!(evidence(), before.0 + 1);
    collector.stop();
}

/// What the file of usage says now.
fn on_file(folder: &Folder) -> Value {
    serde_json::from_slice(&fs::read(usage(folder).join("usage")).unwrap()).unwrap()
}

fn nanos(seconds: u64) -> u64 {
    seconds * 1_000_000_000
}

/// SEC-RES-004: also for somebody who has not asked since the file was lost.
#[test]
fn time_on_adds_up_over_restarts_after_the_file_was_lost() {
    let folder = installed();
    fs::remove_file(usage(&folder).join("usage")).unwrap();
    let mut start = Start::new(2);
    for boot in 1..=3 {
        start.boot = boot;
        start.clock.store(5, Ordering::SeqCst);
        let collector = start.on(&folder);
        if boot == 3 {
            // Twenty hours are not a day.
            let had = flood(&collector, OTHER, 1).0;
            assert!(0 < had && had < DECISIONS, "{had}");
        }
        start.pass(10 * 3600);
        if boot == 3 {
            assert_eq!(flood(&collector, USER, 2).0, DECISIONS);
        }
        collector.stop();
    }
}

/// Nobody is known, and the time still has to reach the file.
#[test]
fn time_since_the_loss_is_written_now_and_then() {
    let folder = installed();
    let file = usage(&folder).join("usage");
    fs::remove_file(&file).unwrap();
    let start = Start {
        every: Duration::from_millis(20),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    until(|| file.exists());
    start.pass(u64::from(LAUNCH_AGAIN));
    let now = nanos(start.clock.load(Ordering::SeqCst));
    until(|| on_file(&folder)["at_ns"].as_u64().unwrap() >= now);
    collector.stop();
}

#[test]
fn time_that_the_computer_was_on_counts_after_its_next_start() {
    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    assert_eq!(flood(&collector, USER, 1).0, DECISIONS);
    // A day in which nothing is asked, and an ordinary stop.
    start.pass(DAY);
    collector.stop();
    start.boot = 2;
    start.clock.store(5, Ordering::SeqCst);
    let collector = start.on(&folder);
    assert_eq!(flood(&collector, USER, 2).0, DECISIONS);
    collector.stop();
}

/// Also the minutes since the last writing, when nothing has changed since.
#[test]
fn a_stop_writes_the_time_up_to_then() {
    let folder = installed();
    let start = Start {
        every: Duration::from_millis(20),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    assert_eq!(flood(&collector, USER, 1).0, DECISIONS);
    until(|| on_file(&folder)["members"][0]["counted"]["launches"] == 1);
    start.pass(300);
    collector.stop();
    let now = nanos(start.clock.load(Ordering::SeqCst));
    assert_eq!(on_file(&folder)["at_ns"].as_u64(), Some(now));
}

#[test]
fn time_is_written_now_and_then_so_that_a_crash_loses_little_of_it() {
    let folder = installed();
    let mut start = Start {
        every: Duration::from_millis(20),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    assert_eq!(flood(&collector, USER, 1).0, DECISIONS);
    start.pass(u64::from(LAUNCH_AGAIN));
    let now = nanos(start.clock.load(Ordering::SeqCst));
    until(|| on_file(&folder)["at_ns"].as_u64().unwrap() >= now);
    let file = usage(&folder).join("usage");
    let written = fs::read(&file).unwrap();
    collector.stop();
    // As after a kill, and a new start of the computer.
    fs::write(&file, written).unwrap();
    start.boot = 2;
    start.clock.store(5, Ordering::SeqCst);
    let collector = start.on(&folder);
    assert!(flood(&collector, USER, 2).0 > 0);
    collector.stop();
}

#[test]
fn a_count_gets_its_record_where_the_computer_restarts_every_day() {
    const HOUR: u64 = 3600;
    let folder = installed();
    let mut start = Start {
        every: Duration::from_millis(20),
        ..Start::new(2)
    };
    let mut refused = 0;
    for boot in 1..=7 {
        start.boot = boot;
        start.clock.store(5, Ordering::SeqCst);
        let collector = start.on(&folder);
        for turn in 0..12 {
            // 23 hours in all, and each flood ends in one refusal.
            start.pass(if turn == 0 { HOUR } else { 2 * HOUR });
            let now = nanos(start.clock.load(Ordering::SeqCst));
            // Until a count that is a day old has its record.
            until(|| {
                let file = on_file(&folder);
                let member = &file["members"][0];
                let waits = member["counted"]["launches"].as_u64().unwrap_or(0) > 0
                    && member["waited_ns"].as_u64().unwrap() >= nanos(DAY);
                (refused == 0 || file["at_ns"].as_u64().unwrap() >= now) && !waits
            });
            flood(&collector, USER, 100 * u64::from(boot as u32) + turn);
            refused += 1;
        }
        collector.stop();
    }
    let records = of_type(&folder, "requests.counted");
    assert!(records.len() >= 6, "{}", records.len());
    let recorded = records
        .iter()
        .map(|r| r["body"]["counts"]["value"]["launches"].as_u64().unwrap());
    let left = on_file(&folder)["members"][0]["counted"]["launches"]
        .as_u64()
        .unwrap();
    assert_eq!(recorded.sum::<u64>() + left, refused);
}

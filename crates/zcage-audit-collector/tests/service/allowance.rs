//! SEC-RES-004: what each member may still have recorded, what of the store is
//! theirs, and the room that a launch has before it starts. The clock of the
//! allowances is handed in, so nothing here waits for time to pass.

use super::*;
use crate::evidence::expiry::{Hands, held, read};
use crate::evidence::files;
use std::fs::Permissions;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use zcage_audit_collector::service::start_limited;
use zcage_audit_collector::usage::{Allowances, init};
use zcage_protocol::message::audit::{
    Content, encode_answer, encode_read, encode_recovered, encode_room, encode_room_question,
};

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

/// The next peer is not in the group's list.
const NOT_LISTED: u32 = u32::MAX;

/// How one collector of a test is started.
struct Start {
    members: u32,
    /// The size of the store, if it is not the one for this many members.
    bytes: Option<u64>,
    boot: u128,
    clock: Arc<AtomicU64>,
    every: Duration,
    /// Made-up clocks, with rounds that follow at once.
    hands: Option<&'static Hands>,
    /// The thread that writes the file of usage fails at its next look at the
    /// clock.
    dies: Arc<AtomicBool>,
}

impl Start {
    fn new(members: u32) -> Start {
        Start {
            members,
            bytes: None,
            boot: 1,
            clock: Arc::new(AtomicU64::new(1000)),
            // The file is written at the stop only.
            every: Duration::from_secs(3600),
            hands: None,
            dies: Arc::default(),
        }
    }

    fn pass(&self, seconds: u64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    fn on(&self, folder: &Folder) -> Collector {
        let (sockets, helper, launcher) = sockets(folder);
        let user = Arc::new(AtomicU32::new(ROOT));
        let next = user.clone();
        let user_of: UserOf = Box::new(move |_| match next.load(Ordering::SeqCst) {
            NOT_LISTED => Err(std::io::ErrorKind::PermissionDenied.into()),
            user => Ok(user),
        });
        let (clock, dies) = (self.clock.clone(), self.dies.clone());
        let allowances = Allowances {
            folder: usage(folder),
            audit_bytes: self.bytes.unwrap_or(store_of(self.members)),
            members: self.members,
            boot: self.boot,
            clock: Box::new(move || {
                let usage = thread::current().name() == Some("usage");
                assert!(!(usage && dies.load(Ordering::SeqCst)), "made to fail");
                Duration::from_secs(clock.load(Ordering::SeqCst))
            }),
            every: self.every,
        };
        let mut limits = roomy();
        if let Some(hands) = self.hands {
            limits.clocks = Some(hands);
            limits.round = Duration::from_millis(1);
        }
        let running = start_limited(
            &folder.store(),
            folder.evidence(),
            sockets,
            Label::new("host-fixture").unwrap(),
            user_of,
            limits,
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
    begin_usage(&folder);
    folder
}

/// The first file of usage, for the store as it is now.
fn begin_usage(folder: &Folder) {
    fs::create_dir(usage(folder)).unwrap();
    init(&usage(folder), &folder.store()).unwrap();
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

/// The digest of what a file of usage says, without the digest itself.
fn sum(file: &Value) -> String {
    let mut said = file.clone();
    said.as_object_mut().unwrap().remove("sum");
    let digest = <sha2::Sha256 as sha2::Digest>::digest(said.to_string());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn nanos(seconds: u64) -> u64 {
    seconds * 1_000_000_000
}

/// `next`, which makes a new store beside the collector's, and its line.
fn next_store(folder: &Folder) -> String {
    let made = zcage_audit_collector::words::next(
        &folder.store(),
        &folder.0.join("new"),
        &folder.0.join("new-evidence"),
        &usage(folder),
        false,
        false,
        &mut || Ok(()),
    );
    made.unwrap().line.clone()
}

/// Puts a new store in the place of the collector's, as `next` makes it and the
/// installer swaps it, and gives the line of `next`.
fn replaced(folder: &Folder) -> String {
    let line = next_store(folder);
    let (new, evidence) = (folder.0.join("new"), folder.0.join("new-evidence"));
    fs::rename(folder.store(), folder.0.join("old")).unwrap();
    fs::rename(new, folder.store()).unwrap();
    fs::rename(folder.0.join("ev"), folder.0.join("old-evidence")).unwrap();
    fs::rename(evidence, folder.0.join("ev")).unwrap();
    line
}

/// SEC-AUD-004: in a new store an ID of the old one is like one that never was,
/// for its own user too.
#[test]
fn a_request_of_an_old_store_is_like_an_unused_id() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    with_intent(&collector, USER, 1);
    collector.stop();
    replaced(&folder);
    // Asked only here, as each question costs of the allowance for them.
    let collector = start.on(&folder);
    let other = as_unused(&collector, OTHER, REQUEST);
    assert_eq!(as_unused(&collector, USER, REQUEST), other);
    assert_eq!(collector.result(OTHER, UNUSED), Err(Why::NoResult));
    collector.stop();
}

/// SEC-RES-004: a new store is no way to a new allowance. The collector starts
/// on it, and each member has what they had.
#[test]
fn a_new_store_leaves_each_member_what_they_had() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    assert_eq!(flood(&collector, USER, 1).0, DECISIONS);
    collector.stop();
    let line = replaced(&folder);
    assert!(line.ends_with(" read kept"), "{line}");
    let collector = start.on(&folder);
    used_up(&collector, USER, 2);
    assert_eq!(flood(&collector, OTHER, 3).0, DECISIONS);
    collector.stop();
}

/// SEC-RES-004: if the file doesn't have all of the old store, nobody has
/// anything, also not who has no entry in it.
#[test]
fn a_new_store_after_a_file_that_is_behind_leaves_nobody_anything() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    send(&collector, USER, 1, 1);
    collector.stop();
    let mut file = on_file(&folder);
    assert_eq!(file["members"].as_array().unwrap().len(), 1);
    file["through"] = 1.into();
    file["sum"] = sum(&file).into();
    fs::write(usage(&folder).join("usage"), file.to_string()).unwrap();
    let line = replaced(&folder);
    assert!(line.ends_with(" read empty"), "{line}");
    // Written again, so that the collector understands it.
    let file = on_file(&folder);
    assert_eq!(file["boot"], format!("{:032x}", 0));
    assert_eq!(file["sum"], sum(&file));
    let collector = start.on(&folder);
    used_up(&collector, USER, 2);
    used_up(&collector, OTHER, 3);
    collector.stop();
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

/// Room for a launch of `user`'s, asked on a connection of the helper's, which
/// holds it until the session starts.
fn ask_for(helper: &mut UnixStream, user: u32, session: u128) -> Answer {
    // One who is refused is answered without being read.
    let _ = helper.write_all(&encode_room(user, session));
    read_answer(helper).unwrap()
}

/// The same, for the session that `run` of the helper's has.
fn room(collector: &Collector, user: u32, run: u64) -> (Producer, Answer) {
    let mut helper = Producer::new(collector, ROOT, run);
    let answer = ask_for(&mut helper.stream, user, helper.epoch);
    (helper, answer)
}

/// How many more launches of `user`'s get room, on a connection that is closed
/// afterwards. `run` and the ones after it name their sessions.
fn rooms_left(collector: &Collector, user: u32, run: u64) -> (u64, Answer) {
    let mut helper = collector.helper();
    for n in 0..100 {
        let session = id(ROOT, run + n) | 1 << 80;
        let answer = ask_for(&mut helper, user, session);
        if answer != Answer::Granted {
            assert!(closed(&mut helper));
            return (n, answer);
        }
    }
    panic!("no limit");
}

/// The helper says that it has recovered from a start of the computer.
fn say_recovered(stream: &mut UnixStream) -> Answer {
    // One who is refused is answered without being read.
    let _ = stream.write_all(&encode_recovered());
    read_answer(stream).unwrap()
}

/// Waits until what the dropped connections held is free again.
fn until_rooms(collector: &Collector, user: u32, run: u64, wanted: u64) {
    let started = Instant::now();
    loop {
        let (left, _) = rooms_left(collector, user, run);
        if left == wanted {
            return;
        }
        assert!(started.elapsed() < Duration::from_secs(30), "{left}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// A part of 800 KiB holds 7 rooms of 108 KiB.
const ROOMS: u64 = 7;
/// The records leave no space.
const FULL: Answer = Answer::Refused(Why::StorePartFull);
/// Only what is set aside for open launches leaves none.
const BUSY: Answer = Answer::Refused(Why::Busy);
/// What an intent is told that finds no room. The helper gives it up.
const LATER: Answer = Answer::Refused(Why::OverLimit(60));

#[test]
fn room_is_the_helpers_to_ask_and_a_session_has_one() {
    let folder = installed();
    // Parts large enough that the number of launches is the limit.
    let start = Start {
        bytes: Some((64 << 20) + (64 << 20)),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    let session = id(ROOT, 1) | 1 << 80;
    let wrong = Answer::Refused(Why::WrongSocket);
    collector.user.store(USER, Ordering::SeqCst);
    let mut launcher = greeted(&collector.launcher);
    assert_eq!(ask_for(&mut launcher, USER, session), wrong);
    collector.user.store(USER, Ordering::SeqCst);
    let mut other = greeted(&collector.helper);
    let not_root = Answer::Refused(Why::NotRoot);
    assert_eq!(ask_for(&mut other, USER, session), not_root);

    let mut helper = collector.helper();
    assert_eq!(ask_for(&mut helper, USER, session), Answer::Granted);
    // Asked again, it is the one that there is, and not anybody else's.
    assert_eq!(ask_for(&mut helper, USER, session), Answer::Granted);
    for n in 2..=64 {
        let another = id(ROOT, n) | 1 << 80;
        assert_eq!(ask_for(&mut helper, USER, another), Answer::Granted, "{n}");
    }
    // 64 at once are as many as the store keeps a segment's end free for.
    assert_eq!(ask_for(&mut helper, USER, session), Answer::Granted);
    let busy = Answer::Refused(Why::Busy);
    assert_eq!(rooms_left(&collector, OTHER, 100), (0, busy));
    let mut third = collector.helper();
    assert_eq!(
        ask_for(&mut third, OTHER, session),
        Answer::Refused(Why::Invalid)
    );
    // Nothing of it is a record.
    let kinds: Vec<_> = folder.records();
    assert_eq!(kinds.len(), 2, "{kinds:?}");
    collector.stop();
}

#[test]
fn room_ends_with_its_connection_until_the_session_starts_and_then_with_the_session() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    // Its open launches fill the part, and when one ends there is room again.
    assert_eq!(rooms_left(&collector, USER, 100), (ROOMS, BUSY));
    // The connection that had them is gone, and so is what it held.
    until_rooms(&collector, USER, 200, ROOMS);
    // An intent with no room needs one, although its records are small.
    let mut launcher = Producer::start(&collector, USER, 10);
    launcher.keep(2, decided());
    let mut held = collector.helper();
    for n in 0..ROOMS {
        let session = id(ROOT, 20 + n) | 1 << 80;
        assert_eq!(ask_for(&mut held, USER, session), Answer::Granted);
    }
    let mut without = Producer::new(&collector, ROOT, 11);
    assert_eq!(without.send(2, intended(USER, launcher.event_id(2))), LATER);
    // A launcher's records are told the same as a room, and end its connection
    // as other refusals for space do.
    let mut other = Producer::new(&collector, USER, 13);
    assert_eq!(other.send(1, Event::SessionStarted), BUSY);
    assert!(closed(&mut other.stream));
    drop((held, launcher));
    until_rooms(&collector, USER, 250, ROOMS);
    // Asked again on another connection, the room is that one's.
    let (mut first, answer) = room(&collector, USER, 12);
    assert_eq!(answer, Answer::Granted);
    let mut second = collector.helper();
    assert_eq!(ask_for(&mut second, USER, first.epoch), Answer::Granted);
    // A refusal ends the first one.
    let refused = ask_for(&mut first.stream, OTHER, first.epoch);
    assert_eq!(refused, Answer::Refused(Why::Invalid));
    assert!(closed(&mut first.stream));
    until_rooms(&collector, USER, 260, ROOMS - 1);
    drop(second);
    until_rooms(&collector, USER, 270, ROOMS);
    // And each member has their own.
    let (held, answer) = room(&collector, USER, 1);
    assert_eq!(answer, Answer::Granted);
    until_rooms(&collector, USER, 300, ROOMS - 1);
    until_rooms(&collector, OTHER, 400, ROOMS);

    let (mut started, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    started.keep(1, Event::SessionStarted);
    let epoch = started.epoch;
    drop((held, started));
    // The one with a session stays, without its connection.
    until_rooms(&collector, USER, 500, ROOMS - 1);
    // Its end frees what it did not use. Its start and end stay.
    let mut again = Producer::new(&collector, ROOT, 2);
    assert_eq!(again.epoch, epoch);
    again.keep(2, Event::SessionClosed);
    until_rooms(&collector, USER, 600, ROOMS);
    collector.stop();
}

/// A launch of `user`'s up to its intent, which keeps its room.
fn with_intent(collector: &Collector, user: u32, run: u64) {
    let mut launcher = Producer::start(collector, user, run);
    launcher.keep(2, decided());
    let (mut helper, answer) = room(collector, user, run + 1);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(user, launcher.event_id(2)));
}

/// SEC-RES-004: an end that was lost with the start of the computer does not
/// keep its room for ever.
#[test]
fn after_a_start_of_the_computer_the_helper_gives_old_room_back() {
    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    with_intent(&collector, USER, 1);
    // Its launch can still run.
    let mut helper = collector.helper();
    assert_eq!(say_recovered(&mut helper), Answer::Granted);
    until_rooms(&collector, USER, 100, ROOMS - 1);
    drop(helper);
    collector.stop();

    start.boot = 2;
    let collector = start.on(&folder);
    // What a kill would leave of the file from here on.
    let file = usage(&folder).join("usage");
    let early = fs::read(&file).unwrap();
    with_intent(&collector, OTHER, 11);
    // Not before the helper has written the ends that it can.
    until_rooms(&collector, USER, 200, ROOMS - 1);
    collector.user.store(USER, Ordering::SeqCst);
    let mut launcher = greeted(&collector.launcher);
    let wrong = Answer::Refused(Why::WrongSocket);
    assert_eq!(say_recovered(&mut launcher), wrong);
    until_rooms(&collector, USER, 300, ROOMS - 1);
    collector.stop();
    fs::write(&file, early).unwrap();

    let collector = start.on(&folder);
    let mut helper = collector.helper();
    assert_eq!(say_recovered(&mut helper), Answer::Granted);
    until_rooms(&collector, USER, 400, ROOMS);
    // The launch of this start of the computer keeps its room.
    until_rooms(&collector, OTHER, 500, ROOMS - 1);
    drop(helper);
    collector.stop();

    let collector = start.on(&folder);
    until_rooms(&collector, USER, 600, ROOMS);
    until_rooms(&collector, OTHER, 700, ROOMS - 1);
    collector.stop();
}

#[test]
fn after_a_restart_an_intent_has_its_room_and_a_session_without_one_does_not() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    let (mut early, answer) = room(&collector, USER, 3);
    assert_eq!(answer, Answer::Granted);
    early.keep(1, Event::SessionStarted);
    until_rooms(&collector, USER, 100, ROOMS - 2);
    drop((helper, early, launcher));
    collector.stop();

    let collector = start.on(&folder);
    until_rooms(&collector, USER, 200, ROOMS - 1);
    // What ends the launch is taken, and frees it.
    let mut helper = Producer::new(&collector, ROOT, 2);
    helper.keep(3, exited(USER, helper.event_id(2), 0));
    helper.keep(4, Event::SessionClosed);
    until_rooms(&collector, USER, 300, ROOMS);
    collector.stop();
}

/// SEC-RES-004: the room of a launch whose intent is stored does not end with a
/// connection, also one asked again after a restart that forgot it.
#[test]
fn a_room_asked_again_after_a_restart_is_the_launchs_once_its_intent_is_in() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    drop(helper);
    collector.stop();

    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    // A refusal ends the connection, and what it holds is free when it has.
    let refused = ask_for(&mut helper.stream, OTHER, helper.epoch);
    assert_eq!(refused, Answer::Refused(Why::Invalid));
    assert!(closed(&mut helper.stream));
    until_rooms(&collector, USER, 100, ROOMS - 1);
    collector.stop();
}

#[test]
fn the_question_before_the_policy_records_and_holds_nothing() {
    let folder = installed();
    let collector = Start::new(2).on(&folder);
    let asked = |user| {
        collector.user.store(user, Ordering::SeqCst);
        let mut stream = greeted(&collector.launcher);
        stream.write_all(&encode_room_question()).unwrap();
        read_answer(&mut stream).unwrap()
    };
    for _ in 0..20 {
        assert_eq!(asked(USER), Answer::Granted);
    }
    assert_eq!(rooms_left(&collector, USER, 100).0, ROOMS);
    assert_eq!(folder.records().len(), 2);
    // It asks for what a room needs: with 7 held, a session's records would
    // still fit, and a room does not.
    until_rooms(&collector, USER, 150, ROOMS);
    let mut held = collector.helper();
    for n in 0..ROOMS {
        let session = id(ROOT, 20 + n) | 1 << 80;
        assert_eq!(ask_for(&mut held, USER, session), Answer::Granted);
    }
    assert_eq!(asked(USER), BUSY);
    drop(held);
    until_rooms(&collector, USER, 180, ROOMS);
    assert_eq!(flood(&collector, USER, 1).0, DECISIONS);
    assert_eq!(over(asked(USER)), LAUNCH_AGAIN);
    // The helper is refused the room for the same reason.
    until_rooms(&collector, USER, 200, 0);
    assert_eq!(over(room(&collector, USER, 2).1), LAUNCH_AGAIN);
    assert_eq!(asked(OTHER), Answer::Granted);
    let mut helper = collector.helper();
    helper.write_all(&encode_room_question()).unwrap();
    assert_eq!(
        read_answer(&mut helper).unwrap(),
        Answer::Refused(Why::WrongSocket)
    );
    collector.stop();
}

/// An intent whose evidence is over 4 KiB.
fn long(user: u32, decision: u128) -> Event {
    let mut event = intended(user, decision);
    let Event::Intent { command, .. } = &mut event else {
        unreachable!()
    };
    let words = vec!["/probe".to_owned(), "word ".repeat(2000)];
    *command = Redacted::of(&Command::new(words).unwrap());
    event
}

#[test]
fn a_launch_with_room_is_not_refused_for_a_limit_once_its_intent_is_in() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let (mut first, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    let (mut second, answer) = room(&collector, USER, 3);
    assert_eq!(answer, Answer::Granted);
    // The allowance is used up.
    assert!(flood(&collector, USER, 4).0 > 0);
    used_up(&collector, USER, 5);

    // Evidence that its room does not hold is asked for with the intent.
    let evidence = || fs::read_dir(folder.0.join("ev")).unwrap().count();
    let before = (evidence(), folder.records().len());
    first.keep(1, Event::SessionStarted);
    over(first.send(2, long(USER, launcher.event_id(2))));
    assert_eq!(
        (evidence(), folder.records().len()),
        (before.0, before.1 + 1)
    );

    // And the ordinary one is in the room.
    second.keep(1, Event::SessionStarted);
    second.keep(2, intended(USER, launcher.event_id(2)));
    let intent = second.event_id(2);
    second.keep(
        3,
        Event::WorkloadStarted {
            launch: launched(USER),
            intent,
            started: Duration::from_secs(1_767_225_600),
        },
    );
    second.keep(4, exited(USER, intent, 0));
    second.keep(5, Event::SessionClosed);
    collector.stop();
}

/// SEC-RES-004: 64 launches at most have room, also one whose intent asks for
/// it, and the question before the policy says the same.
#[test]
fn an_intent_without_room_is_not_the_65th_and_is_given_up() {
    let folder = installed();
    let start = Start {
        bytes: Some((64 << 20) + (64 << 20)),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, OTHER, 1);
    launcher.keep(2, decided());
    let mut held = collector.helper();
    for n in 1..=64 {
        let session = id(ROOT, n) | 1 << 80;
        assert_eq!(ask_for(&mut held, USER, session), Answer::Granted, "{n}");
    }
    collector.user.store(OTHER, Ordering::SeqCst);
    let mut asker = greeted(&collector.launcher);
    asker.write_all(&encode_room_question()).unwrap();
    assert_eq!(read_answer(&mut asker).unwrap(), BUSY);
    let evidence = || fs::read_dir(folder.0.join("ev")).unwrap().count();
    let before = (evidence(), folder.records().len());
    // A session that was given no room.
    let mut without = Producer::new(&collector, ROOT, 200);
    let intent = intended(OTHER, launcher.event_id(2));
    assert_eq!(without.send(2, intent.clone()), LATER);
    assert_eq!((evidence(), folder.records().len()), before);
    // With a room free, the same message is taken.
    drop(held);
    until_rooms(&collector, USER, 100, 64);
    let mut without = Producer::new(&collector, ROOT, 200);
    without.keep(2, intent);
    collector.stop();
}

/// SEC-RES-004: there is room again when an open launch ends, so a `busy` is no
/// refusal by a limit and is counted for nobody.
#[test]
fn what_is_refused_as_busy_is_counted_for_nobody() {
    let folder = installed();
    let collector = Start::new(2).on(&folder);
    assert_eq!(rooms_left(&collector, USER, 100), (ROOMS, BUSY));
    collector.stop();
    // Nothing was taken and nothing counted, so the entry is as new and gone.
    // One with a count would be there.
    assert_eq!(on_file(&folder)["members"], Value::Array(Vec::new()));
}

/// SEC-RES-004: a change that could not be written is in the next writing of the
/// file of usage, also if nothing changes after it.
#[test]
fn a_change_that_could_not_be_written_is_written_later() {
    let folder = installed();
    let start = Start {
        every: Duration::from_millis(20),
        ..Start::new(2)
    };
    let file = usage(&folder).join("usage");
    let in_the_way = usage(&folder).join("usage.new");
    let collector = start.on(&folder);
    fs::create_dir(&in_the_way).unwrap();
    let before = fs::read(&file).unwrap();
    send(&collector, USER, 1, 5);
    // Many times over, each of which fails.
    thread::sleep(Duration::from_millis(400));
    assert_eq!(fs::read(&file).unwrap(), before);
    fs::remove_dir(&in_the_way).unwrap();
    until(|| fs::read(&file).unwrap() != before);
    collector.stop();
}

/// An intent whose evidence is `bytes` long before it is encrypted.
fn evidence_of(user: u32, decision: u128, bytes: usize) -> Event {
    let mut event = intended(user, decision);
    let Event::Intent { command, .. } = &mut event else {
        unreachable!()
    };
    // What the evidence has besides the second word.
    const AROUND: usize = 336;
    let word = "word ".repeat(1000);
    let words = vec!["/probe".to_owned(), word[..bytes - AROUND].to_owned()];
    *command = Redacted::of(&Command::new(words).unwrap());
    event
}

/// SEC-RES-004: a room holds evidence of 4 KiB, so such an intent asks for
/// nothing, also with the allowance used up.
#[test]
fn evidence_that_its_room_holds_asks_for_nothing() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let (mut first, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    let (mut second, answer) = room(&collector, USER, 3);
    assert_eq!(answer, Answer::Granted);
    assert!(flood(&collector, USER, 4).0 > 0);
    first.keep(1, Event::SessionStarted);
    over(first.send(2, evidence_of(USER, launcher.event_id(2), 4097)));
    second.keep(1, Event::SessionStarted);
    second.keep(2, evidence_of(USER, launcher.event_id(2), 4096));
    let mut files = fs::read_dir(folder.0.join("ev")).unwrap();
    let file = files.next().unwrap().unwrap();
    // Encrypted, it is 68 bytes longer.
    assert_eq!(file.metadata().unwrap().len(), 4096 + 68);
    collector.stop();
}

/// SEC-RES-004: `Recovered` is said once, so it is on disk when it is answered,
/// and refused so that it is said again when it is not.
#[test]
fn recovered_is_answered_when_it_is_on_disk() {
    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    with_intent(&collector, USER, 1);
    collector.stop();

    start.boot = 2;
    let collector = start.on(&folder);
    // The file cannot be written.
    let in_the_way = usage(&folder).join("usage.new");
    fs::create_dir(&in_the_way).unwrap();
    let mut helper = collector.helper();
    let lost = Answer::Refused(Why::NotKept);
    assert_eq!(say_recovered(&mut helper), lost);
    fs::remove_dir(&in_the_way).unwrap();
    let mut helper = collector.helper();
    assert_eq!(say_recovered(&mut helper), Answer::Granted);
    // What a kill would leave of the file now.
    let file = usage(&folder).join("usage");
    let now = fs::read(&file).unwrap();
    drop(helper);
    collector.stop();
    fs::write(&file, now).unwrap();
    let collector = start.on(&folder);
    until_rooms(&collector, USER, 100, ROOMS);
    collector.stop();
}

/// The question before the policy, on a new connection of the launcher's.
fn question(collector: &Collector, user: u32) -> Answer {
    collector.user.store(user, Ordering::SeqCst);
    let mut stream = greeted(&collector.launcher);
    // One who is refused is answered without being read.
    let _ = stream.write_all(&encode_room_question());
    read_answer(&mut stream).unwrap()
}

/// SEC-RES-004: without the position of this start on file, a crash would put it
/// later, and `Recovered` could then free the room of a launch that runs. So
/// nothing begins until it is on file, and what ends a launch is still taken.
#[test]
fn nothing_begins_until_the_file_has_the_position_of_this_start() {
    let folder = installed();
    let mut start = Start {
        every: Duration::from_millis(20),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    // A launch that the computer's next start cuts off, with its end to come.
    with_intent(&collector, USER, 1);
    collector.stop();

    start.boot = 2;
    let in_the_way = usage(&folder).join("usage.new");
    fs::create_dir(&in_the_way).unwrap();
    let file = usage(&folder).join("usage");
    let before = fs::read(&file).unwrap();
    let evidence = fs::read_dir(folder.0.join("ev")).unwrap().count();
    let collector = start.on(&folder);
    let lost = Answer::Refused(Why::NotKept);

    assert_eq!(question(&collector, USER), lost);
    assert_eq!(room(&collector, USER, 3).1, lost);
    let started = Event::SessionStarted;
    let mut new_launcher = Producer::new(&collector, USER, 4);
    assert_eq!(new_launcher.send(1, started.clone()), lost);
    let mut new_helper = Producer::new(&collector, ROOT, 5);
    assert_eq!(new_helper.send(1, started), lost);
    // Of the sessions from before the start.
    let mut launcher = Producer::new(&collector, USER, 1);
    assert_eq!(launcher.send(3, decided()), lost);
    let mut helper = Producer::new(&collector, ROOT, 2);
    let another = intended(USER, launcher.event_id(2));
    assert_eq!(helper.send(3, another.clone()), lost);
    assert_eq!(say_recovered(&mut collector.helper()), lost);
    assert_eq!(fs::read_dir(folder.0.join("ev")).unwrap().count(), evidence);

    // What is stored is acknowledged as ever, and the old launch gets its end.
    launcher.keep(2, decided());
    let Event::Intent { launch, .. } = another else {
        unreachable!()
    };
    let outcome = Event::Outcome {
        launch,
        intent: helper.event_id(2),
        outcome: Outcome::NotStarted(None),
    };
    helper.keep(3, outcome);
    helper.keep(4, Event::SessionClosed);
    launcher.keep(3, Event::SessionClosed);
    assert_eq!(fs::read(&file).unwrap(), before);

    // It is tried again by itself, and then all goes on as ever.
    fs::remove_dir(&in_the_way).unwrap();
    until(|| question(&collector, USER) == Answer::Granted);
    assert_ne!(fs::read(&file).unwrap(), before);
    with_intent(&collector, USER, 10);
    assert_eq!(say_recovered(&mut collector.helper()), Answer::Granted);
    collector.stop();
}

/// SEC-RES-004: a crash before the position is written puts it later. No launch
/// of this start is before it, so `Recovered` frees only what is older.
#[test]
fn a_crash_before_the_position_is_written_frees_no_launch_of_this_start() {
    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    with_intent(&collector, USER, 1);
    collector.stop();

    start.boot = 2;
    let file = usage(&folder).join("usage");
    let as_after_a_kill = fs::read(&file).unwrap();
    let in_the_way = usage(&folder).join("usage.new");
    fs::create_dir(&in_the_way).unwrap();
    let collector = start.on(&folder);
    assert_eq!(room(&collector, USER, 3).1, Answer::Refused(Why::NotKept));
    // Its stop writes nothing either.
    collector.stop();
    assert_eq!(fs::read(&file).unwrap(), as_after_a_kill);

    fs::remove_dir(&in_the_way).unwrap();
    let collector = start.on(&folder);
    with_intent(&collector, OTHER, 10);
    assert_eq!(say_recovered(&mut collector.helper()), Answer::Granted);
    // The old launch's room is free, and the one that can run keeps its own.
    until_rooms(&collector, USER, 100, ROOMS);
    until_rooms(&collector, OTHER, 200, ROOMS - 1);
    collector.stop();
}

/// SEC-RES-004: a first file names no start of the computer. One that is written
/// while a launch runs must not put the start behind it: `recover` passes over a
/// launch that runs and still says `Recovered`.
#[test]
fn a_first_file_that_is_written_beside_a_running_launch_frees_nothing_of_it() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    with_intent(&collector, USER, 1);
    collector.stop();
    let file = usage(&folder).join("usage");
    fs::remove_file(&file).unwrap();
    init(&usage(&folder), &folder.store()).unwrap();
    assert_eq!(on_file(&folder)["boot"], format!("{:032x}", 0));

    let collector = start.on(&folder);
    start.pass(DAY);
    assert_eq!(say_recovered(&mut collector.helper()), Answer::Granted);
    until_rooms(&collector, USER, 100, ROOMS - 1);
    assert_eq!(collector.result(USER, REQUEST), found(Standing::Open));
    collector.stop();
}

/// SEC-RES-004: and so does a file that `next` emptied, if the new store is not
/// put in place after all and the old one stays.
#[test]
fn an_emptied_file_beside_a_running_launch_frees_nothing_of_it() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    with_intent(&collector, USER, 1);
    collector.stop();
    // Behind, so that `next` empties it.
    let mut file = on_file(&folder);
    file["through"] = 1.into();
    file["sum"] = sum(&file).into();
    fs::write(usage(&folder).join("usage"), file.to_string()).unwrap();
    let line = next_store(&folder);
    assert!(line.ends_with(" read empty"), "{line}");
    assert_eq!(on_file(&folder)["boot"], format!("{:032x}", 0));

    let collector = start.on(&folder);
    start.pass(DAY);
    assert_eq!(say_recovered(&mut collector.helper()), Answer::Granted);
    until_rooms(&collector, USER, 100, ROOMS - 1);
    assert_eq!(collector.result(USER, REQUEST), found(Standing::Open));
    collector.stop();
}

/// SEC-RES-004: what that costs. A room of before stays taken until the next
/// start of the computer that the file can see, and no longer: the collector's
/// first run puts this start in the file.
#[test]
fn after_a_file_that_names_no_start_the_next_start_gives_old_room_back() {
    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    with_intent(&collector, USER, 1);
    collector.stop();
    fs::remove_file(usage(&folder).join("usage")).unwrap();
    init(&usage(&folder), &folder.store()).unwrap();
    // The computer has started, and nothing can tell that from this file.
    start.boot = 2;
    let collector = start.on(&folder);
    start.pass(DAY);
    assert_eq!(say_recovered(&mut collector.helper()), Answer::Granted);
    until_rooms(&collector, USER, 100, ROOMS - 1);
    assert_eq!(collector.result(USER, REQUEST), found(Standing::Open));
    collector.stop();

    start.boot = 3;
    let collector = start.on(&folder);
    assert_eq!(say_recovered(&mut collector.helper()), Answer::Granted);
    until_rooms(&collector, USER, 200, ROOMS);
    assert_eq!(collector.result(USER, REQUEST), found(Standing::EndLost));
    collector.stop();
}

/// SEC-AUD-003: no end will come of a launch that a start of the computer cut
/// off, and it is said once the collector has accepted that the computer has
/// recovered. One of this start stays open.
#[test]
fn a_launch_from_before_a_recovered_start_has_lost_its_end() {
    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    with_intent(&collector, USER, 1);
    collector.stop();

    start.boot = 2;
    let collector = start.on(&folder);
    with_intent(&collector, OTHER, 11);
    // The recovery may still write its end.
    assert_eq!(collector.result(USER, REQUEST), found(Standing::Open));
    assert_eq!(say_recovered(&mut collector.helper()), Answer::Granted);
    assert_eq!(collector.result(USER, REQUEST), found(Standing::EndLost));
    assert_eq!(collector.result(OTHER, REQUEST), found(Standing::Open));
    collector.stop();

    let collector = start.on(&folder);
    assert_eq!(collector.result(USER, REQUEST), found(Standing::EndLost));
    assert_eq!(collector.result(OTHER, REQUEST), found(Standing::Open));
    collector.stop();
}

/// SEC-AUD-003: a crash could take back a position that is not on disk, and the
/// launch would be open again. So it does not end a launch before it is there.
#[test]
fn a_launch_is_not_lost_before_the_position_is_on_disk() {
    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    with_intent(&collector, USER, 1);
    collector.stop();

    start.boot = 2;
    let collector = start.on(&folder);
    let in_the_way = usage(&folder).join("usage.new");
    fs::create_dir(&in_the_way).unwrap();
    let lost = Answer::Refused(Why::NotKept);
    assert_eq!(say_recovered(&mut collector.helper()), lost);
    assert_eq!(collector.result(USER, REQUEST), found(Standing::Open));
    fs::remove_dir(&in_the_way).unwrap();
    assert_eq!(say_recovered(&mut collector.helper()), Answer::Granted);
    assert_eq!(collector.result(USER, REQUEST), found(Standing::EndLost));
    collector.stop();
}

/// SEC-RES-004: in the same start of the computer the file has the position
/// already. Without a file that can be read, nobody knows that it does.
#[test]
fn a_file_that_cannot_be_written_holds_up_only_a_new_position() {
    let folder = installed();
    let start = Start::new(2);
    start.on(&folder).stop();
    let in_the_way = usage(&folder).join("usage.new");
    fs::create_dir(&in_the_way).unwrap();
    let collector = start.on(&folder);
    assert_eq!(room(&collector, USER, 1).1, Answer::Granted);
    assert_eq!(question(&collector, USER), Answer::Granted);
    collector.stop();

    fs::remove_file(usage(&folder).join("usage")).unwrap();
    let collector = start.on(&folder);
    assert_eq!(question(&collector, USER), Answer::Refused(Why::NotKept));
    collector.stop();
}

/// What the store's records of `user` are charged, without their evidence.
fn charged(folder: &Folder, user: u32) -> u64 {
    let id = format!("uid-{user}");
    let records = folder.records();
    let theirs = records.iter().filter(|r| {
        let role = &r["producer"]["role"];
        role == "launcher" && r["who"]["caller"]["value"]["id"] == id.as_str()
    });
    theirs.map(|r| r.to_string().len().max(4096) as u64).sum()
}

/// `user` sends until their part of the store is full, a day each time the
/// allowance is used up.
fn fill(start: &Start, collector: &Collector, user: u32, run: u64) {
    for n in 0..40 {
        let (_, answer) = flood(collector, user, run + n);
        if answer == FULL {
            return;
        }
        over(answer);
        start.pass(DAY);
    }
    panic!("never full");
}

#[test]
fn a_full_part_stays_full_whatever_time_passes_and_the_file_says() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    fill(&start, &collector, USER, 100);
    let used = charged(&folder, USER);
    assert!((700 << 10..=800 << 10).contains(&used), "{used}");
    let full = |collector: &Collector, run| {
        start.pass(DAY);
        assert_eq!(flood(collector, USER, run), (0, FULL));
        assert_eq!(room(collector, USER, run).1, FULL);
        assert_eq!(collector.result(USER, UNUSED), Err(Why::StorePartFull));
    };
    full(&collector, 200);
    assert_eq!(room(&collector, OTHER, 201).1, Answer::Granted);
    collector.stop();
    // The part is worked out from the records, with and without the file.
    let collector = start.on(&folder);
    full(&collector, 300);
    collector.stop();
    fs::remove_file(usage(&folder).join("usage")).unwrap();
    let collector = start.on(&folder);
    start.pass(DAY);
    full(&collector, 400);
    collector.stop();
}

#[test]
fn the_total_is_never_passed_when_somebody_joins() {
    let folder = installed();
    let mut start = Start {
        bytes: Some(store_of(2)),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    fill(&start, &collector, USER, 100);
    fill(&start, &collector, OTHER, 200);
    collector.stop();
    // A third member has a part, and the store has no more.
    start.members = 3;
    let collector = start.on(&folder);
    start.pass(DAY);
    let third = OTHER + 1;
    let (kept, answer) = flood(&collector, third, 300);
    assert_eq!((kept, answer), (0, FULL));
    collector.stop();
}

#[test]
fn what_is_set_aside_for_everybody_stays_within_the_total() {
    let folder = installed();
    // One part is the whole total, and holds 14 rooms.
    let start = Start {
        bytes: Some(store_of(2)),
        ..Start::new(1)
    };
    let collector = start.on(&folder);
    let mut held = collector.helper();
    for n in 0..2 * ROOMS {
        let session = id(ROOT, 20 + n) | 1 << 80;
        assert_eq!(ask_for(&mut held, USER, session), Answer::Granted);
    }
    assert_eq!(room(&collector, OTHER, 1).1, BUSY);
    drop(held);
    until_rooms(&collector, OTHER, 100, 2 * ROOMS);
    collector.stop();
}

#[test]
fn a_made_up_producer_ends_at_what_one_launch_may_record() {
    let folder = installed();
    let collector = Start {
        bytes: Some((64 << 20) + (16 << 20)),
        ..Start::new(2)
    }
    .on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    let intent = helper.event_id(2);
    let started = || Event::WorkloadStarted {
        launch: launched(USER),
        intent,
        started: Duration::from_secs(1_767_225_600),
    };
    // 96 KiB are 24 records of at least 4 KiB, and ten of those are kept for
    // the ends.
    for sequence in 3..=14 {
        helper.keep(sequence, started());
    }
    let quota = Answer::Refused(Why::AuditQuota);
    let records = folder.records().len();
    assert_eq!(helper.send(15, started()), quota);
    assert_eq!(folder.records().len(), records);
    // What ends the launch is taken.
    let mut helper = Producer::new(&collector, ROOT, 2);
    let launch = launched(USER);
    helper.keep(15, Event::LauncherGone { launch, intent });
    helper.keep(16, exited(USER, intent, 0));
    helper.keep(17, Event::SessionClosed);
    // And another launch has its own.
    let (mut other, answer) = room(&collector, USER, 3);
    assert_eq!(answer, Answer::Granted);
    other.keep(1, Event::SessionStarted);
    collector.stop();
}

/// Makes the store's one segment as long as `length`, with records that are
/// nobody's.
fn lengthen(folder: &Folder, length: u64) {
    let (mut store, _) = Store::open(&folder.store()).unwrap();
    let segment = folder.store().join("segment-0000000000000001");
    let mut n = 0;
    loop {
        let now = fs::metadata(&segment).unwrap().len();
        // What a record takes besides its padding, about.
        let pad = (length - now).saturating_sub(400).min(1_000_000);
        if pad == 0 {
            return;
        }
        n += 1;
        let record = serde_json::json!({
            "schema_version": "zcage.audit/v1",
            "event_id": format!("padding-{n}"),
            "event_type": "padding",
            "producer": { "id": "padding", "role": "collector", "epoch": "padding", "sequence": n },
            "ingestion": { "log_position": store.next_position() },
            "padding": "x".repeat(pad as usize),
        });
        store.append(0, &record).unwrap();
    }
}

#[test]
fn with_no_next_segment_nothing_starts_and_a_launch_still_ends() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let decision = launcher.event_id(2);
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(USER, decision));
    let intent = helper.event_id(2);
    let (mut early, answer) = room(&collector, USER, 6);
    assert_eq!(answer, Answer::Granted);
    early.keep(1, Event::SessionStarted);
    drop((helper, early, launcher));
    collector.stop();

    // Less is left in the segment than the launch has set aside, and no other
    // can be made: the folder takes no new file, as a full disk gives no space.
    lengthen(&folder, (64 << 20) - (40 << 10));
    let mode = |mode| fs::set_permissions(folder.store(), Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    // The collector's own start goes in, although less is left than the launch
    // has set aside.
    let collector = start.on(&folder);
    let starts = of_type(&folder, "producer.epoch_started");
    let own = starts
        .iter()
        .filter(|r| r["producer"]["role"] == "collector");
    assert_eq!(own.count(), 2);
    let lost = Answer::Refused(Why::NotKept);
    assert_eq!(room(&collector, USER, 3).1, lost);
    collector.user.store(USER, Ordering::SeqCst);
    let mut asker = greeted(&collector.launcher);
    asker.write_all(&encode_room_question()).unwrap();
    assert_eq!(read_answer(&mut asker).unwrap(), lost);
    assert_eq!(flood(&collector, OTHER, 4), (0, lost));
    let mut without = Producer::new(&collector, ROOT, 5);
    assert_eq!(without.send(2, intended(USER, decision)), lost);
    // Nor has the start of a session that never asked for room.
    let mut unasked = Producer::new(&collector, ROOT, 7);
    assert_eq!(unasked.send(1, Event::SessionStarted), lost);
    // Also a record of a session that is there stays out of what is set aside.
    let mut launcher = Producer::new(&collector, USER, 1);
    assert_eq!(launcher.send(3, decided()), lost);
    // What is stored is acknowledged. The end of the launcher's session waits:
    // a member can leave many open, and what is left is the launch's.
    let mut launcher = Producer::new(&collector, USER, 1);
    launcher.keep(1, Event::SessionStarted);
    assert_eq!(launcher.send(3, Event::SessionClosed), lost);
    let mut early = Producer::new(&collector, ROOT, 6);
    early.keep(2, Event::SessionClosed);
    // Everything of the launch that has room goes in.
    let mut helper = Producer::new(&collector, ROOT, 2);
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
    // Nothing is set aside now, and there is still no next segment. The
    // launcher's end fits behind, sent again.
    let mut launcher = Producer::new(&collector, USER, 1);
    launcher.keep(3, Event::SessionClosed);
    assert_eq!(collector.result(OTHER, UNUSED), Err(Why::NotKept));
    let read = collector.asker(OTHER).read(UNUSED).unwrap();
    assert_eq!(read, Err(Why::NotKept));
    collector.stop();
    mode(0o700);
}

/// SEC-AUD-006: while the log is in doubt, the clocks are recorded each hour. On a
/// full disk that record is not kept. **Rounds go on all the same,** nothing of the
/// hour is counted, and the collector says so once.
#[test]
fn a_reading_of_the_clock_that_a_full_disk_refuses_stops_no_round() {
    // What the collector says is read from a run of this test by itself.
    const ALONE: &str = "ZCAGE_TEST_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let name =
            "reads::allowance::a_reading_of_the_clock_that_a_full_disk_refuses_stops_no_round";
        let mut alone = std::process::Command::new(std::env::current_exe().unwrap());
        alone.args(["--exact", name, "--nocapture"]).env(ALONE, "1");
        let done = alone.output().unwrap();
        let said = String::from_utf8_lossy(&done.stderr);
        let out = String::from_utf8_lossy(&done.stdout);
        assert!(
            done.status.success() && out.contains("1 passed"),
            "{out}{said}"
        );
        let lost = "the time that the computer has been on was not recorded";
        assert_eq!(said.matches(lost).count(), 1, "{said}");
        assert!(!said.contains("a jump of the clock"), "{said}");
        return;
    }

    let folder = installed();
    let mut start = Start::new(2);
    // A clock a year ahead, so that the next start is behind the log. A launch
    // gets as far as its intent, so the next start keeps its room free.
    start.hands = Some(Hands::after(365));
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    drop((helper, launcher));
    collector.stop();

    // As in the test of a launch without a next segment.
    lengthen(&folder, (64 << 20) - (40 << 10));
    let mode = |mode| fs::set_permissions(folder.store(), Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    let now = std::time::SystemTime::now();
    let today = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let hands = Hands::at(2, today);
    start.hands = Some(hands);
    let collector = start.on(&folder);
    hands.pass(0);
    let readings = || of_type(&folder, "clock.read").len();
    // One for each start.
    assert_eq!(readings(), 2);

    hands.pass(3600);
    assert_eq!(readings(), 2);
    // A file that no record names, and old: a round deletes it and writes nothing.
    let old = folder.0.join("ev").join(format!("{:032x}", 7));
    fs::write(&old, "made up").unwrap();
    let file = fs::File::options().write(true).open(&old).unwrap();
    file.set_modified(std::time::UNIX_EPOCH).unwrap();
    hands.pass(0);
    hands.pass(0);
    assert!(!old.exists(), "no round ran");
    assert_eq!(readings(), 2);
    collector.stop();
    mode(0o700);
}

/// SEC-AUD-006, SEC-RES-004: on a store that takes no record, a file that is due
/// stays and the collector says how many wait. **Nobody is shown it:** a read
/// needs its own record first, so it is not kept. Once there is room, a round
/// records the expiry and deletes the file, and a read says that it expired.
#[test]
fn on_a_full_store_an_old_file_stays_until_its_expiry_is_recorded() {
    // What the collector says is read from a run of this test by itself.
    const ALONE: &str = "ZCAGE_TEST_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let name =
            "reads::allowance::on_a_full_store_an_old_file_stays_until_its_expiry_is_recorded";
        let mut alone = std::process::Command::new(std::env::current_exe().unwrap());
        alone.args(["--exact", name, "--nocapture"]).env(ALONE, "1");
        let done = alone.output().unwrap();
        let said = String::from_utf8_lossy(&done.stderr);
        let out = String::from_utf8_lossy(&done.stdout);
        assert!(
            done.status.success() && out.contains("1 passed"),
            "{out}{said}"
        );
        let waits = "and 1 files older than 30 days are still there";
        assert!(said.contains(waits), "{said}");
        return;
    }

    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    drop((helper, launcher));
    collector.stop();
    let kept = files(&folder);
    assert_eq!(kept.len(), 1);

    // As in the test above.
    lengthen(&folder, (64 << 20) - (40 << 10));
    let mode = |mode| fs::set_permissions(folder.store(), Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    let hands = Hands::after(31);
    start.hands = Some(hands);
    let collector = start.on(&folder);
    hands.pass(0);
    assert_eq!(files(&folder), kept);
    assert!(of_type(&folder, "evidence.expired").is_empty());
    assert_eq!(read(&collector, USER), Err(Why::NotKept));

    mode(0o700);
    // The store tries for a next segment only now and then.
    let started = Instant::now();
    while !files(&folder).is_empty() {
        assert!(started.elapsed() < Duration::from_secs(30), "still there");
        hands.pass(0);
    }
    assert_eq!(read(&collector, USER), Ok(Content::Expired));
    collector.stop();
    // It is in the next segment, so the whole store is read.
    let mut expiries = 0;
    zcage_audit_store::read(&folder.store(), |_, bytes| {
        let record: Value = serde_json::from_slice(bytes).unwrap();
        expiries += usize::from(record["event_type"] == "evidence.expired");
    })
    .unwrap();
    assert_eq!(expiries, 1);
    assert_eq!(held(&folder), (0, 1, 0));
}

/// SEC-AUD-006: a jump of the clock that a full disk keeps out of the log. **No
/// round runs until it is stored.** The clock is set back, which by itself stops
/// no round.
#[test]
fn no_round_runs_while_a_jump_of_the_clock_is_not_recorded() {
    let folder = installed();
    let mut start = Start::new(2);
    // As in the test above: a start that is behind the log, with a launch open.
    start.hands = Some(Hands::after(365));
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    drop((helper, launcher));
    collector.stop();

    lengthen(&folder, (64 << 20) - (40 << 10));
    let mode = |mode| fs::set_permissions(folder.store(), Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    let now = std::time::SystemTime::now();
    let today = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let hands = Hands::at(2, today);
    start.hands = Some(hands);
    let collector = start.on(&folder);
    hands.pass(0);
    let readings = || of_type(&folder, "clock.read").len();
    assert_eq!(readings(), 2);

    hands.set(-2 * 86_400, 0);
    // A file that no record names, and old.
    let old = folder.0.join("ev").join(format!("{:032x}", 7));
    fs::write(&old, "made up").unwrap();
    let file = fs::File::options().write(true).open(&old).unwrap();
    file.set_modified(std::time::UNIX_EPOCH).unwrap();
    hands.pass(0);
    hands.pass(0);
    assert!(old.exists(), "a round ran");
    assert_eq!(readings(), 2);
    // With room again the jump is stored, and the next round runs.
    mode(0o700);
    until(|| !old.exists());
    collector.stop();
    // There was no room in the first segment, so the reading is in the second.
    let next = fs::read(folder.store().join("segment-0000000000000002")).unwrap();
    assert!(next.windows(12).any(|bytes| bytes == b"\"clock.read\""));
}

/// SEC-RES-004: a count of refused requests is the collector's own record, and
/// it stays out of what is set aside for the open launches too.
#[test]
fn a_count_waits_while_only_what_is_set_aside_is_left() {
    let folder = installed();
    let start = Start {
        every: Duration::from_millis(20),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    // One question more than a member may ask is counted.
    for _ in 0..QUESTIONS {
        assert_eq!(collector.result(OTHER, UNUSED), Err(Why::NoResult));
    }
    let asked = collector.result(OTHER, UNUSED);
    assert!(matches!(asked, Err(Why::OverLimit(_))), "{asked:?}");
    // A launch with an intent, left open.
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let decision = launcher.event_id(2);
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(USER, decision));
    let intent = helper.event_id(2);
    drop((helper, launcher));
    collector.stop();

    // The disk is full, and the launch has more set aside than is left.
    lengthen(&folder, (64 << 20) - (40 << 10));
    let mode = |mode| fs::set_permissions(folder.store(), Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    let collector = start.on(&folder);
    // The count is due now, and tried every 20 ms.
    start.pass(DAY);
    thread::sleep(Duration::from_millis(300));
    assert!(of_type(&folder, "requests.counted").is_empty());
    // With the launch ended, nothing is set aside.
    let mut helper = Producer::new(&collector, ROOT, 2);
    helper.keep(3, exited(USER, intent, 0));
    helper.keep(4, Event::SessionClosed);
    until(|| of_type(&folder, "requests.counted").len() == 1);
    collector.stop();
    mode(0o700);
}

/// SEC-RES-004: a changed digit is not believed. The file is then not
/// understood, and every allowance is empty.
#[test]
fn a_file_of_usage_that_was_changed_leaves_nobody_anything() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    send(&collector, USER, 1, 1);
    collector.stop();
    let mut file = on_file(&folder);
    let left = file["members"][0]["launches"].as_i64().unwrap();
    file["members"][0]["launches"] = (left + 1).into();
    fs::write(usage(&folder).join("usage"), file.to_string()).unwrap();
    let collector = start.on(&folder);
    used_up(&collector, USER, 2);
    used_up(&collector, OTHER, 3);
    collector.stop();
}

/// SEC-RES-004: who has all again and nothing counted is as good as new, and
/// leaves the file.
#[test]
fn an_entry_that_is_as_new_leaves_the_file() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    send(&collector, USER, 1, 1);
    collector.stop();
    assert_eq!(on_file(&folder)["members"].as_array().unwrap().len(), 1);
    start.pass(DAY);
    start.on(&folder).stop();
    assert_eq!(on_file(&folder)["members"], Value::Array(Vec::new()));
}

/// SEC-AUTH-002, SEC-AUD-008: a peer that is not in the group's list gets no
/// answer, and nothing is stored or counted for it.
#[test]
fn a_peer_that_is_not_listed_has_no_record_and_no_entry() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    let before = folder.records().len();
    collector.user.store(NOT_LISTED, Ordering::SeqCst);
    let mut stream = UnixStream::connect(&collector.launcher).unwrap();
    let _ = write_greeting(&mut stream);
    assert!(read_greeting(&mut stream).is_err());
    assert_eq!(folder.records().len(), before);
    collector.stop();
    assert_eq!(on_file(&folder)["members"], Value::Array(Vec::new()));
    assert!(of_type(&folder, "audit.read").is_empty());
}

/// SEC-RES-004: what was recorded while there were no allowances costs none when
/// they begin. What is recorded after the first file does.
#[test]
fn a_first_file_charges_nothing_for_what_was_there() {
    let unlimited = |folder: &Folder| {
        let collector = try_start(folder, patient()).unwrap();
        send(&collector, USER, 1, 40);
        collector.stop();
    };
    let folder = Folder::new();
    unlimited(&folder);
    begin_usage(&folder);
    let collector = Start::new(2).on(&folder);
    assert_eq!(flood(&collector, USER, 2).0, DECISIONS);
    collector.stop();

    let folder = installed();
    unlimited(&folder);
    let collector = Start::new(2).on(&folder);
    let answer = flood(&collector, USER, 2);
    assert!(
        matches!(answer, (0, Answer::Refused(Why::OverLimit(_)))),
        "{answer:?}"
    );
    collector.stop();
}

/// SEC-AUD-004: if the thread that writes the file of usage ends, the collector
/// says that it has failed, and its session still ends.
#[test]
fn a_collector_without_its_writer_of_usage_has_failed_and_ends_its_session() {
    let folder = installed();
    let mut start = Start::new(2);
    start.every = Duration::from_millis(10);
    let collector = start.on(&folder);
    assert!(!collector.running.failed());
    start.dies.store(true, Ordering::SeqCst);
    until(|| collector.running.failed());
    assert!(collector.running.stop().is_err());
    assert_eq!(of_type(&folder, "producer.epoch_closed").len(), 1);
    assert!(folder.report().complete());
}

/// SEC-RES-004: launches with long evidence each write all that they may, and
/// their member everything else that is taken. The part holds it.
#[test]
fn long_evidence_takes_none_of_the_room_of_the_records() {
    const PART: u64 = 800 << 10;
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    let mut ended = Vec::new();
    // As many as get room.
    for run in (1..).step_by(10) {
        start.pass(DAY);
        let mut launcher = Producer::start(&collector, USER, run);
        launcher.keep(2, decided());
        let (mut helper, answer) = room(&collector, USER, run + 1);
        if answer != Answer::Granted {
            break;
        }
        helper.keep(1, Event::SessionStarted);
        // A control character is six bytes in the evidence, which so comes to
        // about 72 KB in a short message.
        let mut intent = intended(USER, launcher.event_id(2));
        let Event::Intent { command, .. } = &mut intent else {
            unreachable!()
        };
        let words = vec!["/probe".to_owned(), "\u{1}".repeat(12_000)];
        *command = Redacted::of(&Command::new(words).unwrap());
        if helper.send(2, intent) != KEPT {
            break;
        }
        ended.push((run + 1, helper.event_id(2)));
    }
    let launches = ended.len();
    assert!(launches > 2, "{launches}");
    // A day fills the allowance again, so in the end the store refuses: full,
    // or busy where only what is set aside leaves no space.
    let answer = (1000..1100).find_map(|run| {
        start.pass(DAY);
        let (_, answer) = flood(&collector, USER, run);
        (answer == FULL || answer == BUSY).then_some(answer)
    });
    assert!(answer.is_some(), "the part never filled");
    for (run, intent) in ended {
        let mut helper = Producer::new(&collector, ROOT, run);
        let started = || Event::WorkloadStarted {
            launch: launched(USER),
            intent,
            started: Duration::from_secs(1_767_225_600),
        };
        let mut sequence = 3;
        while helper.send(sequence, started()) == KEPT {
            sequence += 1;
        }
        let mut helper = Producer::new(&collector, ROOT, run);
        helper.keep(sequence, exited(USER, intent, 0));
        helper.keep(sequence + 1, Event::SessionClosed);
    }
    collector.stop();
    let long =
        |record: &Value| record["body"]["command"]["value"]["size_bytes"].as_u64() > Some(70_000);
    assert_eq!(
        folder.records().iter().filter(|r| long(r)).count(),
        launches
    );
    // Each record at its length or 4 KiB, and each intent with its evidence
    // and 8 KiB besides.
    let charged: u64 = folder
        .records()
        .iter()
        .filter(|record| record["producer"]["role"] != "collector")
        .map(|record| {
            let evidence = &record["body"]["command"]["value"]["size_bytes"];
            let intent = evidence.as_u64().map_or(0, |evidence| evidence + (8 << 10));
            (record.to_string().len() as u64).max(4 << 10) + intent
        })
        .sum();
    assert!(charged > PART / 2 && charged <= PART, "{charged}");
}

/// SEC-RES-004: at its quota a launch still has space kept for its end, when
/// there is no next segment and others write.
// Outside Linux nothing sets the space aside, so this cannot show what it says.
#[cfg(target_os = "linux")]
#[test]
fn a_launch_at_its_quota_keeps_the_space_for_its_outcome() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    drop(Producer::start(&collector, OTHER, 1));
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    let mut deciding = Producer::start(&collector, USER, 3);
    deciding.keep(2, decided());
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(USER, deciding.event_id(2)));
    let intent = helper.event_id(2);
    let started = || Event::WorkloadStarted {
        launch: launched(USER),
        intent,
        started: Duration::from_secs(1_767_225_600),
    };
    let mut sequence = 3;
    while helper.send(sequence, started()) == KEPT {
        sequence += 1;
    }
    collector.stop();
    // Little is left in the segment, and no other can be made: the folder
    // takes no new file.
    lengthen(&folder, (64 << 20) - (60 << 10));
    let mode = |mode| fs::set_permissions(folder.store(), Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    let collector = start.on(&folder);
    let mut launcher = Producer::new(&collector, OTHER, 1);
    let mut n = 2;
    while launcher.send(n, decided()) == KEPT {
        n += 1;
    }
    assert!(n > 2, "the others wrote nothing");
    let mut helper = Producer::new(&collector, ROOT, 2);
    helper.keep(sequence, exited(USER, intent, 0));
    helper.keep(sequence + 1, Event::SessionClosed);
    collector.stop();
    mode(0o700);
}

/// SEC-RES-004: an intent whose event ID and command are stored already is
/// asked the same question, and is not the 65th either.
#[test]
fn an_intent_whose_evidence_is_there_is_not_the_65th_either() {
    let folder = installed();
    let start = Start {
        bytes: Some((64 << 20) + (64 << 20)),
        ..Start::new(2)
    };
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, OTHER, 1);
    launcher.keep(2, decided());
    let intent = intended(OTHER, launcher.event_id(2));
    let mut first = Producer::new(&collector, ROOT, 200);
    first.keep(2, intent.clone());
    // With the room of that one, 64.
    let mut held = collector.helper();
    for n in 1..64 {
        let session = id(ROOT, n) | 1 << 80;
        assert_eq!(ask_for(&mut held, USER, session), Answer::Granted, "{n}");
    }
    let records = folder.records().len();
    let mut second = Producer::new(&collector, ROOT, 201);
    assert_eq!(second.send_as(first.event_id(2), 2, intent), LATER);
    assert_eq!(folder.records().len(), records);
    collector.stop();
}

/// SEC-RES-004: a session whose room was given back gets no `Granted` with
/// nothing set aside.
#[test]
fn a_room_that_was_given_back_is_not_granted_again() {
    let folder = installed();
    let mut start = Start::new(2);
    let collector = start.on(&folder);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let (mut helper, answer) = room(&collector, USER, 2);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    let session = helper.epoch;
    drop((helper, launcher));
    collector.stop();
    start.boot = 2;
    let collector = start.on(&folder);
    assert_eq!(say_recovered(&mut collector.helper()), Answer::Granted);
    let invalid = Answer::Refused(Why::Invalid);
    assert_eq!(ask_for(&mut collector.helper(), USER, session), invalid);
    collector.stop();
}

/// One member, whose part of 200 KiB is also the total.
fn small() -> Start {
    Start {
        bytes: Some((64 << 20) + (200 << 10)),
        ..Start::new(1)
    }
}

/// A launch that is given room and ends before its intent.
fn refused_launch(collector: &Collector, run: u64) -> Answer {
    let (mut helper, answer) = room(collector, USER, run);
    if answer == Answer::Granted {
        helper.keep(1, Event::SessionStarted);
        helper.keep(2, Event::SessionClosed);
    }
    answer
}

/// Such launches, a day apart, until there is no room for the next. `run` and
/// the ones after it name their sessions. How many there were, with a restart of
/// the collector after each if `restart`.
fn refused_launches(
    mut collector: Collector,
    start: &Start,
    folder: &Folder,
    run: u64,
    restart: bool,
) -> u64 {
    for n in 0..100 {
        // Both allowances are full again, also where they were lost and an end
        // was paid out of an empty one.
        start.pass(2 * DAY);
        let answer = refused_launch(&collector, run + n);
        if answer != Answer::Granted {
            assert_eq!(answer, FULL);
            collector.stop();
            return n;
        }
        if restart {
            collector.stop();
            collector = start.on(folder);
        }
    }
    panic!("never full");
}

/// The records of the helper's sessions that start them.
fn starts(folder: &Folder) -> Vec<Value> {
    let mut starts = of_type(folder, "producer.epoch_started");
    starts.retain(|r| r["producer"]["role"] == "supervisor");
    starts
}

/// SEC-RES-004: what launches without an intent leave in the store stays in
/// their member's part, however often the collector starts again.
#[test]
fn restarts_free_nothing_of_launches_without_an_intent() {
    let count = |restart| {
        let (start, folder) = (small(), installed());
        let collector = start.on(&folder);
        refused_launches(collector, &start, &folder, 1, restart)
    };
    let (without, with) = (count(false), count(true));
    assert!(without > 5, "{without}");
    assert_eq!(with, without);
}

/// What a restart finds of the file of usage.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Left {
    Whole,
    Nothing,
    Damaged,
    /// The file from before the starts were stored.
    FromBefore,
    /// The store and the file as a kill leaves them, right after a start.
    Killed,
}

/// SEC-RES-004: the store itself says whose those records are. So a lost,
/// damaged or old file of usage changes nothing about them, and neither does a
/// kill between a start and the writing of the file.
#[test]
fn the_file_of_usage_has_no_part_in_whose_a_launch_without_an_intent_is() {
    let left_over = |left: Option<Left>| {
        let folder = installed();
        let start = small();
        let file = usage(&folder).join("usage");
        let early = fs::read(&file).unwrap();
        let mut collector = start.on(&folder);
        for run in 1..4 {
            start.pass(DAY);
            assert_eq!(refused_launch(&collector, run), Answer::Granted);
        }
        // And one that is still open.
        start.pass(DAY);
        let (mut open, answer) = room(&collector, USER, 4);
        assert_eq!(answer, Answer::Granted);
        open.keep(1, Event::SessionStarted);
        let stored = folder.0.join("killed");
        copy(&folder.store(), &stored);
        let written = fs::read(&file).unwrap();
        drop(open);
        if let Some(left) = left {
            collector.stop();
            match left {
                Left::Whole => {}
                Left::Nothing => fs::remove_file(&file).unwrap(),
                Left::Damaged => fs::write(&file, b"{}").unwrap(),
                Left::FromBefore => fs::write(&file, &early).unwrap(),
                Left::Killed => {
                    copy(&stored, &folder.store());
                    fs::write(&file, &written).unwrap();
                }
            }
            collector = start.on(&folder);
        }
        let mut open = Producer::new(&collector, ROOT, 4);
        open.keep(2, Event::SessionClosed);
        drop(open);
        refused_launches(collector, &start, &folder, 100, false)
    };
    // The collector of this one never stops.
    let without = left_over(None);
    assert!(without > 2, "{without}");
    for left in [
        Left::Whole,
        Left::Nothing,
        Left::Damaged,
        Left::FromBefore,
        Left::Killed,
    ] {
        assert_eq!(left_over(Some(left)), without, "{left:?}");
    }
}

/// SEC-AUD-003: the start of a session says whose it is where the collector
/// knows that, and no other session does. Sent again when the room is gone, it
/// is the same record.
#[test]
fn a_session_start_names_the_member_that_has_room_for_it() {
    let folder = installed();
    let start = Start::new(2);
    let collector = start.on(&folder);
    let (mut helper, answer) = room(&collector, USER, 1);
    assert_eq!(answer, Answer::Granted);
    helper.keep(1, Event::SessionStarted);
    drop(helper);
    Producer::start(&collector, ROOT, 2);
    Producer::start(&collector, USER, 3);
    collector.stop();
    let callers: Vec<Value> = starts(&folder)
        .iter()
        .map(|r| r["ingestion"]["caller"].clone())
        .collect();
    let named = serde_json::json!({
        "status": "present",
        "value": { "kind": "service", "id": format!("uid-{USER}") },
        "source": "host_observed",
    });
    let unknown = serde_json::json!({ "status": "absent", "reason": "not_observed" });
    assert_eq!(callers, [named, unknown]);
    let others = of_type(&folder, "producer.epoch_started");
    let launchers = others
        .iter()
        .filter(|r| r["producer"]["role"] != "supervisor");
    assert!(
        launchers
            .clone()
            .all(|r| r["ingestion"].get("caller").is_none())
    );
    assert_eq!(launchers.count(), 2);
    let collector = start.on(&folder);
    let mut helper = Producer::new(&collector, ROOT, 1);
    helper.keep(1, Event::SessionStarted);
    drop(helper);
    assert_eq!(starts(&folder).len(), 2);
    // And it is still that member's, also after the restart.
    let session = Producer::new(&collector, ROOT, 1).epoch;
    let invalid = Answer::Refused(Why::Invalid);
    assert_eq!(ask_for(&mut collector.helper(), OTHER, session), invalid);
    assert_eq!(
        ask_for(&mut collector.helper(), USER, session),
        Answer::Granted
    );
    collector.stop();
}

//! SEC-AUD-006: evidence expires once it is older than the setting says, and the
//! store says so. The clocks are made up, so no test waits for time to pass.

use super::*;
use std::sync::Mutex;
use zcage_audit_collector::expiry::Clocks;
use zcage_protocol::message::audit::{Connection, Content};

const DAY: u64 = 86_400;
const HOUR: u64 = 3600;

/// The two clocks, in seconds, how often a round read them, and which start of
/// the computer it is.
#[derive(Debug)]
pub(crate) struct Hands(Mutex<(u64, u64, u64)>, u128);

impl Clocks for Hands {
    fn read(&self) -> (Duration, Duration) {
        let mut hands = self.0.lock().unwrap();
        hands.2 += 1;
        (Duration::from_secs(hands.0), Duration::from_secs(hands.1))
    }

    fn look(&self) -> (Duration, Duration) {
        let hands = self.0.lock().unwrap();
        (Duration::from_secs(hands.0), Duration::from_secs(hands.1))
    }

    fn boot(&self) -> u128 {
        self.1
    }
}

impl Hands {
    /// `days` from now, by when all that a test records is older than `days`
    /// and not yet a day older.
    pub(crate) fn after(days: u64) -> &'static Hands {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let day = now.as_secs() + 1000 + days * DAY;
        Hands::at(1, day)
    }

    /// Start `boot` of the computer, when the time of day is `day`.
    pub(crate) fn at(boot: u128, day: u64) -> &'static Hands {
        Box::leak(Box::new(Hands(Mutex::new((day, 500, 0)), boot)))
    }

    /// Both clocks move while no collector runs.
    fn moved(&self, day: i64, uptime: u64) {
        let mut hands = self.0.lock().unwrap();
        hands.0 = hands.0.checked_add_signed(day).unwrap();
        hands.1 += uptime;
    }

    /// Both clocks go on, and a round that saw it has ended.
    pub(crate) fn pass(&self, seconds: u64) {
        self.set(seconds.cast_signed(), seconds);
    }

    /// The first by `day`, the second by `uptime`. A round reads the clocks when
    /// it begins, so the second reading from now follows a whole round.
    pub(crate) fn set(&self, day: i64, uptime: u64) {
        let before = {
            let mut hands = self.0.lock().unwrap();
            hands.0 = hands.0.checked_add_signed(day).unwrap();
            hands.1 += uptime;
            hands.2
        };
        self.reach(before + 2);
    }

    fn reach(&self, readings: u64) {
        let started = Instant::now();
        while self.0.lock().unwrap().2 < readings {
            assert!(started.elapsed() < Duration::from_secs(30), "no round");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

/// A collector with rounds that follow at once, after the first whole one.
fn with(folder: &Folder, hands: &'static Hands) -> Collector {
    let limits = Limits {
        round: Duration::from_millis(1),
        clocks: Some(hands),
        ..patient()
    };
    let collector = try_start(folder, limits).unwrap();
    hands.pass(0);
    collector
}

/// A folder with one recorded command, and the name of its evidence.
fn one() -> (Folder, String) {
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    drop(helper);
    collector.stop();
    let object = object(&intents(&folder)[0]);
    (folder, object)
}

fn expiries(folder: &Folder) -> Vec<Value> {
    let all = folder.records().into_iter();
    all.filter(|r| r["event_type"] == "evidence.expired")
        .collect()
}

fn keeps(folder: &Folder, days: u32) {
    set(
        folder,
        &format!(r#"{{"format": 1, "evidence_days": {days}}}"#),
    );
}

/// The setting changes at one moment, as an administrator's editor does it.
fn set(folder: &Folder, text: &str) {
    let new = folder.0.join("audit.json.new");
    fs::write(&new, text).unwrap();
    mode(&new, 0o644);
    fs::rename(new, folder.0.join("audit.json")).unwrap();
}

pub(crate) fn read(collector: &Collector, user: u32) -> Result<Content, Why> {
    collector.user.store(user, Ordering::SeqCst);
    let mut asker = Connection::open(connect(&collector.launcher)).unwrap();
    asker.read(0x100).unwrap()
}

/// What the check of a copy says: kept, expired, lost.
pub(crate) fn held(folder: &Folder) -> (u64, u64, usize) {
    let (_, held) = check_evidence(&folder.store(), &evidence_folder(folder)).unwrap();
    assert!(held.damaged.is_empty() && held.unfinished.is_empty() && held.early.is_empty());
    (held.kept, held.expired, held.lost.len())
}

#[test]
fn an_old_command_expires_once_and_the_store_says_so() {
    let (folder, object) = one();
    let hands = Hands::after(29);
    let collector = with(&folder, hands);
    assert_eq!(files(&folder).len(), 1);
    assert!(matches!(read(&collector, USER), Ok(Content::Given(_))));
    hands.pass(DAY);
    assert!(files(&folder).is_empty());
    // The collector's own clock says today, so this is the record's word.
    assert_eq!(read(&collector, USER), Ok(Content::Expired));
    hands.pass(100 * DAY);
    collector.stop();

    let [expiry] = &expiries(&folder)[..] else {
        panic!("not one expiry")
    };
    let intent = &intents(&folder)[0];
    let body = &expiry["body"];
    assert_eq!(body["evidence"]["value"]["object"], *object);
    let store = &intent["body"]["command"]["value"]["store"];
    assert_eq!(body["evidence"]["value"]["store"], *store);
    assert_eq!(body["referring_event_id"]["value"], intent["event_id"]);
    assert_eq!(body["retention_days"]["value"], 30);
    // The round's one reading of the clock is the time of the record.
    assert_eq!(expiry["event_time"], expiry["ingestion"]["ingested_at"]);
    assert!(expiry["event_time"].as_str() > intent["event_time"].as_str());

    // Another start changes nothing, and both checks say expired and not lost.
    let collector = with(&folder, Hands::after(200));
    let (held_then, _) = checked(&collector);
    assert_eq!((held_then.expired, held_then.lost.len()), (1, 0));
    collector.stop();
    assert_eq!(expiries(&folder).len(), 1);
    assert_eq!(held(&folder), (0, 1, 0));
    let collectors = |s: &&zcage_audit_store::Session| s.role == "collector";
    let report = folder.report();
    assert!(report.sessions.iter().filter(collectors).all(|s| s.closed));
    assert!(report.missing.is_empty(), "{report}");
}

/// As a crash between the record and the deletion leaves it. The setting was
/// raised meanwhile, and the file goes all the same.
#[test]
fn a_file_whose_expiry_is_recorded_goes_without_a_second_record() {
    let (folder, object) = one();
    let content = fs::read(evidence_folder(&folder).join(&object)).unwrap();
    with(&folder, Hands::after(31)).stop();
    assert!(files(&folder).is_empty());
    let back = evidence_folder(&folder).join(&object);
    fs::write(&back, content).unwrap();
    mode(&back, 0o400);
    let (_, found) = check_evidence(&folder.store(), &evidence_folder(&folder)).unwrap();
    assert_eq!(found.unfinished.len(), 1, "{found:?}");
    assert!(found.intact(), "{found:?}");

    keeps(&folder, 3650);
    with(&folder, Hands::after(0)).stop();
    assert!(files(&folder).is_empty());
    assert_eq!(expiries(&folder).len(), 1);
    assert_eq!(held(&folder), (0, 1, 0));
}

/// A crash before the record leaves all as it was, and the next start does it.
/// What was gone before the round came is lost, whatever its age.
#[test]
fn a_file_that_was_gone_before_is_not_said_to_have_expired() {
    let (folder, object) = one();
    fs::remove_file(evidence_folder(&folder).join(object)).unwrap();
    with(&folder, Hands::after(400)).stop();
    assert!(expiries(&folder).is_empty());
    assert_eq!(held(&folder), (0, 0, 1));
}

/// Its content was wanted no longer than any other's.
#[test]
fn a_damaged_file_expires_like_any_other() {
    let (folder, object) = one();
    flip(&evidence_folder(&folder).join(object));
    let collector = with(&folder, Hands::after(31));
    // The check came first and named it.
    assert_eq!(checked(&collector).0.damaged.len(), 1);
    collector.stop();
    assert!(files(&folder).is_empty());
    assert_eq!(held(&folder), (0, 1, 0));
}

#[test]
fn the_next_round_follows_a_setting_that_was_changed() {
    let (folder, _) = one();
    keeps(&folder, 60);
    let hands = Hands::after(40);
    let collector = with(&folder, hands);
    assert_eq!(files(&folder).len(), 1);
    // Something that cannot be understood is not 30 days, and not the 60.
    for wrong in ["", r#"{"format": 2, "evidence_days": 1}"#] {
        set(&folder, wrong);
        hands.pass(100 * DAY);
        assert_eq!(files(&folder).len(), 1, "{wrong}");
    }
    keeps(&folder, 3650);
    hands.pass(DAY);
    assert_eq!(files(&folder).len(), 1);
    keeps(&folder, 300);
    hands.pass(DAY);
    assert_eq!(files(&folder).len(), 1);
    keeps(&folder, 100);
    hands.pass(DAY);
    assert!(files(&folder).is_empty());
    collector.stop();
    let days = &expiries(&folder)[0]["body"]["retention_days"]["value"];
    assert_eq!(*days, 100);
}

#[test]
fn after_a_clock_that_jumped_ahead_nothing_expires_until_the_next_start() {
    let (folder, _) = one();
    let hands = Hands::after(0);
    let collector = with(&folder, hands);
    hands.set((40 * DAY).cast_signed(), HOUR);
    hands.pass(DAY);
    assert_eq!(files(&folder).len(), 1);
    collector.stop();
    assert!(expiries(&folder).is_empty());
    // A start has nothing to compare with. This limit is published.
    with(&folder, hands).stop();
    assert_eq!(expiries(&folder).len(), 1);
}

/// SEC-RES-004: records are taken while many old files go, and a stop does not
/// wait for the rest.
#[test]
fn a_long_round_holds_nobody_up_and_the_next_start_goes_on_with_it() {
    const MANY: u32 = 400;
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    drop(helper);
    collector.stop();
    many(&folder, MANY);

    let limits = Limits {
        clocks: Some(Hands::after(31)),
        ..patient()
    };
    let collector = try_start(&folder, limits).unwrap();
    let before = files(&folder).len();
    let (mut mine, answer) = collector.launcher(USER);
    assert_eq!(answer, KEPT);
    for n in 2..12 {
        assert_eq!(decide(&mut mine, USER, n, grant()), KEPT);
    }
    let left = files(&folder).len();
    drop(mine);
    collector.stop();
    let stopped = files(&folder).len();
    assert!(left > 0 && stopped > 0, "{before} {left} {stopped}");
    // Each that is gone has its record, and one at most is still to go.
    let gone = MANY as usize + 1 - stopped;
    assert_eq!(expiries(&folder).len(), gone);

    let collector = with(&folder, Hands::after(31));
    collector.stop();
    assert!(files(&folder).is_empty());
    assert_eq!(expiries(&folder).len(), MANY as usize + 1);
    assert_eq!(held(&folder), (0, u64::from(MANY) + 1, 0));
}

/// Stores so many copies of the intent that is there, each with an event ID and
/// a file of its own.
fn many(folder: &Folder, count: u32) {
    let first = intents(folder)[0].clone();
    let (mut store, _) = Store::open(&folder.store()).unwrap();
    for n in 1..=count {
        let content = format!("made up {n}");
        let digest = sha2::Sha256::digest(&content);
        let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let object = format!("{n:032x}");
        let path = evidence_folder(folder).join(&object);
        fs::write(&path, &content).unwrap();
        mode(&path, 0o400);
        let mut record = first.clone();
        record["event_id"] = format!("00000000-0000-4000-8000-{n:012x}").into();
        record["producer"]["sequence"] = (n + 10).into();
        record["ingestion"]["log_position"] = store.next_position().into();
        let evidence = &mut record["body"]["command"]["value"];
        evidence["object"] = object.into();
        evidence["digest"] = format!("sha256:{digest}").into();
        evidence["size_bytes"] = content.len().into();
        store.append(ROOT, &record).unwrap();
    }
}

/// A collector of `hands` that has taken one command, and the name of its
/// evidence. The record has the computer's own time, which to `hands` is the
/// time of a clock that was not set yet.
fn took(folder: &Folder, hands: &'static Hands) -> (Collector, String) {
    let collector = with(folder, hands);
    let mut helper = granted(&collector);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    drop(helper);
    let object = object(intents(folder).last().unwrap());
    (collector, object)
}

fn there(folder: &Folder, object: &str) -> bool {
    evidence_folder(folder).join(object).exists()
}

const AHEAD: i64 = (40 * DAY).cast_signed();

/// SEC-AUD-006: a computer without a battery for its clock was off for 40 days,
/// runs a launch before the time is set, and then sets it. The command is kept
/// for its whole time, also over another start of the collector before the jump
/// or after it.
#[test]
fn a_command_from_before_the_time_was_set_counts_from_the_jump() {
    for restarted in [false, true] {
        let folder = Folder::new();
        let hands = Hands::after(0);
        let (mut collector, object) = took(&folder, hands);
        if restarted {
            collector.stop();
            collector = with(&folder, hands);
        }
        hands.set(AHEAD, HOUR);
        collector.stop();
        // At this start nothing is left to compare with but the log.
        let collector = with(&folder, hands);
        assert!(there(&folder, &object), "{restarted}");
        assert!(matches!(read(&collector, USER), Ok(Content::Given(_))));
        collector.stop();
        let collector = with(&folder, hands);
        hands.pass(29 * DAY);
        assert!(there(&folder, &object));
        hands.pass(2 * DAY);
        assert!(!there(&folder, &object));
        collector.stop();
        assert_eq!(held(&folder), (0, 1, 0));
    }
}

/// The collector ended after the jump and before it recorded it.
#[test]
fn a_jump_that_the_next_start_is_the_first_to_see_counts_the_same() {
    let folder = Folder::new();
    let hands = Hands::after(0);
    let (collector, object) = took(&folder, hands);
    collector.stop();
    hands.moved(AHEAD, HOUR);
    let collector = with(&folder, hands);
    assert!(there(&folder, &object));
    hands.pass(31 * DAY);
    assert!(!there(&folder, &object));
    collector.stop();
    assert_eq!(held(&folder), (0, 1, 0));
}

/// Stores one more intent as if the run of the collector that has just ended had
/// taken it, and gives the name of its evidence.
fn one_more(folder: &Folder) -> String {
    many(folder, 1);
    format!("{:032x}", 1)
}

/// The time of day in 40 days.
fn in_40_days() -> u64 {
    Hands::after(40).0.lock().unwrap().0
}

/// A start of the computer whose time is never set, and another after it. What it
/// recorded waits for a clock that is past the log. What a start with a right
/// time recorded before goes on time.
#[test]
fn what_a_start_in_1970_recorded_waits_for_a_right_time() {
    let folder = Folder::new();
    let (collector, earlier) = took(&folder, Hands::after(0));
    collector.stop();
    with(&folder, Hands::at(2, 1000)).stop();
    let lost_time = one_more(&folder);
    with(&folder, Hands::at(3, 1000)).stop();
    assert!(there(&folder, &earlier) && there(&folder, &lost_time));

    let right = Hands::at(4, in_40_days());
    let collector = with(&folder, right);
    assert!(!there(&folder, &earlier));
    assert!(there(&folder, &lost_time));
    right.pass(29 * DAY);
    assert!(there(&folder, &lost_time));
    right.pass(2 * DAY);
    assert!(!there(&folder, &lost_time));
    collector.stop();
    assert_eq!(held(&folder), (0, 2, 0));
}

#[test]
fn a_start_in_1970_that_sets_its_time_counts_from_then() {
    let folder = Folder::new();
    let (collector, _) = took(&folder, Hands::after(0));
    collector.stop();
    let hands = Hands::at(2, 1000);
    with(&folder, hands).stop();
    let object = one_more(&folder);
    hands.moved(in_40_days().cast_signed() - 1000, HOUR);
    let collector = with(&folder, hands);
    assert!(there(&folder, &object));
    hands.pass(31 * DAY);
    assert!(!there(&folder, &object));
    collector.stop();
    assert_eq!(held(&folder), (0, 2, 0));
}

/// Without the correction its time would be 100 days ahead, and it would stay
/// for 130. **The check of a copy sees the same,** and calls no expiry early.
#[test]
fn a_command_from_a_clock_that_was_ahead_counts_from_when_it_is_set_back() {
    let folder = Folder::new();
    let hands = Hands::after(0);
    let (collector, object) = took(&folder, hands);
    hands.set(-(100 * DAY).cast_signed(), HOUR);
    hands.pass(29 * DAY);
    assert!(there(&folder, &object));
    hands.pass(2 * DAY);
    assert!(!there(&folder, &object));
    collector.stop();
    assert_eq!(held(&folder), (0, 1, 0));
}

/// Each start records both clocks and which start of the computer it is, and a
/// jump between rounds does.
#[test]
fn the_log_says_what_the_clock_does() {
    let folder = Folder::new();
    let hands = Hands::at(7, 2_000_000_000);
    let collector = with(&folder, hands);
    hands.pass(DAY);
    hands.set(AHEAD, HOUR);
    collector.stop();
    let all = folder.records().into_iter();
    let read: Vec<_> = all.filter(|r| r["event_type"] == "clock.read").collect();
    let since = read
        .iter()
        .map(|r| r["body"]["since_boot_ms"]["value"].as_u64().unwrap());
    let since: Vec<_> = since.collect();
    let jumped = 500 + DAY + HOUR;
    assert_eq!(since, [500_000, jumped * 1000]);
    let boot = "00000000-0000-0000-0000-000000000007";
    assert!(read.iter().all(|r| r["body"]["boot_id"]["value"] == boot));
    let times = read.iter().map(|r| &r["ingestion"]["ingested_at"]);
    let times: Vec<_> = times.map(|at| at.as_str().unwrap()).collect();
    let wanted = [
        "2033-05-18T03:33:20.000000000Z",
        "2033-06-28T03:33:20.000000000Z",
    ];
    assert_eq!(times, wanted);
}

/// No round runs beside the check of the evidence, so the check meets no file
/// that goes meanwhile. A jump during the check is on file before the first
/// round.
#[test]
fn the_first_round_waits_for_the_check_and_for_the_log_to_know_of_a_jump() {
    let folder = Folder::new();
    let hands = Hands::after(0);
    let (collector, object) = took(&folder, hands);
    collector.stop();
    let waits = Box::leak(Box::new(AtomicBool::new(true)));
    let limits = Limits {
        check_waits: Some(waits),
        round: Duration::from_millis(1),
        clocks: Some(hands),
        ..patient()
    };
    let read_before = hands.0.lock().unwrap().2;
    let collector = try_start(&folder, limits).unwrap();
    hands.moved(AHEAD, HOUR);
    let readings = || {
        let all = folder.records().into_iter();
        all.filter(|r| r["event_type"] == "clock.read").count()
    };
    let started = Instant::now();
    // Two starts, and the jump.
    while readings() < 3 {
        assert!(started.elapsed() < Duration::from_secs(30), "no reading");
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(hands.0.lock().unwrap().2, read_before, "a round ran");
    waits.store(false, Ordering::SeqCst);
    hands.reach(read_before + 2);
    assert!(there(&folder, &object));
    collector.stop();
}

/// The time of day a year before the computer's own, which the records have.
/// To a collector that reads it, what was recorded before is a year ahead.
fn a_year_behind() -> u64 {
    Hands::after(0).0.lock().unwrap().0 - 365 * DAY
}

/// The clock was a year ahead when a command was recorded, and the computer was
/// switched off before it was set right. The time of day does not catch up, so
/// the command goes by the time that the computer has been on.
#[test]
fn after_a_clock_far_ahead_evidence_goes_by_the_time_that_the_computer_was_on() {
    let folder = Folder::new();
    let (collector, object) = took(&folder, Hands::after(0));
    collector.stop();
    // Five starts of the computer, each a day after the last and read once an
    // hour.
    let mut day = a_year_behind();
    let mut boot = 100;
    let mut on = |hours: u64| {
        boot += 1;
        let next = Hands::at(boot, day + DAY);
        let collector = with(&folder, next);
        for _ in 0..hours {
            next.pass(HOUR);
        }
        collector.stop();
        day = next.0.lock().unwrap().0;
    };
    // 29 days and 23 hours.
    for _ in 0..4 {
        on(7 * 24);
    }
    on(2 * 24 - 1);
    assert!(there(&folder, &object));
    on(1);
    assert!(!there(&folder, &object));
    assert_eq!(held(&folder), (0, 1, 0));
}

/// Never on for a whole hour, so nothing is ever counted: the published limit.
#[test]
fn a_computer_that_is_never_on_for_an_hour_counts_no_time() {
    let folder = Folder::new();
    let (collector, object) = took(&folder, Hands::after(0));
    collector.stop();
    set(&folder, r#"{"format": 1, "evidence_days": 1}"#);
    let day = a_year_behind();
    for boot in 0..50 {
        let next = Hands::at(200 + boot, day + u64::try_from(boot).unwrap() * DAY);
        let collector = with(&folder, next);
        next.pass(HOUR - 1);
        collector.stop();
    }
    assert!(there(&folder, &object));
    let readings = folder.records().into_iter();
    let readings = readings.filter(|r| r["event_type"] == "clock.read");
    // One for each start and no more.
    assert_eq!(readings.count(), 51);
}

/// Clocks that fail when a round reads them, and say that they did.
#[derive(Debug)]
struct Broken(std::sync::atomic::AtomicBool);

impl Clocks for Broken {
    fn read(&self) -> (Duration, Duration) {
        self.0.store(true, Ordering::SeqCst);
        panic!("made to fail");
    }

    fn look(&self) -> (Duration, Duration) {
        (Duration::from_secs(1_767_225_600), Duration::from_secs(500))
    }

    fn boot(&self) -> u128 {
        1
    }
}

/// SEC-AUD-004, SEC-AUD-006: if the thread that lets evidence expire fails, the
/// collector says that it has failed. A stop still ends its session, and says
/// that a thread failed.
#[test]
fn a_collector_whose_expiry_failed_still_ends_its_session() {
    let folder = Folder::new();
    let clocks: &'static Broken = Box::leak(Box::new(Broken(false.into())));
    let limits = Limits {
        clocks: Some(clocks),
        ..patient()
    };
    let collector = try_start(&folder, limits).unwrap();
    let started = Instant::now();
    while !clocks.0.load(Ordering::SeqCst) {
        assert!(started.elapsed() < Duration::from_secs(30), "no round");
        thread::sleep(Duration::from_millis(1));
    }
    while !collector.running.failed() {
        assert!(started.elapsed() < Duration::from_secs(30), "not failed");
        thread::sleep(Duration::from_millis(1));
    }
    assert!(collector.running.stop().is_err());
    let records = folder.records();
    assert_eq!(
        records.last().unwrap()["event_type"],
        "producer.epoch_closed"
    );
    assert!(folder.report().complete());
}

/// SEC-AUD-006: a collector whose check has ended and whose rounds go on has not
/// failed.
#[test]
fn a_collector_whose_rounds_go_on_has_not_failed() {
    let folder = Folder::new();
    let hands = Hands::after(0);
    // It returns after a whole round, which follows the check.
    let collector = with(&folder, hands);
    assert!(collector.running.compared.as_ref().unwrap().get().is_some());
    hands.pass(0);
    assert!(!collector.running.failed());
    collector.stop();
}

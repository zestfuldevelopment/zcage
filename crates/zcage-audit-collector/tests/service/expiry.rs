//! SEC-AUD-006: evidence expires once it is older than the setting says, and the
//! store says so. The clocks are made up, so no test waits for time to pass.

use super::*;
use std::sync::Mutex;
use zcage_audit_collector::expiry::Clocks;
use zcage_protocol::message::audit::{Connection, Content};

const DAY: u64 = 86_400;
const HOUR: u64 = 3600;

/// The two clocks of a round, in seconds, and how often they were read.
#[derive(Debug)]
struct Hands(Mutex<(u64, u64, u64)>);

impl Clocks for Hands {
    fn read(&self) -> (Duration, Duration) {
        let mut hands = self.0.lock().unwrap();
        hands.2 += 1;
        (Duration::from_secs(hands.0), Duration::from_secs(hands.1))
    }
}

impl Hands {
    /// `days` from now, by when all that a test records is older than `days`
    /// and not yet a day older.
    fn after(days: u64) -> &'static Hands {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let day = now.as_secs() + 1000 + days * DAY;
        Box::leak(Box::new(Hands(Mutex::new((day, 500, 0)))))
    }

    /// Both clocks go on, and a round that saw it has ended.
    fn pass(&self, seconds: u64) {
        self.set(seconds.cast_signed(), seconds);
    }

    /// The first by `day`, the second by `uptime`. A round reads the clocks when
    /// it begins, so the second reading from now follows a whole round.
    fn set(&self, day: i64, uptime: u64) {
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

fn read(collector: &Collector, user: u32) -> Result<Content, Why> {
    collector.user.store(user, Ordering::SeqCst);
    let mut asker = Connection::open(connect(&collector.launcher)).unwrap();
    asker.read(0x100).unwrap()
}

/// What the check of a copy says: kept, expired, lost.
fn held(folder: &Folder) -> (u64, u64, usize) {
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

    // Another start changes nothing, and the check says expired and not lost.
    with(&folder, Hands::after(200)).stop();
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

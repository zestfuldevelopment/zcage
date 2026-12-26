//! SEC-AUD-006: the command of an intent is kept as evidence before the record,
//! and without evidence there is no intent. Every command and key is made up.

use super::*;
use serde_json::Value;
use sha2::Digest;
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use zcage_audit_collector::evidence::Bound;
use zcage_audit_collector::records;
use zcage_audit_store::{Held, check_evidence};

#[path = "expiry.rs"]
pub(super) mod expiry;

const COMMAND: &[&str] = &["/made-up-program", "made-up-argument"];
const ANOTHER: &[&str] = &["/made-up-program", "another-argument"];
const OTHER: u32 = 1002;
const REFUSED_FOR_EVIDENCE: Answer = Answer::Refused(Why::EvidenceUnavailable);

fn redacted(command: &[&str]) -> Redacted {
    let all = command.iter().map(|&a| a.to_owned()).collect();
    Redacted::of(&Command::new(all).unwrap())
}

/// The helper's intent of `command`, as its record 2, for `user`'s grant.
fn message(user: u32, command: &[&str]) -> Said {
    let Event::Outcome { launch, .. } = outcome(2, 0) else {
        unreachable!()
    };
    let event = Event::Intent {
        launch: Launched {
            caller: user,
            rules: vec![Label::new("rule-read").unwrap()],
            ..launch
        },
        profile: Label::new("explorer").unwrap(),
        decisions: vec![id(user, 2)],
        command: redacted(command),
        limits: crate::LIMITS,
    };
    said(2 << 32, 2, event)
}

/// A collector that has kept `USER`'s grant, and the helper's connection to it.
fn ready(folder: &Folder) -> (Collector, UnixStream) {
    let collector = try_start(folder, patient()).unwrap();
    let helper = granted(&collector);
    (collector, helper)
}

fn granted(collector: &Collector) -> UnixStream {
    let helper = started_helper(collector);
    let (mut mine, _) = collector.launcher(USER);
    assert_eq!(decide(&mut mine, USER, 2, grant()), KEPT);
    helper
}

fn send(helper: &mut UnixStream, said: &Said) -> Answer {
    tell(helper, said).unwrap()
}

fn intents(folder: &Folder) -> Vec<Value> {
    let all = folder.records().into_iter();
    all.filter(|r| r["event_type"] == "launch.intent").collect()
}

fn evidence_folder(folder: &Folder) -> PathBuf {
    folder.0.join("ev")
}

pub(crate) fn files(folder: &Folder) -> BTreeSet<String> {
    let entries = fs::read_dir(evidence_folder(folder)).unwrap();
    entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect()
}

fn object(record: &Value) -> String {
    record["body"]["command"]["value"]["object"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn store_id(folder: &Folder) -> u128 {
    let format = fs::read_to_string(folder.store().join("format")).unwrap();
    let id = format.lines().last().unwrap().strip_prefix("store ");
    u128::from_str_radix(id.unwrap(), 16).unwrap()
}

/// What the evidence of `record` holds, opened as `user`'s.
fn opened(folder: &Folder, record: &Value, user: u32) -> Vec<u8> {
    let bound = Bound {
        store: store_id(folder),
        evidence: u128::from_str_radix(&object(record), 16).unwrap(),
        intent: 2 << 32,
        user,
    };
    folder.evidence().read(&bound).unwrap()
}

fn content(command: &[&str]) -> Vec<u8> {
    records::evidence(&redacted(command))
        .to_string()
        .into_bytes()
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Changes one byte of a file that only the owner may read.
fn flip(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    mode(path, 0o600);
    fs::write(path, bytes).unwrap();
    mode(path, 0o400);
}

/// The file of the current key.
fn key(folder: &Folder) -> PathBuf {
    let keys = folder.0.join("keys");
    let current = fs::read_to_string(keys.join("current")).unwrap();
    keys.join(format!("key-{}", current.trim()))
}

#[test]
fn the_record_names_the_evidence_of_its_command() {
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    drop(helper);
    collector.stop();

    let [record] = &intents(&folder)[..] else {
        panic!("not one intent")
    };
    let object = object(record);
    assert_eq!(files(&folder), BTreeSet::from([object.clone()]));
    let file = fs::read(evidence_folder(&folder).join(&object)).unwrap();
    let digest: [u8; 32] = sha2::Sha256::digest(&file).into();
    let wanted = records::reference(
        store_id(&folder),
        u128::from_str_radix(&object, 16).unwrap(),
        &digest,
        file.len() as u64,
        &redacted(COMMAND),
    );
    assert_eq!(record["body"]["command"], wanted);
    assert_eq!(opened(&folder, record, USER), content(COMMAND));
    // Neither the record nor the file holds an argument in the clear.
    let mut held = file;
    for entry in fs::read_dir(folder.store()).unwrap() {
        held.extend(fs::read(entry.unwrap().path()).unwrap());
    }
    for argument in COMMAND {
        let found = held
            .windows(argument.len())
            .any(|w| w == argument.as_bytes());
        assert!(!found, "{argument}");
    }
}

/// No evidence, no launch: nothing of the intent is written, so the same one is
/// taken once the cause is gone. The rest is recorded as before.
#[test]
fn without_evidence_there_is_no_intent() {
    type Change = fn(&Folder);
    let cases: [(&str, Change, Change); 6] = [
        (
            "no current key",
            |f| fs::rename(f.0.join("keys/current"), f.0.join("was")).unwrap(),
            |f| fs::rename(f.0.join("was"), f.0.join("keys/current")).unwrap(),
        ),
        ("a damaged key", |f| flip(&key(f)), |f| flip(&key(f))),
        (
            "keys open to others",
            |f| mode(&f.0.join("keys"), 0o750),
            |f| mode(&f.0.join("keys"), 0o700),
        ),
        (
            "no evidence folder",
            |f| fs::rename(f.0.join("ev"), f.0.join("was")).unwrap(),
            |f| fs::rename(f.0.join("was"), f.0.join("ev")).unwrap(),
        ),
        (
            "an evidence folder that cannot be written",
            |f| mode(&f.0.join("ev"), 0o500),
            |f| mode(&f.0.join("ev"), 0o700),
        ),
        (
            "an evidence folder open to others",
            |f| mode(&f.0.join("ev"), 0o750),
            |f| mode(&f.0.join("ev"), 0o700),
        ),
    ];
    for (what, broken, mended) in cases {
        let folder = Folder::new();
        let (collector, mut helper) = ready(&folder);
        broken(&folder);
        let intent = message(USER, COMMAND);
        assert_eq!(send(&mut helper, &intent), REFUSED_FOR_EVIDENCE, "{what}");
        assert!(intents(&folder).is_empty(), "{what}");
        let (mut mine, _) = collector.launcher(USER);
        assert_eq!(decide(&mut mine, USER, 3, grant()), KEPT, "{what}");

        mended(&folder);
        assert!(files(&folder).is_empty(), "{what}");
        assert_eq!(send(&mut helper, &intent), KEPT, "{what}");
        assert_eq!(intents(&folder).len(), 1, "{what}");
        drop((helper, mine));
        collector.stop();
    }
}

#[test]
fn an_intent_sent_again_is_compared_with_its_evidence() {
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    let first = message(USER, COMMAND);
    let second = message(USER, ANOTHER);
    assert_eq!(send(&mut helper, &first), KEPT);
    assert_eq!(send(&mut helper, &first), KEPT);
    assert_eq!(files(&folder).len(), 1);
    assert_eq!(intents(&folder).len(), 1);

    // Another command is another record, with evidence of its own.
    assert_eq!(send(&mut helper, &second), Answer::Conflicting);
    let [one, two] = &intents(&folder)[..] else {
        panic!("not two intents")
    };
    assert_eq!(files(&folder), BTreeSet::from([object(one), object(two)]));
    assert_eq!(opened(&folder, one, USER), content(COMMAND));
    assert_eq!(opened(&folder, two, USER), content(ANOTHER));
    drop(helper);
    collector.stop();

    // After a restart no grant is held, and both are still found as stored.
    let collector = try_start(&folder, patient()).unwrap();
    let mut helper = started_helper(&collector);
    assert_eq!(send(&mut helper, &first), KEPT);
    assert_eq!(send(&mut helper, &second), KEPT);
    // One that is not stored is refused, and nothing is written for it.
    let third = message(USER, &["/made-up-program", "third-argument"]);
    assert_eq!(send(&mut helper, &third), REFUSED);
    assert_eq!(files(&folder).len(), 2);
    assert_eq!(intents(&folder).len(), 2);
    drop(helper);
    collector.stop();
}

/// Saying `EvidenceUnavailable` would tell the helper that nothing was written,
/// and free a sequence number that is taken.
#[test]
fn a_stored_intent_is_never_refused_for_its_evidence() {
    type Change = fn(&Folder, &str);
    let cases: [(&str, Change); 3] = [
        ("lost", |f, object| {
            fs::remove_file(f.0.join("ev").join(object)).unwrap();
        }),
        ("damaged", |f, object| flip(&f.0.join("ev").join(object))),
        ("its key is gone", |f, _| fs::remove_file(key(f)).unwrap()),
    ];
    for (what, broken) in cases {
        let folder = Folder::new();
        let (collector, mut helper) = ready(&folder);
        let first = message(USER, COMMAND);
        assert_eq!(send(&mut helper, &first), KEPT);
        broken(&folder, &object(&intents(&folder)[0]));
        assert_eq!(send(&mut helper, &first), KEPT, "{what}");
        // The published limit: another command is not seen.
        assert_eq!(send(&mut helper, &message(USER, ANOTHER)), KEPT, "{what}");
        // What the record holds in the clear is still compared.
        let later = Said {
            at: first.at + Duration::from_secs(1),
            ..first
        };
        assert_eq!(send(&mut helper, &later), Answer::Conflicting, "{what}");
        assert_eq!(intents(&folder).len(), 2, "{what}");
        drop(helper);
        collector.stop();
    }
}

/// With two intents under one ID and neither evidence to be opened, each sent
/// again is still the one that is stored: nothing is added, and it is not said
/// to be unwritten, also once no grant is held.
#[test]
fn each_of_two_stored_intents_is_found_when_neither_evidence_opens() {
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    let first = message(USER, COMMAND);
    let second = Said {
        at: first.at + Duration::from_secs(1),
        ..message(USER, ANOTHER)
    };
    assert_eq!(send(&mut helper, &first), KEPT);
    assert_eq!(send(&mut helper, &second), Answer::Conflicting);
    fs::remove_file(key(&folder)).unwrap();
    for one in [&first, &second] {
        assert_eq!(send(&mut helper, one), KEPT);
    }
    drop(helper);
    collector.stop();
    let collector = try_start(&folder, patient()).unwrap();
    let mut helper = started_helper(&collector);
    for one in [&first, &second] {
        assert_eq!(send(&mut helper, one), KEPT);
    }
    assert_eq!(intents(&folder).len(), 2);
    drop(helper);
    collector.stop();
}

/// The stored evidence opens and holds another command, and there is no key for
/// new evidence. The record cannot be kept, and the ID is taken.
#[test]
fn another_command_that_cannot_be_kept_is_not_said_to_be_unwritten() {
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    fs::remove_file(folder.0.join("keys/current")).unwrap();
    let not_kept = Answer::Refused(Why::NotKept);
    assert_eq!(send(&mut helper, &message(USER, ANOTHER)), not_kept);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    assert_eq!(intents(&folder).len(), 1);
    drop(helper);
    collector.stop();
}

/// Evidence is bound to one user. An intent for another one under the same ID
/// does not take it over.
#[test]
fn another_users_launch_has_evidence_of_its_own() {
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    let (mut theirs, _) = collector.launcher(OTHER);
    assert_eq!(decide(&mut theirs, OTHER, 2, grant()), KEPT);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    let answer = send(&mut helper, &message(OTHER, COMMAND));
    assert_eq!(answer, Answer::Conflicting);
    let [mine, their] = &intents(&folder)[..] else {
        panic!("not two intents")
    };
    assert_ne!(object(mine), object(their));
    assert_eq!(opened(&folder, their, OTHER), content(COMMAND));
    drop((helper, theirs));
    collector.stop();
}

/// What the check at the start found, once it is done, and how many it took as
/// expired.
fn checked(collector: &Collector) -> (Held, u64) {
    match collector.running.compared.as_ref().unwrap().wait() {
        Compared::Done(held) => (held.clone(), held.expired),
        other => panic!("{other:?}"),
    }
}

/// A collector whose check of the evidence reads no file until the test lets
/// it.
fn held_back(folder: &Folder) -> (Collector, &'static AtomicBool) {
    let waits = Box::leak(Box::new(AtomicBool::new(true)));
    let limits = Limits {
        check_waits: Some(waits),
        ..patient()
    };
    (try_start(folder, limits).unwrap(), waits)
}

/// Records are taken while the evidence is still being read, a file that a new
/// intent writes meanwhile is not called one that no record names, and a stop
/// does not wait for the rest.
#[test]
fn connections_are_taken_while_the_evidence_is_checked_and_a_stop_does_not_wait() {
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    drop(helper);
    collector.stop();

    let (collector, waits) = held_back(&folder);
    let mut helper = started_helper(&collector);
    let (mut theirs, _) = collector.launcher(OTHER);
    assert_eq!(decide(&mut theirs, OTHER, 2, grant()), KEPT);
    let mut second = message(OTHER, COMMAND);
    (second.event_id, second.sequence) = (3 << 32, 3);
    assert_eq!(send(&mut helper, &second), KEPT);
    let compared = collector.running.compared.clone().unwrap();
    assert!(compared.get().is_none(), "checked while it was held back");
    waits.store(false, Ordering::SeqCst);
    let (held, _) = checked(&collector);
    assert_eq!(held.kept, 1, "{held:?}");
    assert!(held.intact() && held.unnamed.is_empty(), "{held:?}");
    drop((helper, theirs));
    collector.stop();

    let (collector, _) = held_back(&folder);
    let compared = collector.running.compared.clone().unwrap();
    assert_eq!(collector.launcher(USER).1, KEPT);
    let asked = Instant::now();
    collector.stop();
    assert!(asked.elapsed() < Duration::from_secs(30));
    assert!(matches!(compared.get(), Some(Compared::Stopped)));
}

/// A file that is gone is not lost if the store says that it expired.
#[test]
fn evidence_whose_expiry_is_recorded_is_not_called_lost() {
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    drop(helper);
    collector.stop();
    let object = object(&intents(&folder)[0]);
    fs::remove_file(evidence_folder(&folder).join(&object)).unwrap();
    let found = || {
        let collector = try_start(&folder, patient()).unwrap();
        let (held, expired) = checked(&collector);
        collector.stop();
        (held.lost.len(), expired)
    };
    assert_eq!(found(), (1, 0));
    let fixture = include_str!("../../../../fixtures/audit/accept/collector-evidence-expired.json");
    let mut record: Value = serde_json::from_str(fixture).unwrap();
    let (mut store, _) = Store::open(&folder.store()).unwrap();
    record["body"]["evidence"]["value"]["object"] = object.into();
    record["ingestion"]["log_position"] = store.next_position().into();
    store.append(ROOT, &record).unwrap();
    drop(store);
    assert_eq!(found(), (0, 1));
}

/// The collector looks at the evidence when it starts, and the check of a copy
/// says the same.
#[test]
fn evidence_is_checked_against_the_records() {
    let folder = Folder::new();
    let (collector, mut helper) = ready(&folder);
    assert_eq!(send(&mut helper, &message(USER, COMMAND)), KEPT);
    drop(helper);
    collector.stop();
    let object = object(&intents(&folder)[0]);
    let held = || check_evidence(&folder.store(), &evidence_folder(&folder)).unwrap();
    let at_start = || {
        let collector = try_start(&folder, patient()).unwrap();
        let held = checked(&collector).0;
        collector.stop();
        held
    };
    let (report, found) = held();
    assert_eq!(report, folder.report());
    assert!(found.intact() && found.unnamed.is_empty(), "{found:?}");
    assert_eq!((found.kept, at_start().kept), (1, 1));

    // As a crash between the evidence and its record leaves it: no record is
    // without its evidence, and the file that no record names is found.
    let left = folder
        .evidence()
        .keep(store_id(&folder), 7, USER, &content(COMMAND))
        .unwrap();
    let left = format!("{:032x}", left.evidence);
    let found = held().1;
    assert!(found.intact(), "{found:?}");
    assert_eq!(found.unnamed, std::slice::from_ref(&left));
    assert_eq!(at_start().unnamed, std::slice::from_ref(&left));
    fs::remove_file(evidence_folder(&folder).join(&left)).unwrap();

    flip(&evidence_folder(&folder).join(&object));
    let (report, found) = held();
    assert_eq!(found.damaged.len(), 1, "{found:?}");
    assert_eq!(found.damaged[0].object, object);
    // Beside the sessions, which it does not touch.
    assert_eq!(report, folder.report());
    assert!(!found.intact(), "{found:?}");
    assert_eq!(at_start().damaged, found.damaged);

    fs::remove_file(evidence_folder(&folder).join(&object)).unwrap();
    let found = held().1;
    assert_eq!(found.lost.len(), 1, "{found:?}");
    assert_eq!(found.lost[0].object, object);
    assert_eq!(at_start().lost, found.lost);

    fs::remove_dir(evidence_folder(&folder)).unwrap();
    let collector = try_start(&folder, patient()).unwrap();
    let found = collector.running.compared.as_ref().unwrap().wait();
    assert!(matches!(found, Compared::Failed(_)), "{found:?}");
    let answer = collector.launcher(USER).1;
    assert_eq!(answer, KEPT);
    collector.stop();
    assert_eq!(intents(&folder).len(), 1);
}

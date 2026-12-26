//! Writing a store (SEC-AUD-004, SEC-AUD-008, SEC-CFG-002). Faults that need the
//! writer's insides are tested beside it.

#![cfg(unix)]

mod common;

use common::*;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use zcage_audit_store::{Appended, Error, MAX_RECORD, Store, check};

/// The next segment waits in the folder as `new-file`, where space can be taken
/// in advance.
const WAITING: usize = if cfg!(target_os = "linux") { 1 } else { 0 };

fn made() -> Folder {
    let dir = Folder::new();
    Store::init(&dir.0).unwrap();
    dir
}

fn open(dir: &Folder) -> Store {
    Store::open(&dir.0).unwrap().0
}

/// Stores each record at the next position.
fn keep(store: &mut Store, records: &[(u32, R)]) {
    for (sender, r) in records {
        let at = store.next_position();
        let done = store.append(*sender, &r.at(at)).unwrap();
        assert_eq!(done, Appended::Stored(at));
    }
}

#[test]
fn a_new_store_is_private_and_empty() {
    let dir = made();
    let mode = |path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(dir.0.clone()), 0o700);
    assert_eq!(mode(dir.join("format")), 0o600);
    let (mut store, report) = Store::open(&dir.0).unwrap();
    // It holds nothing that could be complete.
    assert!(!report.complete() && report.records == 0);
    keep(&mut store, &session(1, 1));
    assert_eq!(mode(dir.join(FIRST)), 0o600);
}

#[test]
fn only_init_makes_a_store_and_only_from_nothing() {
    let dir = Folder::new();
    let absent = dir.join("store");
    assert!(matches!(Store::open(&absent), Err(Error::Unknown(_))));
    assert!(!absent.exists());
    assert!(matches!(Store::open(&dir.0), Err(Error::Unknown(_))));
    assert!(files(&dir.0).is_empty());

    fs::write(dir.join("something"), "kept").unwrap();
    assert!(matches!(Store::init(&dir.0), Err(Error::Unknown(_))));
    assert_eq!(files(&dir.0).len(), 1);

    Store::init(&absent).unwrap();
    let mode = fs::metadata(&absent).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(Store::open(&absent).is_ok());
}

#[test]
fn what_is_written_is_the_documented_format() {
    let dir = made();
    let records = collected(100, 100, session(1, 1));
    keep(&mut open(&dir), &records);
    let written = files(&dir.0);
    // The same, with this store's own ID.
    let id = &written["format"][written["format"].len() - 33..][..32];
    let mut expected = written[FIRST][..HEADER].to_vec();
    assert_eq!(&expected[..12], b"zcageseg\0\0\0\x01");
    let hex: String = expected[12..28]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex.as_bytes(), id);
    let all = frames(&records, 1);
    all.iter().for_each(|f| expected.extend_from_slice(f));
    assert_eq!(written[FIRST], expected);
    assert!(check(&dir.0).unwrap().complete());
}

/// SEC-RES-004: the ID and the last position are read without opening the
/// store, also while it is being written.
#[test]
fn the_last_position_is_the_last_that_was_given_out() {
    let dir = made();
    let position = || zcage_audit_store::position(&dir.0).unwrap();
    let id = zcage_audit_store::identity(&dir.0).unwrap();
    assert_eq!(position(), (id, 0));
    let mut store = open(&dir);
    keep(
        &mut store,
        &[
            (OWNER, launcher(1, 1, 1, STARTED)),
            (OWNER, launcher(2, 2, 1, STARTED)),
        ],
    );
    assert_eq!(position(), (id, 2));
    drop(store);
    assert_eq!(position(), (id, 2));
}

#[test]
fn a_record_sent_again_is_not_written_again() {
    let dir = made();
    let r = launcher(1, 1, 1, STARTED);
    let mut store = open(&dir);
    assert_eq!(store.append(OWNER, &r.at(1)).unwrap(), Appended::Stored(1));
    let before = files(&dir.0);

    // Sent again, so built again: a later position, and members in any order.
    let again = r.at(2);
    assert_eq!(store.append(OWNER, &again).unwrap(), Appended::Again(1));
    let text = again.to_string();
    let reordered: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(store.append(OWNER, &reordered).unwrap(), Appended::Again(1));
    drop(store);

    let mut store = open(&dir);
    assert_eq!(store.append(OWNER, &r.at(2)).unwrap(), Appended::Again(1));
    assert_eq!(files(&dir.0), before);
}

#[test]
fn another_record_under_the_same_id_is_kept() {
    let dir = made();
    let mut store = open(&dir);
    let first = launcher(1, 1, 1, STARTED).at(1);
    store.append(OWNER, &first).unwrap();
    let mut other = launcher(1, 1, 1, STARTED).at(2);
    other["body"] = json!({ "changed": true });
    let done = store.append(OWNER, &other).unwrap();
    assert_eq!(done, Appended::Conflicting(2));
    // What is there is answered without asking, also if it differs in
    // `ingestion` only. What is not there is written only if allowed.
    for held in [&first, &launcher(1, 1, 1, STARTED).at(9)] {
        let done = store.append_if(OWNER, held, |_| panic!("it was asked"));
        assert_eq!(done.unwrap(), Appended::Again(1));
    }
    let mut third = launcher(1, 1, 1, STARTED).at(3);
    third["body"] = json!({ "changed": false });
    let done = store.append_if(OWNER, &third, |_| false);
    assert_eq!(done.unwrap(), Appended::Refused);
    assert_eq!(store.next_position(), 3);

    // Another user's record under that ID conflicts with nothing.
    let third = launcher(1, 1, 1, STARTED).at(3);
    let done = store.append(OWNER + 1, &third).unwrap();
    assert_eq!(done, Appended::Stored(3));
    let id = first["event_id"].as_str().unwrap();
    assert!(store.disputed(OWNER, id));
    assert!(!store.disputed(OWNER + 1, id));
    drop(store);
    let report = check(&dir.0).unwrap();
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(report.conflicts[0].sender, OWNER);
    // It stands after the store is opened again.
    assert!(open(&dir).disputed(OWNER, id));
}

#[test]
fn a_record_that_the_store_does_not_take_writes_nothing() {
    let dir = made();
    let mut store = open(&dir);
    let good = launcher(1, 1, 1, STARTED);
    let mut bad = vec![good.at(2), json!({}), json!("text")];
    for (pointer, value) in [
        ("/schema_version", json!("zcage.audit/v2")),
        ("/event_id", json!("")),
        ("/event_id", json!("x".repeat(129))),
        ("/producer/sequence", json!(0)),
        ("/ingestion", json!(null)),
    ] {
        let mut record = good.at(1);
        *record.pointer_mut(pointer).unwrap() = value;
        bad.push(record);
    }
    let mut long = good.at(1);
    long["body"] = "x".repeat(MAX_RECORD).into();
    bad.push(long);
    for record in &bad {
        let done = store.append(OWNER, record);
        assert!(matches!(done, Err(Error::Record(_))), "{done:?}");
    }
    assert_eq!(files(&dir.0).len(), 1 + WAITING);
    assert_eq!(store.next_position(), 1);
}

#[test]
fn after_a_cut_the_bytes_are_kept_and_the_next_record_goes_elsewhere() {
    let dir = made();
    let records = session(1, 1);
    keep(&mut open(&dir), &records);
    let whole = fs::read(dir.join(FIRST)).unwrap();
    let cut = whole[..whole.len() - 7].to_vec();
    fs::write(dir.join(FIRST), &cut).unwrap();

    let (mut store, report) = Store::open(&dir.0).unwrap();
    assert_eq!(report.records, 2);
    assert_eq!(report.interrupted.len(), 1);
    assert_eq!(files(&dir.0).len(), 2 + WAITING, "opening writes no record");
    // The producer had no answer, so it sends the record again.
    keep(&mut store, &[(OWNER, launcher(3, 1, 3, CLOSED))]);
    drop(store);
    assert_eq!(fs::read(dir.join(FIRST)).unwrap(), cut);

    let (mut store, report) = Store::open(&dir.0).unwrap();
    assert_eq!((report.records, report.interrupted.len()), (3, 1));
    assert!(report.sessions[0].complete() && report.missing.is_empty());
    assert!(!report.complete());
    keep(&mut store, &session(11, 2));
    drop(store);
    let found = files(&dir.0).len();
    assert_eq!(found, 3 + WAITING, "a clean segment is gone on with");
}

#[test]
fn a_file_left_half_made_holds_nothing() {
    let dir = made();
    fs::write(dir.join("new-file"), "half a header").unwrap();
    let (mut store, report) = Store::open(&dir.0).unwrap();
    assert!(report.interrupted.is_empty() && report.records == 0);
    keep(&mut store, &session(1, 1));
    // What was left is not in the segment that waits now.
    let waits = files(&dir.0).remove("new-file");
    assert_eq!(waits, cfg!(target_os = "linux").then(Vec::new));
}

#[test]
fn one_process_writes_and_any_may_check() {
    let dir = made();
    let mut store = open(&dir);
    assert!(matches!(Store::open(&dir.0), Err(Error::InUse)));
    keep(&mut store, &session(1, 1));
    assert_eq!(check(&dir.0).unwrap().records, 3);
    drop(store);
    assert!(Store::open(&dir.0).is_ok());
}

#[test]
fn a_store_that_is_not_understood_is_left_as_it_is() {
    let newer = format_text().replace("store 1", "store 2");
    for damage in [
        ("format", newer.into_bytes()),
        ("format", b"unreadable".to_vec()),
        (FIRST, b"not a segment".to_vec()),
        ("other", Vec::new()),
    ] {
        let dir = made();
        keep(&mut open(&dir), &session(1, 1));
        // Without the next segment that waits, a file that opening makes shows.
        let _ = fs::remove_file(dir.join("new-file"));
        fs::write(dir.join(damage.0), damage.1).unwrap();
        let before = files(&dir.0);
        let opened = Store::open(&dir.0).map(|_| ());
        assert!(
            matches!(opened, Err(Error::Unknown(_) | Error::Unreadable(_))),
            "{opened:?}"
        );
        assert_eq!(files(&dir.0), before);
    }
}

#[test]
fn every_accepted_fixture_can_be_kept() {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/audit/accept");
    let dir = made();
    let mut store = open(&dir);
    let mut count = 0;
    for entry in fs::read_dir(fixtures).unwrap() {
        let text = fs::read(entry.unwrap().path()).unwrap();
        let mut record: Value = serde_json::from_slice(&text).unwrap();
        record["ingestion"]["log_position"] = store.next_position().into();
        store.append(OWNER, &record).unwrap();
        count += 1;
    }
    drop(store);
    assert!(count > 30);
    assert!(check(&dir.0).is_ok());
}

/// Writing into it would take away the only sign that its records are gone.
#[test]
fn a_segment_found_without_a_record_is_not_written_to() {
    let dir = made();
    let mut store = open(&dir);
    keep(&mut store, &collected(100, 100, session(1, 1)));
    drop(store);
    let segment = dir.join(FIRST);
    let bytes = fs::read(&segment).unwrap();
    fs::write(&segment, &bytes[..HEADER]).unwrap();
    let mut store = open(&dir);
    keep(&mut store, &collected(200, 200, session(21, 3)));
    drop(store);
    assert_eq!(fs::read(&segment).unwrap().len(), HEADER);
    let report = check(&dir.0).unwrap();
    assert_eq!(report.empty_segments, [1]);
    assert!(!report.complete());
}

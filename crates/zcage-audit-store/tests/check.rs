//! What a check of a store, or of a copy of one, says (SEC-AUD-004,
//! SEC-AUD-008, SEC-CFG-002). The stores here are made by hand, so these run on
//! every host.

mod common;

use common::*;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use zcage_audit_store::{Error, MAX_RECORD, Report, check};

fn checked(dir: &Folder) -> Report {
    check(&dir.0).unwrap()
}

/// The check refuses, and no file changes.
fn refused(dir: &Path) -> Error {
    let before = files(dir);
    let error = check(dir).unwrap_err();
    assert_eq!(files(dir), before);
    error
}

fn append(path: &Path, bytes: &[u8]) {
    let mut all = fs::read(path).unwrap();
    all.extend_from_slice(bytes);
    fs::write(path, all).unwrap();
}

#[test]
fn closed_sessions_inside_a_collectors_are_complete() {
    let report = checked(&store_of(&collected(100, 100, session(1, 1))));
    assert!(report.complete(), "{report}");
    assert_eq!((report.records, report.sessions.len()), (5, 2));
    assert_eq!(report.to_string(), "complete. Records: 5. Sessions: 2.\n");
}

#[test]
fn a_store_without_a_session_of_the_collectors_is_never_complete() {
    let emptied = store_of(&collected(100, 100, session(1, 1)));
    fs::remove_file(emptied.join(FIRST)).unwrap();
    let new = store(&[]);
    let launcher_only = store_of(&session(1, 1));
    for dir in [emptied, new, launcher_only] {
        let report = checked(&dir);
        assert!(!report.complete(), "{report}");
        let text = report.to_string();
        assert!(text.starts_with("not complete"), "{text}");
        assert!(text.contains("no session of the collector's"), "{text}");
    }
}

/// The matrix row for SEC-AUD-008. None of these leaves a gap in a sequence.
#[test]
fn a_session_without_its_end_is_incomplete() {
    for keep in [2, 1] {
        // The closing record alone, then with the records before it.
        let report = checked(&store_of(&session(1, 1)[..keep]));
        let only = &report.sessions[0];
        assert!(!report.complete() && !only.complete() && !only.closed);
        assert!(only.missing.is_empty() && report.missing.is_empty());
        assert!(report.to_string().contains("has no end"), "{report}");
    }
}

#[test]
fn a_record_cut_from_the_middle_leaves_two_gaps() {
    let mut frames = frames(&session(1, 1), 1);
    frames.remove(1);
    let report = checked(&store(&frames));
    assert_eq!(report.missing, [(2, 2)]);
    assert_eq!(report.sessions[0].missing, [(2, 2)]);
    assert!(!report.complete());
}

#[test]
fn a_missing_segment_leaves_a_gap() {
    // The third segment of a store whose second one is gone.
    let dir = store_of(&collected(100, 100, session(1, 1)));
    let third = frames(&session(11, 2), 9);
    let mut segment = header(3, 9, 0);
    third.iter().for_each(|f| segment.extend_from_slice(f));
    fs::write(dir.join("segment-0000000000000003"), segment).unwrap();
    let report = checked(&dir);
    assert_eq!(report.missing, [(6, 8)]);
    assert!(report.sessions.iter().all(|s| s.complete()) && !report.complete());
}

#[test]
fn an_empty_segment_says_how_far_the_log_had_got() {
    let dir = store_of(&session(1, 1));
    let claimed = fs::read(dir.join(FIRST)).unwrap().len() as u64;
    fs::write(dir.join(SECOND), header(2, 6, claimed)).unwrap();
    assert_eq!(checked(&dir).missing, [(4, 5)]);
}

#[test]
fn a_log_position_that_goes_back_is_reported() {
    let mut records = frames(&collected(100, 100, session(1, 1)), 1);
    records.extend(frames(&session(11, 2), 1));
    let report = checked(&store(&records));
    assert_eq!(report.misplaced, [1, 2, 3]);
    assert!(report.missing.is_empty() && !report.complete());
}

#[test]
fn records_cut_from_an_older_segment_leave_a_gap() {
    let all = frames(&session(1, 1), 1);
    let claimed = (HEADER + all.iter().map(Vec::len).sum::<usize>()) as u64;
    let dir = store(&all[..2]);
    fs::write(dir.join(SECOND), header(2, 4, claimed)).unwrap();
    let report = checked(&dir);
    assert_eq!(report.missing, [(3, 3)]);

    // Cut inside a record, it can no longer be read.
    let segment = fs::read(dir.join(FIRST)).unwrap();
    fs::write(dir.join(FIRST), &segment[..segment.len() - 5]).unwrap();
    assert!(matches!(refused(&dir.0), Error::Unreadable(_)));
}

#[test]
fn a_cut_anywhere_in_the_last_record_is_an_interrupted_write() {
    let all = frames(&session(1, 1), 1);
    let dir = store(&all[..2]);
    let whole = fs::read(dir.join(FIRST)).unwrap();
    for cut in 1..all[2].len() {
        fs::write(dir.join(FIRST), [&whole[..], &all[2][..cut]].concat()).unwrap();
        let before = files(&dir.0);
        let report = checked(&dir);
        assert_eq!(files(&dir.0), before);
        assert_eq!(report.records, 2, "cut at {cut}");
        let [interrupted] = report.interrupted[..] else {
            panic!("cut at {cut}: {report}");
        };
        assert_eq!(interrupted.offset, whole.len() as u64);
        assert_eq!(interrupted.bytes, cut as u64);
        assert!(!report.complete());
    }
}

#[test]
fn zeros_at_the_end_are_an_interrupted_write() {
    for zeros in [1, 8, 4096] {
        let dir = store_of(&collected(100, 100, session(1, 1)));
        append(&dir.join(FIRST), &vec![0; zeros]);
        let report = checked(&dir);
        assert_eq!(report.records, 5);
        assert_eq!(report.interrupted[0].bytes, zeros as u64);
        assert!(report.sessions.iter().all(|s| s.complete()) && !report.complete());
    }
}

/// The last record here was whole, so it was acknowledged. What is left of it
/// could also be a write that was cut off, and the check says both.
#[test]
fn a_damaged_last_record_is_never_called_only_an_interrupted_write() {
    let records = frames(&collected(100, 100, session(1, 1)), 1);
    let (last, before) = records.split_last().unwrap();
    let mut zeroed = last.clone();
    zeroed.fill(0);
    let mut wrong_sum = last.clone();
    *wrong_sum.last_mut().unwrap() ^= 1;
    let halved = last[..last.len() / 2].to_vec();
    for damaged in [halved, zeroed, wrong_sum] {
        let dir = store(&[before, &[damaged]].concat());
        let report = checked(&dir);
        assert_eq!(report.records, 4);
        assert!(!report.complete());
        let text = report.to_string();
        let both = "an interrupted write, or an acknowledged record that was cut or damaged later";
        assert!(text.contains(both), "{text}");
    }
}

#[test]
fn damage_before_the_last_record_makes_the_store_unreadable() {
    let all = frames(&session(1, 1), 1);
    let first = HEADER;
    // The length, its complement, the sender, the record and the sum.
    let damaged = [
        first,
        first + 4,
        first + 8,
        first + 20,
        first + all[0].len() - 1,
    ];
    for at in damaged {
        let dir = store(&all);
        let mut bytes = fs::read(dir.join(FIRST)).unwrap();
        bytes[at] ^= 1;
        fs::write(dir.join(FIRST), bytes).unwrap();
        let error = refused(&dir.0);
        assert!(matches!(error, Error::Unreadable(_)), "byte {at}: {error}");
    }
}

#[test]
fn bytes_that_no_cut_off_write_leaves_make_the_store_unreadable() {
    let dir = store_of(&session(1, 1));
    append(&dir.join(FIRST), b"not a record at all");
    assert!(matches!(refused(&dir.0), Error::Unreadable(_)));

    // Length words that agree, with a length that no record has.
    for length in [0u32, (MAX_RECORD + 1) as u32] {
        let dir = store_of(&session(1, 1));
        let words = [length.to_be_bytes(), (!length).to_be_bytes()].concat();
        append(&dir.join(FIRST), &words);
        append(&dir.join(FIRST), &[1; 64]);
        assert!(matches!(refused(&dir.0), Error::Unreadable(_)), "{length}");
    }

    // A whole frame with no record and a wrong sum is not a cut off write.
    let dir = store_of(&session(1, 1));
    append(
        &dir.join(FIRST),
        &[0u32.to_be_bytes(), u32::MAX.to_be_bytes()].concat(),
    );
    append(&dir.join(FIRST), &[1; 36]);
    assert!(matches!(refused(&dir.0), Error::Unreadable(_)));
}

#[test]
fn a_damaged_or_foreign_segment_makes_the_store_unreadable() {
    let dir = store_of(&session(1, 1));
    let mut bytes = fs::read(dir.join(FIRST)).unwrap();
    bytes[40] ^= 1; // The first log position, which only the sum covers.
    fs::write(dir.join(FIRST), bytes).unwrap();
    assert!(matches!(refused(&dir.0), Error::Unreadable(_)));

    // Its name is not its number.
    let dir = store_of(&session(1, 1));
    fs::write(dir.join(SECOND), header(3, 4, 0)).unwrap();
    assert!(matches!(refused(&dir.0), Error::Unreadable(_)));

    // Of another store, or another kind of file, with a right sum.
    for at in [12, 0] {
        let dir = store_of(&session(1, 1));
        let mut bytes = fs::read(dir.join(FIRST)).unwrap();
        bytes[at] ^= 1;
        let sum = Sha256::digest(&bytes[..HEADER - 32]);
        bytes[HEADER - 32..HEADER].copy_from_slice(&sum);
        fs::write(dir.join(FIRST), bytes).unwrap();
        assert!(matches!(refused(&dir.0), Error::Unreadable(_)), "byte {at}");
    }

    // The next segment says the data before it ends inside the header.
    let dir = store(&[]);
    fs::write(dir.join(SECOND), header(2, 1, 0)).unwrap();
    assert!(matches!(refused(&dir.0), Error::Unreadable(_)));

    // Good records after the point where the next segment says they end.
    let dir = store_of(&session(1, 1));
    fs::write(dir.join(SECOND), header(2, 1, HEADER as u64)).unwrap();
    assert!(matches!(refused(&dir.0), Error::Unreadable(_)));
}

#[test]
fn another_format_is_unknown_and_nothing_changes() {
    let newer = format_text().replace("store 1", "store 2");
    let other = format_text().replace("v1alpha1", "v2");
    let extra = format_text() + "more\n";
    for format in [newer.as_str(), &other, &extra, "", "zcage"] {
        let dir = store_of(&session(1, 1));
        fs::write(dir.join("format"), format).unwrap();
        assert!(matches!(refused(&dir.0), Error::Unknown(_)), "{format:?}");
    }

    let dir = store_of(&session(1, 1));
    fs::remove_file(dir.join("format")).unwrap();
    assert!(matches!(refused(&dir.0), Error::Unknown(_)));

    // A file that no store of this format has, such as a copy of a segment.
    let dir = store_of(&session(1, 1));
    fs::copy(dir.join(FIRST), dir.join("segment-0000000000000001.bak")).unwrap();
    assert!(matches!(refused(&dir.0), Error::Unknown(_)));

    let dir = store_of(&session(1, 1));
    fs::remove_file(dir.join("format")).unwrap();
    fs::create_dir(dir.join("format")).unwrap();
    assert!(matches!(check(&dir.0), Err(Error::Unknown(_))));

    // A name that is a number, but not one that we write.
    let dir = store_of(&session(1, 1));
    fs::rename(dir.join(FIRST), dir.join("segment-1")).unwrap();
    assert!(matches!(refused(&dir.0), Error::Unknown(_)));

    let dir = store_of(&session(1, 1));
    let mut bytes = fs::read(dir.join(FIRST)).unwrap();
    bytes[11] = 2; // The version in the segment's header.
    fs::write(dir.join(FIRST), bytes).unwrap();
    assert!(matches!(refused(&dir.0), Error::Unknown(_)));
}

#[test]
fn a_segment_longer_than_any_we_write_is_not_read() {
    let dir = store_of(&session(1, 1));
    let segment = fs::File::options()
        .write(true)
        .open(dir.join(FIRST))
        .unwrap();
    segment.set_len((64 << 20) + 1).unwrap();
    let error = check(&dir.0).unwrap_err().to_string();
    assert!(error.contains("longer than a segment"), "{error}");
}

#[cfg(unix)]
#[test]
fn a_link_in_place_of_a_file_is_not_followed() {
    for name in ["format", FIRST] {
        let dir = store_of(&session(1, 1));
        let elsewhere = Folder::new();
        fs::rename(dir.join(name), elsewhere.join(name)).unwrap();
        std::os::unix::fs::symlink(elsewhere.join(name), dir.join(name)).unwrap();
        let error = check(&dir.0).unwrap_err();
        assert!(matches!(error, Error::Unknown(_)), "{name}: {error}");
    }
}

#[test]
fn a_record_of_another_version_makes_the_store_unknown() {
    let mut record = launcher(1, 1, 1, STARTED).at(1);
    record["schema_version"] = "zcage.audit/v2".into();
    let dir = store(&[frame(OWNER, record.to_string().as_bytes())]);
    assert!(matches!(refused(&dir.0), Error::Unknown(_)));
}

#[test]
fn a_record_with_a_repeated_member_is_not_read() {
    let record = launcher(1, 1, 1, STARTED).at(1).to_string();
    let twice = record.replacen('{', r#"{"event_type":"launch.intent","#, 1);
    let dir = store(&[frame(OWNER, twice.as_bytes())]);
    assert!(matches!(refused(&dir.0), Error::Unreadable(_)));
}

#[test]
fn two_records_under_one_event_id_are_a_conflict() {
    let mut records = session(1, 1);
    records[1].1.event = 1;
    let report = checked(&store_of(&collected(100, 100, records)));
    let [conflict] = &report.conflicts[..] else {
        panic!("{report}");
    };
    assert_eq!(
        (conflict.sender, &conflict.positions[..]),
        (OWNER, &[2, 3][..])
    );
    assert!(!report.complete());
}

#[test]
fn one_user_cannot_disturb_another_users_records() {
    // Another user sends the same event IDs, session ID and sequence numbers.
    let mut records = session(1, 1);
    records.extend(session(1, 1).into_iter().map(|(_, r)| (OWNER + 1, r)));
    let report = checked(&store_of(&collected(100, 100, records)));
    assert!(report.complete(), "{report}");
    assert_eq!(report.sessions.len(), 3);

    // Nor close their session.
    let mut records = session(1, 1);
    records[2].0 = OWNER + 1;
    let report = checked(&store_of(&records));
    assert!(!report.sessions[0].closed);
}

#[test]
fn a_repeated_sequence_or_a_record_after_the_end_is_reported() {
    let mut records = session(1, 1);
    records.push((OWNER, launcher(9, 1, 2, DECISION)));
    let report = checked(&store_of(&records));
    assert_eq!(report.sessions[0].repeated, [2]);

    let mut records = session(1, 1);
    records.push((OWNER, launcher(9, 1, 4, DECISION)));
    let report = checked(&store_of(&records));
    assert_eq!(report.sessions[0].after_close, 1);
    assert!(!report.complete());
}

#[test]
fn an_intent_stays_open_until_its_sender_records_an_outcome() {
    let helper = |event, sequence, kind, intent| {
        let r = launcher(event, 1, sequence, kind);
        let r = R {
            producer: "zcage-helper",
            role: "supervisor",
            intent,
            ..r
        };
        (ROOT, r)
    };
    let mut records = vec![
        helper(1, 1, STARTED, None),
        helper(2, 2, INTENT, None),
        helper(4, 3, CLOSED, None),
    ];
    let collected =
        |records: &[(u32, R)]| checked(&store_of(&collected(100, 100, records.to_vec())));
    let open = collected(&records);
    assert_eq!(open.open_intents.len(), 1);
    assert!(open.sessions.iter().all(|s| s.complete()) && !open.complete());

    // Another user's outcome does not close it.
    let mut other = helper(3, 1, OUTCOME, Some(2));
    other.0 = OWNER;
    records.push(other);
    assert_eq!(collected(&records).open_intents.len(), 1);

    // Nor does another kind of record that names it.
    records[3] = helper(3, 4, "cancellation.request", Some(2));
    assert_eq!(collected(&records).open_intents.len(), 1);

    // The outcome, before the close.
    records[3] = helper(3, 3, OUTCOME, Some(2));
    records[2] = helper(4, 4, CLOSED, None);
    records.swap(2, 3);
    let report = collected(&records);
    assert!(report.complete(), "{report}");
}

#[test]
fn a_copy_of_a_running_store_is_never_called_complete() {
    let mut records = collected(100, 100, session(1, 1));
    records.pop();
    let report = checked(&store_of(&records));
    assert!(!report.complete());
    assert_eq!(report.collector_without_end().unwrap().epoch, uuid(100));
    let text = report.to_string();
    assert!(text.contains("still running, or its end is lost"), "{text}");
}

#[test]
fn a_cut_between_two_launches_takes_the_collectors_end_with_it() {
    let launches = [session(1, 1), session(11, 2)].concat();
    let records = collected(100, 100, launches);
    assert!(checked(&store_of(&records)).complete());
    // The collector's start and the first launch.
    let report = checked(&store_of(&records[..4]));
    assert!(report.sessions[1].complete());
    assert!(report.collector_without_end().is_some());
}

/// The published limit. A cut where a collector's session ends is not seen.
#[test]
fn a_cut_at_the_end_of_a_collectors_session_is_not_seen() {
    let mut records = collected(100, 100, session(1, 1));
    let kept = records.len();
    records.extend(collected(200, 200, session(11, 2)));
    assert!(checked(&store_of(&records[..kept])).complete());
}

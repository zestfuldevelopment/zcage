//! SEC-AUD-003 and SEC-AUD-005: the helper's records are exactly the fixtures
//! `fixtures/audit/accept/helper-*.json`, and the audit check validates those
//! against the schema.
//!
//! After a change on purpose, write them again with
//! `WRITE_FIXTURES=1 cargo test -p zcage-helper --test records`.
#![cfg(target_os = "linux")]

mod common;

use common::{folder, label, order};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::time::Duration;
use zcage_helper::records::{Outcome, Producer, Records, Stamp, append};
use zcage_protocol::message::Launch;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/audit/accept");
const INTENT: u128 = 0x102;
const LIMIT: u128 = 0x103;

fn at(second: u64) -> Duration {
    Duration::from_millis(1_767_225_600_000 + second * 1000 + 250)
}

fn stamp(event_id: u128, second: u64) -> Stamp {
    Stamp {
        event_id,
        at: at(second),
    }
}

fn records(order: &Launch) -> Records<'_> {
    let producer = Producer {
        epoch: 0x900,
        host: label("host-fixture"),
        caller: 1001,
        gvisor: "release-20261222.0",
    };
    Records::new(producer, order)
}

/// Every kind of record, by the name of its fixture.
fn all() -> Vec<(&'static str, Value)> {
    let order = order();
    let mut r = records(&order);
    let mut all = vec![
        ("epoch-started", r.epoch_started(stamp(0x110, 0))),
        ("decision", r.decision(at(1))),
        ("intent", r.intent(stamp(INTENT, 2))),
        ("time-limit", r.time_limit(stamp(LIMIT, 23), INTENT)),
    ];
    let (started, ended) = (at(3), at(5));
    let time_limit = |ended, cancellation| Outcome::TimeLimit {
        started,
        ended,
        cancellation,
    };
    let unresolved = |cancellation| Outcome::Unresolved {
        started,
        cancellation,
    };
    let ends = [
        ("not-started", Outcome::NotStarted),
        (
            "exited",
            Outcome::Exited {
                started,
                ended,
                code: 7,
            },
        ),
        (
            "signalled",
            Outcome::Signalled {
                started,
                ended,
                signal: 9,
                core_dumped: false,
            },
        ),
        ("timed-out", time_limit(at(24), Some(LIMIT))),
        ("timed-out-unrecorded", time_limit(at(24), None)),
        ("exit-unknown", Outcome::Unknown { started, ended }),
        (
            "clock-set-back",
            Outcome::Unknown {
                started,
                ended: at(1),
            },
        ),
        (
            "clock-far-ahead",
            time_limit(Duration::from_secs(200_000_000_000), Some(LIMIT)),
        ),
        ("unresolved", unresolved(None)),
        ("unresolved-after-limit", unresolved(Some(LIMIT))),
    ];
    for (name, outcome) in ends {
        all.push((name, r.outcome(stamp(0x104, 24), INTENT, outcome)));
    }
    all.push(("epoch-closed", r.epoch_closed(stamp(0x111, 25))));
    all
}

#[test]
fn the_records_are_the_checked_fixtures() {
    for (name, mut record) in all() {
        // The fixture is the same on every CPU.
        if record["where"]["backend"]["status"] == "present" {
            let arch = &mut record["where"]["backend"]["value"]["guest_arch"];
            assert_eq!(*arch, json!(std::env::consts::ARCH));
            *arch = json!("x86_64");
        }
        let path = Path::new(FIXTURES).join(format!("helper-{name}.json"));
        if std::env::var_os("WRITE_FIXTURES").is_some() {
            fs::write(&path, format!("{record:#}\n")).unwrap();
        }
        let fixture: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(record, fixture, "{name}");
    }
}

#[test]
fn only_a_reported_status_is_an_exit_status() {
    for (name, record) in all() {
        let status = &record["body"]["exit_status"]["status"];
        let want = if ["exited", "signalled"].contains(&name) {
            json!("present")
        } else {
            json!("absent")
        };
        assert!(status.is_null() || *status == want, "{name}");
    }
}

#[test]
fn the_records_name_each_other() {
    let all = all();
    let id = |n: usize| all[n].1["event_id"].clone();
    let (decision, intent, limit) = (id(1), id(2), id(3));
    assert_eq!(
        all[2].1["body"]["authorization_event_ids"]["value"][0],
        decision
    );
    for (name, record) in &all[3..all.len() - 1] {
        assert_eq!(record["intent_event_id"], intent, "{name}");
        // The time limit is the cause wherever there is a record of it.
        let limited = ["timed-out", "clock-far-ahead", "unresolved-after-limit"].contains(name);
        let cause = if limited { &limit } else { &intent };
        let named = record["body"]["cancellation_event_id"]["value"] == limit;
        assert_eq!(named, limited, "{name}");
        assert_eq!(record["caused_by"]["value"], *cause, "{name}");
    }
    for (n, (_, record)) in all.iter().enumerate() {
        assert_eq!(record["producer"]["sequence"], n + 1);
        assert_eq!(record["ingestion"]["log_position"], n + 1);
    }
}

#[test]
fn a_record_is_one_line_at_the_end() {
    let path = folder("records").join("log");
    let mut log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap();
    let mut order = order();
    order.command = common::command(&["/probe", "line\nbreak"]);
    let intent = records(&order).intent(stamp(INTENT, 2));
    append(&mut log, &intent).unwrap();
    append(&mut log, &json!({ "second": true })).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines, [intent, json!({ "second": true })]);
}

#[test]
fn a_record_that_cannot_be_kept_is_an_error() {
    let path = folder("records-lost").join("log");
    fs::write(&path, "").unwrap();
    // Opened for reading only: the write fails, and a flush would succeed.
    let mut unwritable = fs::File::open(&path).unwrap();
    assert!(append(&mut unwritable, &json!({})).is_err());
    // A pipe takes the write and cannot be flushed to a disk.
    let (_from, to) = std::io::pipe().unwrap();
    let mut unflushed = fs::File::from(std::os::fd::OwnedFd::from(to));
    assert!(append(&mut unflushed, &json!({})).is_err());
}

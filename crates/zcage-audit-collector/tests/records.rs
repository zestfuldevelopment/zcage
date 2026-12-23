//! SEC-AUD-002: the records built from messages are the records of the fixtures
//! `fixtures/audit/accept/helper-*.json`, which the audit check holds against the
//! schema. Only `ingestion`, the collector's own, differs.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::time::Duration;
use zcage_audit_collector::records::{NotTheSendersToSay, Received, record};
use zcage_protocol::message::Label;
use zcage_protocol::message::audit::{Event, Launched, Outcome, Said, encode, read};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/audit/accept");
const INTENT: u128 = 0x102;
const LIMIT: u128 = 0x103;

fn label(text: &str) -> Label {
    Label::new(text).unwrap()
}

fn at(second: u64) -> Duration {
    Duration::from_millis(1_767_225_600_000 + second * 1000 + 250)
}

fn launch() -> Launched {
    Launched {
        request_id: 0x100,
        caller: 1001,
        parent: 0x301,
        workload: 0x203,
        sandbox: 0x204,
        gvisor: label("release-20261222.0"),
        policy_revision: [0xa1; 32],
        rules: vec![label("rule-read")],
    }
}

fn said(event_id: u128, sequence: u64, second: u64, event: Event) -> Said {
    Said {
        event_id,
        epoch: 0x900,
        sequence,
        at: at(second),
        event,
    }
}

/// Every kind of message, by the name of its fixture.
fn all() -> Vec<(&'static str, Said)> {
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
    let exited = Outcome::Exited {
        started,
        ended,
        code: 7,
    };
    let set_back = Outcome::Unknown {
        started,
        ended: at(1),
    };
    let far_ahead = time_limit(Duration::from_secs(200_000_000_000), Some(LIMIT));
    let ends = [
        ("not-started", Outcome::NotStarted),
        ("exited", exited),
        ("timed-out", time_limit(at(24), Some(LIMIT))),
        ("timed-out-unrecorded", time_limit(at(24), None)),
        ("exit-unknown", Outcome::Unknown { started, ended }),
        ("clock-set-back", set_back),
        ("clock-far-ahead", far_ahead),
        ("unresolved", unresolved(None)),
        ("unresolved-after-limit", unresolved(Some(LIMIT))),
    ];
    let limit = Event::TimeLimit {
        launch: launch(),
        intent: INTENT,
    };
    let mut all = vec![
        ("epoch-started", said(0x110, 1, 0, Event::Started)),
        ("time-limit", said(LIMIT, 4, 23, limit)),
    ];
    for (sequence, (name, outcome)) in (5..).zip(ends) {
        let event = Event::Outcome {
            launch: launch(),
            intent: INTENT,
            outcome,
        };
        all.push((name, said(0x104, sequence, 24, event)));
    }
    all.push(("epoch-closed", said(0x111, 14, 25, Event::Closed)));
    all
}

fn from<'a>(sender: u32, host: &'a Label) -> Received<'a> {
    Received {
        sender,
        at: at(30),
        log_position: 77,
        host,
        arch: "x86_64",
    }
}

fn fixture(name: &str) -> Value {
    let path = format!("{FIXTURES}/helper-{name}.json");
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn a_message_arrives_as_it_was_sent() {
    for (name, sent) in all() {
        let bytes = encode(&sent).unwrap();
        let mut rest = &bytes[..];
        assert_eq!(read(&mut rest).unwrap(), sent, "{name}");
        assert!(rest.is_empty());
    }
}

#[test]
fn the_records_are_those_of_the_checked_fixtures() {
    let host = label("host-fixture");
    for (name, sent) in all() {
        let mut built = record(&sent, &from(0, &host)).unwrap();
        let mut expected = fixture(name);
        let ingestion = json!({
            "collector_id": "zcage-collector",
            "ingested_at": "2026-01-01T00:00:30.250000000Z",
            "log_position": 77,
        });
        assert_eq!(built["ingestion"], ingestion, "{name}");
        built["ingestion"] = Value::Null;
        expected["ingestion"] = Value::Null;
        assert_eq!(built, expected, "{name}");
    }
}

/// A new fixture of the helper's needs a message, or a reason here.
#[test]
fn only_the_decision_and_the_intent_have_no_message_yet() {
    let named = |f: fs::DirEntry| {
        let name = f.file_name().into_string().unwrap();
        let name = name.strip_prefix("helper-")?.strip_suffix(".json")?;
        Some(name.to_owned())
    };
    let fixtures: BTreeSet<String> = fs::read_dir(FIXTURES)
        .unwrap()
        .filter_map(|f| named(f.unwrap()))
        .collect();
    let mut sent: BTreeSet<String> = all().iter().map(|(n, _)| (*n).to_owned()).collect();
    sent.extend(["decision".to_owned(), "intent".to_owned()]);
    assert_eq!(fixtures, sent);
}

#[test]
fn only_the_helper_says_how_a_launch_went() {
    let host = label("host-fixture");
    for (name, sent) in all() {
        let built = record(&sent, &from(1001, &host));
        match sent.event {
            Event::Started | Event::Closed => {
                let producer = &built.unwrap()["producer"];
                assert_eq!(producer["id"], "zcage", "{name}");
                assert_eq!(producer["role"], "launcher", "{name}");
            }
            _ => assert_eq!(built, Err(NotTheSendersToSay), "{name}"),
        }
    }
}

#[test]
fn a_message_that_no_record_could_hold_is_not_sent() {
    let outcome = |outcome| Event::Outcome {
        launch: launch(),
        intent: INTENT,
        outcome,
    };
    let after_year_9999 = Duration::from_secs(253_402_300_800);
    let named_itself = |id| Event::TimeLimit {
        launch: launch(),
        intent: id,
    };
    let many_rules = Launched {
        rules: vec![label("r"); 65],
        ..launch()
    };
    for sent in [
        said(1, 2, 0, Event::Started),
        said(1, 1, 0, Event::Closed),
        said(1, 0, 0, Event::Closed),
        said(1, 1 << 53, 0, Event::Closed),
        Said {
            at: after_year_9999,
            ..said(1, 2, 0, Event::Closed)
        },
        said(1, 2, 0, named_itself(1)),
        said(
            1,
            2,
            0,
            Event::TimeLimit {
                launch: many_rules,
                intent: INTENT,
            },
        ),
        said(INTENT, 2, 0, outcome(Outcome::NotStarted)),
        said(
            1,
            2,
            0,
            outcome(Outcome::Unresolved {
                started: at(1),
                cancellation: Some(1),
            }),
        ),
        said(
            1,
            2,
            0,
            outcome(Outcome::Unknown {
                started: at(1),
                ended: after_year_9999,
            }),
        ),
        said(
            1,
            2,
            0,
            Event::Outcome {
                launch: Launched {
                    rules: vec![label("r"); 65],
                    ..launch()
                },
                intent: INTENT,
                outcome: Outcome::NotStarted,
            },
        ),
    ] {
        assert!(encode(&sent).is_err(), "{sent:?}");
    }
}

/// The other side is not trusted to have used `encode`.
#[test]
fn a_damaged_message_is_refused_or_means_what_it_says() {
    for (name, sent) in all() {
        let bytes = encode(&sent).unwrap();
        for cut in 0..bytes.len() {
            assert!(read(&mut &bytes[..cut]).is_err(), "{name} cut at {cut}");
        }
        // One more byte inside the message.
        let mut longer = bytes.clone();
        longer.push(0);
        let length = u32::try_from(longer.len() - 4).unwrap();
        longer[..4].copy_from_slice(&length.to_be_bytes());
        assert!(read(&mut &longer[..]).is_err(), "{name}");
        // Whatever still reads can be written again as it came.
        for at in 4..bytes.len() {
            for bit in [1, 0x80] {
                let mut changed = bytes.clone();
                changed[at] ^= bit;
                if let Ok(got) = read(&mut &changed[..]) {
                    assert_eq!(encode(&got).unwrap(), changed, "{name} at {at}");
                }
            }
        }
    }
}

//! SEC-AUD-002: every kind of record that the collector builds is a fixture in
//! `fixtures/audit/accept`, and the audit check holds the fixtures against the
//! schema.
//!
//! The `helper-*.json` fixtures are what the helper writes today, so for those
//! only `ingestion`, the collector's own, differs.
//!
//! After a change on purpose, write the collector's fixtures again with
//! `WRITE_FIXTURES=1 cargo test -p zcage-audit-collector --test records`.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::num::NonZeroU64;
use std::time::Duration;
use zcage_audit_collector::records::{Own, Received, Socket, record};
use zcage_protocol::message::Label;
use zcage_protocol::message::audit::{
    Answer, Event, Launched, Outcome, Said, Why, encode, encode_answer, read, read_answer,
};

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
fn signalled(signal: u8) -> Outcome {
    Outcome::Signalled {
        started: at(3),
        ended: at(5),
        signal,
        core_dumped: false,
    }
}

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
        ("signalled", signalled(9)),
        ("timed-out", time_limit(at(24), Some(LIMIT))),
        ("timed-out-unrecorded", time_limit(at(24), None)),
        ("exit-unknown", Outcome::Unknown { started, ended }),
        ("clock-set-back", set_back),
        ("clock-far-ahead", far_ahead),
        ("unresolved", unresolved(None)),
        ("unresolved-after-limit", unresolved(Some(LIMIT))),
    ];
    let running = Event::WorkloadStarted {
        launch: launch(),
        intent: INTENT,
        started,
    };
    let limit = Event::TimeLimit {
        launch: launch(),
        intent: INTENT,
    };
    let mut all = vec![
        ("epoch-started", said(0x110, 1, 0, Event::SessionStarted)),
        ("started", said(0x105, 4, 3, running)),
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
    all.push(("epoch-closed", said(0x111, 15, 25, Event::SessionClosed)));
    all
}

/// From the helper if root, and else from the launcher.
fn from<'a>(sender: u32, host: &'a Label) -> Received<'a> {
    let socket = match sender {
        0 => Socket::Helper,
        _ => Socket::Launcher,
    };
    Received {
        socket,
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

/// The records that no `helper-*.json` fixture holds, by fixture.
fn others() -> Vec<(&'static str, Value)> {
    let host = label("host-fixture");
    let run = |event_id, sequence, second, log_position| Own {
        event_id,
        epoch: 0x800,
        sequence,
        at: at(second),
        log_position,
    };
    let launcher = |event_id, sequence, event| {
        record(&said(event_id, sequence, 1, event), &from(1001, &host)).unwrap()
    };
    vec![
        (
            "collector-epoch-started-first",
            run(0x120, 1, 0, 1).started(None),
        ),
        (
            "collector-epoch-started",
            run(0x121, 1, 40, 50).started(Some((0x800, NonZeroU64::new(7).unwrap()))),
        ),
        ("collector-epoch-closed", run(0x122, 2, 41, 51).closed()),
        (
            "launcher-epoch-started",
            launcher(0x130, 1, Event::SessionStarted),
        ),
        (
            "launcher-epoch-closed",
            launcher(0x131, 3, Event::SessionClosed),
        ),
    ]
}

fn check_own_fixture(name: &str, built: &Value) {
    let path = format!("{FIXTURES}/{name}.json");
    if std::env::var_os("WRITE_FIXTURES").is_some() {
        fs::write(&path, format!("{built:#}\n")).unwrap();
    }
    let text = fs::read(&path).unwrap();
    let fixture: Value = serde_json::from_slice(&text).unwrap();
    assert_eq!(*built, fixture, "{name}");
}

#[test]
fn the_collectors_and_the_launchers_sessions_are_checked_fixtures() {
    for (name, built) in others() {
        check_own_fixture(name, &built);
    }
}

#[test]
fn the_records_are_those_of_the_checked_fixtures() {
    let host = label("host-fixture");
    for (name, sent) in all() {
        let mut built = record(&sent, &from(0, &host)).unwrap();
        // The helper writes no record of a workload's start yet.
        if name == "started" {
            check_own_fixture("helper-started", &built);
            continue;
        }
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
            Event::SessionStarted | Event::SessionClosed => {
                let producer = &built.unwrap()["producer"];
                assert_eq!(producer["id"], "zcage", "{name}");
                assert_eq!(producer["role"], "launcher", "{name}");
            }
            _ => assert_eq!(built, Err(Why::WrongSocket), "{name}"),
        }
    }
}

#[test]
fn a_role_comes_from_the_socket_and_the_user_together() {
    let host = label("host-fixture");
    for (name, sent) in all() {
        let on = |socket, sender| {
            let from = Received {
                socket,
                ..from(sender, &host)
            };
            record(&sent, &from).map(drop)
        };
        assert_eq!(on(Socket::Helper, 1001), Err(Why::NotRoot), "{name}");
        assert_eq!(on(Socket::Launcher, 0), Err(Why::Root), "{name}");
    }
}

#[test]
fn an_answer_arrives_as_it_was_given() {
    let refusals = [
        Why::NotRoot,
        Why::Root,
        Why::WrongSocket,
        Why::Invalid,
        Why::Busy,
        Why::StoreUnknown,
        Why::NotKept,
        Why::Stopping,
    ];
    let mut answers = vec![Answer::Kept, Answer::Conflicting];
    answers.extend(refusals.map(Answer::Refused));
    let mut seen = BTreeSet::new();
    for answer in answers {
        let bytes = encode_answer(answer);
        assert_eq!(read_answer(&mut &bytes[..]).unwrap(), answer);
        assert!(seen.insert(bytes), "{answer:?}");
    }
    // A refusal with no reason, an unknown one, and an unknown kind.
    for body in [&[3][..], &[3, 0], &[3, 9], &[4], &[1, 0]] {
        let mut bytes = vec![0, 0, 0, body.len() as u8];
        bytes.extend(body);
        assert!(read_answer(&mut &bytes[..]).is_err(), "{body:?}");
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
        said(1, 2, 0, Event::SessionStarted),
        said(1, 1, 0, Event::SessionClosed),
        said(1, 0, 0, Event::SessionClosed),
        said(1, 1 << 53, 0, Event::SessionClosed),
        Said {
            at: after_year_9999,
            ..said(1, 2, 0, Event::SessionClosed)
        },
        said(1, 2, 0, named_itself(1)),
        said(
            1,
            2,
            0,
            Event::WorkloadStarted {
                launch: launch(),
                intent: 1,
                started: at(1),
            },
        ),
        said(
            1,
            2,
            0,
            outcome(Outcome::TimeLimit {
                started: at(1),
                ended: at(2),
                cancellation: Some(1),
            }),
        ),
        said(
            1,
            2,
            0,
            Event::TimeLimit {
                launch: Launched {
                    rules: vec![label("r"), label("s"), label("r")],
                    ..launch()
                },
                intent: INTENT,
            },
        ),
        said(
            1,
            2,
            0,
            Event::TimeLimit {
                launch: many_rules,
                intent: INTENT,
            },
        ),
        said(1, 2, 0, outcome(signalled(0))),
        said(1, 2, 0, outcome(signalled(65))),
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

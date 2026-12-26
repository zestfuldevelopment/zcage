//! SEC-AUD-002: every kind of record that the collector builds is a fixture in
//! `fixtures/audit/accept`, and the audit check holds the fixtures against the
//! schema. SEC-AUD-006: so is what it keeps as evidence, in
//! `fixtures/audit/evidence`.
//!
//! The `helper-*.json` fixtures are what the helper wrote itself before it sent
//! messages here, so for those only `ingestion`, the collector's own, differs.
//!
//! After a change on purpose, write the fixtures again with
//! `WRITE_FIXTURES=1 cargo test -p zcage-audit-collector --test records`.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::num::NonZeroU64;
use std::time::Duration;
use zcage_audit_collector::records::{
    LastRecord, Own, Received, Shown, Socket, evidence, record, reference,
};
use zcage_protocol::message::audit::{
    Answer, Correlation, Decision, Denial, Event, Launched, Outcome, Redacted, Refusal, Refused,
    Said, Verdict, Why, encode, encode_answer, read, read_answer,
};
use zcage_protocol::message::{Command, Holder, Label, Limits, Reason, Rights};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/audit/accept");
const EVIDENCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/audit/evidence");
const INTENT: u128 = 0x102;
const LIMIT: u128 = 0x103;
/// The launcher's record of its decision.
const DECIDED: u128 = 0x101;
const BOTH: Rights = Rights {
    read: true,
    write: true,
};
const READ: Rights = Rights {
    read: true,
    write: false,
};
const NONE: Rights = Rights {
    read: false,
    write: false,
};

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
        parent: Some(0x301),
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

fn signalled(signal: u8) -> Outcome {
    Outcome::Signalled {
        started: at(3),
        ended: at(5),
        signal,
        core_dumped: false,
    }
}

/// As the helper's sample order has them.
fn limits() -> Limits {
    Limits {
        cpu_thousandths: 500,
        memory_bytes: 512 << 20,
        processes: 32,
        scratch_bytes: 1 << 20,
        wall_ms: 20_000,
        input_bytes: 1 << 20,
        input_entries: 100,
    }
}

/// What the helper runs, as its own fixtures have it.
fn intent(decisions: Vec<u128>) -> Event {
    let arguments = ["/probe", "read=/in", "two words", ""].map(String::from);
    Event::Intent {
        launch: launch(),
        profile: label("explorer"),
        decisions,
        command: Redacted::of(&Command::new(arguments.to_vec()).unwrap()),
        limits: limits(),
    }
}

/// The decision of the helper's sample order.
fn decision() -> Decision {
    let holder = |subject| Holder {
        subject,
        sandbox: subject + 1,
    };
    Decision {
        request_id: 0x100,
        input: label("source"),
        requester: holder(0x201),
        recipient: holder(0x203),
        parent: 0x301,
        grant_id: 0x302,
        resource: Some(0x401),
        requested: BOTH,
        requested_delegable: NONE,
        requested_expires_at_ms: 1_767_225_700_000,
        decided_at_ms: Some(1_767_225_600_000),
        generation: 1,
        policy_revision: Some([0xa1; 32]),
        rules: vec![label("rule-read")],
        correlation: Correlation::NotSupplied,
        verdict: Verdict::Granted {
            held: READ,
            expires_at_ms: 1_767_225_660_000,
            committed: true,
        },
    }
}

fn refusal(reason: Refused) -> Refusal {
    Refusal {
        request_id: 0x100,
        reason,
        profile: Some(label("explorer")),
        correlation: Correlation::Given(0x7d3f),
        parent: Some(0x301),
        workload: Some(0x203),
        sandbox: Some(0x204),
        policy_revision: Some([0xa1; 32]),
        rules: vec![label("rule-read")],
        detail: None,
    }
}

fn decided(decision: Decision) -> Event {
    Event::Decision(Box::new(decision))
}

fn refused(refusal: Refusal) -> Event {
    Event::Refusal(Box::new(refusal))
}

/// Events of a launch whose two decisions name different parents, by the name
/// of their fixtures.
const REQUEST: u128 = 0x100;

fn two_roots() -> Vec<(&'static str, Said)> {
    let launch = Launched {
        parent: None,
        ..launch()
    };
    let Event::Intent {
        profile, command, ..
    } = intent(vec![DECIDED])
    else {
        unreachable!()
    };
    let intent = Event::Intent {
        launch: launch.clone(),
        profile,
        decisions: vec![DECIDED, 0x106],
        command,
        limits: limits(),
    };
    let exited = Event::Outcome {
        launch,
        intent: INTENT,
        outcome: Outcome::Exited {
            started: at(3),
            ended: at(5),
            code: 7,
        },
    };
    vec![
        ("intent-two-roots", said(INTENT, 3, 2, intent)),
        ("exited-two-roots", said(0x104, 5, 24, exited)),
    ]
}

/// The launcher's messages about launches, by the name of their fixtures. Each
/// field that may be absent is so in one of them.
fn launchers() -> Vec<(&'static str, Said)> {
    let no_policy = Decision {
        resource: None,
        decided_at_ms: None,
        policy_revision: None,
        rules: Vec::new(),
        correlation: Correlation::Redacted,
        verdict: Verdict::Denied(Denial::PolicyUnavailable),
        ..decision()
    };
    let unresolved = Decision {
        resource: None,
        correlation: Correlation::Given(0x7d3f),
        verdict: Verdict::Denied(Denial::ResourceUnresolved),
        ..decision()
    };
    let in_part = Decision {
        verdict: Verdict::Granted {
            held: READ,
            expires_at_ms: 1_767_225_660_000,
            committed: false,
        },
        ..decision()
    };
    let bare = Refusal {
        profile: None,
        correlation: Correlation::NotSupplied,
        parent: None,
        workload: None,
        sandbox: None,
        policy_revision: None,
        rules: Vec::new(),
        ..refusal(Refused::InvalidRequest)
    };
    let unmet = || vec!["kvm_access".to_owned()];
    let prerequisite = Refused::PrerequisiteUnmet {
        unmet: unmet(),
        after: Some(DECIDED),
    };
    let messages = [
        ("launcher-decision-no-policy", decided(no_policy)),
        ("launcher-decision-unresolved", decided(unresolved)),
        ("launcher-decision-in-part", decided(in_part)),
        ("launcher-refused-invalid-request", refused(bare)),
        (
            "launcher-refused-platform-unsupported",
            refused(refusal(Refused::PlatformUnsupported { unmet: unmet() })),
        ),
        (
            "launcher-refused-profile-unsupported",
            refused(refusal(Refused::ProfileUnsupported { unmet: unmet() })),
        ),
        (
            "launcher-refused-prerequisite-unmet",
            refused(refusal(prerequisite)),
        ),
        (
            "launcher-refused-audit-unavailable",
            refused(refusal(Refused::AuditUnavailable { after: None })),
        ),
        (
            "launcher-refused-input-not-granted",
            refused(refusal(Refused::InputNotGranted { after: DECIDED })),
        ),
        (
            "launcher-refused-input-refused",
            refused(Refusal {
                detail: Some(Reason::InputRefused),
                ..refusal(Refused::InputRefused { after: DECIDED })
            }),
        ),
        (
            "launcher-refused-order-refused",
            refused(Refusal {
                detail: Some(Reason::OverCap),
                ..refusal(Refused::OrderRefused { after: DECIDED })
            }),
        ),
    ];
    let numbered = (2..).zip(messages);
    numbered
        .map(|(sequence, (name, event))| (name, said(0x140, sequence, 1, event)))
        .collect()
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
        (
            "not-started",
            Outcome::NotStarted(Some(Reason::SandboxFailed)),
        ),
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
        ("intent", said(INTENT, 3, 2, intent(vec![DECIDED]))),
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
    // Of another launch, whose launcher was killed.
    let gone = Event::LauncherGone {
        launch: launch(),
        intent: INTENT,
    };
    let end = Event::Outcome {
        launch: launch(),
        intent: INTENT,
        outcome: Outcome::LauncherGone {
            started,
            ended: at(24),
            cancellation: Some(0x106),
        },
    };
    all.push(("launcher-gone", said(0x106, 4, 23, gone)));
    all.push(("ended-launcher-gone", said(0x107, 5, 24, end)));
    // Of another launch, which its user stopped, and of one that was stopped before its
    // start.
    let stop = Event::Stop {
        launch: launch(),
        intent: INTENT,
    };
    all.push(("stop", said(0x108, 4, 23, stop)));
    let ran = Outcome::Stopped {
        started,
        ended: at(24),
        cancellation: Some(0x108),
    };
    let never = Outcome::StoppedBeforeStart {
        cancellation: Some(0x108),
    };
    for (name, id, outcome) in [
        ("ended-stopped", 0x109, ran),
        ("stopped-before-start", 0x10a, never),
    ] {
        let event = Event::Outcome {
            launch: launch(),
            intent: INTENT,
            outcome,
        };
        all.push((name, said(id, 5, 24, event)));
    }
    let over_quota = Event::Outcome {
        launch: launch(),
        intent: INTENT,
        outcome: Outcome::AuditQuota { started, ended },
    };
    all.push(("over-quota", said(0x104, 16, 24, over_quota)));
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
        member: None,
    }
}

/// SEC-AUD-003: the names of a record's limits and details are this program's
/// own. A message holds numbers and codes for them, and no text.
#[test]
fn the_names_of_limits_and_details_are_the_programs_own() {
    let token = |name: &str| {
        let part = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
        name.len() <= 64 && name.bytes().all(part)
    };
    let host = label("host");
    let detail = |sent: &Said, sender| {
        let message = encode(sent).unwrap();
        assert_eq!(read(&mut &message[..]).unwrap(), *sent);
        record(sent, &from(sender, &host)).unwrap()["body"]["detail"].clone()
    };
    for &why in Reason::ALL {
        assert!(token(why.name()), "{}", why.name());
        let not_started = Event::Outcome {
            launch: launch(),
            intent: INTENT,
            outcome: Outcome::NotStarted(Some(why)),
        };
        let refusal = refused(Refusal {
            detail: Some(why),
            ..refusal(Refused::OrderRefused { after: DECIDED })
        });
        for (event, sender) in [(not_started, 0), (refusal, 1001)] {
            let written = detail(&said(0x104, 2, 2, event), sender);
            assert_eq!(written["value"], why.name());
        }
    }

    // A code that names no reason is no message. It is the last byte here.
    let refusal = refused(refusal(Refused::InvalidRequest));
    let mut message = encode(&said(1, 2, 2, refusal)).unwrap();
    assert_eq!(message.last(), Some(&0));
    *message.last_mut().unwrap() = 200;
    assert!(read(&mut &message[..]).is_err());

    let sent = said(INTENT, 2, 2, intent(vec![DECIDED]));
    let built = record(&sent, &from(0, &host)).unwrap();
    let limits = built["body"]["limits"]["value"].as_object().unwrap();
    let names: BTreeSet<&str> = limits.keys().map(String::as_str).collect();
    let ours: BTreeSet<&str> = self::limits().named().iter().map(|&(n, _)| n).collect();
    assert_eq!(names, ours);
    assert_eq!(limits["memory_bytes"], 512 << 20);
    assert!(names.iter().all(|n| token(n)));
}

/// SEC-AUD-006: what the helper withheld stays withheld, in the schema's form.
/// The schema takes any name as a reason, so a misspelt one of zcage's own is
/// found here.
#[test]
fn the_reasons_that_are_written_are_the_contracts() {
    let denials: Vec<&str> = Denial::ALL.iter().map(|why| why.name()).collect();
    assert_eq!(
        denials,
        [
            "policy_unavailable",
            "policy_invalid",
            "time_unavailable",
            "grant_id_in_use",
            "resource_unresolved",
            "parent_unknown",
            "parent_not_held",
            "parent_resource_mismatch",
            "parent_invalid",
            "parent_terminated",
            "parent_revoked",
            "parent_expired",
            "request_expired",
            "no_common_rights",
        ]
    );
    let unmet = Vec::new;
    let refusals = [
        Refused::InvalidRequest,
        Refused::PlatformUnsupported { unmet: unmet() },
        Refused::ProfileUnsupported { unmet: unmet() },
        Refused::PrerequisiteUnmet {
            unmet: unmet(),
            after: None,
        },
        Refused::AuditUnavailable { after: None },
        Refused::InputNotGranted { after: DECIDED },
        Refused::InputRefused { after: DECIDED },
        Refused::OrderRefused { after: DECIDED },
    ];
    assert_eq!(
        refusals.map(|reason| reason.name()),
        [
            "invalid_request",
            "platform_unsupported",
            "profile_unsupported",
            "prerequisite_unmet",
            "audit_unavailable",
            "input_not_granted",
            "input_refused",
            "order_refused",
        ]
    );
}

#[test]
fn a_withheld_argument_keeps_its_place_and_nothing_else() {
    let arguments = ["/probe", "--token", "made-up-value", "kept"].map(String::from);
    let Event::Intent {
        launch,
        profile,
        decisions,
        ..
    } = intent(vec![DECIDED])
    else {
        unreachable!()
    };
    let command = Command::new(arguments.to_vec()).unwrap();
    let event = Event::Intent {
        launch,
        profile,
        decisions,
        command: Redacted::of(&command),
        limits: limits(),
    };
    let sent = said(INTENT, 2, 2, event);
    let message = encode(&sent).unwrap();
    assert!(!message.windows(13).any(|part| part == b"made-up-value"));
    assert_eq!(read(&mut &message[..]).unwrap(), sent);

    let host = label("host");
    let built = record(&sent, &from(0, &host)).unwrap();
    let Event::Intent { command, .. } = &sent.event else {
        unreachable!()
    };
    let kept = evidence(command);
    let vector = &kept["arguments"]["value"]["vector"];
    let withheld = json!({ "encoding": "withheld", "withheld_reason": "suspected_credential" });
    assert_eq!(vector[2], withheld);
    assert_eq!(vector[3], json!({ "encoding": "utf8", "data": "kept" }));
    assert!(!kept.to_string().contains("made-up-value"));
    // The record holds no argument at all, and says that some were withheld.
    let named = reference(1, 2, &[3; 32], 4, command);
    assert_eq!(named["value"]["omissions"], json!(["suspected_credential"]));
    for argument in ["/probe", "--token", "made-up-value", "kept"] {
        assert!(!built.to_string().contains(argument), "{argument}");
        assert!(!named.to_string().contains(argument), "{argument}");
    }
}

/// An ordinary command is whole in its evidence, and a program path that looks
/// like a credential is withheld as any argument is.
#[test]
fn what_is_kept_as_evidence() {
    let kept = |arguments: &[&str]| {
        let all = arguments.iter().map(|&a| a.to_owned()).collect();
        evidence(&Redacted::of(&Command::new(all).unwrap()))
    };
    let Event::Intent { command, .. } = intent(vec![DECIDED]) else {
        unreachable!()
    };
    check_fixture(EVIDENCE, "command-intent", &evidence(&command));
    let named = reference(1, 2, &[0xc3; 32], 412, &command);
    let wanted = json!({
        "store": "00000000000000000000000000000001",
        "object": "00000000000000000000000000000002",
        "digest": format!("sha256:{}", "c3".repeat(32)),
        "size_bytes": 412,
        "omissions": [],
    });
    assert_eq!(named["value"], wanted);
    let withheld = kept(&["/password=made-up-value"]);
    let none = json!({ "status": "absent", "reason": "redacted" });
    assert_eq!(withheld["executable"], none);
}

fn fixture(name: &str) -> Value {
    let path = format!("{FIXTURES}/helper-{name}.json");
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn a_message_arrives_as_it_was_sent() {
    for (name, sent) in all().into_iter().chain(launchers()).chain(two_roots()) {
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
            "collector-read-refused",
            run(0x123, 3, 42, 52).read_refused(1001, REQUEST),
        ),
        (
            "collector-command-given",
            run(0x124, 4, 43, 53).read(
                1001,
                REQUEST,
                Shown::Given {
                    store: 0x701,
                    object: 0x702,
                },
            ),
        ),
        (
            "collector-command-expired",
            run(0x125, 5, 44, 54).read(1001, REQUEST, Shown::Expired),
        ),
        (
            "collector-command-denied",
            run(0x126, 6, 45, 55).read(1001, REQUEST, Shown::Denied),
        ),
        (
            "collector-requests-counted",
            run(0x127, 7, 86_446, 56).counted(1001, at(45), 3, 1, 0),
        ),
        (
            "collector-command-evidence-expired",
            run(0x128, 8, 2_592_100, 57).expired(0x701, 0x702, INTENT, 30),
        ),
        (
            "collector-clock-read",
            run(0x129, 9, 2_592_101, 58).clock_read(0x801, Duration::from_millis(86_400_250)),
        ),
        (
            "collector-epoch-closed-new-store",
            run(0x12b, 8, 46, 57).replaced(),
        ),
        (
            "collector-store-began",
            run(0x12c, 2, 1, 2).began(
                Some(0x701),
                LastRecord::At {
                    position: 57,
                    digest: [0xb4; 32],
                },
            ),
        ),
        (
            "collector-store-began-after-unread",
            run(0x12d, 2, 1, 2).began(None, LastRecord::Unknown),
        ),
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
    check_fixture(FIXTURES, name, built);
}

fn check_fixture(folder: &str, name: &str, built: &Value) {
    let path = format!("{folder}/{name}.json");
    if std::env::var_os("WRITE_FIXTURES").is_some() {
        fs::write(&path, format!("{built:#}\n")).unwrap();
    }
    let text = fs::read(&path).unwrap();
    let fixture: Value = serde_json::from_slice(&text).unwrap();
    assert_eq!(*built, fixture, "{name}");
}

#[test]
fn the_collectors_and_the_launchers_records_are_checked_fixtures() {
    for (name, built) in others() {
        check_own_fixture(name, &built);
    }
    let host = label("host-fixture");
    for (name, sent) in launchers() {
        check_own_fixture(name, &record(&sent, &from(1001, &host)).unwrap());
    }
    for (name, sent) in two_roots() {
        let mut built = record(&sent, &from(0, &host)).unwrap();
        if let Event::Intent { command, .. } = &sent.event {
            // As the service fills it in, with made-up facts of the file.
            built["body"]["command"] = reference(0x900d, 0xe71d, &[0xc3; 32], 412, command);
        }
        check_own_fixture(name, &built);
    }
}

/// The helper's fixture of a decision is the launcher's record, but for who
/// made it.
#[test]
fn a_decision_is_recorded_as_the_helper_recorded_it() {
    let host = label("host-fixture");
    let sent = said(DECIDED, 2, 1, decided(decision()));
    let mut built = record(&sent, &from(1001, &host)).unwrap();
    let mut expected = fixture("decision");
    assert_eq!(built["producer"]["role"], "launcher");
    for member in ["producer", "ingestion"] {
        built[member] = Value::Null;
        expected[member] = Value::Null;
    }
    assert_eq!(built, expected);
}

#[test]
fn the_records_are_those_of_the_checked_fixtures() {
    let host = label("host-fixture");
    for (name, sent) in all() {
        let mut built = record(&sent, &from(0, &host)).unwrap();
        // It never wrote these itself, so they are the collector's.
        let own = [
            "started",
            "launcher-gone",
            "ended-launcher-gone",
            "stop",
            "ended-stopped",
            "stopped-before-start",
        ];
        if own.contains(&name) {
            check_own_fixture(&format!("helper-{name}"), &built);
            continue;
        }
        let mut expected = fixture(name);
        if std::env::var_os("WRITE_FIXTURES").is_some() {
            // Each keeps the `ingestion` that it has.
            let mut written = built.clone();
            written["ingestion"] = expected["ingestion"].clone();
            let path = format!("{FIXTURES}/helper-{name}.json");
            fs::write(path, format!("{written:#}\n")).unwrap();
            expected = written;
        }
        let mut ingestion = json!({
            "collector_id": "zcage-collector",
            "ingested_at": "2026-01-01T00:00:30.250000000Z",
            "log_position": 77,
        });
        // SEC-AUD-003: a start says whose the session is, if there is room for
        // it, as in the checked fixture.
        if name == "epoch-started" {
            ingestion["caller"] = json!({ "status": "absent", "reason": "not_observed" });
            let with_room = Received {
                member: Some(1001),
                ..from(0, &host)
            };
            let named = record(&sent, &with_room).unwrap();
            assert_eq!(
                named["ingestion"]["caller"],
                expected["ingestion"]["caller"]
            );
        }
        assert_eq!(built["ingestion"], ingestion, "{name}");
        built["ingestion"] = Value::Null;
        expected["ingestion"] = Value::Null;
        assert_eq!(built, expected, "{name}");
    }
}

/// A new fixture of the helper's needs a message, or a reason here. The
/// launcher sends the decision, and the helper everything else.
#[test]
fn every_record_of_the_helpers_has_a_message() {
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
    sent.insert("decision".to_owned());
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
fn only_the_launcher_says_what_was_decided() {
    let host = label("host-fixture");
    for (name, sent) in launchers() {
        assert_eq!(
            record(&sent, &from(0, &host)),
            Err(Why::WrongSocket),
            "{name}"
        );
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
        Why::NotDecided,
        Why::NoResult,
        Why::EvidenceUnavailable,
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
    for body in [&[3][..], &[3, 0], &[3, 12], &[4], &[1, 0]] {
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
        said(INTENT, 2, 0, outcome(Outcome::NotStarted(None))),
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
                outcome: Outcome::NotStarted(None),
            },
        ),
    ] {
        assert!(encode(&sent).is_err(), "{sent:?}");
    }
}

/// The other side is not trusted to have used `encode`.
#[test]
fn a_damaged_message_is_refused_or_means_what_it_says() {
    for (name, sent) in all().into_iter().chain(launchers()).chain(two_roots()) {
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

/// The rules that the types do not hold by themselves.
#[test]
fn a_decision_that_contradicts_itself_is_not_sent() {
    use Denial::*;
    let granted = |held, expires_at_ms| Verdict::Granted {
        held,
        expires_at_ms,
        committed: true,
    };
    let denied = |why| Decision {
        verdict: Verdict::Denied(why),
        ..decision()
    };
    let now = decision().decided_at_ms.unwrap();
    let asked = decision().requested_expires_at_ms;
    let wrong = [
        // A grant.
        Decision {
            verdict: granted(NONE, asked),
            ..decision()
        },
        Decision {
            requested: READ,
            verdict: granted(BOTH, asked),
            ..decision()
        },
        Decision {
            requested: NONE,
            verdict: granted(READ, asked),
            ..decision()
        },
        Decision {
            resource: None,
            ..decision()
        },
        Decision {
            policy_revision: None,
            rules: Vec::new(),
            ..decision()
        },
        Decision {
            rules: Vec::new(),
            ..decision()
        },
        Decision {
            grant_id: decision().parent,
            ..decision()
        },
        Decision {
            decided_at_ms: None,
            ..decision()
        },
        Decision {
            verdict: granted(READ, now),
            ..decision()
        },
        Decision {
            verdict: granted(READ, asked + 1),
            ..decision()
        },
        // A denial.
        denied(PolicyUnavailable),
        Decision {
            policy_revision: None,
            rules: Vec::new(),
            ..denied(PolicyInvalid)
        },
        denied(TimeUnavailable),
        Decision {
            decided_at_ms: None,
            ..denied(GrantIdInUse)
        },
        denied(ResourceUnresolved),
        Decision {
            resource: None,
            ..denied(ParentUnknown)
        },
        Decision {
            grant_id: decision().parent,
            ..denied(ParentExpired)
        },
        denied(RequestExpired),
        Decision {
            decided_at_ms: Some(asked),
            ..denied(NoCommonRights)
        },
        // Rules.
        Decision {
            rules: vec![label("r"); 2],
            ..decision()
        },
        Decision {
            policy_revision: None,
            ..denied(PolicyUnavailable)
        },
    ];
    for decision in wrong {
        let sent = said(1, 2, 0, decided(decision));
        assert!(encode(&sent).is_err(), "{sent:?}");
    }
    let right = [
        Decision {
            grant_id: decision().parent,
            ..denied(ParentUnknown)
        },
        Decision {
            decided_at_ms: Some(asked),
            ..denied(RequestExpired)
        },
        denied(NoCommonRights),
        Decision {
            decided_at_ms: None,
            ..denied(TimeUnavailable)
        },
    ];
    for decision in right {
        let sent = said(1, 2, 0, decided(decision));
        assert!(encode(&sent).is_ok(), "{sent:?}");
    }
}

#[test]
fn a_refusal_or_an_intent_that_no_record_could_hold_is_not_sent() {
    let unmet = |unmet: &[&str]| {
        refusal(Refused::ProfileUnsupported {
            unmet: unmet.iter().map(|&n| n.to_owned()).collect(),
        })
    };
    let long = "a".repeat(65);
    let many: Vec<String> = (0..65).map(|n| format!("m{n}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let wrong = [
        refused(unmet(&[])),
        refused(unmet(&["a", "a"])),
        refused(unmet(&["Not-a-token"])),
        refused(unmet(&["1a"])),
        refused(unmet(&["a-b"])),
        refused(unmet(&[""])),
        refused(unmet(&[&long])),
        refused(unmet(&many)),
        refused(Refusal {
            profile: None,
            ..unmet(&["a"])
        }),
        refused(Refusal {
            policy_revision: None,
            ..refusal(Refused::InvalidRequest)
        }),
        refused(Refusal {
            rules: vec![label("r"); 2],
            ..refusal(Refused::InvalidRequest)
        }),
        // No helper was asked about these.
        refused(Refusal {
            detail: Some(Reason::OverCap),
            ..refusal(Refused::InvalidRequest)
        }),
        refused(Refusal {
            detail: Some(Reason::OverCap),
            ..refusal(Refused::InputNotGranted { after: DECIDED })
        }),
        Event::Intent {
            launch: Launched {
                rules: vec![label("r"); 2],
                ..launch()
            },
            profile: label("explorer"),
            decisions: vec![DECIDED],
            command: Redacted::of(&Command::new(vec!["/probe".to_owned()]).unwrap()),
            limits: limits(),
        },
        // It names itself.
        refused(refusal(Refused::OrderRefused { after: 1 })),
        intent(vec![]),
        intent(vec![DECIDED, DECIDED]),
        intent(vec![DECIDED, 1]),
        intent((1000..1065).collect()),
        // One decision has one parent.
        Event::Intent {
            launch: Launched {
                parent: None,
                ..launch()
            },
            profile: label("explorer"),
            decisions: vec![DECIDED],
            command: Redacted::of(&Command::new(vec!["/probe".to_owned()]).unwrap()),
            limits: limits(),
        },
        // No record takes a number this large.
        Event::Intent {
            launch: launch(),
            profile: label("explorer"),
            decisions: vec![DECIDED],
            command: Redacted::of(&Command::new(vec!["/probe".to_owned()]).unwrap()),
            limits: Limits {
                memory_bytes: 1 << 53,
                ..limits()
            },
        },
    ];
    for event in wrong {
        let sent = said(1, 2, 0, event);
        assert!(encode(&sent).is_err(), "{sent:?}");
    }
    let right = said(1, 2, 0, intent((1000..1064).collect()));
    assert!(encode(&right).is_ok());
}

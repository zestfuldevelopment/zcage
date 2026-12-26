//! SEC-AUD-003 and SEC-AUD-004: from the records to the answer of `zcage result`
//! (docs/design/zb-m1-formats.md). The records are those that the collector
//! writes for the messages of a launcher and a helper.

use super::*;
use crate::records::{Received, Socket, record};
use serde_json::json;
use std::time::Duration;
use zcage_protocol::message::audit::{
    Correlation, Decision, Denial, Event, Launched, Outcome, Redacted, Refusal, Refused, Said,
    Verdict, encode_reply, read_reply,
};
use zcage_protocol::message::{Command, Holder, Label, Limits, Reason, Rights};

const USER: u32 = 1001;
const REQUEST: u128 = 0x100;
const STARTED: Duration = Duration::from_secs(1_767_225_600);
const ENDED: Duration = Duration::from_secs(1_767_225_601);

const READ: Rights = Rights {
    read: true,
    write: false,
};

/// One message: who sends it, its number in that session, and what it says.
#[derive(Clone)]
struct Sent {
    sender: u32,
    run: u128,
    sequence: u64,
    event: Event,
}

/// The event ID of a session's message.
fn id(sender: u32, run: u128, sequence: u64) -> u128 {
    u128::from(sender) << 64 | run << 16 | u128::from(sequence)
}

/// The launcher's message `sequence`.
fn launcher(sequence: u64, event: Event) -> Sent {
    Sent {
        sender: USER,
        run: 1,
        sequence,
        event,
    }
}

/// The helper's message `sequence` of the launch's session.
fn helper(sequence: u64, event: Event) -> Sent {
    Sent {
        sender: HELPER,
        run: 2,
        sequence,
        event,
    }
}

/// The record that the collector writes for `sent`, at `position` of its log.
fn written(sent: &Sent, position: u64) -> Value {
    let said = Said {
        event_id: id(sent.sender, sent.run, sent.sequence),
        epoch: u128::from(sent.sender) << 64 | sent.run,
        sequence: sent.sequence,
        at: STARTED,
        event: sent.event.clone(),
    };
    let host = Label::new("host-fixture").unwrap();
    let from = Received {
        socket: match sent.sender {
            HELPER => Socket::Helper,
            _ => Socket::Launcher,
        },
        sender: sent.sender,
        at: STARTED,
        log_position: position,
        host: &host,
        arch: "x86_64",
        member: Some(USER),
    };
    record(&said, &from).unwrap()
}

/// What is stored after `sent` arrived in this order, from position 1 on.
fn stored(sent: &[Sent]) -> Answers {
    let mut answers = Answers::default();
    for (position, one) in (1..).zip(sent) {
        answers.note(one.sender, &written(one, position));
    }
    answers
}

fn answer(sent: &[Sent]) -> Found {
    stored(sent).result(USER, REQUEST).unwrap()
}

fn standing(sent: &[Sent]) -> Standing {
    answer(sent).standing
}

fn started() -> Sent {
    launcher(1, Event::SessionStarted)
}

fn closed(sequence: u64) -> Sent {
    launcher(sequence, Event::SessionClosed)
}

fn helper_started() -> Sent {
    helper(1, Event::SessionStarted)
}

fn decision(input: &str, granted: bool, correlation: Correlation) -> Event {
    let holder = |subject| Holder {
        subject,
        sandbox: subject + 1,
    };
    let verdict = match granted {
        true => Verdict::Granted {
            held: READ,
            expires_at_ms: u64::MAX,
            committed: true,
        },
        false => Verdict::Denied(Denial::NoCommonRights),
    };
    Event::Decision(Box::new(Decision {
        request_id: REQUEST,
        input: Label::new(input).unwrap(),
        requester: holder(0x201),
        recipient: holder(0x203),
        parent: 0x301,
        grant_id: 0x302,
        resource: Some(0x401),
        requested: READ,
        requested_delegable: Rights::default(),
        requested_expires_at_ms: u64::MAX,
        decided_at_ms: Some(1),
        generation: 1,
        policy_revision: Some([0xa1; 32]),
        rules: vec![Label::new("rule-read").unwrap()],
        correlation,
        verdict,
    }))
}

fn grant(sequence: u64) -> Sent {
    let said = Correlation::NotSupplied;
    launcher(sequence, decision("source", true, said))
}

fn denial(sequence: u64) -> Sent {
    let said = Correlation::NotSupplied;
    launcher(sequence, decision("source", false, said))
}

fn refusal(reason: Refused, correlation: Correlation) -> Event {
    Event::Refusal(Box::new(Refusal {
        request_id: REQUEST,
        reason,
        profile: Some(Label::new("explorer").unwrap()),
        correlation,
        parent: None,
        workload: None,
        sandbox: None,
        policy_revision: None,
        rules: Vec::new(),
        detail: None,
    }))
}

fn refused_at(sequence: u64) -> Sent {
    let said = Correlation::NotSupplied;
    launcher(sequence, refusal(Refused::InvalidRequest, said))
}

fn launch() -> Launched {
    Launched {
        request_id: REQUEST,
        caller: USER,
        parent: Some(0x301),
        workload: 0x203,
        sandbox: 0x204,
        gvisor: Label::new("release-20261222.0").unwrap(),
        policy_revision: [0xa1; 32],
        rules: Vec::new(),
    }
}

/// The intent's event ID, which what follows names.
fn intent_id() -> u128 {
    id(HELPER, 2, 2)
}

fn intent() -> Sent {
    helper(
        2,
        Event::Intent {
            launch: launch(),
            profile: Label::new("explorer").unwrap(),
            decisions: vec![id(USER, 1, 2)],
            command: Redacted::of(&Command::new(vec!["/probe".to_owned()]).unwrap()),
            limits: Limits {
                cpu_thousandths: 1000,
                memory_bytes: 1 << 30,
                processes: 64,
                scratch_bytes: 1 << 30,
                wall_ms: 60_000,
                input_bytes: 1 << 20,
                input_entries: 64,
            },
        },
    )
}

fn workload_started(sequence: u64) -> Sent {
    let event = Event::WorkloadStarted {
        launch: launch(),
        intent: intent_id(),
        started: STARTED,
    };
    helper(sequence, event)
}

fn outcome(sequence: u64, outcome: Outcome) -> Sent {
    let event = Event::Outcome {
        launch: launch(),
        intent: intent_id(),
        outcome,
    };
    helper(sequence, event)
}

fn exit(code: u8) -> Outcome {
    Outcome::Exited {
        started: STARTED,
        ended: ENDED,
        code,
    }
}

const UNRESOLVED: Outcome = Outcome::Unresolved {
    started: STARTED,
    cancellation: None,
};

const NOT_STARTED: Outcome = Outcome::NotStarted(None);

fn end(result: Ran, cause: Option<&str>, status: Option<Status>) -> End {
    End {
        result,
        cause: cause.map(str::to_owned),
        trigger: None,
        exit_status: status,
        reported_exit_status: None,
    }
}

fn exited(code: u32) -> End {
    let status = Some(Status::ExitCode(code));
    end(Ran::Terminated, Some("workload_exit"), status)
}

fn unresolved() -> End {
    end(Ran::Unresolved, None, None)
}

fn not_started() -> End {
    end(Ran::NotStarted, Some("setup_failed"), None)
}

fn refused(reason: &str) -> Standing {
    Standing::Refused {
        reason: reason.to_owned(),
        unmet: Vec::new(),
        whole: true,
    }
}

/// A session of the launcher with a grant for each of two inputs, and one of
/// the helper with its intent. Neither has its end.
fn begun() -> Vec<Sent> {
    let second = launcher(3, decision("other", true, Correlation::NotSupplied));
    vec![started(), grant(2), second, helper_started(), intent()]
}

/// Without the record at `at`.
fn without(mut sent: Vec<Sent>, at: usize) -> Vec<Sent> {
    sent.remove(at);
    sent
}

fn with(mut sent: Vec<Sent>, more: impl IntoIterator<Item = Sent>) -> Vec<Sent> {
    sent.extend(more);
    sent
}

/// Rows 1 and 2: what contradicts.
#[test]
fn records_that_contradict_each_other_are_said_to_disagree() {
    let disagree = Standing::RecordsDisagree;
    // Two ends.
    let two = with(begun(), [outcome(3, exit(0)), outcome(4, exit(1))]);
    assert_eq!(standing(&two), disagree);
    let two = with(begun(), [outcome(3, NOT_STARTED), outcome(4, exit(0))]);
    assert_eq!(standing(&two), disagree);
    // A refusal, and it ran. It outranks records that are missing.
    for ran in [outcome(3, exit(0)), workload_started(3)] {
        let both = with(begun(), [refused_at(4), ran.clone()]);
        assert_eq!(standing(&both), disagree);
        let hole = with(without(begun(), 1), [refused_at(4), ran]);
        assert_eq!(standing(&hole), disagree);
    }
}

/// Row 3: a refusal beside nothing of the helper's, or beside `not_started`.
#[test]
fn a_refusal_stands_beside_nothing_and_beside_not_started() {
    let is = refused("invalid_request");
    assert_eq!(standing(&[started(), refused_at(2)]), is);
    let after = with(begun(), [refused_at(4), outcome(3, NOT_STARTED)]);
    assert_eq!(standing(&after), is);
    // Also where a record is missing: it comes before `in_doubt`.
    let hole = with(
        without(begun(), 1),
        [refused_at(4), outcome(3, NOT_STARTED)],
    );
    assert_eq!(standing(&hole), is);
    assert_eq!(standing(&[refused_at(5)]), is);
    // An intent without an end is not overruled.
    let open = with(begun(), [refused_at(4)]);
    assert_eq!(standing(&open), Standing::Open);
    let stop = Event::Stop {
        launch: launch(),
        intent: intent_id(),
    };
    let asked = [started(), refused_at(2), helper_started(), helper(3, stop)];
    assert_eq!(standing(&asked), Standing::RecordsMissing);
    // Nor is `unresolved`: something may still run.
    let unsaid = with(begun(), [refused_at(4), outcome(3, UNRESOLVED)]);
    assert_eq!(standing(&unsaid), Standing::Ended(unresolved()));
}

/// Where two rows of the page's table apply, the upper one is taken: here rows
/// 1 and 3, and rows 4 and 6.
#[test]
fn of_two_rows_that_apply_the_upper_one_is_taken() {
    // A refusal beside two ends that differ, and neither is a run.
    let cancelled = Outcome::StoppedBeforeStart { cancellation: None };
    let ends = [outcome(3, NOT_STARTED), outcome(4, cancelled)];
    let sent = with(with(begun(), ends), [refused_at(4)]);
    assert_eq!(standing(&sent), Standing::RecordsDisagree);
    // Only denials of a launcher that has ended, and an end of a whole session
    // of the helper's, although the intent that it names is not stored.
    let apart = |one: Sent| Sent { run: 3, ..one };
    let sent = [
        started(),
        denial(2),
        closed(3),
        apart(helper_started()),
        apart(outcome(2, NOT_STARTED)),
        apart(helper(3, Event::SessionClosed)),
    ];
    assert_eq!(standing(&sent), Standing::Ended(not_started()));
}

/// Rows 4 and 5.
#[test]
fn an_end_is_in_doubt_only_where_a_record_is_missing_or_in_question() {
    let ends = [
        outcome(3, exit(3)),
        helper(4, Event::SessionClosed),
        closed(4),
    ];
    let whole = with(begun(), ends);
    assert_eq!(standing(&whole), Standing::Ended(exited(3)));
    let doubt = Standing::InDoubt(exited(3));
    // A gap in the launcher's numbers, or in the helper's. **A session is one of
    // the request's by the records that name it,** so a second one stays.
    assert_eq!(standing(&without(whole.clone(), 1)), doubt);
    assert_eq!(standing(&without(whole.clone(), 4)), doubt);
    // A record after the close, and two records at one number.
    assert_eq!(standing(&with(whole.clone(), [grant(5)])), doubt);
    let twice = with(whole.clone(), [launcher(2, Event::SessionClosed)]);
    assert_eq!(standing(&twice), doubt);
    // A session that only has no closing record does not count.
    for close in [6, 7] {
        let open = without(whole.clone(), close);
        assert_eq!(standing(&open), Standing::Ended(exited(3)));
    }
    // An end beside denials is the end.
    let denied = with(
        vec![started(), denial(2), closed(3), helper_started()],
        [outcome(2, exit(3))],
    );
    assert_eq!(standing(&denied), Standing::Ended(exited(3)));
}

/// Row 6: only denials, and the launcher has ended.
#[test]
fn only_denials_of_a_launcher_that_has_ended_are_not_authorized() {
    let is = refused("not_authorized");
    assert_eq!(standing(&[started(), denial(2), closed(3)]), is);
    // While the launcher may go on, the next input can be granted.
    assert_eq!(standing(&[started(), denial(2)]), Standing::Open);
    // With a record missing, it may have been.
    assert_eq!(
        standing(&[started(), denial(3), closed(4)]),
        Standing::RecordsMissing
    );
    // What was last decided about each input counts, by the session's numbers.
    let taken_back = [started(), grant(2), denial(3), closed(4)];
    assert_eq!(standing(&taken_back), is);
    let second = [started(), grant(3), denial(2), closed(4)];
    assert_eq!(standing(&second), Standing::RecordsMissing);
    let other = launcher(3, decision("other", true, Correlation::NotSupplied));
    let one_granted = [started(), denial(2), other, closed(4)];
    assert_eq!(standing(&one_granted), Standing::RecordsMissing);
}

/// Rows 8 to 11.
#[test]
fn without_an_end_it_is_open_or_a_record_is_missing() {
    assert_eq!(standing(&begun()), Standing::Open);
    assert_eq!(standing(&without(begun(), 1)), Standing::RecordsMissing);
    assert_eq!(standing(&without(begun(), 3)), Standing::RecordsMissing);
    // A grant as the last word.
    let last = [started(), grant(2), closed(3)];
    assert_eq!(standing(&last), Standing::RecordsMissing);
    assert_eq!(standing(&[started(), grant(2)]), Standing::Open);
}

/// SEC-RES-004: inputs are kept up to the most that a launch may have. With more,
/// one of them may be granted.
#[test]
fn more_inputs_than_a_launch_has_are_never_all_denied() {
    let many = |count: u64| {
        let mut sent = vec![started()];
        sent.extend((0..count).map(|n| {
            let said = Correlation::NotSupplied;
            launcher(2 + n, decision(&format!("input-{n}"), false, said))
        }));
        sent.push(closed(2 + count));
        standing(&sent)
    };
    let most = DECISIONS_MAX as u64;
    assert_eq!(many(most), refused("not_authorized"));
    assert_eq!(many(most + 1), Standing::RecordsMissing);
}

/// An end that is learned later may follow `unresolved`, and records arrive in
/// any order.
#[test]
fn unresolved_yields_to_a_true_end_in_either_order() {
    for true_end in [exit(0), NOT_STARTED] {
        let after = with(begun(), [outcome(3, UNRESOLVED), outcome(4, true_end)]);
        let before = with(begun(), [outcome(4, true_end), outcome(3, UNRESOLVED)]);
        let said = standing(&with(begun(), [outcome(3, true_end)]));
        assert_eq!(standing(&after), said);
        assert_eq!(standing(&before), said);
    }
    let unsaid = with(begun(), [outcome(3, UNRESOLVED)]);
    assert_eq!(standing(&unsaid), Standing::Ended(unresolved()));
}

/// Every order of `sent` gives the same answer.
fn in_every_order(sent: &[Sent]) -> Found {
    let said = answer(sent);
    let mut sent = sent.to_vec();
    // Heap's algorithm.
    let mut counts = vec![0; sent.len()];
    let mut at = 1;
    let mut orders = 1;
    while at < sent.len() {
        if counts[at] < at {
            let other = if at % 2 == 0 { 0 } else { counts[at] };
            sent.swap(other, at);
            assert_eq!(answer(&sent), said, "order {orders}");
            orders += 1;
            counts[at] += 1;
            at = 1;
        } else {
            counts[at] = 0;
            at += 1;
        }
    }
    assert_eq!(orders, (1..=sent.len()).product::<usize>());
    said
}

#[test]
fn the_answer_is_the_same_in_every_order_of_the_records() {
    let given = Correlation::Given(7);
    let stop = Event::Stop {
        launch: launch(),
        intent: intent_id(),
    };
    let stopped = Outcome::Stopped {
        started: STARTED,
        ended: ENDED,
        cancellation: Some(id(HELPER, 2, 3)),
    };
    let asked = [
        started(),
        launcher(2, decision("source", true, given)),
        closed(3),
        intent(),
        helper(3, stop),
        outcome(4, stopped),
        outcome(5, UNRESOLVED),
    ];
    // Without the helper's start, which would make eight times as many orders.
    let mut want = end(Ran::Terminated, Some("cancelled"), None);
    want.trigger = Some("explicit_request".to_owned());
    let found = in_every_order(&asked);
    assert_eq!(found.standing, Standing::InDoubt(want));
    assert_eq!(found.correlation_id, Some(7));
    // Inputs, taken back and given.
    let decided = [
        started(),
        launcher(2, decision("source", true, given)),
        launcher(3, decision("other", false, given)),
        launcher(4, decision("source", false, given)),
        closed(5),
    ];
    let found = in_every_order(&decided);
    assert_eq!(found.standing, refused("not_authorized"));
    // Two refusals: the first by session and number counts.
    let refusals = [
        started(),
        launcher(2, refusal(Refused::InvalidRequest, given)),
        launcher(3, refusal(Refused::AuditUnavailable { after: None }, given)),
        launcher(4, decision("source", true, given)),
        closed(5),
    ];
    let found = in_every_order(&refusals);
    assert_eq!(found.standing, refused("invalid_request"));
    let both = with(begun(), [outcome(3, exit(0)), refused_at(4)]);
    let found = in_every_order(&both);
    assert_eq!(found.standing, Standing::RecordsDisagree);
}

#[test]
fn the_correlation_id_is_the_launchers_and_one() {
    let said = |first, second| {
        let sent = [
            started(),
            launcher(2, decision("source", false, first)),
            launcher(3, refusal(Refused::InvalidRequest, second)),
        ];
        answer(&sent).correlation_id
    };
    let (none, redacted) = (Correlation::NotSupplied, Correlation::Redacted);
    let (seven, eight) = (Correlation::Given(7), Correlation::Given(8));
    assert_eq!(said(seven, seven), Some(7));
    assert_eq!(said(seven, none), Some(7));
    assert_eq!(said(redacted, seven), Some(7));
    assert_eq!(said(none, redacted), None);
    assert_eq!(said(seven, eight), None);
    // A third does not bring one back.
    let sent = [
        started(),
        launcher(2, decision("source", false, seven)),
        launcher(3, decision("other", false, eight)),
        launcher(4, decision("third", false, seven)),
    ];
    assert_eq!(answer(&sent).correlation_id, None);
}

/// SEC-PLAT-002: a refusal names every missing item.
#[test]
fn a_refusal_gives_its_reason_and_what_is_unmet() {
    let unmet = |names: &[&str]| names.iter().map(|&n| n.to_owned()).collect::<Vec<_>>();
    let said = |reason| {
        let given = Correlation::NotSupplied;
        standing(&[started(), launcher(2, refusal(reason, given))])
    };
    let mut named: Vec<String> = unmet::all();
    named.truncate(64);
    let all = Refused::PlatformUnsupported {
        unmet: named.clone(),
    };
    assert_eq!(
        said(all),
        Standing::Refused {
            reason: "platform_unsupported".to_owned(),
            unmet: named,
            whole: true,
        }
    );
    // A name that zcage does not have is not repeated, and the answer says that
    // one is missing: alone, and beside one that it has.
    for (names, kept) in [
        (&["of_somebody_else"][..], &[][..]),
        (&["gvisor_backend", "of_somebody_else"], &["gvisor_backend"]),
        (&["of_somebody_else", "linux", "and_another"], &["linux"]),
    ] {
        let reason = Refused::ProfileUnsupported {
            unmet: unmet(names),
        };
        assert_eq!(
            said(reason),
            Standing::Refused {
                reason: "profile_unsupported".to_owned(),
                unmet: unmet(kept),
                whole: false,
            },
            "{names:?}"
        );
    }
    for reason in [
        Refused::InputNotGranted { after: 1 },
        Refused::InputRefused { after: 1 },
        Refused::OrderRefused { after: 1 },
    ] {
        let name = reason.name();
        assert_eq!(said(reason), refused(name));
    }
}

/// SEC-PLAT-002: a record of a zcage with other words. The reason is never taken
/// for one that this one knows.
#[test]
fn a_reason_that_is_not_known_here_stays_a_refusal() {
    let given = Correlation::NotSupplied;
    let reason = Refused::PlatformUnsupported {
        unmet: vec!["linux".to_owned()],
    };
    let sent = launcher(2, refusal(reason, given));
    let mut record = written(&sent, 1);
    let said = |record: &Value| {
        let mut answers = Answers::default();
        answers.note(USER, record);
        answers.result(USER, REQUEST).unwrap().standing
    };
    for (word, named) in [
        (json!("of_a_newer_zcage"), "linux"),
        (json!(7), "linux"),
        (json!(reason::NOT_KNOWN_HERE), "linux"),
    ] {
        record["body"]["reason"]["value"] = word;
        let want = Standing::Refused {
            reason: reason::NOT_KNOWN_HERE.to_owned(),
            unmet: vec![named.to_owned()],
            whole: true,
        };
        assert_eq!(said(&record), want);
    }
    // And a name that is no text.
    record["body"]["unmet"]["value"] = json!(["linux", 7]);
    let Standing::Refused { unmet, whole, .. } = said(&record) else {
        panic!("not refused");
    };
    assert_eq!((unmet, whole), (vec!["linux".to_owned()], false));
    assert!(!reason::ALL.contains(&reason::NOT_KNOWN_HERE));
}

/// SEC-PLAT-002: **the place of a name in this release's list is never stored or
/// sent.** A list in another order would then give other names after an upgrade.
#[test]
fn records_and_replies_hold_the_names_and_never_their_places() {
    let unmet: Vec<String> = [UNMET.last(), UNMET.first()]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    let given = Correlation::NotSupplied;
    let reason = Refused::PlatformUnsupported {
        unmet: unmet.clone(),
    };
    let sent = [launcher(2, refusal(reason, given))];
    assert_eq!(written(&sent[0], 1)["body"]["unmet"]["value"], json!(unmet));
    let reply = encode_reply(Ok(&answer(&sent)));
    let holds = |text: &str| reply.windows(text.len()).any(|at| at == text.as_bytes());
    assert!(unmet.iter().all(|name| holds(name)), "{reply:?}");
    let read = read_reply(&mut reply.as_slice()).unwrap().unwrap();
    let Standing::Refused { unmet: names, .. } = read.standing else {
        panic!("not refused");
    };
    assert_eq!(names, [unmet[1].clone(), unmet[0].clone()]);
}

/// The trigger is that of the stop which the end names.
#[test]
fn the_cause_and_trigger_are_those_of_the_records() {
    let cancellation = Some(id(HELPER, 2, 3));
    let stops = [
        (
            Event::Stop {
                launch: launch(),
                intent: intent_id(),
            },
            "explicit_request",
        ),
        (
            Event::TimeLimit {
                launch: launch(),
                intent: intent_id(),
            },
            "wall_time_limit",
        ),
        (
            Event::LauncherGone {
                launch: launch(),
                intent: intent_id(),
            },
            "launcher_gone",
        ),
    ];
    let outcomes = [
        Outcome::Stopped {
            started: STARTED,
            ended: ENDED,
            cancellation,
        },
        Outcome::TimeLimit {
            started: STARTED,
            ended: ENDED,
            cancellation,
        },
        Outcome::LauncherGone {
            started: STARTED,
            ended: ENDED,
            cancellation,
        },
    ];
    for ((stop, trigger), ended) in stops.into_iter().zip(outcomes) {
        let sent = with(begun(), [helper(3, stop.clone()), outcome(4, ended)]);
        let mut want = end(Ran::Terminated, Some("cancelled"), None);
        want.trigger = Some(trigger.to_owned());
        assert_eq!(standing(&sent), Standing::Ended(want.clone()));
        // Another stop of the launch is not the one that ended it.
        let other = helper(5, stops_other(&stop));
        assert_eq!(
            standing(&with(sent, [other])),
            Standing::Ended(want.clone())
        );
        // Its record is lost.
        want.trigger = None;
        let lost = with(begun(), [outcome(4, ended)]);
        assert_eq!(standing(&lost), Standing::InDoubt(want));
    }
    let ran = |result, cause| Standing::Ended(end(result, cause, None));
    let said = |one| standing(&with(begun(), [outcome(3, one)]));
    let unknown = Outcome::Unknown {
        started: STARTED,
        ended: ENDED,
    };
    assert_eq!(said(unknown), ran(Ran::Terminated, None));
    let quota = Outcome::AuditQuota {
        started: STARTED,
        ended: ENDED,
    };
    let limit = ran(Ran::Terminated, Some("resource_limit_kill"));
    assert_eq!(said(quota), limit);
    let before = Outcome::StoppedBeforeStart { cancellation: None };
    assert_eq!(said(before), ran(Ran::NotStarted, Some("cancelled")));
    let failed = Outcome::NotStarted(Some(Reason::OverCap));
    assert_eq!(said(failed), Standing::Ended(not_started()));
    let signal = Outcome::Signalled {
        started: STARTED,
        ended: ENDED,
        signal: 9,
        core_dumped: true,
    };
    let status = Some(Status::Signal(9));
    let killed = end(Ran::Terminated, Some("workload_exit"), status);
    assert_eq!(said(signal), Standing::Ended(killed));
}

/// A stop of another kind than `stop`.
fn stops_other(stop: &Event) -> Event {
    let launch = launch();
    let intent = intent_id();
    match stop {
        Event::Stop { .. } => Event::TimeLimit { launch, intent },
        _ => Event::Stop { launch, intent },
    }
}

/// Row 7, and where it stands: what is older than a recovered start has lost its
/// end, whether or not a record is missing.
#[test]
fn what_is_older_than_a_recovered_start_has_lost_its_end() {
    let after = |sent: &[Sent], position: u64| {
        let mut answers = stored(sent);
        answers.recovered(position);
        answers.result(USER, REQUEST).unwrap().standing
    };
    let next = |sent: &[Sent]| sent.len() as u64 + 1;
    for sent in [
        begun(),
        without(begun(), 1),
        without(begun(), 3),
        vec![started(), grant(2), closed(3)],
        vec![started(), grant(2)],
        vec![started(), denial(2)],
        with(begun(), [refused_at(4)]),
    ] {
        assert_eq!(
            after(&sent, next(&sent)),
            Standing::EndLost,
            "{}",
            sent.len()
        );
        // Its last record is not before the position.
        assert_ne!(after(&sent, next(&sent) - 2), Standing::EndLost);
    }
    // An end, a refusal and only denials are what they were.
    let ended = with(begun(), [outcome(3, UNRESOLVED)]);
    assert_eq!(after(&ended, 100), Standing::Ended(unresolved()));
    let was = [started(), refused_at(2)];
    assert_eq!(after(&was, 100), refused("invalid_request"));
    let denied = [started(), denial(2), closed(3)];
    assert_eq!(after(&denied, 100), refused("not_authorized"));
    // A position that was taken over is never taken back.
    let mut answers = stored(&begun());
    answers.recovered(100);
    answers.recovered(1);
    let said = answers.result(USER, REQUEST).unwrap().standing;
    assert_eq!(said, Standing::EndLost);
}

#[test]
fn a_check_looks_at_no_more_sessions_than_it_lists() {
    let mut answers = Answers::default();
    for n in 0..LISTED_MAX + 5 {
        let id = format!("{n:x}");
        let record = json!({
            "event_type": "producer.epoch_started",
            "event_id": id,
            "producer": { "id": "p", "role": "launcher", "epoch": id, "sequence": 1 },
        });
        answers.note(1001, &record);
    }
    assert_eq!(answers.check(1001).listed.len(), LISTED_MAX);
}

/// SEC-PLAT-002: each unmet name has its bit, and a refusal keeps them all.
#[test]
fn every_unmet_name_has_a_bit_of_its_own() {
    let mut names = UNMET.clone();
    assert!(names.len() <= 128, "{}", names.len());
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), UNMET.len());
    let body = json!({
        "reason": { "value": reason::PREREQUISITE_UNMET },
        "unmet": { "value": *UNMET },
    });
    let Standing::Refused { unmet, whole, .. } = refused_of(&body) else {
        panic!("not refused");
    };
    assert_eq!((unmet, whole), (UNMET.clone(), true));
}

fn refused_of(body: &Value) -> Standing {
    super::refused(super::refusal((0, 0), body))
}

/// SEC-AUD-003: the words are those of the schema, so that none is lost.
#[test]
fn the_causes_and_triggers_are_the_schemas() {
    let schema = include_str!("../../../../schemas/audit/event.schema.json");
    let schema: Value = serde_json::from_str(schema).unwrap();
    let values = |body: &str, field: &str| {
        schema["$defs"][body]["properties"][field]["properties"]["value"]["enum"].clone()
    };
    assert_eq!(values("outcome_body", "cause"), json!(CAUSES));
    assert_eq!(values("cancellation_body", "trigger"), json!(TRIGGERS));
}

/// SEC-AUD-003: **each word of an outcome comes out as the record has it,** and
/// the reply takes it to the asker. The command makes its document from these
/// words by the one table. Every result with every cause, trigger and kind of
/// status is asked, which is all that the schema allows and more.
#[test]
fn every_word_of_an_outcome_comes_out_as_the_record_has_it() {
    let schema = include_str!("../../../../schemas/audit/event.schema.json");
    let schema: Value = serde_json::from_str(schema).unwrap();
    let words = |body: &str, field: &str| -> Vec<String> {
        let all = &schema["$defs"][body]["properties"][field]["properties"]["value"]["enum"];
        let all = all.as_array().unwrap().iter();
        all.map(|word| word.as_str().unwrap().to_owned()).collect()
    };
    let or_none = |all: Vec<String>| {
        let all = all.into_iter().map(Some);
        all.chain([None]).collect::<Vec<Option<String>>>()
    };
    let results = words("outcome_body", "result");
    assert_eq!(results.len(), 3, "a new result needs its row: {results:?}");
    let causes = or_none(words("outcome_body", "cause"));
    let triggers = or_none(words("cancellation_body", "trigger"));
    let statuses = [
        None,
        Some(Status::ExitCode(0)),
        Some(Status::ExitCode(u32::MAX)),
        Some(Status::Signal(9)),
    ];
    let fact = |status: Status| match status {
        Status::ExitCode(code) => json!({ "value": { "kind": "exit_code", "code": code } }),
        Status::Signal(signal) => json!({ "value": { "kind": "signal", "signal": signal } }),
    };
    let stop = Event::Stop {
        launch: launch(),
        intent: intent_id(),
    };
    let stop = written(&helper(3, stop), 100);
    let ask = |result: &str, cause: &Option<String>, trigger: &Option<String>, status| {
        let mut sent = begun();
        let (mut stop, mut sequence) = (stop.clone(), 3);
        let cancelled = cause.as_deref() == Some("cancelled");
        let mut answers = stored(&sent);
        if let (true, Some(trigger)) = (cancelled, trigger) {
            stop["body"]["trigger"]["value"] = json!(trigger);
            answers.note(HELPER, &stop);
            sequence = 4;
        }
        sent.push(outcome(sequence, exit(0)));
        let mut record = written(sent.last().unwrap(), 101);
        record["body"]["result"] = json!({ "value": result });
        record["body"]["cause"] = json!({ "value": cause });
        record["body"]["cancellation_event_id"] = match sequence {
            4 => json!({ "value": stop["event_id"] }),
            _ => json!({}),
        };
        let (host, workload): (Option<Status>, Option<Status>) = status;
        record["body"]["exit_status"] = host.map_or(json!({}), fact);
        record["workload_statements"]["reported_exit_status"] = workload.map_or(json!({}), fact);
        answers.note(HELPER, &record);
        answers.result(USER, REQUEST).unwrap()
    };
    for result in &results {
        for cause in &causes {
            for trigger in &triggers {
                for (host, workload) in statuses
                    .iter()
                    .flat_map(|&host| statuses.iter().map(move |&w| (host, w)))
                {
                    let found = ask(result, cause, trigger, (host, workload));
                    let cancelled = cause.as_deref() == Some("cancelled");
                    let want = match result.as_str() {
                        // Nobody can say more of it.
                        "unresolved" => unresolved(),
                        result => End {
                            result: match result {
                                "terminated" => Ran::Terminated,
                                "not_started" => Ran::NotStarted,
                                other => panic!("a new result: {other}"),
                            },
                            cause: cause.clone(),
                            trigger: trigger.clone().filter(|_| cancelled),
                            exit_status: host,
                            reported_exit_status: workload,
                        },
                    };
                    let what = (result, cause, trigger, host, workload);
                    assert_eq!(found.standing, Standing::Ended(want), "{what:?}");
                    let reply = encode_reply(Ok(&found));
                    let read = read_reply(&mut reply.as_slice()).unwrap().unwrap();
                    assert_eq!(read, found, "{what:?}");
                }
            }
        }
    }
}

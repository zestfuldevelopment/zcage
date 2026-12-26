//! SEC-AUD-004 and SEC-AUD-005: what a user may ask the collector about the
//! user's own records, and what a question can do to those who write.

use super::*;
use serde_json::Value;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::AtomicBool;
use zcage_protocol::message::audit::{
    Checked, Connection, Denial, End, Found, LISTED_MAX, Listed, Ran, Redacted, Refusal, Refused,
    Standing, State, Status, encode_check, encode_question, read_checked, read_reply,
};
use zcage_protocol::message::{Reason as HelperSaid, Unread};

#[path = "allowance.rs"]
mod allowance;
#[path = "command.rs"]
mod command;
#[path = "compare.rs"]
mod compare;

const OTHER: u32 = 1002;
const REQUEST: u128 = 0x100;
const UNUSED: u128 = 0x999;

/// Room for more connections than a test has at once. One that was just dropped
/// may still have its place.
fn roomy() -> Limits {
    Limits {
        launchers: 1000,
        each_user: 1000,
        ..patient()
    }
}

impl Collector {
    /// A connection on which `user` only asks, so it starts no session.
    fn asker(&self, user: u32) -> Connection<UnixStream> {
        self.user.store(user, Ordering::SeqCst);
        Connection::open(connect(&self.launcher)).unwrap()
    }

    fn result(&self, user: u32, request: u128) -> Result<Found, Why> {
        self.asker(user).ask(request).unwrap()
    }

    fn checked(&self, user: u32) -> Checked {
        self.asker(user).check().unwrap().unwrap()
    }
}

/// One run of a producer, on its own connection.
struct Producer {
    stream: UnixStream,
    epoch: u128,
}

impl Producer {
    /// `run` sets this run apart from every other of the same sender.
    fn new(collector: &Collector, sender: u32, run: u64) -> Producer {
        let stream = match sender {
            ROOT => collector.helper(),
            user => {
                collector.user.store(user, Ordering::SeqCst);
                greeted(&collector.launcher)
            }
        };
        Producer {
            stream,
            epoch: id(sender, run) | 1 << 80,
        }
    }

    fn event_id(&self, sequence: u64) -> u128 {
        (self.epoch << 16) | u128::from(sequence)
    }

    fn send_as(&mut self, event_id: u128, sequence: u64, event: Event) -> Answer {
        let said = Said {
            event_id,
            epoch: self.epoch,
            sequence,
            ..said(0, sequence, event)
        };
        tell(&mut self.stream, &said).unwrap()
    }

    fn send(&mut self, sequence: u64, event: Event) -> Answer {
        self.send_as(self.event_id(sequence), sequence, event)
    }

    fn keep(&mut self, sequence: u64, event: Event) {
        assert_eq!(self.send(sequence, event), KEPT);
    }

    fn start(collector: &Collector, sender: u32, run: u64) -> Producer {
        let mut producer = Producer::new(collector, sender, run);
        producer.keep(1, Event::SessionStarted);
        producer
    }
}

/// The helper's words about `user`'s request.
fn launched(user: u32) -> Launched {
    let Event::Outcome { launch, .. } = outcome(1, 0) else {
        unreachable!()
    };
    Launched {
        caller: user,
        rules: vec![Label::new("rule-read").unwrap()],
        ..launch
    }
}

fn intended(user: u32, decision: u128) -> Event {
    Event::Intent {
        launch: launched(user),
        profile: Label::new("explorer").unwrap(),
        decisions: vec![decision],
        command: Redacted::of(&Command::new(vec!["/probe".to_owned()]).unwrap()),
        limits: crate::LIMITS,
    }
}

fn exited(user: u32, intent: u128, code: u8) -> Event {
    let Event::Outcome { outcome, .. } = outcome(1, code) else {
        unreachable!()
    };
    Event::Outcome {
        launch: launched(user),
        intent,
        outcome,
    }
}

fn decided() -> Event {
    Event::Decision(Box::new(grant()))
}

fn denied() -> Event {
    let mut decision = grant();
    decision.verdict = Verdict::Denied(Denial::NoCommonRights);
    Event::Decision(Box::new(decision))
}

/// The collector's records of refused reads.
fn reads(folder: &Folder) -> Vec<serde_json::Value> {
    let mut records = folder.records();
    records.retain(|r| r["event_type"] == "audit.read");
    records
}

/// Sends one question and takes the reply as it comes.
fn raw(collector: &Collector, user: u32, question: &[u8]) -> Vec<u8> {
    collector.user.store(user, Ordering::SeqCst);
    let mut stream = greeted(&collector.launcher);
    stream.write_all(question).unwrap();
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let mut body = vec![0; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut body).unwrap();
    body
}

/// The answer about a request whose records give no correlation ID.
fn found(standing: Standing) -> Result<Found, Why> {
    Ok(Found {
        correlation_id: None,
        standing,
    })
}

fn refused(reason: &str) -> Standing {
    Standing::Refused {
        reason: reason.to_owned(),
        unmet: Vec::new(),
        whole: true,
    }
}

fn end(result: Ran, cause: Option<&str>, exit_status: Option<Status>) -> End {
    End {
        result,
        cause: cause.map(str::to_owned),
        trigger: None,
        exit_status,
        reported_exit_status: None,
    }
}

/// The end of a workload that ran and ended with `code`.
fn exit_of(code: u32) -> Standing {
    let status = Some(Status::ExitCode(code));
    Standing::Ended(end(Ran::Terminated, Some("workload_exit"), status))
}

/// SEC-AUD-003: the helper's reason in a refusal is for the audit. It changes
/// nothing of what the one who asked is told.
#[test]
fn a_refusal_with_a_detail_is_answered_like_one_without() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut launcher = Producer::start(&collector, USER, 1);
    let requests = [(0x300, None), (0x301, Some(HelperSaid::OverCap))];
    for (sequence, (request, detail)) in (2..).zip(requests) {
        let refusal = Refusal {
            request_id: request,
            reason: Refused::OrderRefused { after: 1 },
            profile: None,
            correlation: Correlation::NotSupplied,
            parent: None,
            workload: None,
            sandbox: None,
            policy_revision: None,
            rules: Vec::new(),
            detail,
        };
        launcher.keep(sequence, Event::Refusal(Box::new(refusal)));
    }
    let [without, with] = requests.map(|(request, _)| collector.result(USER, request));
    assert_eq!(without, found(refused("order_refused")));
    assert_eq!(with, without);
    collector.stop();
    let kept = folder.records();
    let details: Vec<&Value> = kept
        .iter()
        .filter(|record| record["event_type"] == "launch.refused")
        .map(|record| &record["body"]["detail"]["value"])
        .collect();
    assert_eq!(details, [&Value::Null, &Value::from("over_cap")]);
}

#[test]
fn a_result_says_how_far_a_request_got() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let ask = || collector.result(USER, REQUEST);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    assert_eq!(ask(), found(Standing::Open));
    let decision = launcher.event_id(2);
    let mut helper = Producer::start(&collector, ROOT, 2);
    helper.keep(2, intended(USER, decision));
    assert_eq!(ask(), found(Standing::Open));
    let intent = helper.event_id(2);
    helper.keep(3, exited(USER, intent, 0));
    // The end is stored, and neither session has its closing record. That is
    // not a record that is missing: the launcher's is still open now.
    assert_eq!(ask(), found(exit_of(0)));
    assert!(ask().unwrap().succeeded());
    helper.keep(4, Event::SessionClosed);
    launcher.keep(3, Event::SessionClosed);
    assert_eq!(ask(), found(exit_of(0)));
    assert!(reads(&folder).is_empty());
    collector.stop();
    // And the same from what is stored.
    let collector = try_start(&folder, roomy()).unwrap();
    assert_eq!(collector.result(USER, REQUEST), found(exit_of(0)));
    collector.stop();
}

/// SEC-AUD-004: `zcage result --wait` asks again each second, so asking about
/// an open launch of one's own must write nothing at all.
#[test]
fn asking_about_ones_own_open_launch_writes_no_record() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let mut helper = Producer::start(&collector, ROOT, 2);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    let before = folder.records();
    for _ in 0..61 {
        assert_eq!(collector.result(USER, REQUEST), found(Standing::Open));
    }
    assert_eq!(folder.records(), before);
    collector.stop();
}

#[test]
fn a_foreign_request_and_a_missing_one_get_the_same_answer_and_record() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let mut helper = Producer::start(&collector, ROOT, 2);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    let foreign = raw(&collector, OTHER, &encode_question(REQUEST));
    let missing = raw(&collector, OTHER, &encode_question(UNUSED));
    assert_eq!(foreign, missing);
    assert_eq!(collector.result(OTHER, REQUEST), Err(Why::NoResult));
    // The owner of the request is not told of a missing one either.
    let own = raw(&collector, USER, &encode_question(UNUSED));
    assert_eq!(own, missing);
    collector.stop();
    let mut stored = reads(&folder);
    assert_eq!(stored.len(), 4);
    for record in &stored {
        assert_eq!(record["producer"]["role"], "collector");
        assert_eq!(record["body"]["operation"]["value"], "result");
        assert_eq!(record["body"]["decision"]["value"], "denied");
    }
    assert_eq!(stored[0]["body"]["requester"]["value"]["id"], "uid-1002");
    assert_eq!(stored[3]["body"]["requester"]["value"]["id"], "uid-1001");
    // Nothing but what was asked, and where the record stands, sets the
    // foreign one apart from the missing one.
    for record in &mut stored[..2] {
        for member in ["event_id", "event_time", "ingestion", "producer"] {
            record[member] = serde_json::Value::Null;
        }
        record["body"]["target"] = serde_json::Value::Null;
    }
    assert_eq!(stored[0], stored[1]);
}

/// The reply to `user` about `request`, which they are to know nothing of: the
/// same bytes as about an ID that nobody has used.
fn as_unused(collector: &Collector, user: u32, request: u128) -> Vec<u8> {
    let theirs = raw(collector, user, &encode_question(request));
    assert_eq!(theirs, raw(collector, user, &encode_question(UNUSED)));
    theirs
}

/// SEC-AUD-004: another user's ID and one that never was get the same bytes,
/// with an empty, a damaged and a full store. A new store has its test beside
/// the allowances'.
#[test]
fn a_foreign_request_and_a_missing_one_are_alike_whatever_the_store_holds() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let nothing = as_unused(&collector, OTHER, REQUEST);
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let mut helper = Producer::start(&collector, ROOT, 2);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    helper.keep(3, exited(USER, helper.event_id(2), 0));
    assert_eq!(as_unused(&collector, OTHER, REQUEST), nothing);
    collector.stop();

    // Its last record is cut off.
    let segment = folder.store().join("segment-0000000000000001");
    let bytes = fs::read(&segment).unwrap();
    fs::write(&segment, &bytes[..bytes.len() - 20]).unwrap();
    let collector = try_start(&folder, roomy()).unwrap();
    assert!(collector.checked(USER).lost);
    assert_eq!(as_unused(&collector, OTHER, REQUEST), nothing);
    collector.stop();

    // No record of a refused question can be kept.
    let folder = Folder::new();
    fill(&folder);
    let collector = try_start(&folder, roomy()).unwrap();
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let mode = |mode| fs::set_permissions(folder.store(), fs::Permissions::from_mode(mode));
    mode(0o500).unwrap();
    let mut recorded = 0;
    while collector.result(OTHER, UNUSED) == Err(Why::NoResult) {
        recorded += 1;
        assert!(recorded < 100, "the store does not fill");
    }
    let full = as_unused(&collector, OTHER, REQUEST);
    assert_ne!(full, nothing);
    assert_eq!(collector.result(OTHER, REQUEST), Err(Why::NotKept));
    mode(0o700).unwrap();
    collector.stop();
}

#[test]
fn a_refused_question_ends_its_connection() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    // Answered questions leave it open.
    let mut asker = collector.asker(USER);
    assert!(asker.ask(REQUEST).unwrap().is_ok());
    assert!(asker.check().unwrap().is_ok());
    assert!(asker.ask(REQUEST).unwrap().is_ok());
    assert_eq!(asker.ask(UNUSED).unwrap(), Err(Why::NoResult));
    assert!(!asker.is_open());
    // And the collector reads no question that follows a refused one.
    let mut stream = greeted(&collector.launcher);
    let questions = [encode_question(UNUSED), encode_question(REQUEST)].concat();
    stream.write_all(&questions).unwrap();
    let first = read_answer(&mut stream).unwrap();
    assert_eq!(first, Answer::Refused(Why::NoResult));
    assert!(closed(&mut stream));
    collector.stop();
    assert_eq!(reads(&folder).len(), 2);
}

#[test]
fn what_another_user_says_under_a_request_id_does_not_show() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut mine = Producer::start(&collector, USER, 1);
    mine.keep(2, decided());
    mine.keep(3, Event::SessionClosed);
    // The same request ID, from another user's launcher and of another user's
    // order.
    let mut theirs = Producer::start(&collector, OTHER, 1);
    theirs.keep(2, decided());
    let mut helper = Producer::start(&collector, ROOT, 2);
    helper.keep(2, exited(OTHER, 0x55, 0));
    let own = collector.result(USER, REQUEST);
    // A grant, and nothing after the launcher's end.
    assert_eq!(own, found(Standing::RecordsMissing));
    let other = collector.result(OTHER, REQUEST);
    assert_eq!(other, found(exit_of(0)));
    assert_eq!(collector.checked(USER).sessions, 1);
    assert_eq!(collector.checked(OTHER).sessions, 2);
    assert_eq!(collector.checked(1003).sessions, 0);
    collector.stop();
}

#[test]
fn the_collectors_own_sessions_are_nobodys() {
    let folder = Folder::new();
    try_start(&folder, roomy()).unwrap().stop();
    let collector = try_start(&folder, roomy()).unwrap();
    // Not even of the user that it runs as, who owns the test's folder. Nobody
    // else has sent anything here.
    let own = fs::metadata(&folder.0).unwrap().uid();
    assert_eq!(collector.checked(own).sessions, 0);
    collector.stop();
}

#[test]
fn check_names_each_session_and_how_whole_it_is() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut complete = Producer::start(&collector, USER, 1);
    complete.keep(2, Event::SessionClosed);
    let no_end = Producer::start(&collector, USER, 2);
    let mut gap = Producer::start(&collector, USER, 3);
    gap.keep(3, decided());
    gap.keep(4, Event::SessionClosed);
    // Two records at one place in the session.
    let mut repeated = Producer::start(&collector, USER, 4);
    repeated.keep(2, decided());
    assert_eq!(repeated.send_as(0x77, 2, Event::SessionClosed), KEPT);
    let mut late = Producer::start(&collector, USER, 5);
    late.keep(2, Event::SessionClosed);
    late.keep(3, decided());
    // A helper's session whose intent has no outcome.
    let mut launcher = Producer::start(&collector, USER, 7);
    launcher.keep(2, decided());
    launcher.keep(3, Event::SessionClosed);
    let mut open = Producer::start(&collector, ROOT, 8);
    open.keep(2, intended(USER, launcher.event_id(2)));
    open.keep(3, Event::SessionClosed);
    // Two records under one event ID, in two sessions.
    let mut first = Producer::start(&collector, USER, 9);
    first.keep(2, Event::SessionClosed);
    let mut second = Producer::start(&collector, USER, 10);
    let taken = first.event_id(2);
    assert_eq!(
        second.send_as(taken, 2, Event::SessionClosed),
        Answer::Conflicting
    );

    let listed = |checked: &Checked| -> Vec<(u128, bool, State)> {
        let one = |s: &Listed| (s.epoch, s.helpers, s.state);
        checked.listed.iter().map(one).collect()
    };
    let checked = collector.checked(USER);
    assert!(!checked.lost);
    assert_eq!((checked.sessions, checked.incomplete), (9, 7));
    // Those that are not complete first, and each kind with the newest first.
    assert_eq!(
        listed(&checked),
        [
            (second.epoch, false, State::Damaged),
            (first.epoch, false, State::Damaged),
            (open.epoch, true, State::Open),
            (late.epoch, false, State::Damaged),
            (repeated.epoch, false, State::Damaged),
            (gap.epoch, false, State::Damaged),
            (no_end.epoch, false, State::NoEnd),
            (launcher.epoch, false, State::Complete),
            (complete.epoch, false, State::Complete),
        ]
    );
    assert_eq!(collector.checked(OTHER).listed, []);
    // What fills the gap makes that session whole.
    gap.keep(2, decided());
    assert_eq!(collector.checked(USER).incomplete, 6);
    let before = collector.checked(USER);
    assert!(reads(&folder).is_empty());
    collector.stop();

    // The check of a copy judges each session alike, but that it does not count
    // an open intent or a shared event ID against a session.
    let report = folder.report();
    for session in report.sessions.iter().filter(|s| s.role != "collector") {
        let epoch = u128::from_str_radix(&session.epoch.replace('-', ""), 16).unwrap();
        let Some(said) = before.listed.iter().find(|l| l.epoch == epoch) else {
            continue;
        };
        let shared = [first.epoch, second.epoch, open.epoch].contains(&epoch);
        if !shared {
            assert_eq!(
                said.state == State::Complete,
                session.complete(),
                "{epoch:x}"
            );
        }
    }
    let collector = try_start(&folder, roomy()).unwrap();
    assert_eq!(collector.checked(USER), before);
    collector.stop();
}

#[test]
fn a_check_lists_no_more_than_its_limit_and_counts_them_all() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let no_end = Producer::start(&collector, USER, 0);
    let many = LISTED_MAX as u64 + 5;
    for run in 1..=many {
        let mut session = Producer::start(&collector, USER, run);
        session.keep(2, Event::SessionClosed);
    }
    let checked = collector.checked(USER);
    assert_eq!(u64::from(checked.sessions), many + 1);
    assert_eq!(checked.incomplete, 1);
    assert_eq!(checked.listed.len(), LISTED_MAX);
    // The oldest is not pushed out by those that are complete.
    assert_eq!(checked.listed[0].epoch, no_end.epoch);
    collector.stop();
}

/// The helper's outcome of `request`, one of `USER`'s.
fn ended(request: u128, outcome: Outcome) -> Event {
    Event::Outcome {
        launch: Launched {
            request_id: request,
            ..launched(USER)
        },
        intent: request + 0x1000,
        outcome,
    }
}

#[test]
fn each_ending_is_reported_as_the_helper_said_it() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let started = Duration::from_secs(1_767_225_600);
    let ended_at = started + Duration::from_secs(1);
    let exit = |code| Outcome::Exited {
        started,
        ended: ended_at,
        code,
    };
    let unresolved = Outcome::Unresolved {
        started,
        cancellation: None,
    };
    let ran = |cause, status| Standing::Ended(end(Ran::Terminated, cause, status));
    let cancelled = ran(Some("cancelled"), None);
    let unsaid = Standing::Ended(end(Ran::Unresolved, None, None));
    let not_started = end(Ran::NotStarted, Some("setup_failed"), None);
    let cases = [
        (Outcome::NotStarted(None), Standing::Ended(not_started)),
        (exit(3), exit_of(3)),
        (
            Outcome::Signalled {
                started,
                ended: ended_at,
                signal: 9,
                core_dumped: false,
            },
            ran(Some("workload_exit"), Some(Status::Signal(9))),
        ),
        // No record of the stop is here, so no trigger is.
        (
            Outcome::TimeLimit {
                started,
                ended: ended_at,
                cancellation: Some(0x99),
            },
            cancelled.clone(),
        ),
        (
            Outcome::LauncherGone {
                started,
                ended: ended_at,
                cancellation: None,
            },
            cancelled,
        ),
        (
            Outcome::Unknown {
                started,
                ended: ended_at,
            },
            ran(None, None),
        ),
        (unresolved, unsaid),
    ];
    let mut helper = Producer::start(&collector, ROOT, 1);
    let mut sequence = 1;
    let mut say = |helper: &mut Producer, request, outcome| {
        sequence += 1;
        helper.keep(sequence, ended(request, outcome));
        collector.result(USER, request).unwrap().standing
    };
    for (request, (outcome, standing)) in (0x200..).zip(cases.clone()) {
        assert_eq!(say(&mut helper, request, outcome), standing);
    }
    // The true end, learned later, follows `unresolved`.
    assert_eq!(say(&mut helper, 0x206, exit(0)), exit_of(0));
    // The same end again says nothing new, and `unresolved` that comes after a
    // true end takes nothing from it: records can arrive in any order.
    assert_eq!(say(&mut helper, 0x201, exit(3)), exit_of(3));
    assert_eq!(say(&mut helper, 0x200, unresolved), cases[0].1);
    // Any other second end contradicts the first.
    let disagree = Standing::RecordsDisagree;
    assert_eq!(say(&mut helper, 0x201, exit(0)), disagree);
    let mut launcher = Producer::start(&collector, USER, 2);
    let refusal = Event::Refusal(Box::new(Refusal {
        request_id: 0x300,
        reason: Refused::InvalidRequest,
        profile: None,
        correlation: Correlation::NotSupplied,
        parent: None,
        workload: None,
        sandbox: None,
        policy_revision: None,
        rules: Vec::new(),
        detail: None,
    }));
    launcher.keep(2, refusal);
    let said = collector.result(USER, 0x300);
    assert_eq!(said, found(refused("invalid_request")));
    collector.stop();
}

#[test]
fn an_outcome_that_arrives_before_its_intent_still_closes_it() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    // The intent is sent again after its outcome, as from a spool.
    let mut helper = Producer::start(&collector, ROOT, 2);
    let intent = helper.event_id(3);
    helper.keep(2, exited(USER, intent, 0));
    helper.keep(3, intended(USER, launcher.event_id(2)));
    helper.keep(4, Event::SessionClosed);
    let listed = collector.checked(USER).listed;
    let helpers = listed.iter().find(|l| l.helpers).unwrap();
    assert_eq!(helpers.state, State::Complete);
    collector.stop();
}

#[test]
fn a_request_in_more_sessions_than_are_looked_at_is_not_whole() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    for run in 1..=9 {
        let mut launcher = Producer::start(&collector, USER, run);
        launcher.keep(2, denied());
        launcher.keep(3, Event::SessionClosed);
        let standing = match run {
            9 => Standing::RecordsMissing,
            _ => refused("not_authorized"),
        };
        let said = collector.result(USER, REQUEST);
        assert_eq!(said, found(standing), "{run}");
    }
    collector.stop();
}

/// The length of the frame that starts at `at`.
fn frame(bytes: &[u8], at: usize) -> usize {
    12 + u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize + 32
}

#[test]
fn what_a_cut_takes_is_not_reported_as_success() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    launcher.keep(3, Event::SessionClosed);
    let mut helper = Producer::start(&collector, ROOT, 2);
    helper.keep(2, intended(USER, launcher.event_id(2)));
    helper.keep(3, exited(USER, helper.event_id(2), 0));
    helper.keep(4, Event::SessionClosed);
    assert!(collector.result(USER, REQUEST).unwrap().succeeded());
    assert!(!collector.checked(USER).lost);
    collector.stop();
    // The helper's end and the collector's are cut away.
    let segment = folder.store().join("segment-0000000000000001");
    let bytes = fs::read(&segment).unwrap();
    let mut frames = vec![92];
    while *frames.last().unwrap() < bytes.len() {
        let at = *frames.last().unwrap();
        frames.push(at + frame(&bytes, at));
    }
    // The closing records of the collector and the helper are cut away, and
    // then the helper's end too.
    let cut = |records: usize| {
        fs::write(&segment, &bytes[..frames[frames.len() - records - 1]]).unwrap();
        let collector = try_start(&folder, roomy()).unwrap();
        let said = collector.result(USER, REQUEST);
        let checked = collector.checked(USER);
        assert!(checked.lost);
        assert_eq!((checked.sessions, checked.incomplete), (2, 1));
        collector.stop();
        fs::write(&segment, &bytes).unwrap();
        said
    };
    // The end is there, so it is said. `audit check` tells of the loss.
    assert_eq!(cut(2), found(exit_of(0)));
    assert_eq!(cut(3), found(Standing::Open));
}

#[test]
fn a_store_that_is_not_understood_answers_no_question() {
    let folder = Folder::new();
    let format = folder.store().join("format");
    fs::write(&format, "another format\n").unwrap();
    let collector = try_start(&folder, roomy()).unwrap();
    assert_eq!(collector.result(USER, REQUEST), Err(Why::StoreUnknown));
    let checked = collector.asker(USER).check().unwrap();
    assert_eq!(checked, Err(Why::StoreUnknown));
    // A refused check ends its connection too.
    let mut stream = greeted(&collector.launcher);
    stream.write_all(&encode_check()).unwrap();
    let refused = read_checked(&mut stream).unwrap();
    assert_eq!(refused, Err(Why::StoreUnknown));
    assert!(closed(&mut stream));
    collector.stop();
    assert_eq!(fs::read(&format).unwrap(), b"another format\n");
    assert_eq!(fs::read_dir(folder.store()).unwrap().count(), 1);
}

#[test]
fn only_the_launchers_socket_is_asked() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    for question in [encode_question(REQUEST), encode_check()] {
        let mut helper = collector.helper();
        helper.write_all(&question).unwrap();
        let answer = read_answer(&mut helper).unwrap();
        assert_eq!(answer, Answer::Refused(Why::WrongSocket));
    }
    collector.stop();
    assert!(reads(&folder).is_empty());
}

/// Appends records until the first segment has room for only a few more.
fn fill(folder: &Folder) {
    const SEGMENT: usize = 64 * 1024 * 1024;
    const ROOM: usize = 8 * 1024;
    const RECORD: usize = 1024 * 1024;
    let (mut store, _) = Store::open(&folder.store()).unwrap();
    let segment = folder.store().join("segment-0000000000000001");
    let mut length = 92;
    let mut sequence = 0;
    while SEGMENT - length > ROOM {
        sequence += 1;
        let mut record = serde_json::json!({
            "schema_version": "zcage.audit/v1",
            "event_id": format!("filler-{sequence}"),
            "event_type": "filler",
            "producer": { "id": "filler", "role": "launcher", "epoch": "0", "sequence": sequence },
            "ingestion": { "log_position": store.next_position() },
            "filler": "",
        });
        let bare = 12 + record.to_string().len() + 32;
        let size = (SEGMENT - ROOM - length).clamp(bare, RECORD - 100);
        record["filler"] = "x".repeat(size - bare).into();
        store.append(USER, &record).unwrap();
        length = fs::metadata(&segment).unwrap().len() as usize;
    }
}

#[test]
fn a_read_that_cannot_be_recorded_is_not_answered() {
    let folder = Folder::new();
    fill(&folder);
    let limits = Limits {
        refused: Duration::from_millis(300),
        ..roomy()
    };
    let collector = try_start(&folder, limits).unwrap();
    // No further segment can be made, so there is room for a few records only.
    let mode = |mode| fs::set_permissions(folder.store(), fs::Permissions::from_mode(mode));
    mode(0o500).unwrap();
    let mut recorded = 0;
    let last = loop {
        match collector.result(USER, UNUSED) {
            Err(Why::NoResult) if recorded < 100 => recorded += 1,
            other => break other,
        }
    };
    // One that was tried and not kept holds its connection's place too.
    let mut stream = greeted(&collector.launcher);
    let begun = Instant::now();
    stream.write_all(&encode_question(UNUSED)).unwrap();
    let again = read_reply(&mut stream).unwrap();
    assert!(closed(&mut stream));
    let took = begun.elapsed();
    mode(0o700).unwrap();
    assert!(took >= limits.refused, "{took:?}");
    assert_eq!(last, Err(Why::NotKept));
    assert_eq!(again, Err(Why::NotKept));
    assert!(recorded > 0);
    collector.stop();
    let stored = fs::read(folder.store().join("segment-0000000000000001")).unwrap();
    let text = String::from_utf8_lossy(&stored);
    assert_eq!(text.matches("\"audit.read\"").count(), recorded);
}

#[test]
fn a_question_that_waits_when_the_collector_stops_is_not_answered() {
    const ASKED: usize = 2000;
    let folder = Folder::new();
    let limits = Limits {
        message: Duration::from_secs(10),
        ..roomy()
    };
    let collector = try_start(&folder, limits).unwrap();
    for run in 0..LISTED_MAX as u64 {
        Producer::start(&collector, USER, run);
    }
    collector.user.store(USER, Ordering::SeqCst);
    let mut stream = greeted(&collector.launcher);
    // More long replies than the socket holds, so the collector is left
    // writing one, with questions still to read.
    let mut unsent = stream.try_clone().unwrap();
    let sender = thread::spawn(move || {
        let _ = unsent.write_all(&encode_check().repeat(ASKED));
    });
    thread::sleep(Duration::from_millis(500));
    let stop = thread::spawn(move || collector.stop());
    thread::sleep(Duration::from_millis(500));
    let mut answered = 0;
    let refused = loop {
        match read_checked(&mut stream) {
            Ok(Ok(_)) => answered += 1,
            Ok(Err(why)) => break Some(why),
            Err(Unread::Closed) => break None,
            Err(other) => panic!("{other:?}"),
        }
    };
    // The stop ends the reading side. Linux still hands over the questions that
    // wait there, and each is refused; macOS drops them, so none is left to
    // refuse.
    let dropped = cfg!(target_os = "macos") && refused.is_none();
    assert!(dropped || refused == Some(Why::Stopping), "{refused:?}");
    assert!(answered < ASKED, "{answered}");
    stop.join().unwrap();
    sender.join().unwrap();
}

/// How long the slowest of some records takes to be kept.
fn slowest_write(helper: &mut Producer) -> Duration {
    let mut slowest = Duration::ZERO;
    for sequence in 2..22 {
        let begun = Instant::now();
        helper.keep(sequence, exited(USER, 0x55, 0));
        slowest = slowest.max(begun.elapsed());
        thread::sleep(Duration::from_millis(20));
    }
    slowest
}

#[test]
fn a_reader_that_stops_reading_holds_up_no_write() {
    let folder = Folder::new();
    let limits = Limits {
        message: Duration::from_secs(10),
        ..roomy()
    };
    let collector = try_start(&folder, limits).unwrap();
    let mut helper = Producer::start(&collector, ROOT, 1);
    for run in 0..LISTED_MAX as u64 {
        Producer::start(&collector, USER, run);
    }
    collector.user.store(USER, Ordering::SeqCst);
    let mut deaf = greeted(&collector.launcher);
    deaf.set_nonblocking(true).unwrap();
    // Questions with long replies, until the collector can write no more of
    // them and so reads no more.
    let question = encode_check();
    let (mut at, mut refused) = (0, 0);
    while refused < 3 {
        match deaf.write(&question[at..]) {
            Ok(taken) => (at, refused) = ((at + taken) % question.len(), 0),
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::WouldBlock);
                refused += 1;
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    let slowest = slowest_write(&mut helper);
    assert!(slowest < limits.message / 2, "{slowest:?}");
    drop(deaf);
    collector.stop();
}

/// SEC-AUD-004: one connection asks for a result and for a check, again as soon
/// as it has a reply, and a writer is served meanwhile. This notices a collector
/// that does not let a writer in between two questions, or that pauses after an
/// answered one of either kind. Its bounds are wide, so it shows no more than
/// that.
#[test]
fn answered_questions_on_one_connection_hold_up_no_write() {
    const ENOUGH: usize = 20;
    const WITHIN: Duration = Duration::from_secs(20);
    let folder = Folder::new();
    // A pause this long after an answer leaves no time for enough rounds.
    let limits = Limits {
        refused: Duration::from_secs(2),
        ..roomy()
    };
    let collector = try_start(&folder, limits).unwrap();
    let mut helper = Producer::start(&collector, ROOT, 1);
    for run in 0..LISTED_MAX as u64 {
        Producer::start(&collector, USER, run);
    }
    // A record of the user's own, so that there is a result to answer.
    helper.keep(2, exited(USER, 0x55, 0));
    let mut asker = collector.asker(USER);
    let done = AtomicBool::new(false);
    // Rounds of one result and one check.
    let answered = std::sync::atomic::AtomicUsize::new(0);
    let begun = Instant::now();
    let (slowest, written) = thread::scope(|scope| {
        let (done, answered) = (&done, &answered);
        let (asked, first) = std::sync::mpsc::channel();
        scope.spawn(move || {
            while !done.load(Ordering::SeqCst) && begun.elapsed() < WITHIN {
                asker.ask(REQUEST).unwrap().unwrap();
                asker.check().unwrap().unwrap();
                if answered.fetch_add(1, Ordering::SeqCst) == 0 {
                    asked.send(()).unwrap();
                }
            }
        });
        // The writer begins when the questions have.
        first.recv_timeout(WITHIN).expect("no round was answered");
        let (mut slowest, mut written) = (Duration::ZERO, 0);
        // Until both sides have done their part.
        while (written < ENOUGH || answered.load(Ordering::SeqCst) <= ENOUGH)
            && begun.elapsed() < WITHIN
        {
            written += 1;
            let at = Instant::now();
            helper.keep(written as u64 + 2, exited(USER, 0x55, 0));
            slowest = slowest.max(at.elapsed());
            thread::sleep(Duration::from_millis(20));
        }
        done.store(true, Ordering::SeqCst);
        (slowest, written)
    });
    let answered = answered.into_inner();
    assert!(
        written >= ENOUGH && answered > ENOUGH,
        "only {written} records and {answered} rounds within {WITHIN:?}"
    );
    assert!(slowest < limits.message, "{slowest:?}");
    collector.stop();
    // An answered question writes nothing. Only a refused read is recorded.
    assert!(reads(&folder).is_empty());
}

/// Asks for a request that there is none of, and takes whatever comes of it, or
/// hangs up before the reply.
fn ask_in_vain(path: &PathBuf, hang_up: bool) {
    let Ok(mut stream) = UnixStream::connect(path) else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    // One whom the collector refuses is greeted and then dropped.
    let _ = write_greeting(&mut stream);
    if read_greeting(&mut stream).is_err() {
        return;
    }
    if stream.write_all(&encode_question(UNUSED)).is_ok() && !hang_up {
        let _ = read_answer(&mut stream);
    }
}

#[test]
fn a_flood_of_questions_holds_up_no_write_and_is_slowed() {
    let folder = Folder::new();
    let limits = patient();
    let collector = try_start(&folder, limits).unwrap();
    let mut helper = Producer::start(&collector, ROOT, 1);
    collector.user.store(USER, Ordering::SeqCst);
    let done = AtomicBool::new(false);
    let path = &collector.launcher;
    let begun = Instant::now();
    let slowest = thread::scope(|scope| {
        // Twice as many as one user may have at once, each asking again and
        // again on a new connection. Every other one does not wait for the
        // reply, which gets it no other place sooner.
        for n in 0..2 * limits.each_user {
            let done = &done;
            scope.spawn(move || {
                while !done.load(Ordering::SeqCst) {
                    ask_in_vain(path, n % 2 == 1);
                    thread::sleep(Duration::from_millis(1));
                }
            });
        }
        let slowest = slowest_write(&mut helper);
        done.store(true, Ordering::SeqCst);
        slowest
    });
    let took = begun.elapsed();
    // A sync to disk can be slow, and each refused read is one.
    assert!(slowest < limits.message, "{slowest:?}");
    collector.stop();
    // One record for each of the user's places in each pause, and one more to
    // begin.
    let pauses = took.as_millis() / limits.refused.as_millis() + 2;
    let most = pauses as usize * limits.each_user;
    let recorded = reads(&folder).len();
    assert!(recorded <= most, "{recorded} in {took:?}");
    assert!(recorded > 0);
}

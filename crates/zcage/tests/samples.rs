//! SEC-PLAT-002, SEC-PLAT-007 and SEC-AUD-003: the samples in `fixtures/messages/`
//! read as `expected.json` says, the program writes the same bytes, and `texts.json`
//! has a sentence for each name that the code knows.
//!
//! **The reader here is the page's reader, strict, and only for the tests.** zcage
//! never reads these documents.

mod collector;

use collector::{end, exited as left, found, refused as not_let, run_with, says};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::PathBuf;
use zcage::documents::{
    Answer, Answered, Capabilities, End, List, Listed, Message, Profile, Profiles, Reporter,
    Status, Stop, Stopping, Token, Unknown, texts,
};
use zcage_protocol::message::audit::{Found, Ran, Standing, Why};
use zcage_protocol::message::own::Stage;
use zcage_protocol::names::{reason, unmet};

fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/messages")
}

fn sample(name: &str) -> String {
    fs::read_to_string(folder().join(name)).unwrap()
}

/// A JSON value in which no name is there twice.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Strict, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Strict;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let mut all = Vec::new();
                while let Some(Strict(one)) = seq.next_element()? {
                    all.push(one);
                }
                Ok(Strict(all.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let mut all = Map::new();
                while let Some((name, Strict(value))) = map.next_entry::<String, Strict>()? {
                    if all.insert(name, value).is_some() {
                        return Err(de::Error::custom("a name is there twice"));
                    }
                }
                Ok(Strict(all.into()))
            }
        }
        from.deserialize_any(Any)
    }
}

/// The documents of the text, one to a line. `None` if any line is not one that
/// version 1 allows: then the text says nothing.
fn documents(text: &str) -> Option<Vec<Value>> {
    let lines = text.strip_suffix('\n')?;
    let one = |line: &str| {
        // A checkout may have put a carriage return before the end of the line.
        let line = line.strip_suffix('\r').unwrap_or(line);
        let plain = line.bytes().all(|b| (b' '..=b'~').contains(&b));
        let Strict(document) = serde_json::from_str(line).ok()?;
        (plain && document.is_object() && document["format"] == 1).then_some(document)
    };
    lines.split('\n').map(one).collect()
}

/// What a caller may take from the text.
fn reading(text: &str) -> Value {
    let nothing = json!({ "statement": false });
    let Some(all) = documents(text) else {
        return nothing;
    };
    let first = &all[0];
    match first["document"].as_str() {
        Some("zcage.launch") => launch(&all).unwrap_or(nothing),
        _ if all.len() != 1 => nothing,
        Some("zcage.result") => result(first),
        Some("zcage.capabilities") => {
            let profiles = first["profiles"].as_array().unwrap().iter();
            let available = profiles.filter(|profile| profile["state"] == "available");
            let names: Vec<&Value> = available.map(|profile| &profile["name"]).collect();
            json!({ "statement": true, "available": names })
        }
        Some("zcage.list") => {
            let known = ["preparing", "running", "ending", "unresolved"];
            let one = |listed: &Value| {
                let stage = listed["stage"].as_str().unwrap();
                let stage = if known.contains(&stage) {
                    stage
                } else {
                    "unknown"
                };
                json!({ "request_id": listed["request_id"], "stage": stage })
            };
            let may: Vec<Value> = first["launches"]
                .as_array()
                .unwrap()
                .iter()
                .map(one)
                .collect();
            json!({ "statement": true, "others_are_over": first["whole"] == true,
                    "may_still_run": may })
        }
        // Only `over` says that it does not run. `unknown` comes also for another
        // user's launch and for a wrong ID.
        Some("zcage.stop") => json!({ "statement": true, "request_id": first["request_id"],
            "accepted": first["answer"] == "accepted",
            "may_still_run": first["answer"] != "over" }),
        _ => nothing,
    }
}

/// The messages of one channel, which then closed. `None` if their order or a type is
/// not of version 1.
fn launch(all: &[Value]) -> Option<Value> {
    let first = &all[0];
    let of_one = |message: &Value| {
        message["document"] == "zcage.launch"
            && message["request_id"] == first["request_id"]
            && message["correlation_id"] == first["correlation_id"]
    };
    if !all.iter().all(of_one) {
        return None;
    }
    let types: Vec<&str> = all
        .iter()
        .map(|m| m["type"].as_str())
        .collect::<Option<_>>()?;
    let last = all.last()?;
    let mut said = base(last);
    match types[..] {
        ["refused"] => refusal(&mut said, last),
        ["launching"] => set(&mut said, "refused", "no"),
        ["launching", "ended"] => {
            set(&mut said, "refused", "no");
            ends(&mut said, last, last["output_whole"] == true);
        }
        _ => return None,
    }
    Some(said)
}

fn result(document: &Value) -> Value {
    let mut said = base(document);
    match document["answer"].as_str() {
        Some("refused") => refusal(&mut said, document),
        Some("ended") => {
            ends(&mut said, document, true);
            // A refusal may stand beside `unresolved`, and the answer is still `ended`.
            if said["ran"] != "unknown" {
                set(&mut said, "refused", "no");
            }
            // The audit does not say whether the output was whole.
            if said["ran"] == "yes" {
                set(&mut said, "output", "unknown");
            }
        }
        // Whatever stands inside, neither a success nor "nothing ran". Only
        // `terminated` says something: it no longer runs.
        Some("in_doubt") if document["result"] == "terminated" => {
            set(&mut said, "refused", "no");
            set(&mut said, "ran", "yes");
            set(&mut said, "may_still_run", false);
            set(&mut said, "output", "unknown");
        }
        Some("unknown") if document["why"] == "end_lost" => {
            set(&mut said, "may_still_run", false);
        }
        _ => {}
    }
    said
}

/// What is said before the answer is looked at. It is all that a word that the reader
/// does not know gives: no success, no refusal and never "nothing ran".
fn base(document: &Value) -> Value {
    json!({
        "statement": true,
        "request_id": document["request_id"],
        "correlation_id": document["correlation_id"],
        "refused": "unknown",
        "ran": "unknown",
        "may_still_run": true,
        "success": false,
        "stopped": "unknown",
    })
}

/// Adds what a refusal says.
fn refusal(said: &mut Value, document: &Value) {
    set(said, "refused", "yes");
    set(said, "ran", "no");
    set(said, "may_still_run", false);
    let why = document["reason"].as_str().unwrap();
    if why == "cancelled" {
        stopped(said, &Value::Null);
    } else if reason::ALL.contains(&why) {
        set(said, "stopped", "no");
    }
}

fn set(said: &mut Value, name: &str, value: impl Into<Value>) {
    said[name] = value.into();
}

fn stopped(said: &mut Value, trigger: &Value) {
    set(said, "stopped", "yes");
    set(said, "trigger", trigger.clone());
}

/// Adds what the fields of `ended` say.
fn ends(said: &mut Value, document: &Value, output_whole: bool) {
    match document["result"].as_str() {
        Some("not_started") => set(said, "ran", "no"),
        Some("terminated") => set(said, "ran", "yes"),
        _ => return,
    }
    set(said, "may_still_run", false);
    match document["cause"].as_str() {
        Some("cancelled") => stopped(said, &document["trigger"]),
        Some("workload_exit" | "resource_limit_kill" | "host_failure" | "setup_failed") => {
            set(said, "stopped", "no");
        }
        // No cause, or one that the reader does not know.
        _ => {}
    }
    if document["result"] != "terminated" {
        return;
    }
    let status = &document["exit_status"];
    let zero = status["kind"] == "exit_code" && status["code"] == 0;
    let success = document["cause"] == "workload_exit" && zero && status["reported_by"] == "host";
    set(said, "success", success && output_whole);
    if document["type"] == "ended" {
        set(
            said,
            "output",
            if output_whole {
                "whole"
            } else {
                "not_confirmed"
            },
        );
    }
}

fn expected() -> BTreeMap<String, Value> {
    serde_json::from_str(&sample("expected.json")).unwrap()
}

fn samples() -> BTreeSet<String> {
    let names = fs::read_dir(folder()).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    names.filter(|name| name.ends_with(".jsonl")).collect()
}

#[test]
fn each_sample_reads_as_expected() {
    let expected = expected();
    assert_eq!(samples(), expected.keys().cloned().collect());
    for (name, wanted) in &expected {
        let text = sample(name);
        assert_eq!(&reading(&text), wanted, "{name}");
        let windows = text.replace("\r\n", "\n").replace('\n', "\r\n");
        assert_eq!(&reading(&windows), wanted, "{name} with Windows line ends");
    }
}

/// Words that no reader knows yet never read as success, refusal, `available` or
/// "nothing ran", and an unknown reason stays a refusal.
#[test]
fn an_unknown_word_is_never_good_news() {
    let expected = expected();
    let unknown = [
        "ended-unknown-result",
        "result-unknown-answer",
        "result-unknown-why",
    ];
    for name in unknown {
        let said = &expected[&format!("{name}.jsonl")];
        assert_eq!(said["success"], false, "{name}");
        assert_ne!(said["refused"], "yes", "{name}");
        assert_eq!(said["stopped"], "unknown", "{name}");
        assert_eq!(said["ran"], "unknown", "{name}");
        assert_eq!(said["may_still_run"], true, "{name}");
    }
    assert_eq!(expected["refused-unknown-reason.jsonl"]["refused"], "yes");
    assert_eq!(
        expected["refused-unknown-reason.jsonl"]["stopped"],
        "unknown"
    );
    assert_eq!(expected["ended-unknown-cause.jsonl"]["success"], false);
    assert_eq!(expected["ended-unknown-cause.jsonl"]["stopped"], "unknown");
    assert_eq!(
        expected["capabilities-unknown-state.jsonl"]["available"],
        json!([])
    );
    assert_eq!(expected["stop-unknown-answer.jsonl"]["accepted"], false);
}

/// Only these are a success, and `result` says of its own that nothing is known of the
/// output.
#[test]
fn only_these_samples_are_a_success() {
    let good: BTreeMap<String, Value> = expected()
        .into_iter()
        .filter(|(_, said)| said["success"] == true)
        .map(|(name, said)| (name, said["output"].clone()))
        .collect();
    let wanted = [
        ("ended-one-more-field.jsonl", "whole"),
        ("ended-success.jsonl", "whole"),
        ("result-ended-success.jsonl", "unknown"),
    ];
    let wanted = wanted.map(|(name, output)| (name.to_owned(), Value::from(output)));
    assert_eq!(good, wanted.into_iter().collect());
}

#[test]
fn a_text_that_breaks_a_rule_says_nothing() {
    let refused = sample("refused-cancelled.jsonl");
    let launching = sample("launching-then-nothing.jsonl");
    let ended = sample("ended-success.jsonl");
    let ended_alone = ended.strip_prefix(&launching).unwrap();
    for text in [
        String::new(),
        "\n".to_owned(),
        refused.trim_end().to_owned(),
        refused.replace("cancelled", "cancell\u{e9}d"),
        refused.replace("{\"format\":1", "{\"format\":\"1\""),
        format!("{refused}{refused}"),
        format!("{refused}{launching}"),
        format!("{ended}{ended_alone}"),
        ended_alone.to_owned(),
        // Another launch's end, by its request ID or by its correlation ID alone.
        format!("{launching}{}", ended_alone.replace("7f3c2a10", "00000000")),
        format!("{launching}{}", ended_alone.replace("c0a1b2c3", "00000000")),
        format!("{launching}{refused}"),
        format!("{}{ended_alone}", sample("result-open.jsonl")),
    ] {
        assert_eq!(reading(&text), json!({ "statement": false }), "{text:?}");
    }
}

const REQUEST: u128 = 0x7f3c2a10_5b4e_4c8a_9d21_6e0f1b2a3c4d;
const CALLER: u128 = 0xc0a1b2c3_d4e5_4f60_8a9b_0c1d2e3f4a5b;

fn token(word: &str) -> Token {
    Token::new(word).unwrap()
}

fn refused(request: Option<u128>, correlation: Option<u128>, why: &str, unmet: &[&str]) -> String {
    Message::Refused {
        request_id: request,
        correlation_id: correlation,
        reason: token(why),
        unmet: unmet.iter().map(|&name| name.to_owned()).collect(),
    }
    .line()
}

fn launching() -> String {
    Message::Launching {
        request_id: REQUEST,
        correlation_id: Some(CALLER),
        stops_with_caller: false,
    }
    .line()
}

fn ended(end: End, output_whole: bool) -> String {
    let ended = Message::Ended {
        request_id: REQUEST,
        correlation_id: Some(CALLER),
        end,
        output_whole,
    };
    launching() + &ended.line()
}

fn ran(cause: Option<&str>, status: Option<Status>) -> End {
    End::Terminated {
        cause: cause.map(token),
        trigger: None,
        exit_status: status.map(|status| (status, Reporter::Host)),
    }
}

fn exited(code: u32) -> End {
    ran(Some("workload_exit"), Some(Status::ExitCode(code)))
}

fn stop_by(trigger: Option<&str>) -> End {
    End::Terminated {
        cause: Some(token("cancelled")),
        trigger: trigger.map(token),
        exit_status: None,
    }
}

fn not_started() -> End {
    End::NotStarted {
        cause: Some(token("setup_failed")),
        trigger: None,
    }
}

fn answered(answer: Answer) -> String {
    Answered {
        request_id: REQUEST,
        answer,
    }
    .line()
}

fn list_id(n: u128) -> u128 {
    (REQUEST & !0xf) | n
}

fn listed(n: u128, stage: Stage, started: Option<u64>) -> Listed {
    Listed::At {
        request_id: list_id(n),
        correlation_id: Some(CALLER),
        stage,
        started_at_unix_ms: started,
    }
}

fn capabilities(profiles: Profiles) -> String {
    Capabilities {
        version: "0.1.0",
        target: "x86_64-unknown-linux-gnu",
        profiles,
    }
    .line()
}

fn profile(unmet: &[&str]) -> Profiles {
    Profiles::Shown(vec![Profile {
        name: "builder".into(),
        gvisor: true,
        unmet: unmet.iter().map(|&name| name.to_owned()).collect(),
    }])
}

fn stop(answer: Stopping) -> String {
    Stop {
        request_id: REQUEST,
        answer,
    }
    .line()
}

/// Every sample that says only what version 1 knows, as the program writes it. Those
/// with words or fields that it does not know are written by hand.
fn written() -> Vec<(&'static str, String)> {
    let caller = Some(CALLER);
    let id = Some(REQUEST);
    let unresolved = || End::Unresolved;
    let ended_answer = |end| {
        answered(Answer::Ended {
            correlation_id: caller,
            end,
        })
    };
    let in_doubt = |end| {
        answered(Answer::InDoubt {
            correlation_id: caller,
            end,
        })
    };
    let unknown = |why| answered(Answer::Unknown(why));
    vec![
        (
            "refused-backend-missing",
            refused(id, caller, "prerequisite_unmet", &["backend_missing"]),
        ),
        (
            "refused-denied-input",
            refused(id, caller, "input_not_granted", &[]),
        ),
        (
            "refused-not-authorized",
            refused(id, caller, "not_authorized", &[]),
        ),
        (
            "refused-two-unmet",
            refused(
                id,
                caller,
                "prerequisite_unmet",
                &["noswap", "memory_controller"],
            ),
        ),
        (
            "refused-not-checked",
            refused(
                id,
                caller,
                "prerequisite_unmet",
                &["noswap", "collector_not_checked"],
            ),
        ),
        (
            "refused-without-request-id",
            refused(None, caller, "prerequisite_unmet", &["fresh_id"]),
        ),
        ("refused-cancelled", refused(id, caller, "cancelled", &[])),
        (
            "refused-without-correlation-id",
            refused(id, None, "audit_unavailable", &[]),
        ),
        (
            "refused-malformed-correlation-id",
            refused(id, None, "invalid_request", &[]),
        ),
        ("launching-then-nothing", launching()),
        ("ended-not-started", ended(not_started(), false)),
        ("ended-success", ended(exited(0), true)),
        ("ended-code-1", ended(exited(1), true)),
        (
            "ended-signal",
            ended(ran(Some("workload_exit"), Some(Status::Signal(9))), true),
        ),
        ("ended-status-lost", ended(ran(None, None), true)),
        (
            "ended-reported-by-workload",
            ended(
                End::Terminated {
                    cause: Some(token("workload_exit")),
                    trigger: None,
                    exit_status: Some((Status::ExitCode(0), Reporter::Workload)),
                },
                true,
            ),
        ),
        (
            "ended-without-cause",
            ended(ran(None, Some(Status::ExitCode(0))), true),
        ),
        (
            "ended-unknown-cause",
            ended(ran(Some("sunspots"), Some(Status::ExitCode(0))), true),
        ),
        ("ended-output-not-whole", ended(exited(0), false)),
        (
            "ended-signal-output-not-whole",
            ended(ran(Some("workload_exit"), Some(Status::Signal(15))), false),
        ),
        (
            "ended-time-limit",
            ended(stop_by(Some("wall_time_limit")), true),
        ),
        (
            "ended-stopped-by-user",
            ended(stop_by(Some("explicit_request")), true),
        ),
        ("ended-stopped-trigger-lost", ended(stop_by(None), true)),
        ("ended-unresolved", ended(unresolved(), false)),
        (
            "result-refused",
            answered(Answer::Refused {
                correlation_id: caller,
                reason: token("prerequisite_unmet"),
                unmet: vec!["noswap".into()],
                whole: true,
            }),
        ),
        // Recorded by a zcage that had other words than this one.
        (
            "result-refused-not-whole",
            answered(Answer::Refused {
                correlation_id: caller,
                reason: token(reason::NOT_KNOWN_HERE),
                unmet: vec!["noswap".into()],
                whole: false,
            }),
        ),
        (
            "result-open",
            answered(Answer::Open {
                correlation_id: caller,
            }),
        ),
        (
            "result-refused-cancelled",
            answered(Answer::Refused {
                correlation_id: caller,
                reason: token("cancelled"),
                unmet: Vec::new(),
                whole: true,
            }),
        ),
        ("result-ended-success", ended_answer(exited(0))),
        ("result-ended-code-1", ended_answer(exited(1))),
        ("result-ended-not-started", ended_answer(not_started())),
        ("result-ended-unresolved", ended_answer(unresolved())),
        (
            "result-in-doubt-stopped",
            in_doubt(stop_by(Some("explicit_request"))),
        ),
        ("result-in-doubt-terminated", in_doubt(exited(0))),
        ("result-in-doubt-not-started", in_doubt(not_started())),
        ("result-in-doubt-unresolved", in_doubt(unresolved())),
        ("result-unknown", unknown(Unknown::NoSuchId)),
        ("result-unknown-not-reached", unknown(Unknown::NotReached)),
        (
            "result-unknown-end-lost",
            unknown(Unknown::EndLost {
                correlation_id: caller,
            }),
        ),
        (
            "result-unknown-records-missing",
            unknown(Unknown::RecordsMissing {
                correlation_id: caller,
            }),
        ),
        (
            "result-unknown-records-disagree",
            unknown(Unknown::RecordsDisagree {
                correlation_id: caller,
            }),
        ),
        ("capabilities-available", capabilities(profile(&[]))),
        (
            "capabilities-unavailable",
            capabilities(profile(&["noswap", "collector_not_checked"])),
        ),
        (
            "capabilities-unknown",
            capabilities(profile(&["collector_not_checked"])),
        ),
        (
            "capabilities-no-profile",
            capabilities(Profiles::Unshown(vec!["usable_store".into()])),
        ),
        (
            "list-whole",
            List {
                whole: true,
                launches: vec![
                    listed(1, Stage::Running, Some(1_790_000_000_000)),
                    listed(2, Stage::Ending, Some(1_790_000_000_001)),
                    listed(3, Stage::Preparing, None),
                    Listed::Unreadable {
                        request_id: list_id(4),
                    },
                ],
            }
            .line(),
        ),
        (
            "list-not-whole-empty",
            List {
                whole: false,
                launches: Vec::new(),
            }
            .line(),
        ),
        ("stop-accepted", stop(Stopping::Accepted)),
        ("stop-over", stop(Stopping::Over)),
        (
            "stop-unresolved-record-unreadable",
            stop(Stopping::RecordUnreadable),
        ),
        ("stop-unresolved-not-recorded", stop(Stopping::NotRecorded)),
        ("stop-unknown", stop(Stopping::Unknown)),
        ("stop-not-reached", stop(Stopping::NotReached)),
    ]
}

/// What the collector says where the command writes each sample of
/// `zcage.result`.
fn asked() -> Vec<(&'static str, Result<Found, Why>)> {
    let said = |standing| Ok(found(Some(CALLER), standing));
    let not_started = || end(Ran::NotStarted, Some("setup_failed"), None);
    let unresolved = || end(Ran::Unresolved, None, None);
    let stopped = end(Ran::Terminated, Some("cancelled"), Some("explicit_request"));
    let cancelled = || not_let("cancelled", &[], true);
    vec![
        (
            "result-refused",
            said(not_let("prerequisite_unmet", &["noswap"], true)),
        ),
        (
            "result-refused-not-whole",
            said(not_let("not_known_here", &["noswap"], false)),
        ),
        ("result-refused-cancelled", said(cancelled())),
        ("result-open", said(Standing::Open)),
        ("result-ended-success", said(Standing::Ended(left(0)))),
        ("result-ended-code-1", said(Standing::Ended(left(1)))),
        (
            "result-ended-not-started",
            said(Standing::Ended(not_started())),
        ),
        (
            "result-ended-unresolved",
            said(Standing::Ended(unresolved())),
        ),
        ("result-in-doubt-stopped", said(Standing::InDoubt(stopped))),
        (
            "result-in-doubt-terminated",
            said(Standing::InDoubt(left(0))),
        ),
        (
            "result-in-doubt-not-started",
            said(Standing::InDoubt(not_started())),
        ),
        (
            "result-in-doubt-unresolved",
            said(Standing::InDoubt(unresolved())),
        ),
        ("result-unknown", Err(Why::NoResult)),
        ("result-unknown-not-reached", Err(Why::Busy)),
        ("result-unknown-end-lost", said(Standing::EndLost)),
        (
            "result-unknown-records-missing",
            said(Standing::RecordsMissing),
        ),
        (
            "result-unknown-records-disagree",
            said(Standing::RecordsDisagree),
        ),
    ]
}

/// SEC-PLAT-002 and SEC-AUD-003: **the command writes each answer's sample**, byte
/// for byte. So what it writes reads by the rules above as `expected.json` says,
/// and only a success there is the code 0.
#[test]
fn the_command_writes_the_samples_of_its_answers() {
    let expected = expected();
    let mut written = BTreeSet::new();
    let id = format!("{REQUEST:032x}");
    for (name, reply) in asked() {
        let file = format!("{name}.jsonl");
        let reply = reply.as_ref().map_err(|&why| why);
        let (said, _) = run_with(&["result", &id, "--json"], says(reply));
        assert_eq!(said.out, sample(&file).replace("\r\n", "\n"), "{name}");
        assert_eq!(reading(&said.out), expected[&file], "{name}");
        let success = expected[&file]["success"] == true;
        assert_eq!((said.code, &*said.err), (u8::from(!success), ""), "{name}");
        written.insert(file);
    }
    // All but those with a word that the command cannot write.
    let all = samples().into_iter().filter(|n| n.starts_with("result-"));
    let by_hand: Vec<String> = all.filter(|n| !written.contains(n)).collect();
    assert_eq!(
        by_hand,
        ["result-unknown-answer.jsonl", "result-unknown-why.jsonl"]
    );
}

#[test]
fn the_program_writes_the_bytes_of_the_samples() {
    let mut found = BTreeSet::new();
    for (name, text) in written() {
        let file = format!("{name}.jsonl");
        assert_eq!(sample(&file).replace("\r\n", "\n"), text, "{name}");
        found.insert(file);
    }
    let by_hand: Vec<String> = samples().difference(&found).cloned().collect();
    assert_eq!(
        by_hand,
        [
            "broken-cut-in-half",
            "broken-format-2",
            "broken-name-twice",
            "broken-two-requests",
            "broken-unknown-type",
            "capabilities-one-more-field",
            "capabilities-unknown-state",
            "ended-one-more-field",
            "ended-unknown-result",
            "list-unknown-stage",
            "refused-unknown-reason",
            "result-unknown-answer",
            "result-unknown-why",
            "stop-unknown-answer",
        ]
        .map(|name| format!("{name}.jsonl"))
    );
}

#[test]
fn texts_json_has_a_sentence_for_each_name_that_the_code_knows_and_no_other() {
    let file = sample("texts.json").replace("\r\n", "\n");
    assert_eq!(
        file,
        texts::file(),
        "write texts.json anew from texts::file()"
    );
    let Strict(document) = serde_json::from_str(&file).unwrap();
    let keys = |name: &str| -> BTreeSet<String> {
        document[name]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    };
    assert_eq!(
        keys("reasons"),
        reason::ALL.iter().map(|&n| n.to_owned()).collect()
    );
    assert_eq!(keys("unmet"), unmet::all().into_iter().collect());
    let all = texts::REASONS.iter().chain(texts::UNMET);
    for (name, sentence) in all {
        assert!(Token::new(name).is_some(), "{name}");
        let one = sentence.ends_with('.') && !sentence.trim_end_matches('.').contains(". ");
        assert!(one && sentence.is_ascii(), "{name}: {sentence}");
    }
}

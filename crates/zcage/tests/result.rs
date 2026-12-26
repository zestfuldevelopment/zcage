//! SEC-AUD-003, SEC-AUD-004, SEC-PLAT-002 and SEC-OUT-002: what `zcage result`
//! asks the collector, and what it says where the samples' test
//! (`samples.rs`) does not look. The collector is made up.

mod collector;

use collector::{end, exited, found, greeting, refused, run_around, run_with, says};
use serde_json::{Value, json};
use std::io;
use zcage_protocol::message::VERSION;
use zcage_protocol::message::audit::{
    End, Found, Ran, Standing, Status, Why, encode_question, encode_reply,
};

const ID: &str = "0f1e2d3c-4b5a-4978-8796-a5b4c3d2e1f0";
const NUMBER: u128 = 0x0f1e2d3c_4b5a_4978_8796_a5b4c3d2e1f0;
const CALLER: u128 = 0xc0a1b2c3_d4e5_4f60_8a9b_0c1d2e3f4a5b;

fn answered(standing: Standing) -> Vec<u8> {
    says(Ok(&found(Some(CALLER), standing)))
}

/// The document and the text for one reply, and the code of both.
fn both(reply: Vec<u8>) -> (Value, String, u8) {
    let (json, _) = run_with(&["result", ID, "--json"], reply.clone());
    let (text, _) = run_with(&["result", ID], reply);
    assert_eq!((json.code, &*json.err), (text.code, ""));
    assert!(
        text.out
            .bytes()
            .all(|b| b == b'\n' || (b' '..=b'~').contains(&b))
    );
    let document = serde_json::from_str(&json.out).unwrap();
    (document, text.out, json.code)
}

#[test]
fn the_question_names_the_request_and_nothing_else() {
    let (_, told) = run_with(&["result", ID], answered(Standing::Open));
    assert_eq!(told, [greeting(), encode_question(NUMBER)].concat());
    // Without hyphens it is the same ID.
    let plain = ID.replace('-', "");
    let (_, told) = run_with(&["result", "--json", &plain], answered(Standing::Open));
    assert_eq!(told, [greeting(), encode_question(NUMBER)].concat());
}

/// The whole document where nothing could be used of what was said.
fn not_reached() -> String {
    format!(
        "{{\"format\":1,\"document\":\"zcage.result\",\"request_id\":\"{ID}\",\
         \"correlation_id\":null,\"answer\":\"unknown\",\"why\":\"not_reached\"}}\n"
    )
}

/// The reply with its body changed, and its length with it.
fn changed(reply: &Found, change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut body = encode_reply(Ok(reply)).split_off(4);
    change(&mut body);
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    [greeting(), length.to_vec(), body].concat()
}

/// **An answer is used whole or not at all.** So is a collector that says
/// nothing, or nothing of use.
#[test]
fn a_collector_that_gives_no_usable_answer_is_not_reached() {
    let good = || found(Some(CALLER), Standing::Ended(exited(0)));
    let mut cases = vec![
        ("says nothing", Vec::new()),
        (
            "another version",
            [&b"zcage:"[..], &(VERSION + 1).to_be_bytes()].concat(),
        ),
        ("greets and no more", greeting()),
        (
            "another message",
            [greeting(), vec![0, 0, 0, 1, 99]].concat(),
        ),
        ("cut short", {
            let mut reply = says(Ok(&good()));
            reply.pop();
            reply
        }),
        ("a byte too many", changed(&good(), |body| body.push(0))),
    ];
    let hostile = "/home/x \u{1b}[2J";
    for (what, standing) in [
        ("a reason", refused(hostile, &[], true)),
        ("a name", refused("cancelled", &["noswap", hostile], true)),
        (
            "a cause",
            Standing::Ended(end(Ran::Terminated, Some(hostile), None)),
        ),
        (
            "a trigger",
            Standing::InDoubt(end(Ran::Terminated, Some("cancelled"), Some(hostile))),
        ),
    ] {
        cases.push((what, answered(standing)));
    }
    for (what, reply) in cases {
        let (said, _) = run_with(&["result", ID, "--json"], reply.clone());
        assert_eq!((said.code, said.out), (1, not_reached()), "{what}");
        assert_eq!(said.err, "", "{what}");
        let (said, _) = run_with(&["result", ID], reply);
        assert_eq!(said.code, 1, "{what}");
        assert!(
            said.out.contains("\nanswer: unknown (not_reached)\n"),
            "{what}"
        );
        assert!(said.err.starts_with("zcage: "), "{what}: {}", said.err);
        for text in [&said.out, &said.err] {
            assert!(
                !text.contains('\u{1b}') && !text.contains("/home"),
                "{what}"
            );
        }
    }
}

/// Every refusal of the collector but "nothing of yours" says nothing about
/// the ID.
#[test]
fn a_collector_that_refuses_the_question_is_not_reached() {
    for why in [
        Why::NotRoot,
        Why::Root,
        Why::WrongSocket,
        Why::Invalid,
        Why::Busy,
        Why::StoreUnknown,
        Why::NotKept,
        Why::Stopping,
        Why::NotDecided,
        Why::EvidenceUnavailable,
        Why::OverLimit(30),
        Why::StorePartFull,
        Why::AuditQuota,
    ] {
        let (said, _) = run_with(&["result", ID, "--json"], says(Err(why)));
        assert_eq!((said.code, said.out), (1, not_reached()), "{why:?}");
    }
    let (said, _) = run_with(&["result", ID], says(Err(Why::Root)));
    assert_eq!(said.err, "zcage: zcage is not for root\n");
    let (said, _) = run_with(&["result", ID], says(Err(Why::OverLimit(30))));
    assert!(said.err.contains("Try again in 30 seconds"), "{}", said.err);
}

/// SEC-PLAT-002: the group is named only where the kernel did not let the user
/// connect.
#[test]
fn a_collector_that_cannot_be_connected_to_is_not_reached() {
    for (kind, group) in [
        (io::ErrorKind::PermissionDenied, true),
        (io::ErrorKind::NotFound, false),
        (io::ErrorKind::ConnectionRefused, false),
    ] {
        let connect = || Err(kind.into());
        let said = run_around(&["result", ID, "--json"], &connect);
        assert_eq!(
            (said.code, said.out, said.err),
            (1, not_reached(), String::new())
        );
        let said = run_around(&["result", ID], &connect);
        assert!(
            said.err
                .starts_with("zcage: the audit collector cannot be reached: ")
        );
        let named = said.err.contains("you may not be in the group zcage");
        assert_eq!(named, group, "{kind:?}: {}", said.err);
    }
}

/// **A status that only a process inside reported is never a success,** and the
/// text says whose it is, as `reported_by` does.
#[test]
fn a_status_says_who_reported_it() {
    let by = |host: Option<u32>, workload: Option<u32>| {
        answered(Standing::Ended(End {
            exit_status: host.map(Status::ExitCode),
            reported_exit_status: workload.map(Status::ExitCode),
            ..exited(0)
        }))
    };
    for (reply, code, reporter, sentence) in [
        (
            by(Some(0), None),
            0,
            "host",
            "as the sandbox reported it to zcage",
        ),
        (
            by(Some(0), Some(7)),
            0,
            "host",
            "as the sandbox reported it to zcage",
        ),
        (
            by(None, Some(0)),
            1,
            "workload",
            "only as a process inside the sandbox said",
        ),
    ] {
        let (document, text, said) = both(reply);
        assert_eq!(said, code);
        assert_eq!(document["exit_status"]["reported_by"], reporter);
        let line = format!("\nexit status: code 0, {sentence}\n");
        assert!(text.contains(&line), "{text}");
        assert_eq!(text.contains("The task ended with the code 0."), code == 0);
    }
    let (document, text, code) = both(by(None, None));
    assert_eq!((code, &document["exit_status"]), (1, &Value::Null));
    assert!(text.contains("\nexit status: not recorded\n"), "{text}");
}

/// SEC-AUD-003: **only `ended` and a success is 0.** `unknown` never reads as
/// "nothing ran", and `in_doubt` never as a success.
#[test]
fn the_text_says_no_more_than_the_answer() {
    let not_started = end(Ran::NotStarted, Some("setup_failed"), None);
    let stopped = end(Ran::Terminated, Some("cancelled"), None);
    let cases: Vec<(Vec<u8>, &[&str])> = vec![
        (
            answered(refused("prerequisite_unmet", &["noswap"], false)),
            &[
                "answer: refused",
                "Nothing ran.",
                "reason: prerequisite_unmet. Something that a launch needs is missing",
                "unmet: noswap. ",
                "Not every name is shown.",
            ],
        ),
        (
            answered(refused("not_known_here", &["of_a_newer_zcage"], true)),
            &[
                "reason: not_known_here. This version of zcage does not know it.",
                "unmet: of_a_newer_zcage. This version of zcage does not know it.",
            ],
        ),
        (
            answered(Standing::Open),
            &["answer: open", "does not say whether the task is running"],
        ),
        (
            answered(Standing::Ended(stopped)),
            &["cause: cancelled", "trigger: not recorded"],
        ),
        (
            answered(Standing::Ended(end(Ran::Unresolved, None, None))),
            &[
                "result: unresolved",
                "could not tell whether the task is gone",
            ],
        ),
        (
            answered(Standing::InDoubt(exited(0))),
            &[
                "answer: in_doubt",
                "Do not take it that the task succeeded, or that nothing ran.",
                "The task no longer runs.",
                "exit status: code 0",
            ],
        ),
        (
            answered(Standing::InDoubt(not_started)),
            &["It may still run.", "result: not_started"],
        ),
        (
            says(Err(Why::NoResult)),
            &["nothing of yours", "does not say that nothing ran."],
        ),
        (
            answered(Standing::EndLost),
            &["answer: unknown (end_lost)", "Nothing of it runs any more."],
        ),
        (
            answered(Standing::RecordsMissing),
            &["answer: unknown (records_missing)", "It may still run."],
        ),
        (
            answered(Standing::RecordsDisagree),
            &["answer: unknown (records_disagree)", "may still run."],
        ),
    ];
    for (reply, holds) in cases {
        let (document, text, code) = both(reply);
        assert_eq!(code, 1, "{text}");
        assert!(text.starts_with(&format!("request ID: {ID}\n")), "{text}");
        for part in holds {
            assert!(text.contains(part), "{part:?} is not in {text}");
        }
        assert!(!text.contains("ended with the code 0"), "{text}");
        let refusal = document["answer"] == "refused";
        assert_eq!(text.contains("Nothing ran."), refusal, "{text}");
        // The caller's ID is shown where the document has it.
        let caller = "correlation ID, as the caller gave it: c0a1b2c3-";
        assert_eq!(
            text.contains(caller),
            !document["correlation_id"].is_null(),
            "{text}"
        );
    }
    let (document, text, code) = both(answered(Standing::Ended(exited(0))));
    assert_eq!((code, &document["answer"]), (0, &json!("ended")));
    assert!(text.contains("ended with the code 0. This says nothing about its output."));
}

/// `--wait` is not built yet, so it is wrong like any other option.
#[test]
fn wrong_arguments_of_a_result_are_refused_before_anything_is_asked() {
    for (words, why) in [
        (&["result"][..], "result needs a request ID"),
        (&["result", "--json"], "result needs a request ID"),
        (&["result", "1"], r#"this is no request ID: "1""#),
        (&["result", ID, ID], "only one request ID is taken"),
        (
            &["result", ID, "--wait", "5"],
            r#"there is no option "--wait""#,
        ),
        (&["result", "--json", ID, "--json"], "--json is there twice"),
    ] {
        let (said, told) = run_with(words, Vec::new());
        assert_eq!((said.code, &*said.out), (2, ""), "{words:?}");
        let line = said.err.lines().next().unwrap();
        assert_eq!(line, format!("zcage: {why}"));
        assert_eq!(told, Vec::<u8>::new());
    }
    let (said, told) = run_with(&["result", "--help"], Vec::new());
    assert_eq!((said.code, told), (0, Vec::new()));
    assert!(
        said.out
            .contains("Usage: zcage result <request ID> [--json]")
    );
}

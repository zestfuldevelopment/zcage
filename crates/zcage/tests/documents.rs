//! SEC-PLAT-002, SEC-PLAT-007 and SEC-OUT-002: what holds of every document that zcage
//! writes for another program, whatever is in it.

use serde_json::{Value, json};
use zcage::documents::Reporter;
use zcage::documents::{
    Answer, Answered, Capabilities, End, List, Listed, MESSAGE_MAX, Message, Profile, Profiles,
    Status, Stop, Stopping, Token, Unknown,
};
use zcage_protocol::message::own::Stage;

/// Text that no document may let through as it is.
const HOSTILE: &[&str] = &[
    "/home/alice/project",
    "home/alice",
    "C:\\Users\\alice",
    "rm -rf /",
    "Alice",
    "a.b",
    "denied by rule 7",
    "\u{1b}[31mred",
    "line\nbreak",
    "zoë",
    "",
];

fn token(word: &str) -> Token {
    Token::new(word).unwrap()
}

fn ended(output_whole: bool, end: End) -> Message {
    Message::Ended {
        request_id: u128::MAX,
        correlation_id: Some(u128::MAX),
        end,
        output_whole,
    }
}

fn refused(unmet: Vec<String>) -> Message {
    Message::Refused {
        request_id: Some(u128::MAX),
        correlation_id: Some(u128::MAX),
        reason: token(&"r".repeat(64)),
        unmet,
    }
}

fn success() -> End {
    End::Terminated {
        cause: Some(token("workload_exit")),
        trigger: None,
        exit_status: Some((Status::ExitCode(0), Reporter::Host)),
    }
}

/// One of each document, with a name of the owner's that holds every kind of
/// character.
fn every_document(profile: &str) -> Vec<String> {
    let longest = End::Terminated {
        cause: Some(token(&"c".repeat(64))),
        trigger: None,
        exit_status: Some((Status::ExitCode(u32::MAX), Reporter::Workload)),
    };
    let capabilities = Capabilities {
        version: "0.1.0",
        target: "x86_64-unknown-linux-gnu",
        profiles: Profiles::Shown(vec![Profile {
            name: profile.to_owned(),
            gvisor: true,
            unmet: vec!["noswap".into(), "collector_not_checked".into()],
        }]),
    };
    let listed = List {
        whole: true,
        launches: vec![
            Listed::At {
                request_id: 1,
                correlation_id: Some(2),
                stage: Stage::Running,
                started_at_unix_ms: Some(u64::MAX),
            },
            Listed::Unreadable { request_id: 3 },
        ],
    };
    vec![
        refused(vec!["noswap".into()]).line(),
        Message::Launching {
            request_id: 1,
            correlation_id: None,
            stops_with_caller: false,
        }
        .line(),
        ended(true, success()).line(),
        ended(false, longest).line(),
        Answered {
            request_id: 1,
            answer: Answer::Unknown(Unknown::NoSuchId),
        }
        .line(),
        listed.line(),
        Stop {
            request_id: 1,
            answer: Stopping::NotRecorded,
        }
        .line(),
        capabilities.line(),
    ]
}

#[test]
fn a_document_is_one_line_of_printable_ascii_whatever_the_profile_is_called() {
    // Every control character, the two that JSON escapes, DEL, a sample of the rest and
    // one that takes two units.
    let mut name: String = (0..128u8).map(char::from).collect();
    name.push_str("\u{80}\u{9b}ë\u{2028}\u{202e}\u{feff}\u{1f600}");
    for line in every_document(&name) {
        let (body, end) = line.split_at(line.len() - 1);
        assert_eq!(end, "\n");
        assert!(body.bytes().all(|b| (b' '..=b'~').contains(&b)), "{body}");
        let document: Value = serde_json::from_str(body).unwrap();
        if document["document"] == "zcage.capabilities" {
            assert_eq!(document["profiles"][0]["name"], name.as_str());
        }
    }
}

#[test]
fn the_same_input_gives_the_same_bytes() {
    assert_eq!(every_document("builder"), every_document("builder"));
}

/// The names of the members of each document, as the page lists them. A new field
/// fails here, so that somebody looks at what can get into it.
#[test]
fn a_document_has_these_fields_and_no_other() {
    let launch = ["format", "document", "type", "request_id", "correlation_id"];
    let with = |more: &[&'static str]| [&launch[..], more].concat();
    let wanted = [
        with(&["reason", "unmet", "whole"]),
        with(&["stops_with_caller"]),
        with(&["result", "cause", "exit_status", "output_whole"]),
        with(&["result", "cause", "exit_status", "output_whole"]),
        vec![
            "format",
            "document",
            "request_id",
            "correlation_id",
            "answer",
        ],
        vec!["format", "document", "whole", "launches"],
        vec!["format", "document", "request_id", "answer", "why"],
        vec![
            "format",
            "document",
            "product",
            "version",
            "target",
            "contracts",
            "profiles",
        ],
    ];
    for (line, mut wanted) in every_document("builder").iter().zip(wanted) {
        let document: serde_json::Map<String, Value> = serde_json::from_str(line).unwrap();
        let mut found: Vec<&str> = document.keys().map(String::as_str).collect();
        found.sort_unstable();
        wanted.sort_unstable();
        assert_eq!(found, wanted, "{line}");
    }
}

#[test]
fn a_name_is_the_audits_token_and_nothing_else() {
    for text in HOSTILE {
        assert_eq!(Token::new(text), None, "{text:?}");
    }
    assert!(Token::new(&"a".repeat(64)).is_some());
    for text in [&"a".repeat(65), "1a", "_a", "a-b"] {
        assert_eq!(Token::new(text), None, "{text:?}");
    }
}

/// A refusal always goes out. A name that could be anything else is left out of it,
/// and `whole` says so.
#[test]
fn a_name_that_breaks_the_rule_is_left_out_and_the_refusal_still_goes() {
    for hostile in HOSTILE {
        let unmet = vec!["noswap".to_owned(), (*hostile).to_owned()];
        let line = refused(unmet.clone()).line();
        let document: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(document["type"], "refused");
        assert_eq!(document["unmet"], json!(["noswap"]), "{hostile:?}");
        assert_eq!(document["whole"], false);
        let answered = Answered {
            request_id: 1,
            answer: Answer::Refused {
                correlation_id: None,
                reason: token("prerequisite_unmet"),
                unmet: unmet.clone(),
                whole: true,
            },
        };
        let document: Value = serde_json::from_str(&answered.line()).unwrap();
        assert_eq!(document["unmet"], json!(["noswap"]), "{hostile:?}");
        assert_eq!(document["whole"], false);
    }
}

/// A name that is left out still keeps a profile from being `available`.
#[test]
fn a_profile_is_judged_by_every_name_also_one_that_is_not_written() {
    for (unmet, state, failed, not_checked) in [
        (vec![], "available", json!([]), json!([])),
        (vec!["noswap"], "unavailable", json!(["noswap"]), json!([])),
        (
            vec!["collector_not_checked"],
            "unknown",
            json!([]),
            json!(["collector"]),
        ),
        (
            vec!["noswap", "collector_not_checked"],
            "unavailable",
            json!(["noswap"]),
            json!(["collector"]),
        ),
        (vec!["/etc/x"], "unavailable", json!([]), json!([])),
        (vec!["A_not_checked"], "unknown", json!([]), json!([])),
    ] {
        let profile = Profile {
            name: "builder".into(),
            gvisor: true,
            unmet: unmet.iter().map(|&name| name.to_owned()).collect(),
        };
        let line = Capabilities {
            version: "0.1.0",
            target: "t",
            profiles: Profiles::Shown(vec![profile]),
        }
        .line();
        let document: Value = serde_json::from_str(&line).unwrap();
        let shown = &document["profiles"][0];
        assert_eq!(shown["state"], state, "{unmet:?}");
        assert_eq!(shown["unmet"], failed, "{unmet:?}");
        assert_eq!(shown["not_checked"], not_checked, "{unmet:?}");
    }
}

#[test]
fn the_name_of_another_backend_is_not_written() {
    for (gvisor, backend) in [(true, json!("gvisor")), (false, Value::Null)] {
        let line = Capabilities {
            version: "0.1.0",
            target: "t",
            profiles: Profiles::Shown(vec![Profile {
                name: "builder".into(),
                gvisor,
                unmet: Vec::new(),
            }]),
        }
        .line();
        let document: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(document["profiles"][0]["backend"], backend);
    }
}

#[test]
fn a_message_is_4096_bytes_at_most_and_says_when_names_are_left_out() {
    let names = |count: usize, length: usize| -> Vec<String> {
        let one = |n| format!("u{n:0>width$}", width = length - 1);
        (0..count).map(one).collect()
    };
    let read = |line: &str| -> (usize, bool, Value) {
        let document: Value = serde_json::from_str(line).unwrap();
        let count = document["unmet"].as_array().unwrap().len();
        (count, document["whole"].as_bool().unwrap(), document)
    };
    // As many names as a record holds, each as long as one may be.
    let all = names(64, 64);
    let line = refused(all.clone()).line();
    assert!(line.len() <= MESSAGE_MAX, "{}", line.len());
    let (count, whole, document) = read(&line);
    assert!(!whole && count > 0 && count < 64, "{count}");
    // The first names stay, and no name is cut.
    assert_eq!(document["unmet"], json!(all[..count]));
    // One more name would not have fitted.
    assert!(line.len() + 64 + 3 > MESSAGE_MAX, "{}", line.len());

    // Exactly the limit is whole, and one byte more is not.
    let empty = refused(vec![String::new()]).line().len() + "true".len() - "false".len();
    let room = MESSAGE_MAX - empty;
    // `"name",` for each, without the last comma.
    let exact = |total: usize| {
        let mut unmet = names(total / 67 - 1, 64);
        let used: usize = unmet.iter().map(|name| name.len() + 3).sum();
        let rest = total + 1 - used;
        unmet.push("a".repeat((rest - 3).min(64)));
        let left = rest - unmet.last().unwrap().len() - 3;
        if left > 0 {
            unmet.push("b".repeat(left - 3));
        }
        unmet
    };
    for (total, whole) in [(room, true), (room + 1, false)] {
        let unmet = exact(total);
        let line = refused(unmet.clone()).line();
        let (count, found, _) = read(&line);
        assert_eq!(found, whole, "{total}");
        assert_eq!(count == unmet.len(), whole, "{total}");
        if whole {
            assert_eq!(line.len(), MESSAGE_MAX);
        }
    }
}

#[test]
fn only_whole_output_is_a_success_on_the_channel() {
    assert!(ended(true, success()).succeeded());
    assert!(!ended(false, success()).succeeded());
    assert!(!refused(Vec::new()).succeeded());
    // It is written for a workload that ran, and for no other end.
    for (end, there) in [
        (success(), true),
        (
            End::NotStarted {
                cause: None,
                trigger: None,
            },
            false,
        ),
        (End::Unresolved, false),
    ] {
        let line = ended(false, end.clone()).line();
        let document: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(document.get("output_whole").is_some(), there, "{end:?}");
    }
}

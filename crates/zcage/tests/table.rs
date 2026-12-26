//! SEC-AUD-003: one table from what the audit's `execution.outcome` can say to the
//! fields of `ended` and of `zcage.result`. **The outcomes are taken from the audit's
//! schema,** so one that it gains is in this test without a change here.

use serde_json::{Map, Value, json};
use std::fs;
use std::path::PathBuf;
use zcage::documents::table::end;
use zcage::documents::{
    Answer, Answered, End, Message, Outcome, Recorded, Reporter, Status, Token,
};

fn repository(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn read(path: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(repository(path)).unwrap()).unwrap()
}

/// Whether `value` fits `rule`. **It knows the few words of JSON Schema that the rules
/// on a result and its cause use, and fails at any other,** so that no rule is passed
/// over.
fn fits(rule: &Value, value: Option<&Value>) -> bool {
    rule.as_object().unwrap().iter().all(|(word, wanted)| {
        match word.as_str() {
            "required" => {
                wanted.as_array().unwrap().iter().all(|name| {
                    value.is_some_and(|value| value.get(name.as_str().unwrap()).is_some())
                })
            }
            "properties" => wanted
                .as_object()
                .unwrap()
                .iter()
                .all(|(name, rule)| fits(rule, value.and_then(|value| value.get(name)))),
            // A member that is not there fits every rule on its value.
            "const" => value.is_none_or(|value| value == wanted),
            "enum" => value.is_none_or(|value| wanted.as_array().unwrap().contains(value)),
            other => panic!("a rule that this test does not know: {other}"),
        }
    })
}

/// `body` with only the members that the table takes.
fn of_these(rule: &Value) -> Value {
    let mut members: Map<String, Value> = rule["properties"].as_object().unwrap().clone();
    members.retain(|name, _| name == "result" || name == "cause");
    json!({ "properties": members })
}

/// Every pair of a result and a cause, or no cause, that the schema allows.
fn allowed() -> Vec<(String, Option<String>)> {
    let schema = read("schemas/audit/event.schema.json");
    let body = &schema["$defs"]["outcome_body"];
    let words = |name: &str| -> Vec<String> {
        let all = &body["properties"][name]["properties"]["value"]["enum"];
        let all = all.as_array().unwrap().iter();
        all.map(|word| word.as_str().unwrap().to_owned()).collect()
    };
    let causes: Vec<Option<String>> = words("cause").into_iter().map(Some).chain([None]).collect();
    let mut allowed = Vec::new();
    for result in words("result") {
        for cause in &causes {
            let cause_fact = match cause {
                Some(cause) => json!({ "status": "present", "value": cause }),
                None => json!({ "status": "absent", "reason": "unknown" }),
            };
            let record = json!({
                "result": { "status": "present", "value": result },
                "cause": cause_fact,
            });
            let holds = body["allOf"].as_array().unwrap().iter().all(|rule| {
                let condition = &rule["if"];
                let named = condition["properties"].as_object().unwrap();
                assert!(
                    named.keys().all(|name| name == "result" || name == "cause"),
                    "a condition on something else: {condition}"
                );
                !fits(condition, Some(&record)) || fits(&of_these(&rule["then"]), Some(&record))
            });
            if holds {
                allowed.push((result.clone(), cause.clone()));
            }
        }
    }
    allowed
}

fn triggers() -> Vec<Option<String>> {
    let schema = read("schemas/audit/event.schema.json");
    let all = &schema["$defs"]["cancellation_body"]["properties"]["trigger"];
    let all = all["properties"]["value"]["enum"].as_array().unwrap();
    let word = |v: &Value| Some(v.as_str().unwrap().to_owned());
    all.iter().map(word).chain([None]).collect()
}

fn outcome(result: &str) -> Outcome {
    match result {
        "terminated" => Outcome::Terminated,
        "not_started" => Outcome::NotStarted,
        "unresolved" => Outcome::Unresolved,
        other => panic!("the schema has a result that the table does not: {other}"),
    }
}

fn token(word: &str) -> Token {
    Token::new(word).unwrap()
}

const STATUSES: [Option<Status>; 4] = [
    None,
    Some(Status::ExitCode(0)),
    Some(Status::ExitCode(u32::MAX)),
    Some(Status::Signal(9)),
];

#[test]
fn the_schema_allows_these_outcomes() {
    // Not the source of the other tests: it shows that the reading of the schema
    // leaves out what it should.
    let pair = |result: &str, cause: &str| {
        let cause = (cause != "-").then(|| cause.to_owned());
        (result.to_owned(), cause)
    };
    let mut wanted = vec![
        pair("terminated", "workload_exit"),
        pair("terminated", "cancelled"),
        pair("terminated", "resource_limit_kill"),
        pair("terminated", "host_failure"),
        pair("terminated", "-"),
        pair("not_started", "cancelled"),
        pair("not_started", "host_failure"),
        pair("not_started", "setup_failed"),
        pair("not_started", "-"),
        pair("unresolved", "-"),
    ];
    let mut allowed = allowed();
    wanted.sort();
    allowed.sort();
    assert_eq!(allowed, wanted);
}

/// The fields of `ended` and of `result` for one outcome, without those that each
/// document has of its own.
fn both(end: &End) -> [Value; 2] {
    let ended = Message::Ended {
        request_id: 1,
        correlation_id: None,
        end: end.clone(),
        output_whole: true,
    };
    let answered = Answered {
        request_id: 1,
        answer: Answer::Ended {
            correlation_id: None,
            end: end.clone(),
        },
    };
    [ended.line(), answered.line()].map(|line| {
        let mut document: Map<String, Value> = serde_json::from_str(&line).unwrap();
        for own in ["format", "document", "type", "request_id", "correlation_id"] {
            document.remove(own);
        }
        document.remove("answer");
        document.remove("output_whole");
        Value::Object(document)
    })
}

#[test]
fn the_channel_and_result_say_the_same_for_every_outcome() {
    let mut seen = 0;
    for (result, cause) in allowed() {
        for trigger in triggers() {
            for host in STATUSES {
                for reported in STATUSES {
                    let recorded = Recorded {
                        result: outcome(&result),
                        cause: cause.as_deref().map(token),
                        trigger: trigger.as_deref().map(token),
                        exit_status: host,
                        reported_exit_status: reported,
                    };
                    let end = end(&recorded);
                    let [ended, answered] = both(&end);
                    assert_eq!(ended, answered);
                    assert_eq!(ended["result"], result.as_str());
                    let unresolved = result == "unresolved";
                    assert_eq!(ended.get("cause").is_none(), unresolved);
                    if !unresolved {
                        assert_eq!(ended["cause"], json!(cause));
                    }
                    let cancelled = cause.as_deref() == Some("cancelled");
                    assert_eq!(ended.get("trigger").is_some(), cancelled);
                    if cancelled {
                        assert_eq!(ended["trigger"], json!(trigger));
                    }
                    let terminated = result == "terminated";
                    assert_eq!(ended.get("exit_status").is_some(), terminated);
                    if terminated {
                        let by = match (host, reported) {
                            (Some(_), _) => json!("host"),
                            (None, Some(_)) => json!("workload"),
                            (None, None) => Value::Null,
                        };
                        let status = &ended["exit_status"];
                        assert_eq!(status.get("reported_by").unwrap_or(&Value::Null), &by);
                    }
                    let success = terminated
                        && cause.as_deref() == Some("workload_exit")
                        && host == Some(Status::ExitCode(0));
                    assert_eq!(end.succeeded(), success, "{end:?}");
                    seen += 1;
                }
            }
        }
    }
    assert!(seen > 1000, "{seen}");
}

/// The words of one of the collector's example records.
fn recorded(record: &Value, trigger: Option<Token>) -> Recorded {
    let value = |fact: &Value| (fact["status"] == "present").then(|| fact["value"].clone());
    let status = |fact: &Value| {
        value(fact).map(|status| match status["kind"].as_str().unwrap() {
            "exit_code" => Status::ExitCode(status["code"].as_u64().unwrap().try_into().unwrap()),
            _ => Status::Signal(status["signal"].as_u64().unwrap().try_into().unwrap()),
        })
    };
    let body = &record["body"];
    Recorded {
        result: outcome(value(&body["result"]).unwrap().as_str().unwrap()),
        cause: value(&body["cause"]).map(|cause| token(cause.as_str().unwrap())),
        trigger,
        exit_status: status(&body["exit_status"]),
        reported_exit_status: status(&record["workload_statements"]["reported_exit_status"]),
    }
}

/// Every outcome among the schema's accepted examples goes through the table, also
/// the two that a stop by the user ends in.
#[test]
fn the_accepted_examples_read_as_their_records_say() {
    let mut seen = Vec::new();
    let mut files: Vec<PathBuf> = fs::read_dir(repository("fixtures/audit/accept"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    for file in files {
        let record: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        if record["event_type"] != "execution.outcome" {
            continue;
        }
        let name = file.file_stem().unwrap().to_str().unwrap().to_owned();
        let words = recorded(&record, Some(token("explicit_request")));
        let [ended, answered] = both(&end(&words));
        assert_eq!(ended, answered, "{name}");
        seen.push(name);
    }
    for stopped in ["helper-ended-stopped", "helper-stopped-before-start"] {
        assert!(seen.iter().any(|name| name == stopped), "{seen:?}");
    }
}

#[test]
fn a_status_that_only_the_workload_reported_is_no_success() {
    let end = end(&Recorded {
        result: Outcome::Terminated,
        cause: Some(token("workload_exit")),
        trigger: None,
        exit_status: None,
        reported_exit_status: Some(Status::ExitCode(0)),
    });
    let End::Terminated {
        ref exit_status, ..
    } = end
    else {
        panic!("{end:?}");
    };
    assert_eq!(
        *exit_status,
        Some((Status::ExitCode(0), Reporter::Workload))
    );
    assert!(!end.succeeded());
}

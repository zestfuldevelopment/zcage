//! SEC-AUD-003, SEC-AUD-004, SEC-PLAT-002 and SEC-OUT-002: what `zcage result`
//! asks the collector, and what it says where the samples' test
//! (`samples.rs`) does not look. The collector is made up.

mod collector;

use collector::{end, exited, found, greeting, refused, run_around, run_waiting, run_with, says};
use serde_json::{Value, json};
use std::io;
use std::time::Duration;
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

const SECOND: Duration = Duration::from_secs(1);
const AT_ONCE: Duration = Duration::ZERO;

fn open() -> Vec<u8> {
    answered(Standing::Open)
}

fn busy() -> Vec<u8> {
    says(Err(Why::Busy))
}

#[test]
fn a_wait_asks_again_while_the_answer_is_open() {
    let ended = |at: usize| {
        let reply = if at < 3 {
            open()
        } else {
            answered(Standing::Ended(exited(0)))
        };
        (reply, AT_ONCE)
    };
    let waited = run_waiting(&["result", ID, "--wait", "60"], &ended);
    assert_eq!((waited.said.code, waited.questions), (0, 4));
    assert_eq!(waited.pauses, [SECOND; 3]);
    assert!(
        waited.said.out.contains("\nanswer: ended\n"),
        "{:?}",
        waited.said
    );
}

/// The last question comes when the time is over, and `open` then is the answer
/// and no error.
#[test]
fn a_wait_that_runs_out_gives_the_answer_as_it_is_then() {
    for (seconds, questions) in [("1", 2), ("5", 6), ("60", 61)] {
        let words = ["result", ID, "--json", "--wait", seconds];
        let waited = run_waiting(&words, &|_| (open(), AT_ONCE));
        assert_eq!((waited.said.code, &*waited.said.err), (1, ""));
        let document: Value = serde_json::from_str(&waited.said.out).unwrap();
        assert_eq!(document["answer"], "open");
        assert_eq!(waited.questions, questions);
        assert_eq!(waited.took, Duration::from_secs(seconds.parse().unwrap()));
    }
}

/// So a wait of one that nothing comes of ends at once.
#[test]
fn only_open_and_busy_are_asked_about_again() {
    for reply in [
        answered(Standing::Ended(exited(1))),
        answered(Standing::InDoubt(exited(0))),
        answered(refused("cancelled", &[], true)),
        answered(Standing::EndLost),
        answered(Standing::RecordsMissing),
        answered(Standing::RecordsDisagree),
        says(Err(Why::NoResult)),
        says(Err(Why::OverLimit(1))),
        says(Err(Why::StorePartFull)),
        says(Err(Why::Stopping)),
        Vec::new(),
        greeting(),
    ] {
        let words = ["result", ID, "--wait", "60"];
        let waited = run_waiting(&words, &|_| (reply.clone(), AT_ONCE));
        assert_eq!((waited.questions, waited.took), (1, AT_ONCE), "{reply:?}");
    }
}

/// **The `open` of an earlier question is never the answer.**
#[test]
fn a_wait_that_breaks_in_the_middle_ends_without_an_answer() {
    for broken in [Vec::new(), greeting(), says(Err(Why::Stopping))] {
        let words = ["result", ID, "--json", "--wait", "60"];
        let waited = run_waiting(&words, &|at| {
            let reply = if at < 2 { open() } else { broken.clone() };
            (reply, AT_ONCE)
        });
        assert_eq!((waited.said.code, waited.said.out), (1, not_reached()));
        assert_eq!(waited.questions, 3);
    }
}

#[test]
fn busy_does_not_end_a_wait() {
    // In the middle.
    let words = ["result", ID, "--json", "--wait", "5"];
    let waited = run_waiting(&words, &|at| {
        let reply = match at {
            2 => busy(),
            4 => answered(Standing::Ended(exited(0))),
            _ => open(),
        };
        (reply, AT_ONCE)
    });
    assert_eq!((waited.said.code, waited.questions), (0, 5));
    // At the end.
    let waited = run_waiting(&words, &|at| {
        let reply = if at < 5 { open() } else { busy() };
        (reply, AT_ONCE)
    });
    assert_eq!((waited.said.code, waited.said.out), (1, not_reached()));
    assert_eq!(waited.questions, 6);
    // The reason is the last question's.
    let words = ["result", ID, "--wait", "1"];
    let waited = run_waiting(&words, &|_| (busy(), AT_ONCE));
    assert_eq!(waited.questions, 2);
    assert_eq!(
        waited.said.err,
        "zcage: the audit collector is busy. Try again\n"
    );
    // Without `--wait` it is one question.
    let waited = run_waiting(&["result", ID], &|_| (busy(), AT_ONCE));
    assert_eq!((waited.questions, waited.pauses), (1, Vec::new()));
}

/// The next question comes a pause after the answer, and not at once for each
/// second that a slow one took.
#[test]
fn a_slow_question_is_not_followed_by_a_burst() {
    let words = ["result", ID, "--wait", "30"];
    let waited = run_waiting(&words, &|at| {
        let takes = if at == 0 { 10 * SECOND } else { AT_ONCE };
        (open(), takes)
    });
    assert_eq!(waited.pauses, [SECOND; 20]);
    assert_eq!((waited.questions, waited.took), (21, 30 * SECOND));
    // A question that is not over when the time is, is the last one.
    let words = ["result", ID, "--wait", "5"];
    let waited = run_waiting(&words, &|at| {
        let takes = if at == 1 { 20 * SECOND } else { AT_ONCE };
        (open(), takes)
    });
    assert_eq!((waited.questions, waited.took), (2, 21 * SECOND));
    // The last pause is only as long as what is left.
    let takes = Duration::from_millis(750);
    let waited = run_waiting(&words, &|_| (open(), takes));
    assert_eq!(waited.pauses, [SECOND, SECOND, takes]);
    assert_eq!(waited.questions, 4);
}

/// A folder of one test's own, for its socket. It goes with the test, also with
/// one that fails.
#[cfg(unix)]
struct Folder(std::path::PathBuf);

#[cfg(unix)]
impl Folder {
    fn new(name: &str) -> Folder {
        let name = format!("zcage-{name}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        Folder(path)
    }

    fn socket(&self) -> std::path::PathBuf {
        self.0.join("socket")
    }
}

#[cfg(unix)]
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// SEC-PLAT-002: what bounds a wait. **One question has one limit for all of
/// it,** also against a collector that never stops giving a little.
#[cfg(unix)]
#[test]
fn a_connection_ends_at_its_limit_however_slowly_the_other_end_writes() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::time::Instant;

    let folder = Folder::new("slow");
    let socket = folder.socket();
    let listener = UnixListener::bind(&socket).unwrap();
    let slow = std::thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        // A byte well within the limit, until the other end is gone.
        while peer.write_all(&[0]).is_ok() {
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let limit = Duration::from_millis(300);
    let began = Instant::now();
    let mut stream = zcage::connect(socket.to_str().unwrap(), limit).unwrap();
    let mut far_more = [0; 4096];
    assert!(stream.read_exact(&mut far_more).is_err());
    let took = began.elapsed();
    assert!(took >= limit && took < 10 * limit, "{took:?}");
    assert!(stream.write_all(&[0]).is_err());
    drop(stream);
    slow.join().unwrap();
}

/// A full collector greets, says `busy` and closes, and reads nothing. That
/// reaches the asker over a connection with a limit, also if it is closed
/// before anything is asked.
#[cfg(target_os = "linux")]
#[test]
fn a_collector_that_is_full_is_heard_although_it_has_closed() {
    use std::io::Write;
    use std::os::unix::net::UnixListener;

    let folder = Folder::new("full");
    let socket = folder.socket();
    let listener = UnixListener::bind(&socket).unwrap();
    let (closed, wait) = std::sync::mpsc::channel();
    let full = std::thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(&busy()).unwrap();
        drop(peer);
        closed.send(()).unwrap();
    });
    let connect = || {
        let stream = zcage::connect(socket.to_str().unwrap(), 20 * SECOND)?;
        wait.recv().unwrap();
        Ok(stream)
    };
    let said = run_around(&["result", ID], &connect);
    assert_eq!(said.err, "zcage: the audit collector is busy. Try again\n");
    full.join().unwrap();
}

fn not_seconds(value: &str) -> String {
    format!("--wait is not a number of seconds from 1 to 60: {value:?}")
}

#[test]
fn wrong_arguments_of_a_result_are_refused_before_anything_is_asked() {
    for (words, why) in [
        (&["result"][..], "result needs a request ID"),
        (&["result", "--json"], "result needs a request ID"),
        (&["result", "1"], r#"this is no request ID: "1""#),
        (&["result", ID, ID], "only one request ID is taken"),
        (&["result", ID, "--wait"], "--wait has no value"),
        (
            &["result", ID, "--wait", "5", "--wait", "5"],
            "--wait is there twice",
        ),
        (&["result", "--wait", ID], &not_seconds(ID)),
        (&["result", ID, "--wait", "0"], &not_seconds("0")),
        (&["result", ID, "--wait", "61"], &not_seconds("61")),
        (&["result", ID, "--wait", "05"], &not_seconds("05")),
        (&["result", ID, "--wait", "+5"], &not_seconds("+5")),
        (&["result", ID, "--wait", ""], &not_seconds("")),
        (
            &["audit", "read", ID, "--wait", "5"],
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
            .contains("Usage: zcage result <request ID> [--json] [--wait <seconds>]")
    );
}

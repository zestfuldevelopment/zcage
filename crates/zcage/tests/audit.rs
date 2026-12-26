//! SEC-AUD-004, SEC-AUD-006 and SEC-OUT-002: what `zcage audit read` asks the
//! collector and what it shows. The collector is made up, and so is every
//! command.

use std::cell::RefCell;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::rc::Rc;
use zcage::{Around, Said, Stream, Style};
use zcage_protocol::message::audit::{Argument, Content, Why, encode_read, encode_shown};
use zcage_protocol::message::{VERSION, write_greeting};

const ID: &str = "0f1e2d3c-4b5a-4978-8796-a5b4c3d2e1f0";
const NUMBER: u128 = 0x0f1e2d3c_4b5a_4978_8796_a5b4c3d2e1f0;

/// A collector that says `says` and keeps what it is told.
struct Fake {
    says: io::Cursor<Vec<u8>>,
    told: Rc<RefCell<Vec<u8>>>,
}

impl Read for Fake {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        self.says.read(into)
    }
}

impl Write for Fake {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.told.borrow_mut().extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn greeting() -> Vec<u8> {
    let mut bytes = Vec::new();
    write_greeting(&mut bytes).unwrap();
    bytes
}

/// Runs `zcage <words>` with a collector that says `says`, and no stores. Also
/// what the collector was told.
fn run_with(words: &[&str], says: Vec<u8>, columns: u16) -> (Said, Vec<u8>) {
    let told = Rc::new(RefCell::new(Vec::new()));
    let kept = told.clone();
    let connect = move || {
        let fake = Fake {
            says: io::Cursor::new(says.clone()),
            told: kept.clone(),
        };
        Ok(Box::new(fake) as Box<dyn Stream>)
    };
    let around = Around {
        connect: &connect,
        columns,
        style: Style::Plain,
    };
    let arguments: Vec<OsString> = words.iter().map(OsString::from).collect();
    let said = zcage::run(&arguments, &|| panic!("no store is read"), &around);
    let told = told.borrow().clone();
    (said, told)
}

/// One whose answer to the question is `reply`.
fn answered(words: &[&str], reply: Result<&Content, Why>) -> Said {
    let says = [greeting(), encode_shown(reply)].concat();
    run_with(words, says, 80).0
}

fn given(text: &str) -> Argument {
    Argument::Given(text.to_owned())
}

fn command() -> Content {
    Content::Given(vec![
        given("/made-up-program"),
        given("two words"),
        Argument::Withheld,
        given(""),
    ])
}

#[test]
fn the_question_names_the_request_and_nothing_else() {
    let says = [greeting(), encode_shown(Ok(&Content::Expired))].concat();
    let without = ID.replace('-', "").to_uppercase();
    for id in [ID, &without] {
        let (_, told) = run_with(&["audit", "read", id], says.clone(), 80);
        assert_eq!(told, [greeting(), encode_read(NUMBER)].concat(), "{id}");
    }
}

#[test]
fn each_argument_is_on_rows_of_its_own() {
    let said = answered(&["audit", "read", ID], Ok(&command()));
    let rows = concat!(
        "zcage: \"/made-up-program\"\n",
        "zcage: \"two words\"\n",
        "zcage: withheld: it looked like it holds a credential\n",
        "zcage: \"\"\n",
    );
    assert_eq!((said.code, &*said.out, &*said.err), (0, rows, ""));
}

/// What a command line can hold to act on a terminal or to pass for another row.
const HOSTILE: [&str; 6] = [
    "\x1b[2J\x1b]0;title\x07",
    "a\r\nzcage: \"forged\"",
    "\u{9b}31m",
    "\u{202e}gpj.exe",
    "\u{2028}\t\x7f\x08",
    "\" \"two\"",
];

#[test]
fn nothing_in_an_argument_reaches_the_terminal_as_more_than_text() {
    let content = Content::Given(HOSTILE.map(given).to_vec());
    // Wide enough that each takes one row.
    let says = [greeting(), encode_shown(Ok(&content))].concat();
    let (said, _) = run_with(&["audit", "read", ID], says, 200);
    let rows: Vec<&str> = said.out.lines().collect();
    assert_eq!(rows.len(), HOSTILE.len(), "{}", said.out);
    for row in rows {
        assert!(row.starts_with("zcage: \""), "{row:?}");
        assert!(row.ends_with('"'), "{row:?}");
        // Only the two marks of the quotation are quotation marks.
        assert_eq!(row.matches('"').count(), 2, "{row:?}");
    }
    let acts = |c: char| c != '\n' && (c.is_control() || "\u{202e}\u{2028}".contains(c));
    assert!(!said.out.contains(acts), "{:?}", said.out);
}

#[test]
fn a_long_argument_is_cut_into_marked_rows_of_the_terminals_width() {
    let content = Content::Given(vec![given(&"x".repeat(100))]);
    let says = [greeting(), encode_shown(Ok(&content))].concat();
    let (said, _) = run_with(&["audit", "read", ID], says, 40);
    let rows: Vec<&str> = said.out.lines().collect();
    assert!(rows.len() > 2, "{}", said.out);
    assert!(rows[0].starts_with("zcage: \""), "{}", said.out);
    // A row that carries a quotation on says so.
    for row in &rows[1..] {
        assert!(row.starts_with("zcage\" "), "{}", said.out);
    }
    assert!(rows.iter().all(|row| row.chars().count() < 40), "{rows:?}");
}

#[test]
fn json_holds_the_arguments_as_they_are_in_plain_ascii() {
    let content = Content::Given(
        HOSTILE
            .map(given)
            .into_iter()
            .chain([given("é 𝄞"), Argument::Withheld])
            .collect(),
    );
    let said = answered(&["audit", "read", ID, "--json"], Ok(&content));
    assert_eq!((said.code, &*said.err), (0, ""));
    let line = said.out.strip_suffix('\n').unwrap();
    assert!(line.bytes().all(|b| (b' '..=b'~').contains(&b)), "{line}");
    let report: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(report["format"], "zcage.audit-command/v1alpha1");
    assert_eq!(report["request_id"], ID);
    assert_eq!(report["content"], "given");
    let arguments = report["arguments"].as_array().unwrap();
    let data: Vec<&str> = arguments
        .iter()
        .filter_map(|a| a["data"].as_str())
        .collect();
    let expected: Vec<&str> = HOSTILE.into_iter().chain(["é 𝄞"]).collect();
    assert_eq!(data, expected);
    let last = arguments.last().unwrap();
    assert_eq!(last["encoding"], "withheld");
    assert_eq!(last["withheld_reason"], "suspected_credential");
}

#[test]
fn what_is_not_given_says_why_and_fails() {
    for (reply, code, why) in [
        (
            Ok(Content::Expired),
            "expired",
            "the recorded command has expired",
        ),
        (
            Ok(Content::Unavailable),
            "unavailable",
            "the recorded command cannot be shown",
        ),
        (
            Ok(Content::NothingRecorded),
            "nothing_recorded",
            "no command was recorded",
        ),
        (
            Err(Why::NoResult),
            "no_result",
            "there is nothing of yours under this request ID",
        ),
        (
            Err(Why::NotKept),
            "not_recorded",
            "the read could not be recorded",
        ),
        (Err(Why::Root), "root", "zcage is not for root"),
        (Err(Why::Busy), "busy", "the audit collector is busy"),
        (
            Err(Why::OverLimit(70)),
            "over_limit",
            "you have used up what the audit collector records for you. Try again in 70 seconds",
        ),
        (
            Err(Why::StorePartFull),
            "store_part_full",
            "your part of the audit store is full",
        ),
        (
            Err(Why::Stopping),
            "refused",
            "the audit collector refused the question: Stopping",
        ),
    ] {
        let reply = reply.as_ref().map_err(|&why| why);
        let said = answered(&["audit", "read", ID], reply);
        assert_eq!((said.code, &*said.out), (1, ""), "{code}");
        assert!(said.err.starts_with(&format!("zcage: {why}")), "{said:?}");
        let said = answered(&["audit", "read", "--json", ID], reply);
        assert_eq!((said.code, &*said.err), (1, ""), "{code}");
        let report: serde_json::Value = serde_json::from_str(&said.out).unwrap();
        assert_eq!(report["content"], code);
        assert_eq!(report.get("arguments"), None);
    }
}

#[test]
fn a_collector_that_is_not_there_or_says_nothing_of_use_shows_nothing() {
    let other = [&b"zcage:"[..], &(VERSION + 1).to_be_bytes()].concat();
    for (says, code) in [
        (Vec::new(), "unreachable"),
        (other, "unreachable"),
        (greeting(), "no_answer"),
        ([greeting(), vec![0, 0, 0, 1, 99]].concat(), "no_answer"),
    ] {
        let (said, _) = run_with(&["audit", "read", ID, "--json"], says, 80);
        let report: serde_json::Value = serde_json::from_str(&said.out).unwrap();
        assert_eq!((said.code, &report["content"]), (1, &code.into()));
    }
    let arguments: Vec<OsString> = ["audit", "read", ID].map(OsString::from).to_vec();
    let around = Around {
        connect: &|| Err(io::ErrorKind::NotFound.into()),
        columns: 80,
        style: Style::Plain,
    };
    let said = zcage::run(&arguments, &|| panic!("no store is read"), &around);
    let start = "zcage: the audit collector cannot be reached: ";
    assert!(said.err.starts_with(start), "{said:?}");
}

#[test]
fn wrong_arguments_of_a_read_are_refused_before_anything_is_asked() {
    for (words, why) in [
        (&["audit"][..], r#"audit what? There is only "audit read""#),
        (&["audit", "check"], r#"there is no command "audit check""#),
        (&["audit", "read"], "audit read needs a request ID"),
        (&["audit", "read", "1"], r#"this is no request ID: "1""#),
        (
            &["audit", "read", "+f1e2d3c4b5a49788796a5b4c3d2e1f0"],
            r#"this is no request ID: "+f1e2d3c4b5a49788796a5b4c3d2e1f0""#,
        ),
        (
            &["audit", "read", "0f1e2d3c_4b5a_4978_8796_a5b4c3d2e1f0"],
            r#"this is no request ID: "0f1e2d3c_4b5a_4978_8796_a5b4c3d2e1f0""#,
        ),
        (&["audit", "read", ID, ID], "only one request ID is taken"),
        (
            &["audit", "read", ID, "--all"],
            r#"there is no option "--all""#,
        ),
        (
            &["audit", "read", "--json", ID, "--json"],
            "--json is there twice",
        ),
    ] {
        let (said, told) = run_with(words, Vec::new(), 80);
        assert_eq!((said.code, &*said.out), (2, ""), "{words:?}");
        let line = said.err.lines().next().unwrap();
        assert_eq!(line, format!("zcage: {why}"));
        assert_eq!(told, Vec::<u8>::new());
    }
}

/// The program asks where the unit listens.
#[test]
fn the_socket_is_the_one_of_the_unit() {
    let unit = include_str!("../../../packaging/units/zcage-audit-launcher.socket");
    let listens = format!("ListenStream={}", zcage::SOCKET);
    // By lines, as git may check the file out with either line end.
    assert!(unit.lines().any(|line| line == listens), "{unit}");
}

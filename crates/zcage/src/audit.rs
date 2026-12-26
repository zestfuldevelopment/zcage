//! `zcage audit read`: the recorded command of a launch of one's own
//! (SEC-AUD-004, SEC-AUD-006). The collector answers, and records the read
//! before it does.

use crate::Said;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::time::{Duration, Instant};
use zcage_display::{Part, Renderer, Style};
use zcage_protocol::message::Unread;
use zcage_protocol::message::audit::{Argument, Connection, Content, Why};

/// Where the collector of an installed zcage takes questions.
pub const SOCKET: &str = "/run/zcage/audit/launcher.sock";

const FORMAT: &str = "zcage.audit-command/v1alpha1";

/// A connection to the collector. Whoever makes it sets its time limits.
pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// A connection to the collector at `socket` that has `limit` for all that is
/// read and written on it, however slowly the other end takes or gives it.
#[cfg(unix)]
pub fn connect(socket: &str, limit: Duration) -> io::Result<Box<dyn Stream>> {
    let stream = UnixStream::connect(socket)?;
    let end = Instant::now() + limit;
    Ok(Box::new(Limited { stream, end }))
}

#[cfg(unix)]
struct Limited {
    stream: UnixStream,
    end: Instant,
}

#[cfg(unix)]
impl Limited {
    /// What the next call may take.
    fn left(&self) -> io::Result<Duration> {
        let left = self.end.saturating_duration_since(Instant::now());
        match left.is_zero() {
            true => Err(io::ErrorKind::TimedOut.into()),
            false => Ok(left),
        }
    }
}

#[cfg(unix)]
impl Read for Limited {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(into)
    }
}

#[cfg(unix)]
impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// What a read needs from around the program.
pub struct Around<'a> {
    pub connect: &'a dyn Fn() -> io::Result<Box<dyn Stream>>,
    /// The width of the terminal, and never more than it has.
    pub columns: u16,
    pub style: Style,
}

#[derive(Debug)]
pub(crate) struct Wanted {
    pub(crate) request: u128,
    pub(crate) json: bool,
}

/// What came of asking, where the collector did not give a command.
struct Not {
    /// For a program.
    code: &'static str,
    /// For people.
    why: String,
}

fn not(code: &'static str, why: impl Into<String>) -> Not {
    Not {
        code,
        why: why.into(),
    }
}

fn ask(request: u128, around: &Around) -> Result<Vec<Argument>, Not> {
    let unreachable = |why: String| {
        not(
            "unreachable",
            format!("the audit collector cannot be reached: {why}"),
        )
    };
    let stream = (around.connect)().map_err(|e| unreachable(e.to_string()))?;
    let mut collector = Connection::open(stream).map_err(|unread| {
        unreachable(match unread {
            Unread::Version(_) => "it is of another version of zcage".into(),
            _ => "it did not greet".into(),
        })
    })?;
    let reply = collector.read(request).map_err(|e| {
        // It may have recorded the read and then been cut off.
        not(
            "no_answer",
            format!("the audit collector gave no answer: {e}"),
        )
    })?;
    match reply {
        Ok(Content::Given(arguments)) => Ok(arguments),
        Ok(Content::Expired) => Err(not("expired", "the recorded command has expired")),
        Ok(Content::Unavailable) => Err(not(
            "unavailable",
            "the recorded command cannot be shown: it or its key is lost or damaged, there \
             are two records of it, or the audit setting cannot be read",
        )),
        Ok(Content::NothingRecorded) => Err(not(
            "nothing_recorded",
            "no command was recorded for this request",
        )),
        Err(Why::NoResult) => Err(not(
            "no_result",
            "there is nothing of yours under this request ID",
        )),
        Err(Why::NotKept) => Err(not(
            "not_recorded",
            "the read could not be recorded, so nothing is shown",
        )),
        Err(Why::Root) => Err(not("root", "zcage is not for root")),
        Err(Why::Busy) => Err(not("busy", "the audit collector is busy. Try again")),
        Err(Why::OverLimit(seconds)) => Err(not(
            "over_limit",
            format!(
                "you have used up what the audit collector records for you. \
                 Try again in {seconds} seconds"
            ),
        )),
        Err(Why::StorePartFull) => Err(not(
            "store_part_full",
            "your part of the audit store is full, so the read could not be recorded and \
             nothing is shown. Waiting does not help: ask who runs zcage on this machine",
        )),
        Err(why) => Err(not(
            "refused",
            format!("the audit collector refused the question: {why:?}"),
        )),
    }
}

pub(crate) fn run(wanted: &Wanted, around: &Around) -> Said {
    let answer = ask(wanted.request, around);
    let code = u8::from(answer.is_err());
    if wanted.json {
        let mut report = json!({ "format": FORMAT, "request_id": uuid(wanted.request) });
        match &answer {
            Ok(arguments) => {
                report["content"] = "given".into();
                report["arguments"] = arguments.iter().map(data).collect();
            }
            Err(not) => report["content"] = not.code.into(),
        }
        return Said {
            out: ascii(&format!("{report}\n")),
            err: String::new(),
            code,
        };
    }
    match answer {
        Ok(arguments) => Said {
            out: rows(&arguments, around),
            err: String::new(),
            code,
        },
        Err(not) => Said {
            out: String::new(),
            err: format!("zcage: {}\n", not.why),
            code,
        },
    }
}

/// One argument on rows of its own. Its text cannot act on the terminal or look
/// like another argument (SEC-OUT-002).
fn rows(arguments: &[Argument], around: &Around) -> String {
    let mut renderer = Renderer::new(around.columns, around.style);
    let mut shown = String::new();
    for argument in arguments {
        match argument {
            Argument::Given(text) => {
                renderer.zcage(&[Part::Quoted(text.as_bytes())], &mut shown);
            }
            Argument::Withheld => {
                let why = "withheld: it looked like it holds a credential";
                renderer.zcage(&[Part::Own(why)], &mut shown);
            }
        }
    }
    shown
}

fn data(argument: &Argument) -> Value {
    match argument {
        Argument::Given(text) => json!({ "encoding": "utf8", "data": text }),
        Argument::Withheld => {
            json!({ "encoding": "withheld", "withheld_reason": "suspected_credential" })
        }
    }
}

/// The same JSON with every character outside printable ASCII escaped, so that
/// none of them acts on a terminal. Only a string can hold one.
fn ascii(report: &str) -> String {
    let mut out = String::with_capacity(report.len());
    for c in report.chars() {
        if matches!(c, ' '..='~' | '\n') {
            out.push(c);
            continue;
        }
        for unit in c.encode_utf16(&mut [0; 2]) {
            // Writing to a string cannot fail.
            let _ = write!(out, "\\u{unit:04x}");
        }
    }
    out
}

/// A request ID as records have it, or without its hyphens.
pub(crate) fn request_id(text: &str) -> Option<u128> {
    let hyphens = [8, 13, 18, 23];
    let hex: String = match text.len() {
        36 if hyphens.iter().all(|&at| text.as_bytes()[at] == b'-') => text.replace('-', ""),
        _ => text.to_owned(),
    };
    let all_hex = hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    u128::from_str_radix(&hex, 16).ok().filter(|_| all_hex)
}

pub(crate) fn uuid(id: u128) -> String {
    let hex = format!("{id:032x}");
    let [a, b, c, d, e] = [0..8, 8..12, 12..16, 16..20, 20..32].map(|at| &hex[at]);
    format!("{a}-{b}-{c}-{d}-{e}")
}

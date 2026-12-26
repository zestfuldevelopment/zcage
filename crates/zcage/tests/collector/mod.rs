//! A made-up audit collector for the tests of `zcage result`.

use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::rc::Rc;
use std::time::{Duration, Instant};
use zcage::{Around, Said, Stream, Style, Time};
use zcage_protocol::message::audit::{End, Found, Ran, Standing, Status, Why, encode_reply};
use zcage_protocol::message::write_greeting;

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

pub fn greeting() -> Vec<u8> {
    let mut bytes = Vec::new();
    write_greeting(&mut bytes).unwrap();
    bytes
}

/// What a collector sends for one question: its greeting and its reply.
pub fn says(reply: Result<&Found, Why>) -> Vec<u8> {
    [greeting(), encode_reply(reply)].concat()
}

/// Runs `zcage <words>` with what `connect` gives, and no stores.
pub fn run_around(words: &[&str], connect: &dyn Fn() -> io::Result<Box<dyn Stream>>) -> Said {
    let around = Around {
        connect,
        columns: 80,
        style: Style::Plain,
    };
    let arguments: Vec<OsString> = words.iter().map(OsString::from).collect();
    zcage::run(&arguments, &|| panic!("no store is read"), &around)
}

/// As [`run_around`], with a collector that says `says`. Also what it was told.
pub fn run_with(words: &[&str], says: Vec<u8>) -> (Said, Vec<u8>) {
    let told = Rc::new(RefCell::new(Vec::new()));
    let kept = told.clone();
    let said = run_around(words, &move || {
        let fake = Fake {
            says: io::Cursor::new(says.clone()),
            told: kept.clone(),
        };
        Ok(Box::new(fake) as Box<dyn Stream>)
    });
    let told = told.borrow().clone();
    (said, told)
}

pub fn found(correlation_id: Option<u128>, standing: Standing) -> Found {
    Found {
        correlation_id,
        standing,
    }
}

pub fn refused(reason: &str, unmet: &[&str], whole: bool) -> Standing {
    Standing::Refused {
        reason: reason.to_owned(),
        unmet: unmet.iter().map(|&name| name.to_owned()).collect(),
        whole,
    }
}

/// An end with `result`, `cause` and `trigger`, and no status.
pub fn end(result: Ran, cause: Option<&str>, trigger: Option<&str>) -> End {
    End {
        result,
        cause: cause.map(str::to_owned),
        trigger: trigger.map(str::to_owned),
        exit_status: None,
        reported_exit_status: None,
    }
}

/// The workload ended by itself with `code`, as the sandbox reported.
pub fn exited(code: u32) -> End {
    End {
        exit_status: Some(Status::ExitCode(code)),
        ..end(Ran::Terminated, Some("workload_exit"), None)
    }
}

/// What came of a `--wait` against a collector that is made up.
#[allow(dead_code)] // Not every test with this module waits.
pub struct Waited {
    pub said: Said,
    /// Each question was asked on a connection of its own.
    pub questions: usize,
    pub pauses: Vec<Duration>,
    /// How long it took, by the made-up clock.
    pub took: Duration,
}

/// Runs `zcage <words>` with a clock that only a pause and a slow question move.
/// `answers` gives what the collector says to each question, from the first,
/// and how long it takes to.
#[allow(dead_code)]
pub fn run_waiting(words: &[&str], answers: &dyn Fn(usize) -> (Vec<u8>, Duration)) -> Waited {
    let start = Instant::now();
    let passed = Cell::new(Duration::ZERO);
    let questions = Cell::new(0);
    let pauses = RefCell::new(Vec::new());
    let connect = || {
        let (says, takes) = answers(questions.replace(questions.get() + 1));
        assert!(questions.get() < 1000, "the wait does not end");
        passed.set(passed.get() + takes);
        let fake = Fake {
            says: io::Cursor::new(says),
            told: Rc::default(),
        };
        Ok(Box::new(fake) as Box<dyn Stream>)
    };
    let now = || start + passed.get();
    let pause = |time| {
        pauses.borrow_mut().push(time);
        passed.set(passed.get() + time);
    };
    let around = Around {
        connect: &connect,
        columns: 80,
        style: Style::Plain,
    };
    let time = Time {
        now: &now,
        pause: &pause,
    };
    let arguments: Vec<OsString> = words.iter().map(OsString::from).collect();
    let said = zcage::run_at(&arguments, &|| panic!("no store is read"), &around, &time);
    Waited {
        said,
        questions: questions.get(),
        pauses: pauses.into_inner(),
        took: passed.get(),
    }
}

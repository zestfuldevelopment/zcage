//! Asks the Sentry how the task ended (GV12, SEC-PLAT-006).
//!
//! The Sentry ends with the task. It then closes the socket on which it takes new
//! connections, so a `runsc wait` that comes later finds nobody. But it still
//! answers on a connection that is already open, for as long as
//! `--control-rpc-stop-timeout` says (`pkg/urpc/urpc.go`, `Server.Stop`). **So the
//! connection is opened before the start and kept.**
//!
//! gVisor does not promise this, and the form of the messages is its own. The
//! release is pinned by digest, and a test makes the question late on purpose.
//!
//! The Sentry is not trusted here. Every answer that is not exactly as expected is
//! no status.

use crate::watchdog::{Deadline, Watchdog};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Instant;
use zcage_protocol::time::MESSAGE;

/// `ContMgrWait` in `runsc/boot/sentryapi/controller.go`.
const METHOD: &str = "containerManager.Wait";
/// No answer to this question is nearly as long.
const LONGEST: usize = 64 << 10;

/// How a task ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Exited(u8),
    Signalled { signal: u8, core_dumped: bool },
}

impl Status {
    /// Linux's wait status, or `None` if a task cannot end with it.
    fn from_wait(raw: u64) -> Option<Status> {
        let low = u8::try_from(raw & 0xff).ok()?;
        let high = u8::try_from(raw >> 8).ok()?;
        match (high, low) {
            (code, 0) => Some(Status::Exited(code)),
            // The highest bit says that memory was written to a file.
            (0, low) if (1..=64).contains(&(low & 0x7f)) => Some(Status::Signalled {
                signal: low & 0x7f,
                core_dumped: low & 0x80 != 0,
            }),
            _ => None,
        }
    }
}

/// What came of a question.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Status(Status),
    /// Nothing until the deadline.
    TooLate,
    /// Nothing until nobody waited for the task any more.
    Unwanted,
    /// Anything else, with the reason.
    Unknown(String),
}

/// An open connection to the Sentry of one sandbox.
#[derive(Debug)]
pub struct Question {
    stream: UnixStream,
    id: String,
    /// What has come of the answer so far.
    said: Vec<u8>,
}

/// Why there is no answer.
enum Silent {
    TooLate,
    Unwanted,
}

impl Question {
    /// Connects before the start. The Sentry has to refuse the question now, which
    /// shows that it serves this connection.
    pub fn open(
        socket: &Path,
        id: &str,
        deadline: Instant,
        watch: &mut Watchdog,
        unwanted: impl FnMut() -> io::Result<bool>,
    ) -> io::Result<Question> {
        let mut question = Question {
            stream: UnixStream::connect(socket)?,
            id: id.to_owned(),
            said: Vec::new(),
        };
        match question.ask(deadline, watch, unwanted)? {
            Ok(answer) if answer == refusal(id) => Ok(question),
            Ok(answer) => Err(io::Error::other(format!("it said {}", short(&answer)))),
            Err(Silent::TooLate) => Err(io::ErrorKind::TimedOut.into()),
            Err(Silent::Unwanted) => Err(io::ErrorKind::ConnectionAborted.into()),
        }
    }

    /// The connection itself, for whoever only watches it for an answer
    /// ([`Ender`](crate::ender::Ender)). It must read nothing.
    pub fn watched(&self) -> io::Result<OwnedFd> {
        self.stream.try_clone().map(OwnedFd::from)
    }

    /// Asks, and waits for nothing. [`Question::answer`] waits for the answer. So the
    /// answer can arrive while the helper writes to a disk. An error is what
    /// [`Question::status`] would say without ever waiting.
    pub fn put(&mut self, deadline: impl Deadline) -> Result<(), Answer> {
        // What came unasked would count as the answer.
        match self.unasked() {
            Ok(None) => {}
            Ok(Some(0)) => return Err(Answer::Unknown("the Sentry is gone".to_owned())),
            Ok(Some(_)) => return Err(Answer::Unknown("it spoke unasked".to_owned())),
            Err(e) => return Err(Answer::Unknown(e.to_string())),
        }
        match self.send(deadline) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(Answer::TooLate),
            Err(e) => Err(Answer::Unknown(e.to_string())),
        }
    }

    /// Waits for the answer to [`Question::put`] until `deadline`, or until `unwanted`
    /// says that nobody waits for the task any more. That is asked after each look at
    /// the connection, so an answer that is there always counts. The connection stays
    /// open until this is dropped, and the Sentry stays with it, for as long as its
    /// time-out says.
    ///
    /// **Nobody waiting also covers a refusal because nothing has started.** `runsc start`
    /// can have been cut off for that very reason, and then the refusal is there at once.
    pub fn answer(
        &mut self,
        deadline: impl Deadline,
        watch: &mut Watchdog,
        mut unwanted: impl FnMut() -> io::Result<bool>,
    ) -> Answer {
        match self.receive(deadline, watch, &mut unwanted) {
            Ok(Ok(answer)) if answer == refusal(&self.id) && matches!(unwanted(), Ok(true)) => {
                Answer::Unwanted
            }
            Ok(Ok(answer)) => Self::read(&answer),
            Ok(Err(Silent::TooLate)) => Answer::TooLate,
            Ok(Err(Silent::Unwanted)) => Answer::Unwanted,
            Err(e) => Answer::Unknown(e.to_string()),
        }
    }

    /// [`Question::put`] and [`Question::answer`] in one.
    pub fn status(
        &mut self,
        deadline: impl Deadline + Copy,
        watch: &mut Watchdog,
        unwanted: impl FnMut() -> io::Result<bool>,
    ) -> Answer {
        match self.put(deadline) {
            Ok(()) => self.answer(deadline, watch, unwanted),
            Err(answer) => answer,
        }
    }

    /// The status that has come since [`Question::status`] gave up. It waits for nothing.
    /// `None` unless the whole answer is there and good.
    pub fn after_all(&mut self) -> Option<Status> {
        self.stream.set_nonblocking(true).ok()?;
        let heard = self.hear();
        self.stream.set_nonblocking(false).ok()?;
        match Self::read(&heard.ok()??) {
            Answer::Status(status) => Some(status),
            _ => None,
        }
    }

    fn read(answer: &Value) -> Answer {
        let status = answer.as_object().filter(|a| {
            a.len() == 3
                && a.get("success") == Some(&json!(true))
                && a.get("err") == Some(&json!(""))
        });
        let status = status
            .and_then(|a| a.get("result")?.as_u64())
            .and_then(Status::from_wait);
        status.map_or_else(
            || Answer::Unknown(format!("it said {}", short(answer))),
            Answer::Status,
        )
    }

    /// How many bytes are there already, at most one. 0 means that the other side
    /// has closed the connection.
    fn unasked(&mut self) -> io::Result<Option<usize>> {
        self.stream.set_nonblocking(true)?;
        let read = self.stream.read(&mut [0]);
        self.stream.set_nonblocking(false)?;
        match read {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            other => other.map(Some),
        }
    }

    /// One question and its whole answer, or why there is none.
    fn ask(
        &mut self,
        deadline: impl Deadline + Copy,
        watch: &mut Watchdog,
        unwanted: impl FnMut() -> io::Result<bool>,
    ) -> io::Result<Result<Value, Silent>> {
        match self.send(deadline)? {
            Ok(()) => self.receive(deadline, watch, unwanted),
            Err(silent) => Ok(Err(silent)),
        }
    }

    fn send(&mut self, deadline: impl Deadline) -> io::Result<Result<(), Silent>> {
        let question = json!({ "method": METHOD, "arg": self.id }).to_string();
        let Some(time) = deadline.left() else {
            return Ok(Err(Silent::TooLate));
        };
        // Short, so that it fits at once unless nobody ever reads there.
        self.stream.set_write_timeout(Some(time.min(MESSAGE)))?;
        self.stream.write_all(question.as_bytes())?;
        self.said.clear();
        Ok(Ok(()))
    }

    fn receive(
        &mut self,
        deadline: impl Deadline,
        watch: &mut Watchdog,
        mut unwanted: impl FnMut() -> io::Result<bool>,
    ) -> io::Result<Result<Value, Silent>> {
        self.stream.set_nonblocking(true)?;
        let answer = watch.until(deadline, || {
            Ok(match self.hear()? {
                Some(answer) => Some(Ok(answer)),
                None => unwanted()?.then_some(Err(Silent::Unwanted)),
            })
        });
        self.stream.set_nonblocking(false)?;
        Ok(answer?.unwrap_or(Err(Silent::TooLate)))
    }

    /// Takes what is there now. `None` as long as the answer in `said` is not whole.
    fn hear(&mut self) -> io::Result<Option<Value>> {
        let mut part = [0; 4096];
        loop {
            // Handles that come with it are never taken, so the kernel drops them.
            let read = match self.stream.read(&mut part) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(read) => read,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => return Err(e),
            };
            self.said.extend_from_slice(&part[..read]);
            if self.said.len() > LONGEST {
                return Err(io::Error::other("the answer is too long"));
            }
            match serde_json::from_slice(&self.said) {
                Ok(answer) => return Ok(Some(answer)),
                Err(e) if e.is_eof() => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// The Sentry waits for the end of the connection before it ends. Another handle on it
/// ([`Question::watched`]) would keep it open, so it is shut and not only closed.
impl Drop for Question {
    fn drop(&mut self) {
        // It may be gone already.
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// What the Sentry says when it is asked about a task that has not started.
fn refusal(id: &str) -> Value {
    json!({
        "success": false,
        "err": format!("container \"{id}\" not started"),
        "result": null,
    })
}

fn short(answer: &Value) -> String {
    let text = answer.to_string();
    text.chars().take(200).collect::<String>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread::{JoinHandle, sleep, spawn};
    use std::time::Duration;

    const REFUSED: &str =
        r#"{"success":false,"err":"container \"abc\" not started","result":null}"#;

    /// A Sentry that says `answers` in turn, one for each question, and stays
    /// connected for `stays`. It gives back the questions.
    fn sentry(
        name: &str,
        answers: &[&str],
        stays: Duration,
    ) -> (std::path::PathBuf, JoinHandle<Vec<String>>) {
        let folder = std::env::temp_dir().join(format!("zcage-question-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join(name);
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let answers: Vec<String> = answers.iter().map(|a| (*a).to_owned()).collect();
        let served = spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut questions = Vec::new();
            for answer in answers {
                let mut part = [0; 1000];
                let read = stream.read(&mut part).unwrap();
                questions.push(String::from_utf8(part[..read].to_vec()).unwrap());
                // In two parts, as a socket may deliver it.
                let (one, two) = answer.as_bytes().split_at(answer.len() / 2);
                let _ = stream.write_all(one);
                sleep(Duration::from_millis(20));
                let _ = stream.write_all(two);
            }
            sleep(stays);
            questions
        });
        (path, served)
    }

    fn wanted() -> io::Result<bool> {
        Ok(false)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn answer(name: &str, said: &str) -> Answer {
        let (path, served) = sentry(name, &[REFUSED, said], Duration::ZERO);
        let answer = Question::open(&path, "abc", soon(), &mut Watchdog::unheard(), wanted)
            .unwrap()
            .status(soon(), &mut Watchdog::unheard(), wanted);
        let questions = served.join().unwrap();
        let wanted: Value = json!({"method": "containerManager.Wait", "arg": "abc"});
        for question in &questions {
            assert_eq!(serde_json::from_str::<Value>(question).unwrap(), wanted);
        }
        assert_eq!(questions.len(), 2);
        answer
    }

    fn signalled(signal: u8, core_dumped: bool) -> Status {
        Status::Signalled {
            signal,
            core_dumped,
        }
    }

    /// A Sentry that answers before it is asked, or goes away.
    #[test]
    fn only_an_answer_to_the_question_counts() {
        let good = r#"{"success":true,"err":"","result":0}"#;
        for (name, said) in [("unasked", good), ("gone", "")] {
            let folder = std::env::temp_dir().join(format!("zcage-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&folder).unwrap();
            let path = folder.join("socket");
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).unwrap();
            let (said_it, wait) = std::sync::mpsc::channel();
            let served = spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                assert!(stream.read(&mut [0; 1000]).unwrap() > 0);
                stream.write_all(REFUSED.as_bytes()).unwrap();
                // So that the first answer has been read by then.
                sleep(Duration::from_millis(200));
                stream.write_all(said.as_bytes()).unwrap();
                let kept = (!said.is_empty()).then_some(stream);
                said_it.send(()).unwrap();
                sleep(Duration::from_secs(1));
                drop(kept);
            });
            let mut question =
                Question::open(&path, "abc", soon(), &mut Watchdog::unheard(), wanted).unwrap();
            wait.recv().unwrap();
            let answer = question.status(soon(), &mut Watchdog::unheard(), wanted);
            assert!(matches!(answer, Answer::Unknown(_)), "{name}: {answer:?}");
            served.join().unwrap();
        }
    }

    #[test]
    fn a_whole_answer_is_the_status() {
        for (n, (raw, status)) in [
            (0, Status::Exited(0)),
            (7 << 8, Status::Exited(7)),
            (137 << 8, Status::Exited(137)),
            (255 << 8, Status::Exited(255)),
            (9, signalled(9, false)),
            (64, signalled(64, false)),
            (0x80 | 6, signalled(6, true)),
        ]
        .into_iter()
        .enumerate()
        {
            let said = format!(r#"{{"success":true,"err":"","result":{raw}}}"#);
            assert_eq!(answer(&format!("whole-{n}"), &said), Answer::Status(status));
        }
    }

    #[test]
    fn everything_else_is_unknown() {
        let long = format!(
            r#"{{"success":true,"err":"{}","result":0}}"#,
            "x".repeat(LONGEST)
        );
        for (n, said) in [
            "",
            "{",
            r#"{"success":true,"err":"","result":0"#,
            "not json",
            "0",
            "null",
            "[]",
            "{}",
            r#"{"success":true,"err":""}"#,
            r#"{"success":true,"err":"","result":null}"#,
            r#"{"success":true,"err":"","result":"0"}"#,
            r#"{"success":true,"err":"","result":-1}"#,
            r#"{"success":true,"err":"","result":0.5}"#,
            r#"{"success":true,"err":"","result":0,"more":1}"#,
            r#"{"success":true,"err":"","result":0}{}"#,
            r#"{"success":true,"err":"but","result":0}"#,
            r#"{"success":false,"err":"","result":0}"#,
            r#"{"success":"true","err":"","result":0}"#,
            // An exit code and a signal at once, no such signal, stopped, too large.
            r#"{"success":true,"err":"","result":1801}"#,
            r#"{"success":true,"err":"","result":65}"#,
            r#"{"success":true,"err":"","result":128}"#,
            r#"{"success":true,"err":"","result":127}"#,
            r#"{"success":true,"err":"","result":65536}"#,
            REFUSED,
            &long,
        ]
        .into_iter()
        .enumerate()
        {
            let answer = answer(&format!("else-{n}"), said);
            assert!(matches!(answer, Answer::Unknown(_)), "{n}: {answer:?}");
        }
    }

    #[test]
    fn silence_ends_at_the_deadline() {
        let (path, _) = sentry("silent", &[REFUSED], Duration::from_secs(60));
        let mut question =
            Question::open(&path, "abc", soon(), &mut Watchdog::unheard(), wanted).unwrap();
        let begin = Instant::now();
        let answer = question.status(
            begin + Duration::from_millis(200),
            &mut Watchdog::unheard(),
            wanted,
        );
        assert_eq!(answer, Answer::TooLate);
        assert!(begin.elapsed() < Duration::from_secs(5));
    }

    /// A connection after its question was refused, and the Sentry's end of it.
    fn opened(name: &str) -> (Question, UnixStream) {
        let folder = std::env::temp_dir().join(format!("zcage-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("socket");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let served = spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(stream.read(&mut [0; 1000]).unwrap() > 0);
            stream.write_all(REFUSED.as_bytes()).unwrap();
            stream
        });
        let question =
            Question::open(&path, "abc", soon(), &mut Watchdog::unheard(), wanted).unwrap();
        (question, served.join().unwrap())
    }

    const SEVEN: &str = r#"{"success":true,"err":"","result":1792}"#;

    #[test]
    fn nobody_waiting_ends_it_at_once_and_an_answer_goes_first() {
        // Wanted for a few looks, and then no more.
        let (mut question, mut sentry) = opened("unwanted");
        let (begin, mut looks) = (Instant::now(), 0);
        let answer = question.status(soon(), &mut Watchdog::unheard(), || {
            looks += 1;
            Ok(looks == 5)
        });
        assert_eq!((answer, looks), (Answer::Unwanted, 5));
        assert!(begin.elapsed() < Duration::from_secs(2));
        // Nothing yet, half of it, and then all, also what came before.
        assert_eq!(question.after_all(), None);
        let (one, two) = SEVEN.as_bytes().split_at(9);
        sentry.write_all(one).unwrap();
        assert_eq!(question.after_all(), None);
        sentry.write_all(two).unwrap();
        assert_eq!(question.after_all(), Some(Status::Exited(7)));

        // The answer comes with the same look that finds nobody.
        let (mut question, mut sentry) = opened("answered");
        let mut looks = 0;
        let answer = question.status(soon(), &mut Watchdog::unheard(), || {
            looks += 1;
            if looks == 1 {
                sentry.write_all(SEVEN.as_bytes())?;
            }
            Ok(looks > 1)
        });
        assert_eq!((answer, looks), (Answer::Status(Status::Exited(7)), 1));
    }

    /// SEC-RES-002, SEC-AUD-003: `runsc start` was cut off because the launcher is gone, and
    /// the Sentry's refusal is there before anybody is found to be gone. That is no riddle.
    #[test]
    fn a_refusal_to_nobody_who_waits_is_no_unknown_end() {
        let other = r#"{"success":false,"err":"unknown method","result":null}"#;
        for (name, said, gone, wanted) in [
            ("cut-start", REFUSED, true, Some(Answer::Unwanted)),
            (
                "cut-start-ended",
                SEVEN,
                true,
                Some(Answer::Status(Status::Exited(7))),
            ),
            ("cut-start-waited", REFUSED, false, None),
            ("cut-start-other", other, true, None),
        ] {
            let (mut question, mut sentry) = opened(name);
            let mut looks = 0;
            let answer = question.status(soon(), &mut Watchdog::unheard(), || {
                looks += 1;
                if looks == 1 {
                    sentry.write_all(said.as_bytes())?;
                    return Ok(false);
                }
                Ok(gone)
            });
            match wanted {
                Some(wanted) => assert_eq!(answer, wanted, "{name}"),
                None => assert!(matches!(answer, Answer::Unknown(_)), "{name}: {answer:?}"),
            }
        }
    }

    /// The first question too, before anything can run.
    #[test]
    fn nobody_waiting_opens_nothing() {
        let (path, _) = sentry("nobody", &[], Duration::from_secs(60));
        let begin = Instant::now();
        let opened = Question::open(&path, "abc", soon(), &mut Watchdog::unheard(), || Ok(true));
        assert_eq!(opened.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert!(begin.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_late_answer_that_is_not_good_is_none() {
        for (n, said) in [
            "not json",
            REFUSED,
            r#"{"success":true,"err":"","result":65}"#,
            "",
        ]
        .into_iter()
        .enumerate()
        {
            let (mut question, mut sentry) = opened(&format!("late-{n}"));
            let answer = question.status(soon(), &mut Watchdog::unheard(), || Ok(true));
            assert_eq!(answer, Answer::Unwanted);
            sentry.write_all(said.as_bytes()).unwrap();
            drop(sentry);
            assert_eq!(question.after_all(), None, "{said}");
        }
    }

    /// The Sentry waits for this before it ends, also while another thread holds a handle
    /// that only watched for the answer.
    #[test]
    fn dropping_it_ends_the_connection_although_another_holds_it() {
        let (question, mut sentry) = opened("shut");
        let watched = question.watched().unwrap();
        drop(question);
        sentry
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(sentry.read(&mut [0; 16]).unwrap(), 0);
        drop(watched);
    }

    /// SEC-AUD-003: the question can go out before anybody waits for its answer.
    #[test]
    fn an_answer_waits_until_it_is_read() {
        let (mut question, mut sentry) = opened("put");
        assert_eq!(question.put(soon()), Ok(()));
        assert!(sentry.read(&mut [0; 1000]).unwrap() > 0);
        sentry.write_all(SEVEN.as_bytes()).unwrap();
        // Gone before anybody looked, and the answer is there all the same.
        drop(sentry);
        let answer = question.answer(soon(), &mut Watchdog::unheard(), wanted);
        assert_eq!(answer, Answer::Status(Status::Exited(7)));
    }

    /// Then it is not known whether anybody waits, and that is no status.
    #[test]
    fn a_look_that_fails_is_unknown() {
        let (mut question, _sentry) = opened("failed");
        let failed = || Err(io::ErrorKind::OutOfMemory.into());
        let answer = question.status(soon(), &mut Watchdog::unheard(), failed);
        assert!(matches!(answer, Answer::Unknown(_)), "{answer:?}");
    }

    #[test]
    fn only_the_expected_refusal_opens_it() {
        for (n, said) in [
            r#"{"success":true,"err":"","result":0}"#,
            r#"{"success":false,"err":"container \"abd\" not started","result":null}"#,
            r#"{"success":false,"err":"unknown method","result":null}"#,
            "",
        ]
        .into_iter()
        .enumerate()
        {
            let (path, _) = sentry(&format!("open-{n}"), &[said], Duration::ZERO);
            assert!(
                Question::open(&path, "abc", soon(), &mut Watchdog::unheard(), wanted).is_err(),
                "{said}"
            );
        }
        assert!(
            Question::open(
                Path::new("/nonexistent"),
                "abc",
                soon(),
                &mut Watchdog::unheard(),
                wanted
            )
            .is_err()
        );
    }
}

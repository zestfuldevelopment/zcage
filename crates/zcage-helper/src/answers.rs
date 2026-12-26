//! Answers a user's questions about their own launches (SEC-PLAT-007, SEC-AUTH-002).
//!
//! **From the launch files alone,** so it works when the program that started zcage is
//! gone, and without the collector. It never takes a lock.
//!
//! A stop is only a mark ([`stops`](crate::stops)). **The helper of a running launch
//! does not look for it yet,** so nothing is ended by one.
//!
//! The file's name has the user in it, and that user is the one that the kernel names.
//! So another user's ID leads to the same missing file as one that never was, and no
//! file of another user is opened.
//!
//! **A file that is there is never "unknown".** If it is damaged, of another version or
//! not readable, its launch may still run. Only its own user can get that answer, so it
//! says nothing about others. The helper's log has the reason.

use crate::caller::Caller;
use crate::launch_file::{Fault, Folder, Look, Name};
use crate::launch_state::Stand;
use crate::stops::Stops;
use std::time::Instant;
use zcage_protocol::message::Left;
use zcage_protocol::message::own::{Answer, LIST_MAX, Listed, Question};

/// The most files that one list reads. The time for one is `time::ANSWER`.
pub const READS_MAX: usize = 256;

pub struct Desk<'a> {
    pub launches: &'a Folder,
    pub stops: &'a Stops,
}

/// What the caller is told, and what is only for the helper's log.
#[derive(Debug, PartialEq, Eq)]
pub struct Answered {
    pub answer: Answer,
    pub log: Vec<String>,
}

/// One launch, as far as its user may know.
enum Found {
    Stand(Stand),
    /// There is no such file.
    Unknown,
    /// Damaged, of another version, or not readable now.
    NotReadable,
}

/// Where a stop is, for [`Desk::stop_watched`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The mark is there, and the launch has not been read.
    Marked,
    /// A launch was found, and it is not over.
    Found,
    /// No launch was found, and the mark is still there.
    Nothing,
}

impl Desk<'_> {
    /// `caller` is who the kernel says has connected, and was let in.
    pub fn answer(&self, caller: Caller, question: Question, until: Instant) -> Answered {
        let mut log = Vec::new();
        let mine = |request_id| Name {
            user: caller.user,
            request_id,
        };
        let answer = match question {
            Question::List => self.list(caller.user, until, &mut log),
            Question::Ended(id) => said(self.find(mine(id), until, &mut log)),
            Question::Stop(id) => return self.stop_watched(caller, id, until, |_| ()),
        };
        Answered { answer, log }
    }

    /// The answer to a stop. `at` is called on the way, so that a test can let something
    /// else happen there. Nothing from outside can time that.
    pub fn stop_watched(
        &self,
        caller: Caller,
        request_id: u128,
        until: Instant,
        at: impl FnMut(Step),
    ) -> Answered {
        let mut log = Vec::new();
        let name = Name {
            user: caller.user,
            request_id,
        };
        let answer = self.stop(name, until, &mut log, at);
        Answered { answer, log }
    }

    fn list(&self, user: u32, until: Instant, log: &mut Vec<String>) -> Answer {
        let (names, mut whole) = match self.launches.of(user, READS_MAX, until) {
            Ok(found) => found,
            Err(e) => {
                log.push(format!("the launch files: {e}"));
                return Answer::NotAnswered;
            }
        };
        let mut launches = Vec::new();
        for name in names {
            if Instant::now() >= until {
                whole = false;
                break;
            }
            match self.find(name, until, log) {
                Found::Stand(Stand::There(stage, started)) => launches.push(Listed {
                    request_id: name.request_id,
                    stage,
                    started_ms: started.map(|at| at.as_millis() as u64),
                }),
                Found::Stand(Stand::Over(..)) => {}
                // It may be running.
                Found::Unknown | Found::NotReadable => whole = false,
            }
        }
        // The oldest first, and those that have not started last.
        launches.sort_by_key(|l| (l.started_ms.is_none(), l.started_ms, l.request_id));
        whole &= launches.len() <= LIST_MAX;
        launches.truncate(LIST_MAX);
        Answer::Listed { launches, whole }
    }

    /// **The mark is left before the launch is read,** so that a stop counts from when it
    /// is asked, however long the reading takes. It is taken away if there is nothing to
    /// stop. A launch whose file cannot be read may still run, and keeps its mark.
    ///
    /// **Two stops can meet on an ID whose launch has no file yet.** One that found
    /// nothing takes the mark away, and the launch may begin just then. So it looks once
    /// more after that, and one that finds the launch makes sure that its mark is still
    /// there. A file is never taken away again, so this ends.
    fn stop(
        &self,
        name: Name,
        until: Instant,
        log: &mut Vec<String>,
        mut at: impl FnMut(Step),
    ) -> Answer {
        loop {
            if let Err(e) = self.stops.ask(name) {
                return no_mark(name, &e, log);
            }
            at(Step::Marked);
            let answer = match self.find(name, until, log) {
                Found::Stand(Stand::There(..)) => Answer::Accepted,
                Found::NotReadable => Answer::NotAnswered,
                // It is over, and `settle` may have been here already. So nobody else
                // takes the mark away.
                over @ Found::Stand(Stand::Over(..)) => {
                    self.unmark(name, log);
                    return said(over);
                }
                Found::Unknown => {
                    at(Step::Nothing);
                    self.unmark(name, log);
                    // That there is no file has been logged already.
                    match self.find(name, until, &mut Vec::new()) {
                        Found::Unknown => return Answer::Unknown,
                        _ => continue,
                    }
                }
            };
            at(Step::Found);
            match self.stops.ask(name) {
                Ok(false) => return answer,
                // It was gone. Perhaps the launch has ended since, so look again.
                Ok(true) => {}
                Err(e) => return no_mark(name, &e, log),
            }
        }
    }

    fn unmark(&self, name: Name, log: &mut Vec<String>) {
        if let Err(e) = self.stops.clear(name) {
            log.push(format!("the mark for {} stays: {e}", name.text()));
        }
    }

    fn find(&self, name: Name, until: Instant, log: &mut Vec<String>) -> Found {
        let (found, what) = match self.launches.look(name, until) {
            Ok(Look::Open(state)) => return Found::Stand(state.stand()),
            Ok(Look::Over(fate)) => return Found::Stand(Stand::Over(fate, Left::NOTHING)),
            Ok(Look::Nothing) => (Found::Unknown, "no such file".to_owned()),
            Ok(Look::Fault(Fault::Damaged { at, why })) => {
                (Found::NotReadable, format!("damaged at {at}: {why}"))
            }
            Ok(Look::Fault(Fault::Version(other))) => {
                (Found::NotReadable, format!("of version {other}"))
            }
            Err(e) => (Found::NotReadable, e.to_string()),
        };
        log.push(format!("{}: {what}", name.text()));
        found
    }
}

fn said(found: Found) -> Answer {
    match found {
        Found::Stand(Stand::There(stage, _)) => Answer::There(stage),
        Found::Stand(Stand::Over(fate, left)) => Answer::Over(fate, left),
        Found::Unknown => Answer::Unknown,
        Found::NotReadable => Answer::NotAnswered,
    }
}

fn no_mark(name: Name, e: &std::io::Error, log: &mut Vec<String>) -> Answer {
    log.push(format!("no mark for {}: {e}", name.text()));
    Answer::NotAnswered
}

//! `zcage result`: how a launch of one's own ended, as far as the audit records
//! tell it (SEC-AUD-003, SEC-AUD-004, SEC-PLAT-002). It asks the audit collector
//! and nobody else, so that the answer matches the audit.
//!
//! An answer is used whole or not at all. **What the collector says is made into
//! the types of [`documents`](crate::documents), which have no place for
//! text.**

use crate::documents::{
    Answer, Answered, End, Outcome, Recorded, Reporter, Status, Token, Unknown, table, texts,
};
use crate::{Around, Said, audit};
use std::io;
use std::time::{Duration, Instant};
use zcage_protocol::message::Unread;
use zcage_protocol::message::audit::{self as wire, Connection, Found, Ran, Standing, Why};

/// Between the answer to one question of a wait and the next question.
const PAUSE: Duration = Duration::from_secs(1);

/// What `--wait` takes from around the program.
pub struct Time<'a> {
    /// A clock that never goes back.
    pub now: &'a dyn Fn() -> Instant,
    pub pause: &'a dyn Fn(Duration),
}

#[derive(Debug)]
pub(crate) struct Wanted {
    pub(crate) request: u128,
    pub(crate) json: bool,
    /// How long to ask again while the answer is `open`. Zero without `--wait`.
    pub(crate) wait: Duration,
}

/// Why one question got no answer.
struct Not {
    /// All places are taken at this moment. That says nothing about the launch.
    busy: bool,
    /// For people.
    why: String,
}

impl From<String> for Not {
    fn from(why: String) -> Not {
        Not { busy: false, why }
    }
}

/// The answer to one question, on a connection of its own.
fn ask(request: u128, around: &Around) -> Result<Answer, Not> {
    let stream = (around.connect)().map_err(|e| {
        let hint = match e.kind() {
            // All that zcage can know: the socket is for the group.
            io::ErrorKind::PermissionDenied => "; you may not be in the group zcage",
            _ => "",
        };
        Not::from(format!("the audit collector cannot be reached: {e}{hint}"))
    })?;
    let mut collector = Connection::open(stream).map_err(|unread| {
        Not::from(match unread {
            Unread::Version(_) => "the audit collector is of another version of zcage".to_owned(),
            _ => "the audit collector did not greet".to_owned(),
        })
    })?;
    let reply = collector
        .ask(request)
        .map_err(|e| format!("the audit collector gave no answer: {e}"))?;
    match reply {
        Ok(found) => answer(found).ok_or_else(|| {
            Not::from("the audit collector's answer holds a word that cannot be shown".to_owned())
        }),
        // Another user's ID and one that never was, alike.
        Err(Why::NoResult) => Ok(Answer::Unknown(Unknown::NoSuchId)),
        Err(Why::Busy) => Err(Not {
            busy: true,
            why: "the audit collector is busy. Try again".to_owned(),
        }),
        Err(why) => Err(Not::from(match why {
            Why::Root => "zcage is not for root".to_owned(),
            Why::OverLimit(seconds) => format!(
                "you have used up what the audit collector records for you. \
                 Try again in {seconds} seconds"
            ),
            Why::StorePartFull => "your part of the audit store is full. Waiting does not \
                                   help: ask who runs zcage on this machine"
                .to_owned(),
            why => format!("the audit collector refused the question: {why:?}"),
        })),
    }
}

/// Asks, and while the answer is `open` or the collector is busy, asks again
/// until the time is over. What it gives is **the last question's answer**,
/// never one of an earlier one, and why there is none if the collector gave
/// none.
fn waited(wanted: &Wanted, around: &Around, time: &Time) -> (Answer, Option<String>) {
    let end = (time.now)() + wanted.wait;
    loop {
        let (answer, why, again) = match ask(wanted.request, around) {
            Ok(answer) => {
                let open = matches!(answer, Answer::Open { .. });
                (answer, None, open)
            }
            Err(not) => {
                let answer = Answer::Unknown(Unknown::NotReached);
                (answer, Some(not.why), not.busy)
            }
        };
        let left = end.saturating_duration_since((time.now)());
        if !again || left.is_zero() {
            return (answer, why);
        }
        // After the answer, so that a slow question is never followed by
        // others for the seconds that it took.
        (time.pause)(left.min(PAUSE));
    }
}

/// `None` if a word of it is no [`Token`]. Then no part of it is shown.
fn answer(found: Found) -> Option<Answer> {
    let correlation_id = found.correlation_id;
    Some(match found.standing {
        Standing::Refused {
            reason,
            unmet,
            whole,
        } => {
            unmet
                .iter()
                .try_for_each(|name| Token::new(name).map(drop))?;
            Answer::Refused {
                correlation_id,
                reason: Token::new(&reason)?,
                unmet,
                whole,
            }
        }
        Standing::Open => Answer::Open { correlation_id },
        Standing::Ended(end) => Answer::Ended {
            correlation_id,
            end: recorded(end)?,
        },
        Standing::InDoubt(end) => Answer::InDoubt {
            correlation_id,
            end: recorded(end)?,
        },
        Standing::EndLost => Answer::Unknown(Unknown::EndLost { correlation_id }),
        Standing::RecordsMissing => Answer::Unknown(Unknown::RecordsMissing { correlation_id }),
        Standing::RecordsDisagree => Answer::Unknown(Unknown::RecordsDisagree { correlation_id }),
    })
}

/// The end, by [the one table](table::end).
fn recorded(end: wire::End) -> Option<End> {
    let word = |word: Option<String>| match word {
        None => Some(None),
        Some(word) => Token::new(&word).map(Some),
    };
    let status = |status| match status {
        wire::Status::ExitCode(code) => Status::ExitCode(code),
        wire::Status::Signal(signal) => Status::Signal(signal),
    };
    Some(table::end(&Recorded {
        result: match end.result {
            Ran::NotStarted => Outcome::NotStarted,
            Ran::Terminated => Outcome::Terminated,
            Ran::Unresolved => Outcome::Unresolved,
        },
        cause: word(end.cause)?,
        trigger: word(end.trigger)?,
        exit_status: end.exit_status.map(status),
        reported_exit_status: end.reported_exit_status.map(status),
    }))
}

pub(crate) fn run(wanted: &Wanted, around: &Around, time: &Time) -> Said {
    let (answer, why) = waited(wanted, around, time);
    // Only this is 0: the task ran and ended with the code 0.
    let success = matches!(&answer, Answer::Ended { end, .. } if end.succeeded());
    let code = u8::from(!success);
    let answered = Answered {
        request_id: wanted.request,
        answer,
    };
    let (out, err) = match wanted.json {
        true => (answered.line(), String::new()),
        false => (
            text(&answered),
            why.map_or_else(String::new, |why| format!("zcage: {why}\n")),
        ),
    };
    Said { out, err, code }
}

/// For people. It holds zcage's own words, names that are tokens, numbers and
/// IDs, and nothing else, so nothing in it acts on a terminal (SEC-OUT-002).
/// **No program should read it.**
fn text(answered: &Answered) -> String {
    let mut lines = vec![format!("request ID: {}", audit::uuid(answered.request_id))];
    let caller = |id: &Option<u128>| {
        id.map(|id| format!("correlation ID, as the caller gave it: {}", audit::uuid(id)))
    };
    let mut say = |line: &str| lines.push(line.to_owned());
    match &answered.answer {
        Answer::Refused {
            correlation_id,
            reason,
            unmet,
            whole,
        } => {
            caller(correlation_id).iter().for_each(|line| say(line));
            say("answer: refused");
            say("zcage did not go ahead with this launch. Nothing ran.");
            say(&named("reason", reason.as_str(), texts::REASONS));
            for name in unmet {
                say(&named("unmet", name, texts::UNMET));
            }
            if !whole {
                say("Not every name is shown. The audit records have them all.");
            }
        }
        Answer::Open { correlation_id } => {
            caller(correlation_id).iter().for_each(|line| say(line));
            say("answer: open");
            say("No end is recorded. That does not say whether the task is running.");
        }
        Answer::Ended {
            correlation_id,
            end,
        } => {
            caller(correlation_id).iter().for_each(|line| say(line));
            say("answer: ended");
            ending(end).iter().for_each(|line| say(line));
            if end.succeeded() {
                say("The task ended with the code 0. This says nothing about its output.");
            }
        }
        Answer::InDoubt {
            correlation_id,
            end,
        } => {
            caller(correlation_id).iter().for_each(|line| say(line));
            say("answer: in_doubt");
            say("An end is recorded, but a record is missing that could say something else.");
            say("Do not take it that the task succeeded, or that nothing ran.");
            say(match end {
                End::Terminated { .. } => "The task no longer runs.",
                _ => "It may still run.",
            });
            say("The recorded end says:");
            ending(end).iter().for_each(|line| say(line));
        }
        Answer::Unknown(why) => {
            let (correlation_id, word, sentence) = match why {
                Unknown::NoSuchId => (
                    &None,
                    "unknown",
                    "zcage has nothing of yours under this request ID. That does not say that \
                     nothing ran.",
                ),
                Unknown::NotReached => (
                    &None,
                    "unknown (not_reached)",
                    "zcage could not ask the audit collector, so it can say nothing about this \
                     request ID.",
                ),
                Unknown::EndLost { correlation_id } => (
                    correlation_id,
                    "unknown (end_lost)",
                    "No end is recorded and none will come: the computer has started again \
                     since. Nothing of it runs any more. How it ended, or whether it began, \
                     nobody knows.",
                ),
                Unknown::RecordsMissing { correlation_id } => (
                    correlation_id,
                    "unknown (records_missing)",
                    "A record of this launch is missing or in question. It may still run.",
                ),
                Unknown::RecordsDisagree { correlation_id } => (
                    correlation_id,
                    "unknown (records_disagree)",
                    "The records of this launch contradict each other. Something may still run.",
                ),
            };
            caller(correlation_id).iter().for_each(|line| say(line));
            say(&format!("answer: {word}"));
            say(sentence);
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

/// A name with zcage's sentence for it, if this version has one.
fn named(what: &str, name: &str, sentences: &[(&str, &str)]) -> String {
    let sentence = sentences.iter().find(|(known, _)| *known == name);
    let sentence = sentence.map_or("This version of zcage does not know it.", |(_, said)| said);
    format!("{what}: {name}. {sentence}")
}

/// `result` and what belongs to it, in the words of the document.
fn ending(end: &End) -> Vec<String> {
    let word = |token: &Option<Token>| {
        token
            .as_ref()
            .map_or_else(|| "not recorded".to_owned(), |t| t.as_str().to_owned())
    };
    let (result, cause, trigger) = match end {
        End::NotStarted { cause, trigger } => ("not_started", cause, trigger),
        End::Terminated { cause, trigger, .. } => ("terminated", cause, trigger),
        End::Unresolved => {
            return vec![
                "result: unresolved".to_owned(),
                "zcage could not tell whether the task is gone.".to_owned(),
            ];
        }
    };
    let mut lines = vec![
        format!("result: {result}"),
        format!("cause: {}", word(cause)),
    ];
    if cause.as_ref().is_some_and(|c| c.as_str() == "cancelled") {
        lines.push(format!("trigger: {}", word(trigger)));
    }
    if let End::Terminated { exit_status, .. } = end {
        lines.push(match exit_status {
            None => "exit status: not recorded".to_owned(),
            Some((status, reporter)) => {
                let status = match status {
                    Status::ExitCode(code) => format!("code {code}"),
                    Status::Signal(signal) => format!("signal {signal}"),
                };
                let by = match reporter {
                    Reporter::Host => "as the sandbox reported it to zcage",
                    Reporter::Workload => "only as a process inside the sandbox said",
                };
                format!("exit status: {status}, {by}")
            }
        });
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The protocol's reader refuses such a word first, so only here can one be
    /// given. **An answer is used whole or not at all.**
    #[test]
    fn a_word_that_is_no_token_leaves_no_answer() {
        let hostile = || "/home/x".to_owned();
        let end = |cause: Option<String>, trigger: Option<String>| wire::End {
            result: Ran::Terminated,
            cause,
            trigger,
            exit_status: None,
            reported_exit_status: None,
        };
        let refused = |reason: String, unmet: Vec<String>| Standing::Refused {
            reason,
            unmet,
            whole: true,
        };
        for standing in [
            refused(hostile(), Vec::new()),
            refused("cancelled".to_owned(), vec!["noswap".to_owned(), hostile()]),
            Standing::Ended(end(Some(hostile()), None)),
            Standing::InDoubt(end(Some("cancelled".to_owned()), Some(hostile()))),
        ] {
            let found = Found {
                correlation_id: Some(1),
                standing,
            };
            assert_eq!(answer(found.clone()), None, "{found:?}");
        }
    }
}

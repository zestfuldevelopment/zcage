//! The collector's answer about one of the asker's requests, which `zcage result`
//! gives on (docs/design/zb-m1-formats.md).
//!
//! **It says what the records say, in their words.** A word is one by the audit's
//! `token` rule, and a reader may not know it. A list has a limit. Everything
//! else is refused.

use super::super::{Fields, Out};
use super::decided::{UNMET_MAX, is_token};
use super::{Answer, STANDING, Why, encode_answer, flag, why};
use std::io::{self, Read};

/// What the store shows of one of the asker's requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The caller's own ID, from the launcher's decisions and refusal. `None` if
    /// none was given, or two that differ.
    pub correlation_id: Option<u128>,
    pub standing: Standing,
}

impl Found {
    /// **Only this is a success:** the task ran, its end was its own, the sandbox
    /// reported the code 0, and no record is missing that could say otherwise.
    pub fn succeeded(&self) -> bool {
        matches!(
            &self.standing,
            Standing::Ended(End {
                result: Ran::Terminated,
                cause: Some(cause),
                exit_status: Some(Status::ExitCode(0)),
                ..
            }) if cause == "workload_exit"
        )
    }
}

/// The answer. It says no more than the records do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Nothing ran, and the records say why.
    Refused {
        /// [`NOT_KNOWN_HERE`](crate::names::reason::NOT_KNOWN_HERE) if the record has one
        /// that the collector doesn't know.
        reason: String,
        /// The names of what is missing.
        unmet: Vec<String>,
        /// `false` if the record names something that is not in `unmet`.
        whole: bool,
    },
    /// No end is stored, and one may come.
    Open,
    Ended(End),
    /// An end is stored, and a record is missing that could say something else.
    InDoubt(End),
    /// No end is stored and none will come: it is from before a start of the
    /// computer that has been recovered from.
    EndLost,
    /// A record of one of its sessions is missing or in question.
    RecordsMissing,
    /// Its records contradict each other.
    RecordsDisagree,
}

/// What the helper's record of the end says, and the record of its stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct End {
    pub result: Ran,
    pub cause: Option<String>,
    /// From the record of the stop. `None` if there is none or it was lost.
    pub trigger: Option<String>,
    /// What the sandbox reported to zcage.
    pub exit_status: Option<Status>,
    /// What only a process inside said.
    pub reported_exit_status: Option<Status>,
}

/// The audit's `result` of an outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ran {
    NotStarted,
    Terminated,
    Unresolved,
}

/// How a process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    ExitCode(u32),
    Signal(u8),
}

/// The codes of the answer's kinds.
const REFUSED: u8 = 1;
const OPEN: u8 = 2;
const ENDED: u8 = 3;
const IN_DOUBT: u8 = 4;
const END_LOST: u8 = 5;
const RECORDS_MISSING: u8 = 6;
const RECORDS_DISAGREE: u8 = 7;

/// The whole reply to the question of a result, its length included.
pub fn encode_reply(reply: Result<&Found, Why>) -> Vec<u8> {
    let found = match reply {
        Err(why) => return encode_answer(Answer::Refused(why)),
        Ok(found) => found,
    };
    // Only a text of more than 65535 bytes is not written, and no list of the
    // collector's has one.
    write(found).unwrap_or_else(|_| encode_answer(Answer::Refused(Why::StoreUnknown)))
}

fn write(found: &Found) -> io::Result<Vec<u8>> {
    let mut out = Out(vec![STANDING]);
    optional(&mut out, found.correlation_id, |out, id| {
        out.id(id);
        Ok(())
    })?;
    match &found.standing {
        Standing::Refused {
            reason,
            unmet,
            whole,
        } => {
            out.0.push(REFUSED);
            out.text(reason)?;
            out.length(unmet.len())?;
            unmet.iter().try_for_each(|name| out.text(name))?;
            out.0.push(u8::from(*whole));
        }
        Standing::Open => out.0.push(OPEN),
        Standing::Ended(end) => {
            out.0.push(ENDED);
            write_end(&mut out, end)?;
        }
        Standing::InDoubt(end) => {
            out.0.push(IN_DOUBT);
            write_end(&mut out, end)?;
        }
        Standing::EndLost => out.0.push(END_LOST),
        Standing::RecordsMissing => out.0.push(RECORDS_MISSING),
        Standing::RecordsDisagree => out.0.push(RECORDS_DISAGREE),
    }
    out.framed()
}

fn write_end(out: &mut Out, end: &End) -> io::Result<()> {
    out.0.push(end.result as u8 + 1);
    for word in [&end.cause, &end.trigger] {
        optional(out, word.as_deref(), Out::text)?;
    }
    for status in [end.exit_status, end.reported_exit_status] {
        match status {
            None => out.0.push(0),
            Some(Status::ExitCode(code)) => {
                out.0.push(1);
                out.u32(code);
            }
            Some(Status::Signal(signal)) => out.0.extend([2, signal]),
        }
    }
    Ok(())
}

fn optional<T>(
    out: &mut Out,
    value: Option<T>,
    write: impl FnOnce(&mut Out, T) -> io::Result<()>,
) -> io::Result<()> {
    out.0.push(u8::from(value.is_some()));
    value.map_or(Ok(()), |value| write(out, value))
}

pub fn read_reply(from: &mut impl Read) -> Result<Result<Found, Why>, super::Unread> {
    let body = super::read_message(from)?;
    super::decode(&body, |kind, f| match kind {
        STANDING => Some(Ok(Found {
            correlation_id: read_optional(f, |f| f.id())?,
            standing: standing(f)?,
        })),
        super::REFUSED => why(f).map(Err),
        _ => None,
    })
}

fn standing(f: &mut Fields) -> Option<Standing> {
    Some(match f.byte()? {
        REFUSED => Standing::Refused {
            reason: word(f)?,
            unmet: f.list(UNMET_MAX, word)?,
            whole: flag(f)?,
        },
        OPEN => Standing::Open,
        ENDED => Standing::Ended(end(f)?),
        IN_DOUBT => Standing::InDoubt(end(f)?),
        END_LOST => Standing::EndLost,
        RECORDS_MISSING => Standing::RecordsMissing,
        RECORDS_DISAGREE => Standing::RecordsDisagree,
        _ => return None,
    })
}

fn end(f: &mut Fields) -> Option<End> {
    let result = match f.byte()? {
        1 => Ran::NotStarted,
        2 => Ran::Terminated,
        3 => Ran::Unresolved,
        _ => return None,
    };
    Some(End {
        result,
        cause: read_optional(f, word)?,
        trigger: read_optional(f, word)?,
        exit_status: status(f)?,
        reported_exit_status: status(f)?,
    })
}

/// `Some(None)` if there is none.
fn status(f: &mut Fields) -> Option<Option<Status>> {
    Some(match f.byte()? {
        0 => None,
        1 => Some(Status::ExitCode(f.u32()?)),
        2 => Some(Status::Signal(f.byte()?)),
        _ => return None,
    })
}

/// `Some(None)` if there is none.
fn read_optional<T>(f: &mut Fields, read: fn(&mut Fields) -> Option<T>) -> Option<Option<T>> {
    match f.byte()? {
        0 => Some(None),
        1 => read(f).map(Some),
        _ => None,
    }
}

fn word(f: &mut Fields) -> Option<String> {
    f.text().filter(|text| is_token(text))
}

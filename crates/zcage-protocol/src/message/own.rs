//! What a user can ask about their own launches (SEC-PLAT-007) and about the machine
//! (SEC-PLAT-002), and the answers.
//!
//! A question about launches holds an ID at most. **There is no place for a user, a path or a name.**
//! Whose launches are meant comes from the kernel, which says who connected.
//!
//! A question takes the place of a launch, as the first message after the greeting. The
//! helper answers it and closes.

use super::needs::Found;
use super::{Ending, Fields, LAUNCH, Label, Launch, Left, Out, Unread};
use super::{decode, launch, read_message};
use std::io::{self, Read, Write};

/// The most launches in one answer. One user has fewer at a time.
pub const LIST_MAX: usize = 64;

// These go on from the codes of the other messages.
const LIST: u8 = 7;
const STOP: u8 = 8;
const ENDED: u8 = 9;
const LISTED: u8 = 10;
const ACCEPTED: u8 = 11;
const THERE: u8 = 12;
const OVER: u8 = 13;
const UNKNOWN: u8 = 14;
const NOT_ANSWERED: u8 = 15;
const CHECK: u8 = 16;
const CHECKED: u8 = 17;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Question {
    /// Which of my launches are not over?
    List,
    /// End this one of mine.
    Stop(u128),
    /// Is this one of mine over, and how did it end?
    Ended(u128),
}

/// How a caller begins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opening {
    Launch(Box<Launch>),
    Question(Question),
    /// Does this machine have all that a launch with this profile needs? **Nothing is
    /// started for the answer,** so it is no promise that a sandbox will start.
    Check(Label),
}

/// Where a launch is that is not over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The workload has not been started.
    Preparing,
    /// It has been started, or is just about to be.
    Running,
    /// It is being ended, or has ended and is being removed.
    Ending,
    /// The host cannot say whether it is gone.
    Unresolved,
}

const STAGES: [Stage; 4] = [
    Stage::Preparing,
    Stage::Running,
    Stage::Ending,
    Stage::Unresolved,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    pub request_id: u128,
    pub stage: Stage,
    /// When the workload was started, since 1970.
    pub started_ms: Option<u64>,
}

/// What became of a launch that is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// The workload never ran.
    NotStarted,
    /// It ran. Never [`Ending::Unresolved`], because such a launch is not over.
    Ran(Ending),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// `whole`: no launch of this user is missing here.
    Listed { launches: Vec<Listed>, whole: bool },
    /// The launch is going to be ended, or is being ended already. **It has not ended.**
    Accepted,
    /// It is not over.
    There(Stage),
    /// Nothing of it runs. `Left` can only be records that still wait for the collector.
    Over(Fate, Left),
    /// The asker has no launch with this ID. It says no more, also if another user has.
    Unknown,
    /// The helper could not find out. **The launch may still be running,** and whoever
    /// shows this answer has to say so.
    NotAnswered,
    /// Every condition of a launch, as it was a moment ago. A launch looks again.
    Checked(Found),
}

/// Reads the first message after the greeting.
pub fn read_opening(from: &mut impl Read) -> Result<Opening, Unread> {
    decode(&read_message(from)?, |kind, f| {
        let question = match kind {
            LAUNCH => return Some(Opening::Launch(Box::new(launch(f)?))),
            LIST => Question::List,
            STOP => Question::Stop(f.id()?),
            ENDED => Question::Ended(f.id()?),
            CHECK => return Some(Opening::Check(f.label()?)),
            _ => return None,
        };
        Some(Opening::Question(question))
    })
}

pub fn write_question(to: &mut impl Write, question: Question) -> io::Result<()> {
    let mut out = Out(Vec::new());
    match question {
        Question::List => out.0.push(LIST),
        Question::Stop(id) => {
            out.0.push(STOP);
            out.id(id);
        }
        Question::Ended(id) => {
            out.0.push(ENDED);
            out.id(id);
        }
    }
    to.write_all(&out.framed()?)
}

/// Asks what [`Opening::Check`] says.
pub fn write_check(to: &mut impl Write, profile: &Label) -> io::Result<()> {
    let mut out = Out(vec![CHECK]);
    out.text(profile.as_str())?;
    to.write_all(&out.framed()?)
}

/// The whole answer, its length included. An error means that no reader would take it.
pub fn encode_answer(answer: &Answer) -> io::Result<Vec<u8>> {
    let mut out = Out(Vec::new());
    match answer {
        Answer::Listed { launches, whole } => {
            if launches.len() > LIST_MAX {
                return Err(io::Error::other("the list is too long"));
            }
            out.0.extend([LISTED, u8::from(*whole)]);
            out.length(launches.len())?;
            for launch in launches {
                out.id(launch.request_id);
                out.0.push(launch.stage.code());
                out.0.push(u8::from(launch.started_ms.is_some()));
                out.u64(launch.started_ms.unwrap_or(0));
            }
        }
        Answer::Accepted => out.0.push(ACCEPTED),
        Answer::There(stage) => out.0.extend([THERE, stage.code()]),
        Answer::Over(fate, left) => {
            let [how, code] = fate.code().ok_or_else(|| io::Error::other("not over"))?;
            out.0.extend([OVER, how, code, left.0]);
        }
        Answer::Unknown => out.0.push(UNKNOWN),
        Answer::NotAnswered => out.0.push(NOT_ANSWERED),
        Answer::Checked(found) => {
            out.0.push(CHECKED);
            out.0.extend(found.to_bytes());
        }
    }
    out.framed()
}

pub fn read_answer(from: &mut impl Read) -> Result<Answer, Unread> {
    decode(&read_message(from)?, |kind, f| {
        Some(match kind {
            LISTED => Answer::Listed {
                whole: f.flag()?,
                launches: f.list(LIST_MAX, Fields::listed)?,
            },
            ACCEPTED => Answer::Accepted,
            THERE => Answer::There(Stage::from_code(f.byte()?)?),
            OVER => Answer::Over(
                Fate::from_code([f.byte()?, f.byte()?])?,
                Left::from_bits(f.byte()?)?,
            ),
            UNKNOWN => Answer::Unknown,
            NOT_ANSWERED => Answer::NotAnswered,
            CHECKED => Answer::Checked(Found::from_bytes(f.array()?)?),
            _ => return None,
        })
    })
}

impl Stage {
    fn code(self) -> u8 {
        STAGES.iter().position(|s| *s == self).unwrap_or(0) as u8
    }

    fn from_code(code: u8) -> Option<Stage> {
        STAGES.get(usize::from(code)).copied()
    }
}

impl Fate {
    /// Two bytes, which the helper also keeps in the launch's file. `None` for a launch
    /// that is not over.
    pub fn code(self) -> Option<[u8; 2]> {
        match self {
            Fate::NotStarted => Some([255, 0]),
            Fate::Ran(Ending::Unresolved) => None,
            Fate::Ran(ending) => Some(ending.code()),
        }
    }

    pub fn from_code(code: [u8; 2]) -> Option<Fate> {
        match code {
            [255, 0] => Some(Fate::NotStarted),
            code => match Ending::from_code(code)? {
                Ending::Unresolved => None,
                ending => Some(Fate::Ran(ending)),
            },
        }
    }
}

impl Fields<'_> {
    fn flag(&mut self) -> Option<bool> {
        match self.byte()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn listed(&mut self) -> Option<Listed> {
        let request_id = self.id()?;
        let stage = Stage::from_code(self.byte()?)?;
        let started_ms = match (self.flag()?, self.u64()?) {
            (true, at) => Some(at),
            (false, 0) => None,
            (false, _) => return None,
        };
        Some(Listed {
            request_id,
            stage,
            started_ms,
        })
    }
}

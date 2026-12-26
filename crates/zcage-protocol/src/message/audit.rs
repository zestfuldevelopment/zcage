//! What a producer of audit records says to the collector (SEC-AUD-002), and
//! what the collector answers.
//!
//! A message holds only what its sender may say. Who sent it, when it arrived
//! and where it stands in the log are the collector's to add, so there is no
//! place for them here. Nor is there one for the sender's role.

mod decided;

pub use super::redact::{Argument, Redacted};
pub use decided::{Correlation, Decision, Denial, Refusal, Refused, Verdict};

use super::{
    ARGUMENTS_MAX, Fields, Label, Limits, MESSAGE_MAX, Out, RULES_MAX, Reason, Unread, decode,
    read_greeting, read_message, write_greeting,
};
use decided::are_rules;
use std::io::{self, Read, Write};
use std::time::Duration;

/// The largest sequence number that the audit format takes.
const MAX_SEQUENCE: u64 = (1 << 53) - 1;
/// The end of the year 9999, the last that a record's time can name.
const MAX_SECONDS: u64 = 253_402_300_799;

const SESSION_STARTED: u8 = 1;
const SESSION_CLOSED: u8 = 2;
const TIME_LIMIT: u8 = 3;
const OUTCOME: u8 = 4;
const WORKLOAD_STARTED: u8 = 5;
const DECISION: u8 = 6;
const REFUSAL: u8 = 7;
const INTENT: u8 = 8;
const ASK_RESULT: u8 = 9;
const ASK_CHECK: u8 = 10;
const ASK_READ: u8 = 11;
const ROOM: u8 = 12;
const ASK_ROOM: u8 = 13;
const RECOVERED: u8 = 14;
const LAUNCHER_GONE: u8 = 15;
const STOP: u8 = 16;

/// The most decisions that one intent names, one for each input.
pub const DECISIONS_MAX: usize = 64;

const KEPT: u8 = 1;
const CONFLICTING: u8 = 2;
const REFUSED: u8 = 3;
const STANDING: u8 = 4;
const CHECKED: u8 = 5;
const SHOWN: u8 = 6;
const GRANTED: u8 = 7;

/// The most sessions that the reply to a check lists.
pub const LISTED_MAX: usize = 64;

/// One event of the sender's session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said {
    pub event_id: u128,
    /// A new random ID for each run of the sender.
    pub epoch: u128,
    /// 1 for the first event of the run, then one more for each.
    pub sequence: u64,
    /// When it happened, since 1970, by the sender's clock.
    pub at: Duration,
    pub event: Event,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The sender's run starts. Nothing of an earlier run is known.
    SessionStarted,
    /// The sender's run ends, and it says nothing more.
    SessionClosed,
    /// The launcher: what the core answered for one input.
    Decision(Box<Decision>),
    /// The launcher: a launch will not go ahead.
    Refusal(Box<Refusal>),
    /// The helper: what is about to run. It must be kept before anything does.
    Intent {
        launch: Launched,
        profile: Label,
        /// The launcher's decision for each input.
        decisions: Vec<u128>,
        /// What runs, with the arguments that look like credentials withheld.
        command: Redacted,
        /// What the task may use.
        limits: Limits,
    },
    /// The helper: the workload of an intent is running.
    WorkloadStarted {
        launch: Launched,
        intent: u128,
        started: Duration,
    },
    /// The helper: the task ran past its time and is about to be ended.
    TimeLimit { launch: Launched, intent: u128 },
    /// The helper: nobody holds the launcher's end of the connection any more, and the
    /// task is about to be ended.
    LauncherGone { launch: Launched, intent: u128 },
    /// The helper: the user whose launch it is asked for it to be stopped.
    Stop { launch: Launched, intent: u128 },
    /// The helper: what became of an intent.
    Outcome {
        launch: Launched,
        intent: u128,
        outcome: Outcome,
    },
}

/// The launch that an event is about, as far as the helper knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launched {
    pub request_id: u128,
    /// The user whose order it was. The helper asked the kernel.
    pub caller: u32,
    /// The authority that the grant came from, or `None` if the launch acts on
    /// decisions that name different ones.
    pub parent: Option<u128>,
    pub workload: u128,
    pub sandbox: u128,
    pub gvisor: Label,
    /// SHA-256 of the policy document.
    pub policy_revision: [u8; 32],
    pub rules: Vec<Label>,
}

/// What the helper saw. Each case holds only what a record of it may say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The workload never ran. With why, if the helper still knows.
    NotStarted(Option<Reason>),
    /// The sandbox reported this exit code.
    Exited {
        started: Duration,
        ended: Duration,
        code: u8,
    },
    /// The sandbox reported that this signal, from 1 to 64, ended it.
    Signalled {
        started: Duration,
        ended: Duration,
        signal: u8,
        core_dumped: bool,
    },
    /// It ran past its time and was ended.
    TimeLimit {
        started: Duration,
        ended: Duration,
        /// The record of that, unless it could not be kept.
        cancellation: Option<u128>,
    },
    /// Its launcher was gone, and it was ended.
    LauncherGone {
        started: Duration,
        ended: Duration,
        /// The record of that, unless it could not be kept.
        cancellation: Option<u128>,
    },
    /// It is gone, and how it ended was lost.
    Unknown { started: Duration, ended: Duration },
    /// The host cannot say whether it is gone.
    Unresolved {
        started: Duration,
        /// The record of why it was to be ended, if there is one.
        cancellation: Option<u128>,
    },
    /// A record of it was refused over the audit quota of one launch, and it
    /// was ended (SEC-RES-004).
    AuditQuota { started: Duration, ended: Duration },
    /// Its user stopped it, and it was ended.
    Stopped {
        started: Duration,
        ended: Duration,
        /// The record of that, unless it could not be kept.
        cancellation: Option<u128>,
    },
    /// Its user stopped it, and the workload never ran.
    StoppedBeforeStart {
        /// The record of that, unless it could not be kept.
        cancellation: Option<u128>,
    },
}

impl Said {
    /// Whether the values can stand in a record. No event names itself.
    fn is_sound(&self) -> bool {
        let in_range = |t: &Duration| t.as_secs() <= MAX_SECONDS;
        let other = |id: u128| id != self.event_id;
        let numbered = match self.event {
            Event::SessionStarted => self.sequence == 1,
            _ => (2..=MAX_SEQUENCE).contains(&self.sequence),
        };
        let event = match &self.event {
            Event::SessionStarted | Event::SessionClosed => true,
            Event::Decision(decision) => decision.is_sound(),
            Event::Refusal(refusal) => {
                refusal.is_sound() && refusal.reason.after().is_none_or(other)
            }
            Event::Intent {
                launch,
                decisions,
                limits,
                ..
            } => {
                let once = |(i, id)| !decisions[..i].contains(id);
                are_rules(&launch.rules)
                    && !decisions.is_empty()
                    // Different parents take two decisions at least.
                    && (launch.parent.is_some() || decisions.len() > 1)
                    && decisions.len() <= DECISIONS_MAX
                    && decisions.iter().enumerate().all(once)
                    && decisions.iter().all(|&id| other(id))
                    // A record takes no number that is larger.
                    && limits.named().iter().all(|&(_, n)| n <= MAX_SEQUENCE)
            }
            Event::WorkloadStarted {
                launch,
                intent,
                started,
            } => are_rules(&launch.rules) && other(*intent) && in_range(started),
            Event::TimeLimit { launch, intent }
            | Event::LauncherGone { launch, intent }
            | Event::Stop { launch, intent } => are_rules(&launch.rules) && other(*intent),
            Event::Outcome {
                launch,
                intent,
                outcome,
            } => {
                let (times, cancellation) = match outcome {
                    Outcome::NotStarted(_) => ([None, None], None),
                    Outcome::Exited { started, ended, .. }
                    | Outcome::Signalled { started, ended, .. }
                    | Outcome::Unknown { started, ended }
                    | Outcome::AuditQuota { started, ended } => {
                        ([Some(started), Some(ended)], None)
                    }
                    Outcome::TimeLimit {
                        started,
                        ended,
                        cancellation,
                    }
                    | Outcome::LauncherGone {
                        started,
                        ended,
                        cancellation,
                    }
                    | Outcome::Stopped {
                        started,
                        ended,
                        cancellation,
                    } => ([Some(started), Some(ended)], *cancellation),
                    Outcome::StoppedBeforeStart { cancellation } => ([None, None], *cancellation),
                    Outcome::Unresolved {
                        started,
                        cancellation,
                    } => ([Some(started), None], *cancellation),
                };
                // The range that the helper's own reply takes.
                let signalled = match outcome {
                    Outcome::Signalled { signal, .. } => (1..=64).contains(signal),
                    _ => true,
                };
                are_rules(&launch.rules)
                    && signalled
                    && other(*intent)
                    && cancellation.is_none_or(other)
                    && times.into_iter().flatten().all(in_range)
            }
        };
        numbered && event && in_range(&self.at)
    }
}

/// The whole message, its length included. An error means that the collector
/// would not take it.
pub fn encode(said: &Said) -> io::Result<Vec<u8>> {
    if !said.is_sound() {
        return Err(io::Error::other("not an event that a record can hold"));
    }
    let mut out = Out(Vec::new());
    out.0.push(match said.event {
        Event::SessionStarted => SESSION_STARTED,
        Event::SessionClosed => SESSION_CLOSED,
        Event::WorkloadStarted { .. } => WORKLOAD_STARTED,
        Event::TimeLimit { .. } => TIME_LIMIT,
        Event::LauncherGone { .. } => LAUNCHER_GONE,
        Event::Stop { .. } => STOP,
        Event::Outcome { .. } => OUTCOME,
        Event::Decision(_) => DECISION,
        Event::Refusal(_) => REFUSAL,
        Event::Intent { .. } => INTENT,
    });
    out.id(said.event_id);
    out.id(said.epoch);
    out.u64(said.sequence);
    out.time(said.at);
    match &said.event {
        Event::SessionStarted | Event::SessionClosed => {}
        Event::Decision(decision) => out.decision(decision)?,
        Event::Refusal(refusal) => out.refusal(refusal)?,
        Event::Intent {
            launch,
            profile,
            decisions,
            command,
            limits,
        } => {
            out.launched(launch)?;
            out.text(profile.as_str())?;
            out.length(decisions.len())?;
            for &decision in decisions {
                out.id(decision);
            }
            out.length(command.arguments().len())?;
            for argument in command.arguments() {
                out.argument(argument)?;
            }
            out.limits(limits);
        }
        Event::WorkloadStarted {
            launch,
            intent,
            started,
        } => {
            out.launched(launch)?;
            out.id(*intent);
            out.time(*started);
        }
        Event::TimeLimit { launch, intent }
        | Event::LauncherGone { launch, intent }
        | Event::Stop { launch, intent } => {
            out.launched(launch)?;
            out.id(*intent);
        }
        Event::Outcome {
            launch,
            intent,
            outcome,
        } => {
            out.launched(launch)?;
            out.id(*intent);
            out.outcome(*outcome);
        }
    }
    out.framed()
}

/// Reads one record. Anything that [`encode`] would not write is refused, and so
/// is a question.
pub fn read(from: &mut impl Read) -> Result<Said, Unread> {
    match read_sent(from)? {
        Sent::Record(said) => Ok(*said),
        _ => Err(Unread::Invalid),
    }
}

/// Reads one record or question, as the collector does.
pub fn read_sent(from: &mut impl Read) -> Result<Sent, Unread> {
    let body = read_message(from)?;
    match body.first() {
        Some(&ASK_RESULT) => return decode(&body, |_, f| f.id().map(Sent::Result)),
        Some(&ASK_CHECK) => return decode(&body, |_, _| Some(Sent::Check)),
        Some(&ASK_READ) => return decode(&body, |_, f| f.id().map(Sent::Read)),
        Some(&ASK_ROOM) => return decode(&body, |_, _| Some(Sent::AskRoom)),
        Some(&RECOVERED) => return decode(&body, |_, _| Some(Sent::Recovered)),
        Some(&ROOM) => {
            return decode(&body, |_, f| {
                let user = u32::from_be_bytes([f.byte()?, f.byte()?, f.byte()?, f.byte()?]);
                let session = f.id()?;
                Some(Sent::Room { user, session })
            });
        }
        _ => {}
    }
    let said = decode(&body, |kind, f| {
        let event_id = f.id()?;
        let epoch = f.id()?;
        let sequence = f.u64()?;
        let at = f.time()?;
        let event = match kind {
            SESSION_STARTED => Event::SessionStarted,
            SESSION_CLOSED => Event::SessionClosed,
            DECISION => Event::Decision(Box::new(f.decision()?)),
            REFUSAL => Event::Refusal(Box::new(f.refusal()?)),
            INTENT => Event::Intent {
                launch: f.launched()?,
                profile: f.label()?,
                decisions: f.list(DECISIONS_MAX, Fields::id)?,
                command: Redacted::read(f.list(ARGUMENTS_MAX, Fields::argument)?)?,
                limits: f.limits()?,
            },
            WORKLOAD_STARTED => Event::WorkloadStarted {
                launch: f.launched()?,
                intent: f.id()?,
                started: f.time()?,
            },
            LAUNCHER_GONE => Event::LauncherGone {
                launch: f.launched()?,
                intent: f.id()?,
            },
            STOP => Event::Stop {
                launch: f.launched()?,
                intent: f.id()?,
            },
            TIME_LIMIT => Event::TimeLimit {
                launch: f.launched()?,
                intent: f.id()?,
            },
            OUTCOME => Event::Outcome {
                launch: f.launched()?,
                intent: f.id()?,
                outcome: f.outcome()?,
            },
            _ => return None,
        };
        Some(Said {
            event_id,
            epoch,
            sequence,
            at,
            event,
        })
    })?;
    let record = said.is_sound().then(|| Sent::Record(Box::new(said)));
    record.ok_or(Unread::Invalid)
}

/// What the collector says to each message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The record is on disk, now or from when it was sent before.
    Kept,
    /// It is on disk, and so is another record of the same user's under its
    /// event ID that says something else.
    Conflicting,
    /// The record is not acknowledged. Nothing of it was written, except after
    /// [`Why::NotKept`], when nothing is known.
    Refused(Why),
    /// Of a message that asks for room: there is some.
    Granted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The helper's socket, and the sender is not root.
    NotRoot,
    /// The launcher's socket, and the sender is root. `zcage` is not for root.
    Root,
    /// This socket does not take this message.
    WrongSocket,
    /// Not a message.
    Invalid,
    /// Too many connections are open, the turn didn't come in time, or there is
    /// space in the store only once an open launch has ended (SEC-RES-004).
    Busy,
    /// The store is missing, of an unknown format or unreadable.
    StoreUnknown,
    /// The record could not be made durable. None, part or all of it may be on
    /// disk, and a later check of the store may show it. It may be sent again.
    NotKept,
    /// The collector is stopping.
    Stopping,
    /// A decision that the intent names is not one the collector has kept
    /// since it started: a committed grant from the ordering user, for this
    /// request, to this workload and sandbox, under this policy, that has not
    /// expired, and no two for one input. A collector that can no longer tell
    /// whether it has the intent says [`Why::NotKept`] instead.
    ///
    /// Nothing of the intent was written. So its sequence number is free, and
    /// the sender's next message uses it.
    NotDecided,
    /// Of a read: the collector has nothing of the asker's under this request
    /// ID. It says the same whether or not another user has something there.
    NoResult,
    /// Of an intent: its evidence could not be written, because a key, the
    /// folder or random bytes were not to be had (SEC-AUD-006). Nothing of the
    /// intent was written, as after [`Why::NotDecided`]. It is never said of an
    /// intent that is stored.
    EvidenceUnavailable,
    /// The member's allowance has no room for this now (SEC-RES-004). It has
    /// room again after at least this many seconds. Nothing of the message was
    /// written, as after [`Why::NotDecided`]. Also said of an intent that finds
    /// no room for its launch, so that the helper gives it up.
    OverLimit(u32),
    /// The records leave no space in the member's part of the audit store, or in
    /// the whole store (SEC-RES-004). Waiting does not help. Nothing of the message was
    /// written.
    StorePartFull,
    /// The launch has had as much recorded as one may (SEC-RES-004). Nothing of
    /// the message was written. What ends the launch is still taken.
    AuditQuota,
}

/// In the order of their codes, from 1.
const WHY: [Why; 14] = [
    Why::NotRoot,
    Why::Root,
    Why::WrongSocket,
    Why::Invalid,
    Why::Busy,
    Why::StoreUnknown,
    Why::NotKept,
    Why::Stopping,
    Why::NotDecided,
    Why::NoResult,
    Why::EvidenceUnavailable,
    Why::OverLimit(0),
    Why::StorePartFull,
    Why::AuditQuota,
];

/// How far the store shows one of the asker's own launches to have got. It says
/// no more than the records do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// A refusal is stored, and nothing from the helper.
    Refused,
    /// Decisions are stored, and no refusal or anything from the helper.
    Decided,
    /// The helper has spoken of it, and no outcome is stored. It may still run,
    /// or how it ended has not arrived.
    NoOutcome,
    /// The stored outcomes contradict each other.
    Disputed,
    /// The outcomes, as the helper recorded them.
    NotStarted,
    Exited(u8),
    Signalled(u8),
    TimeLimit,
    /// zcage's own launcher was gone, and the helper ended the task.
    LauncherGone,
    EndUnknown,
    Unresolved,
    /// Its user stopped it, and the helper ended the task.
    Stopped,
}

impl Standing {
    fn bytes(self) -> Vec<u8> {
        match self {
            Standing::Refused => vec![1],
            Standing::Decided => vec![2],
            Standing::NoOutcome => vec![3],
            Standing::Disputed => vec![4],
            Standing::NotStarted => vec![5],
            Standing::Exited(code) => vec![6, code],
            Standing::Signalled(signal) => vec![7, signal],
            Standing::TimeLimit => vec![8],
            Standing::EndUnknown => vec![9],
            Standing::Unresolved => vec![10],
            Standing::LauncherGone => vec![11],
            Standing::Stopped => vec![12],
        }
    }

    fn from(f: &mut Fields) -> Option<Standing> {
        Some(match f.byte()? {
            1 => Standing::Refused,
            2 => Standing::Decided,
            3 => Standing::NoOutcome,
            4 => Standing::Disputed,
            5 => Standing::NotStarted,
            6 => Standing::Exited(f.byte()?),
            7 => Standing::Signalled(f.byte()?),
            8 => Standing::TimeLimit,
            9 => Standing::EndUnknown,
            10 => Standing::Unresolved,
            11 => Standing::LauncherGone,
            12 => Standing::Stopped,
            _ => return None,
        })
    }
}

/// How whole a session is, as far as the store shows. A later one in this list
/// says more against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// It has its end, nothing is missing or in question, and every intent in it
    /// has an outcome.
    Complete,
    /// An intent in it has no outcome.
    Open,
    /// It has no end. It may still run, or its end is lost.
    NoEnd,
    /// A record is missing from it, comes after its end, shares its place in
    /// the session, or shares its event ID with another.
    Damaged,
}

/// In the order of their codes, from 1.
const STATE: [State; 4] = [State::Complete, State::Open, State::NoEnd, State::Damaged];

fn state(f: &mut Fields) -> Option<State> {
    STATE.get(usize::from(f.byte()?).checked_sub(1)?).copied()
}

/// What the store shows of one of the asker's requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub standing: Standing,
    /// The least whole of the sessions that hold its records.
    pub session: State,
}

impl Found {
    /// Only an exit code of 0, from sessions that are complete.
    pub fn succeeded(self) -> bool {
        self.standing == Standing::Exited(0) && self.session == State::Complete
    }
}

/// One session that holds records of the asker's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    pub epoch: u128,
    /// The helper's session of one of the asker's launches, not the launcher's.
    pub helpers: bool,
    pub state: State,
}

/// The reply to a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// When the collector opened the store, it showed that something that had
    /// been in it may be gone. A session that is gone whole is not listed.
    pub lost: bool,
    /// How many sessions the asker has.
    pub sessions: u32,
    /// And how many of them are not complete.
    pub incomplete: u32,
    /// At most [`LISTED_MAX`]: those that are not complete first, and each
    /// kind with the newest first.
    pub listed: Vec<Listed>,
}

/// What a producer sends: a record of its own, or a question. Only the
/// launcher's socket is asked. Who asks is the kernel's word, so a question
/// names no user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sent {
    Record(Box<Said>),
    /// How did the request with this ID end?
    Result(u128),
    /// Which of the asker's sessions are complete?
    Check,
    /// What was the command of the request with this ID?
    Read(u128),
    /// The helper: set room aside for a launch of `user`'s, whose records its
    /// session `session` will hold.
    Room {
        user: u32,
        session: u128,
    },
    /// The launcher: is there room for a launch? A yes promises nothing.
    AskRoom,
    /// The helper: it has written the ends that it can of the launches from
    /// before this start of the computer.
    Recovered,
}

/// What a read of one's own command gives (SEC-AUD-006).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// The arguments as they were recorded, the program's own name first.
    Given(Vec<Argument>),
    /// It was kept for as long as it is kept.
    Expired,
    /// It was recorded and cannot be shown: it or its key is lost or damaged,
    /// there are two records for it, or its age cannot be judged.
    Unavailable,
    NothingRecorded,
}

/// The codes of what a read gives.
const GIVEN: u8 = 1;
const EXPIRED: u8 = 2;
const UNAVAILABLE: u8 = 3;
const NOTHING_RECORDED: u8 = 4;

/// The question of a result, its length included.
pub fn encode_question(request_id: u128) -> Vec<u8> {
    let mut message = vec![0, 0, 0, 17, ASK_RESULT];
    message.extend(request_id.to_be_bytes());
    message
}

/// The question of a check, its length included.
pub fn encode_check() -> Vec<u8> {
    vec![0, 0, 0, 1, ASK_CHECK]
}

/// The question of a read, its length included.
pub fn encode_read(request_id: u128) -> Vec<u8> {
    let mut message = vec![0, 0, 0, 17, ASK_READ];
    message.extend(request_id.to_be_bytes());
    message
}

/// The helper's message that asks for room, its length included.
pub fn encode_room(user: u32, session: u128) -> Vec<u8> {
    let mut body = user.to_be_bytes().to_vec();
    body.extend(session.to_be_bytes());
    framed(ROOM, &body)
}

/// The helper's message that its recovery after a start of the computer is
/// done, its length included.
pub fn encode_recovered() -> Vec<u8> {
    framed(RECOVERED, &[])
}

/// The launcher's question whether there is room, its length included.
pub fn encode_room_question() -> Vec<u8> {
    framed(ASK_ROOM, &[])
}

/// The whole reply to the question of a read, its length included. A command
/// that the reader would refuse is said to be unavailable.
///
/// The arguments are in the result and in no other buffer that this leaves
/// behind, so that the caller can wipe them.
pub fn encode_shown(reply: Result<&Content, Why>) -> Vec<u8> {
    let content = match reply {
        Err(why) => return encode_answer(Answer::Refused(why)),
        Ok(content) => content,
    };
    let unavailable = || framed(SHOWN, &[UNAVAILABLE]);
    let arguments = match content {
        Content::Expired => return framed(SHOWN, &[EXPIRED]),
        Content::Unavailable => return unavailable(),
        Content::NothingRecorded => return framed(SHOWN, &[NOTHING_RECORDED]),
        Content::Given(arguments) => arguments,
    };
    let length = |a: &Argument| match a {
        Argument::Given(text) => 3 + text.len(),
        Argument::Withheld => 1,
    };
    // The length, the kind, the code, the count and the arguments. Room for all
    // of it from the start, so that no part of it is left where it grew.
    let room = 4 + 1 + 1 + 2 + arguments.iter().map(length).sum::<usize>();
    let fits = !arguments.is_empty() && arguments.len() <= ARGUMENTS_MAX;
    if !fits || room - 4 > MESSAGE_MAX {
        return unavailable();
    }
    let mut out = Out(Vec::with_capacity(room));
    out.u32((room - 4) as u32);
    out.0.extend([SHOWN, GIVEN]);
    let written =
        out.length(arguments.len()).is_ok() && arguments.iter().all(|a| out.argument(a).is_ok());
    match written {
        true => out.0,
        false => unavailable(),
    }
}

pub fn read_shown(from: &mut impl Read) -> Result<Result<Content, Why>, Unread> {
    let body = read_message(from)?;
    decode(&body, |kind, f| match kind {
        SHOWN => Some(Ok(match f.byte()? {
            GIVEN => {
                let arguments = f.list(ARGUMENTS_MAX, Fields::argument)?;
                if arguments.is_empty() {
                    return None;
                }
                Content::Given(arguments)
            }
            EXPIRED => Content::Expired,
            UNAVAILABLE => Content::Unavailable,
            NOTHING_RECORDED => Content::NothingRecorded,
            _ => return None,
        })),
        REFUSED => why(f).map(Err),
        _ => None,
    })
}

fn framed(kind: u8, body: &[u8]) -> Vec<u8> {
    // A reply is far shorter than a message may be.
    let mut message = (body.len() as u32 + 1).to_be_bytes().to_vec();
    message.push(kind);
    message.extend(body);
    message
}

/// The whole reply to the question of a result, its length included.
pub fn encode_reply(reply: Result<Found, Why>) -> Vec<u8> {
    match reply {
        Err(why) => encode_answer(Answer::Refused(why)),
        Ok(found) => {
            let mut body = found.standing.bytes();
            body.push(found.session as u8 + 1);
            framed(STANDING, &body)
        }
    }
}

/// The whole reply to the question of a check, its length included.
pub fn encode_checked(reply: Result<&Checked, Why>) -> Vec<u8> {
    match reply {
        Err(why) => encode_answer(Answer::Refused(why)),
        Ok(checked) => {
            let listed = &checked.listed[..checked.listed.len().min(LISTED_MAX)];
            let mut body = vec![u8::from(checked.lost)];
            body.extend(checked.sessions.to_be_bytes());
            body.extend(checked.incomplete.to_be_bytes());
            body.push(listed.len() as u8);
            for session in listed {
                body.extend(session.epoch.to_be_bytes());
                body.push(u8::from(session.helpers));
                body.push(session.state as u8 + 1);
            }
            framed(CHECKED, &body)
        }
    }
}

fn why(f: &mut Fields) -> Option<Why> {
    let why = WHY.get(usize::from(f.byte()?).checked_sub(1)?).copied()?;
    Some(match why {
        Why::OverLimit(_) => Why::OverLimit(u32::from_be_bytes([
            f.byte()?,
            f.byte()?,
            f.byte()?,
            f.byte()?,
        ])),
        why => why,
    })
}

fn flag(f: &mut Fields) -> Option<bool> {
    match f.byte()? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

pub fn read_reply(from: &mut impl Read) -> Result<Result<Found, Why>, Unread> {
    let body = read_message(from)?;
    decode(&body, |kind, f| match kind {
        STANDING => Some(Ok(Found {
            standing: Standing::from(f)?,
            session: state(f)?,
        })),
        REFUSED => why(f).map(Err),
        _ => None,
    })
}

pub fn read_checked(from: &mut impl Read) -> Result<Result<Checked, Why>, Unread> {
    let body = read_message(from)?;
    decode(&body, |kind, f| match kind {
        CHECKED => {
            let lost = flag(f)?;
            let sessions = u32::from_be_bytes([f.byte()?, f.byte()?, f.byte()?, f.byte()?]);
            let incomplete = u32::from_be_bytes([f.byte()?, f.byte()?, f.byte()?, f.byte()?]);
            let count = usize::from(f.byte()?);
            if count > LISTED_MAX || incomplete > sessions {
                return None;
            }
            let listed = (0..count)
                .map(|_| {
                    Some(Listed {
                        epoch: f.id()?,
                        helpers: flag(f)?,
                        state: state(f)?,
                    })
                })
                .collect::<Option<_>>()?;
            Some(Ok(Checked {
                lost,
                sessions,
                incomplete,
                listed,
            }))
        }
        REFUSED => why(f).map(Err),
        _ => None,
    })
}

/// The whole answer, its length included.
pub fn encode_answer(answer: Answer) -> Vec<u8> {
    let body = match answer {
        Answer::Kept => vec![KEPT],
        Answer::Conflicting => vec![CONFLICTING],
        Answer::Granted => vec![GRANTED],
        Answer::Refused(why) => {
            let same = |w: &Why| std::mem::discriminant(w) == std::mem::discriminant(&why);
            let at = WHY.iter().position(same);
            let mut body = vec![REFUSED, at.map_or(0, |at| at as u8 + 1)];
            if let Why::OverLimit(seconds) = why {
                body.extend(seconds.to_be_bytes());
            }
            body
        }
    };
    // At most six bytes.
    let mut message = vec![0, 0, 0, body.len() as u8];
    message.extend(body);
    message
}

pub fn read_answer(from: &mut impl Read) -> Result<Answer, Unread> {
    let body = read_message(from)?;
    decode(&body, |kind, f| match kind {
        KEPT => Some(Answer::Kept),
        CONFLICTING => Some(Answer::Conflicting),
        GRANTED => Some(Answer::Granted),
        REFUSED => why(f).map(Answer::Refused),
        _ => None,
    })
}

/// A connection to the collector, given up at its first error.
///
/// An answer does not say which message it is for. After an error it may still
/// be on its way, and would then be read as the answer to the next message
/// (SEC-AUD-005). So the stream is dropped, and the caller connects again.
pub struct Connection<S>(Option<S>);

impl<S: Read + Write> Connection<S> {
    /// The stream, unless the connection was given up.
    pub fn stream(&mut self) -> Option<&mut S> {
        self.0.as_mut()
    }

    /// Greets the collector, which has to speak the same version. Set the
    /// stream's time limits first.
    pub fn open(mut stream: S) -> Result<Self, Unread> {
        // A collector that refuses the sender greets and answers without
        // reading, so its greeting is read even if ours could not be written.
        let _ = write_greeting(&mut stream);
        read_greeting(&mut stream)?;
        Ok(Connection(Some(stream)))
    }

    /// Whether another message can be sent here.
    pub fn is_open(&self) -> bool {
        self.0.is_some()
    }

    /// Sends one message and reads the answer. An error means that nothing is
    /// known about the record, and the same message may be sent again, on a new
    /// connection.
    pub fn tell(&mut self, said: &Said) -> io::Result<Answer> {
        // Nothing has been sent, so this leaves the connection as it is.
        let bytes = encode(said)?;
        // Only a refusal can be true of a message that did not arrive whole: a
        // `Kept` then belongs to something else.
        let refusal = |answer: &Answer| matches!(answer, Answer::Refused(_));
        self.exchange(&bytes, |stream| read_answer(stream), refusal)
    }

    /// Asks for room for a launch of `user`'s, whose records the helper's
    /// session `session` will hold. The room is this connection's until that
    /// session starts, so keep it open until then. `Ok(Ok(()))` means there is.
    /// A refusal ends the connection, as for [`ask`](Self::ask).
    pub fn room(&mut self, user: u32, session: u128) -> io::Result<Result<(), Why>> {
        let reply = self.granted(encode_room(user, session))?;
        self.ended_by(&reply);
        Ok(reply)
    }

    /// Asks whether there is room for a launch, before the policy is asked. A
    /// yes promises nothing: [`room`](Self::room) decides. A refusal ends the
    /// connection, as for [`ask`](Self::ask).
    pub fn room_for_launch(&mut self) -> io::Result<Result<(), Why>> {
        let reply = self.granted(encode_room_question())?;
        self.ended_by(&reply);
        Ok(reply)
    }

    /// Says that the helper has written the ends that it can of the launches
    /// from before this start of the computer, so that their room can be
    /// given back. Say it only after that. A refusal ends the connection.
    pub fn recovered(&mut self) -> io::Result<Result<(), Why>> {
        let reply = self.granted(encode_recovered())?;
        self.ended_by(&reply);
        Ok(reply)
    }

    fn granted(&mut self, message: Vec<u8>) -> io::Result<Result<(), Why>> {
        let no = |answer: &Answer| matches!(answer, Answer::Refused(_));
        match self.exchange(&message, |stream| read_answer(stream), no)? {
            Answer::Granted => Ok(Ok(())),
            Answer::Refused(why) => Ok(Err(why)),
            other => {
                self.0 = None;
                Err(io::Error::other(format!(
                    "an answer to something else: {other:?}"
                )))
            }
        }
    }

    /// Asks how one of the sender's own requests ended. As [`tell`](Self::tell),
    /// an error leaves nothing known and the connection given up. So does a
    /// refusal, after which the collector reads nothing more here.
    pub fn ask(&mut self, request_id: u128) -> io::Result<Result<Found, Why>> {
        let question = encode_question(request_id);
        let reply = self.exchange(&question, |stream| read_reply(stream), Result::is_err)?;
        self.ended_by(&reply);
        Ok(reply)
    }

    /// Asks which of the sender's sessions are complete. A refusal ends the
    /// connection, as for [`ask`](Self::ask).
    pub fn check(&mut self) -> io::Result<Result<Checked, Why>> {
        let question = encode_check();
        let reply = self.exchange(&question, |stream| read_checked(stream), Result::is_err)?;
        self.ended_by(&reply);
        Ok(reply)
    }

    /// Asks for the command of one of the sender's own requests. The collector
    /// reads nothing more here after it, so the connection is given up.
    pub fn read(&mut self, request_id: u128) -> io::Result<Result<Content, Why>> {
        let question = encode_read(request_id);
        let reply = self.exchange(&question, |stream| read_shown(stream), Result::is_err)?;
        self.0 = None;
        Ok(reply)
    }

    fn ended_by<T>(&mut self, reply: &Result<T, Why>) {
        if reply.is_err() {
            self.0 = None;
        }
    }

    fn exchange<T>(
        &mut self,
        bytes: &[u8],
        read: impl FnOnce(&mut S) -> Result<T, Unread>,
        refusal: impl FnOnce(&T) -> bool,
    ) -> io::Result<T> {
        let gone = || io::Error::other("this connection was given up");
        let mut stream = self.0.take().ok_or_else(gone)?;
        // A collector that refuses the sender answers without reading, so the
        // answer is read even if the message could not be written.
        let sent = stream.write_all(bytes);
        match (read(&mut stream), sent) {
            (Ok(answer), Ok(())) => {
                self.0 = Some(stream);
                Ok(answer)
            }
            (Ok(answer), Err(e)) => match refusal(&answer) {
                true => Ok(answer),
                false => Err(e),
            },
            (Err(_), Err(e)) => Err(e),
            (Err(e), Ok(())) => Err(io::Error::other(format!("no answer: {e:?}"))),
        }
    }
}

impl Out {
    fn time(&mut self, t: Duration) {
        self.u64(t.as_secs());
        self.u32(t.subsec_nanos());
    }

    fn maybe(&mut self, id: Option<u128>) {
        self.0.push(u8::from(id.is_some()));
        if let Some(id) = id {
            self.id(id);
        }
    }

    fn launched(&mut self, l: &Launched) -> io::Result<()> {
        self.id(l.request_id);
        self.u32(l.caller);
        self.maybe(l.parent);
        for id in [l.workload, l.sandbox] {
            self.id(id);
        }
        self.text(l.gvisor.as_str())?;
        self.0.extend(l.policy_revision);
        self.length(l.rules.len())?;
        for rule in &l.rules {
            self.text(rule.as_str())?;
        }
        Ok(())
    }

    /// No reason has the code 0.
    pub(super) fn reason(&mut self, why: Option<Reason>) {
        self.0.push(why.map_or(0, Reason::code));
    }

    fn outcome(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::NotStarted(why) => {
                self.0.push(0);
                self.reason(why);
            }
            Outcome::Exited {
                started,
                ended,
                code,
            } => {
                self.0.push(1);
                self.time(started);
                self.time(ended);
                self.0.push(code);
            }
            Outcome::TimeLimit {
                started,
                ended,
                cancellation,
            } => {
                self.0.push(2);
                self.time(started);
                self.time(ended);
                self.maybe(cancellation);
            }
            Outcome::LauncherGone {
                started,
                ended,
                cancellation,
            } => {
                self.0.push(7);
                self.time(started);
                self.time(ended);
                self.maybe(cancellation);
            }
            Outcome::Unknown { started, ended } => {
                self.0.push(3);
                self.time(started);
                self.time(ended);
            }
            Outcome::Unresolved {
                started,
                cancellation,
            } => {
                self.0.push(4);
                self.time(started);
                self.maybe(cancellation);
            }
            Outcome::Signalled {
                started,
                ended,
                signal,
                core_dumped,
            } => {
                self.0.push(5);
                self.time(started);
                self.time(ended);
                self.0.push(signal);
                self.0.push(u8::from(core_dumped));
            }
            Outcome::AuditQuota { started, ended } => {
                self.0.push(6);
                self.time(started);
                self.time(ended);
            }
            Outcome::Stopped {
                started,
                ended,
                cancellation,
            } => {
                self.0.push(8);
                self.time(started);
                self.time(ended);
                self.maybe(cancellation);
            }
            Outcome::StoppedBeforeStart { cancellation } => {
                self.0.push(9);
                self.maybe(cancellation);
            }
        }
    }
}

impl Fields<'_> {
    fn time(&mut self) -> Option<Duration> {
        let (seconds, nanos) = (self.u64()?, self.u32()?);
        (nanos < 1_000_000_000).then(|| Duration::new(seconds, nanos))
    }

    fn maybe(&mut self) -> Option<Option<u128>> {
        match self.byte()? {
            0 => Some(None),
            1 => self.id().map(Some),
            _ => None,
        }
    }

    pub(super) fn reason(&mut self) -> Option<Option<Reason>> {
        match self.byte()? {
            0 => Some(None),
            code => Reason::from_code(code).map(Some),
        }
    }

    fn launched(&mut self) -> Option<Launched> {
        Some(Launched {
            request_id: self.id()?,
            caller: self.u32()?,
            parent: self.maybe()?,
            workload: self.id()?,
            sandbox: self.id()?,
            gvisor: self.label()?,
            policy_revision: self.array()?,
            rules: self.list(RULES_MAX, Fields::label)?,
        })
    }

    fn outcome(&mut self) -> Option<Outcome> {
        Some(match self.byte()? {
            0 => Outcome::NotStarted(self.reason()?),
            1 => Outcome::Exited {
                started: self.time()?,
                ended: self.time()?,
                code: self.byte()?,
            },
            2 => Outcome::TimeLimit {
                started: self.time()?,
                ended: self.time()?,
                cancellation: self.maybe()?,
            },
            8 => Outcome::Stopped {
                started: self.time()?,
                ended: self.time()?,
                cancellation: self.maybe()?,
            },
            9 => Outcome::StoppedBeforeStart {
                cancellation: self.maybe()?,
            },
            7 => Outcome::LauncherGone {
                started: self.time()?,
                ended: self.time()?,
                cancellation: self.maybe()?,
            },
            3 => Outcome::Unknown {
                started: self.time()?,
                ended: self.time()?,
            },
            4 => Outcome::Unresolved {
                started: self.time()?,
                cancellation: self.maybe()?,
            },
            5 => Outcome::Signalled {
                started: self.time()?,
                ended: self.time()?,
                signal: self.byte()?,
                core_dumped: match self.byte()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
            },
            6 => Outcome::AuditQuota {
                started: self.time()?,
                ended: self.time()?,
            },
            _ => return None,
        })
    }
}

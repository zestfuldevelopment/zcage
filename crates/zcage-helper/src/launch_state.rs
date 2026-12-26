//! What one launch has done so far, from the entries of its file, and what is still
//! to do if its helper has died (SEC-FS-002, SEC-AUD-005).
//!
//! Nothing here touches the machine. `docs/design/zb-m1-helper.md` has the table of
//! what happens when a part dies, and `tests/launch_state.rs` compares.
//!
//! Each entry is written **before** the step that it announces. So the entries say
//! what may have happened, and never less.

use std::time::Duration;
use zcage_protocol::message::own::{Fate, Stage};
use zcage_protocol::message::{Ending, Label, Left, audit};

/// Which launch this is, and what it takes on the machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The kernel's word for who asked.
    pub user: u32,
    pub request_id: u128,
    /// What the caller calls its session.
    pub session: Label,
    /// Which IDs it is about to take. It may not have got them.
    pub slot: u16,
    pub group: UnitGroup,
}

/// The control group of the launch's unit. The unit's name comes again after a
/// restart, so only all three together say that it is the same group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitGroup {
    pub unit: String,
    pub boot_id: u128,
    pub inode: u64,
}

/// What a message to the collector says, as far as the order of messages goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    SessionStarted,
    Intent,
    WorkloadStarted,
    /// The task is about to be ended for this reason, and so for the next two. Each
    /// is said once at most, so that the file always has room for the last word.
    TimeLimit,
    LauncherGone,
    Stop,
    /// The host cannot say whether the workload is gone. The true outcome may follow.
    Unresolved,
    /// The last word on the intent.
    Outcome,
    SessionClosed,
}

impl Kind {
    fn is_cancellation(self) -> bool {
        matches!(self, Kind::TimeLimit | Kind::LauncherGone | Kind::Stop)
    }
}

/// A message to the collector, exactly as it is sent, now and each time again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    pub sequence: u64,
    pub event_id: u128,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Opened(Opened),
    /// The workload is about to be started.
    Starting(Duration),
    /// This is about to be sent.
    Message(Message),
    /// The collector has the message with this sequence number.
    Delivered(u64),
    /// The collector will never take this intent and has written nothing of it. An
    /// answer after which it may have it is not this.
    Refused(u64),
    /// Nothing of the launch is left on this machine. Its messages may be.
    Settled,
}

/// Why an entry cannot stand where it does.
pub type Misplaced = &'static str;

/// Everything that the entries say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub opened: Opened,
    starting: Option<Duration>,
    /// Without what was refused. The first one has the number 1.
    messages: Vec<Message>,
    /// How many of them the collector has. It gets them in their order.
    delivered: usize,
    refused: bool,
    settled: bool,
}

/// What is left to do, in this order. Empty for a launch that is over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToDo<'a> {
    /// End everything in this group, if it is still the same one.
    pub end: Option<&'a UnitGroup>,
    /// Then write what became of the launch.
    pub outcome: Option<Missing>,
    /// Give this slot back if it names this launch, and note that all is settled.
    /// **Only if the group is empty or no longer exists.**
    pub slot: Option<u16>,
    /// Write the end of the session. Never while an outcome is missing: after
    /// `unresolved` the session stays open for it.
    pub close: bool,
    /// Written, and not known to have arrived. In this order, before anything newer.
    pub send: Vec<&'a Message>,
    /// The file is needed no more, but its name is.
    pub cut_down: bool,
}

/// What a user is told about their launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stand {
    /// Not over, and when its workload was started.
    There(Stage, Option<Duration>),
    /// Nothing of it is left but perhaps records that were not delivered.
    Over(Fate, Left),
}

/// An intent whose last word is not written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// The workload never ran.
    NotStarted,
    /// It may have run.
    Ran {
        started: Duration,
        /// The first message that says why it was to be ended. Later ones changed
        /// nothing.
        cancellation: Option<u128>,
        /// A record says already that nobody knows.
        unresolved: bool,
    },
}

/// What to write about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    NotStarted,
    /// It is gone, and nobody saw how it ended.
    Unknown {
        started: Duration,
    },
    Unresolved {
        started: Duration,
        cancellation: Option<u128>,
    },
}

impl Missing {
    /// `gone`: the group is empty or no longer exists. `None`: nothing new to say.
    pub fn word(self, gone: bool) -> Option<Word> {
        match self {
            Missing::NotStarted => Some(Word::NotStarted),
            Missing::Ran { started, .. } if gone => Some(Word::Unknown { started }),
            Missing::Ran {
                unresolved: true, ..
            } => None,
            Missing::Ran {
                started,
                cancellation,
                ..
            } => Some(Word::Unresolved {
                started,
                cancellation,
            }),
        }
    }
}

impl State {
    pub fn new(opened: Opened) -> State {
        State {
            opened,
            starting: None,
            messages: Vec::new(),
            delivered: 0,
            refused: false,
            settled: false,
        }
    }

    /// The number of the next message.
    pub fn next_sequence(&self) -> u64 {
        self.messages.len() as u64 + 1
    }

    fn has(&self, kind: Kind) -> bool {
        self.messages.iter().any(|m| m.kind == kind)
    }

    /// Whether an intent waits for its last word.
    fn is_open(&self) -> bool {
        self.has(Kind::Intent) && !self.has(Kind::Outcome)
    }

    /// The first message of this kind, as the collector reads it.
    pub fn said(&self, kind: Kind) -> Option<audit::Said> {
        let message = self.messages.iter().find(|m| m.kind == kind)?;
        audit::read(&mut &message.bytes[..]).ok()
    }

    /// How far the launch is. **It is over only when it was found to be gone,** and not
    /// when its helper has died.
    pub fn stand(&self) -> Stand {
        if self.settled {
            let kept = self.has(Kind::SessionClosed) || self.messages.is_empty();
            let left = if kept && self.delivered == self.messages.len() {
                Left::NOTHING
            } else {
                Left::RECORDS
            };
            return Stand::Over(self.fate(), left);
        }
        let cancelled = self.messages.iter().any(|m| m.kind.is_cancellation());
        let stopped = self.has(Kind::Outcome) || self.has(Kind::SessionClosed);
        let stage = if stopped || self.refused {
            Stage::Ending
        } else if self.has(Kind::Unresolved) {
            Stage::Unresolved
        } else if cancelled {
            Stage::Ending
        } else if self.starting.is_some() {
            Stage::Running
        } else {
            Stage::Preparing
        };
        Stand::There(stage, self.starting)
    }

    /// From the outcome as the collector gets it. If it cannot be read here, how the
    /// workload ended is unknown.
    pub(crate) fn fate(&self) -> Fate {
        if self.starting.is_none() {
            return Fate::NotStarted;
        }
        let said = self.said(Kind::Outcome).map(|said| said.event);
        let Some(audit::Event::Outcome { outcome, .. }) = said else {
            return Fate::Ran(Ending::Unknown);
        };
        match outcome {
            audit::Outcome::NotStarted(_) | audit::Outcome::StoppedBeforeStart { .. } => {
                Fate::NotStarted
            }
            audit::Outcome::Stopped { .. } => Fate::Ran(Ending::Stopped),
            audit::Outcome::Exited { code, .. } => Fate::Ran(Ending::Exited(code)),
            audit::Outcome::Signalled { signal, .. } => Fate::Ran(Ending::Signalled(signal)),
            audit::Outcome::TimeLimit { .. } => Fate::Ran(Ending::TimeLimit),
            audit::Outcome::LauncherGone { .. } => Fate::Ran(Ending::LauncherGone),
            audit::Outcome::AuditQuota { .. } => Fate::Ran(Ending::AuditQuota),
            audit::Outcome::Unknown { .. } | audit::Outcome::Unresolved { .. } => {
                Fate::Ran(Ending::Unknown)
            }
        }
    }

    /// Takes the next entry. After an error nothing has changed.
    pub fn add(&mut self, entry: &Entry) -> Result<(), Misplaced> {
        let check = |fits: bool, why: Misplaced| if fits { Ok(()) } else { Err(why) };
        match entry {
            Entry::Opened(_) => return Err("opened twice"),
            Entry::Starting(at) => {
                check(self.starting.is_none(), "started twice")?;
                check(self.is_open(), "a start without an open intent")?;
                let sent = &self.messages[..self.delivered];
                let kept = sent.iter().any(|m| m.kind == Kind::Intent);
                check(kept, "a start before the intent was kept")?;
                self.starting = Some(*at);
            }
            Entry::Message(message) => {
                check(message.sequence == self.next_sequence(), "a gap")?;
                let id = message.event_id;
                let twice = self.messages.iter().any(|m| m.event_id == id);
                check(!twice, "an event ID twice")?;
                check(self.fits(message.kind), "a message out of its order")?;
                self.messages.push(message.clone());
            }
            Entry::Delivered(sequence) => {
                check(self.is_next(*sequence), "delivered out of order")?;
                self.delivered += 1;
            }
            Entry::Refused(sequence) => {
                check(self.is_next(*sequence), "refused out of order")?;
                match self.messages[self.delivered].kind {
                    // Whatever was written after it is about it, and was never
                    // sent. So the numbers are free again, and there is no gap.
                    Kind::Intent => {
                        self.messages.truncate(self.delivered);
                        self.refused = true;
                    }
                    // Over the audit quota of one launch. What follows was never
                    // sent, so each takes the number before its own. That follows
                    // from the file alone, and there is no gap.
                    Kind::WorkloadStarted => {
                        let after = &self.messages[self.delivered + 1..];
                        let after = after.iter().map(one_before).collect::<Option<Vec<_>>>();
                        let after = after.ok_or("a message cannot be read")?;
                        self.messages.truncate(self.delivered);
                        self.messages.extend(after);
                    }
                    _ => return Err("this message cannot be refused for good"),
                }
            }
            Entry::Settled => {
                check(!self.settled, "settled twice")?;
                check(!self.is_open(), "settled without an outcome")?;
                self.settled = true;
            }
        }
        Ok(())
    }

    fn is_next(&self, sequence: u64) -> bool {
        let next = self.messages.get(self.delivered);
        next.is_some_and(|m| m.sequence == sequence)
    }

    /// Whether a message of this kind can be the next one.
    fn fits(&self, kind: Kind) -> bool {
        if self.messages.is_empty() {
            return kind == Kind::SessionStarted && !self.settled;
        }
        if self.has(Kind::SessionClosed) {
            return false;
        }
        let running = self.is_open() && self.starting.is_some();
        match kind {
            Kind::SessionStarted => false,
            Kind::Intent => !self.has(Kind::Intent) && !self.refused && !self.settled,
            Kind::WorkloadStarted => {
                running && !self.has(Kind::WorkloadStarted) && !self.has(Kind::Unresolved)
            }
            // A stop can also come before the start.
            Kind::TimeLimit | Kind::LauncherGone | Kind::Stop => {
                self.is_open() && !self.has(Kind::Unresolved) && !self.has(kind)
            }
            Kind::Unresolved => running && !self.has(Kind::Unresolved),
            Kind::Outcome => self.is_open(),
            Kind::SessionClosed => !self.is_open(),
        }
    }

    /// What `settle` has to do, whoever died and whenever.
    pub fn to_do(&self) -> ToDo<'_> {
        let cancelled = |m: &&Message| m.kind.is_cancellation();
        let missing = match self.starting {
            None => Missing::NotStarted,
            Some(started) => Missing::Ran {
                started,
                cancellation: self.messages.iter().find(cancelled).map(|m| m.event_id),
                unresolved: self.has(Kind::Unresolved),
            },
        };
        let in_session = !self.messages.is_empty() && !self.has(Kind::SessionClosed);
        let close = in_session && !self.is_open();
        let send: Vec<_> = self.messages[self.delivered..].iter().collect();
        ToDo {
            end: (!self.settled).then_some(&self.opened.group),
            outcome: self.is_open().then_some(missing),
            slot: (!self.settled).then_some(self.opened.slot),
            close,
            cut_down: self.settled && !in_session && send.is_empty(),
            send,
        }
    }
}

/// The same message under the number before its own. Only for one that was never
/// sent.
fn one_before(message: &Message) -> Option<Message> {
    let mut said = audit::read(&mut &message.bytes[..]).ok()?;
    said.sequence = said.sequence.checked_sub(1)?;
    Some(Message {
        kind: message.kind,
        sequence: said.sequence,
        event_id: message.event_id,
        bytes: audit::encode(&said).ok()?,
    })
}

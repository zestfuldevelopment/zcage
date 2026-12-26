//! Gets the messages of one launch to the audit collector (SEC-AUD-002,
//! SEC-AUD-005).
//!
//! **A message is in the launch's file before it is sent,** and goes out again as
//! it is until the collector has it. So sending it again makes no second record,
//! whoever sends it: the helper of the launch, or whoever settles it.
//!
//! Each message has a connection of its own, and one deadline covers all that a
//! call waits for. Nothing is taken as kept but the collector's `Kept` on the
//! connection that the message went out on.
//!
//! **The start of a session goes out on the connection that holds the launch's
//! room** ([`Room`], SEC-RES-004), so that the launch's user pays for it.

use crate::audit::fresh_id;
use crate::launch_file::{Disk, LaunchFile};
use crate::launch_state::{Entry, Kind, Message};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, socket_with};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};
use zcage_protocol::message::Reason;
use zcage_protocol::message::audit::{Answer, Connection, Event, Outcome, Said, Why, encode, read};
use zcage_protocol::time::{Until, left};

/// Why a launch cannot count on its records.
#[derive(Debug)]
pub enum NotSaid {
    /// The launch's file could not be written, or does not take this. Nothing
    /// was sent that is not in it.
    File(io::Error),
    /// Refused for good, and nothing of it was written: the intent, which the
    /// file then says, or the room for the launch.
    Refused(Why),
    /// The workload's start was refused over the audit quota of one launch. The
    /// file gives it up, and what follows takes its number.
    OverQuota,
    /// The store holds another record of ours under this message's ID. It holds
    /// this one too, so it is not sent again.
    Disputed,
    /// In the file, and not known to have arrived. It is sent again, first, with
    /// whatever is sent next.
    NotYet(io::Error),
}

impl NotSaid {
    /// What the launcher is told.
    pub fn reason(&self) -> Reason {
        match self {
            NotSaid::Refused(why) => reason(*why),
            _ => Reason::AuditUnavailable,
        }
    }
}

/// Why no room was given for a launch.
#[derive(Debug)]
pub enum NoRoom {
    /// The collector says no, and has set nothing aside.
    Refused(Why),
    /// It is not known whether it did. Its room ends with the connection.
    NotThere(io::Error),
}

impl NoRoom {
    /// What the launcher is told.
    pub fn reason(&self) -> Reason {
        match self {
            NoRoom::Refused(why) => reason(*why),
            NoRoom::NotThere(_) => Reason::AuditUnavailable,
        }
    }
}

impl From<NoRoom> for NotSaid {
    fn from(why: NoRoom) -> NotSaid {
        match why {
            NoRoom::Refused(why) => NotSaid::Refused(why),
            NoRoom::NotThere(e) => NotSaid::NotYet(e),
        }
    }
}

fn reason(why: Why) -> Reason {
    match why {
        Why::OverLimit(_) => Reason::OverLimit,
        Why::StorePartFull => Reason::StorePartFull,
        Why::Busy => Reason::Busy,
        _ => Reason::AuditUnavailable,
    }
}

/// A socket with the deadline of what is being waited for.
struct Timed {
    stream: UnixStream,
    deadline: Instant,
}

impl Read for Timed {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        Until::new(&self.stream, self.deadline).read(into)
    }
}

impl Write for Timed {
    fn write(&mut self, part: &[u8]) -> io::Result<usize> {
        Until::new(&self.stream, self.deadline).write(part)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The room of one launch (SEC-RES-004). The collector gives it back when this is
/// dropped, unless it has the start of the launch's session by then.
pub struct Room {
    connection: Connection<Timed>,
    /// The session that it is for.
    epoch: u128,
}

impl Room {
    pub fn epoch(&self) -> u128 {
        self.epoch
    }

    /// Sends the start of the session on this connection, if it is what waits
    /// first in `file`.
    pub fn start<D: Disk>(
        &mut self,
        file: &mut LaunchFile<D>,
        within: Duration,
    ) -> Result<(), NotSaid> {
        let first = file.state().to_do().send.first().map(|m| (*m).clone());
        let Some(message) = first.filter(|m| m.kind == Kind::SessionStarted) else {
            return Ok(());
        };
        let said = said_in(&message)?;
        if let Some(stream) = self.connection.stream() {
            stream.deadline = Instant::now() + within;
        }
        let answer = self.connection.tell(&said).map_err(NotSaid::NotYet)?;
        took(file, &message, answer)
    }
}

/// The collector's socket for the helper.
#[derive(Clone, Copy, Debug)]
pub struct Collector<'a> {
    pub socket: &'a Path,
    /// The longest that one call waits for the collector. The helper's is
    /// [`RECORD`](zcage_protocol::time::RECORD).
    pub within: Duration,
}

impl Collector<'_> {
    /// [`write`]s the message and sends what the collector does not have yet.
    /// `Ok` means that the collector has all of it, this one included.
    pub fn say<D: Disk>(
        &self,
        file: &mut LaunchFile<D>,
        event_id: u128,
        epoch: u128,
        at: Duration,
        event: Event,
    ) -> Result<(), NotSaid> {
        write(file, event_id, epoch, at, event)?;
        self.send(file)
    }

    /// Sends, in their order, what the file holds and the collector does not
    /// have yet. It stops at the first that does not arrive.
    ///
    /// A start of the session that has not arrived is sent with room for its
    /// launch, so that the launch's user pays for it. **If no room is given, it
    /// is sent all the same:** it may have arrived, and then its end has to
    /// follow.
    pub fn send<D: Disk>(&self, file: &mut LaunchFile<D>) -> Result<(), NotSaid> {
        let deadline = Instant::now() + self.within;
        let first = file.state().to_do().send.first().map(|m| (*m).clone());
        if let Some(first) = first.filter(|m| m.kind == Kind::SessionStarted) {
            let user = file.state().opened.user;
            match self.room_for(user, said_in(&first)?.epoch, deadline) {
                Ok(mut room) => {
                    let within = left(deadline).unwrap_or_default();
                    room.start(file, within)?;
                }
                Err(NoRoom::Refused(_)) => {}
                Err(NoRoom::NotThere(e)) => return Err(NotSaid::NotYet(e)),
            }
        }
        while let Some(message) = file.state().to_do().send.first().map(|m| (*m).clone()) {
            let answer = self.tell(&message, deadline)?;
            took(file, &message, answer)?;
        }
        Ok(())
    }

    /// Asks for the room of a new launch of `user`'s, before anything is made of
    /// it (SEC-RES-004).
    pub fn room(&self, user: u32) -> Result<Room, NoRoom> {
        let epoch = fresh_id().map_err(NoRoom::NotThere)?;
        self.room_for(user, epoch, Instant::now() + self.within)
    }

    /// The same for a session that has its ID.
    pub fn room_for(&self, user: u32, epoch: u128, deadline: Instant) -> Result<Room, NoRoom> {
        let mut connection = self.open(deadline).map_err(NoRoom::NotThere)?;
        match connection.room(user, epoch).map_err(NoRoom::NotThere)? {
            Ok(()) => Ok(Room { connection, epoch }),
            Err(why) => Err(NoRoom::Refused(why)),
        }
    }

    /// Says that every end which could be written after a start of the computer
    /// is written, so that the rooms of launches from before it are free.
    pub fn recovered(&self) -> Result<(), NotSaid> {
        let deadline = Instant::now() + self.within;
        let mut connection = self.open(deadline).map_err(NotSaid::NotYet)?;
        let said = connection.recovered().map_err(NotSaid::NotYet)?;
        said.map_err(NotSaid::Refused)
    }

    /// Whether the collector takes a connection now and greets. It is told nothing, so
    /// it records nothing.
    pub fn is_there(&self) -> bool {
        let deadline = Instant::now() + self.within;
        connect(self.socket, deadline)
            .is_ok_and(|stream| Connection::open(Until::new(&stream, deadline)).is_ok())
    }

    /// One message on one connection.
    fn tell(&self, message: &Message, deadline: Instant) -> Result<Answer, NotSaid> {
        let said = said_in(message)?;
        let mut connection = self.open(deadline).map_err(NotSaid::NotYet)?;
        connection.tell(&said).map_err(NotSaid::NotYet)
    }

    fn open(&self, deadline: Instant) -> io::Result<Connection<Timed>> {
        let stream = connect(self.socket, deadline)?;
        let opened = Connection::open(Timed { stream, deadline });
        opened.map_err(|why| io::Error::other(format!("no greeting: {why:?}")))
    }
}

fn said_in(message: &Message) -> Result<Said, NotSaid> {
    match read(&mut &message.bytes[..]) {
        Ok(said) => Ok(said),
        _ => {
            let damaged = io::Error::other("the launch's file holds no message here");
            Err(NotSaid::File(damaged))
        }
    }
}

/// Puts into the file what the answer to `message` says.
fn took<D: Disk>(
    file: &mut LaunchFile<D>,
    message: &Message,
    answer: Answer,
) -> Result<(), NotSaid> {
    let delivered = Entry::Delivered(message.sequence);
    let refused = Entry::Refused(message.sequence);
    match answer {
        Answer::Kept => add(file, &delivered),
        Answer::Conflicting => {
            add(file, &delivered)?;
            Err(NotSaid::Disputed)
        }
        // Each says that nothing of the intent was written.
        Answer::Refused(
            why @ (Why::NotDecided
            | Why::EvidenceUnavailable
            | Why::OverLimit(_)
            | Why::StorePartFull
            | Why::AuditQuota),
        ) if message.kind == Kind::Intent => {
            add(file, &refused)?;
            Err(NotSaid::Refused(why))
        }
        // It would be refused each time, and the end behind it would wait.
        Answer::Refused(Why::AuditQuota) if message.kind == Kind::WorkloadStarted => {
            add(file, &refused)?;
            Err(NotSaid::OverQuota)
        }
        Answer::Refused(why) => {
            let why = io::Error::other(format!("the collector refused: {why:?}"));
            Err(NotSaid::NotYet(why))
        }
        // Of a message that asks for room, and this is none.
        Answer::Granted => {
            let why = io::Error::other("the collector answered something else");
            Err(NotSaid::NotYet(why))
        }
    }
}

/// Puts a message of the launch into its file, under the next number, and sends
/// nothing. It goes out with whatever is sent next.
pub fn write<D: Disk>(
    file: &mut LaunchFile<D>,
    event_id: u128,
    epoch: u128,
    at: Duration,
    event: Event,
) -> Result<(), NotSaid> {
    let unfit = |what| NotSaid::File(io::Error::other(what));
    let kind = kind(&event).ok_or_else(|| unfit("the helper does not send this"))?;
    let sequence = file.state().next_sequence();
    let said = Said {
        event_id,
        epoch,
        sequence,
        at,
        event,
    };
    let bytes = encode(&said).map_err(NotSaid::File)?;
    let message = Message {
        kind,
        sequence,
        event_id,
        bytes,
    };
    add(file, &Entry::Message(message))
}

fn add<D: Disk>(file: &mut LaunchFile<D>, entry: &Entry) -> Result<(), NotSaid> {
    file.add(entry).map_err(NotSaid::File)
}

/// Where a message stands in the order of a launch. `None` for those of the
/// launcher.
fn kind(event: &Event) -> Option<Kind> {
    Some(match event {
        Event::SessionStarted => Kind::SessionStarted,
        Event::SessionClosed => Kind::SessionClosed,
        Event::Intent { .. } => Kind::Intent,
        Event::WorkloadStarted { .. } => Kind::WorkloadStarted,
        Event::TimeLimit { .. } => Kind::TimeLimit,
        Event::LauncherGone { .. } => Kind::LauncherGone,
        Event::Stop { .. } => Kind::Stop,
        Event::Outcome {
            outcome: Outcome::Unresolved { .. },
            ..
        } => Kind::Unresolved,
        Event::Outcome { .. } => Kind::Outcome,
        Event::Decision(_) | Event::Refusal(_) => return None,
    })
}

/// Connects, and gives up at the deadline. A listener that accepts nobody would
/// otherwise hold the caller once its queue is full. On Linux the time limit for
/// sending covers this.
fn connect(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let left = left(deadline).ok_or(io::ErrorKind::TimedOut)?;
    set_socket_timeout(&socket, Timeout::Send, Some(left))?;
    rustix::net::connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(socket.into())
}

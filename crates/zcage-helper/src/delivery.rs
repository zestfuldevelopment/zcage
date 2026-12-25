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

use crate::launch_file::{Disk, LaunchFile};
use crate::launch_state::{Entry, Kind, Message};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, socket_with};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};
use zcage_protocol::message::audit::{Answer, Connection, Event, Outcome, Said, Why, encode, read};
use zcage_protocol::time::{Until, left};

/// Why a launch cannot count on its records.
#[derive(Debug)]
pub enum NotSaid {
    /// The launch's file could not be written, or does not take this. Nothing
    /// was sent that is not in it.
    File(io::Error),
    /// The collector will never take the intent, and has written nothing of it.
    /// The file says so.
    Refused,
    /// The store holds another record of ours under this message's ID. It holds
    /// this one too, so it is not sent again.
    Disputed,
    /// In the file, and not known to have arrived. It is sent again, first, with
    /// whatever is sent next.
    NotYet(io::Error),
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
    pub fn send<D: Disk>(&self, file: &mut LaunchFile<D>) -> Result<(), NotSaid> {
        let deadline = Instant::now() + self.within;
        while let Some(message) = file.state().to_do().send.first().map(|m| (*m).clone()) {
            let answer = self.tell(&message.bytes, deadline)?;
            let delivered = Entry::Delivered(message.sequence);
            match answer {
                Answer::Kept => add(file, &delivered)?,
                Answer::Conflicting => {
                    add(file, &delivered)?;
                    return Err(NotSaid::Disputed);
                }
                // Each says that nothing of the intent was written.
                Answer::Refused(
                    Why::NotDecided
                    | Why::EvidenceUnavailable
                    | Why::OverLimit(_)
                    | Why::StorePartFull,
                ) if message.kind == Kind::Intent => {
                    add(file, &Entry::Refused(message.sequence))?;
                    return Err(NotSaid::Refused);
                }
                Answer::Refused(why) => {
                    let why = io::Error::other(format!("the collector refused: {why:?}"));
                    return Err(NotSaid::NotYet(why));
                }
                // Of a message that asks for room, and none of these does.
                Answer::Granted => {
                    let why = io::Error::other("the collector answered something else");
                    return Err(NotSaid::NotYet(why));
                }
            }
        }
        Ok(())
    }

    /// Whether the collector takes a connection now and greets. It is told nothing, so
    /// it records nothing.
    pub fn is_there(&self) -> bool {
        let deadline = Instant::now() + self.within;
        connect(self.socket, deadline)
            .is_ok_and(|stream| Connection::open(Until::new(&stream, deadline)).is_ok())
    }

    /// One message on one connection.
    fn tell(&self, bytes: &[u8], deadline: Instant) -> Result<Answer, NotSaid> {
        let said = match read(&mut &bytes[..]) {
            Ok(said) => said,
            _ => {
                let damaged = io::Error::other("the launch's file holds no message here");
                return Err(NotSaid::File(damaged));
            }
        };
        let stream = connect(self.socket, deadline).map_err(NotSaid::NotYet)?;
        let mut connection = Connection::open(Until::new(&stream, deadline))
            .map_err(|why| NotSaid::NotYet(io::Error::other(format!("no greeting: {why:?}"))))?;
        connection.tell(&said).map_err(NotSaid::NotYet)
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

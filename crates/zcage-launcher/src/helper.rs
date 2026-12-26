//! One launch through the helper, seen from the caller's side (SEC-ISO-005,
//! SEC-PLAT-006), the caller's questions about their launches (SEC-PLAT-007) and their
//! stop of one (SEC-RES-002).
//!
//! **It never waits for the helper for ever.** Each wait has a deadline from
//! `zcage_protocol::time`, which leaves the helper room for all of its own. What
//! stays without one is the caller's: a slow input folder, and whoever takes the
//! output.

use crate::inputs::{self, Source, Unsent, Why};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};
use std::fs::File;
use std::io::{self, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};
use zcage_authorize::Others;
use zcage_protocol::message::needs::Found;
use zcage_protocol::message::own::{Answer, Question, read_answer, write_question};
use zcage_protocol::message::{
    Ask, Ending, Label, Launch, Left, REPLY_MAX, Reason, Reply, Unread, decode_reply_message,
    read_greeting, write_ask, write_greeting,
};
use zcage_protocol::stream::{Caps, Sender};
use zcage_protocol::time::{AFTER_TASK, OUTPUT, TO_GREETING, TO_INPUT, TO_READY, Until, left};

/// How deep an input may be, with the folder that is named after it.
const DEPTH: u32 = 64;
/// The most that a pipe holds, unless root allowed more.
const PIPE_MOST: usize = 1 << 20;
/// How soon the end of a wait for output is noticed.
const TICK: Duration = Duration::from_millis(100);

/// How a launch went.
#[derive(Debug)]
pub enum End {
    /// It was started, and this is how it ended.
    Ended(Ending),
    /// The helper refused. Nothing ran.
    Refused(Reason),
    /// The machine lacks something that a launch needs. Nothing ran and nothing was
    /// asked for.
    NotReady(Found),
    /// The caller's input could not be sent. Nothing ran.
    InputNotSent(Unsent),
    /// The helper went away, said something unexpected or did not answer in time. If `started`, the task
    /// may have run, and nobody can say how it ended. Never a success.
    Lost { started: bool },
}

/// Where the workload's output goes. It is untrusted bytes.
pub struct Output<O, E> {
    pub stdout: O,
    pub stderr: E,
}

/// How a launch went, and what is known about its clean-up.
#[derive(Debug)]
pub struct Told {
    pub end: End,
    /// What the helper said is left on the machine. `None` if it said nothing about
    /// that, and then something may be.
    pub left: Option<Left>,
    /// Whether all of the workload's output was read and taken. If not, some is missing.
    pub output_whole: bool,
}

impl From<End> for Told {
    fn from(end: End) -> Told {
        Told {
            end,
            left: None,
            output_whole: true,
        }
    }
}

const NOT_STARTED: End = End::Lost { started: false };

/// How long the launcher waits for each thing. See `zcage_protocol::time`.
#[derive(Clone, Copy, Debug)]
pub struct Waits {
    pub greeting: Duration,
    pub input: Duration,
    pub ready: Duration,
    /// After the task's own time.
    pub after_task: Duration,
    pub output: Duration,
}

/// The only ones that leave a real helper enough time.
pub const WAITS: Waits = Waits {
    greeting: TO_GREETING,
    input: TO_INPUT,
    ready: TO_READY,
    after_task: AFTER_TASK,
    output: OUTPUT,
};

/// Runs `order` over `folders`: for each of its inputs, in its order, the open folder and
/// the resources that must not lie in it. `going_ahead` is called when every
/// limit is in force and before the workload starts. If it fails, nothing starts.
pub fn launch(
    helper: UnixStream,
    waits: Waits,
    order: Launch,
    folders: &[(BorrowedFd, &Others)],
    output: Output<impl Write + Send, impl Write + Send>,
    going_ahead: impl FnOnce() -> io::Result<()>,
) -> Told {
    if folders.len() != order.granted.len() {
        return NOT_STARTED.into();
    }
    let names: Vec<Label> = order.granted.iter().map(|g| g.input.clone()).collect();
    let sources = names.iter().zip(folders);
    let sources = sources.map(|(name, &(folder, others))| Source {
        name,
        folder,
        others,
    });
    let sources: Vec<Source> = sources.collect();
    let mut left = Caps {
        entries: order.limits.input_entries.into(),
        depth: DEPTH,
        bytes: order.limits.input_bytes,
    };
    let wall = Duration::from_millis(order.limits.wall_ms.into());
    if let Err(end) = greet(&helper, Instant::now() + waits.greeting) {
        return end.into();
    }
    let deadline = Instant::now() + waits.input;
    let order = Ask::Launch(Box::new(order));
    if write_ask(&mut Until::new(&helper, deadline), &order).is_err() {
        return NOT_STARTED.into();
    }

    let to_writer = match receive(&helper, deadline) {
        Ok((Reply::SendInput, handles)) => match <[OwnedFd; 1]>::try_from(handles) {
            Ok([only]) => only,
            Err(_) => return NOT_STARTED.into(),
        },
        Ok((Reply::Refused(reason, left), _)) => return refused(End::Refused(reason), left),
        // Only here: later the helper has made something.
        Ok((Reply::NotReady(found), _)) => return refused(End::NotReady(found), Left::NOTHING),
        _ => return NOT_STARTED.into(),
    };
    let deadline = Instant::now() + waits.ready;
    let Ok(to_writer) = Pipe::new(to_writer, deadline) else {
        return NOT_STARTED.into();
    };
    let mut to = Sender::new(to_writer);
    let sent = inputs::send(&sources, &mut left, &mut to);
    // Either the end of the stream, or its loss. Both close it.
    let unsent = match sent {
        Ok(()) => {
            let _ = to.end();
            None
        }
        Err(unsent) => {
            drop(to);
            Some(unsent)
        }
    };

    let (stdout, stderr) = match receive(&helper, deadline) {
        Ok((Reply::Ready, handles)) if unsent.is_none() => {
            match <[OwnedFd; 2]>::try_from(handles) {
                Ok([out, err]) => (File::from(out), File::from(err)),
                Err(_) => return NOT_STARTED.into(),
            }
        }
        // The launcher's own reason says more than "the input was refused". But if
        // the writer stopped, only the helper knows why.
        Ok((Reply::Refused(reason, left), _)) => {
            let end = match unsent {
                Some(unsent) if !matches!(unsent.why, Why::NotTaken(_)) => {
                    End::InputNotSent(unsent)
                }
                _ => End::Refused(reason),
            };
            return refused(end, left);
        }
        _ => return NOT_STARTED.into(),
    };
    if going_ahead().is_err() {
        // Closing the socket tells the helper to start nothing.
        return NOT_STARTED.into();
    }
    let deadline = Instant::now() + wall + waits.after_task;
    if write_ask(&mut Until::new(&helper, deadline), &Ask::Go).is_err() {
        return NOT_STARTED.into();
    }

    let answered = OnceLock::new();
    let (reply, output_whole) = thread::scope(|scope| {
        let answered = &answered;
        let out = scope.spawn(move || pass_on(stdout, output.stdout, answered, waits.output));
        let err = scope.spawn(move || pass_on(stderr, output.stderr, answered, waits.output));
        let reply = receive(&helper, deadline);
        // The sandbox is gone, or nobody can say so. Something else may hold the
        // other ends of the output, and nothing waits for that.
        let _ = answered.set(Instant::now());
        // A thread that panicked did not read to the end.
        let whole = [out, err].map(|thread| thread.join().unwrap_or(false));
        (reply, whole == [true, true])
    });
    let (end, left) = match reply {
        Ok((Reply::Ended(ending, left), _)) => (End::Ended(ending), Some(left)),
        Ok((Reply::Refused(reason, left), _)) => (End::Refused(reason), Some(left)),
        _ => (End::Lost { started: true }, None),
    };
    Told {
        end,
        left,
        output_whole,
    }
}

fn refused(end: End, left: Left) -> Told {
    Told {
        left: Some(left),
        ..end.into()
    }
}

/// What to say about a launch when the answer is [`Answer::NotAnswered`]. **Nobody may
/// take it for over.**
pub const NOT_ANSWERED: &str = "zcage can't read what it keeps about this launch, so it \
    can't say how it stands. The launch may still be running. A launch that is still \
    running ends at its own time limit. An administrator can look in the helper's log \
    for the reason.";

/// Why there is no answer about one's launches. **It says nothing about them:** each
/// may still be running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Silent {
    /// The helper speaks another version.
    OtherVersion,
    /// It could not be reached, went away, took too long or said something else.
    NoAnswer,
}

/// The caller's own launches that are not over: [`Answer::Listed`], or
/// [`Answer::NotAnswered`]. It waits for `within` at most, and
/// [`TO_ANSWER`](zcage_protocol::time::TO_ANSWER) leaves a real helper enough time.
pub fn list(helper: UnixStream, within: Duration) -> Result<Answer, Silent> {
    match ask(&helper, Question::List, within)? {
        answer @ (Answer::Listed { .. } | Answer::NotAnswered) => Ok(answer),
        _ => Err(Silent::NoAnswer),
    }
}

/// Whether one of the caller's own launches is over, and how it ended:
/// [`Answer::There`], [`Answer::Over`], [`Answer::Unknown`] or
/// [`Answer::NotAnswered`]. It waits for `within` at most.
pub fn ended(helper: UnixStream, request_id: u128, within: Duration) -> Result<Answer, Silent> {
    match ask(&helper, Question::Ended(request_id), within)? {
        answer @ (Answer::There(_) | Answer::Over(..) | Answer::Unknown | Answer::NotAnswered) => {
            Ok(answer)
        }
        _ => Err(Silent::NoAnswer),
    }
}

/// Asks for one of the caller's own launches to be ended: [`Answer::Accepted`],
/// [`Answer::Over`], [`Answer::Unknown`] or [`Answer::NotAnswered`]. **`Accepted` means
/// that it ends**, and never that the task hasn't started. It waits for `within` at
/// most.
pub fn stop(helper: UnixStream, request_id: u128, within: Duration) -> Result<Answer, Silent> {
    match ask(&helper, Question::Stop(request_id), within)? {
        answer @ (Answer::Accepted | Answer::Over(..) | Answer::Unknown | Answer::NotAnswered) => {
            Ok(answer)
        }
        _ => Err(Silent::NoAnswer),
    }
}

fn ask(helper: &UnixStream, question: Question, within: Duration) -> Result<Answer, Silent> {
    let deadline = Instant::now() + within;
    greet(helper, deadline).map_err(|end| match end {
        End::Refused(Reason::VersionUnknown) => Silent::OtherVersion,
        _ => Silent::NoAnswer,
    })?;
    let mut stream = Until::new(helper, deadline);
    write_question(&mut stream, question).map_err(|_| Silent::NoAnswer)?;
    read_answer(&mut stream).map_err(|_| Silent::NoAnswer)
}

/// Says which version this launcher speaks, and reads the helper's. Without the same
/// one nothing else is sent or read.
pub fn greet(helper: &UnixStream, deadline: Instant) -> Result<(), End> {
    let mut stream = Until::new(helper, deadline);
    write_greeting(&mut stream).map_err(|_| NOT_STARTED)?;
    read_greeting(&mut stream).map_err(|unread| match unread {
        Unread::Version(_) => End::Refused(Reason::VersionUnknown),
        _ => NOT_STARTED,
    })
}

/// The way to the writer. A write fails after the deadline, also if the writer takes
/// nothing more.
struct Pipe {
    file: File,
    deadline: Instant,
}

impl Pipe {
    fn new(pipe: OwnedFd, deadline: Instant) -> io::Result<Pipe> {
        // The helper has closed its own copy of this end, or never uses it.
        fcntl_setfl(&pipe, fcntl_getfl(&pipe)? | OFlags::NONBLOCK)?;
        Ok(Pipe {
            file: File::from(pipe),
            deadline,
        })
    }
}

impl Write for Pipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            let left = left(self.deadline).ok_or(io::ErrorKind::TimedOut)?;
            match self.file.write(bytes) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wait(&self.file, PollFlags::OUT, left)?;
                }
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Waits until `file` can be used, for `within` at most. An end that the other side
/// has closed can be used too: using it says so.
fn wait(file: &File, what: PollFlags, within: Duration) -> io::Result<bool> {
    let within = Timespec::try_from(within).map_err(io::Error::other)?;
    match poll(&mut [PollFd::new(file, what)], Some(&within)) {
        Ok(ready) => Ok(ready > 0),
        Err(Errno::INTR) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Copies the workload's bytes until it has closed its end, and says whether all were
/// taken. When `more` has passed since `answered`, it takes only what is there already.
fn pass_on(
    mut from: File,
    mut to: impl Write,
    answered: &OnceLock<Instant>,
    more: Duration,
) -> bool {
    let mut bytes = vec![0; 64 << 10];
    let (mut taken, mut late) = (true, 0);
    while late <= PIPE_MOST {
        let over = answered.get().is_some_and(|at| at.elapsed() >= more);
        let within = if over { Duration::ZERO } else { TICK };
        match wait(&from, PollFlags::IN, within) {
            Ok(true) => {}
            Ok(false) if over => return false,
            Ok(false) => continue,
            Err(_) => return false,
        }
        let got = match from.read(&mut bytes) {
            Ok(0) => return taken,
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        late += if over { got } else { 0 };
        // Keep reading after a failed write, or the workload would wait for ever.
        taken = taken && to.write_all(&bytes[..got]).is_ok();
    }
    false
}

/// Reads one reply and the handles that came with it, until `deadline`.
pub fn receive(helper: &UnixStream, deadline: Instant) -> io::Result<(Reply, Vec<OwnedFd>)> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let mut message = Vec::new();
    let mut handles = Vec::new();
    loop {
        let wanted = match message.first_chunk::<4>() {
            None => 4,
            Some(length) => 4 + u32::from_be_bytes(*length) as usize,
        };
        if wanted > REPLY_MAX {
            return Err(invalid());
        }
        if message.len() >= 4 && message.len() == wanted {
            let reply = decode_reply_message(&message).map_err(|_| invalid())?;
            return Ok((reply, handles));
        }
        // Never more than this message, because the next one may bring handles.
        let mut bytes = [0u8; REPLY_MAX];
        let mut parts = [IoSliceMut::new(&mut bytes[..wanted - message.len()])];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut extra = RecvAncillaryBuffer::new(&mut space);
        let time = left(deadline).ok_or(io::ErrorKind::TimedOut)?;
        helper.set_read_timeout(Some(time))?;
        let flags = RecvFlags::CMSG_CLOEXEC;
        let got = match recvmsg(helper.as_fd(), &mut parts, &mut extra, flags) {
            Err(Errno::INTR) => continue,
            other => other?,
        };
        for item in extra.drain() {
            if let RecvAncillaryMessage::ScmRights(files) = item {
                handles.extend(files);
            }
        }
        if got.bytes == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        // Handles that did not fit are lost, so the message is not whole.
        if got.flags.contains(ReturnFlags::CTRUNC) {
            return Err(invalid());
        }
        message.extend(&bytes[..got.bytes]);
    }
}

//! SEC-ISO-005 and SEC-PLAT-006: the launcher against a stand-in for the helper.
//! It shows what the launcher does with each answer, and nothing about the real
//! helper.
#![cfg(target_os = "linux")]

use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use std::fs::{self, File};
use std::io::{self, IoSlice, PipeReader, PipeWriter, Read, Write, pipe};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread;
use zcage_launcher::helper::{End, Output, launch};
use zcage_launcher::inputs::Why;
use zcage_protocol::message::{
    Ask, Command, Ending, Granted, Holder, Label, Launch, Limits, Reason, Reply, Rights, Unread,
    encode_reply, read_ask,
};

fn order() -> Launch {
    let holder = Holder {
        subject: 1,
        sandbox: 2,
    };
    let read = Rights {
        read: true,
        write: false,
    };
    Launch {
        request_id: 1,
        profile: Label::new("explorer").unwrap(),
        policy_revision: [1; 32],
        granted: Granted {
            event_id: 2,
            input: Label::new("source").unwrap(),
            requester: holder,
            recipient: holder,
            parent: 3,
            grant_id: 4,
            resource: 5,
            generation: 1,
            requested: read,
            requested_delegable: Rights::default(),
            held: read,
            delegable: Rights::default(),
            decided_at_ms: 1,
            requested_expires_at_ms: 3,
            expires_at_ms: 3,
            rules: Vec::new(),
        },
        command: Command::new(vec!["/probe".to_owned()]).unwrap(),
        limits: Limits {
            cpu_thousandths: 500,
            memory_bytes: 1 << 20,
            processes: 1,
            scratch_bytes: 1,
            wall_ms: 1,
            input_bytes: 1000,
            input_entries: 10,
        },
    }
}

/// The helper's side, one step at a time.
struct Helper(UnixStream);

impl Helper {
    fn say(&self, reply: Reply, handles: &[BorrowedFd]) {
        self.raw(&encode_reply(reply), handles);
    }

    fn raw(&self, message: &[u8], handles: &[BorrowedFd]) {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
        let mut extra = SendAncillaryBuffer::new(&mut space);
        assert!(handles.is_empty() || extra.push(SendAncillaryMessage::ScmRights(handles)));
        let parts = [IoSlice::new(message)];
        sendmsg(self.0.as_fd(), &parts, &mut extra, SendFlags::NOSIGNAL).unwrap();
    }

    fn ask(&mut self) -> Result<Ask, Unread> {
        read_ask(&mut self.0)
    }

    fn take_input(&mut self) -> Vec<u8> {
        assert_eq!(self.ask(), Ok(Ask::Launch(Box::new(order()))));
        let (mut from, to) = pipe().unwrap();
        self.say(Reply::SendInput, &[to.as_fd()]);
        drop(to);
        let mut stream = Vec::new();
        from.read_to_end(&mut stream).unwrap();
        stream
    }

    fn ready(&self) -> [PipeWriter; 2] {
        let ((out, to_out), (err, to_err)): ((PipeReader, _), (PipeReader, _)) =
            (pipe().unwrap(), pipe().unwrap());
        self.say(Reply::Ready, &[out.as_fd(), err.as_fd()]);
        [to_out, to_err]
    }
}

fn folder(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("a"), "text").unwrap();
    path
}

struct Seen {
    end: End,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    announced: bool,
}

fn with(at: &std::path::Path, announce: bool, helper: impl FnOnce(Helper) + Send) -> Seen {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let input = File::open(at).unwrap();
    let (mut stdout, mut stderr, mut announced) = (Vec::new(), Vec::new(), false);
    let end = thread::scope(|scope| {
        scope.spawn(move || helper(Helper(theirs)));
        let output = Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        launch(ours, order(), input.as_fd(), output, || {
            announced = true;
            if announce {
                Ok(())
            } else {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        })
    });
    Seen {
        end,
        stdout,
        stderr,
        announced,
    }
}

#[test]
fn a_launch_goes_through_in_order() {
    let seen = with(&folder("through"), true, |mut h| {
        let stream = h.take_input();
        assert_eq!(stream.last(), Some(&5));
        let [mut out, mut err] = h.ready();
        assert_eq!(h.ask(), Ok(Ask::Go));
        // More than a pipe holds, on both at once.
        thread::scope(|s| {
            s.spawn(move || out.write_all(&[b'o'; 300_000]).unwrap());
            s.spawn(move || err.write_all(&[b'e'; 300_000]).unwrap());
        });
        h.say(Reply::Ended(Ending::Exited(7)), &[]);
    });
    assert!(
        matches!(seen.end, End::Ended(Ending::Exited(7))),
        "{:?}",
        seen.end
    );
    assert_eq!((seen.stdout.len(), seen.stderr.len()), (300_000, 300_000));
    assert!(seen.announced);
}

#[test]
fn a_refusal_is_passed_on_and_nothing_is_announced() {
    let early = with(&folder("early"), true, |mut h| {
        h.ask().unwrap();
        h.say(Reply::Refused(Reason::Noswap), &[]);
    });
    assert!(matches!(early.end, End::Refused(Reason::Noswap)));
    let late = with(&folder("late-refusal"), true, |mut h| {
        h.take_input();
        h.say(Reply::Refused(Reason::LimitDiffers), &[]);
    });
    assert!(matches!(late.end, End::Refused(Reason::LimitDiffers)));
    assert!(!early.announced && !late.announced);
}

#[test]
fn an_input_that_cannot_be_sent_is_named_and_left_unfinished() {
    let at = folder("unsent");
    let _socket = UnixListener::bind(at.join("s")).unwrap();
    symlink("a", at.join("z")).unwrap();
    let seen = with(&at, true, |mut h| {
        assert_ne!(h.take_input().last(), Some(&5));
        h.say(Reply::Refused(Reason::InputRefused), &[]);
    });
    let End::InputNotSent(unsent) = seen.end else {
        panic!("{:?}", seen.end);
    };
    assert_eq!((unsent.entry, unsent.why), (b"s".to_vec(), Why::Special));
    // Even a helper that would go on gets no leave to start.
    let seen = with(&at, true, |mut h| {
        h.take_input();
        let _output = h.ready();
        assert_eq!(h.ask(), Err(Unread::Closed));
    });
    assert!(matches!(seen.end, End::Lost { started: false }));
    assert!(!seen.announced);
}

/// SEC-PLAT-006: only the helper knows why its writer stopped.
#[test]
fn a_writer_that_stopped_does_not_hide_the_helpers_reason() {
    for reason in [Reason::InputRefused, Reason::HostFailure] {
        let seen = with(&folder("stopped"), true, |mut h| {
            h.ask().unwrap();
            let (from, to) = pipe().unwrap();
            drop(from);
            h.say(Reply::SendInput, &[to.as_fd()]);
            h.say(Reply::Refused(reason), &[]);
        });
        let same = matches!(seen.end, End::Refused(r) if r == reason);
        assert!(same, "{reason:?}: {:?}", seen.end);
        assert!(!seen.announced);
    }
    // Without a reason from the helper it stays a loss.
    let seen = with(&folder("stopped"), true, |mut h| {
        h.ask().unwrap();
        let (from, to) = pipe().unwrap();
        drop(from);
        h.say(Reply::SendInput, &[to.as_fd()]);
    });
    assert!(matches!(seen.end, End::Lost { started: false }));
}

#[test]
fn nothing_starts_if_it_cannot_be_announced() {
    let seen = with(&folder("announce"), false, |mut h| {
        h.take_input();
        let _output = h.ready();
        assert_eq!(h.ask(), Err(Unread::Closed));
    });
    assert!(matches!(seen.end, End::Lost { started: false }));
}

#[test]
fn a_helper_that_goes_away_is_never_a_success() {
    let before = with(&folder("before"), true, |mut h| drop(h.take_input()));
    assert!(matches!(before.end, End::Lost { started: false }));
    let after = with(&folder("after"), true, |mut h| {
        h.take_input();
        let _output = h.ready();
        h.ask().unwrap();
    });
    assert!(matches!(after.end, End::Lost { started: true }));
}

#[test]
fn an_answer_in_the_wrong_place_is_not_accepted() {
    let ended = encode_reply(Reply::Ended(Ending::Exited(0)));
    // A success before anything was sent, too long, and cut off.
    for message in [&ended[..], &[0, 0, 1, 0, 5], &ended[..5]] {
        let seen = with(&folder("wrong"), true, |mut h| {
            h.ask().unwrap();
            h.raw(message, &[]);
        });
        assert!(
            matches!(seen.end, End::Lost { started: false }),
            "{message:?}"
        );
    }
    // The right answer with no handle, and with too many.
    for count in [0, 2] {
        let seen = with(&folder("handles"), true, |mut h| {
            h.ask().unwrap();
            let (_from, to) = pipe().unwrap();
            h.say(Reply::SendInput, &vec![to.as_fd(); count]);
        });
        assert!(matches!(seen.end, End::Lost { started: false }), "{count}");
    }
}

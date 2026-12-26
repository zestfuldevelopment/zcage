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
use std::time::{Duration, Instant};
use zcage_authorize::Others;
use zcage_launcher::helper::{
    End, NOT_ANSWERED, Output, Silent, WAITS, Waits, ended, launch, list, stop,
};
use zcage_launcher::inputs::Why;
use zcage_protocol::message::needs::{Condition, Found, State};
use zcage_protocol::message::own::{
    Answer, Fate, Listed, Opening, Question, Stage, encode_answer, read_opening,
};
use zcage_protocol::message::{
    Ask, Command, Ending, Granted, Holder, Label, Launch, Left, Limits, Reason, Reply, Rights,
    Unread, VERSION, encode_reply, read_ask, read_greeting, write_greeting,
};
use zcage_protocol::time::TO_GREETING;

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
        requester: holder,
        recipient: holder,
        granted: vec![Granted {
            event_id: 2,
            input: Label::new("source").unwrap(),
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
        }],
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
    left: Option<Left>,
    output_whole: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    announced: bool,
}

fn with(at: &std::path::Path, announce: bool, helper: impl FnOnce(Helper) + Send) -> Seen {
    ungreeted(at, announce, |mut h| {
        assert_eq!(read_greeting(&mut h.0), Ok(()));
        write_greeting(&mut h.0).unwrap();
        helper(h);
    })
}

/// As `with`, but `helper` has not said a word yet.
fn ungreeted(at: &std::path::Path, announce: bool, helper: impl FnOnce(Helper) + Send) -> Seen {
    waiting(at, WAITS, announce, helper)
}

fn waiting(
    at: &std::path::Path,
    waits: Waits,
    announce: bool,
    helper: impl FnOnce(Helper) + Send,
) -> Seen {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let input = File::open(at).unwrap();
    let (mut stdout, mut stderr, mut announced) = (Vec::new(), Vec::new(), false);
    let told = thread::scope(|scope| {
        scope.spawn(move || helper(Helper(theirs)));
        let output = Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        launch(
            ours,
            waits,
            order(),
            &[(input.as_fd(), &Others::none())],
            output,
            || {
                announced = true;
                if announce {
                    Ok(())
                } else {
                    Err(io::ErrorKind::BrokenPipe.into())
                }
            },
        )
    });
    Seen {
        end: told.end,
        left: told.left,
        output_whole: told.output_whole,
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
        h.say(Reply::Ended(Ending::Exited(7), Left::NOTHING), &[]);
    });
    assert!(
        matches!(seen.end, End::Ended(Ending::Exited(7))),
        "{:?}",
        seen.end
    );
    assert_eq!((seen.stdout.len(), seen.stderr.len()), (300_000, 300_000));
    assert_eq!((seen.left, seen.output_whole), (Some(Left::NOTHING), true));
    assert!(seen.announced);
}

#[test]
fn an_order_without_a_folder_for_each_input_is_not_sent() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let input = File::open(folder("count")).unwrap();
    let one = Others::none();
    for folders in [&[][..], &[(input.as_fd(), &one); 2]] {
        let output = Output {
            stdout: io::sink(),
            stderr: io::sink(),
        };
        let ours = ours.try_clone().unwrap();
        let told = launch(ours, WAITS, order(), folders, output, || Ok(()));
        assert!(matches!(told.end, End::Lost { started: false }));
    }
    drop(ours);
    let mut said = Vec::new();
    theirs.read_to_end(&mut said).unwrap();
    assert_eq!(said, b"");
}

#[test]
fn a_refusal_is_passed_on_and_nothing_is_announced() {
    let early = with(&folder("early"), true, |mut h| {
        h.ask().unwrap();
        h.say(Reply::Refused(Reason::Noswap, Left::NOTHING), &[]);
    });
    assert!(matches!(early.end, End::Refused(Reason::Noswap)));
    let late = with(&folder("late-refusal"), true, |mut h| {
        h.take_input();
        h.say(Reply::Refused(Reason::LimitDiffers, Left::NOTHING), &[]);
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
        h.say(Reply::Refused(Reason::InputRefused, Left::NOTHING), &[]);
    });
    let End::InputNotSent(unsent) = seen.end else {
        panic!("{:?}", seen.end);
    };
    assert_eq!(unsent.input, "source");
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

/// SEC-PLAT-002: everything that is missing arrives, and no input was asked for.
#[test]
fn the_caller_gets_all_that_is_missing() {
    let lacks = Found::NOTHING_CHECKED
        .with(Condition::Gvisor, State::Fails(Reason::BackendMissing))
        .with(Condition::Noswap, State::Fails(Reason::Noswap))
        .with(Condition::OwnFiles, State::Holds);
    let seen = with(&folder("lacks"), true, |mut h| {
        h.ask().unwrap();
        h.say(Reply::NotReady(lacks), &[]);
    });
    assert!(matches!(seen.end, End::NotReady(found) if found == lacks));
    assert!(!seen.announced);
    // Later it makes no sense, and then nobody knows what the helper did.
    let seen = with(&folder("lacks"), true, |mut h| {
        h.take_input();
        h.say(Reply::NotReady(lacks), &[]);
    });
    assert!(matches!(seen.end, End::Lost { started: false }));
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
            h.say(Reply::Refused(reason, Left::NOTHING), &[]);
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
    let ended = encode_reply(Reply::Ended(Ending::Exited(0), Left::NOTHING));
    // A success before anything was sent, too long, and cut off.
    for message in [&ended[..], &[0, 0, 1, 0, 5], &ended[..6]] {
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

/// The launcher says what the helper said about its clean-up, and never that nothing
/// is left if it was told nothing.
#[test]
fn what_was_left_is_passed_on() {
    let left = Left::MOUNTS.and(Left::USERS);
    let ended = with(&folder("left"), true, |mut h| {
        h.take_input();
        drop(h.ready());
        h.ask().unwrap();
        h.say(Reply::Ended(Ending::Exited(0), left), &[]);
    });
    assert!(matches!(ended.end, End::Ended(Ending::Exited(0))));
    assert_eq!(ended.left, Some(left));
    let refused = with(&folder("left"), true, |mut h| {
        h.take_input();
        h.say(Reply::Refused(Reason::SandboxFailed, left), &[]);
    });
    assert_eq!(refused.left, Some(left));
    let lost = with(&folder("left"), true, |mut h| drop(h.take_input()));
    assert_eq!(lost.left, None);
}

/// A helper of another version is refused before it gets the order.
#[test]
fn only_a_helper_of_the_same_version_gets_the_order() {
    let other = (VERSION + 1).to_be_bytes();
    for (greeting, refused) in [
        ([&b"zcage:"[..], &other].concat(), true),
        (encode_reply(Reply::Ready), false),
        (b"zcage:\0".to_vec(), false),
        (Vec::new(), false),
    ] {
        let seen = ungreeted(&folder("version"), true, |mut h| {
            assert_eq!(read_greeting(&mut h.0), Ok(()));
            h.0.write_all(&greeting).unwrap();
            h.0.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(h.ask(), Err(Unread::Closed), "it was sent something");
        });
        let as_wanted = match seen.end {
            End::Refused(Reason::VersionUnknown) => refused,
            End::Lost { started: false } => !refused,
            _ => false,
        };
        assert!(as_wanted, "{greeting:?}: {:?}", seen.end);
        assert!(!seen.announced);
    }
}

/// Where a helper can stop answering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Connected,
    Greeted,
    TookTheOrder,
    TookTheInput,
    Ready,
    Started,
}

const STEPS: [Step; 6] = [
    Step::Connected,
    Step::Greeted,
    Step::TookTheOrder,
    Step::TookTheInput,
    Step::Ready,
    Step::Started,
];

/// Goes on up to `last`. It returns what has to stay open meanwhile.
fn until(h: &mut Helper, last: Step) -> Vec<PipeWriter> {
    if last == Step::Connected {
        return Vec::new();
    }
    assert_eq!(read_greeting(&mut h.0), Ok(()));
    write_greeting(&mut h.0).unwrap();
    if last == Step::Greeted {
        return Vec::new();
    }
    if last == Step::TookTheOrder {
        h.ask().unwrap();
        return Vec::new();
    }
    h.take_input();
    if last == Step::TookTheInput {
        return Vec::new();
    }
    let output = h.ready();
    if last == Step::Started {
        assert_eq!(h.ask(), Ok(Ask::Go));
    }
    output.into()
}

/// Whether this is what nobody can call a success or an exit status.
fn is_unknown(seen: &Seen, last: Step) -> bool {
    // Before the leave to start is read, the launcher cannot know if it was.
    let maybe = matches!(last, Step::Ready | Step::Started);
    let end = match seen.end {
        End::Lost { started: false } => true,
        End::Lost { started: true } => maybe,
        _ => false,
    };
    end && seen.left.is_none()
}

#[test]
fn a_helper_that_dies_or_talks_nonsense_at_any_step_is_noticed() {
    let since = Instant::now();
    for last in STEPS {
        for nonsense in [&b""[..], b"\0\0\0\x01\x63", &[0xff; 64]] {
            let name = format!("dies-{last:?}");
            let seen = ungreeted(&folder(&name), true, |mut h| {
                let _output = until(&mut h, last);
                let _ = h.0.write_all(nonsense);
            });
            assert!(
                is_unknown(&seen, last),
                "{last:?}, {nonsense:?}: {:?}",
                seen.end
            );
        }
    }
    // Not one of them was a matter of waiting for a limit.
    assert!(since.elapsed() < TO_GREETING, "{:?}", since.elapsed());
}

/// So short that a test can wait for each of them.
const SOON: Duration = Duration::from_millis(300);
const SHORT: Waits = Waits {
    greeting: SOON,
    input: SOON,
    ready: SOON,
    after_task: SOON,
    output: SOON,
};
/// Longer than all of them together, also on a busy machine.
const IN_TIME: Duration = Duration::from_secs(10);

/// A helper that stops at one step and keeps everything open. `hang` runs in it, and
/// it goes away only when the launcher has given up.
fn hangs(name: &str, hang: impl FnOnce(&mut Helper) -> Vec<PipeWriter> + Send) -> Seen {
    let since = Instant::now();
    let seen = waiting(&folder(name), SHORT, true, |mut h| {
        let _open = hang(&mut h);
        // The end of the connection, after anything that is still in it.
        h.0.set_read_timeout(Some(IN_TIME)).unwrap();
        let ended = io::copy(&mut h.0, &mut io::sink());
        let reset = |e: &io::Error| e.kind() == io::ErrorKind::ConnectionReset;
        assert!(ended.as_ref().map_or_else(reset, |_| true), "{ended:?}");
    });
    let took = since.elapsed();
    assert!(took >= SOON && took < IN_TIME, "{name}: {took:?}");
    seen
}

#[test]
fn a_helper_that_hangs_at_any_step_is_given_up_in_time() {
    for last in STEPS {
        let seen = hangs(&format!("hangs-{last:?}"), |h| until(h, last));
        assert!(is_unknown(&seen, last), "{last:?}: {:?}", seen.end);
        // The task may still be writing, so some of its output is missing.
        let started = matches!(seen.end, End::Lost { started: true });
        assert_eq!(seen.output_whole, !started, "{last:?}");
    }
}

/// The way to the writer is full, and neither it nor the helper goes on.
#[test]
fn a_writer_that_takes_nothing_is_given_up_in_time() {
    let seen = hangs("full", |h| {
        until(h, Step::TookTheOrder);
        let (from, mut to) = pipe().unwrap();
        to.write_all(&vec![0; 64 << 10]).unwrap();
        h.say(Reply::SendInput, &[to.as_fd()]);
        // Kept open for as long as the test runs.
        std::mem::forget(from);
        vec![to]
    });
    assert!(is_unknown(&seen, Step::TookTheOrder), "{:?}", seen.end);
}

/// One byte after the other never moves a deadline.
#[test]
fn a_helper_that_answers_too_slowly_is_given_up_in_time() {
    let since = Instant::now();
    let seen = waiting(&folder("slow"), SHORT, true, |mut h| {
        until(&mut h, Step::TookTheOrder);
        // Longer than any reply, and then the connection is over.
        for byte in [0, 0, 0, 1, 3] {
            thread::sleep(SOON / 2);
            if h.0.write_all(&[byte]).is_err() {
                return;
            }
        }
    });
    assert!(is_unknown(&seen, Step::TookTheOrder), "{:?}", seen.end);
    assert!(since.elapsed() < IN_TIME);
}

/// The answer counts, but something else still holds the output, silent or not.
#[test]
fn output_that_never_ends_does_not_hold_the_launcher() {
    for talks in [false, true] {
        let since = Instant::now();
        let mut held = None;
        let seen = waiting(&folder("held"), SHORT, true, |mut h| {
            let [mut out, err] = until(&mut h, Step::Started).try_into().unwrap();
            h.say(Reply::Ended(Ending::Exited(0), Left::PROCESSES), &[]);
            if talks {
                // It ends when the launcher has closed its end.
                while out.write_all(&[b'x'; 4096]).is_ok() {}
            }
            held = Some((out, err));
        });
        assert!(matches!(seen.end, End::Ended(Ending::Exited(0))));
        assert_eq!(seen.left, Some(Left::PROCESSES));
        assert!(!seen.output_whole);
        assert_eq!(!seen.stdout.is_empty(), talks);
        assert!(since.elapsed() < IN_TIME, "{talks}: {:?}", since.elapsed());
    }
}

/// The caller has closed the pipe for the output. That ends neither the launcher, which
/// would get a signal for it if it didn't ignore that one, nor the task. The result counts,
/// and the output is not whole.
#[test]
fn output_that_nobody_takes_is_said_to_be_missing() {
    let (reader, closed) = pipe().unwrap();
    drop(reader);
    let (ours, theirs) = UnixStream::pair().unwrap();
    let input = File::open(folder("closed")).unwrap();
    let told = thread::scope(|scope| {
        scope.spawn(move || {
            let mut h = Helper(theirs);
            let [mut out, _err] = until(&mut h, Step::Started).try_into().unwrap();
            // More than the pipe holds, so somebody has to go on reading.
            out.write_all(&[b'x'; 200_000]).unwrap();
            drop(out);
            h.say(Reply::Ended(Ending::Exited(0), Left::NOTHING), &[]);
        });
        let output = Output {
            stdout: closed,
            stderr: io::sink(),
        };
        launch(
            ours,
            WAITS,
            order(),
            &[(input.as_fd(), &Others::none())],
            output,
            || Ok(()),
        )
    });
    assert!(matches!(told.end, End::Ended(Ending::Exited(0))));
    assert!(!told.output_whole);
}

/// Whoever takes the output slowly still gets all of it.
#[test]
fn a_slow_taker_loses_nothing() {
    struct Slow(Vec<u8>);
    impl Write for Slow {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            thread::sleep(SOON * 3);
            self.0.extend(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (ours, theirs) = UnixStream::pair().unwrap();
    let input = File::open(folder("taker")).unwrap();
    let mut taker = Slow(Vec::new());
    let told = thread::scope(|scope| {
        scope.spawn(move || {
            let mut h = Helper(theirs);
            let [mut out, _err] = until(&mut h, Step::Started).try_into().unwrap();
            // The answer comes while most of this is still in the pipe.
            out.write_all(&[b'x'; 200_000]).unwrap();
            h.say(Reply::Ended(Ending::Exited(0), Left::NOTHING), &[]);
        });
        let output = Output {
            stdout: &mut taker,
            stderr: io::sink(),
        };
        // Only the wait for the rest of the output is short here.
        let waits = Waits {
            after_task: IN_TIME,
            ..SHORT
        };
        launch(
            ours,
            waits,
            order(),
            &[(input.as_fd(), &Others::none())],
            output,
            || Ok(()),
        )
    });
    assert!(matches!(told.end, End::Ended(Ending::Exited(0))));
    assert!(told.output_whole);
    assert_eq!(taker.0.len(), 200_000);
}

/// The helper ends the task once nobody holds the launcher's end. So whatever the launcher's
/// process starts meanwhile must not hold it, or the task would go on for that.
#[test]
fn a_program_that_the_launcher_starts_does_not_hold_the_connection() {
    let (at, input) = (folder("heir").join("socket"), folder("heir-input"));
    let listener = UnixListener::bind(&at).unwrap();
    let input = File::open(input).unwrap();
    let mut heir = None;
    let ours = UnixStream::connect(&at).unwrap();
    let theirs = listener.accept().unwrap().0;
    thread::scope(|scope| {
        let helper = scope.spawn(move || {
            let mut h = Helper(theirs);
            let _writers = until(&mut h, Step::Ready);
            let _ = h.ask();
            h.0.set_read_timeout(Some(IN_TIME)).unwrap();
            // The end of it, and not a wait that is over.
            h.0.read(&mut [0]).unwrap()
        });
        let output = Output {
            stdout: io::sink(),
            stderr: io::sink(),
        };
        let folders = [(input.as_fd(), &Others::none())];
        let told = launch(ours, SHORT, order(), &folders, output, || {
            heir = Some(std::process::Command::new("sleep").arg("60").spawn()?);
            Ok(())
        });
        assert!(matches!(told.end, End::Lost { started: true }));
        assert_eq!(helper.join().unwrap(), 0);
    });
    let mut heir = heir.unwrap();
    assert!(heir.try_wait().unwrap().is_none());
    heir.kill().unwrap();
    heir.wait().unwrap();
}

/// The answer of a stand-in that gets `question` and says `answer`, which is the bytes.
fn asked(question: Question, answer: Vec<u8>) -> Result<Answer, Silent> {
    let (ours, theirs) = UnixStream::pair().unwrap();
    thread::scope(|scope| {
        scope.spawn(move || {
            let mut h = Helper(theirs);
            assert_eq!(read_greeting(&mut h.0), Ok(()));
            write_greeting(&mut h.0).unwrap();
            assert_eq!(read_opening(&mut h.0), Ok(Opening::Question(question)));
            h.0.write_all(&answer).unwrap();
        });
        match question {
            Question::List => list(ours, IN_TIME),
            Question::Ended(id) => ended(ours, id, IN_TIME),
            Question::Stop(id) => stop(ours, id, IN_TIME),
        }
    })
}

/// SEC-PLAT-007: the question goes out as asked, and only an answer to that question is
/// taken.
#[test]
fn only_an_answer_that_fits_the_question_is_taken() {
    let listed = Answer::Listed {
        launches: vec![Listed {
            request_id: 7,
            stage: Stage::Running,
            started_ms: Some(1),
        }],
        whole: true,
    };
    let over = Answer::Over(Fate::Ran(Ending::Exited(3)), Left::NOTHING);
    let there = Answer::There(Stage::Preparing);
    for (answer, to_list, to_ended, to_stop) in [
        (listed, true, false, false),
        (there, false, true, false),
        (over, false, true, true),
        (Answer::Unknown, false, true, true),
        (Answer::NotAnswered, true, true, true),
        (Answer::Accepted, false, false, true),
        (Answer::Checked(Found::NOTHING_CHECKED), false, false, false),
    ] {
        let bytes = encode_answer(&answer).unwrap();
        for (question, fits) in [
            (Question::List, to_list),
            (Question::Ended(7), to_ended),
            (Question::Stop(7), to_stop),
        ] {
            let wanted = match fits {
                true => Ok(answer.clone()),
                false => Err(Silent::NoAnswer),
            };
            assert_eq!(asked(question, bytes.clone()), wanted, "{answer:?}");
        }
    }
    for nonsense in [Vec::new(), b"nonsense".to_vec()] {
        assert_eq!(asked(Question::List, nonsense), Err(Silent::NoAnswer));
    }
}

#[test]
fn a_helper_that_says_nothing_or_speaks_another_version_is_no_answer() {
    let (ours, _theirs) = UnixStream::pair().unwrap();
    let since = Instant::now();
    assert_eq!(
        list(ours, Duration::from_millis(100)),
        Err(Silent::NoAnswer)
    );
    assert!(since.elapsed() < IN_TIME);

    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let other = [&b"zcage:"[..], &(VERSION + 1).to_be_bytes()].concat();
    theirs.write_all(&other).unwrap();
    assert_eq!(ended(ours, 7, IN_TIME), Err(Silent::OtherVersion));
}

/// The three facts for a launch whose file cannot be read, and that it ends at its own
/// time limit.
#[test]
fn what_is_said_without_an_answer_never_says_that_a_launch_is_over() {
    for fact in [
        "can't read what it keeps about this launch",
        "may still be running",
        "ends at its own time limit",
        "An administrator can look in the helper's log",
    ] {
        assert!(NOT_ANSWERED.contains(fact), "{fact}");
    }
}

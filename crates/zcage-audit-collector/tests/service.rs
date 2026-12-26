//! SEC-AUD-002 and SEC-AUD-004: what the collector takes from its two sockets
//! and what it leaves in the store. The users of the peers are made up.
#![cfg(unix)]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zcage_audit_collector::evidence::{Evidence, Files, Keys};
use zcage_audit_collector::service::{Compared, Limits, Running, Sockets, UserOf, start};
use zcage_audit_store::{Error, Report, Store, check};
use zcage_protocol::message::audit::{
    Answer, Correlation, Decision, Event, Launched, Outcome, Redacted, Said, Verdict, Why, encode,
    read_answer,
};
use zcage_protocol::message::{
    Command, Holder, Label, Rights, VERSION, read_greeting, write_greeting,
};

#[path = "service/evidence.rs"]
mod evidence;
#[path = "service/reads.rs"]
mod reads;

const ROOT: u32 = 0;
const USER: u32 = 1001;
const KEPT: Answer = Answer::Kept;

/// A folder for one test, with a new store in it. Short, as a socket's path is.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("zc-c-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        Store::init(&path.join("s")).unwrap();
        Files::init(&path.join("ev")).unwrap();
        Keys::init(&path.join("keys")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        Folder(path)
    }

    fn evidence(&self) -> Evidence {
        Evidence {
            owner: rustix::process::getuid().as_raw(),
            ..Evidence::at(
                &self.0.join("ev"),
                &self.0.join("keys"),
                &self.0.join("audit.json"),
            )
        }
    }

    fn store(&self) -> PathBuf {
        self.0.join("s")
    }

    fn report(&self) -> Report {
        check(&self.store()).unwrap()
    }

    /// The records of the first segment, read without the store's crate.
    fn records(&self) -> Vec<serde_json::Value> {
        let bytes = fs::read(self.store().join("segment-0000000000000001")).unwrap();
        let mut rest = &bytes[92..];
        let mut records = Vec::new();
        while !rest.is_empty() {
            let length = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            records.push(serde_json::from_slice(&rest[12..12 + length]).unwrap());
            rest = &rest[12 + length + 32..];
        }
        records
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A collector over a folder. The next peer to connect is `user`.
struct Collector {
    running: Running,
    helper: PathBuf,
    launcher: PathBuf,
    user: Arc<AtomicU32>,
}

fn sockets(folder: &Folder) -> (Sockets, PathBuf, PathBuf) {
    let bind = |name| {
        let path = folder.0.join(name);
        let _ = fs::remove_file(&path);
        (UnixListener::bind(&path).unwrap(), path)
    };
    let (helper, helper_path) = bind("h");
    let (launcher, launcher_path) = bind("l");
    (Sockets { helper, launcher }, helper_path, launcher_path)
}

fn try_start(folder: &Folder, limits: Limits) -> Result<Collector, Error> {
    let (sockets, helper, launcher) = sockets(folder);
    let user = Arc::new(AtomicU32::new(ROOT));
    let next = user.clone();
    let user_of: UserOf = Box::new(move |_| Ok(next.load(Ordering::SeqCst)));
    let host = Label::new("host-fixture").unwrap();
    let running = start(
        &folder.store(),
        folder.evidence(),
        sockets,
        host,
        user_of,
        limits,
    )?;
    Ok(Collector {
        running,
        helper,
        launcher,
        user,
    })
}

/// Longer than a busy runner needs, and short enough to wait for.
fn short() -> Limits {
    Limits {
        greeting: Duration::from_millis(500),
        message: Duration::from_millis(500),
        launcher_idle: Duration::from_millis(500),
        ..Limits::default()
    }
}

fn patient() -> Limits {
    Limits {
        launcher_idle: Duration::from_secs(60),
        ..Limits::default()
    }
}

/// SEC-AUTH-002: a removal from the group reaches a connection that is open
/// already. It ends at its age, and the next one is looked up again.
#[test]
fn a_launchers_connection_ends_at_its_age() {
    let folder = Folder::new();
    let (sockets, _, launcher) = sockets(&folder);
    let member = Arc::new(AtomicBool::new(true));
    let still = member.clone();
    let user_of: UserOf = Box::new(move |_| match still.load(Ordering::SeqCst) {
        true => Ok(USER),
        false => Err(ErrorKind::PermissionDenied.into()),
    });
    let host = Label::new("host-fixture").unwrap();
    let limits = Limits {
        launcher_age: Duration::from_secs(2),
        ..patient()
    };
    let (store, evidence) = (folder.store(), folder.evidence());
    let running = start(&store, evidence, sockets, host, user_of, limits).unwrap();
    let mut stream = greeted(&launcher);
    let first = said(1 << 64, 1, Event::SessionStarted);
    assert_eq!(tell(&mut stream, &first).unwrap(), KEPT);
    member.store(false, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(2100));
    let late = said((1 << 64) | 1, 2, Event::SessionClosed);
    assert!(tell(&mut stream, &late).is_err());
    // And a new one is not answered.
    let mut again = connect(&launcher);
    let _ = write_greeting(&mut again);
    assert!(read_greeting(&mut again).is_err());
    running.stop().unwrap();
    let mut kept = folder.records();
    kept.retain(|record| record["producer"]["role"] == "launcher");
    assert_eq!(kept.len(), 1, "{kept:?}");
}

fn connect(path: &PathBuf) -> UnixStream {
    let stream = UnixStream::connect(path).unwrap();
    // macOS refuses this if the collector has refused and closed already, and
    // then a read does not wait.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    stream
}

impl Collector {
    fn helper(&self) -> UnixStream {
        self.user.store(ROOT, Ordering::SeqCst);
        greeted(&self.helper)
    }

    /// A connection of the launcher's socket, once the collector has seen who it
    /// is from: a message is answered.
    fn launcher(&self, user: u32) -> (UnixStream, Answer) {
        self.user.store(user, Ordering::SeqCst);
        let mut stream = greeted(&self.launcher);
        let answer = tell(
            &mut stream,
            &said(u128::from(user) << 64, 1, Event::SessionStarted),
        );
        (stream, answer.unwrap())
    }

    fn stop(self) {
        self.running.stop().unwrap();
    }
}

fn said(event_id: u128, sequence: u64, event: Event) -> Said {
    Said {
        event_id,
        epoch: event_id >> 64 << 64 | 0x900,
        sequence,
        at: Duration::from_secs(1_767_225_600),
        event,
    }
}

fn outcome(sequence: u64, code: u8) -> Event {
    let launch = Launched {
        request_id: 0x100,
        caller: USER,
        parent: Some(0x301),
        workload: 0x203,
        sandbox: 0x204,
        gvisor: Label::new("release-20261222.0").unwrap(),
        policy_revision: [0xa1; 32],
        rules: Vec::new(),
    };
    Event::Outcome {
        launch,
        intent: 0x102 + u128::from(sequence),
        outcome: Outcome::Exited {
            started: Duration::from_secs(1_767_225_600),
            ended: Duration::from_secs(1_767_225_601),
            code,
        },
    }
}

/// Connects and greets. One whom the collector refuses is greeted too.
fn greeted(path: &PathBuf) -> UnixStream {
    let mut stream = connect(path);
    let _ = write_greeting(&mut stream);
    read_greeting(&mut stream).unwrap();
    stream
}

/// Sends one message on a greeted stream that the test goes on to look at.
fn tell(stream: &mut UnixStream, said: &Said) -> std::io::Result<Answer> {
    // As `Connection` does, but the stream stays with the test.
    let sent = stream.write_all(&encode(said)?);
    read_answer(stream).or_else(|unread| {
        sent?;
        Err(std::io::Error::other(format!("no answer: {unread:?}")))
    })
}

/// The other side has closed, having said nothing more. It is a reset if it
/// closed without reading what was sent to it.
fn closed(stream: &mut UnixStream) -> bool {
    match stream.read(&mut [0; 16]) {
        Ok(read) => read == 0,
        Err(e) => e.kind() == ErrorKind::ConnectionReset,
    }
}

#[test]
fn a_record_is_acknowledged_when_stored_and_one_sent_again_is_one_event() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    let started = said(1, 1, Event::SessionStarted);
    let mut helper = collector.helper();
    assert_eq!(tell(&mut helper, &started).unwrap(), KEPT);
    let exit = said(2, 2, outcome(2, 7));
    assert_eq!(tell(&mut helper, &exit).unwrap(), KEPT);
    assert_eq!(folder.records().len(), 3);
    // On another connection, as from a spool.
    let mut again = collector.helper();
    assert_eq!(tell(&mut again, &exit).unwrap(), KEPT);
    assert_eq!(folder.records().len(), 3);
    let other = said(2, 2, outcome(2, 8));
    assert_eq!(tell(&mut again, &other).unwrap(), Answer::Conflicting);
    assert_eq!(folder.records().len(), 4);
    collector.stop();
    let report = folder.report();
    assert_eq!(report.records, 5);
    assert_eq!(report.conflicts.len(), 1);
}

#[test]
fn each_socket_admits_its_own_users_and_takes_its_own_messages() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    let (mut root, answer) = collector.launcher(ROOT);
    assert_eq!(answer, Answer::Refused(Why::Root));
    assert!(closed(&mut root));

    collector.user.store(USER, Ordering::SeqCst);
    let mut user = greeted(&collector.helper);
    let started = said(1, 1, Event::SessionStarted);
    let answer = tell(&mut user, &started).unwrap();
    assert_eq!(answer, Answer::Refused(Why::NotRoot));

    let (mut launcher, answer) = collector.launcher(USER);
    assert_eq!(answer, KEPT);
    let exit = said(2, 2, outcome(2, 7));
    let answer = tell(&mut launcher, &exit).unwrap();
    assert_eq!(answer, Answer::Refused(Why::WrongSocket));
    let end = said(u128::from(USER) << 64 | 1, 2, Event::SessionClosed);
    assert_eq!(tell(&mut launcher, &end).unwrap(), KEPT);
    collector.stop();

    let report = folder.report();
    assert!(report.complete(), "{report}");
    let roles: Vec<_> = report
        .sessions
        .iter()
        .map(|s| (&*s.role, s.sender))
        .collect();
    let me = rustix::process::geteuid().as_raw();
    assert_eq!(roles, [("collector", me), ("launcher", USER)]);
}

#[test]
fn a_peer_whose_user_cannot_be_known_is_not_answered() {
    let folder = Folder::new();
    let (sockets, helper, _) = sockets(&folder);
    let user_of: UserOf = Box::new(|_| Err(std::io::Error::other("no credentials")));
    let host = Label::new("host-fixture").unwrap();
    let running = start(
        &folder.store(),
        folder.evidence(),
        sockets,
        host,
        user_of,
        patient(),
    )
    .unwrap();
    let mut peer = connect(&helper);
    assert!(tell(&mut peer, &said(1, 1, Event::SessionStarted)).is_err());
    running.stop().unwrap();
    assert_eq!(folder.report().records, 2);
}

#[cfg(target_os = "linux")]
#[test]
fn the_kernel_names_the_peers_user() {
    let (one, _other) = UnixStream::pair().unwrap();
    let user = zcage_audit_collector::service::user_of(&one).unwrap();
    assert_eq!(user, rustix::process::geteuid().as_raw());
}

#[test]
fn a_stalled_message_is_dropped_and_holds_nobody_up() {
    let folder = Folder::new();
    let collector = try_start(&folder, short()).unwrap();
    let message = encode(&said(1, 1, Event::SessionStarted)).unwrap();
    let mut half = collector.helper();
    half.write_all(&message[..message.len() / 2]).unwrap();
    let mut other = collector.helper();
    let answer = tell(&mut other, &said(2, 1, Event::SessionStarted)).unwrap();
    assert_eq!(answer, KEPT);
    assert!(closed(&mut half));
    // The helper may be silent for longer than a message may take.
    thread::sleep(Duration::from_millis(700));
    let exit = said(3, 2, outcome(2, 7));
    assert_eq!(tell(&mut other, &exit).unwrap(), KEPT);

    // A byte now and then does not put the end off.
    let mut slow = collector.helper();
    let begun = Instant::now();
    for byte in message.chunks(1) {
        if slow.write_all(byte).is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(begun.elapsed() < Duration::from_millis(100) * message.len() as u32);
    assert!(!matches!(read_answer(&mut slow), Ok(KEPT)));

    // A launcher may not be silent for long, or it keeps a place.
    let (mut launcher, _) = collector.launcher(USER);
    assert!(closed(&mut launcher));
    collector.stop();
    assert_eq!(folder.report().records, 5);
}

#[test]
fn a_sender_greets_first_and_with_this_version() {
    let folder = Folder::new();
    let collector = try_start(&folder, short()).unwrap();
    collector.user.store(ROOT, Ordering::SeqCst);
    let message = encode(&said(1, 1, Event::SessionStarted)).unwrap();

    let mut silent = connect(&collector.helper);
    assert!(closed(&mut silent));
    let mut hasty = connect(&collector.helper);
    hasty.write_all(&message).unwrap();
    assert!(closed(&mut hasty));
    // Another version learns ours and no more.
    let mut newer = connect(&collector.helper);
    let theirs = [&b"zcage:"[..], &(VERSION + 1).to_be_bytes(), &message].concat();
    newer.write_all(&theirs).unwrap();
    assert_eq!(read_greeting(&mut newer), Ok(()));
    assert!(closed(&mut newer));
    collector.stop();
    let records = folder.records();
    assert!(records.iter().all(|r| r["producer"]["role"] == "collector"));
}

/// SEC-AUD-002: a greeting has one limit for all of it, and one that drips in
/// holds nobody up.
#[test]
fn a_greeting_that_comes_slowly_is_taken_only_inside_its_limit() {
    let folder = Folder::new();
    // Longer than a message gets, so it is this limit that is seen.
    let limits = Limits {
        greeting: Duration::from_secs(2),
        message: Duration::from_millis(200),
        ..patient()
    };
    let collector = try_start(&folder, limits).unwrap();
    collector.user.store(ROOT, Ordering::SeqCst);
    let mut greeting = Vec::new();
    write_greeting(&mut greeting).unwrap();
    let sent = AtomicUsize::new(0);
    let drip = |stream: &mut UnixStream, apart: u64| {
        for byte in &greeting {
            // It fails once the collector has closed.
            if stream.write_all(&[*byte]).is_err() {
                break;
            }
            sent.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(apart));
        }
    };

    let mut slow = connect(&collector.helper);
    drip(&mut slow, 60);
    assert_eq!(read_greeting(&mut slow), Ok(()));

    let mut slower = connect(&collector.helper);
    sent.store(0, Ordering::SeqCst);
    thread::scope(|scope| {
        let dripping = scope.spawn(|| drip(&mut slower, 400));
        while sent.load(Ordering::SeqCst) == 0 {
            thread::sleep(Duration::from_millis(1));
        }
        // While it drips, another is served.
        let mut other = collector.helper();
        let answer = tell(&mut other, &said(1, 1, Event::SessionStarted));
        assert_eq!(answer.unwrap(), KEPT);
        // Its limit is not over yet, so the other did not wait for that.
        assert!(!dripping.is_finished());
        assert!(sent.load(Ordering::SeqCst) < 5);
    });
    assert!(closed(&mut slower));
    collector.stop();
}

#[test]
fn what_is_not_a_message_is_refused_and_ends_the_connection() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    for bytes in [&[0, 0, 0, 0][..], &[255, 255, 255, 255], &[0, 0, 0, 1, 99]] {
        let mut peer = collector.helper();
        peer.write_all(bytes).unwrap();
        let answer = read_answer(&mut peer).unwrap();
        assert_eq!(answer, Answer::Refused(Why::Invalid), "{bytes:?}");
        assert!(closed(&mut peer));
    }
    collector.stop();
    assert_eq!(folder.report().records, 2);
}

#[test]
fn one_who_connects_many_times_keeps_only_its_own_places() {
    let folder = Folder::new();
    let limits = Limits {
        helpers: 1,
        launchers: 3,
        each_user: 2,
        ..patient()
    };
    let collector = try_start(&folder, limits).unwrap();
    let busy = Answer::Refused(Why::Busy);
    let held: Vec<_> = (0..2).map(|_| collector.launcher(USER)).collect();
    assert!(held.iter().all(|(_, answer)| *answer == KEPT));
    for _ in 0..50 {
        assert_eq!(collector.launcher(USER).1, busy);
    }
    let second = collector.launcher(USER + 1);
    assert_eq!(second.1, KEPT);
    assert_eq!(collector.launcher(USER + 2).1, busy);
    // No user takes a place of the helper's.
    let mut helper = collector.helper();
    let started = said(1, 1, Event::SessionStarted);
    assert_eq!(tell(&mut helper, &started).unwrap(), KEPT);
    let mut extra = collector.helper();
    assert_eq!(tell(&mut extra, &started).unwrap(), busy);
    // A place that is given up can be taken again.
    drop(held);
    let begun = Instant::now();
    while collector.launcher(USER).1 != KEPT {
        assert!(begun.elapsed() < Duration::from_secs(30));
        thread::sleep(Duration::from_millis(10));
    }
    collector.stop();
}

#[test]
fn a_stop_ends_with_the_collectors_own_record() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    let acknowledged = Arc::new(AtomicUsize::new(0));
    let sending: Vec<_> = (1..=4u128)
        .map(|n| {
            let mut helper = collector.helper();
            let acknowledged = acknowledged.clone();
            thread::spawn(move || {
                for sequence in 2.. {
                    let event = said(
                        n << 64 | u128::from(sequence),
                        sequence,
                        outcome(sequence, 7),
                    );
                    match tell(&mut helper, &event) {
                        Ok(Answer::Kept) => acknowledged.fetch_add(1, Ordering::SeqCst),
                        Ok(Answer::Refused(Why::Stopping)) | Err(_) => break,
                        Ok(other) => panic!("{other:?}"),
                    };
                }
            })
        })
        .collect();
    // One peer in the middle of a message does not put the stop off.
    let mut half = collector.helper();
    half.write_all(&[0, 0]).unwrap();
    while acknowledged.load(Ordering::SeqCst) < 40 {
        thread::sleep(Duration::from_millis(1));
    }
    let begun = Instant::now();
    collector.stop();
    assert!(begun.elapsed() < Duration::from_secs(4));
    sending.into_iter().for_each(|t| t.join().unwrap());

    // Every record that was stored was acknowledged, and the end is last.
    let acknowledged = acknowledged.load(Ordering::SeqCst);
    let records = folder.records();
    assert_eq!(records.len(), acknowledged + 2);
    let last = &records[records.len() - 1];
    assert_eq!(last["event_type"], "producer.epoch_closed");
    assert_eq!(last["producer"]["role"], "collector");
    assert!(folder.report().collector_without_end().is_none());
}

#[test]
fn each_run_names_the_one_before() {
    let folder = Folder::new();
    try_start(&folder, patient()).unwrap().stop();
    let collector = try_start(&folder, patient()).unwrap();
    assert!(collector.running.found.as_ref().unwrap().complete());
    collector.stop();
    let records = folder.records();
    let previous = &records[2]["body"]["previous_epoch"]["value"];
    assert_eq!(previous["epoch"], records[0]["producer"]["epoch"]);
    assert_eq!(previous["last_sequence"], 2);
    assert!(folder.report().complete());
}

#[test]
fn an_end_in_the_middle_of_a_record_is_reported() {
    let folder = Folder::new();
    try_start(&folder, patient()).unwrap().stop();
    let segment = folder.store().join("segment-0000000000000001");
    let bytes = fs::read(&segment).unwrap();
    // As if it had been killed while writing its end.
    fs::write(&segment, &bytes[..bytes.len() - 10]).unwrap();
    let collector = try_start(&folder, patient()).unwrap();
    let found = collector.running.found.as_ref().unwrap();
    assert!(found.collector_without_end().is_some());
    assert_eq!(found.interrupted.len(), 1);
    collector.stop();
    let report = folder.report();
    assert!(!report.complete());
    assert_eq!((report.sessions.len(), report.records), (2, 3));
    assert_eq!(report.sessions.iter().filter(|s| !s.closed).count(), 1);
}

#[test]
fn a_store_that_is_not_understood_is_left_as_it_is() {
    let folder = Folder::new();
    let format = folder.store().join("format");
    for missing in [false, true] {
        match missing {
            false => fs::write(&format, "another format\n").unwrap(),
            true => fs::remove_dir_all(folder.store()).unwrap(),
        }
        let collector = try_start(&folder, patient()).unwrap();
        assert!(collector.running.found.is_none());
        let mut helper = collector.helper();
        let started = said(1, 1, Event::SessionStarted);
        let answer = tell(&mut helper, &started).unwrap();
        assert_eq!(answer, Answer::Refused(Why::StoreUnknown));
        collector.stop();
        match missing {
            false => assert_eq!(fs::read(&format).unwrap(), b"another format\n"),
            // A deleted store does not come back empty.
            true => assert!(!folder.store().exists()),
        }
    }
}

#[test]
fn a_second_collector_does_not_start() {
    let folder = Folder::new();
    let first = try_start(&folder, patient()).unwrap();
    let elsewhere = Folder::new();
    let (sockets, _, _) = sockets(&elsewhere);
    let user_of: UserOf = Box::new(|_| Ok(ROOT));
    let host = Label::new("host-fixture").unwrap();
    let second = start(
        &folder.store(),
        folder.evidence(),
        sockets,
        host,
        user_of,
        patient(),
    );
    assert!(matches!(second, Err(Error::InUse)));
    first.stop();
}

#[test]
fn a_stop_waits_for_an_answer_that_is_being_written() {
    let folder = Folder::new();
    let limits = Limits {
        message: Duration::from_secs(3),
        ..patient()
    };
    let collector = try_start(&folder, limits).unwrap();
    // A peer that sends one message over and over and reads no answer, until
    // the collector can write no more of them and so reads no more.
    let mut deaf = collector.helper();
    deaf.set_nonblocking(true).unwrap();
    let message = encode(&said(1, 1, Event::SessionStarted)).unwrap();
    // `at` keeps the messages whole when only a part of one is taken.
    let (mut at, mut refused) = (0, 0);
    while refused < 3 {
        match deaf.write(&message[at..]) {
            Ok(taken) => (at, refused) = ((at + taken) % message.len(), 0),
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::WouldBlock);
                refused += 1;
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    // The stop is over only when that write has given up.
    let begun = Instant::now();
    collector.stop();
    let took = begun.elapsed();
    assert!(took > limits.message / 3, "{took:?}");
    assert!(took < limits.message * 3, "{took:?}");
}

const READ: Rights = Rights {
    read: true,
    write: false,
};
const REFUSED: Answer = Answer::Refused(Why::NotDecided);

/// A committed grant for request 0x100 that lasts, under the policy of
/// [`intent`].
fn grant() -> Decision {
    let holder = |subject| Holder {
        subject,
        sandbox: subject + 1,
    };
    Decision {
        request_id: 0x100,
        input: Label::new("source").unwrap(),
        requester: holder(0x201),
        recipient: holder(0x203),
        parent: 0x301,
        grant_id: 0x302,
        resource: Some(0x401),
        requested: READ,
        requested_delegable: Rights::default(),
        requested_expires_at_ms: u64::MAX,
        decided_at_ms: Some(1),
        generation: 1,
        policy_revision: Some([0xa1; 32]),
        rules: vec![Label::new("rule-read").unwrap()],
        correlation: Correlation::NotSupplied,
        verdict: Verdict::Granted {
            held: READ,
            expires_at_ms: u64::MAX,
            committed: true,
        },
    }
}

/// The event ID of one of a user's records.
fn id(user: u32, n: u64) -> u128 {
    u128::from(user) << 64 | u128::from(n)
}

/// Sends a user's decision as their launcher's record `n`.
fn decide(launcher: &mut UnixStream, user: u32, n: u64, decision: Decision) -> Answer {
    let event = Event::Decision(Box::new(decision));
    tell(launcher, &said(id(user, n), n, event)).unwrap()
}

/// The helper's intent for `USER`'s request 0x100, as its record `n`.
fn intent(helper: &mut UnixStream, n: u64, decisions: &[u128]) -> Answer {
    intent_of(helper, n, Some(0x301), decisions)
}

/// The same, naming `parent`.
fn intent_of(helper: &mut UnixStream, n: u64, parent: Option<u128>, decisions: &[u128]) -> Answer {
    intent_to_run(helper, n, parent, decisions, &["/probe"])
}

/// The same, to run `command`.
fn intent_to_run(
    helper: &mut UnixStream,
    n: u64,
    parent: Option<u128>,
    decisions: &[u128],
    command: &[&str],
) -> Answer {
    let command = command.iter().map(|a| (*a).to_owned()).collect();
    let Event::Outcome { launch, .. } = outcome(n, 0) else {
        unreachable!()
    };
    let event = Event::Intent {
        launch: Launched {
            parent,
            rules: vec![Label::new("rule-read").unwrap()],
            ..launch
        },
        profile: Label::new("explorer").unwrap(),
        decisions: decisions.to_vec(),
        command: Redacted::of(&Command::new(command).unwrap()),
        limits: LIMITS,
    };
    tell(helper, &said(u128::from(n) << 32, n, event)).unwrap()
}

/// What an intent of these tests may use. No test here looks at it.
const LIMITS: zcage_protocol::message::Limits = zcage_protocol::message::Limits {
    cpu_thousandths: 1_000,
    memory_bytes: 1 << 28,
    processes: 64,
    scratch_bytes: 1 << 26,
    wall_ms: 60_000,
    input_bytes: 1 << 20,
    input_entries: 100,
};

/// A connection of the helper's that the collector has answered.
fn started_helper(collector: &Collector) -> UnixStream {
    let mut helper = collector.helper();
    let started = said(1, 1, Event::SessionStarted);
    assert_eq!(tell(&mut helper, &started).unwrap(), KEPT);
    helper
}

/// SEC-AUD-006: the token is made up, and put together here.
#[test]
fn a_credential_on_a_command_line_is_in_no_file_of_the_store() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    let mut helper = started_helper(&collector);
    let (mut mine, _) = collector.launcher(USER);
    assert_eq!(decide(&mut mine, USER, 2, grant()), KEPT);
    let token = format!("ghp_{}", "a1B2".repeat(9));
    let command = ["/probe", token.as_str(), "kept-argument"];
    let answer = intent_to_run(&mut helper, 2, Some(0x301), &[id(USER, 2)], &command);
    assert_eq!(answer, KEPT);
    drop((helper, mine));
    collector.stop();

    let mut held = Vec::new();
    for folder in [folder.store(), folder.0.join("ev")] {
        for entry in fs::read_dir(folder).unwrap() {
            held.extend(fs::read(entry.unwrap().path()).unwrap());
        }
    }
    let has = |text: &str| held.windows(text.len()).any(|w| w == text.as_bytes());
    // Neither is in the clear anywhere, the kept one because it is encrypted.
    assert!(!has("kept-argument"));
    assert!(!has(&token));
}

#[test]
fn an_intent_is_taken_only_for_grants_that_allow_it() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    let mut helper = started_helper(&collector);
    let (mut mine, _) = collector.launcher(USER);
    let (mut theirs, _) = collector.launcher(1002);
    let verdict = |expires_at_ms, committed| Verdict::Granted {
        held: READ,
        expires_at_ms,
        committed,
    };
    let second = Decision {
        input: Label::new("notes").unwrap(),
        ..grant()
    };
    let holder = |subject, sandbox| Decision {
        recipient: Holder { subject, sandbox },
        input: Label::new("other").unwrap(),
        ..grant()
    };
    let other_request = Decision {
        request_id: 0x999,
        ..grant()
    };
    let other_policy = Decision {
        policy_revision: Some([0xb2; 32]),
        ..grant()
    };
    let expired = Decision {
        verdict: verdict(2, true),
        ..grant()
    };
    let not_committed = Decision {
        verdict: verdict(u64::MAX, false),
        ..grant()
    };
    assert_eq!(decide(&mut theirs, 1002, 2, grant()), KEPT);
    // The expired one comes last: the next grant kept would drop it, and the
    // check of its time would not be reached.
    for (n, decision) in (2..).zip([
        grant(),
        second,
        other_request,
        other_policy,
        not_committed,
        expired,
        grant(),
        holder(0x999, 0x204),
        holder(0x203, 0x999),
    ]) {
        assert_eq!(decide(&mut mine, USER, n, decision), KEPT);
    }
    let stored = folder.records().len();
    for (name, decisions) in [
        ("no record of it", vec![id(USER, 99)]),
        ("another user's", vec![id(1002, 2)]),
        ("for another request", vec![id(USER, 4)]),
        ("under another policy", vec![id(USER, 5)]),
        ("not committed", vec![id(USER, 6)]),
        ("expired", vec![id(USER, 7)]),
        ("one of two", vec![id(USER, 2), id(USER, 99)]),
        ("two for one input", vec![id(USER, 2), id(USER, 8)]),
        ("another workload's", vec![id(USER, 9)]),
        ("another sandbox's", vec![id(USER, 10)]),
    ] {
        assert_eq!(intent(&mut helper, 2, &decisions), REFUSED, "{name}");
    }
    assert_eq!(folder.records().len(), stored, "a refused intent was kept");
    assert_eq!(intent(&mut helper, 2, &[id(USER, 2), id(USER, 3)]), KEPT);
    collector.stop();
}

#[test]
fn a_decision_under_a_disputed_id_allows_nothing() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    let mut helper = started_helper(&collector);
    let (mut mine, _) = collector.launcher(USER);
    let other = Decision {
        grant_id: 0x999,
        ..grant()
    };
    assert_eq!(decide(&mut mine, USER, 2, grant()), KEPT);
    assert_eq!(decide(&mut mine, USER, 2, other), Answer::Conflicting);
    assert_eq!(intent(&mut helper, 2, &[id(USER, 2)]), REFUSED);
    // Sending either again does not settle it, also after a restart.
    let other = Decision {
        grant_id: 0x999,
        ..grant()
    };
    assert_eq!(decide(&mut mine, USER, 2, grant()), KEPT);
    assert_eq!(decide(&mut mine, USER, 2, other), KEPT);
    assert_eq!(intent(&mut helper, 2, &[id(USER, 2)]), REFUSED);
    drop((mine, helper));
    collector.stop();
    let collector = try_start(&folder, patient()).unwrap();
    let (mut mine, _) = collector.launcher(USER);
    assert_eq!(decide(&mut mine, USER, 2, grant()), KEPT);
    let mut helper = collector.helper();
    assert_eq!(intent(&mut helper, 2, &[id(USER, 2)]), REFUSED);
    collector.stop();
}

#[test]
fn a_restarted_collector_has_no_grant_until_it_is_sent_again() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    let (mut mine, _) = collector.launcher(USER);
    assert_eq!(decide(&mut mine, USER, 2, grant()), KEPT);
    drop(mine);
    collector.stop();
    let collector = try_start(&folder, patient()).unwrap();
    let mut helper = collector.helper();
    assert_eq!(intent(&mut helper, 2, &[id(USER, 2)]), REFUSED);
    let (mut mine, _) = collector.launcher(USER);
    assert_eq!(decide(&mut mine, USER, 2, grant()), KEPT);
    assert_eq!(intent(&mut helper, 2, &[id(USER, 2)]), KEPT);
    collector.stop();
}

/// SEC-AUD-002: an intent whose answer was lost is in the store, so sending it
/// again says so, though its grant is no longer enough for a new one.
#[test]
fn a_stored_intent_sent_again_is_kept() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    let mut helper = started_helper(&collector);
    let (mut mine, _) = collector.launcher(USER);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let expires_at_ms = u64::try_from(now.as_millis()).unwrap() + 5000;
    let short_lived = Decision {
        verdict: Verdict::Granted {
            held: READ,
            expires_at_ms,
            committed: true,
        },
        ..grant()
    };
    assert_eq!(decide(&mut mine, USER, 2, short_lived), KEPT);
    assert_eq!(intent(&mut helper, 2, &[id(USER, 2)]), KEPT);
    let stored = folder.records().len();
    while u128::from(expires_at_ms)
        >= SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
    {
        thread::sleep(Duration::from_millis(100));
    }
    // A new one is refused, and the stored one is not.
    assert_eq!(intent(&mut helper, 3, &[id(USER, 2)]), REFUSED);
    assert_eq!(intent(&mut helper, 2, &[id(USER, 2)]), KEPT);
    assert_eq!(folder.records().len(), stored);
    drop((mine, helper));
    collector.stop();

    // After a restart the collector has no grant, and still has the intent.
    let collector = try_start(&folder, patient()).unwrap();
    let mut helper = collector.helper();
    assert_eq!(intent(&mut helper, 2, &[id(USER, 2)]), KEPT);
    let intents = folder.records();
    let intents = intents
        .iter()
        .filter(|r| r["event_type"] == "launch.intent");
    assert_eq!(intents.count(), 1);
    collector.stop();
}

/// SEC-AUD-002: an intent names the parent that its decisions share, and none
/// if they name different ones.
#[test]
fn an_intent_names_the_parent_of_its_decisions_or_none() {
    let folder = Folder::new();
    let collector = try_start(&folder, patient()).unwrap();
    let mut helper = started_helper(&collector);
    let (mut mine, _) = collector.launcher(USER);
    let input = |name, parent| Decision {
        input: Label::new(name).unwrap(),
        parent,
        ..grant()
    };
    assert_eq!(decide(&mut mine, USER, 2, input("source", 0x301)), KEPT);
    assert_eq!(decide(&mut mine, USER, 3, input("notes", 0x301)), KEPT);
    assert_eq!(decide(&mut mine, USER, 4, input("other", 0x302 + 1)), KEPT);
    let same = [id(USER, 2), id(USER, 3)];
    let differ = [id(USER, 2), id(USER, 4)];
    let mixed = [id(USER, 2), id(USER, 3), id(USER, 4)];
    for (name, parent, decisions) in [
        ("shared, and not named", None, &same[..]),
        ("shared, and another named", Some(0x303), &same[..]),
        ("different, and one named", Some(0x301), &differ[..]),
        ("different, and the other named", Some(0x303), &differ[..]),
        ("two of three share one", Some(0x301), &mixed[..]),
    ] {
        assert_eq!(
            intent_of(&mut helper, 2, parent, decisions),
            REFUSED,
            "{name}"
        );
    }
    assert_eq!(intent_of(&mut helper, 2, Some(0x301), &same), KEPT);
    assert_eq!(intent_of(&mut helper, 3, None, &differ), KEPT);
    assert_eq!(intent_of(&mut helper, 4, None, &mixed), KEPT);
    collector.stop();
}

//! SEC-AUD-002 and SEC-AUD-005: a message of a launch is in its file before it
//! is sent, goes out again as it was until the collector has it, and no call
//! waits past its deadline. The collector is the real one where what it does
//! matters, and a made-up one where an answer is lost, late or wrong. Nothing
//! here runs as root: the collector is told that its helper's peer is.
#![cfg(target_os = "linux")]

mod collector;

use collector::{DECISION, Ground, PATIENT, REQUEST, USER, made_up, now};

use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, connect, listen, socket};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use zcage_helper::delivery::{Collector, NotSaid};
use zcage_helper::launch_file::{Disk, LaunchFile};
use zcage_helper::launch_state::Entry;
use zcage_protocol::message::audit::{
    Answer, Correlation, Event, Launched, Outcome, Redacted, Why, encode_answer,
};
use zcage_protocol::message::{Command, Label};

const EPOCH: u128 = 0x900;
const INTENT: u128 = 0x102;
/// And short enough to wait for, where nobody does.
const SHORT: Duration = Duration::from_millis(400);

fn launched() -> Launched {
    Launched {
        request_id: REQUEST,
        caller: USER,
        parent: Some(0x301),
        workload: 0x203,
        sandbox: 0x204,
        gvisor: Label::new("release-fixture").unwrap(),
        policy_revision: [0xa1; 32],
        rules: vec![Label::new("rule-read").unwrap()],
    }
}

fn intent() -> Event {
    Event::Intent {
        launch: launched(),
        profile: Label::new("explorer").unwrap(),
        decisions: vec![DECISION],
        command: Redacted::of(&Command::new(vec!["/probe".to_owned()]).unwrap()),
        limits: zcage_protocol::message::Limits {
            cpu_thousandths: 1_000,
            memory_bytes: 1 << 28,
            processes: 64,
            scratch_bytes: 1 << 26,
            wall_ms: 60_000,
            input_bytes: 1 << 20,
            input_entries: 100,
        },
    }
}

fn outcome(outcome: Outcome) -> Event {
    Event::Outcome {
        launch: launched(),
        intent: INTENT,
        outcome,
    }
}

fn say<D: Disk>(
    to: &Collector,
    file: &mut LaunchFile<D>,
    id: u128,
    event: Event,
) -> Result<(), NotSaid> {
    to.say(file, id, EPOCH, now(), event)
}

/// How many messages of a launch the collector does not have.
fn waiting<D: Disk>(file: &LaunchFile<D>) -> usize {
    file.state().to_do().send.len()
}

#[test]
fn a_whole_launch_is_kept_message_by_message() {
    let ground = Ground::new();
    let running = ground.collector();
    ground.decide();
    let socket = ground.helper();
    let to = Collector {
        socket: &socket,
        within: PATIENT,
    };
    let mut file = ground.file();
    let started = now();
    let events = [
        (1, Event::SessionStarted),
        (INTENT, intent()),
        (
            3,
            Event::WorkloadStarted {
                launch: launched(),
                intent: INTENT,
                started,
            },
        ),
        (
            4,
            Event::TimeLimit {
                launch: launched(),
                intent: INTENT,
            },
        ),
        (
            5,
            outcome(Outcome::TimeLimit {
                started,
                ended: started,
                cancellation: Some(4),
            }),
        ),
        (6, Event::SessionClosed),
    ];
    for (id, event) in events {
        say(&to, &mut file, id, event).unwrap();
        assert_eq!(waiting(&file), 0, "{id}");
        if id == INTENT {
            // What the file must hold before a task may be started.
            file.add(&Entry::Starting(started)).unwrap();
        }
    }
    running.stop().unwrap();
    let report = ground.report();
    // Six, the decision, and the start and end of the collector's own session.
    assert_eq!(report.records, 9, "{report:?}");
    assert!(report.open_intents.is_empty(), "{report:?}");
    assert!(report.conflicts.is_empty(), "{report:?}");
}

#[test]
fn the_true_outcome_can_follow_one_that_is_unresolved() {
    let ground = Ground::new();
    let running = ground.collector();
    ground.decide();
    let socket = ground.helper();
    let to = Collector {
        socket: &socket,
        within: PATIENT,
    };
    let mut file = ground.file();
    let started = now();
    say(&to, &mut file, 1, Event::SessionStarted).unwrap();
    say(&to, &mut file, INTENT, intent()).unwrap();
    file.add(&Entry::Starting(started)).unwrap();
    let unresolved = outcome(Outcome::Unresolved {
        started,
        cancellation: None,
    });
    say(&to, &mut file, 3, unresolved).unwrap();
    // The session stays open for it.
    assert!(file.state().to_do().outcome.is_some());
    let gone = outcome(Outcome::Unknown {
        started,
        ended: started,
    });
    say(&to, &mut file, 4, gone).unwrap();
    say(&to, &mut file, 5, Event::SessionClosed).unwrap();
    running.stop().unwrap();
    assert!(ground.report().open_intents.is_empty());
}

#[test]
fn what_did_not_arrive_goes_first_when_the_collector_is_back() {
    let ground = Ground::new();
    let socket = ground.helper();
    let to = Collector {
        socket: &socket,
        within: PATIENT,
    };
    let mut file = ground.file();
    // No collector yet: in the file, and not arrived.
    let said = say(&to, &mut file, 1, Event::SessionStarted);
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    assert_eq!(waiting(&file), 1);
    let running = ground.collector();
    say(&to, &mut file, 2, Event::SessionClosed).unwrap();
    assert_eq!(waiting(&file), 0);
    running.stop().unwrap();
    let report = ground.report();
    assert_eq!(report.records, 4, "{report:?}");
    assert!(report.missing.is_empty(), "{report:?}");
}

#[test]
fn an_intent_that_is_refused_for_good_is_dropped_and_frees_its_number() {
    let ground = Ground::new();
    let running = ground.collector();
    // Nothing has decided what the intent names.
    let socket = ground.helper();
    let to = Collector {
        socket: &socket,
        within: PATIENT,
    };
    let mut file = ground.file();
    say(&to, &mut file, 1, Event::SessionStarted).unwrap();
    let said = say(&to, &mut file, INTENT, intent());
    assert!(matches!(said, Err(NotSaid::Refused(_))), "{said:?}");
    assert_eq!(file.state().next_sequence(), 2);
    assert_eq!(file.state().to_do().outcome, None);
    say(&to, &mut file, 3, Event::SessionClosed).unwrap();
    running.stop().unwrap();
    let report = ground.report();
    assert_eq!(report.records, 4, "{report:?}");
}

/// SEC-AUD-006: no evidence, no launch. SEC-RES-004: and no launch whose
/// evidence its user's allowance has no room for.
#[test]
fn an_intent_refused_for_evidence_or_allowance_is_dropped_too() {
    for why in [
        Why::EvidenceUnavailable,
        Why::OverLimit(70),
        Why::StorePartFull,
        Why::AuditQuota,
    ] {
        let ground = Ground::new();
        let asked = AtomicUsize::new(0);
        let _messages = made_up(&ground, move |stream| {
            let answer = match asked.fetch_add(1, Ordering::Relaxed) {
                0 => Answer::Kept,
                _ => Answer::Refused(why),
            };
            stream.write_all(&encode_answer(answer))
        });
        let socket = ground.helper();
        let to = Collector {
            socket: &socket,
            within: PATIENT,
        };
        let mut file = ground.file();
        say(&to, &mut file, 1, Event::SessionStarted).unwrap();
        let said = say(&to, &mut file, INTENT, intent());
        assert!(matches!(said, Err(NotSaid::Refused(_))), "{why:?} {said:?}");
        assert_eq!(file.state().next_sequence(), 2, "{why:?}");
        assert_eq!(waiting(&file), 0, "{why:?}");
    }
}

#[test]
fn a_message_whose_id_is_taken_arrived_and_is_disputed() {
    let ground = Ground::new();
    let running = ground.collector();
    let socket = ground.helper();
    let to = Collector {
        socket: &socket,
        within: PATIENT,
    };
    let mut file = ground.file();
    say(&to, &mut file, 1, Event::SessionStarted).unwrap();
    let said = say(&to, &mut file, 1, Event::SessionClosed);
    // The launch's file takes no ID twice, so the same ID comes from elsewhere.
    assert!(matches!(said, Err(NotSaid::File(_))), "{said:?}");

    let other = Ground::new();
    let mut second = other.file();
    let said = say(&to, &mut second, 1, Event::SessionStarted);
    assert!(matches!(said, Err(NotSaid::Disputed)), "{said:?}");
    assert_eq!(waiting(&second), 0);
    running.stop().unwrap();
    assert_eq!(ground.report().conflicts.len(), 1);
}

#[test]
fn a_message_goes_out_again_byte_for_byte_after_its_answer_is_lost() {
    let ground = Ground::new();
    let messages = made_up(&ground, |_| Ok(()));
    let socket = ground.helper();
    let to = Collector {
        socket: &socket,
        within: PATIENT,
    };
    let mut file = ground.file();
    let said = say(&to, &mut file, 1, Event::SessionStarted);
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    assert!(matches!(to.send(&mut file), Err(NotSaid::NotYet(_))));
    // A later message waits behind it.
    let said = say(&to, &mut file, 2, Event::SessionClosed);
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    assert_eq!(waiting(&file), 2);
    let taken: Vec<Vec<u8>> = messages.try_iter().collect();
    assert_eq!(taken.len(), 3);
    assert!(taken.windows(2).all(|two| two[0] == two[1]), "{taken:?}");
}

#[test]
fn no_refusal_but_of_an_intent_drops_anything() {
    for why in [
        Why::NotDecided,
        Why::EvidenceUnavailable,
        Why::OverLimit(70),
        Why::StorePartFull,
        Why::Stopping,
        Why::NotKept,
        Why::Invalid,
    ] {
        let ground = Ground::new();
        let answer = encode_answer(Answer::Refused(why));
        let _messages = made_up(&ground, move |stream| stream.write_all(&answer));
        let socket = ground.helper();
        let to = Collector {
            socket: &socket,
            within: PATIENT,
        };
        let mut file = ground.file();
        let said = say(&to, &mut file, 1, Event::SessionStarted);
        assert!(matches!(said, Err(NotSaid::NotYet(_))), "{why:?} {said:?}");
        assert_eq!(waiting(&file), 1, "{why:?}");
    }
}

#[test]
fn a_call_ends_at_its_deadline_whatever_the_collector_does_not_do() {
    let silent = |stream: &mut UnixStream| {
        // Until the other side gives up.
        stream.read(&mut [0]).map(drop)
    };
    let drip = |stream: &mut UnixStream| {
        for byte in encode_answer(Answer::Kept) {
            thread::sleep(SHORT / 2);
            stream.write_all(&[byte])?;
        }
        Ok(())
    };
    type Answering = fn(&mut UnixStream) -> io::Result<()>;
    for (name, answer) in [("silent", silent as Answering), ("drip", drip as Answering)] {
        let ground = Ground::new();
        let _messages = made_up(&ground, answer);
        let socket = ground.helper();
        let to = Collector {
            socket: &socket,
            within: SHORT,
        };
        let mut file = ground.file();
        let since = Instant::now();
        let said = say(&to, &mut file, 1, Event::SessionStarted);
        assert!(matches!(said, Err(NotSaid::NotYet(_))), "{name} {said:?}");
        let took = since.elapsed();
        assert!(took >= SHORT && took < SHORT * 3, "{name} {took:?}");
    }
}

#[test]
fn one_deadline_covers_all_that_a_call_sends() {
    let ground = Ground::new();
    // Each answer comes within the time, and two do not.
    let _messages = made_up(&ground, |stream| {
        thread::sleep(SHORT * 3 / 4);
        stream.write_all(&encode_answer(Answer::Kept))
    });
    let socket = ground.helper();
    let mut file = ground.file();
    let gone = ground.0.join("nothing-here");
    let nowhere = Collector {
        socket: &gone,
        within: SHORT,
    };
    assert!(say(&nowhere, &mut file, 1, Event::SessionStarted).is_err());
    let to = Collector {
        socket: &socket,
        within: SHORT,
    };
    let said = say(&to, &mut file, 2, Event::SessionClosed);
    assert!(matches!(said, Err(NotSaid::NotYet(_))), "{said:?}");
    assert_eq!(waiting(&file), 1);
}

/// A listener that accepts nobody, with its queue full.
fn full(path: &Path) -> (OwnedFd, Vec<OwnedFd>) {
    let stream = || socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    let address = SocketAddrUnix::new(path).unwrap();
    let listener = stream();
    bind(&listener, &address).unwrap();
    listen(&listener, 0).unwrap();
    // Linux takes one more than the queue's length.
    let first = stream();
    connect(&first, &address).unwrap();
    (listener, vec![first])
}

#[test]
fn a_collector_that_accepts_nobody_holds_no_call_past_its_deadline() {
    let ground = Ground::new();
    let _held = full(&ground.helper());
    let socket = ground.helper();
    let (done, finished) = mpsc::channel();
    let mut file = ground.file();
    thread::spawn(move || {
        let to = Collector {
            socket: &socket,
            within: SHORT,
        };
        let since = Instant::now();
        let said = say(&to, &mut file, 1, Event::SessionStarted);
        let _ = done.send((matches!(said, Err(NotSaid::NotYet(_))), since.elapsed()));
    });
    let (not_yet, took) = finished.recv_timeout(PATIENT).expect("it never gave up");
    assert!(not_yet);
    assert!(took >= SHORT && took < SHORT * 3, "{took:?}");
}

/// A file on which every write after the first `good` fails.
struct Failing {
    file: File,
    good: AtomicUsize,
}

impl Disk for Failing {
    fn put(&self, bytes: &[u8], at: u64) -> io::Result<()> {
        let left = self.good.load(Ordering::SeqCst);
        if left == 0 {
            return Err(io::Error::other("no room"));
        }
        self.good.store(left - 1, Ordering::SeqCst);
        self.file.put(bytes, at)
    }

    fn cut(&self, length: u64) -> io::Result<()> {
        self.file.cut(length)
    }

    fn sync(&self) -> io::Result<()> {
        Disk::sync(&self.file)
    }
}

#[test]
fn nothing_is_sent_that_is_not_in_the_file() {
    let ground = Ground::new();
    let messages = made_up(&ground, |stream| {
        stream.write_all(&encode_answer(Answer::Kept))
    });
    let socket = ground.helper();
    let to = Collector {
        socket: &socket,
        within: PATIENT,
    };
    // As the file of a launch with nothing sent yet, on a disk that fails.
    let state = ground.file().state().clone();
    let disk = |good| Failing {
        file: File::create(ground.0.join(format!("failing-{good}"))).unwrap(),
        good: AtomicUsize::new(good),
    };
    let place = zcage_helper::launch_file::Place {
        at: 0,
        sum: [0; 32],
    };
    let mut none = LaunchFile::new(disk(0), state.clone(), place);
    let said = say(&to, &mut none, 1, Event::SessionStarted);
    assert!(matches!(said, Err(NotSaid::File(_))), "{said:?}");
    assert_eq!(messages.try_iter().count(), 0);
    // The answer arrives, and cannot be noted: sent, and to be sent again.
    let mut once = LaunchFile::new(disk(1), state, place);
    let said = say(&to, &mut once, 1, Event::SessionStarted);
    assert!(matches!(said, Err(NotSaid::File(_))), "{said:?}");
    assert_eq!(messages.try_iter().count(), 1);
    assert_eq!(waiting(&once), 1);
}

#[test]
fn a_decision_is_not_the_helpers_to_send() {
    let ground = Ground::new();
    let socket = ground.helper();
    let to = Collector {
        socket: &socket,
        within: SHORT,
    };
    let mut file = ground.file();
    let decision = Event::Refusal(Box::new(zcage_protocol::message::audit::Refusal {
        request_id: REQUEST,
        reason: zcage_protocol::message::audit::Refused::InvalidRequest,
        profile: None,
        correlation: Correlation::NotSupplied,
        parent: None,
        workload: None,
        sandbox: None,
        policy_revision: None,
        rules: Vec::new(),
        detail: None,
    }));
    let said = say(&to, &mut file, 1, decision);
    assert!(matches!(said, Err(NotSaid::File(_))), "{said:?}");
    assert_eq!(waiting(&file), 0);
}

/// SEC-PLAT-002: the look before a launch, which leaves no record.
#[test]
fn a_look_at_the_collector_only_greets() {
    let ground = Ground::new();
    let helper = ground.helper();
    let there = |within| {
        let socket = &helper;
        Collector { socket, within }.is_there()
    };
    assert!(!there(SHORT), "nobody has made the socket");
    // The collector's own records of a start and an end, where nobody looks.
    ground.collector().stop().unwrap();
    let own = ground.report().records;
    let running = ground.collector();
    assert!(there(PATIENT) && there(PATIENT));
    running.stop().unwrap();
    assert_eq!(ground.report().records, 2 * own);

    // Somebody listens there and never greets.
    let _ = fs::remove_file(&helper);
    let _silent = UnixListener::bind(&helper).unwrap();
    let since = Instant::now();
    assert!(!there(SHORT));
    assert!(since.elapsed() < SHORT * 5, "{:?}", since.elapsed());
}

/// SEC-RES-004: after a start of the computer the helper says that it has
/// recovered. Without a collector nothing has heard it.
#[test]
fn the_collector_is_told_of_a_recovery() {
    let ground = Ground::new();
    let socket = ground.helper();
    let to = Collector {
        socket: &socket,
        within: PATIENT,
    };
    assert!(matches!(to.recovered(), Err(NotSaid::NotYet(_))));
    let running = ground.collector();
    to.recovered().unwrap();
    running.stop().unwrap();
}

//! A real collector for the tests, in a folder of its own. Nothing runs as root:
//! the collector is told that its helper's peer is.
#![allow(dead_code)]

use serde_json::Value;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zcage_audit_collector::evidence::{Evidence, Files, Keys};
use zcage_audit_collector::service::{Limits, Running, Sockets, UserOf, start_limited};
use zcage_audit_collector::usage::{Allowances, init};
use zcage_audit_store::{Report, Store, check};
use zcage_helper::launch_file::{Folder, LaunchFile};
use zcage_helper::launch_state::{Opened, UnitGroup};
use zcage_helper::stops::Stops;
use zcage_protocol::message::audit::{
    Answer, Connection, Correlation, Decision, Event, Said, Sent, Verdict, encode_answer, read_sent,
};
use zcage_protocol::message::{Holder, Label, Rights, read_greeting, write_greeting};

pub const USER: u32 = 1001;
pub const REQUEST: u128 = 0x100;
pub const DECISION: u128 = 0x101;
/// Long enough for a busy runner, where the collector answers.
pub const PATIENT: Duration = Duration::from_secs(30);

/// A new folder for one test, short, as a socket's path is.
pub struct Ground(pub PathBuf);

impl Ground {
    pub fn new() -> Ground {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("zc-d-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("launches")).unwrap();
        Store::init(&path.join("s")).unwrap();
        Files::init(&path.join("ev")).unwrap();
        Keys::init(&path.join("keys")).unwrap();
        Ground(path)
    }

    pub fn file(&self) -> LaunchFile {
        let folder = Folder::open(&self.0.join("launches")).unwrap();
        folder
            .begin(Opened {
                user: USER,
                request_id: REQUEST,
                session: Label::new("a-session").unwrap(),
                slot: 0,
                group: UnitGroup {
                    unit: "a.service".to_owned(),
                    boot_id: 1,
                    inode: 2,
                },
            })
            .unwrap()
    }

    pub fn helper(&self) -> PathBuf {
        self.0.join("h")
    }

    /// One member's part of the store, with an allowance of 100 KiB a day for
    /// launches. `clock` is the allowances', in seconds.
    pub fn limited(&self, clock: Arc<AtomicU64>) -> Running {
        let folder = self.0.join("usage");
        if !folder.exists() {
            fs::create_dir(&folder).unwrap();
            init(&folder, &self.0.join("s")).unwrap();
        }
        self.started(Some(Allowances {
            folder,
            audit_bytes: (64 << 20) + (800 << 10),
            members: 1,
            boot: 1,
            clock: Box::new(move || Duration::from_secs(clock.load(Ordering::SeqCst))),
            every: Duration::from_secs(3600),
        }))
    }

    pub fn collector(&self) -> Running {
        self.started(None)
    }

    fn started(&self, allowances: Option<Allowances>) -> Running {
        let bound = |name| {
            let path = self.0.join(name);
            let _ = fs::remove_file(&path);
            UnixListener::bind(path).unwrap()
        };
        let sockets = Sockets {
            helper: bound("h"),
            launcher: bound("l"),
        };
        let helper = self.helper();
        let user_of: UserOf = Box::new(move |peer| {
            let at = peer.local_addr()?;
            let root = at.as_pathname() == Some(helper.as_path());
            Ok(if root { 0 } else { USER })
        });
        let host = Label::new("host-fixture").unwrap();
        let evidence = Evidence::at(
            &self.0.join("ev"),
            &self.0.join("keys"),
            &self.0.join("audit.json"),
        );
        let store = self.0.join("s");
        let limits = Limits::default();
        start_limited(&store, evidence, sockets, host, user_of, limits, allowances).unwrap()
    }

    /// The launcher's record of the grant that the intent names.
    pub fn decide(&self) {
        self.decide_as(2, DECISION, "source", [0x301, 0x302, 0x401], "rule-read");
    }

    /// As `decide`, for the grant of one input. `sequence` is the record's place
    /// in the launcher's session.
    pub fn decide_as(
        &self,
        sequence: u64,
        event_id: u128,
        input: &str,
        [parent, grant_id, resource]: [u128; 3],
        rule: &str,
    ) {
        let stream = UnixStream::connect(self.0.join("l")).unwrap();
        let mut launcher = Connection::open(stream).unwrap();
        let holder = |subject| Holder {
            subject,
            sandbox: subject + 1,
        };
        let read = Rights {
            read: true,
            write: false,
        };
        let decision = Decision {
            request_id: REQUEST,
            input: Label::new(input).unwrap(),
            requester: holder(0x201),
            recipient: holder(0x203),
            parent,
            grant_id,
            resource: Some(resource),
            requested: read,
            requested_delegable: Rights::default(),
            requested_expires_at_ms: u64::MAX,
            decided_at_ms: Some(1),
            generation: 1,
            policy_revision: Some([0xa1; 32]),
            rules: vec![Label::new(rule).unwrap()],
            correlation: Correlation::NotSupplied,
            verdict: Verdict::Granted {
                held: read,
                expires_at_ms: u64::MAX,
                committed: true,
            },
        };
        let said = Said {
            event_id,
            epoch: 0x700,
            sequence,
            at: now(),
            event: Event::Decision(Box::new(decision)),
        };
        assert_eq!(launcher.tell(&said).unwrap(), Answer::Kept);
    }

    /// The records in the store that the helper sent.
    pub fn stored(&self) -> Vec<Value> {
        let bytes = fs::read(self.0.join("s/segment-0000000000000001")).unwrap();
        // The segment's header, then each record behind its length, with its sum.
        let mut rest = &bytes[92..];
        let mut records = Vec::new();
        while !rest.is_empty() {
            let length = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let record: Value = serde_json::from_slice(&rest[12..12 + length]).unwrap();
            if record["producer"]["role"] == "supervisor" {
                records.push(record);
            }
            rest = &rest[12 + length + 32..];
        }
        records
    }

    pub fn report(&self) -> Report {
        check(&self.0.join("s")).unwrap()
    }
}

impl Drop for Ground {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A folder of marks that nobody leaves any in.
pub fn no_marks() -> Stops {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("no-marks");
    fs::create_dir_all(&path).unwrap();
    Stops::open(&path).unwrap()
}

pub fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

/// A collector that answers as `answer` says, on the helper's socket. It gives
/// every room itself, and hands on every other message.
pub fn made_up(
    ground: &Ground,
    answer: impl Fn(&mut UnixStream) -> io::Result<()> + Send + 'static,
) -> Receiver<Vec<u8>> {
    let listener = bound(ground);
    let (taken, messages) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            read_greeting(&mut stream).unwrap();
            write_greeting(&mut stream).unwrap();
            while let Some(message) = message_on(&mut stream) {
                if matches!(read_sent(&mut &message[..]), Ok(Sent::Room { .. })) {
                    let _ = stream.write_all(&encode_answer(Answer::Granted));
                    continue;
                }
                let _ = taken.send(message);
                if answer(&mut stream).is_err() {
                    break;
                }
            }
        }
    });
    messages
}

/// As [`made_up`], but `answer` is asked for everything, the room too. It also
/// hears the number of the connection, from 0.
pub fn made_up_of_all(
    ground: &Ground,
    answer: impl Fn(usize, &Sent) -> Option<Answer> + Send + 'static,
) -> Receiver<(usize, Vec<u8>)> {
    let listener = bound(ground);
    let (taken, messages) = mpsc::channel();
    thread::spawn(move || {
        for (number, stream) in listener.incoming().enumerate() {
            let mut stream = stream.unwrap();
            read_greeting(&mut stream).unwrap();
            write_greeting(&mut stream).unwrap();
            while let Some(message) = message_on(&mut stream) {
                let sent = read_sent(&mut &message[..]).unwrap();
                let _ = taken.send((number, message));
                match answer(number, &sent) {
                    Some(answer) => stream.write_all(&encode_answer(answer)).unwrap(),
                    None => break,
                }
            }
        }
    });
    messages
}

fn bound(ground: &Ground) -> UnixListener {
    let path = ground.helper();
    let _ = fs::remove_file(&path);
    UnixListener::bind(path).unwrap()
}

/// The next message with its length, or `None` if there is no more.
fn message_on(stream: &mut UnixStream) -> Option<Vec<u8>> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).ok()?;
    let mut body = vec![0; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut body).ok()?;
    Some([length.to_vec(), body].concat())
}

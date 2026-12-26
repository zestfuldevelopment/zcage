//! SEC-AUD-002 and SEC-AUD-004: the collector's program, started as systemd
//! starts it. The sockets and the user are real, and nothing here is root.
#![cfg(target_os = "linux")]

use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, listen, socket};
use rustix::process::{Pid, Signal, geteuid, kill_process};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zcage_audit_store::{Report, check};
use zcage_protocol::message::audit::{Answer, Connection, Event, Said, Why};

const PROGRAM: &str = env!("CARGO_BIN_EXE_zcage-audit-collector");

/// A folder for one test, with a store that the program made and two listening
/// sockets. Short, as a socket's path is.
struct Folder {
    path: PathBuf,
    helper: UnixListener,
    launcher: UnixListener,
}

impl Folder {
    fn new() -> Folder {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("zc-p-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        let init = Command::new(PROGRAM)
            .arg("init")
            .args([path.join("s"), path.join("ev"), path.join("keys")])
            .status();
        assert!(init.unwrap().success());
        let at = |name| UnixListener::bind(path.join(name)).unwrap();
        let (helper, launcher) = (at("h"), at("l"));
        Folder {
            path,
            helper,
            launcher,
        }
    }

    fn report(&self) -> Report {
        check(&self.path.join("s")).unwrap()
    }

    /// Copies of the two sockets, the helper's first.
    fn both(&self) -> [OwnedFd; 2] {
        let copy = |l: &UnixListener| OwnedFd::from(l.try_clone().unwrap());
        [copy(&self.helper), copy(&self.launcher)]
    }

    /// The program with `passed` as descriptors 3 and 4 under `names`. A shell
    /// puts them there, as safe Rust cannot, and then becomes the program, so
    /// `LISTEN_PID` is its own.
    fn run(&self, passed: [OwnedFd; 2], names: &str, set: &str) -> Running {
        let [third, fourth] = passed;
        let script = format!(
            "exec 3<&0 4<&1 0</dev/null 1>&2; export LISTEN_PID=$$ LISTEN_FDS=2; {set} exec \"$@\""
        );
        let child = Command::new("/bin/sh")
            .args(["-c", &script, "sh", PROGRAM])
            .args([
                self.path.join("s"),
                self.path.join("ev"),
                self.path.join("keys"),
                self.path.join("h"),
                self.path.join("l"),
            ])
            .env("LISTEN_FDNAMES", names)
            .stdin(Stdio::from(third))
            .stdout(Stdio::from(fourth))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Running(Some(child))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Killed if a test fails before it has ended.
struct Running(Option<Child>);

impl Running {
    fn stop(self) -> Output {
        let pid = Pid::from_child(self.0.as_ref().unwrap());
        kill_process(pid, Signal::TERM).unwrap();
        self.ended()
    }

    /// Waits for it to end by itself.
    fn ended(mut self) -> Output {
        let child = self.0.as_mut().unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < until, "the program did not end");
            thread::sleep(Duration::from_millis(10));
        }
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Starts a session on a socket and says what the collector answered. The
/// program may not be up yet, but the socket takes the connection.
fn session(socket: &Path, event_id: u128) -> Answer {
    let stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    Connection::open(stream)
        .unwrap()
        .tell(&started(event_id))
        .unwrap()
}

/// The first message of a session of its own.
fn started(event_id: u128) -> Said {
    Said {
        event_id,
        epoch: event_id + 1,
        sequence: 1,
        at: SystemTime::now().duration_since(UNIX_EPOCH).unwrap(),
        event: Event::SessionStarted,
    }
}

#[test]
fn it_serves_the_sockets_by_their_names_and_ends_its_session_when_stopped() {
    // The order in which systemd passes them says nothing.
    for swapped in [false, true] {
        let folder = Folder::new();
        let [helper, launcher] = folder.both();
        let running = match swapped {
            false => folder.run([helper, launcher], "helper:launcher", ""),
            true => folder.run([launcher, helper], "launcher:helper", ""),
        };
        // Tests run as an ordinary user, so only the launcher's socket takes us.
        assert!(!geteuid().is_root());
        assert_eq!(
            session(&folder.path.join("h"), 1 << 64),
            Answer::Refused(Why::NotRoot)
        );
        assert_eq!(session(&folder.path.join("l"), 2 << 64), Answer::Kept);

        let output = running.stop();
        assert!(output.status.success(), "{output:?}");
        let report = folder.report();
        let collectors = report.sessions.iter().filter(|s| s.role == "collector");
        let collectors: Vec<_> = collectors.collect();
        assert!(
            matches!(collectors[..], [own] if own.complete()),
            "{report:?}"
        );
        assert_eq!(report.records, 4);
        // The check of the evidence says that it began and what came of it.
        let log = String::from_utf8(output.stderr).unwrap();
        assert!(log.contains("evidence is being checked"), "{log}");
        let done = "the evidence was checked: 0 there and right, 0 lost";
        assert!(log.contains(done), "{log}");
    }
}

/// SEC-AUD-004 and SEC-AUD-005: of a message that SIGTERM meets, the record is
/// either whole and answered `Kept`, or it is not there.
#[test]
fn a_stop_among_writes_leaves_what_was_answered_and_no_more() {
    // At a different moment each time, among writes that each take a sync.
    for round in 0..10u64 {
        let folder = Folder::new();
        let running = folder.run(folder.both(), "helper:launcher", "");
        let stream = UnixStream::connect(folder.path.join("l")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut connection = Connection::open(stream).unwrap();
        let (first, stop_now) = mpsc::channel();
        let sender = thread::spawn(move || {
            let mut kept = 0;
            for n in 1.. {
                match connection.tell(&started(n << 64)) {
                    Ok(Answer::Kept) => kept += 1,
                    Ok(Answer::Refused(Why::Stopping)) | Err(_) => break,
                    Ok(other) => panic!("{other:?}"),
                }
                let _ = first.send(());
            }
            kept
        });
        stop_now.recv().unwrap();
        thread::sleep(Duration::from_micros(round * 700));
        let output = running.stop();
        assert!(output.status.success(), "{output:?}");
        let kept: u64 = sender.join().unwrap();
        let report = folder.report();
        assert!(report.interrupted.is_empty(), "{report:?}");
        // And the start and the end of the collector's session, and its clocks.
        assert_eq!(report.records, kept + 3, "{report:?}");
    }
}

#[test]
fn with_anything_missing_extra_or_swapped_it_does_not_start() {
    let refuses = |folder: &Folder, passed, names: &str, set: &str| {
        let output = folder.run(passed, names, set).ended();
        assert_eq!(output.status.code(), Some(1), "{names} {set}: {output:?}");
        assert_eq!(folder.report().records, 0, "{names} {set}");
        String::from_utf8(output.stderr).unwrap()
    };
    let folder = Folder::new();
    let why = |names, set| refuses(&folder, folder.both(), names, set);
    assert!(why("launcher:helper", "").contains("another address"));
    assert!(why("helper:other", "").contains("not named"));
    assert!(why("helper:helper", "").contains("not named"));
    assert!(why("helper", "").contains("two sockets"));
    assert!(why("helper:launcher:more", "").contains("two sockets"));
    assert!(why("helper:launcher", "LISTEN_FDS=1;").contains("two sockets"));
    assert!(why("helper:launcher", "LISTEN_FDS=3;").contains("two sockets"));
    assert!(why("helper:launcher", "LISTEN_PID=1;").contains("another process"));
    assert!(why("helper:launcher", "unset LISTEN_PID;").contains("LISTEN_PID is not set"));
    assert!(why("helper:launcher", "exec 4<&-;").contains("/l: "));

    // Something else in the launcher's place.
    let other = |passed: OwnedFd| {
        let [helper, _] = folder.both();
        refuses(&folder, [helper, passed], "helper:launcher", "")
    };
    let connected = UnixStream::pair().unwrap().0;
    assert!(other(connected.into()).contains("not a listening stream socket"));
    let datagram = UnixDatagram::bind(folder.path.join("d")).unwrap();
    assert!(other(datagram.into()).contains("not a listening stream socket"));
    let network = TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(other(network.into()).contains("/l: "));
    let elsewhere = UnixListener::bind(folder.path.join("e")).unwrap();
    assert!(other(elsewhere.into()).contains("another address"));
    // Listening and at the right address, but not a stream.
    let at = folder.path.join("l");
    fs::remove_file(&at).unwrap();
    let packets = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
    bind(&packets, &SocketAddrUnix::new(&at).unwrap()).unwrap();
    listen(&packets, 1).unwrap();
    assert!(other(packets).contains("not a listening stream socket"));
}

#[test]
fn a_store_that_is_not_there_is_not_made_and_is_said_to_senders() {
    let folder = Folder::new();
    fs::remove_dir_all(folder.path.join("s")).unwrap();
    let running = folder.run(folder.both(), "helper:launcher", "");
    assert_eq!(
        session(&folder.path.join("l"), 1 << 64),
        Answer::Refused(Why::StoreUnknown)
    );
    let output = running.stop();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not understood"));
    assert!(!folder.path.join("s").exists());
}

/// SEC-AUD-006: the folders and the first key, and a later key.
#[test]
fn init_makes_a_key_only_with_a_new_store() {
    let path = std::env::temp_dir().join(format!("zc-p-keys-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    let [store, evidence, keys] = ["s", "e", "k"].map(|name| path.join(name));
    let program = |arguments: &[&Path]| {
        let mut command = Command::new(PROGRAM);
        command.args(arguments).stderr(Stdio::null());
        // Only the installer's words for a new store have other numbers.
        let code = command.status().unwrap().code();
        assert!(matches!(code, Some(0 | 1)), "{code:?}");
        code == Some(0)
    };
    let init = [Path::new("init"), &store, &evidence, &keys];
    let held = || {
        let entries = fs::read_dir(&keys).unwrap();
        let mut names: Vec<_> = entries.map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
    };

    assert!(program(&init));
    assert!(fs::read_dir(&evidence).unwrap().next().is_none());
    // One key and the name of it.
    assert_eq!(held().len(), 2);
    let first = fs::read(keys.join("current")).unwrap();

    // Over a store that is there, it does nothing, whatever else is missing.
    assert!(!program(&init));
    fs::remove_dir_all(&keys).unwrap();
    fs::remove_dir_all(&evidence).unwrap();
    assert!(!program(&init));
    assert!(!keys.exists() && !evidence.exists());

    // Nor is a store made where a key is left.
    fs::create_dir(&keys).unwrap();
    fs::write(keys.join("current"), &first).unwrap();
    fs::remove_dir_all(&store).unwrap();
    assert!(!program(&init));
    assert!(!store.exists());

    // `new-key` adds a key and keeps the old ones.
    fs::remove_dir_all(&keys).unwrap();
    assert!(program(&init));
    let before = held();
    assert!(program(&[Path::new("new-key"), &keys]));
    let after = held();
    assert_eq!(after.len(), 3);
    assert!(before.iter().all(|name| after.contains(name)));
    fs::remove_dir_all(&path).unwrap();
}

impl Folder {
    /// What `count` says of this folder, with a time that it must not take.
    fn count(&self) -> Output {
        let child = Command::new(PROGRAM)
            .arg("count")
            .args([
                self.path.join("s"),
                self.path.join("ev"),
                self.path.join("keys"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Running(Some(child)).ended()
    }

    /// The names and bytes of the store and the evidence.
    fn held(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut all = BTreeMap::new();
        for folder in ["s", "ev"] {
            for entry in fs::read_dir(self.path.join(folder)).unwrap() {
                let path = entry.unwrap().path();
                let bytes = match path.is_dir() {
                    true => Vec::new(),
                    false => fs::read(&path).unwrap(),
                };
                all.insert(path, bytes);
            }
        }
        all
    }

    /// `count` gives these numbers, or no number and one line that has `why`, and
    /// changes nothing either way.
    fn counts(&self, expected: Result<(u64, u64), &str>) {
        let before = self.held();
        let output = self.count();
        let out = String::from_utf8(output.stdout.clone()).unwrap();
        let err = String::from_utf8(output.stderr.clone()).unwrap();
        match expected {
            Ok((records, pieces)) => {
                assert_eq!(output.status.code(), Some(0), "{output:?}");
                assert_eq!(out, format!("{records} {pieces}\n"), "{err}");
                assert_eq!(err, "");
            }
            Err(why) => {
                assert_eq!(output.status.code(), Some(1), "{output:?}");
                assert_eq!(out, "");
                assert!(err.contains(why), "{err}");
                assert_eq!(err.lines().count(), 1, "{err}");
            }
        }
        assert!(before == self.held(), "count changed what is held");
    }

    /// Runs the collector for one session, so that the store has records.
    fn served(&self) {
        let running = self.run(self.both(), "helper:launcher", "");
        assert_eq!(session(&self.path.join("l"), 2 << 64), Answer::Kept);
        assert!(running.stop().status.success());
    }
}

/// SEC-AUD-005: what an uninstall is told that it keeps or removes.
/// **`init` and `count` read nothing from their input.** The installer gives them its lock
/// there, so that it is held until they have ended. Here the input is a pipe that never
/// ends and never says anything, so whoever reads from it waits for ever.
#[test]
fn init_and_count_read_nothing_from_their_input() {
    let path = std::env::temp_dir().join(format!("zc-in-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    for word in ["init", "count"] {
        let mut running = Command::new(PROGRAM)
            .arg(word)
            .args([path.join("s"), path.join("ev"), path.join("keys")])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        // Held until it has ended.
        let input = running.stdin.take().unwrap();
        let end = Instant::now() + Duration::from_secs(30);
        let done = loop {
            match running.try_wait().unwrap() {
                Some(status) => break status,
                None if Instant::now() < end => thread::sleep(Duration::from_millis(10)),
                None => {
                    running.kill().unwrap();
                    panic!("{word} waits for its input");
                }
            }
        };
        assert!(done.success(), "{word}");
        drop(input);
    }
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn count_gives_the_records_and_the_pieces_and_changes_nothing() {
    let folder = Folder::new();
    folder.counts(Ok((0, 0)));
    folder.served();
    // The collector's own start, clocks and end are records too.
    folder.counts(Ok((4, 0)));
    let piece = |name: &str| folder.path.join("ev").join(name);
    let (one, other) = ("0".repeat(32), "f".repeat(32));
    fs::write(piece(&one), "made up").unwrap();
    fs::write(piece(&other), "made up").unwrap();
    // A write that was cut off: no record can name it.
    fs::write(piece(&format!("{}.new", "a".repeat(32))), "half").unwrap();
    folder.counts(Ok((4, 2)));
    // No key is needed.
    fs::remove_dir_all(folder.path.join("keys")).unwrap();
    folder.counts(Ok((4, 2)));
}

/// SEC-AUD-005: a store that ended without a clean stop is read as it is.
#[test]
fn count_needs_no_repair_after_a_write_was_cut_off() {
    let folder = Folder::new();
    folder.served();
    let segment = folder.path.join("s/segment-0000000000000001");
    let mut file = OpenOptions::new().append(true).open(segment).unwrap();
    // The start of a record's length, and no more.
    file.write_all(&[0, 0, 1]).unwrap();
    fs::write(folder.path.join("s/new-file"), "half").unwrap();
    assert!(!folder.report().interrupted.is_empty());
    folder.counts(Ok((4, 0)));
}

#[test]
fn count_gives_no_number_for_what_it_cannot_read_whole() {
    let folder = Folder::new();
    folder.served();
    let piece = |name: &str| folder.path.join("ev").join(name);
    for name in ["notes", "A", &"A".repeat(32), &"0".repeat(31), ".new"] {
        fs::write(piece(name), "x").unwrap();
        folder.counts(Err("is not a piece of evidence"));
        fs::remove_file(piece(name)).unwrap();
    }
    fs::create_dir(piece(&"0".repeat(32))).unwrap();
    folder.counts(Err("is not a piece of evidence"));
    fs::remove_dir(piece(&"0".repeat(32))).unwrap();

    let segment = folder.path.join("s/segment-0000000000000001");
    let whole = fs::read(&segment).unwrap();
    let mut damaged = whole.clone();
    damaged[20] ^= 1;
    fs::write(&segment, damaged).unwrap();
    folder.counts(Err("unreadable audit store"));
    fs::write(&segment, whole).unwrap();
    folder.counts(Ok((4, 0)));

    fs::rename(folder.path.join("ev"), folder.path.join("gone")).unwrap();
    let output = folder.count();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    fs::rename(folder.path.join("gone"), folder.path.join("ev")).unwrap();
    fs::remove_file(folder.path.join("s/format")).unwrap();
    folder.counts(Err("no such file"));
}

/// A count while the collector runs neither waits nor disturbs it.
#[test]
fn count_refuses_at_once_while_the_collector_runs() {
    let folder = Folder::new();
    let running = folder.run(folder.both(), "helper:launcher", "");
    assert_eq!(session(&folder.path.join("l"), 2 << 64), Answer::Kept);
    folder.counts(Err("the collector is running"));
    // It goes on as before.
    assert_eq!(session(&folder.path.join("l"), 3 << 64), Answer::Kept);
    let output = running.stop();
    assert!(output.status.success(), "{output:?}");
    folder.counts(Ok((5, 0)));
}

/// Stores so many old intents, each with a file of evidence, as a collector that
/// ran in January 2026 would have.
fn old_evidence(folder: &Folder, count: u64) {
    let fixture = include_str!("../../../fixtures/audit/accept/helper-intent.json");
    let first: serde_json::Value = serde_json::from_str(fixture).unwrap();
    let (mut store, _) = zcage_audit_store::Store::open(&folder.path.join("s")).unwrap();
    for n in 1..=count {
        let content = format!("made up {n}");
        let digest = <sha2::Sha256 as sha2::Digest>::digest(&content);
        let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let object = format!("{n:032x}");
        let path = folder.path.join("ev").join(&object);
        fs::write(&path, &content).unwrap();
        let mut record = first.clone();
        record["event_id"] = format!("00000000-0000-4000-8000-{n:012x}").into();
        record["producer"]["sequence"] = n.into();
        record["ingestion"]["log_position"] = store.next_position().into();
        record["body"]["command"] = serde_json::json!({
            "status": "present",
            "source": "host_observed",
            "value": {
                "store": "0".repeat(32),
                "object": object,
                "digest": format!("sha256:{digest}"),
                "size_bytes": content.len(),
                "omissions": [],
            },
        });
        store.append(0, &record).unwrap();
    }
}

/// SEC-AUD-006: killed at any moment among old files, the program never leaves a
/// file gone without its record, and the runs after it write no second one.
#[test]
fn a_kill_while_evidence_expires_loses_none_and_records_none_twice() {
    const MANY: u64 = 60;
    let folder = Folder::new();
    old_evidence(&folder, MANY);
    let held = || {
        let found =
            zcage_audit_store::check_evidence(&folder.path.join("s"), &folder.path.join("ev"));
        let (report, held) = found.unwrap();
        assert!(held.intact(), "{held:?}");
        // What came after the kill does not hide it: it had its record first.
        assert!(held.unfinished.len() <= 1, "{held:?}");
        assert!(held.unnamed.is_empty(), "{held:?}");
        (report, held)
    };
    let mut kills = 0;
    let left = || fs::read_dir(folder.path.join("ev")).unwrap().count();
    for round in 0u64.. {
        let before = left();
        let mut running = folder.run(folder.both(), "helper:launcher", "");
        let until = Instant::now() + Duration::from_secs(30);
        while left() == before {
            assert!(Instant::now() < until, "nothing expired");
            thread::yield_now();
        }
        // At another moment each time, among writes that each take a sync.
        thread::sleep(Duration::from_micros(round % 8 * 900));
        let child = running.0.as_mut().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        kills += u32::from(left() > 0);
        let (_, held) = held();
        assert_eq!(
            held.kept + held.expired + held.unfinished.len() as u64,
            MANY
        );
        if left() == 0 {
            break;
        }
    }
    assert!(kills > 3, "only {kills} kills met a round");
    let (report, held) = held();
    assert_eq!((held.kept, held.expired), (0, MANY));
    // The start and the clocks of each of the collector's sessions, and one
    // record for each file.
    let starts = report.sessions.iter().filter(|s| s.role == "collector");
    let own: u64 = starts.clone().map(|s| s.last).sum();
    assert_eq!(own, 2 * starts.count() as u64 + MANY, "{report}");
}

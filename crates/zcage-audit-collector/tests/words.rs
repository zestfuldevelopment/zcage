//! SEC-AUD-005 and SEC-RES-004: the installer's words for a new store, as the
//! program says them. Ordinary folders, and nothing here is root.
#![cfg(target_os = "linux")]

use rustix::process::{Signal, getpid, kill_process};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use zcage_audit_collector::records::Own;
use zcage_audit_collector::usage::init;
use zcage_audit_collector::words::{self, NEEDED, Stop};
use zcage_audit_store::{Follows, Store, check, follows, identity, previous, record_digest};
use zcage_install::answers;

const PROGRAM: &str = env!("CARGO_BIN_EXE_zcage-audit-collector");

/// A store in use with its evidence, the folders of a new one as the installer
/// makes them, and the folder of the file of usage.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("zc-w-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        let folder = Folder(path);
        Store::init(&folder.old()).unwrap();
        for name in ["old-evidence", "new", "new-evidence", "usage"] {
            fs::create_dir(folder.at(name)).unwrap();
            fs::set_permissions(folder.at(name), Permissions::from_mode(0o700)).unwrap();
        }
        folder
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn old(&self) -> PathBuf {
        self.at("old")
    }

    fn id(&self) -> u128 {
        u128::from_be_bytes(identity(&self.old()).unwrap())
    }

    /// A store with a run of the collector's around one of a member's, which is
    /// a decision and the end of that run, at positions 2 and 3.
    fn used() -> Folder {
        let folder = Folder::new();
        folder.add_the_runs();
        folder
    }

    fn add_the_runs(&self) {
        let folder = self;
        let mut store = open(&folder.old());
        let mut add = |kind, role, sequence| {
            say(&mut store, kind, role, sequence, "2026-03-04");
        };
        add("producer.epoch_started", "collector", 1);
        add("authorization.decision", "launcher", 1);
        add("producer.epoch_closed", "launcher", 2);
        add("producer.epoch_closed", "collector", 2);
    }

    /// The file of usage as a collector leaves it that counted `store` up to
    /// `through`, for a member who still has something.
    fn usage(&self, store: u128, through: u64) {
        let mut file = json!({
            "format": 1,
            "boot": format!("{:032x}", 7),
            "store": format!("{store:032x}"),
            "at_ns": 5_000_000_000u64,
            "through": through,
            "booted": 0,
            "freed": 0,
            "unknown": null,
            "members": [{
                "user": 1001,
                "launches": 4096,
                "questions": 512,
                "counted": { "launches": 3, "results": 1, "reads": 0 },
                "waited_ns": 9,
                "since_day": 20_000,
            }],
        });
        // With the digest, without which it is not understood.
        file["sum"] = sum(&file).into();
        fs::write(self.at("usage/usage"), file.to_string()).unwrap();
    }

    /// The file of usage, which the collector has to understand: its digest is
    /// of what it says.
    fn file_of_usage(&self) -> Value {
        let bytes = fs::read(self.at("usage/usage")).unwrap();
        let file: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(file["sum"], sum(&file), "not understood: {file}");
        file
    }

    fn next_words(&self, more: &[&str]) -> Vec<String> {
        let paths = ["old", "new", "new-evidence", "usage"];
        let paths = paths.map(|name| self.at(name).to_str().unwrap().to_owned());
        let mut words = vec!["next".to_owned()];
        words.extend(paths);
        words.extend(more.iter().map(|word| (*word).to_owned()));
        words
    }

    /// Runs `next` to its end, and gives its line.
    fn next(&self, more: &[&str]) -> String {
        let done = run(&self.next_words(more));
        assert_eq!(done.code, 0, "{}", done.messages);
        done.said
    }

    fn close(&self) -> Done {
        run(&["close".into(), self.old().to_str().unwrap().into()])
    }

    fn about(&self, store: &str, evidence: &str) -> Done {
        let paths = [self.at(store), self.at(evidence)];
        let paths = paths.map(|path| path.to_str().unwrap().to_owned());
        run(&["about".into(), paths[0].clone(), paths[1].clone()])
    }

    /// `count`, which gets the folder of the keys as well and never opens it.
    fn count(&self, store: &str, evidence: &str) -> Done {
        let paths = [store, evidence, "keys"].map(|name| self.at(name));
        let paths = paths.map(|path| path.to_str().unwrap().to_owned());
        let mut words = vec!["count".to_owned()];
        words.extend(paths);
        run(&words)
    }

    /// As the installer leaves the folders of a new store before `next`.
    fn empty_the_new(&self) {
        for name in ["new", "new-evidence"] {
            fs::remove_dir_all(self.at(name)).unwrap();
            fs::create_dir(self.at(name)).unwrap();
            fs::set_permissions(self.at(name), Permissions::from_mode(0o700)).unwrap();
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A store that is open to write. When it is dropped, its lock is let go of by
/// name, so that whatever comes next finds it free.
struct Open(Option<Store>, PathBuf);

impl Deref for Open {
    type Target = Store;

    fn deref(&self) -> &Store {
        self.0.as_ref().unwrap()
    }
}

impl DerefMut for Open {
    fn deref_mut(&mut self) -> &mut Store {
        self.0.as_mut().unwrap()
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0 = None;
        until_free(&self.1);
    }
}

/// The digest of what a file of usage says, without the digest itself.
fn sum(file: &Value) -> String {
    let mut said = file.clone();
    said.as_object_mut().unwrap().remove("sum");
    let digest = Sha256::digest(said.to_string());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn open(dir: &Path) -> Open {
    Open(Some(Store::open(dir).unwrap().0), dir.to_owned())
}

/// A store's lock is a `flock`, which belongs to the open file. Another test
/// that starts a program copies the file into the child, which holds its copy
/// until its `exec`. So a lock can stay for a moment after its drop. Once it can
/// be taken, unlocking by name frees it for every copy.
fn until_free(dir: &Path) {
    let format = File::open(dir.join("format")).unwrap();
    let started = Instant::now();
    while format.try_lock().is_err() {
        assert!(started.elapsed() < Duration::from_secs(30), "still locked");
        thread::sleep(Duration::from_millis(1));
    }
    format.unlock().unwrap();
}

/// Appends a record of one of two runs, the collector's or a member's.
fn say(store: &mut Store, kind: &str, role: &str, sequence: u64, day: &str) {
    let position = store.next_position();
    let epoch = if role == "collector" { 1 } else { 2 };
    let record = json!({
        "schema_version": zcage_audit_store::RECORD_SCHEMA,
        "event_id": format!("event-{position}"),
        "event_type": kind,
        "producer": {
            "id": role,
            "role": role,
            "epoch": format!("00000000-0000-0000-0000-{epoch:012x}"),
            "sequence": sequence,
        },
        "ingestion": {
            "log_position": position,
            "ingested_at": format!("{day}T10:00:00.000000000Z"),
        },
        "body": {},
    });
    store.append(0, &record).unwrap();
}

struct Done {
    code: i32,
    /// The one line, without its end.
    said: String,
    messages: String,
}

fn start(words: &[String]) -> Child {
    let mut command = Command::new(PROGRAM);
    command.args(words).env_clear().current_dir("/");
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command.stderr(Stdio::piped()).spawn().unwrap()
}

/// Fails unless the installer reads `line` as an answer to `word`.
fn installer_reads(word: &str, line: &str) {
    let read = match word {
        "space" => answers::space(line).is_some(),
        "next" => answers::next(line).is_some(),
        "about" => answers::about(line).is_some(),
        "count" => answers::count(line).is_some(),
        _ => line.is_empty(),
    };
    assert!(read, "{word}: {line:?}");
}

/// Runs the program with its input closed, and holds it to one line at most.
/// An answer of a word that did its work is read as the installer reads it.
fn run(words: &[String]) -> Done {
    let mut child = start(words);
    drop(child.stdin.take());
    let done = child.wait_with_output().unwrap();
    let out = String::from_utf8(done.stdout).unwrap();
    let said = match out.strip_suffix('\n') {
        Some(line) => line.to_owned(),
        None => {
            assert!(out.is_empty(), "{out:?}");
            out
        }
    };
    assert!(!said.contains('\n'), "{said:?}");
    if done.status.success() {
        installer_reads(&words[0], &said);
    }
    Done {
        code: done.status.code().unwrap(),
        said,
        messages: String::from_utf8_lossy(&done.stderr).into_owned(),
    }
}

/// Every file of a folder with its bytes.
fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let entries = fs::read_dir(dir).unwrap().map(Result::unwrap);
    entries
        .map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            (name, fs::read(entry.path()).unwrap())
        })
        .collect()
}

/// The records' files, without the one that is being made.
fn records(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = files(dir);
    files.remove("new-file");
    files
}

/// What the store's files take on the disk.
fn taken(dir: &Path) -> u64 {
    let entries = fs::read_dir(dir).unwrap().map(Result::unwrap);
    entries.map(|e| e.metadata().unwrap().blocks() * 512).sum()
}

fn kinds(dir: &Path) -> Vec<String> {
    let mut kinds = Vec::new();
    zcage_audit_store::read(dir, |_, bytes| {
        let record: Value = serde_json::from_slice(bytes).unwrap();
        kinds.push(record["event_type"].as_str().unwrap().to_owned());
    })
    .unwrap();
    kinds
}

fn space_of(folder: &Folder) -> [u64; 3] {
    let words = ["space".to_owned()];
    let paths = [folder.old(), folder.0.clone()];
    let paths = paths.map(|path| path.to_str().unwrap().to_owned());
    let done = run(&[words.as_slice(), &paths].concat());
    assert_eq!(done.code, 0, "{}", done.messages);
    let numbers: Vec<u64> = done.said.split(' ').map(|n| n.parse().unwrap()).collect();
    assert_eq!(
        done.said,
        numbers
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    );
    numbers.try_into().unwrap()
}

#[test]
fn space_says_what_is_free_what_the_old_store_gives_back_and_what_a_new_one_needs() {
    let folder = Folder::used();
    let before = (files(&folder.old()), taken(&folder.old()));
    let [free, back, needed] = space_of(&folder);
    assert!(free > 0);
    assert_eq!(needed, NEEDED);
    assert_eq!(NEEDED, 129 << 20);
    // The segment that was kept ready, and all but 64 KiB behind the last one.
    assert!(back > 127 << 20, "{back}");
    assert!(back < before.1, "{back}");
    assert_eq!((files(&folder.old()), taken(&folder.old())), before);
    // Also while the store is in use.
    let store = open(&folder.old());
    assert!(space_of(&folder)[1] > 127 << 20);
    drop(store);

    // Without the old store, and with one that nobody can look into.
    fs::set_permissions(folder.old(), Permissions::from_mode(0o000)).unwrap();
    assert_eq!(space_of(&folder)[1], 0);
    fs::set_permissions(folder.old(), Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(folder.old()).unwrap();
    assert_eq!(space_of(&folder)[1], 0);
}

#[test]
fn next_makes_a_store_that_says_which_it_follows_and_leaves_the_old_one() {
    let folder = Folder::used();
    let before = records(&folder.old());
    let mut last = None;
    zcage_audit_store::read(&folder.old(), |_, bytes| {
        last = Some(record_digest(bytes));
    })
    .unwrap();

    let line = folder.next(&[]);
    let new = u128::from_be_bytes(identity(&folder.at("new")).unwrap());
    assert_eq!(line, format!("{new:032x} read empty"));
    assert_ne!(new, folder.id());
    assert_eq!(records(&folder.old()), before);
    assert_eq!(
        kinds(&folder.at("new")),
        [
            "producer.epoch_started",
            "store.began",
            "producer.epoch_closed"
        ]
    );
    assert!(check(&folder.at("new")).unwrap().complete());
    // Both segments are there for the collector that starts on it.
    assert!(taken(&folder.at("new")) >= 128 << 20);
    assert!(files(&folder.at("new-evidence")).is_empty());
    let said = previous(&folder.at("new")).unwrap().unwrap();
    assert_eq!(said.store.map(u128::from_be_bytes), Some(folder.id()));
    assert_eq!(
        said.last.map(|l| (l.position, l.digest)),
        last.map(|d| (4, d))
    );
    // The old one has no record of its end yet.
    let fits = follows(&folder.at("new"), &folder.old()).unwrap();
    assert_eq!(fits, Follows::Yes { ended: false });
}

#[test]
fn next_keeps_the_old_store_locked_until_its_input_ends() {
    let folder = Folder::used();
    let mut child = start(&folder.next_words(&[]));
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert!(line.ends_with(" read empty\n"), "{line:?}");
    installer_reads("next", line.trim_end_matches('\n'));
    assert!(matches!(
        Store::open(&folder.old()),
        Err(zcage_audit_store::Error::InUse)
    ));
    assert!(child.try_wait().unwrap().is_none());
    // Whatever comes on it is not looked at.
    child.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
    assert!(child.try_wait().unwrap().is_none());
    drop(child.stdin.take());
    let mut rest = String::new();
    out.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "");
    assert!(child.wait().unwrap().success());
    drop(open(&folder.old()));
}

#[test]
fn next_takes_nothing_from_a_store_that_is_in_use() {
    let folder = Folder::used();
    let store = open(&folder.old());
    let done = run(&folder.next_words(&[]));
    assert_eq!(
        (done.code, done.said.as_str()),
        (1, ""),
        "{}",
        done.messages
    );
    let done = run(&folder.next_words(&["broken"]));
    assert_eq!(
        (done.code, done.said.as_str()),
        (1, ""),
        "{}",
        done.messages
    );
    assert!(files(&folder.at("new")).is_empty());
    drop(store);
}

/// Damages the header of the first segment, so that nobody can read the store.
fn damage(dir: &Path) {
    let path = dir.join("segment-0000000000000001");
    let mut bytes = fs::read(&path).unwrap();
    bytes[20] ^= 1;
    fs::write(path, bytes).unwrap();
}

#[test]
fn next_goes_on_with_a_store_that_cannot_be_read_only_when_told() {
    let folder = Folder::used();
    let id = folder.id();
    folder.usage(id, 4);
    damage(&folder.old());
    let before = (files(&folder.old()), folder.file_of_usage());
    let done = run(&folder.next_words(&[]));
    assert_eq!(
        (done.code, done.said.as_str()),
        (3, ""),
        "{}",
        done.messages
    );
    assert!(files(&folder.at("new")).is_empty());
    assert!(files(&folder.at("new-evidence")).is_empty());
    assert_eq!((files(&folder.old()), folder.file_of_usage()), before);

    let line = folder.next(&["broken"]);
    assert!(line.ends_with(" unread empty"), "{line}");
    assert_eq!(records(&folder.old()), {
        let mut was = before.0;
        was.remove("new-file");
        was
    });
    // It could still say which store it was.
    let said = previous(&folder.at("new")).unwrap().unwrap();
    assert_eq!(said.store.map(u128::from_be_bytes), Some(id));
    assert_eq!(said.last, None);
    assert_eq!(
        follows(&folder.at("new"), &folder.old()).unwrap(),
        Follows::Unknown
    );
}

/// The collector opens its store to write to it, so one that it can only read
/// is broken too. Its end is known, and is named all the same.
#[test]
fn next_counts_a_store_that_it_cannot_write_to_as_broken() {
    let folder = Folder::used();
    let id = folder.id();
    folder.usage(id, 4);
    let segment = folder.old().join("segment-0000000000000001");
    fs::set_permissions(&segment, Permissions::from_mode(0o400)).unwrap();
    assert!(Store::open(&folder.old()).is_err());
    until_free(&folder.old());
    let before = (files(&folder.old()), folder.file_of_usage());

    let done = run(&folder.next_words(&[]));
    assert_eq!(
        (done.code, done.said.as_str()),
        (3, ""),
        "{}",
        done.messages
    );
    assert!(
        done.messages.contains("segment-0000000000000001"),
        "{}",
        done.messages
    );
    assert!(files(&folder.at("new")).is_empty());
    assert_eq!((files(&folder.old()), folder.file_of_usage()), before);

    // All was read, so the allowances go on.
    let line = folder.next(&["broken"]);
    assert!(line.ends_with(" unread kept"), "{line}");
    let said = previous(&folder.at("new")).unwrap().unwrap();
    assert_eq!(said.store.map(u128::from_be_bytes), Some(id));
    assert_eq!(said.last.map(|last| last.position), Some(4));
}

/// What the installer can't tell the collector of otherwise: there is no old
/// store, there is one that its user can't open, and one without its `format`
/// file.
#[test]
fn next_with_broken_makes_a_store_without_an_old_one() {
    for what in ["missing", "closed", "no format"] {
        let folder = Folder::used();
        match what {
            "missing" => fs::remove_dir_all(folder.old()).unwrap(),
            "closed" => fs::set_permissions(folder.old(), Permissions::from_mode(0o000)).unwrap(),
            _ => fs::remove_file(folder.old().join("format")).unwrap(),
        }
        let done = run(&folder.next_words(&[]));
        assert_eq!(done.code, 3, "{what}: {}", done.messages);
        let line = folder.next(&["broken"]);
        assert!(line.ends_with(" unread empty"), "{what}: {line}");
        let said = previous(&folder.at("new")).unwrap().unwrap();
        assert_eq!((said.store, said.last), (None, None), "{what}");
        assert!(check(&folder.at("new")).unwrap().complete());
        let _ = fs::set_permissions(folder.old(), Permissions::from_mode(0o700));
    }
}

#[test]
fn next_with_give_back_has_the_old_store_give_its_space_first() {
    let folder = Folder::used();
    let (before, bytes) = (taken(&folder.old()), records(&folder.old()));
    let line = folder.next(&["give-back"]);
    assert!(line.ends_with(" read empty"), "{line}");
    assert!(before >= 128 << 20, "{before}");
    let after = taken(&folder.old());
    assert!(after < 1 << 20, "{after}");
    // 64 KiB stay for its last records.
    assert!(after >= 64 << 10, "{after}");
    assert_eq!(records(&folder.old()), bytes);
    assert!(!folder.old().join("new-file").exists());
}

#[test]
fn next_says_how_it_was_asked_wrong_and_does_nothing() {
    let folder = Folder::used();
    let before = files(&folder.old());
    for more in [
        &["broken", "give-back"][..],
        &["all"],
        &["give-back", "give-back"],
    ] {
        let done = run(&folder.next_words(more));
        assert_eq!((done.code, done.said.as_str()), (1, ""), "{more:?}");
    }
    assert_eq!(files(&folder.old()), before);
    assert!(files(&folder.at("new")).is_empty());
}

/// **The allowances go on if the file has all that members did.** Otherwise they
/// begin empty, and what was counted stays.
#[test]
fn next_keeps_the_allowances_if_the_file_has_every_record_of_a_member() {
    // Everything: up to the member's record, and the collector's end after it.
    for through in [3, 4] {
        let folder = Folder::used();
        folder.usage(folder.id(), through);
        let before = folder.file_of_usage();
        let line = folder.next(&[]);
        assert!(line.ends_with(" read kept"), "{through}: {line}");
        assert_eq!(folder.file_of_usage(), before);
    }
    // What the collector writes about nobody doesn't count, however late: its
    // reading of the clocks at each start, and that evidence expired.
    let folder = Folder::used();
    let mut store = open(&folder.old());
    for (kind, sequence) in [("clock.read", 3), ("evidence.expired", 4)] {
        say(&mut store, kind, "collector", sequence, "2026-03-04");
    }
    drop(store);
    folder.usage(folder.id(), 4);
    let line = folder.next(&[]);
    assert!(line.ends_with(" read kept"), "{line}");
    // A member's record is later, the file is past the store's end, or it is
    // of another store.
    for (store, through) in [(true, 2), (true, 5), (false, 99)] {
        let folder = Folder::used();
        folder.usage(if store { folder.id() } else { 5 }, through);
        let line = folder.next(&[]);
        assert!(line.ends_with(" read empty"), "{store} {through}: {line}");
        let file = folder.file_of_usage();
        assert_eq!(file["boot"], format!("{:032x}", 0));
        assert_eq!(file["unknown"], json!({ "launches": 0, "questions": 0 }));
        let member = &file["members"][0];
        assert_eq!(member["launches"], 0);
        assert_eq!(member["questions"], 0);
        assert_eq!(
            member["counted"],
            json!({ "launches": 3, "results": 1, "reads": 0 })
        );
        assert_eq!(member["waited_ns"], 9);
    }
    // Another store's file and no record of a member in the old one.
    let folder = Folder::new();
    folder.usage(5, 99);
    let line = folder.next(&[]);
    assert!(line.ends_with(" read kept"), "{line}");
}

#[test]
fn next_leaves_a_file_of_usage_that_is_missing_or_not_understood() {
    let folder = Folder::used();
    let line = folder.next(&[]);
    assert!(line.ends_with(" read empty"), "{line}");
    assert!(files(&folder.at("usage")).is_empty());

    folder.empty_the_new();
    fs::write(folder.at("usage/usage"), "{}").unwrap();
    let line = folder.next(&[]);
    assert!(line.ends_with(" read empty"), "{line}");
    assert_eq!(fs::read(folder.at("usage/usage")).unwrap(), b"{}");

    // A new installation's, which has taken off none of the records.
    let folder = Folder::new();
    init(&folder.at("usage"), &folder.old()).unwrap();
    folder.add_the_runs();
    let line = folder.next(&[]);
    assert!(line.ends_with(" read empty"), "{line}");
    assert_eq!(folder.file_of_usage()["unknown"]["launches"], 0);

    // No file is none to go on with, also if no member has a record.
    let unused = Folder::new();
    let line = unused.next(&[]);
    assert!(line.ends_with(" read empty"), "{line}");
    assert!(files(&unused.at("usage")).is_empty());
}

#[test]
fn close_ends_the_old_store_once_and_gives_back_its_space() {
    let folder = Folder::used();
    folder.next(&[]);
    let done = folder.close();
    assert_eq!(
        (done.code, done.said.as_str()),
        (0, ""),
        "{}",
        done.messages
    );
    let after = records(&folder.old());
    let all = kinds(&folder.old());
    assert_eq!(
        all[4..],
        ["producer.epoch_started", "producer.epoch_closed"]
    );
    assert!(check(&folder.old()).unwrap().complete());
    assert!(!folder.old().join("new-file").exists());
    assert!(taken(&folder.old()) < 64 << 10, "{}", taken(&folder.old()));
    assert_eq!(
        follows(&folder.at("new"), &folder.old()).unwrap(),
        Follows::Yes { ended: true }
    );

    // Again: no further run, and no space taken.
    let done = folder.close();
    assert_eq!(
        (done.code, done.said.as_str()),
        (0, ""),
        "{}",
        done.messages
    );
    assert_eq!(records(&folder.old()), after);
    assert!(taken(&folder.old()) < 64 << 10);
}

/// A store whose last record says that it was replaced, in a run that lacks its
/// beginning, gets a whole one.
#[test]
fn close_does_not_take_half_a_run_for_the_end() {
    let folder = Folder::new();
    let mut store = open(&folder.old());
    let position = store.next_position();
    let record = Own {
        event_id: 1,
        epoch: 1,
        sequence: 2,
        at: Duration::from_secs(1_700_000_000),
        log_position: position,
    };
    store.append(0, &record.replaced()).unwrap();
    drop(store);
    let done = folder.close();
    assert_eq!(done.code, 0, "{}", done.messages);
    assert_eq!(
        kinds(&folder.old())[1..],
        ["producer.epoch_started", "producer.epoch_closed"]
    );
}

#[test]
fn close_says_that_it_cannot_read_a_store() {
    let folder = Folder::used();
    damage(&folder.old());
    let before = files(&folder.old());
    let done = folder.close();
    assert_eq!(
        (done.code, done.said.as_str()),
        (3, ""),
        "{}",
        done.messages
    );
    assert_eq!(files(&folder.old()), before);
}

#[test]
fn about_says_how_many_records_from_which_days_and_how_much_evidence() {
    let folder = Folder::new();
    let done = folder.about("old", "old-evidence");
    assert_eq!((done.code, done.said.as_str()), (0, "0 - - 0"));

    let mut store = open(&folder.old());
    // A clock that was set back: the first and last days are not these two.
    for (sequence, day) in ["2026-05-02", "2026-07-09", "2026-01-31", "2026-05-03"]
        .iter()
        .enumerate()
    {
        let sequence = sequence as u64 + 1;
        say(
            &mut store,
            "authorization.decision",
            "launcher",
            sequence,
            day,
        );
    }
    for n in 0..3 {
        fs::write(folder.at("old-evidence").join(format!("{n:032x}")), "x").unwrap();
    }
    // While the store is in use.
    let done = folder.about("old", "old-evidence");
    assert_eq!(done.code, 0, "{}", done.messages);
    assert_eq!(done.said, "4 2026-01-31 2026-07-09 3");
    drop(store);

    damage(&folder.old());
    let done = folder.about("old", "old-evidence");
    assert_eq!(
        (done.code, done.said.as_str()),
        (3, ""),
        "{}",
        done.messages
    );
    let done = folder.about("new", "new-evidence");
    assert_eq!(done.code, 3, "{}", done.messages);
}

/// What `count` and `about` say of one store, each read as the installer reads
/// it: the two numbers that both give, or why neither gives any.
fn both(folder: &Folder, store: &str, evidence: &str) -> Result<(u64, u64), String> {
    let count = folder.count(store, evidence);
    let about = folder.about(store, evidence);
    if count.code == 0 {
        assert_eq!(about.code, 0, "{}", about.messages);
        let count = answers::count(&count.said).unwrap();
        let about = answers::about(&about.said).unwrap();
        assert_eq!(count, (about.records, about.evidence));
        return Ok(count);
    }
    assert_eq!((count.code, about.code), (1, 3), "{}", about.messages);
    assert_eq!((count.said.as_str(), about.said.as_str()), ("", ""));
    assert_eq!(count.messages, about.messages);
    Err(count.messages)
}

/// Changes one byte of the record that has `what` in it, so that its sum is
/// wrong.
fn damage_record(dir: &Path, what: &str) -> Vec<u8> {
    let path = dir.join("segment-0000000000000001");
    let whole = fs::read(&path).unwrap();
    let mut bytes = whole.clone();
    let at = bytes.windows(what.len()).position(|w| w == what.as_bytes());
    bytes[at.unwrap()] ^= 1;
    fs::write(path, bytes).unwrap();
    whole
}

/// SEC-AUD-005: an uninstall counts a store with `count`, and `stores` says with
/// `about` what is in it. **For the same store both give the same two numbers,
/// and the same store can't be read by either.**
#[test]
fn count_and_about_say_the_same_of_a_store() {
    let folder = Folder::new();
    let old = || both(&folder, "old", "old-evidence");
    let fails = |why: &str| {
        let said = old().unwrap_err();
        assert!(said.contains(why), "{said}");
    };
    let piece = |name: &str| folder.at("old-evidence").join(name);
    let named = |n: usize| format!("{n:032x}");

    // An empty store, also with evidence that no record names.
    assert_eq!(old(), Ok((0, 0)));
    fs::write(piece(&named(1)), "x").unwrap();
    assert_eq!(old(), Ok((0, 1)));

    folder.add_the_runs();
    fs::write(piece(&named(2)), "x").unwrap();
    // A write that was cut off.
    fs::write(piece(&format!("{}.new", named(3))), "half").unwrap();
    assert_eq!(old(), Ok((4, 2)));

    for name in ["notes", &"A".repeat(32), &"0".repeat(31)] {
        fs::write(piece(name), "x").unwrap();
        fails("is not a piece of evidence");
        fs::remove_file(piece(name)).unwrap();
    }
    fs::create_dir(piece(&named(4))).unwrap();
    fails("is not a piece of evidence");
    fs::remove_dir(piece(&named(4))).unwrap();

    let segment = folder.old().join("segment-0000000000000001");
    let whole = damage_record(&folder.old(), "authorization.decision");
    fails("not a record");
    fs::write(&segment, whole).unwrap();

    let mode = fs::metadata(&segment).unwrap().permissions();
    fs::set_permissions(&segment, Permissions::from_mode(0o000)).unwrap();
    fails("denied");
    fs::set_permissions(&segment, mode).unwrap();

    for part in ["old/format", "old-evidence"] {
        fs::rename(folder.at(part), folder.at("aside")).unwrap();
        fails("o such file");
        fs::rename(folder.at("aside"), folder.at(part)).unwrap();
    }
    assert_eq!(old(), Ok((4, 2)));

    // The store that was replaced, with its end, and the new one.
    folder.next(&[]);
    assert_eq!(folder.close().code, 0);
    assert_eq!(old(), Ok((6, 2)));
    assert_eq!(both(&folder, "new", "new-evidence"), Ok((3, 0)));
}

/// SEC-AUD-005: **where the two differ.** `count` wants the collector stopped,
/// and `about` also reads a store in use. And `about` can't say the days of
/// records that don't say when they came, which no collector writes.
#[test]
fn count_and_about_differ_for_a_store_in_use_and_without_days() {
    let folder = Folder::used();
    let store = open(&folder.old());
    let count = folder.count("old", "old-evidence");
    assert_eq!((count.code, count.said.as_str()), (1, ""));
    assert!(count.messages.contains("the collector is running"));
    let about = folder.about("old", "old-evidence");
    assert_eq!(about.said, "4 2026-03-04 2026-03-04 0");
    drop(store);

    let folder = Folder::new();
    let mut store = open(&folder.old());
    let record = json!({
        "schema_version": zcage_audit_store::RECORD_SCHEMA,
        "event_id": "event-1",
        "event_type": "producer.epoch_started",
        "producer": {
            "id": "collector",
            "role": "collector",
            "epoch": "00000000-0000-0000-0000-000000000001",
            "sequence": 1,
        },
        "ingestion": { "log_position": 1 },
        "body": {},
    });
    store.append(0, &record).unwrap();
    drop(store);
    let count = folder.count("old", "old-evidence");
    assert_eq!((count.code, count.said.as_str()), (0, "1 0"));
    let about = folder.about("old", "old-evidence");
    assert_eq!((about.code, about.said.as_str()), (3, ""));
}

const KILL: &str = "ZCAGE_WORDS_KILL";

/// Not a test of its own: the process that a kill ends.
#[test]
fn child() {
    let Ok(what) = std::env::var(KILL) else {
        return;
    };
    let [folder, word, at] = what.split('|').collect::<Vec<_>>().try_into().unwrap();
    let at: usize = at.parse().unwrap();
    let mut change = 0;
    let step: words::Step = &mut || {
        if change == at {
            kill_process(getpid(), Signal::KILL).unwrap();
        }
        change += 1;
        Ok(())
    };
    run_word(Path::new(folder), word, step).unwrap();
}

/// `next`, with the old store's space given back, or `close`.
fn run_word(folder: &Path, word: &str, step: words::Step) -> Result<(), Stop> {
    let paths = ["old", "new", "new-evidence", "usage"];
    let [old, new, evidence, usage] = paths.map(|name| folder.join(name));
    match word {
        "next" => words::next(&old, &new, &evidence, &usage, true, false, step).map(drop),
        _ => words::close(&old, step),
    }
}

/// Runs `word` in a process of its own, which is killed before its change
/// number `at`, so that nothing of it can clean up. Whether it got that far.
fn killed(folder: &Folder, word: &str, at: usize) -> bool {
    let what = format!("{}|{word}|{at}", folder.0.to_str().unwrap());
    let mut child = Command::new(std::env::current_exe().unwrap());
    child.args(["child", "--exact"]).env(KILL, what);
    let done = child.output().unwrap();
    if done.status.signal() == Some(9) {
        return true;
    }
    assert!(done.status.success(), "{word} at {at}: {done:?}");
    false
}

/// **Wherever `next` is killed, the old store is whole,** with every byte, and
/// it can be done again with empty folders.
#[test]
fn a_next_that_is_killed_at_any_change_leaves_the_old_store_whole() {
    let mut at = 0;
    loop {
        let folder = Folder::used();
        folder.usage(folder.id(), 2);
        let (bytes, usage) = (records(&folder.old()), folder.file_of_usage());
        if !killed(&folder, "next", at) {
            break;
        }
        assert_eq!(records(&folder.old()), bytes, "before change {at}");
        assert!(check(&folder.old()).unwrap().complete(), "{at}");
        // The allowances are the last change, so nothing took them.
        assert_eq!(folder.file_of_usage(), usage, "before change {at}");
        folder.empty_the_new();
        let line = folder.next(&["give-back"]);
        assert!(line.ends_with(" read empty"), "{at}: {line}");
        at += 1;
    }
    // The space, the store, the evidence, the opening, three records, the file.
    assert_eq!(at, 8);
}

/// **Wherever `close` is killed, the old store keeps every byte,** and the next
/// one ends it.
#[test]
fn a_close_that_is_killed_at_any_change_can_be_done_again() {
    let mut at = 0;
    loop {
        let folder = Folder::used();
        folder.next(&["give-back"]);
        let bytes = records(&folder.old());
        if !killed(&folder, "close", at) {
            break;
        }
        for (name, was) in &bytes {
            let is = fs::read(folder.old().join(name)).unwrap();
            assert!(is.starts_with(was), "before change {at}: {name}");
        }
        // It gets none of the space back that it gave.
        assert!(taken(&folder.old()) < 1 << 20, "before change {at}");
        let fits = follows(&folder.at("new"), &folder.old()).unwrap();
        assert!(matches!(fits, Follows::Yes { .. }), "{at}: {fits:?}");
        let done = folder.close();
        assert_eq!(done.code, 0, "{at}: {}", done.messages);
        assert_eq!(
            follows(&folder.at("new"), &folder.old()).unwrap(),
            Follows::Yes { ended: true },
            "{at}"
        );
        assert!(taken(&folder.old()) < 64 << 10, "{at}");
        at += 1;
    }
    // The opening, two records, the space.
    assert_eq!(at, 4);
}

/// A disk that is full at any change has its own number, for the installer.
#[test]
fn a_full_disk_is_said_with_its_own_number() {
    for (word, changes) in [("next", 8), ("close", 4)] {
        for at in 0..=changes {
            let folder = Folder::used();
            folder.usage(folder.id(), 2);
            if word == "close" {
                folder.next(&[]);
            }
            let mut change = 0;
            let done = run_word(&folder.0, word, &mut || {
                change += 1;
                match change > at {
                    true => Err(io::ErrorKind::StorageFull.into()),
                    false => Ok(()),
                }
            });
            let code = done.err().map(|stop| stop.code());
            assert_eq!(code, (at < changes).then_some(4), "{word} at {at}");
        }
    }
}

/// A check of two stores, on everything that can be wrong between them.
#[test]
fn the_check_of_two_stores_says_what_does_not_fit() {
    let folder = Folder::used();
    folder.next(&[]);
    let new = folder.at("new");
    let fits = |old: &Path| follows(&new, old).unwrap();
    let other = Folder::used();
    assert_eq!(fits(&other.old()), Follows::OtherStore);
    assert_eq!(follows(&folder.old(), &new).unwrap(), Follows::NotSaid);

    // A record after the last one, of a member's.
    let copy = |name: &str| {
        let to = folder.at(name);
        fs::create_dir(&to).unwrap();
        for (file, bytes) in records(&folder.old()) {
            fs::write(to.join(file), bytes).unwrap();
        }
        to
    };
    let more = copy("more");
    let mut store = open(&more);
    say(
        &mut store,
        "authorization.decision",
        "launcher",
        2,
        "2026-03-05",
    );
    drop(store);
    assert_eq!(fits(&more), Follows::More);

    // The last one is gone.
    let less = copy("less");
    let segment = less.join("segment-0000000000000001");
    let length = fs::metadata(&segment).unwrap().len();
    let file = OpenOptions::new().write(true).open(segment).unwrap();
    file.set_len(length - 1).unwrap();
    assert_eq!(fits(&less), Follows::Missing);
    // Another one is in its place.
    let mut store = open(&less);
    say(
        &mut store,
        "producer.epoch_closed",
        "collector",
        2,
        "2026-03-05",
    );
    assert_eq!(store.next_position(), 5);
    drop(store);
    assert_eq!(fits(&less), Follows::Missing);
}

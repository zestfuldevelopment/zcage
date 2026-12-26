//! SEC-GOV-005, SEC-PLAT-003: an installation adds exactly what is on the list, and an
//! uninstall takes exactly that away, also after a kill at any step.
//!
//! The files are real ones in an ordinary folder. Accounts, owners and systemd are made
//! up: `Machine` keeps them in files. **A kill is a process of its own that ends at a
//! chosen step,** so nothing of it can clean up. Nothing here needs root.
#![cfg(target_os = "linux")]

#[path = "../../zcage-image/tests/common/mod.rs"]
mod common;
#[path = "steps/count.rs"]
mod count;
#[path = "steps/new_store.rs"]
mod new_store;
#[path = "steps/old_stores.rs"]
mod old_stores;
#[path = "steps/real_fails.rs"]
mod real_fails;

use common::{file, tar};
use rustix::fs::{CWD, FileType, FlockOperation, Mode, OFlags, flock, mknodat};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, RwLock};
use std::thread::{Builder, Scope};
use zcage_artifacts::{Archive, Artifact, Cpu, List, State};
use zcage_install::entries::{ACCOUNTS, ENTRIES, NUMBER, THERE_BEFORE};
use zcage_install::record::{
    BEGUN, Doing, INSTALLED, Kind as Id, NEXT, PLACE, Record, Thing, WANTS, accounts,
};
use zcage_install::steps::{
    Counted, INIT, Installer, Left, NewStore, Removed, Sources, Stop, Stored, Stores, sums,
};
use zcage_install::system::{Asked, System, Unsettled};
use zcage_install::{Kept, Kind, all, tree};

fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

fn hex(content: &[u8]) -> String {
    let sum = Sha256::digest(content);
    sum.iter().map(|b| format!("{b:02x}")).collect()
}

/// Where the made-up machines are. `ZCAGE_STEPS_DIR` names a folder for them, for example
/// one in memory, and without it they are in Cargo's folder for the files of a test. A
/// name that is no folder stops the test: it never falls back.
fn machines() -> PathBuf {
    let Some(named) = std::env::var_os("ZCAGE_STEPS_DIR") else {
        return env!("CARGO_TARGET_TMPDIR").into();
    };
    let named = PathBuf::from(named);
    assert!(
        named.is_dir(),
        "ZCAGE_STEPS_DIR must name a folder that is there, and {named:?} is none"
    );
    named
}

/// What an administrator has fetched: small archives and programs.
struct Fetched {
    folder: PathBuf,
    list: List,
    sums: String,
}

/// The archives, by name, and the list of them.
type Made = (Vec<(String, Vec<u8>)>, List);

impl Fetched {
    /// The archives and the list of them. They are the same every time, and nearly every
    /// check asks for them, so they are made once in a process and then copied.
    fn files() -> Made {
        static MADE: LazyLock<Made> = LazyLock::new(Fetched::make);
        (MADE.0.clone(), MADE.1)
    }

    fn make() -> Made {
        let mut files = Vec::new();
        let mut artifacts = Vec::new();
        for (name, path) in [("gvisor", "gvisor-bin/one"), ("image", "usr/bin/two")] {
            let text = format!("from {name}");
            let content =
                compress_to_vec(&tar(&[file(path, &text)])[..], CompressionLevel::Fastest);
            let download = format!("{name}.tar.zstd");
            artifacts.push(Artifact {
                name,
                version: "1",
                cpu: Cpu::HERE,
                publisher: "somebody",
                state: State::Listed,
                archives: leak([Archive {
                    name,
                    version: "1",
                    from: leak(format!("https://example.com/{download}")),
                    sha256: leak(hex(&content)),
                    files: leak([(path, leak(hex(text.as_bytes())).as_str(), path)]),
                }]),
                folders: &["proc"],
            });
            files.push((download, content));
        }
        let list = List {
            publishers: &[],
            minimum: &[("gvisor", "1"), ("image", "1")],
            artifacts: leak(artifacts),
        };
        (files, list)
    }

    fn sums_text() -> String {
        let mut text = String::new();
        for (name, content) in Fetched::own() {
            text += &format!("{}  {name}\n", hex(content.as_bytes()));
        }
        text
    }

    /// Our programs and units.
    fn own() -> Vec<(String, String)> {
        let name = |path: &str| path.rsplit('/').next().unwrap().to_owned();
        let own = ENTRIES.iter().filter_map(|line| match line.1 {
            Kind::Program => Some(name(line.0)),
            Kind::Unit { .. } => Some(format!("units/{}", name(line.0))),
            _ => None,
        });
        own.map(|name| (name.clone(), format!("this is {name}")))
            .collect()
    }

    fn open(folder: PathBuf) -> Fetched {
        let (_, list) = Fetched::files();
        let sums = hex(Fetched::sums_text().as_bytes());
        Fetched { folder, list, sums }
    }

    fn write(folder: PathBuf) -> Fetched {
        fs::create_dir_all(folder.join("units")).unwrap();
        for (name, content) in Fetched::files().0 {
            fs::write(folder.join(name), content).unwrap();
        }
        for (name, content) in Fetched::own() {
            fs::write(folder.join(name), content).unwrap();
        }
        fs::write(folder.join("sums"), Fetched::sums_text()).unwrap();
        Fetched::open(folder)
    }

    fn sources(&self) -> Sources<'_> {
        Sources {
            build: &self.folder,
            downloads: &self.folder,
            sums: &self.sums,
        }
    }
}

/// A made-up machine. `root` has its files, and `state` what a real one keeps elsewhere.
struct Machine {
    root: PathBuf,
    state: PathBuf,
    /// The step at which the process ends, counted from 0.
    end_at: Option<usize>,
    step: Cell<usize>,
    /// The length of each file when it was synced, by its [`key`].
    synced: RefCell<BTreeMap<String, u64>>,
    /// Before this step somebody puts a link in the place of this folder or record.
    swap: Option<(usize, &'static str)>,
    /// The disk reports an error at this sync, counted from 0.
    bad: Option<usize>,
    syncs: Cell<usize>,
    /// The lock on the old store, while the collector's program holds it.
    holds: RefCell<Option<File>>,
    /// The ID of the store that was in use at the last step.
    in_use: RefCell<Option<String>>,
    /// The collector's program was asked something and hasn't ended.
    works: Cell<bool>,
    /// Before this step somebody starts the collector by hand, and it keeps this lock.
    by_hand: Option<usize>,
    hand: RefCell<Option<File>>,
    /// How often a command waited for launches.
    pauses: Cell<usize>,
}

impl Machine {
    fn open(at: &Path, end_at: Option<usize>) -> Machine {
        Machine {
            root: at.join("root"),
            state: at.join("state"),
            end_at,
            step: Cell::new(0),
            synced: RefCell::new(BTreeMap::new()),
            swap: None,
            bad: None,
            syncs: Cell::new(0),
            holds: RefCell::new(None),
            in_use: RefCell::new(None),
            works: Cell::new(false),
            by_hand: None,
            hand: RefCell::new(None),
            pauses: Cell::new(0),
        }
    }

    fn new(name: &str) -> (Machine, PathBuf) {
        let at = folder_for(&format!("steps-{name}"));
        let _ = fs::remove_dir_all(&at);
        let machine = Machine::open(&at, None);
        fs::create_dir_all(&machine.state).unwrap();
        for folder in THERE_BEFORE.iter().filter(|folder| **folder != WANTS) {
            let mut at = String::new();
            for part in folder.split('/').skip(1) {
                at = format!("{at}/{part}");
                fs::create_dir_all(machine.at(&at)).unwrap();
                machine.dress(&at, (0, 0), 0o755);
            }
        }
        // Of others, and it has to stay.
        fs::write(machine.at("/etc/other"), "other").unwrap();
        fs::write(machine.at("/etc/systemd/system/other.service"), "other").unwrap();
        (machine, at)
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(&path[1..])
    }

    /// A file in which nothing but the content can be wrong, whatever the `umask` is.
    fn put_right(&self, path: &str, content: &str) {
        fs::write(self.at(path), content).unwrap();
        fs::set_permissions(self.at(path), Permissions::from_mode(0o644)).unwrap();
        self.is_synced(&File::open(self.at(path)).unwrap());
    }

    fn is_synced(&self, file: &File) {
        let facts = file.metadata().unwrap();
        self.synced.borrow_mut().insert(key(&facts), facts.len());
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.state.join(name)).unwrap_or_default()
    }

    fn set(&self, name: &str, text: &str) {
        let next = self.state.join(".next");
        fs::write(&next, text).unwrap();
        fs::rename(next, self.state.join(name)).unwrap();
    }

    fn has(&self, name: &str) -> bool {
        self.state.join(name).exists()
    }

    fn fails(&self, what: &str) -> io::Result<()> {
        match self.read("fails") == what {
            true => Err(io::Error::other("made up")),
            false => Ok(()),
        }
    }

    fn file_of(kind: Id) -> &'static str {
        match kind {
            Id::Group => "group",
            Id::User => "user",
            Id::UserIds => "user-ids",
            Id::GroupIds => "group-ids",
        }
    }

    /// Everything on the machine, apart from which processes run.
    fn picture(&self) -> BTreeMap<String, String> {
        let mut picture = BTreeMap::new();
        // Once, and not again for each file. Nothing writes it while this looks.
        let owners = self.read("owners");
        let mut folders = vec![self.root.clone()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                let facts = fs::symlink_metadata(&path).unwrap();
                let kind = facts.file_type();
                let content = if kind.is_dir() {
                    folders.push(path.clone());
                    "folder".to_owned()
                } else if kind.is_symlink() {
                    format!("to {:?}", fs::read_link(&path).unwrap())
                } else if kind.is_socket() {
                    "socket".to_owned()
                } else if kind.is_fifo() {
                    "pipe".to_owned()
                } else {
                    // A key is bytes, and everything else here is text.
                    match String::from_utf8(fs::read(&path).unwrap()) {
                        Ok(text) => format!("{text:?}"),
                        Err(bytes) => format!("{:?}", bytes.into_bytes()),
                    }
                };
                let mode = if kind.is_symlink() {
                    0
                } else {
                    facts.mode() & 0o7777
                };
                let owner = owner_in(&owners, &facts);
                let name = format!("/{}", path.strip_prefix(&self.root).unwrap().display());
                picture.insert(name, format!("{mode:o} {owner:?} {content}"));
            }
        }
        for name in ["group", "user", "user-ids", "group-ids"] {
            picture.insert(name.to_owned(), self.read(name));
        }
        picture
    }

    /// What changes with everything that happens to a file or folder.
    fn marks(&self) -> BTreeMap<PathBuf, (u64, i64, i64)> {
        let mut marks = BTreeMap::new();
        let mut paths = vec![self.root.clone()];
        while let Some(path) = paths.pop() {
            let facts = fs::symlink_metadata(&path).unwrap();
            if facts.is_dir() {
                let inside = fs::read_dir(&path).unwrap();
                paths.extend(inside.map(|entry| entry.unwrap().path()));
            }
            marks.insert(path, (facts.ino(), facts.ctime(), facts.ctime_nsec()));
        }
        marks
    }

    fn installer<'a>(&'a self, list: &'a List) -> Commands<'a> {
        Commands(Installer {
            root: &self.root,
            list,
            cpu: Cpu::HERE,
            system: self,
        })
    }

    fn make_folder(&self, path: &str, owner: (u32, u32), mode: u32) {
        fs::create_dir(self.at(path)).unwrap();
        self.dress(path, owner, mode);
    }

    fn dress(&self, path: &str, (user, group): (u32, u32), mode: u32) {
        fs::set_permissions(self.at(path), Permissions::from_mode(mode)).unwrap();
        self.give(&self.at(path), user, group).unwrap();
    }
}

/// The answer without the count of the stores, which depends on how far an installation
/// got.
fn uncounted(seen: Result<Left, Stop>) -> Result<Left, Stop> {
    seen.map(|left| Left {
        records: None,
        ..left
    })
}

fn is_named(left: &Left, name: &str) -> bool {
    let about = |l: &String| {
        l.strip_prefix(name)
            .is_some_and(|rest| rest.starts_with([' ', ':']))
    };
    left.other.iter().any(about)
}

/// Fails if something of ours is among `there` and not in `left`.
fn all_is_named(there: &BTreeSet<String>, made: &[Record], left: &Left, uninstall: bool) {
    let recorded = |path: &str| {
        !uninstall
            || made.iter().any(|record| {
                // Only data is left of an installation that was taken away.
                let gone = record.doing == Doing::Uninstall;
                let mut things = record.all();
                things.any(|thing| match thing {
                    Thing::Path(p) => {
                        let line = ENTRIES.iter().find(|line| line.0 == p);
                        let kept = line.is_some_and(|line| line.4 == Kept::Yes);
                        (p == path || (p == "/opt/zcage" && path.starts_with("/opt/zcage/")))
                            && (kept || !gone)
                    }
                    Thing::Account(..) => false,
                })
            })
    };
    let (_, list) = Fetched::files();
    let ours = all(ENTRIES, &list, Cpu::HERE).unwrap();
    for path in ours.into_keys().chain([WANTS.to_owned()]) {
        if !there.contains(&path) || !recorded(&path) {
            continue;
        }
        let named = left.other.iter().any(|l| {
            let rest = l.strip_prefix(path.as_str());
            rest.is_some_and(|rest| rest.starts_with([' ', ':']))
        });
        // The record of kept data belongs to it.
        let kept = left.data.contains(&path) || (path == INSTALLED && !left.data.is_empty());
        // It stays as long as a process does, and the answer says so.
        let waits = path == PLACE && there.contains(BEGUN);
        assert!(named || kept || waits, "{path} is still there: {left:?}");
    }
    for record in made.iter().filter(|_| uninstall) {
        let half = format!("/.zcage-{}", record.random);
        assert!(!there.iter().any(|path| path.contains(&half)), "{there:?}");
    }
    let waits = left.other.iter().any(|l| l.contains("when that has ended"));
    assert_eq!(there.contains(BEGUN), waits, "{left:?}");
}

/// Whether something with a name of ours isn't what an installation makes there: another
/// kind, owner or mode, or for a record another form. `was` is from a picture.
fn is_something_else(path: &str, was: &str, made: &[Record]) -> bool {
    if path == "/var/lib/zcage/.begun" {
        // Half of it can be there, also before its owner and mode are set.
        let early = was.starts_with("600 (0, ") && was.contains(") \"");
        return !early && !was.starts_with("644 (0, 0) \"");
    }
    let path = if path == BEGUN { INSTALLED } else { path };
    let Some(&(_, kind, owner, mode, _)) = ENTRIES.iter().find(|line| line.0 == path) else {
        return false;
    };
    let (user, group) = owner.split_once(':').unwrap();
    let mut ids = made.iter().filter_map(|record| {
        let id = |kind, name| record.number(kind, name);
        Some((id(Id::User, user)?, id(Id::Group, group)?))
    });
    let content = match kind {
        // It goes with its unit, whatever it is.
        Kind::Socket => return false,
        Kind::Folder | Kind::Data => "folder".to_owned(),
        Kind::Link(target) => format!("to {target:?}"),
        _ => "\"".to_owned(),
    };
    let mode = if matches!(kind, Kind::Link(_)) {
        0
    } else {
        mode
    };
    let right = |ids| was.starts_with(&format!("{mode:o} {ids:?} {content}"));
    if path == INSTALLED {
        return !right((0, 0)) || !was.contains("\"zcage-install 2 ");
    }
    // Without a record nobody knows the numbers.
    !made.is_empty() && !ids.any(right)
}

/// Fails if a command changed or removed something that isn't ours: whatever is not on
/// the list, and what has a name of ours and is something else.
fn others_are_the_same(machine: &Machine, before: &BTreeMap<String, String>, made: &[Record]) {
    others_are_as_before(machine, before, &machine.picture(), made);
}

/// The same with `after`, a picture that was taken since the command.
fn others_are_as_before(
    machine: &Machine,
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
    made: &[Record],
) {
    let (_, list) = Fetched::files();
    let listed = all(ENTRIES, &list, Cpu::HERE).unwrap();
    let data = ENTRIES.iter().filter(|line| line.1 == Kind::Data);
    let data: Vec<String> = data.map(|line| format!("{}/", line.0)).collect();
    for (path, was) in before.iter().filter(|(path, _)| path.starts_with('/')) {
        let half = |record: &Record| path.contains(&format!("/.zcage-{}", record.random));
        let ours = listed.contains_key(path)
            || [WANTS, BEGUN, "/var/lib/zcage/.begun"].contains(&path.as_str())
            || data.iter().any(|folder| path.starts_with(folder))
            || made.iter().any(half);
        let ours = ours && !is_something_else(path, was, made);
        let swapped = machine.swap.is_some_and(|(_, at)| path.starts_with(at));
        assert!(
            ours || swapped || after.get(path) == Some(was),
            "{path} was {was}"
        );
    }
}

/// A child has the open files of all threads here until its own program begins, and with
/// them the lock of a command. So none is started while a command works in this process.
static STARTING: RwLock<()> = RwLock::new(());

/// **The rule for every case here, also after each kill:** what a command refuses has
/// changed nothing, and otherwise what is still there of ours is named or kept. If it is
/// stuck, the record stays. And what isn't on the list is as it was.
struct Commands<'a>(Installer<'a, Machine>);

impl Commands<'_> {
    fn asked<T>(
        &self,
        command: impl FnOnce() -> Result<T, Stop>,
        left: impl Fn(&T) -> Option<&Left>,
    ) -> Result<T, Stop> {
        let machine = self.0.system;
        let (before, marks) = (machine.picture(), machine.marks());
        machine.in_use.take();
        let made = self.made();
        // What an earlier process left is as it is.
        if machine.at(BEGUN).is_file()
            && let Ok(begun) = File::open(machine.at(BEGUN))
        {
            machine.is_synced(&begun);
        }
        let seen = command();
        // Nothing changes the machine from here on, so one picture serves every check.
        let after = machine.picture();
        match &seen {
            Err(Stop::Refused(why)) => {
                assert_eq!(after, before, "refused: {why:?}");
                // This also shows what was changed back.
                assert_eq!(machine.marks(), marks, "refused: {why:?}");
            }
            // Nothing of it was there before, so all that is new is the installation's.
            Err(Stop::Failed(_, left)) => {
                let new = after.keys().cloned();
                let new = new.filter(|path| !before.contains_key(path)).collect();
                all_is_named(&new, &made, left, false);
            }
            Err(Stop::Stuck(why)) => {
                let swap = machine.swap.map(|(_, path)| path);
                // Then the record is in the folder that is away.
                let away = swap.is_some_and(|path| {
                    // Nothing was begun yet.
                    let first = path == NEXT;
                    first
                        || PLACE.starts_with(path)
                        || path == BEGUN && machine.state.join("gone").exists()
                });
                // After the last step only its sync can fail.
                let over = machine.bad.is_some() && !machine.at(BEGUN).exists();
                // The helper's socket is shut before anything is written down. Then the
                // record of the installation is untouched, and the answer says how to open
                // the socket again.
                let shut = why.contains("`systemctl start zcage-sockets.service`")
                    && machine.at(INSTALLED).is_file();
                assert!(
                    away || over || shut || machine.at(BEGUN).exists(),
                    "stuck: {why}"
                );
            }
            Ok(done) => {
                if let Some(left) = left(done) {
                    let there = after.keys().cloned().collect();
                    all_is_named(&there, &made, left, true);
                    self.accounts_are_named(&made, left);
                }
            }
        }
        others_are_as_before(machine, &before, &after, &made);
        seen
    }

    /// What the records say that an installation made here.
    fn made(&self) -> Vec<Record> {
        let machine = self.0.system;
        let records = [BEGUN, INSTALLED].into_iter();
        // Somebody may have put a pipe there, and that would wait for ever.
        let plain = |at: &PathBuf| fs::symlink_metadata(at).is_ok_and(|facts| facts.is_file());
        let records = records.map(|path| machine.at(path)).filter(plain);
        let records = records.filter_map(|at| fs::read(at).ok());
        records
            .filter_map(|text| Record::parse(&text).ok())
            .collect()
    }

    fn accounts_are_named(&self, made: &[Record], left: &Left) {
        for (kind, name) in accounts() {
            let number = made.iter().find_map(|record| record.number(kind, name));
            let there = self.0.system.number(kind, name).unwrap();
            if number.is_some() && there.is_some() {
                let named = left.other.iter().any(|l| l.starts_with(name));
                let kept = !left.data.is_empty() && name != ACCOUNTS[1];
                assert!(named || kept, "{name} is still there: {left:?}");
            }
        }
    }

    fn install(&self, from: &Sources) -> Result<(), Stop> {
        let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        self.asked(|| self.0.install(from), |()| None)
    }

    fn uninstall(&self, data: bool, launches: bool) -> Result<Left, Stop> {
        let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        self.asked(|| self.0.uninstall(data, launches), |left| Some(left))
    }

    fn check(&self) -> Result<Vec<String>, String> {
        let machine = self.0.system;
        let before = (machine.picture(), machine.marks());
        let said = self.0.check();
        // It only looks, and it names no command: nothing that it prints is there to be run.
        assert_eq!((machine.picture(), machine.marks()), before);
        if let Ok(lines) = &said {
            assert!(!lines.iter().any(|line| line.contains('`')), "{lines:?}");
        }
        said
    }
}

impl System for Machine {
    fn lacks(&self) -> Vec<String> {
        self.read("lacks").lines().map(str::to_owned).collect()
    }

    fn number(&self, kind: Id, name: &str) -> io::Result<Option<u32>> {
        let text = self.read(Machine::file_of(kind));
        let mut lines = text.lines().filter_map(|line| line.split_once(' '));
        Ok(lines.find(|l| l.0 == name).map(|l| l.1.parse().unwrap()))
    }

    fn free(&self, kind: Id) -> io::Result<u32> {
        self.fails("free")?;
        let used = self.read(Machine::file_of(kind)).lines().count() as u32;
        Ok(match kind {
            Id::Group => 990 - used,
            Id::User => 980 - used,
            _ => 500_000,
        })
    }

    fn add(&self, kind: Id, name: &str, number: u32) -> io::Result<()> {
        self.fails(&format!("add {name}"))?;
        assert_eq!(self.number(kind, name)?, None, "{name}");
        let file = Machine::file_of(kind);
        self.set(file, &format!("{}{name} {number}\n", self.read(file)));
        // Somebody is quicker than the installation.
        if (kind, name) == (Id::GroupIds, ACCOUNTS[1]) {
            for path in self.read("quicker").lines() {
                fs::write(self.at(path), "a stranger's")?;
            }
        }
        Ok(())
    }

    fn remove(&self, kind: Id, name: &str) -> io::Result<()> {
        // The system's tool refuses to remove a group that some user has.
        assert!(kind != Id::Group || self.number(Id::User, name)?.is_none());
        let file = Machine::file_of(kind);
        let text = self.read(file);
        let begin = format!("{name} ");
        let others = text.lines().filter(|line| !line.starts_with(&begin));
        self.set(
            file,
            &others.map(|line| format!("{line}\n")).collect::<String>(),
        );
        Ok(())
    }

    fn begin_store(&self, (user, group): (u32, u32), lock: &File) -> io::Result<()> {
        self.fails("store")?;
        // It is the lock of the command, and it is held.
        let place = File::open(self.at(PLACE))?;
        assert_eq!(lock.metadata()?.ino(), place.metadata()?.ino());
        assert!(flock(&place, FlockOperation::NonBlockingLockShared).is_err());
        // And the file that was passed is the one that holds it.
        flock(lock, FlockOperation::NonBlockingLockExclusive)?;
        for (path, _) in INIT {
            let facts = fs::symlink_metadata(self.at(path))?;
            assert_eq!(self.owner(&self.at(path), &facts), (user, group));
            assert!(fs::read_dir(self.at(path))?.next().is_none());
        }
        // As the real one: each file is written beside its name and then renamed, and the
        // folder of evidence stays empty until a launch.
        let [store, _, keys] = INIT.map(|(path, _)| self.at(path));
        let id = "0123456789abcdef0123456789abcdef";
        let key = format!("key-{id}");
        let format = format!("zcage audit store 1\nrecords zcage.audit/v1\nstore {id}\n");
        let current = format!("{id}\n");
        for (folder, making, name, text) in [
            (&store, "new-file".to_owned(), "format", &format[..]),
            (&keys, format!("{key}.new"), &key[..], "a key"),
            (&keys, "current.new".to_owned(), "current", &current[..]),
        ] {
            self.before();
            fs::write(folder.join(&making), text)?;
            self.before();
            fs::rename(folder.join(&making), folder.join(name))?;
            self.fails("half a store")?;
        }
        Ok(())
    }

    /// As the real one, which can't read a store while the collector runs. A record is a
    /// file of the store, and a piece of evidence one of the folder.
    fn count(
        &self,
        store: &Path,
        evidence: &Path,
        (user, group): (u32, u32),
        lock: &File,
    ) -> io::Result<(u64, u64)> {
        let active = self.read("active");
        if active.lines().any(|unit| unit == "zcage-audit.service") {
            return Err(io::Error::other("the collector is running"));
        }
        let number = |kind| self.number(kind, ACCOUNTS[0]).unwrap();
        assert_eq!(
            (number(Id::User), number(Id::Group)),
            (Some(user), Some(group))
        );
        assert!(self.at("/opt/zcage/zcage-audit-collector").exists());
        // It is the lock of the command.
        let place = File::open(self.at(PLACE))?;
        assert_eq!(lock.metadata()?.ino(), place.metadata()?.ino());
        self.fails("count")?;
        let asked = format!("{}{}\n", self.read("counted"), store.display());
        self.set("counted", &asked);
        if self.read("uncountable").lines().any(|s| store.ends_with(s)) {
            return Err(io::Error::other("made up: it can't be read"));
        }
        let files = |folder: &Path| fs::read_dir(folder).map(|all| all.count() as u64);
        Ok((files(store)?, files(evidence)?))
    }

    fn close(&self) -> io::Result<bool> {
        self.fails("close")?;
        // Somebody asked just before.
        self.set("running", &(self.read("running") + &self.read("late")));
        let active = self.read("active");
        let socket = |unit: &&str| *unit == SOCKETS || is_member_socket(unit);
        let open = active.lines().any(|unit| socket(&unit));
        let others: Vec<&str> = active.lines().filter(|unit| !socket(unit)).collect();
        self.set("active", &others.join("\n"));
        Ok(open)
    }

    fn open(&self) -> io::Result<()> {
        self.fails("open")?;
        let mut active: BTreeSet<String> = self.read("active").lines().map(str::to_owned).collect();
        active.insert(SOCKETS.to_owned());
        active.extend(self.read("members").lines().map(member_socket));
        self.set("active", &active.into_iter().collect::<Vec<_>>().join("\n"));
        Ok(())
    }

    fn reload(&self) -> io::Result<()> {
        Ok(())
    }

    fn start(&self, units: &[&str]) -> io::Result<()> {
        assert!(!units.iter().any(|unit| unit.contains('@')));
        // The list's entry of a member is for its readers alone.
        assert!(!units.iter().any(|unit| unit.contains('{')), "{units:?}");
        let mut active: BTreeSet<String> = self.read("active").lines().map(str::to_owned).collect();
        // One that counts as running already isn't started again, as with systemd.
        let members = units.contains(&SOCKETS) && !active.contains(SOCKETS);
        active.extend(units.iter().map(|unit| unit.to_string()));
        if members {
            active.extend(self.read("members").lines().map(member_socket));
        }
        self.set("active", &active.into_iter().collect::<Vec<_>>().join("\n"));
        let record = Record::parse(&fs::read(self.at(BEGUN))?).map_err(io::Error::other)?;
        // The numbers are in the record of the installation then, and some may run already.
        let again = record.doing == Doing::NewStore;
        let record = match again {
            true => Record::parse(&fs::read(self.at(INSTALLED))?).map_err(io::Error::other)?,
            false => record,
        };
        self.made_up_start(units)?;
        for &(path, kind, owner, mode, _) in ENTRIES.iter().filter(|l| l.0.starts_with("/run/")) {
            self.before();
            if path == "/run/zcage/audit/launcher.sock" && self.read("fails") == "a socket" {
                continue;
            }
            if path.ends_with("helper.sock") {
                // A process of a task that is there by the time of the clean-up.
                if self.has("late survivor") {
                    self.set("survivors", "4711\n");
                }
                self.fails("start")?;
            }
            let (user, group) = owner.split_once(':').unwrap();
            let id = |kind, name| record.number(kind, name).unwrap();
            if again && (self.at(path).exists() || !units.contains(&unit_of(path))) {
                continue;
            }
            match kind {
                Kind::Socket => {
                    let mode = Mode::from_raw_mode(0o600);
                    mknodat(CWD, self.at(path), FileType::Socket, mode, 0)?;
                }
                _ => fs::create_dir(self.at(path))?,
            }
            self.dress(path, (id(Id::User, user), id(Id::Group, group)), mode);
        }
        // The collector begins its store, and somebody may have asked for a launch.
        self.before();
        if !again && !self.at("/var/lib/zcage/store/audit/store").exists() {
            fs::write(self.at("/var/lib/zcage/store/audit/store"), "first record")?;
        }
        if self.has("launch") {
            self.before();
            fs::write(self.at("/var/lib/zcage/launches/1000-7"), "a launch")?;
        }
        Ok(())
    }

    fn stop(&self, units: &[&str]) -> io::Result<()> {
        assert!(!units.is_empty());
        assert!(!units.iter().any(|unit| unit.contains('{')), "{units:?}");
        self.fails("stop")?;
        self.set("stopped", &units.join("\n"));
        // Only what is named ends, and with the slice everything. A template's name means
        // each of its instances.
        let all = units.contains(&"zcage.slice");
        self.made_up_stop(units)?;
        let named = |running: &str| {
            all || units.iter().any(|unit| match unit.split_once('@') {
                Some((name, kind)) => {
                    running.starts_with(&format!("{name}@")) && running.ends_with(kind)
                }
                None => *unit == running,
            })
        };
        let active = self.read("active");
        // A member's socket is a part of the service. **Its stop takes them along only
        // while it counts as running.**
        let with_service = units.contains(&SOCKETS) && active.lines().any(|unit| unit == SOCKETS);
        let still: Vec<&str> = active
            .lines()
            .filter(|unit| !named(unit) && !(with_service && is_member_socket(unit)))
            .collect();
        match still.is_empty() {
            true => drop(fs::remove_file(self.state.join("active"))),
            false => self.set("active", &still.join("\n")),
        }
        // The launches that run are instances of the helper's template.
        let end = self.read("fails") != "end";
        if end && (all || units.contains(&"zcage-helper@.service")) {
            let _ = fs::remove_file(self.state.join("running"));
        }
        for line in ENTRIES.iter().filter(|line| line.1 == Kind::Socket) {
            if !all && !units.contains(&unit_of(line.0)) {
                continue;
            }
            self.before();
            // Like systemd, it leaves a folder that is in the place of a socket.
            match fs::remove_file(self.at(line.0)) {
                Err(e)
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::IsADirectory
                    ) =>
                {
                    return Err(e);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn launches(&self) -> io::Result<Vec<String>> {
        Ok(self.read("running").lines().map(str::to_owned).collect())
    }

    fn recover(&self) -> io::Result<Unsettled> {
        self.made_up_recover()
    }

    fn ask<'a>(
        &'a self,
        words: &[&std::ffi::OsStr],
        ids: (u32, u32),
        lock: &File,
    ) -> io::Result<Box<dyn Asked + 'a>> {
        self.made_up_ask(words, ids, lock)
    }

    fn pause(&self, _: std::time::Duration) {
        self.made_up_pause();
    }

    fn tell(&self, what: &str) {
        self.set("told", &format!("{}{what}\n", self.read("told")));
        let units = self.read("active");
        let units = if units.contains(SOCKETS) {
            "running"
        } else {
            "stopped"
        };
        let store = match self.at("/var/lib/zcage/store/audit/store").exists() {
            true => "there",
            false => "gone",
        };
        self.set("when", &format!("{}{units} {store}\n", self.read("when")));
        if self.read("fails") == "to move" {
            let old = self.at("/var/lib/zcage/old");
            fs::set_permissions(old, Permissions::from_mode(0o555)).unwrap();
        }
    }

    fn survivors(&self, first: Option<u32>) -> io::Result<Vec<String>> {
        self.set("range", &format!("{first:?}"));
        Ok(self.read("survivors").lines().map(str::to_owned).collect())
    }

    fn before(&self) {
        // Whatever was written down is synced before the next step.
        if let Ok(facts) = fs::symlink_metadata(self.at(BEGUN))
            && facts.is_file()
        {
            let synced = self.synced.borrow().get(&key(&facts)).copied();
            assert_eq!(synced, Some(facts.len()), "not synced");
        }
        self.the_store_was_locked();
        if self.end_at == Some(self.step.get()) {
            // Nothing is cleaned up.
            std::process::exit(KILLED);
        }
        if let Some((step, path)) = self.swap
            && step == self.step.get()
            && let Ok(there) = fs::symlink_metadata(self.at(path))
            // Nothing can be made of an empty record.
            && (there.len() > 0 || !self.state.join("other").exists())
        {
            let away = self.state.join("away");
            fs::rename(self.at(path), &away).unwrap();
            let (strange, plain) = (self.state.join("strange"), self.state.join("plain"));
            if self.state.join("gone").exists() {
                // Nothing takes its place.
            } else if self.state.join("other").exists() {
                let other = another_record(&fs::read_to_string(away).unwrap());
                self.put_right(path, &other);
            } else if plain.exists() {
                self.put_right(path, &fs::read_to_string(plain).unwrap());
            } else {
                symlink(strange, self.at(path)).unwrap();
            }
        }
        self.step.set(self.step.get() + 1);
    }

    fn sync(&self, file: &File) -> io::Result<()> {
        // What was written can be there or not, and the step after it isn't taken.
        self.is_synced(file);
        let sync = self.syncs.replace(self.syncs.get() + 1);
        match self.bad == Some(sync) {
            true => Err(io::Error::other("a bad disk")),
            false => Ok(()),
        }
    }

    fn owner(&self, _: &Path, facts: &Metadata) -> (u32, u32) {
        owner_in(&self.read("owners"), facts)
    }

    fn give(&self, path: &Path, user: u32, group: u32) -> io::Result<()> {
        let facts = fs::symlink_metadata(path)?;
        if self.owner(path, &facts) != (user, group) {
            let mut file = File::options()
                .create(true)
                .append(true)
                .open(self.state.join("owners"))?;
            file.write_all(format!("{} {user} {group}\n", key(&facts)).as_bytes())?;
        }
        Ok(())
    }
}

/// Whose start makes this socket or its folder.
fn unit_of(path: &str) -> &'static str {
    match path.starts_with("/run/zcage/audit") {
        true => "zcage-audit.service",
        false => SOCKETS,
    }
}

/// The unit that makes the members' sockets.
const SOCKETS: &str = "zcage-sockets.service";

fn member_socket(user: &str) -> String {
    format!("zcage-helper@{user}.socket")
}

fn is_member_socket(unit: &str) -> bool {
    unit.starts_with("zcage-helper@") && unit.ends_with(".socket")
}

fn key(facts: &Metadata) -> String {
    let made = facts.created().unwrap();
    let made = made.duration_since(std::time::UNIX_EPOCH).unwrap();
    format!("{}-{}", facts.ino(), made.as_nanos())
}

/// Who the made-up machine says a file belongs to, from its list of them.
fn owner_in(owners: &str, facts: &Metadata) -> (u32, u32) {
    // A number of a file is used again, so its time belongs to it.
    let key = key(facts);
    let last = owners
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix(&key));
    last.map_or((0, 0), |ids| {
        let (user, group) = ids.trim().split_once(' ').unwrap();
        (user.parse().unwrap(), group.parse().unwrap())
    })
}

const KILLED: i32 = 9;
const CHILD: &str = "ZCAGE_INSTALL_CHILD";

/// Runs only when a test here starts it: one command that ends at a step.
#[test]
fn child() {
    let Some(what) = std::env::var_os(CHILD) else {
        return;
    };
    let what = what.into_string().unwrap();
    let [at, fetched, command, end] = what.split('|').collect::<Vec<_>>().try_into().unwrap();
    let fetched = Fetched::open(fetched.into());
    let machine = Machine::open(Path::new(at), end.parse().ok());
    let installer = machine.installer(&fetched.list);
    let done = match command {
        "install" | "failing install" => installer
            .install(&fetched.sources())
            .map(|()| Left::default()),
        "uninstall" => installer.uninstall(false, false),
        "remove" => installer.uninstall(true, false),
        "remove-store" => installer
            .remove_store(EARLIER.rsplit('/').next().unwrap())
            .map(|_| Left::default()),
        "new-store" => installer.new_store(false, false).map(|_| Left::default()),
        _ => unreachable!(),
    };
    fs::write(Path::new(at).join("said"), format!("{done:?}")).unwrap();
    std::process::exit(match done {
        Ok(_) => 0,
        Err(Stop::Refused(_)) => 3,
        Err(Stop::Failed(..)) => 4,
        Err(Stop::Stuck(_)) => 5,
    });
}

/// Whether the command was killed. Any other end but the wanted one fails the test.
fn killed(at: &Path, fetched: &Fetched, command: &str, step: usize) -> bool {
    let child = Command::new(std::env::current_exe().unwrap());
    killed_as(child, at, fetched, command, step)
}

/// The same for a `child` that is started in some other way.
fn killed_as(mut child: Command, at: &Path, fetched: &Fetched, command: &str, step: usize) -> bool {
    let what = [
        at.to_str().unwrap(),
        fetched.folder.to_str().unwrap(),
        command,
    ];
    child
        .args(["child", "--exact", "--nocapture"])
        .env(CHILD, format!("{}|{step}", what.join("|")))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let starting = STARTING.write().unwrap_or_else(|e| e.into_inner());
    // It returns when the child's own program has begun.
    let child = child.spawn().unwrap();
    drop(starting);
    let output = child.wait_with_output().unwrap();
    match output.status.code() {
        Some(KILLED) => true,
        Some(0) => false,
        Some(4) if command == "failing install" => false,
        other => panic!(
            "{command} at {step}: {other:?} {:?} {}",
            fs::read_to_string(at.join("said")),
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

/// Calls `one` with 0, 1 and so on, four at a time, until it says that this step doesn't
/// exist. Returns how many there were.
fn each_step(one: impl Fn(usize) -> bool + Sync) -> usize {
    let (next, end) = (AtomicUsize::new(0), AtomicUsize::new(usize::MAX));
    std::thread::scope(|s| {
        for _ in 0..4 {
            spawn(s, || {
                loop {
                    let step = next.fetch_add(1, Ordering::Relaxed);
                    if step >= end.load(Ordering::Relaxed) {
                        break;
                    }
                    if !one(step) {
                        end.fetch_min(step, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    end.into_inner()
}

/// The folder of a fixed name among the made-up machines. No two tests share one.
fn folder_for(name: &str) -> PathBuf {
    let folder = machines().join(name);
    claim(&folder);
    folder
}

/// **Each folder is one test's.** Whoever uses one removes what is at its place first, so
/// with a name that two tests use, one takes the other's files away while both run. The
/// same test may use a name again.
fn claim(folder: &Path) {
    static CLAIMED: Mutex<BTreeMap<PathBuf, String>> = Mutex::new(BTreeMap::new());
    let test = test_name();
    let mut claimed = CLAIMED.lock().unwrap_or_else(|e| e.into_inner());
    let first = claimed.entry(folder.to_owned());
    let first = first.or_insert_with(|| test.clone()).clone();
    drop(claimed);
    assert!(
        first == test,
        "the tests {first} and {test} both use {folder:?}"
    );
}

/// The name of the thread, which the test runner gives the test's.
fn test_name() -> String {
    let thread = std::thread::current();
    let name = thread
        .name()
        .expect("a thread of a test carries its name: see `spawn`");
    name.to_owned()
}

/// A further thread of a test, with the test's name.
fn spawn<'scope>(s: &'scope Scope<'scope, '_>, run: impl FnOnce() + Send + 'scope) {
    let thread = Builder::new().name(test_name());
    thread.spawn_scoped(s, run).unwrap();
}

fn fetched(name: &str) -> Fetched {
    let folder = folder_for(&format!("steps-{name}-fetched"));
    let _ = fs::remove_dir_all(&folder);
    Fetched::write(folder)
}

/// SEC-RES-004: an upgrade is an uninstall that keeps the data and an install over it. It
/// leaves the file of usage as it is, or everybody would get a new allowance. The
/// installer writes no first one: that comes with the change that switches the limits on.
#[test]
fn an_upgrade_leaves_the_file_of_usage_as_it_is() {
    let fetched = fetched("upgrade");
    let (machine, _) = Machine::new("upgrade");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let file = machine.at("/var/lib/zcage/usage/usage");
    assert!(!file.exists());
    use_it(&machine);
    let seen = || {
        let facts = fs::metadata(&file).unwrap();
        let written = (facts.ino(), facts.mtime(), facts.mtime_nsec());
        (fs::read(&file).unwrap(), written, facts.mode())
    };
    let before = seen();
    installer.uninstall(false, false).unwrap();
    assert_eq!(seen(), before);
    installer.install(&fetched.sources()).unwrap();
    assert_eq!(seen(), before);
}

/// An earlier store and its evidence, under the name that the command for a new store
/// gives it.
const EARLIER: &str = "/var/lib/zcage/old/00112233445566778899aabbccddeeff";

/// Data that a user would miss, in each folder that has some.
fn use_it(machine: &Machine) {
    let collector = [Id::User, Id::Group].map(|k| machine.number(k, ACCOUNTS[0]).unwrap());
    let collector = (collector[0].unwrap(), collector[1].unwrap());
    for (path, owner, mode) in [
        (EARLIER.to_owned(), (0, 0), 0o755),
        (format!("{EARLIER}/audit"), collector, 0o700),
        (format!("{EARLIER}/evidence"), collector, 0o700),
    ] {
        if !machine.at(&path).exists() {
            fs::create_dir(machine.at(&path)).unwrap();
        }
        machine.dress(&path, owner, mode);
    }
    fs::write(machine.at(&format!("{EARLIER}/audit/store")), "old records").unwrap();
    fs::write(machine.at(&format!("{EARLIER}/evidence/1")), "old evidence").unwrap();
    for (path, text) in [
        ("/var/lib/zcage/store/audit/store", "many records"),
        ("/var/lib/zcage/store/evidence/1", "evidence"),
        ("/var/lib/zcage/keys/1", "a key"),
        ("/var/lib/zcage/usage/usage", "usage"),
        ("/var/lib/zcage/launches/1000-1", "a launch"),
    ] {
        fs::write(machine.at(path), text).unwrap();
    }
    let own = "{\"format\": 1, \"evidence_days\": 7}";
    fs::write(machine.at("/etc/zcage/audit.json"), own).unwrap();
}

/// The picture without what is only there while a command works, which has other bytes
/// each time.
fn without_record(mut picture: BTreeMap<String, String>) -> BTreeMap<String, String> {
    picture.remove(INSTALLED);
    picture
}

fn no_unit_runs(machine: &Machine) {
    assert!(!machine.has("active"));
}

#[test]
fn an_installation_adds_the_list_and_an_uninstall_takes_it_away() {
    let fetched = fetched("whole");
    let (machine, _) = Machine::new("whole");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    assert_eq!(installer.check().unwrap(), ["zcage is not installed"]);
    installer.install(&fetched.sources()).unwrap();
    assert_eq!(installer.check().unwrap(), Vec::<String>::new());
    let after = machine.picture();
    // Both directions. The first record isn't on the list, but its folder is.
    let added = after.keys().filter(|path| !before.contains_key(*path));
    let added: BTreeSet<String> = added.cloned().collect();
    let mut listed: BTreeSet<String> = all(ENTRIES, &fetched.list, Cpu::HERE)
        .unwrap()
        .into_keys()
        .collect();
    listed.insert(WANTS.to_owned());
    for made in [
        "store/audit/store",
        "store/audit/format",
        "keys/key-0123456789abcdef0123456789abcdef",
        "keys/current",
    ] {
        listed.insert(format!("/var/lib/zcage/{made}"));
    }
    assert_eq!(added, listed);
    for (path, before) in before.iter().filter(|(path, _)| path.starts_with('/')) {
        assert_eq!(after.get(path), Some(before), "{path}");
    }
    for (kind, name) in accounts() {
        assert!(machine.number(kind, name).unwrap().is_some(), "{name}");
    }
    let ranges = [Id::UserIds, Id::GroupIds].map(|k| machine.number(k, ACCOUNTS[1]).unwrap());
    assert_eq!(ranges[0], ranges[1]);
    let audit = &after["/var/lib/zcage/store/audit"];
    let [user, group] = [Id::User, Id::Group].map(|k| machine.number(k, ACCOUNTS[0]).unwrap());
    assert_eq!(
        *audit,
        format!("700 ({}, {}) folder", user.unwrap(), group.unwrap())
    );

    let again = installer.install(&fetched.sources());
    assert_eq!(
        again,
        Err(Stop::Refused(vec!["zcage is installed already".into()]))
    );
    assert_eq!(
        uncounted(installer.uninstall(true, false)).unwrap(),
        Left::default()
    );
    assert_eq!(machine.picture(), before);
    no_unit_runs(&machine);
    // And once more, when nothing is there.
    assert_eq!(installer.uninstall(true, false).unwrap(), Left::default());
    assert_eq!(machine.picture(), before);
}

/// SEC-GOV-005: a member's socket is on no line of `ENTRIES`. An uninstall stops it all
/// the same, also if the unit of the service has failed and somebody has started a socket
/// by hand: then a stop of the service takes none along.
#[test]
fn an_uninstall_stops_every_members_socket() {
    let fetched = fetched("members-go");
    for service_runs in [true, false] {
        let (machine, _) = Machine::new("members-go");
        machine.set("members", "1000\n1001");
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        for user in ["1000", "1001"] {
            assert!(machine.read("active").contains(&member_socket(user)));
        }
        assert!(machine.picture().keys().all(|path| !path.contains('{')));
        if !service_runs {
            let active = machine.read("active");
            let others: Vec<&str> = active.lines().filter(|u| *u != SOCKETS).collect();
            machine.set("active", &others.join("\n"));
        }
        installer.uninstall(false, false).unwrap();
        no_unit_runs(&machine);
    }
}

#[test]
fn kept_data_is_used_again_and_goes_only_when_asked() {
    let fetched = fetched("kept");
    let (machine, _) = Machine::new("kept");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    use_it(&machine);
    let used = machine.picture();
    let left = installer.uninstall(false, false).unwrap();
    assert!(left.other.is_empty() && left.data.contains(&"/var/lib/zcage/keys".to_owned()));
    let kept = machine.picture();
    for line in ENTRIES {
        assert_eq!(kept.contains_key(line.0), line.4 == Kept::Yes, "{}", line.0);
    }
    for path in used
        .keys()
        .filter(|p| p.starts_with("/var/lib/zcage/") && *p != INSTALLED)
    {
        assert_eq!(kept.get(path), used.get(path), "{path}");
    }
    no_unit_runs(&machine);
    assert_eq!(machine.number(Id::User, ACCOUNTS[1]).unwrap(), None);
    // Nothing more goes without the option.
    let again = installer.uninstall(false, false).unwrap();
    assert_eq!((again.data, again.records), (left.data.clone(), None));
    assert_eq!(again.other, left.other);
    assert_eq!(machine.picture(), kept);

    installer.install(&fetched.sources()).unwrap();
    assert_eq!(installer.check().unwrap(), Vec::<String>::new());
    assert_eq!(without_record(machine.picture()), without_record(used));
    installer.uninstall(false, false).unwrap();
    assert_eq!(
        uncounted(installer.uninstall(true, false)),
        Ok(Left::default())
    );
    assert_eq!(machine.picture(), before);
}

/// Each step of an installation, and then each step of the cleaning up after it.
#[test]
fn a_killed_installation_leaves_only_its_data_after_an_uninstall() {
    let fetched = fetched("install");
    let steps = each_step(|step| {
        let (machine, at) = Machine::new(&format!("install-{step}"));
        let before = machine.picture();
        let more = killed(&at, &fetched, "install", step);
        if more {
            only_what_was_said(&machine, &before);
            let begun = machine.picture() != before;
            // After the last step it is installed, and then the data goes only when asked.
            let whole = machine.at(INSTALLED).exists();
            let refused = machine.installer(&fetched.list).install(&fetched.sources());
            assert_eq!(
                matches!(refused, Err(Stop::Refused(_))),
                begun,
                "{step}: {refused:?}"
            );
            let command = if whole || !begun {
                "remove"
            } else {
                "uninstall"
            };
            assert!(!killed(&at, &fetched, command, usize::MAX - 1));
            remove_what_stayed(&machine, &at, &fetched, &before);
            assert_eq!(machine.picture(), before, "{step}");
            no_unit_runs(&machine);
        }
        fs::remove_dir_all(at).unwrap();
        more
    });
    assert!(steps > 100, "{steps}");
}

/// An installation that didn't finish leaves its stores, and they go when that is asked.
fn remove_what_stayed(
    machine: &Machine,
    at: &Path,
    fetched: &Fetched,
    before: &BTreeMap<String, String>,
) {
    if machine.picture() != *before {
        assert!(machine.at(INSTALLED).exists() && !machine.at(BEGUN).exists());
        // Whatever a kill left can be installed on, except stores that were only partly
        // begun. Nothing ran on those, so removing them loses nothing.
        match partly_begun(machine) {
            true => {
                let seen = machine.installer(&fetched.list).install(&fetched.sources());
                let Err(Stop::Refused(why)) = seen else {
                    panic!("{seen:?}");
                };
                assert!(why[0].contains("uninstall --remove-data"), "{why:?}");
            }
            false => assert!(!killed(at, fetched, "install", usize::MAX - 1)),
        }
        assert!(!killed(at, fetched, "remove", usize::MAX - 1));
    }
}

/// Whether the collector's `init` was begun in the stores and not finished, by an
/// installation that nothing ran on.
fn partly_begun(machine: &Machine) -> bool {
    let record = fs::read(machine.at(INSTALLED)).unwrap();
    let used =
        |path: &str| fs::read_dir(machine.at(path)).is_ok_and(|mut all| all.next().is_some());
    let whole = |(path, last): (&str, Option<&str>)| match last {
        Some(last) => machine.at(&format!("{path}/{last}")).is_file(),
        None => machine.at(path).is_dir(),
    };
    Record::parse(&record).unwrap().never_ran
        && INIT.iter().any(|(path, _)| used(path))
        && !INIT.into_iter().all(whole)
}

/// Everything that is new is in the record, or has a name that only the record gives.
fn only_what_was_said(machine: &Machine, before: &BTreeMap<String, String>) {
    let record = fs::read(machine.at(BEGUN)).ok();
    let record = record.map(|text| Record::parse(&text).unwrap());
    let installed = machine.at(INSTALLED).exists();
    for path in machine.picture().keys().filter(|p| p.starts_with('/')) {
        if before.contains_key(path) || installed && record.is_none() {
            continue;
        }
        let place = [PLACE, BEGUN, "/var/lib/zcage/.begun"].contains(&path.as_str());
        let said = record.as_ref().is_some_and(|record| {
            let half = format!("/.zcage-{}", record.random);
            let text = record.text();
            path.contains(&half)
                || text.lines().any(|line| {
                    line.split_once(" path ").is_some_and(|(_, said)| {
                        path == said || said != PLACE && path.starts_with(&format!("{said}/"))
                    })
                })
        });
        assert!(place || said, "{path} is there and was not written down");
    }
}

#[test]
fn a_clean_up_can_be_killed_too() {
    let fetched = fetched("both");
    // Every part of the installation: accounts, folders, programs, units, sockets.
    let steps = (3..150).step_by(7);
    let tried = AtomicUsize::new(0);
    for first in steps {
        each_step(|second| {
            let (machine, at) = Machine::new(&format!("both-{first}-{second}"));
            let before = machine.picture();
            assert!(killed(&at, &fetched, "install", first), "{first}");
            let more = killed(&at, &fetched, "uninstall", second);
            if more {
                assert!(!killed(&at, &fetched, "uninstall", usize::MAX - 1));
                tried.fetch_add(1, Ordering::Relaxed);
            }
            remove_what_stayed(&machine, &at, &fetched, &before);
            assert_eq!(machine.picture(), before, "{first} {second}");
            no_unit_runs(&machine);
            fs::remove_dir_all(at).unwrap();
            more
        });
    }
    assert!(tried.into_inner() > 200);
}

/// The test for the records, evidence and keys: every byte of them is as before.
#[test]
fn a_killed_installation_never_touches_kept_data() {
    let fetched = fetched("data");
    let steps = each_step(|step| {
        let (machine, at) = Machine::new(&format!("data-{step}"));
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        use_it(&machine);
        installer.uninstall(false, false).unwrap();
        let kept = machine.picture();
        let same = |when: &str| {
            let now = machine.picture();
            for (path, was) in kept.iter().filter(|(path, _)| path.contains("/zcage")) {
                if path != INSTALLED {
                    assert_eq!(now.get(path), Some(was), "{when} {step}: {path}");
                }
            }
        };
        let more = killed(&at, &fetched, "install", step);
        same("after the kill");
        if more {
            // The clean-up is killed as well, each time somewhere else.
            let again = killed(&at, &fetched, "uninstall", step % 60);
            same("after the second kill");
            if again {
                assert!(!killed(&at, &fetched, "uninstall", usize::MAX - 1));
            }
            assert_eq!(
                without_record(machine.picture()),
                without_record(kept.clone())
            );
            assert!(machine.at(INSTALLED).exists() && !machine.at(BEGUN).exists());
            no_unit_runs(&machine);
            installer.install(&fetched.sources()).unwrap();
            same("after the next installation");
        }
        fs::remove_dir_all(at).unwrap();
        more
    });
    assert!(steps > 80, "{steps}");
}

#[test]
fn a_killed_uninstall_goes_on() {
    let fetched = fetched("uninstall");
    for command in ["uninstall", "remove"] {
        let steps = each_step(|step| {
            let (machine, at) = Machine::new(&format!("{command}-{step}"));
            let before = machine.picture();
            let installer = machine.installer(&fetched.list);
            installer.install(&fetched.sources()).unwrap();
            use_it(&machine);
            let used = machine.picture();
            let more = killed(&at, &fetched, command, step);
            let begun = fs::read(machine.at(BEGUN)).ok();
            let doing = begun.map(|text| Record::parse(&text).unwrap().doing);
            if doing == Some(Doing::Remove) {
                let now = machine.picture();
                let refused = installer.uninstall(false, false);
                assert!(matches!(refused, Err(Stop::Refused(_))), "{refused:?}");
                assert_eq!(machine.picture(), now);
            }
            if more {
                assert!(!killed(&at, &fetched, command, usize::MAX - 1));
            }
            no_unit_runs(&machine);
            if command == "remove" {
                assert_eq!(machine.picture(), before, "{step}");
            } else {
                let kept = machine.picture();
                for line in ENTRIES {
                    assert_eq!(kept.contains_key(line.0), line.4 == Kept::Yes, "{}", line.0);
                }
                for path in used.keys().filter(|p| p.starts_with("/var/lib/zcage/")) {
                    let same = path == INSTALLED || kept.get(path) == used.get(path);
                    assert!(same, "{step}: {path}");
                }
                // And it can be installed again.
                installer.install(&fetched.sources()).unwrap();
            }
            fs::remove_dir_all(at).unwrap();
            more
        });
        assert!(steps > 40, "{command} {steps}");
    }
}

/// The units start before the end of an installation. If somebody was so quick, the
/// record of the launch stays.
#[test]
fn a_launch_during_a_killed_installation_keeps_all_data() {
    let fetched = fetched("quick");
    let count = AtomicUsize::new(0);
    each_step(|step| {
        let (machine, at) = Machine::new(&format!("quick-{step}"));
        machine.set("launch", "");
        let before = machine.picture();
        let more = killed(&at, &fetched, "install", step);
        let launched = machine.at("/var/lib/zcage/launches/1000-7").exists();
        if more && launched && machine.at(BEGUN).exists() {
            count.fetch_add(1, Ordering::Relaxed);
            let installer = machine.installer(&fetched.list);
            for second in 0..30 {
                if !killed(&at, &fetched, "uninstall", second) {
                    break;
                }
            }
            let left = installer.uninstall(false, false).unwrap();
            assert!(
                left.data.contains(&"/var/lib/zcage/launches".to_owned()),
                "{left:?}"
            );
            let kept = machine.picture();
            assert!(kept["/var/lib/zcage/store/audit/store"].contains("first record"));
            assert!(kept.contains_key("/var/lib/zcage/launches/1000-7"));
            for line in ENTRIES {
                assert_eq!(kept.contains_key(line.0), line.4 == Kept::Yes, "{}", line.0);
            }
            installer.install(&fetched.sources()).unwrap();
        } else if more {
            machine
                .installer(&fetched.list)
                .uninstall(true, false)
                .unwrap();
            assert_eq!(machine.picture(), before);
        }
        fs::remove_dir_all(at).unwrap();
        more
    });
    assert!(count.into_inner() > 0);
}

#[test]
fn something_of_a_stranger_is_named_and_not_changed() {
    let fetched = fetched("stranger");
    let (machine, _) = Machine::new("stranger");
    let installer = machine.installer(&fetched.list);
    let refused = |name: &str| {
        let before = machine.picture();
        let seen = installer.install(&fetched.sources());
        let Err(Stop::Refused(why)) = seen else {
            panic!("{name}: {seen:?}");
        };
        assert!(why.iter().any(|why| why.contains(name)), "{name}: {why:?}");
        assert_eq!(machine.picture(), before, "{name}");
        // An uninstall leaves it as well.
        let _ = installer.uninstall(true, true);
        assert_eq!(machine.picture(), before, "{name}");
    };
    for line in ENTRIES {
        let above = Path::new(line.0).parent().unwrap().to_str().unwrap();
        // The others are in one of our own folders, which is refused by itself.
        if !THERE_BEFORE.contains(&above) || above == WANTS {
            continue;
        }
        let at = machine.at(line.0);
        fs::write(&at, "a stranger's").unwrap();
        refused(line.0);
        fs::remove_file(&at).unwrap();
        symlink("/nowhere", &at).unwrap();
        refused(line.0);
        fs::remove_file(&at).unwrap();
        machine.make_folder(line.0, (0, 0), 0o755);
        fs::write(at.join("x"), "a stranger's").unwrap();
        refused(line.0);
        fs::remove_dir_all(&at).unwrap();
    }
    for (kind, name) in accounts() {
        machine.set(Machine::file_of(kind), &format!("{name} 7\n"));
        refused(name);
        machine.set(Machine::file_of(kind), "");
    }
    // A folder of the system that others can change, or that isn't there. Each that the
    // installer looks at is tried alone. The last on this path may be missing, and is here
    // for the loop only.
    let wants = "/etc/systemd/system/multi-user.target.wants";
    machine.make_folder(wants, (0, 0), 0o755);
    for folder in [
        "/etc",
        "/etc/systemd",
        "/etc/systemd/system",
        wants,
        "/opt",
        "/run",
        "/usr",
        "/usr/local",
        "/usr/local/bin",
        "/var",
        "/var/lib",
    ] {
        let open = format!("others can change {folder}");
        machine.dress(folder, (0, 0), 0o775);
        refused(&open);
        machine.dress(folder, (7, 0), 0o755);
        refused(&open);
        machine.dress(folder, (0, 0), 0o755);
    }
    fs::remove_dir(machine.at(wants)).unwrap();
    fs::remove_dir(machine.at("/opt")).unwrap();
    refused("/opt is missing");
    machine.make_folder("/opt", (0, 0), 0o755);
    machine.set("lacks", "no cgroups");
    refused("no cgroups");
    machine.set("lacks", "");
    installer.install(&fetched.sources()).unwrap();
}

/// What somebody changed after the installation isn't ours any more.
#[test]
fn an_uninstall_leaves_what_is_not_as_it_was_made() {
    let fetched = fetched("changed");
    let (machine, _) = Machine::new("changed");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    let link = "/usr/local/bin/zcage";
    let unit = "/etc/systemd/system/zcage-audit.service";
    let program = "/opt/zcage/zcage-helper";
    let digest = "/opt/zcage/gvisor/gvisor-bin/one";
    for (path, about) in [
        (link, "link"),
        (unit, "content"),
        (program, "content"),
        (digest, "content"),
        (program, "mode"),
        (unit, "owner"),
        ("/opt/zcage/mine", "extra"),
        ("/opt/zcage/sums", "content"),
        ("/run/zcage/work", "mode"),
        ("/var/lib/zcage/store/audit", "owner"),
        ("/var/lib/zcage/store", "owner"),
        ("/var/lib/zcage/store/mine", "extra"),
        ("/var/lib/zcage/old", "mode"),
        ("/var/lib/zcage/mine", "extra"),
    ] {
        installer.install(&fetched.sources()).unwrap();
        let at = machine.at(path);
        match about {
            "link" => {
                fs::remove_file(&at).unwrap();
                symlink("/bin/sh", &at).unwrap();
            }
            "content" | "extra" => fs::write(&at, "changed").unwrap(),
            "mode" => fs::set_permissions(&at, Permissions::from_mode(0o711)).unwrap(),
            _ => machine.give(&at, 7, 7).unwrap(),
        }
        let changed = machine.picture()[path].clone();
        let left = installer.uninstall(true, false).unwrap();
        assert!(
            left.other
                .iter()
                .any(|l| l.starts_with(path) || about == "extra"),
            "{left:?}"
        );
        let mut after = machine.picture();
        assert_eq!(after.get(path), Some(&changed), "{about} {path}");
        no_unit_runs(&machine);
        // Nothing else stays but the folders above it. Without `sums` nothing of ours can
        // be compared, so our programs and units stay too.
        if !path.ends_with("sums") {
            after.retain(|other, _| {
                !before.contains_key(other)
                    && !path.starts_with(other.as_str())
                    && !other.starts_with(path)
            });
            assert_eq!(after, BTreeMap::new(), "{about} {path}");
        }
        let new = after.keys().filter(|path| !before.contains_key(*path));
        for path in new.chain([&path.to_owned()]) {
            let _ = fs::remove_file(machine.at(path));
        }
        for folder in ["/opt/zcage", PLACE, "/run/zcage"] {
            let _ = fs::remove_dir_all(machine.at(folder));
        }
        for unit in ENTRIES
            .iter()
            .filter(|line| line.0.starts_with("/etc/systemd"))
        {
            let _ = fs::remove_file(machine.at(unit.0));
        }
        assert_eq!(machine.picture(), before);
    }
}

#[test]
fn kept_data_has_to_be_exactly_as_expected() {
    let fetched = fetched("exact");
    let (machine, _) = Machine::new("exact");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    use_it(&machine);
    installer.uninstall(false, false).unwrap();
    let refused = |name: &str| {
        let before = machine.picture();
        let seen = installer.install(&fetched.sources());
        assert!(
            matches!(&seen, Err(Stop::Refused(why)) if why.iter().any(|w| w.contains(name))),
            "{name}: {seen:?}"
        );
        assert_eq!(machine.picture(), before, "{name}");
    };
    for line in ENTRIES.iter().filter(|line| line.4 == Kept::Yes) {
        if [PLACE, INSTALLED].contains(&line.0) {
            continue;
        }
        let at = machine.at(line.0);
        let owner = machine.owner(&at, &fs::symlink_metadata(&at).unwrap());
        machine.dress(line.0, owner, line.3 | 0o002);
        refused(line.0);
        machine.dress(line.0, (owner.0 + 1, owner.1), line.3);
        refused(line.0);
        machine.dress(line.0, owner, line.3);
        fs::rename(&at, machine.at("/away")).unwrap();
        refused(line.0);
        fs::rename(machine.at("/away"), &at).unwrap();
    }
    let setting = "/etc/zcage/limits.json";
    let good = fs::read(machine.at(setting)).unwrap();
    for bad in ["", "{}", "{\"format\": 2}"] {
        fs::write(machine.at(setting), bad).unwrap();
        refused(setting);
    }
    fs::write(machine.at(setting), good).unwrap();
    for bad in [
        "",
        "{\"format\": 1, \"evidence_days\": 0}",
        "{\"format\": 1, \"evidence_days\": 3651}",
        "{\"format\": 1, \"evidence_days\": 1, \"x\": 1}",
        "{\"format\": 2, \"evidence_days\": 1}",
    ] {
        let at = machine.at("/etc/zcage/audit.json");
        let good = fs::read(&at).unwrap();
        fs::write(&at, bad).unwrap();
        refused("/etc/zcage/audit.json");
        fs::write(&at, good).unwrap();
    }
    // Another account has the number by now, or there is none.
    for file in ["user", "group"] {
        let good = machine.read(file);
        machine.set(file, "zcage-audit 5\nzcage 989\n");
        refused("zcage-audit");
        machine.set(file, "");
        refused("zcage-audit");
        machine.set(file, &good);
    }
    // The record itself, and one of a newer list.
    let good = fs::read_to_string(machine.at(INSTALLED)).unwrap();
    let newer = good.replacen(
        &format!("uninstall {NUMBER} "),
        &format!("uninstall {} ", NUMBER + 1),
        1,
    );
    assert_ne!(newer, good);
    fs::write(machine.at(INSTALLED), newer).unwrap();
    refused("newer list");
    fs::remove_file(machine.at(INSTALLED)).unwrap();
    refused(PLACE);
    fs::write(machine.at(INSTALLED), good).unwrap();
    machine.dress(INSTALLED, (0, 0), 0o644);
    installer.install(&fetched.sources()).unwrap();
}

#[test]
fn a_running_launch_or_a_process_that_survives_is_named() {
    let fetched = fetched("running");
    let (machine, _) = Machine::new("running");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    machine.set("running", "1000-4\n");
    let now = machine.picture();
    for data in [false, true] {
        let refused = installer.uninstall(data, false);
        assert_eq!(
            refused,
            Err(Stop::Refused(vec!["the launch 1000-4 is running".into()]))
        );
        assert_eq!(machine.picture(), now);
        assert!(machine.has("active"));
    }
    machine.set("survivors", "4711\n");
    let left = installer.uninstall(true, true).unwrap();
    only_the_tasks_are_left(&machine, &before, &left);
    let now = machine.picture();
    let again = installer.uninstall(true, true);
    assert_eq!(uncounted(again), uncounted(Ok(left)));
    assert_eq!(machine.picture(), now);
    for refused in [
        installer.uninstall(false, true).map(drop),
        installer.install(&fetched.sources()),
    ] {
        assert!(matches!(refused, Err(Stop::Refused(_))), "{refused:?}");
        assert_eq!(machine.picture(), now);
    }
    // After a restart the process is gone, and the same command finishes it.
    machine.set("survivors", "");
    assert_eq!(installer.uninstall(true, false).unwrap(), Left::default());
    assert_eq!(machine.picture(), before);
    // Beside kept data there is nothing to finish: the next installation uses it again.
    installer.install(&fetched.sources()).unwrap();
    machine.set("survivors", "4711\n");
    let left = installer.uninstall(false, false).unwrap();
    assert_eq!(left.other, ["zcage-tasks is still used by 4711"]);
    assert!(!machine.at(BEGUN).exists());
    // Its number is in a slot that a new installation would take for free.
    let now = machine.picture();
    let used = Err(Stop::Refused(vec![
        "zcage-tasks is still used by 4711".into(),
    ]));
    assert_eq!(installer.install(&fetched.sources()), used);
    assert_eq!(machine.picture(), now);
    machine.set("survivors", "");
    installer.install(&fetched.sources()).unwrap();
    assert_eq!(installer.check().unwrap(), Vec::<String>::new());
}

/// Its numbers can't go to somebody else. Nothing but these and the record is left.
fn only_the_tasks_are_left(machine: &Machine, before: &BTreeMap<String, String>, left: &Left) {
    assert!(left.data.is_empty() && left.other.len() == 1, "{left:?}");
    let said = |l: &String| l.contains("4711") && l.ends_with("when that has ended");
    assert!(left.other.iter().all(said), "{left:?}");
    let mut after = machine.picture();
    assert!(after.remove(PLACE).is_some() && after.remove(BEGUN).is_some());
    for (kind, name) in accounts() {
        let there = machine.number(kind, name).unwrap().is_some();
        assert_eq!(there, name == ACCOUNTS[1], "{name}");
        let file = Machine::file_of(kind);
        after.insert(file.into(), before[file].clone());
    }
    assert_eq!(&after, before);
}

#[test]
fn a_process_that_survives_a_killed_installation_keeps_its_number() {
    let fetched = fetched("survivor");
    for with_data in [false, true] {
        let (machine, at) = Machine::new("survivor");
        let installer = machine.installer(&fetched.list);
        if with_data {
            installer.install(&fetched.sources()).unwrap();
            use_it(&machine);
            installer.uninstall(false, false).unwrap();
        }
        let before = machine.picture();
        let step = match with_data {
            true => 70,
            false => before_the_stores(&fetched),
        };
        assert!(killed(&at, &fetched, "install", step));
        machine.set("survivors", "4711\n");
        let left = installer.uninstall(false, false).unwrap();
        assert!(left.other.iter().any(|l| l.contains("4711")), "{left:?}");
        assert!(machine.at(BEGUN).exists());
        assert!(machine.number(Id::User, ACCOUNTS[1]).unwrap().is_some());
        if !with_data {
            only_the_tasks_are_left(&machine, &before, &left);
        }
        machine.set("survivors", "");
        let left = installer.uninstall(false, false).unwrap();
        assert_eq!((left.other.len(), left.data.is_empty()), (0, !with_data));
        assert_eq!(machine.picture(), before);
    }
}

/// The first step of `install` at which `path` is there.
fn first_with(fetched: &Fetched, path: &str) -> usize {
    let name = format!("first-{:?}", std::thread::current().id());
    let made = |step: &usize| {
        let (machine, at) = Machine::new(&name);
        assert!(killed(&at, fetched, "install", *step));
        fs::symlink_metadata(machine.at(path)).is_ok()
    };
    (0..).find(made).unwrap()
}

/// The last step at which an installation has all that comes before its first store.
fn before_the_stores(fetched: &Fetched) -> usize {
    first_with(fetched, "/var/lib/zcage/launches") - 1
}

/// Another list has other digests and folders, so its program can't tell what is ours.
#[test]
fn only_the_same_list_goes_on_with_a_killed_command() {
    let fetched = fetched("lists");
    for (command, step) in [("install", 100), ("uninstall", 20), ("remove", 20)] {
        let (machine, at) = Machine::new("lists");
        let before = machine.picture();
        if command != "install" {
            let installer = machine.installer(&fetched.list);
            installer.install(&fetched.sources()).unwrap();
        }
        assert!(killed(&at, &fetched, command, step));
        let good = fs::read_to_string(machine.at(BEGUN)).unwrap();
        let mut record = Record::parse(good.as_bytes()).unwrap();
        for other in [NUMBER - 1, NUMBER + 1] {
            record.list = other;
            fs::write(machine.at(BEGUN), record.text()).unwrap();
            let now = machine.picture();
            for data in [false, true] {
                let seen = machine.installer(&fetched.list).uninstall(data, true);
                let Err(Stop::Refused(why)) = seen else {
                    panic!("{command}: {seen:?}");
                };
                // `uninstall` alone doesn't go on with this one, whatever the list is.
                let named = why[0].contains(&format!("list {other}"));
                assert!(named || command == "remove" && !data, "{why:?}");
                assert_eq!(machine.picture(), now, "{command}");
            }
        }
        fs::write(machine.at(BEGUN), good).unwrap();
        let installer = machine.installer(&fetched.list);
        installer.uninstall(command != "install", false).unwrap();
        installer.uninstall(true, false).unwrap();
        assert_eq!(machine.picture(), before);
    }
}

#[test]
fn only_the_same_list_uninstalls_a_whole_installation() {
    let fetched = fetched("whole-lists");
    let (machine, _) = Machine::new("whole-lists");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let mut record = Record::parse(&fs::read(machine.at(INSTALLED)).unwrap()).unwrap();
    record.list = NUMBER + 1;
    fs::write(machine.at(INSTALLED), record.text()).unwrap();
    let now = machine.picture();
    for data in [false, true] {
        let seen = installer.uninstall(data, true);
        assert!(matches!(seen, Err(Stop::Refused(_))), "{seen:?}");
        assert_eq!(machine.picture(), now);
    }
}

/// Only data is left then, and no digest belongs to it. So any program can remove it,
/// and go on with that after a kill.
#[test]
fn the_data_of_another_list_can_be_removed() {
    let fetched = fetched("older");
    for other in [NUMBER - 1, NUMBER + 1] {
        each_step(|step| {
            let (machine, at) = Machine::new(&format!("older-{other}-{step}"));
            let before = machine.picture();
            let installer = machine.installer(&fetched.list);
            installer.install(&fetched.sources()).unwrap();
            use_it(&machine);
            installer.uninstall(false, false).unwrap();
            let text = fs::read(machine.at(INSTALLED)).unwrap();
            let mut record = Record::parse(&text).unwrap();
            record.list = other;
            fs::write(machine.at(INSTALLED), record.text()).unwrap();
            let more = killed(&at, &fetched, "remove", step);
            if more {
                assert!(!killed(&at, &fetched, "remove", usize::MAX - 1));
            }
            assert_eq!(machine.picture(), before, "{step}");
            fs::remove_dir_all(at).unwrap();
            more
        });
    }
}

/// Its service may still run and write. So this run's data stays, and both are named.
#[test]
fn a_changed_unit_after_a_killed_installation_keeps_the_data() {
    let fetched = fetched("unit");
    let unit = "/etc/systemd/system/zcage-audit.service";
    let mut tried = 0;
    for step in 100.. {
        let (machine, at) = Machine::new("unit");
        if !killed(&at, &fetched, "install", step) || !machine.at(BEGUN).exists() {
            break;
        }
        // Before the units are started the data folders are empty.
        if !machine.at("/var/lib/zcage/store/audit/store").exists() {
            continue;
        }
        tried += 1;
        fs::write(machine.at(unit), "changed").unwrap();
        let was = machine.picture();
        for second in [3, 12, 40] {
            killed(&at, &fetched, "uninstall", second);
        }
        let left = machine
            .installer(&fetched.list)
            .uninstall(false, false)
            .unwrap();
        assert!(
            left.data.contains(&"/var/lib/zcage/store/audit".to_owned()),
            "{left:?}"
        );
        let now = machine.picture();
        for path in [
            "/var/lib/zcage/store/audit",
            "/var/lib/zcage/store/audit/store",
            unit,
        ] {
            assert_eq!(now.get(path), was.get(path), "{path}");
        }
        assert!(!machine.has("active"));
        // Named by the command that met it. Here an earlier one may have been killed.
        let (machine, at) = Machine::new("unit");
        killed(&at, &fetched, "install", step);
        fs::write(machine.at(unit), "changed").unwrap();
        let left = machine
            .installer(&fetched.list)
            .uninstall(false, false)
            .unwrap();
        assert!(left.other.iter().any(|l| l.starts_with(unit)), "{left:?}");
        assert!(machine.read("stopped").contains("zcage-audit.service"));
        assert!(
            left.data.contains(&"/var/lib/zcage/store/audit".to_owned()),
            "{left:?}"
        );
    }
    assert!(tried > 0);
}

/// Root would wait for ever for somebody who writes to a pipe.
#[test]
fn sums_is_only_read_from_a_plain_file() {
    let fetched = fetched("pipe");
    let at = fetched.folder.join("sums");
    let real = fetched.folder.join("real");
    fs::rename(&at, &real).unwrap();
    for kind in ["pipe", "link", "folder"] {
        match kind {
            "pipe" => mknodat(CWD, &at, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap(),
            "link" => symlink(&real, &at).unwrap(),
            _ => fs::create_dir(&at).unwrap(),
        }
        let (say, said) = std::sync::mpsc::channel();
        let folder = fetched.folder.clone();
        // It is left behind if it waits.
        let thread = Builder::new().name(test_name());
        let run = move || {
            let fetched = Fetched::open(folder);
            let (machine, _) = Machine::new("pipe");
            let before = machine.picture();
            // Without the wait for the others, which would then wait for this one.
            let seen = machine
                .installer(&fetched.list)
                .0
                .install(&fetched.sources());
            let _ = say.send((seen, machine.picture() == before));
        };
        thread.spawn(run).unwrap();
        let seen = said.recv_timeout(std::time::Duration::from_secs(10));
        assert!(
            matches!(seen, Ok((Err(Stop::Refused(_)), true))),
            "{kind}: {seen:?}"
        );
        if kind == "folder" {
            fs::remove_dir(&at).unwrap();
        } else {
            fs::remove_file(&at).unwrap();
        }
    }
}

#[test]
fn a_record_only_selects_from_the_list() {
    let fetched = fetched("record");
    let (machine, at) = Machine::new("record");
    assert!(killed(&at, &fetched, "install", 60));
    let installer = machine.installer(&fetched.list);
    let good = fs::read_to_string(machine.at(BEGUN)).unwrap();
    let first = good.lines().next().unwrap().to_owned();
    let random = first.split(' ').nth(4).unwrap();
    let mut bad: Vec<String> = [
        "make path /etc/other",
        "make path /etc",
        "make path /opt/zcage/zcage",
        "make path /opt/zcage/../../etc/other",
        "make path /var/lib/zcage/installed",
        "make user root 0",
        "make user zcage-audit 0",
        "make user zcage 7",
        "make user-ids zcage-audit 7",
        "make group zcage-tasks 07",
        "make group zcage-tasks -7",
        "make group other 7",
        "make path /opt/zcage",
        "kept path /etc/zcage/audit.json",
        "take path /etc/zcage/audit.json",
        "make path /etc/zcage/audit.json more",
        "",
    ]
    .map(|line| format!("{good}{line}\n"))
    .into();
    bad.extend(
        [
            "",
            "../../..",
            "ABCDEFABCDEFABCDEFABCDEFABCDEFAB",
            &random[1..],
        ]
        .map(|other| good.replacen(random, other, 1)),
    );
    bad.push(good.replacen("zcage-install 2", "zcage-install 1", 1));
    bad.push(good.replacen(" install 1", " other 1", 1));
    bad.push(good.replacen(" install 1", " install 01", 1));
    bad.push(String::new());
    for bad in bad {
        assert_ne!(bad, good);
        fs::write(machine.at(BEGUN), &bad).unwrap();
        let now = machine.picture();
        for data in [false, true] {
            let seen = installer.uninstall(data, true);
            assert!(matches!(seen, Err(Stop::Refused(_))), "{seen:?}: {bad}");
            assert_eq!(machine.picture(), now, "{bad}");
        }
    }
    // After the first line alone no other line speaks against these.
    let sums = first.split(' ').nth(5).unwrap();
    // This installation found no other record. Both ways to say it are read as written.
    let without = first.strip_suffix(" none").unwrap();
    let over = format!("{without} {sums}\n");
    let read = Record::parse(over.as_bytes()).unwrap();
    assert_eq!((read.over.as_deref(), read.text()), (Some(sums), over));
    assert!(Record::parse(format!("{first}\nmake user zcage-audit 7\n").as_bytes()).is_ok());
    for bad in [
        format!("{first}\nmake user zcage-audit 0\n"),
        format!("{first}\nmake path /opt/zcage\nkept path /etc/zcage\n"),
        first.replacen(sums, &sums[1..], 1) + "\n",
        first.replacen(sums, &format!("X{}", &sums[1..]), 1) + "\n",
        format!("{without}\n"),
        format!("{without} \n"),
        format!("{without} None\n"),
        format!("{without} {}\n", &sums[1..]),
        format!("{first} none\n"),
    ] {
        assert!(Record::parse(bad.as_bytes()).is_err(), "{bad}");
    }
    // One that others could have written, or another version of the list.
    fs::write(machine.at(BEGUN), &good).unwrap();
    machine.dress(BEGUN, (7, 0), 0o644);
    assert!(matches!(
        installer.uninstall(false, false),
        Err(Stop::Refused(_))
    ));
    machine.dress(BEGUN, (0, 0), 0o666);
    assert!(matches!(
        installer.uninstall(false, false),
        Err(Stop::Refused(_))
    ));
    machine.dress(BEGUN, (0, 0), 0o644);
    let other = good.replacen(" install 1 ", " install 2 ", 1);
    fs::write(machine.at(BEGUN), other).unwrap();
    assert!(matches!(
        installer.uninstall(false, false),
        Err(Stop::Refused(_))
    ));
    // A line that was cut short, wherever that is.
    let next = "make path /run/zcage/ids\n";
    for length in 0..next.len() {
        let text = format!("{good}{}", &next[..length]);
        assert_eq!(
            Record::parse(text.as_bytes()),
            Record::parse(good.as_bytes())
        );
    }
    assert_eq!(Record::parse(good.as_bytes()).unwrap().text(), good);
}

/// A kill while an archive is unpacked can leave anything under the random name.
#[test]
fn what_is_half_made_goes_whatever_is_in_it() {
    let fetched = fetched("half");
    let (machine, at) = Machine::new("half");
    let before = machine.picture();
    assert!(killed(&at, &fetched, "install", 60));
    let record = Record::parse(&fs::read(machine.at(BEGUN)).unwrap()).unwrap();
    let half = machine.at(&format!("/etc/.zcage-{}", record.random));
    let other = machine.at("/etc/.zcage-00000000000000000000000000000000");
    fs::create_dir_all(half.join("a/b")).unwrap();
    fs::write(half.join("a/b/c"), "x").unwrap();
    symlink(machine.at("/etc"), half.join("a/link")).unwrap();
    symlink(machine.at("/etc/other"), half.join("file")).unwrap();
    fs::write(&other, "a stranger's").unwrap();
    machine
        .installer(&fetched.list)
        .uninstall(false, false)
        .unwrap();
    // No link was followed, and a name with another number isn't ours.
    assert_eq!(fs::read_to_string(&other).unwrap(), "a stranger's");
    fs::remove_file(&other).unwrap();
    assert_eq!(machine.picture(), before);
}

/// The kernel refuses the way into another mount and through a link.
#[test]
fn removing_a_folder_never_leaves_its_mount() {
    let top = File::open("/").unwrap();
    assert_eq!(
        tree::enter(&top, c"proc").unwrap_err(),
        rustix::io::Errno::XDEV
    );
    let (machine, _) = Machine::new("mount");
    symlink("opt", machine.at("/link")).unwrap();
    let root = File::open(&machine.root).unwrap();
    assert!(tree::enter(&root, c"opt").is_ok());
    assert!(tree::enter(&root, c"link").is_err());
    assert!(tree::enter(&root, c"..").is_err());
    fs::write(machine.at("/opt/x"), "x").unwrap();
    assert!(tree::open(&machine.root, "/opt", OFlags::DIRECTORY).is_ok());
    assert!(tree::open(&machine.root, "/opt/x", OFlags::empty()).is_ok());
    // Not in the last part, not in one above it, and not out of the top.
    for path in ["/link", "/link/x", "/opt/../../x", "/opt/x/y"] {
        assert!(
            tree::open(&machine.root, path, OFlags::empty()).is_err(),
            "{path}"
        );
    }
    assert!(tree::open(&machine.root, "/opt/x", OFlags::DIRECTORY).is_err());
    assert!(tree::remove_folder(&root, c"link", &|| {}).is_err());
    assert!(tree::remove_folder(&root, c"nothing", &|| {}).is_err());
    assert!(machine.at("/opt/x").exists() && machine.at("/link").is_symlink());
    tree::remove(&root, c"link", &|| {}).unwrap();
    tree::remove(&root, c"link", &|| {}).unwrap();
    assert!(machine.at("/opt").is_dir());
}

#[test]
fn only_one_command_works_at_a_time() {
    use rustix::fs::{FlockOperation, flock};
    let fetched = fetched("two");
    let (machine, _) = Machine::new("two");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let now = machine.picture();
    let other = File::open(machine.at(PLACE)).unwrap();
    flock(&other, FlockOperation::LockExclusive).unwrap();
    let works = |seen: Result<(), Stop>| match seen {
        Err(Stop::Refused(why)) => assert!(why[0].contains("another command"), "{why:?}"),
        seen => panic!("{seen:?}"),
    };
    works(installer.uninstall(true, true).map(drop));
    works(installer.install(&fetched.sources()));
    assert_eq!(machine.picture(), now);
    drop(other);
    // Beside kept data nothing else would refuse.
    installer.uninstall(false, true).unwrap();
    let now = machine.picture();
    let other = File::open(machine.at(PLACE)).unwrap();
    flock(&other, FlockOperation::LockExclusive).unwrap();
    works(installer.install(&fetched.sources()));
    assert_eq!(machine.picture(), now);
    drop(other);
    installer.uninstall(true, true).unwrap();
}

#[test]
fn an_installation_that_fails_leaves_nothing() {
    let good = fetched("fails");
    let (machine, _) = Machine::new("fails");
    let before = machine.picture();
    let installer = machine.installer(&good.list);
    let failed = |about: &str| {
        let seen = installer.install(&good.sources());
        assert!(
            matches!(&seen, Err(Stop::Failed(_, left)) if *left == Left::default()),
            "{about}: {seen:?}"
        );
        assert_eq!(machine.picture(), before, "{about}");
        no_unit_runs(&machine);
    };
    for what in [
        "free",
        "add zcage",
        "add zcage-tasks",
        "store",
        "half a store",
    ] {
        machine.set("fails", what);
        failed(what);
    }
    // The links for the boot are made, so something may have run on the stores.
    for what in ["start", "a socket"] {
        machine.set("fails", what);
        let seen = installer.install(&good.sources());
        let Err(Stop::Failed(_, left)) = seen else {
            panic!("{what}: {seen:?}");
        };
        for store in stores() {
            assert!(left.data.contains(&store.to_owned()), "{what}: {left:?}");
            assert!(machine.at(store).is_dir(), "{what}: {store}");
        }
        assert!(!machine.at(BEGUN).exists() && !machine.at("/opt/zcage").exists());
        no_unit_runs(&machine);
        // And it can be installed again.
        machine.set("fails", "");
        installer.install(&good.sources()).unwrap();
        installer.uninstall(true, false).unwrap();
        assert_eq!(machine.picture(), before, "{what}");
    }
    let changed: Vec<String> = Fetched::own().into_iter().map(|own| own.0).collect();
    for name in changed
        .iter()
        .map(String::as_str)
        .chain(["gvisor.tar.zstd", "image.tar.zstd"])
    {
        let at = good.folder.join(name);
        let content = fs::read(&at).unwrap();
        fs::write(&at, "changed").unwrap();
        failed(name);
        fs::remove_file(&at).unwrap();
        failed(name);
        fs::write(&at, content).unwrap();
    }
    // Before anything is made: `sums` has to have the digest that was given.
    fs::write(
        good.folder.join("sums"),
        format!("{}\n", Fetched::sums_text()),
    )
    .unwrap();
    assert!(matches!(
        installer.install(&good.sources()),
        Err(Stop::Refused(_))
    ));
    assert_eq!(machine.picture(), before);
}

#[test]
fn sums_has_exactly_our_programs_and_units() {
    let good = Fetched::sums_text();
    assert_eq!(sums(good.as_bytes()).unwrap().len(), Fetched::own().len());
    let (first, rest) = good.split_once('\n').unwrap();
    let digest = &first[..64];
    for bad in [
        String::new(),
        rest.to_owned(),
        format!("{good}{first}\n"),
        format!("{good}{digest}  other\n"),
        format!("{good}{digest}  ../zcage\n"),
        good.replacen("  ", " ", 1),
        good.replacen(digest, &digest[1..], 1),
        good.replacen(digest, &digest.to_uppercase(), 1),
    ] {
        assert!(sums(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(sums(b"\xff").is_err());
}

/// The folder may be there or not, and somebody else may use it by the time we go.
#[test]
fn the_wants_folder_goes_only_if_we_made_it_and_nobody_uses_it() {
    let fetched = fetched("wants");
    let (machine, _) = Machine::new("wants");
    let installer = machine.installer(&fetched.list);
    let other = format!("{WANTS}/other.service");
    installer.install(&fetched.sources()).unwrap();
    symlink("../other.service", machine.at(&other)).unwrap();
    let left = installer.uninstall(true, false).unwrap();
    assert_eq!(left.other, [format!("{WANTS} is not empty")]);
    assert!(
        fs::symlink_metadata(machine.at(&other))
            .unwrap()
            .is_symlink()
    );
    // Now it is the system's.
    machine.dress(WANTS, (0, 0), 0o755);
    fs::remove_file(machine.at(&other)).unwrap();
    let before = machine.picture();
    installer.install(&fetched.sources()).unwrap();
    assert_eq!(
        uncounted(installer.uninstall(true, false)).unwrap(),
        Left::default()
    );
    assert_eq!(machine.picture(), before);
}

/// Between the look at everything and the step itself somebody can make the same name.
#[test]
fn nothing_is_replaced_that_came_in_between() {
    let fetched = fetched("quicker");
    let (machine, _) = Machine::new("quicker");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    let mut units = ENTRIES.iter().filter(|l| matches!(l.1, Kind::Unit { .. }));
    let last = units.next_back().unwrap().0;
    for path in [last, "/opt/zcage", "/usr/local/bin/zcage"] {
        machine.set("quicker", path);
        machine.set("stopped", "");
        let seen = installer.install(&fetched.sources());
        let Err(Stop::Failed(_, left)) = seen else {
            panic!("{path}: {seen:?}");
        };
        assert!(!left.other.is_empty());
        assert!(left.other.iter().all(|l| l.starts_with(path)), "{left:?}");
        // A unit of somebody else is not stopped.
        let stopped = machine.read("stopped");
        assert!(!stopped.lines().any(|unit| path.ends_with(unit)), "{path}");
        let mut after = machine.picture();
        assert!(after.remove(path).unwrap().ends_with("\"a stranger's\""));
        assert_eq!(after, before, "{path}");
        fs::remove_file(machine.at(path)).unwrap();
    }
}

#[test]
fn an_account_with_another_number_stays() {
    let fetched = fetched("number");
    for (kind, name) in accounts() {
        let (machine, _) = Machine::new("number");
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        let old = machine.number(kind, name).unwrap().unwrap();
        let file = Machine::file_of(kind);
        let text = machine.read(file);
        let other = text.replace(&format!("{name} {old}\n"), &format!("{name} 7\n"));
        machine.set(file, &other);
        assert!(!installer.check().unwrap().is_empty());
        let left = installer.uninstall(true, false).unwrap();
        assert!(left.other.iter().any(|l| l.starts_with(name)), "{left:?}");
        assert_eq!(machine.number(kind, name).unwrap(), Some(7));
    }
}

/// What an uninstall says about a system's folder that is something else.
fn put_back(path: &str) -> String {
    let say = "is no folder, so nothing in it can be removed";
    format!("{path} {say}. Put the folder back, and then run uninstall")
}

/// Not even what looks exactly like ours is touched through a link.
#[test]
fn a_link_in_place_of_a_folder_is_not_followed() {
    let fetched = fetched("through");
    for path in [
        "/opt/zcage",
        "/opt/zcage/gvisor",
        "/etc/zcage",
        "/run/zcage",
        "/opt",
        "/etc/systemd",
    ] {
        let (machine, at) = Machine::new("through");
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        fs::rename(machine.at(path), at.join("away")).unwrap();
        symlink(at.join("away"), machine.at(path)).unwrap();
        let there = Machine {
            root: at.join("away"),
            ..Machine::open(&at, None)
        };
        let before = there.picture();
        let seen = installer.uninstall(true, false);
        for (path, was) in before.iter().filter(|(path, _)| path.starts_with('/')) {
            // The sockets go with their units.
            if was.ends_with("socket") {
                continue;
            }
            assert_eq!(there.picture().get(path), Some(was));
        }
        if THERE_BEFORE.iter().any(|before| before.starts_with(path)) {
            // Nobody says that it's gone.
            assert_eq!(seen, Err(Stop::Refused(vec![put_back(path)])));
        } else {
            let left = seen.unwrap();
            assert!(
                left.other.contains(&format!("{path} is something else")),
                "{left:?}"
            );
        }
    }
}

/// `/var/lib/zcage` itself says what may be removed, so it has to be root's alone.
#[test]
fn a_place_of_somebody_else_is_not_read() {
    let fetched = fetched("place");
    let (machine, _) = Machine::new("place");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let others = [
        ((7, 0), 0o755),
        ((0, 7), 0o755),
        ((0, 0), 0o775),
        ((0, 0), 0o757),
    ];
    for (owner, mode) in others {
        machine.dress(PLACE, owner, mode);
        let now = machine.picture();
        let seen = installer.uninstall(true, true);
        assert!(matches!(seen, Err(Stop::Refused(_))), "{owner:?} {mode:o}");
        assert_eq!(machine.picture(), now);
    }
}

/// Steps that no command has. So it isn't killed.
const NEVER: usize = usize::MAX;

/// An installation that was killed right before its end. All is there and has started.
fn nearly_installed(name: &str, fetched: &Fetched) -> (Machine, PathBuf) {
    let (machine, _) = Machine::new(name);
    let commands = machine.installer(&fetched.list);
    commands.install(&fetched.sources()).unwrap();
    // The last one is after the end, and the one before it is the end.
    let end = machine.step.get() - 2;
    let (machine, at) = Machine::new(name);
    assert!(killed(&at, fetched, "install", end));
    assert!(machine.at(BEGUN).exists() && machine.has("active"));
    (machine, at)
}

/// What somebody can put in the place of one of our folders.
const INSTEAD: [&str; 4] = ["a link", "a link to nothing", "a file", "a pipe"];

/// `there` is where the link goes.
fn put_instead(what: &str, at: &Path, there: &Path) {
    match what {
        "a link" => symlink(there, at).unwrap(),
        "a link to nothing" => symlink("/nowhere", at).unwrap(),
        "a file" => fs::write(at, "a stranger's").unwrap(),
        _ => mknodat(CWD, at, FileType::Fifo, Mode::from_raw_mode(0o644), 0).unwrap(),
    }
}

/// The random name is no secret, so it can be behind a link too. And nothing waits for
/// somebody who writes to a pipe.
#[test]
fn what_took_the_place_of_a_folder_is_named_and_the_rest_goes() {
    let fetched = fetched("instead");
    let (clean, _) = Machine::new("instead");
    let before = clean.picture();
    let launches = "/var/lib/zcage/launches";
    let folders = [
        "/etc/zcage",
        "/opt/zcage",
        launches,
        "/var/lib/zcage/store",
        "/var/lib/zcage/store/audit",
        "/var/lib/zcage/old",
        WANTS,
    ];
    for (path, what) in folders.iter().flat_map(|f| INSTEAD.map(|what| (*f, what))) {
        let (machine, at) = nearly_installed("instead", &fetched);
        let record = Record::parse(&fs::read(machine.at(BEGUN)).unwrap()).unwrap();
        let away = at.join("away");
        fs::rename(machine.at(path), &away).unwrap();
        fs::create_dir(away.join(format!(".zcage-{}", record.random))).unwrap();
        fs::write(away.join(format!(".zcage-{}/x", record.random)), "x").unwrap();
        put_instead(what, &machine.at(path), &away);
        let count = || fs::read_dir(&away).unwrap().count();
        let (there, now) = (count(), machine.picture()[path].clone());

        let left = machine.installer(&fetched.list).uninstall(true, false);
        // Behind a link, a boot finds our links as before. So no data goes.
        if (path, what) == (WANTS, "a link") {
            let seen = format!("{left:?}");
            assert!(matches!(left, Err(Stop::Stuck(_))), "{seen}");
            assert!(seen.contains("stays, so a boot"), "{seen}");
            for store in stores() {
                assert!(machine.at(store).is_dir(), "{store}");
            }
            continue;
        }
        let left = left.unwrap_or_else(|stop| panic!("{path} {what}: {stop:?}"));
        let named = format!("{path} is something else");
        assert!(left.other.contains(&named), "{path} {what}: {left:?}");
        assert_eq!(count(), there, "{path} {what}");
        assert!(away.join(format!(".zcage-{}/x", record.random)).exists());
        no_unit_runs(&machine);
        let mut after = machine.picture();
        assert_eq!(after.get(path), Some(&now), "{path} {what}");
        assert!(!machine.at(BEGUN).exists());
        if path == "/opt/zcage" {
            // `sums` was in it, so no unit can be compared, and each is named.
            let units = ENTRIES.iter().filter(|l| matches!(l.1, Kind::Unit { .. }));
            for (unit, ..) in units {
                assert!(left.other.iter().any(|l| l.starts_with(unit)), "{left:?}");
            }
        }
        // Without `sums` the units stay, and they are named above.
        if path == "/opt/zcage" {
            continue;
        }
        after.retain(|other, _| !before.contains_key(other) && !path.starts_with(other.as_str()));
        assert_eq!(after, BTreeMap::new(), "{path} {what}");
    }
}

/// Then no launch can have been recorded yet, and the folder was never made.
#[test]
fn what_came_before_a_folder_was_made_is_named_and_the_rest_goes() {
    let fetched = fetched("before");
    let (clean, _) = Machine::new("before");
    let before = clean.picture();
    for path in [
        WANTS,
        "/var/lib/zcage/launches",
        "/var/lib/zcage/store",
        "/var/lib/zcage/old",
        "/etc/zcage",
    ] {
        let last = |machine: &Machine| {
            let record = Record::parse(&fs::read(machine.at(BEGUN)).ok()?).ok()?;
            Some(record.made.last()?.to_owned())
        };
        let killed_at = |step| {
            let (machine, at) = Machine::new("before");
            assert!(killed(&at, &fetched, "install", step));
            (last(&machine) == Some(Thing::Path(path))).then_some((machine, at))
        };
        let step = (0..).find(|step| killed_at(*step).is_some()).unwrap();
        for what in INSTEAD {
            let (machine, at) = killed_at(step).unwrap();
            assert!(!machine.at(path).exists());
            let away = at.join("away");
            fs::create_dir(&away).unwrap();
            fs::write(away.join("x"), "x").unwrap();
            put_instead(what, &machine.at(path), &away);
            let left = machine.installer(&fetched.list).uninstall(true, false);
            let left = left.unwrap_or_else(|stop| panic!("{path} {what}: {stop:?}"));
            assert_eq!(left.other[0], format!("{path} is something else"));
            assert_eq!(left.data, Vec::<String>::new());
            assert!(away.join("x").exists());
            let mut after = machine.picture();
            assert!(after.remove(path).is_some());
            after.remove(PLACE);
            assert_eq!(after, before, "{path} {what}");
        }
    }
}

#[test]
fn a_changed_wants_folder_stays() {
    let fetched = fetched("wants-mode");
    for (owner, mode) in [((0, 0), 0o775), ((7, 0), 0o755)] {
        let (machine, _) = Machine::new("wants-mode");
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        machine.dress(WANTS, owner, mode);
        let left = installer.uninstall(true, false).unwrap();
        assert!(
            left.other.len() == 1 && left.other[0].starts_with(WANTS),
            "{left:?}"
        );
        assert!(machine.at(WANTS).is_dir());
    }
}

/// After it has changed something, a command never says that it refuses.
#[test]
fn what_stays_after_a_killed_installation_is_named() {
    let fetched = fetched("stays");
    for data in [false, true] {
        let (machine, _) = nearly_installed("stays", &fetched);
        let installer = machine.installer(&fetched.list);
        fs::write(machine.at("/var/lib/zcage/mine"), "a stranger's").unwrap();
        machine.dress("/var/lib/zcage/store/audit", (7, 7), 0o700);
        let left = installer.uninstall(data, false).unwrap();
        if !data {
            // It doesn't look into a store, and takes none away.
            assert_eq!(left.other, Vec::<String>::new());
            assert!(left.data.contains(&"/var/lib/zcage/store/audit".to_owned()));
            continue;
        }
        assert_eq!(
            left.other,
            [
                "/var/lib/zcage/store/audit has another owner".to_owned(),
                "/var/lib/zcage/store is not empty".to_owned(),
                format!("{PLACE} is not empty"),
            ]
        );
        assert!(!machine.at(BEGUN).exists() && !machine.at("/opt/zcage").exists());
        // Only now nothing says any more what was installed. A half-written record stays.
        fs::write(machine.at("/var/lib/zcage/.begun"), "half").unwrap();
        for data in [false, true] {
            let seen = installer.uninstall(data, false);
            assert!(matches!(seen, Err(Stop::Refused(_))), "{seen:?}");
        }
    }
}

/// The record `good` with one other number, which is right in every other way.
fn another_record(good: &str) -> String {
    let mut record = Record::parse(good.as_bytes()).unwrap();
    let mut all = record.kept.iter_mut().chain(&mut record.made);
    let number = all.find_map(|thing| match thing {
        Thing::Account(_, _, number) => Some(number),
        Thing::Path(_) => None,
    });
    // Right after its beginning it has no number yet.
    *number.unwrap_or(&mut record.list) += 1;
    record.text()
}

/// What somebody can put in the place of a record of ours, `begun` being the one that is
/// there and `good` the one that belongs beside it, if one does.
const NO_RECORD: [&str; 14] = [
    "a link",
    "a link to nothing",
    "a file",
    "a pipe",
    "a folder",
    "another owner",
    "another mode",
    "nothing in it",
    "a removal",
    "an installation",
    "kept data",
    "kept data without a line",
    "another number",
    "nothing at all",
];

fn put_no_record(what: &str, machine: &Machine, path: &str, begun: &str, good: Option<&str>) {
    let at = machine.at(path);
    let says = |doing| {
        let mut record = Record::parse(begun.as_bytes()).unwrap();
        record.doing = doing;
        record.text()
    };
    match what {
        "a folder" => return machine.make_folder(path, (0, 0), 0o755),
        "nothing at all" => return,
        // Its content is right, if any is.
        "another owner" | "another mode" => fs::write(&at, good.unwrap_or(begun)).unwrap(),
        "nothing in it" => fs::write(&at, "").unwrap(),
        "a removal" => fs::write(&at, says(Doing::Remove)).unwrap(),
        "an installation" => fs::write(&at, says(Doing::Install)).unwrap(),
        "kept data" => fs::write(&at, says(Doing::Uninstall)).unwrap(),
        "kept data without a line" => {
            let says = says(Doing::Uninstall);
            fs::write(&at, says.lines().next().unwrap().to_owned() + "\n").unwrap();
        }
        "another number" => fs::write(&at, another_record(good.unwrap_or(begun))).unwrap(),
        // The link leads to one that is right.
        _ => return put_instead(what, &at, &machine.state.join("good")),
    }
    let owner = if what == "another owner" {
        (7, 0)
    } else {
        (0, 0)
    };
    let mode = if what == "another mode" { 0o664 } else { 0o644 };
    machine.dress(path, owner, mode);
}

/// An unfinished command would replace `installed` at its end, or remove it. So something
/// else in its place is refused before the first change, and the units still run.
#[test]
fn what_is_no_record_of_ours_is_refused_beside_an_unfinished_command() {
    let fetched = fetched("no-record");
    let states = ["install", "launched", "beside data", "uninstall", "remove"];
    std::thread::scope(|s| {
        for state in states {
            let fetched = &fetched;
            spawn(s, move || {
                for what in NO_RECORD {
                    // That is right where there was none, and a removal takes it away.
                    let fits = ["install", "launched", "remove"].contains(&state);
                    if fits && what == "nothing at all" {
                        continue;
                    }
                    for away in [false, true] {
                        no_record_beside(fetched, state, what, away);
                    }
                }
            });
        }
    });
}

/// A machine with an unfinished command and the picture from before everything. The units
/// still run. An installation is killed right before its end.
fn unfinished(
    name: &str,
    fetched: &Fetched,
    state: &str,
) -> (Machine, PathBuf, BTreeMap<String, String>) {
    let new = || {
        let (machine, at) = Machine::new(name);
        let before = machine.picture();
        let installer = machine.installer(&fetched.list);
        if state.contains("launched") {
            machine.set("launch", "");
        }
        if !["install", "launched"].contains(&state) {
            installer.install(&fetched.sources()).unwrap();
        }
        if state.contains("beside data") {
            use_it(&machine);
            installer.uninstall(false, false).unwrap();
        }
        (machine, at, before)
    };
    // Before the units are stopped.
    let (mut command, mut step) = (state, 6);
    if !["uninstall", "remove"].contains(&state) {
        let (machine, ..) = new();
        let first = machine.step.get();
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        (command, step) = ("install", machine.step.get() - first - 2);
    }
    let (machine, at, before) = new();
    assert!(killed(&at, fetched, command, step), "{state}");
    (machine, at, before)
}

fn away_with(path: &str) -> String {
    format!("Move {path} away, keep it, and then run uninstall")
}

/// Two records that don't belong together, and an administrator who does what the answer
/// says, word for word. **Whichever of the two is the stranger, no data goes without
/// `--remove-data`.**
#[test]
fn the_advice_about_two_records_costs_no_data() {
    let fetched = fetched("advice");
    let data = |machine: &Machine| {
        let mut there = machine.picture();
        there.retain(|path, _| {
            ["store", "old", "keys", "usage", "launches"]
                .iter()
                .any(|part| path.starts_with(&format!("{PLACE}/{part}")))
        });
        there
    };
    let write = |machine: &Machine| {
        fs::write(
            machine.at("/var/lib/zcage/store/audit/store"),
            "many records",
        )
        .unwrap();
        fs::write(machine.at("/var/lib/zcage/keys/1"), "a key").unwrap();
    };
    // Refuses without a change, and names the record to move. Then that is done.
    let follow = |machine: &Machine, about: &str| {
        let installer = machine.installer(&fetched.list);
        let before = machine.picture();
        for data in [false, true] {
            let seen = installer.uninstall(data, false);
            let Err(Stop::Refused(why)) = seen else {
                panic!("{about}: {seen:?}");
            };
            assert!(
                why.len() == 1 && why[0].contains(&away_with(BEGUN)),
                "{why:?}"
            );
        }
        assert_eq!(machine.picture(), before, "{about}");
        fs::rename(machine.at(BEGUN), machine.state.join("moved")).unwrap();
        // Not through the rule that this command names all that stays, see below.
        let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        installer.0.uninstall(false, false).unwrap()
    };

    // `installed` is genuine, and `begun` is an old one that somebody put back.
    for state in ["install", "launched"] {
        let (machine, _, before) = unfinished("advice-old-begun", &fetched, state);
        let installer = machine.installer(&fetched.list);
        let old = fs::read_to_string(machine.at(BEGUN)).unwrap();
        fs::remove_file(machine.state.join("launch")).ok();
        installer.uninstall(true, false).unwrap();
        installer.install(&fetched.sources()).unwrap();
        write(&machine);
        // Also while zcage is still installed.
        for kept in [false, true] {
            if kept {
                installer.uninstall(false, false).unwrap();
            }
            let there = data(&machine);
            assert!(there.len() >= 2, "{state}: {there:?}");
            machine.put_right(BEGUN, &old);
            let left = follow(&machine, state);
            assert!(!left.data.is_empty(), "{state} {kept}");
            assert_eq!(data(&machine), there, "{state} {kept}");
            if !kept {
                installer.install(&fetched.sources()).unwrap();
            }
        }
        assert_eq!(
            uncounted(installer.uninstall(true, false)),
            Ok(Left::default())
        );
        assert_eq!(machine.picture(), before, "{state}");
    }

    // `begun` is genuine, from a killed installation, and `installed` is the stranger.
    // It is a real one, of another time or of another computer with other numbers.
    let (other, _) = Machine::new("advice-other");
    let installer = other.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let whole = fs::read_to_string(other.at(INSTALLED)).unwrap();
    installer.uninstall(false, false).unwrap();
    let kept = fs::read_to_string(other.at(INSTALLED)).unwrap();
    for (stranger, text) in [
        ("an installation", whole.clone()),
        ("an installation with other numbers", another_record(&whole)),
        ("kept data", kept.clone()),
        ("kept data with other numbers", another_record(&kept)),
    ] {
        let (machine, _, before) = unfinished("advice-stranger", &fetched, "install");
        write(&machine);
        let there = data(&machine);
        machine.put_right(INSTALLED, &text);
        let left = follow(&machine, stranger);
        assert_eq!(data(&machine), there, "{stranger}");
        // Beside a record of kept data, the uninstall removes nothing that the killed
        // installation made. It names it, and so does the next installation.
        let named = is_named(&left, "/etc/systemd/system/zcage-audit.service");
        assert_eq!(named, stranger.starts_with("kept"), "{stranger}: {left:?}");
        let installer = machine.installer(&fetched.list);
        let stays = machine.picture().into_keys().filter(|path| {
            let line = ENTRIES.iter().find(|line| line.0 == path);
            line.is_some_and(|line| line.4 == Kept::No) && ![INSTALLED, PLACE].contains(&&path[..])
        });
        // The programs are named with their folder.
        let stays: Vec<_> = stays.filter(|p| !p.starts_with("/opt/zcage/")).collect();
        let seen = installer.install(&fetched.sources());
        if stranger == "an installation" {
            assert_eq!((seen, stays.len()), (Ok(()), 0));
            continue;
        }
        let Err(Stop::Refused(why)) = seen else {
            panic!("{stranger}: {seen:?}");
        };
        for path in &stays {
            let named = format!("{path} is there already");
            assert!(why.contains(&named), "{stranger}: {path} in {why:?}");
        }
        if !stranger.starts_with("kept") {
            assert_eq!(
                (why, stays.len()),
                (vec!["zcage is there already".into()], 0)
            );
        }
        assert_eq!(data(&machine), there, "{stranger}");
        // And `begun` was kept, so nothing is lost for good.
        if stranger.starts_with("kept") {
            fs::rename(machine.at(INSTALLED), machine.state.join("stranger")).unwrap();
            fs::rename(machine.state.join("moved"), machine.at(BEGUN)).unwrap();
            assert_eq!(
                uncounted(installer.uninstall(true, false)),
                Ok(Left::default())
            );
            assert_eq!(machine.picture(), before, "{stranger}");
        }
    }
}

/// With `away` the older record isn't put back afterwards, unless it has to be.
fn no_record_beside(fetched: &Fetched, state: &str, what: &str, away: bool) {
    let about = format!("{state} {what} {away}");
    let name = format!("no-record-{}", state.replace(' ', "-"));
    let (machine, _, before) = unfinished(&name, fetched, state);
    let installer = machine.installer(&fetched.list);
    let data = state == "remove";
    assert!(
        machine.at(BEGUN).exists() && machine.has("active"),
        "{about}"
    );
    let good = fs::read_to_string(machine.at(INSTALLED)).ok();
    if good.is_some() {
        fs::rename(machine.at(INSTALLED), machine.state.join("older")).unwrap();
    }
    let begun = fs::read_to_string(machine.at(BEGUN)).unwrap();
    let right = good.as_ref().unwrap_or(&begun);
    fs::write(machine.state.join("good"), right).unwrap();
    put_no_record(what, &machine, INSTALLED, &begun, good.as_deref());
    // Then the unfinished command alone doesn't have all that the other one says.
    let needed = ["beside data", "uninstall"].contains(&state);
    // The rule for every case shows that nothing changes.
    for data in [data, true] {
        let seen = installer.uninstall(data, true);
        let Err(Stop::Refused(why)) = seen else {
            panic!("{about}: {seen:?}");
        };
        assert!(why[0].starts_with(INSTALLED) && why.len() == 1, "{why:?}");
        // One that reads well can be the genuine one, so it is never the one to move.
        let theirs = [
            "an installation",
            "kept data",
            "kept data without a line",
            "another number",
        ];
        // The others are no plain file of root's. A pipe would never end.
        let readable = theirs.contains(&what)
            && Record::parse(&fs::read(machine.at(INSTALLED)).unwrap()).is_ok();
        let then = match (needed, readable) {
            (_, true) => away_with(BEGUN),
            (true, _) => format!("{BEGUN} needs the one that was there. Put the record back"),
            _ => format!("{BEGUN} doesn't need it. {}", away_with(INSTALLED)),
        };
        assert!(why[0].contains(&then), "{why:?}");
        // Whoever has to do it by hand hears where to look.
        let lists = why[0].contains(&format!("{BEGUN} lists"));
        assert_eq!(lists, needed && !readable, "{why:?}");
        assert!(machine.has("active"), "{about}");
    }
    if what == "a folder" {
        fs::remove_dir(machine.at(INSTALLED)).unwrap();
    } else if what != "nothing at all" {
        fs::remove_file(machine.at(INSTALLED)).unwrap();
    }
    if away && needed {
        let seen = installer.uninstall(data, false);
        let Err(Stop::Refused(why)) = seen else {
            panic!("{about}: {seen:?}");
        };
        assert!(
            why[0].starts_with(&format!("{INSTALLED} is missing")),
            "{why:?}"
        );
    }
    if good.is_some() && (needed || !away) {
        fs::rename(machine.state.join("older"), machine.at(INSTALLED)).unwrap();
    }
    let left = installer.uninstall(data, false).unwrap();
    assert_eq!(left.other, Vec::<String>::new(), "{about}");
    no_unit_runs(&machine);
    assert_eq!(
        uncounted(installer.uninstall(true, false)),
        Ok(Left::default())
    );
    assert_eq!(machine.picture(), before, "{about}");
}

/// The place where the rule of the two records is soft, and what is next to it: only a
/// removal goes on without the record that it was written beside.
#[test]
fn only_a_removal_goes_on_without_the_other_record() {
    let fetched = fetched("exception");
    for state in ["beside data", "uninstall", "remove"] {
        let (machine, _, before) = unfinished("exception", &fetched, state);
        let installer = machine.installer(&fetched.list);
        let refused = || {
            let seen = installer.uninstall(true, false);
            let Err(Stop::Refused(why)) = seen else {
                panic!("{state}: {seen:?}");
            };
            assert!(why[0].contains(INSTALLED) && why[0].contains(BEGUN));
            assert!(machine.has("active"), "{state}");
        };
        // There, although there was none.
        let good = fs::read(machine.at(BEGUN)).unwrap();
        let mut record = Record::parse(&good).unwrap();
        assert!(record.over.take().is_some(), "{state}");
        fs::write(machine.at(BEGUN), record.text()).unwrap();
        refused();
        fs::write(machine.at(BEGUN), &good).unwrap();
        // Missing, although there was one.
        let away = machine.state.join("older");
        fs::rename(machine.at(INSTALLED), &away).unwrap();
        if state != "remove" {
            refused();
            fs::rename(&away, machine.at(INSTALLED)).unwrap();
        }
        assert_eq!(
            uncounted(installer.uninstall(true, false)),
            Ok(Left::default())
        );
        assert_eq!(machine.picture(), before, "{state}");
    }
    // The kill that leaves this.
    let between = AtomicUsize::new(0);
    each_step(|step| {
        let (machine, at) = Machine::new(&format!("exception-{step}"));
        let before = machine.picture();
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        let more = killed(&at, &fetched, "remove", step);
        if machine.at(BEGUN).exists() && !machine.at(INSTALLED).exists() {
            between.fetch_add(1, Ordering::Relaxed);
            let seen = installer.uninstall(false, false);
            assert!(matches!(seen, Err(Stop::Refused(_))), "{seen:?}");
            assert_eq!(installer.uninstall(true, false), Ok(Left::default()));
            assert_eq!(machine.picture(), before);
        }
        fs::remove_dir_all(at).unwrap();
        more
    });
    assert!(between.into_inner() > 0);
}

/// A look says nothing about the next moment. So each record is looked at again right
/// before it is replaced or removed.
#[test]
fn a_record_that_is_swapped_at_any_step_is_not_replaced() {
    let fetched = fetched("swap-record");
    let commands = [
        "uninstall",
        "remove",
        "install",
        // An uninstall that goes on. With a launch it becomes one that keeps the data.
        "beside data",
        "launched beside data",
        // One that kept the data goes on, and then removes the data too.
        "uninstall, then remove",
    ];
    std::thread::scope(|s| {
        for command in commands {
            for (path, how) in [
                (INSTALLED, "link"),
                (INSTALLED, "plain"),
                (INSTALLED, "other"),
                (INSTALLED, "gone"),
                (BEGUN, "link"),
                (BEGUN, "plain"),
                (BEGUN, "other"),
                (BEGUN, "gone"),
            ] {
                let fetched = &fetched;
                spawn(s, move || swap_record(fetched, command, path, how));
            }
        }
        // An unfinished installation with a launch: only there a new record takes the
        // place of another `begun`.
        for how in ["link", "plain", "other", "gone"] {
            let fetched = &fetched;
            spawn(s, move || swap_record(fetched, "launched", BEGUN, how));
        }
    });
}

/// A `plain` file is root's with the right mode, and only its content is wrong. The `other`
/// one is even a record.
fn swap_record(fetched: &Fetched, command: &str, path: &'static str, how: &str) {
    let name = format!("swap-record-{command}-{}-{how}", path.len()).replace([' ', ','], "-");
    let mut swapped = 0;
    for step in 0.. {
        let about = format!("{command} {path} {how} {step}");
        let goes_on = command == "uninstall, then remove";
        let (made, at, before) = if goes_on {
            unfinished(&name, fetched, "uninstall")
        } else if command.contains("beside data") || command == "launched" {
            unfinished(&name, fetched, command)
        } else {
            let (made, at) = Machine::new(&name);
            let before = made.picture();
            let installer = made.installer(&fetched.list);
            installer.install(&fetched.sources()).unwrap();
            if command == "install" {
                installer.uninstall(false, false).unwrap();
            }
            (made, at, before)
        };
        let strange = made.state.join("strange");
        fs::write(&strange, "a stranger's").unwrap();
        if how != "link" {
            fs::write(made.state.join(how), "a stranger's").unwrap();
        }
        let machine = Machine {
            swap: Some((step, path)),
            ..Machine::open(&at, None)
        };
        let installer = machine.installer(&fetched.list);
        let seen = match command {
            "install" => installer.install(&fetched.sources()).map(|()| None),
            _ => {
                let data = command == "remove" || goes_on;
                installer.uninstall(data, false).map(Some)
            }
        };
        let away = machine.state.join("away");
        if away.exists() {
            swapped += 1;
            let at = machine.at(path);
            assert_eq!(at.is_symlink(), how == "link", "{about}: {seen:?}");
            let now = fs::read_to_string(&at).ok();
            let put = match how {
                "gone" => None,
                "other" => Some(another_record(&fs::read_to_string(&away).unwrap())),
                _ => Some("a stranger's".to_owned()),
            };
            assert_eq!(now, put, "{about}: {seen:?}");
            // Stuck, with `begun` still there. The last step is after the end.
            let named = match &seen {
                Err(Stop::Stuck(why)) => why.contains(path),
                // It has cleaned up, because it still knew what it had made.
                Err(Stop::Failed(_, left)) if path == BEGUN && how == "gone" => {
                    left.other.is_empty()
                }
                Err(stop) => panic!("{about}: {stop:?}"),
                // `begun` is gone, and the record of the kept data is only named.
                Ok(Some(left)) if command.ends_with("beside data") && path == INSTALLED => {
                    left.other.iter().any(|line| line.starts_with(path))
                }
                // The end of the first part, or the removal, which needs only its own.
                Ok(Some(left)) if goes_on && path == INSTALLED => {
                    let named = left.other.iter().any(|line| line.starts_with(path));
                    named || how == "gone" && !machine.at(PLACE).exists()
                }
                // The record of the removal has all that this one says.
                Ok(_) if command == "remove" && how == "gone" => true,
                // It was about to be removed.
                Ok(_) if path == BEGUN && how == "gone" => !at.exists(),
                Ok(_) => step + 1 == machine.step.get(),
            };
            assert!(named, "{about}: {seen:?}");
            if how != "gone" {
                fs::remove_file(&at).unwrap();
            }
            if machine.at(PLACE).exists() {
                fs::rename(away, at).unwrap();
            }
        }
        assert_eq!(fs::read_to_string(strange).unwrap(), "a stranger's");
        let left = made.installer(&fetched.list).uninstall(true, false);
        assert_eq!(uncounted(left), Ok(Left::default()), "{about}: {seen:?}");
        assert_eq!(made.picture(), before, "{about}");
        if step >= machine.step.get() {
            break;
        }
    }
    assert!(swapped > 5, "{command} {path}: {swapped}");
}

/// A new record that somebody swaps before it is `begun` never becomes that.
#[test]
fn a_new_record_that_is_swapped_does_not_become_begun() {
    let fetched = fetched("swap-next");
    for (command, how) in [
        ("install", "link"),
        ("install", "plain"),
        ("install", "other"),
        ("remove", "link"),
        ("remove", "plain"),
        ("remove", "other"),
    ] {
        let swapped = AtomicUsize::new(0);
        each_step(|step| {
            let about = format!("{command} {how} {step}");
            let (made, at) = Machine::new(&format!("swap-next-{command}-{how}-{step}"));
            let before = made.picture();
            if command == "remove" {
                let installer = made.installer(&fetched.list);
                installer.install(&fetched.sources()).unwrap();
            }
            fs::write(made.state.join("strange"), "a stranger's").unwrap();
            if how != "link" {
                fs::write(made.state.join(how), "a stranger's").unwrap();
            }
            let machine = Machine {
                swap: Some((step, NEXT)),
                ..Machine::open(&at, None)
            };
            let installer = machine.installer(&fetched.list);
            let seen = match command {
                "install" => installer.install(&fetched.sources()).map(|()| None),
                _ => installer.uninstall(true, false).map(Some),
            };
            let away = machine.state.join("away");
            if away.exists() {
                // An empty one is swapped before it is written.
                let whole = fs::metadata(&away).unwrap().len() > 0;
                swapped.fetch_add(usize::from(whole), Ordering::Relaxed);
                let (Err(Stop::Stuck(why)) | Err(Stop::Failed(why, _))) = &seen else {
                    panic!("{about}: {seen:?}");
                };
                assert!(why.contains(NEXT), "{about}: {why}");
                assert!(!machine.at(BEGUN).exists(), "{about}: {why}");
                let _ = fs::remove_file(machine.at(NEXT));
            }
            let left = made.installer(&fetched.list).uninstall(true, false);
            assert_eq!(uncounted(left), Ok(Left::default()), "{about}: {seen:?}");
            assert_eq!(made.picture(), before, "{about}");
            fs::remove_dir_all(at).unwrap();
            step < machine.step.get()
        });
        assert!(swapped.into_inner() > 0, "{command} {how}");
    }
}

/// A disk that reports an error at any sync. What the answer says to do works, and the
/// kept data is only gone if it was asked for.
#[test]
fn after_a_failed_sync_at_any_step_an_uninstall_goes_on() {
    let fetched = fetched("bad");
    let commands = [
        "install",
        "install beside data",
        "uninstall",
        "remove",
        "remove data",
        "beside data",
        "launched beside data",
    ];
    std::thread::scope(|s| {
        for command in commands {
            let fetched = &fetched;
            spawn(s, move || bad_disk(fetched, command));
        }
    });
}

fn bad_disk(fetched: &Fetched, command: &str) {
    let name = format!("bad-{}", command.replace(' ', "-"));
    let removes = command.starts_with("remove");
    let mut wholes = 0;
    for sync in 0.. {
        let about = format!("{command} {sync}");
        let goes_on = ["beside data", "launched beside data"].contains(&command);
        let (made, at, before) = if goes_on {
            unfinished(&name, fetched, command)
        } else {
            let (made, at) = Machine::new(&name);
            let before = made.picture();
            let installer = made.installer(&fetched.list);
            if command != "install" {
                installer.install(&fetched.sources()).unwrap();
                use_it(&made);
            }
            if ["install beside data", "remove data"].contains(&command) {
                installer.uninstall(false, false).unwrap();
            }
            (made, at, before)
        };
        let evidence = made.at("/var/lib/zcage/store/evidence/1");
        let kept = evidence.exists();
        let machine = Machine {
            bad: Some(sync),
            ..Machine::open(&at, None)
        };
        let installer = machine.installer(&fetched.list);
        let seen = match command.starts_with("install") {
            true => installer.install(&fetched.sources()).map(|()| None),
            false => installer.uninstall(removes, false).map(Some),
        };
        if machine.syncs.get() <= sync {
            assert!(seen.is_ok() && sync > 10, "{about}: {seen:?}");
            break;
        }
        let (Err(Stop::Stuck(why)) | Err(Stop::Failed(why, _))) = &seen else {
            panic!("{about}: {seen:?}");
        };
        assert!(why.contains("a bad disk"), "{about}: {why}");
        // The line of the failed sync is known, so its own record is no other one.
        assert!(!why.contains("another record"), "{about}: {why}");
        // Nobody is told to move away a record that is right.
        assert!(!why.contains("away"), "{about}: {why}");
        assert!(removes || evidence.exists() == kept, "{about}: {why}");
        let installer = made.installer(&fetched.list);
        // It says so if everything is there, and only then.
        let whole = command.starts_with("install") && installer.0.check() == Ok(Vec::new());
        let says = "zcage is installed, but it may be half there after a power cut. \
                    Run uninstall, and then install it again";
        assert_eq!(why.contains(says), whole, "{about}: {why}");
        assert_eq!(why.contains("is installed"), whole, "{about}: {why}");
        if whole {
            wholes += 1;
            installer.uninstall(false, false).unwrap();
            installer.install(&fetched.sources()).unwrap();
        }
        if kept && !removes {
            let left = installer.uninstall(false, false).unwrap();
            assert_eq!(left.other, Vec::<String>::new(), "{about}: {why}");
            assert!(evidence.exists(), "{about}: {why}");
        }
        let left = installer.uninstall(true, false);
        assert_eq!(uncounted(left), Ok(Left::default()), "{about}: {why}");
        assert_eq!(made.picture(), before, "{about}: {why}");
        no_unit_runs(&made);
    }
    // Only the sync of the last step comes after everything is there.
    assert_eq!(
        wholes,
        usize::from(command.starts_with("install")),
        "{command}"
    );
}

/// The name for a record that is being written, with something else than a file.
#[test]
fn a_folder_in_place_of_the_next_record_is_refused() {
    let fetched = fetched("next");
    let (machine, _) = Machine::new("next");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let next = "/var/lib/zcage/.begun";
    let refused = |seen: Result<(), Stop>| match seen {
        Err(Stop::Refused(why)) => assert!(why[0].starts_with(next), "{why:?}"),
        seen => panic!("{seen:?}"),
    };
    machine.make_folder(next, (0, 0), 0o755);
    refused(installer.uninstall(true, false).map(drop));
    fs::remove_dir(machine.at(next)).unwrap();
    // One that this program can't have left, whatever is in it.
    for what in INSTEAD {
        put_instead(what, &machine.at(next), &machine.at(INSTALLED));
        if what == "a file" {
            for (owner, mode) in [((7, 0), 0o600), ((0, 7), 0o640), ((0, 0), 0o664)] {
                machine.dress(next, owner, mode);
                refused(installer.uninstall(true, false).map(drop));
            }
        } else {
            refused(installer.uninstall(true, false).map(drop));
        }
        fs::remove_file(machine.at(next)).unwrap();
    }
    // Before its owner is set, it has the caller's group.
    fs::write(machine.at(next), "half").unwrap();
    machine.dress(next, (0, 7), 0o600);
    installer.uninstall(false, false).unwrap();
    machine.make_folder(next, (0, 0), 0o755);
    refused(installer.uninstall(false, false).map(drop));
    refused(installer.install(&fetched.sources()));
}

/// An installation beside kept data looks at `/var/lib/zcage` before it changes anything.
#[test]
fn an_installation_needs_its_own_place() {
    let fetched = fetched("own-place");
    let (machine, at) = Machine::new("own-place");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    use_it(&machine);
    installer.uninstall(false, false).unwrap();
    let refused = |about: &str| {
        let seen = installer.install(&fetched.sources());
        let Err(Stop::Refused(why)) = seen else {
            panic!("{about}: {seen:?}");
        };
        // And not that another command is working.
        let right = ["is not ours", "has another mode"].map(|odd| format!("{PLACE} {odd}"));
        assert!(
            right.iter().any(|r| why[0].starts_with(r)),
            "{about}: {why:?}"
        );
    };
    for (owner, mode) in [
        ((7, 0), 0o755),
        ((0, 7), 0o755),
        ((0, 0), 0o775),
        ((0, 0), 0o750),
        ((0, 0), 0o700),
    ] {
        machine.dress(PLACE, owner, mode);
        refused(&format!("{owner:?} {mode:o}"));
    }
    machine.dress(PLACE, (0, 0), 0o755);
    let away = at.join("away");
    fs::rename(machine.at(PLACE), &away).unwrap();
    for what in INSTEAD {
        put_instead(what, &machine.at(PLACE), &away);
        refused(what);
        let seen = installer.uninstall(true, true);
        assert!(matches!(seen, Err(Stop::Refused(_))), "{what}: {seen:?}");
        fs::remove_file(machine.at(PLACE)).unwrap();
    }
    fs::rename(&away, machine.at(PLACE)).unwrap();
    installer.install(&fetched.sources()).unwrap();
}

/// Root's `umask` can be anything, and what is made has the listed modes.
#[test]
fn the_umask_changes_nothing() {
    let fetched = fetched("umask");
    let (machine, _) = Machine::new("umask");
    let before = machine.picture();
    machine
        .installer(&fetched.list)
        .install(&fetched.sources())
        .unwrap();
    // The made-up collector writes these, and not the installation.
    let made = |machine: &Machine| {
        let mut picture = without_record(machine.picture());
        for made in [
            "store/audit/store",
            "store/audit/format",
            "keys/key-0123456789abcdef0123456789abcdef",
            "keys/current",
        ] {
            assert!(picture.remove(&format!("/var/lib/zcage/{made}")).is_some());
        }
        picture
    };
    let whole = made(&machine);
    for umask in ["000", "027", "077"] {
        let under = |at: &Path, step| {
            let mut child = Command::new("/bin/sh");
            child.args(["-c", "umask $0 && exec \"$@\"", umask]);
            child.arg(std::env::current_exe().unwrap());
            killed_as(child, at, &fetched, "install", step)
        };
        let (machine, at) = Machine::new("umask");
        assert!(!under(&at, NEVER));
        assert_eq!(made(&machine), whole, "{umask}");
        // The first steps are those before the folder has its mode.
        for step in 0..8 {
            let (machine, at) = Machine::new("umask");
            assert!(under(&at, step));
            let left = machine.installer(&fetched.list).uninstall(false, false);
            assert_eq!(left.unwrap(), Left::default(), "{umask} {step}");
            assert_eq!(machine.picture(), before, "{umask} {step}");
        }
    }
}

/// Somebody can be quick, and an unfinished installation has no other sign of it.
#[test]
fn a_setting_that_was_changed_before_the_end_stays() {
    let fetched = fetched("setting");
    for setting in ["/etc/zcage/limits.json", "/etc/zcage/audit.json"] {
        for data in [false, true] {
            let (machine, at) = Machine::new("setting");
            assert!(killed(
                &at,
                &fetched,
                "install",
                before_the_stores(&fetched)
            ));
            let text = format!("{} ", fs::read_to_string(machine.at(setting)).unwrap());
            fs::write(machine.at(setting), &text).unwrap();
            let left = machine.installer(&fetched.list).uninstall(data, false);
            assert_eq!(
                left.unwrap().other,
                [
                    format!("{setting} has another content"),
                    "/etc/zcage is not empty".to_owned(),
                ]
            );
            assert_eq!(fs::read_to_string(machine.at(setting)).unwrap(), text);
            assert!(!machine.at(PLACE).exists());
            assert_eq!(fs::read_dir(machine.at("/etc/zcage")).unwrap().count(), 1);
        }
    }
}

/// A look at a folder says nothing about the next moment. So the kernel has to refuse the
/// link when something is removed, and not only a check before it.
#[test]
fn a_folder_that_is_swapped_at_any_step_is_not_followed() {
    let fetched = fetched("swap");
    let folders = [
        "/etc/zcage",
        "/opt/zcage",
        "/opt/zcage/gvisor",
        "/var/lib/zcage/store",
        "/var/lib/zcage/store/audit",
        "/var/lib/zcage/old",
        "/var/lib/zcage/launches",
        WANTS,
    ];
    // Where the names of ours are too.
    let strange = |machine: &Machine| {
        let strange = machine.state.join("strange");
        let earlier = format!("{}/audit", EARLIER.rsplit_once('/').unwrap().1);
        for folder in ["gvisor-bin", "audit", "evidence", &earlier] {
            fs::create_dir_all(strange.join(folder)).unwrap();
        }
        for name in [
            "sums",
            "zcage-helper",
            "limits.json",
            "audit.json",
            "store",
            "1000-1",
            "gvisor-bin/one",
            "zcage-audit.service",
            "audit/store",
            "evidence/1",
            &format!("{earlier}/store"),
        ] {
            fs::write(strange.join(name), "a stranger's").unwrap();
        }
        let look = Machine {
            root: strange,
            ..Machine::open(Path::new("/nowhere"), None)
        };
        move || look.marks()
    };
    std::thread::scope(|s| {
        for (n, path) in folders.into_iter().enumerate() {
            let (fetched, strange) = (&fetched, &strange);
            spawn(s, move || {
                let mut named = 0;
                for step in 0.. {
                    let (made, at) = Machine::new(&format!("swap-{n}"));
                    made.installer(&fetched.list)
                        .install(&fetched.sources())
                        .unwrap();
                    use_it(&made);
                    let there = strange(&made);
                    let before = there();
                    let machine = Machine {
                        swap: Some((step, path)),
                        ..Machine::open(&at, None)
                    };
                    let left = machine.installer(&fetched.list).uninstall(true, false);
                    assert_eq!(there(), before, "{path} {step}");
                    // What is behind the link can start a unit at a boot, so no data goes.
                    if path == WANTS
                        && let Err(Stop::Stuck(why)) = &left
                    {
                        assert!(why.contains("stays, so a boot"), "{step}: {why}");
                        assert!(machine.at("/var/lib/zcage/launches").is_dir(), "{step}");
                        named += 1;
                        if step >= machine.step.get() {
                            break;
                        }
                        continue;
                    }
                    let left = left.unwrap_or_else(|stop| panic!("{path} {step}: {stop:?}"));
                    if machine.state.join("away").exists() {
                        // The link isn't ours either.
                        assert!(machine.at(path).is_symlink(), "{path} {step}");
                        let name = format!("{path} is something else");
                        assert!(left.other.contains(&name), "{path} {step}: {left:?}");
                        named += 1;
                    }
                    assert!(!machine.at(BEGUN).exists());
                    if step >= machine.step.get() {
                        break;
                    }
                }
                assert!(named > 5, "{path}: {named}");
            });
        }
    });
}

/// The folders that were there before us, and everything above them.
fn system_folders() -> BTreeSet<&'static str> {
    let above = |path: &'static str| path.match_indices('/').map(move |(at, _)| &path[..at]);
    let folders = THERE_BEFORE.iter();
    let folders = folders.flat_map(|path| above(path).chain([*path]));
    folders.filter(|path| !path.is_empty()).collect()
}

/// A machine on which `multi-user.target.wants` is the system's too.
fn with_wants(name: &str) -> (Machine, PathBuf) {
    let (machine, at) = Machine::new(name);
    machine.make_folder(WANTS, (0, 0), 0o755);
    symlink("../other.service", machine.at(WANTS).join("other.service")).unwrap();
    (machine, at)
}

/// The same files, folders and links with the same modes. A socket is left out.
fn copy(from: &Path, to: &Path) {
    let facts = fs::symlink_metadata(from).unwrap();
    let kind = facts.file_type();
    if kind.is_symlink() {
        symlink(fs::read_link(from).unwrap(), to).unwrap();
    } else if kind.is_dir() {
        fs::create_dir(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            copy(&entry.path(), &to.join(entry.file_name()));
        }
        fs::set_permissions(to, facts.permissions()).unwrap();
    } else if kind.is_file() {
        // With its mode.
        fs::copy(from, to).unwrap();
    }
}

/// Calls `one` for each of the system's folders, all at the same time.
fn each_system_folder(one: impl Fn(&'static str, String) + Sync) {
    std::thread::scope(|s| {
        for path in system_folders() {
            let one = &one;
            spawn(s, move || one(path, path.replace('/', "-")));
        }
    });
}

/// An administrator may have moved `/opt` to another disk. Our programs are still behind
/// the link, and without the record nobody would know of them.
#[test]
fn a_system_folder_that_is_something_else_is_refused_before_a_change() {
    let fetched = fetched("system");
    assert_eq!(system_folders().len(), 11);
    let (machine, _) = with_wants("system");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    // The last one is after the end, and the one before it is the end.
    let end = machine.step.get() - 2;
    each_system_folder(|path, name| {
        for (what, state) in INSTEAD.iter().flat_map(|what| {
            let states = ["whole", "install", "uninstall", "remove", "data"];
            states.map(|state| (*what, state))
        }) {
            let about = format!("{path} {what} {state}");
            let (machine, at) = with_wants(&format!("system{name}"));
            let before = machine.picture();
            let installer = machine.installer(&fetched.list);
            if state == "install" {
                // All is in its place, and the units have started.
                assert!(killed(&at, &fetched, "install", end), "{about}");
            } else {
                installer.install(&fetched.sources()).unwrap();
            }
            match state {
                // Before the units are stopped.
                "uninstall" | "remove" => assert!(killed(&at, &fetched, state, 6), "{about}"),
                "data" => assert_eq!(installer.uninstall(false, false).unwrap().other.len(), 0),
                _ => {}
            }
            assert_eq!(
                machine.at(BEGUN).exists(),
                !["whole", "data"].contains(&state)
            );
            assert_eq!(machine.has("active"), state != "data", "{about}");
            let away = at.join("away");
            fs::rename(machine.at(path), &away).unwrap();
            put_instead(what, &machine.at(path), &away);
            let commands = match state {
                "whole" | "install" => &[false, true][..],
                "uninstall" => &[false],
                _ => &[true],
            };
            // Each says the same as often as it is asked.
            for data in commands.iter().chain(commands) {
                let seen = installer.uninstall(*data, true);
                assert_eq!(seen, Err(Stop::Refused(vec![put_back(path)])), "{about}");
                assert_eq!(machine.has("active"), state != "data", "{about}");
            }
            let seen = installer.install(&fetched.sources());
            let no_folder = format!("{path} is no folder");
            assert_eq!(seen, Err(Stop::Refused(vec![no_folder])), "{about}");

            fs::remove_file(machine.at(path)).unwrap();
            fs::rename(&away, machine.at(path)).unwrap();
            if state == "uninstall" {
                assert_eq!(installer.uninstall(false, false).unwrap().other.len(), 0);
            }
            let left = installer.uninstall(true, false);
            assert_eq!(uncounted(left), Ok(Left::default()), "{about}");
            assert_eq!(machine.picture(), before, "{about}");
            no_unit_runs(&machine);
        }
    });
}

#[test]
fn each_system_folder_that_is_something_else_is_named() {
    let fetched = fetched("several");
    let (machine, at) = with_wants("several");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let mut folders = vec!["/etc/systemd/system", "/opt", "/usr/local"];
    for more in [None, Some("/var/lib")] {
        folders.extend(more);
        for (n, path) in folders.iter().enumerate() {
            fs::rename(machine.at(path), at.join(format!("away-{n}"))).unwrap();
            put_instead(INSTEAD[n], &machine.at(path), &at.join(format!("away-{n}")));
        }
        let named = folders.iter().map(|path| put_back(path)).collect();
        assert_eq!(installer.uninstall(true, false), Err(Stop::Refused(named)));
        let named = folders.iter().map(|path| format!("{path} is no folder"));
        let seen = installer.install(&fetched.sources());
        assert_eq!(seen, Err(Stop::Refused(named.collect())));
        for (n, path) in folders.iter().enumerate() {
            fs::remove_file(machine.at(path)).unwrap();
            fs::rename(at.join(format!("away-{n}")), machine.at(path)).unwrap();
        }
    }
    assert_eq!(
        uncounted(installer.uninstall(true, false)),
        Ok(Left::default())
    );
    assert_eq!(machine.picture(), before);
}

/// Only what a folder is matters to an uninstall, and only if something of ours is in it.
#[test]
fn a_system_folder_is_no_reason_to_refuse_without_need() {
    let fetched = fetched("no-need");
    // Another owner or mode.
    for (owner, mode) in [((0, 0), 0o775), ((7, 7), 0o755), ((0, 0), 0o700)] {
        let (machine, _) = with_wants("no-need");
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        for path in system_folders() {
            machine.dress(path, owner, mode);
        }
        assert_eq!(
            uncounted(installer.uninstall(true, false)),
            Ok(Left::default())
        );
    }
    // One that is missing. Without `sums` each program and unit is named.
    for path in [WANTS, "/usr/local/bin", "/run", "/opt"] {
        let (machine, _) = with_wants("no-need");
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        fs::remove_dir_all(machine.at(path)).unwrap();
        let left = installer.uninstall(true, false).unwrap();
        assert_eq!(left.other.is_empty(), path != "/opt", "{path}: {left:?}");
        no_unit_runs(&machine);
    }
    // Killed before anything of ours came into it.
    for path in ["/opt", "/usr/local/bin", "/run", WANTS] {
        let (machine, at) = with_wants("no-need");
        assert!(killed(&at, &fetched, "install", 12));
        let away = at.join("away");
        fs::rename(machine.at(path), &away).unwrap();
        put_instead("a link", &machine.at(path), &away);
        let left = machine.installer(&fetched.list).uninstall(false, false);
        assert_eq!(left, Ok(Left::default()), "{path}");
        assert!(!machine.at(PLACE).exists() && machine.at(path).is_symlink());
    }
}

/// With `--remove-data` the older record's turn comes in the same command. So its folders
/// matter before the first change too.
#[test]
fn a_system_folder_of_the_kept_data_s_record_is_looked_at_first() {
    let fetched = fetched("older-record");
    let (machine, at) = with_wants("older-record");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    installer.uninstall(false, false).unwrap();
    assert!(killed(&at, &fetched, "install", 8));
    let record = Record::parse(&fs::read(machine.at(BEGUN)).unwrap()).unwrap();
    assert!(!record.all().any(|t| t == Thing::Path("/opt/zcage")));
    let away = at.join("away");
    fs::rename(machine.at("/opt"), &away).unwrap();
    put_instead("a link", &machine.at("/opt"), &away);
    let refused = Err(Stop::Refused(vec![put_back("/opt")]));
    assert_eq!(installer.uninstall(true, false), refused);
    // Without it only the killed installation is cleaned up, and that had nothing there.
    let left = installer.uninstall(false, false).unwrap();
    assert!(left.other.is_empty() && !left.data.is_empty(), "{left:?}");
    assert_eq!(installer.uninstall(true, false), refused);
    fs::remove_file(machine.at("/opt")).unwrap();
    fs::rename(&away, machine.at("/opt")).unwrap();
    assert_eq!(
        uncounted(installer.uninstall(true, false)),
        Ok(Left::default())
    );
    assert_eq!(machine.picture(), before);
}

/// Then the command is stuck, names the folder and keeps the record. When the folder is
/// back, the same command works to the end.
#[test]
fn a_system_folder_that_is_swapped_at_any_step_only_has_to_be_put_back() {
    let fetched = fetched("swap-system");
    each_system_folder(|path, name| {
        for command in ["install", "uninstall", "remove"] {
            let mut stuck = 0;
            for step in 0.. {
                let about = format!("{command} {path} {step}");
                let (made, at) = with_wants(&format!("swap-system{name}"));
                let before = made.picture();
                if command != "install" {
                    let installer = made.installer(&fetched.list);
                    installer.install(&fetched.sources()).unwrap();
                }
                // A copy, so that each name and each content of ours is behind the link.
                let strange = at.join("state/strange");
                copy(&made.at(path), &strange);
                let look = || {
                    let strange = Machine {
                        root: strange.clone(),
                        ..Machine::open(Path::new("/nowhere"), None)
                    };
                    let mut picture = strange.picture();
                    // The sockets go with their units, and a record is made by its path.
                    picture
                        .retain(|path, was| !path.ends_with(".begun") && !was.ends_with("socket"));
                    picture
                };
                let there = look();
                let machine = Machine {
                    swap: Some((step, path)),
                    ..Machine::open(&at, None)
                };
                let installer = machine.installer(&fetched.list);
                let seen = match command {
                    "install" => installer.install(&fetched.sources()),
                    _ => installer.uninstall(command == "remove", false).map(drop),
                };
                let away = machine.state.join("away");
                let swapped = away.exists();
                if swapped {
                    // An installation makes new files by their path.
                    assert!(command == "install" || look() == there, "{about}");
                    fs::remove_file(machine.at(path)).unwrap();
                    fs::rename(away, machine.at(path)).unwrap();
                }
                match &seen {
                    Err(Stop::Stuck(why)) => {
                        assert!(why.contains(&put_back(path)), "{about}: {why}");
                        stuck += 1;
                    }
                    // Nothing of ours was in it yet, or any more.
                    seen => assert!(seen.is_ok(), "{about}: {seen:?}"),
                }
                let installer = made.installer(&fetched.list);
                if command == "uninstall" {
                    let left = installer.uninstall(false, false);
                    assert!(left.is_ok_and(|left| left.other.is_empty()), "{about}");
                }
                let left = installer.uninstall(true, false);
                assert_eq!(uncounted(left), Ok(Left::default()), "{about}");
                assert_eq!(made.picture(), before, "{about}");
                no_unit_runs(&made);
                if step >= machine.step.get() {
                    break;
                }
            }
            assert!(stuck > 2, "{command} {path}: {stuck}");
        }
    });
}

const KEY: &str = "/var/lib/zcage/keys/1";
const AUDIT_UNIT: &str = "/etc/systemd/system/zcage-audit.service";

/// Also a data disk that isn't mounted looks like this.
#[test]
fn without_a_record_nothing_is_said_to_be_gone() {
    let fetched = fetched("lost");
    for what in ["gone", "empty"] {
        let (machine, at) = Machine::new("lost");
        let installer = machine.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        fs::rename(machine.at(PLACE), at.join("away")).unwrap();
        if what == "empty" {
            machine.make_folder(PLACE, (0, 0), 0o755);
        }
        for data in [false, true] {
            let seen = installer.uninstall(data, false);
            let Err(Stop::Refused(why)) = seen else {
                panic!("{what}: {seen:?}");
            };
            for found in ["/opt/zcage", AUDIT_UNIT, "zcage-audit"] {
                let found = format!("{found} is there");
                assert!(why.contains(&found), "{what}: {why:?}");
            }
            // And nobody is told to delete the data.
            let spared = "but not what it marks as data: /etc/zcage and /var/lib/zcage stay";
            assert!(why[0].contains(spared), "{why:?}");
        }
        assert_eq!(machine.at(PLACE).exists(), what == "empty");
        assert!(machine.has("active"));
        let said = installer.check().unwrap();
        assert!(said.len() > 1, "{said:?}");
    }
}

/// A changed program stays, and each run names it: also the second one, and the one after
/// a kill that came between the last step and the answer.
#[test]
fn what_stays_is_named_by_every_run() {
    let fetched = fetched("every-run");
    let program = "/opt/zcage/zcage-helper";
    for data in [false, true] {
        let command = if data { "remove" } else { "uninstall" };
        let steps = each_step(|step| {
            let (machine, at) = Machine::new(&format!("every-run-{command}-{step}"));
            let installer = machine.installer(&fetched.list);
            installer.install(&fetched.sources()).unwrap();
            fs::write(machine.at(program), "changed").unwrap();
            let more = killed(&at, &fetched, command, step);
            for _ in 0..3 {
                match installer.uninstall(data, false) {
                    Ok(left) => assert!(is_named(&left, program), "{step}: {left:?}"),
                    Err(Stop::Refused(why)) => {
                        let named = why.iter().any(|w| w.starts_with(program));
                        assert!(named, "{step}: {why:?}");
                    }
                    Err(stop) => panic!("{step}: {stop:?}"),
                }
            }
            fs::remove_dir_all(at).unwrap();
            more
        });
        assert!(steps > 40, "{command} {steps}");
    }
}

/// A `begun` of a removal that somebody put back beside a good installation. Whoever
/// does what each answer says keeps all data.
#[test]
fn an_old_removal_beside_a_good_record_is_the_one_to_move() {
    let fetched = fetched("old-removal");
    let (machine, _) = Machine::new("old-removal");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let mut old = Record::parse(&fs::read(machine.at(INSTALLED)).unwrap()).unwrap();
    old.doing = Doing::Remove;
    old.over = None;
    installer.uninstall(true, false).unwrap();
    installer.install(&fetched.sources()).unwrap();
    use_it(&machine);
    machine.put_right(BEGUN, &old.text());
    let now = machine.picture();
    for data in [false, true] {
        let seen = installer.uninstall(data, false);
        let Err(Stop::Refused(why)) = seen else {
            panic!("{seen:?}");
        };
        assert!(
            why.len() == 1 && why[0].contains(&away_with(BEGUN)),
            "{why:?}"
        );
    }
    assert_eq!(machine.picture(), now);
}

#[test]
fn a_unit_without_its_file_is_stopped_and_keeps_the_data() {
    let fetched = fetched("no-unit");
    let (machine, _) = nearly_installed("no-unit", &fetched);
    fs::write(machine.at("/var/lib/zcage/store/audit/store"), "a record").unwrap();
    fs::remove_file(machine.at(AUDIT_UNIT)).unwrap();
    let installer = machine.installer(&fetched.list);
    let left = installer.uninstall(false, false).unwrap();
    let stopped = machine.read("stopped");
    assert!(stopped.contains("zcage-audit.service"), "{stopped}");
    assert!(
        left.data.contains(&"/var/lib/zcage/store/audit".to_owned()),
        "{left:?}"
    );
    assert!(machine.at("/var/lib/zcage/store/audit/store").exists());
}

/// The record of kept data still has the lines of the installation that was taken away.
/// A unit and a folder that somebody else has made since are not stopped or removed.
#[test]
fn beside_kept_data_nothing_counts_as_started() {
    let fetched = fetched("since");
    let (machine, _) = Machine::new("since");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    use_it(&machine);
    installer.uninstall(false, false).unwrap();
    machine.make_folder(WANTS, (0, 0), 0o755);
    machine.put_right(AUDIT_UNIT, "a stranger's");
    machine.set("stopped", "");
    let left = installer.uninstall(true, false).unwrap();
    assert!(is_named(&left, AUDIT_UNIT), "{left:?}");
    assert_eq!(machine.read("stopped"), "");
    assert!(machine.at(WANTS).is_dir() && machine.at(AUDIT_UNIT).is_file());
    assert!(!machine.at(PLACE).exists());
}

#[test]
fn a_beginning_that_could_not_be_synced_does_not_stay() {
    let fetched = fetched("unsynced");
    for sync in 0..3 {
        let (made, at) = Machine::new("unsynced");
        let installer = made.installer(&fetched.list);
        installer.install(&fetched.sources()).unwrap();
        installer.uninstall(false, false).unwrap();
        let machine = Machine {
            bad: Some(sync),
            ..Machine::open(&at, None)
        };
        let seen = machine.installer(&fetched.list).install(&fetched.sources());
        let Err(Stop::Failed(..)) = seen else {
            panic!("{sync}: {seen:?}");
        };
        assert!(!machine.at(NEXT).exists(), "{sync}");
    }
}

/// The same machine in another folder, with the same owners.
fn duplicate(from: &Machine, at: &Path) -> Machine {
    fn owned(from: &Machine, to: &Machine, path: &Path) {
        for entry in fs::read_dir(from.root.join(path)).unwrap() {
            let path = path.join(entry.unwrap().file_name());
            let (old, new) = (from.root.join(&path), to.root.join(&path));
            let facts = fs::symlink_metadata(&old).unwrap();
            let kind = facts.file_type();
            if kind.is_symlink() {
                symlink(fs::read_link(&old).unwrap(), &new).unwrap();
            } else if kind.is_dir() {
                fs::create_dir(&new).unwrap();
                owned(from, to, &path);
            } else if kind.is_socket() {
                let mode = Mode::from_raw_mode(0o600);
                mknodat(CWD, &new, FileType::Socket, mode, 0).unwrap();
            } else {
                fs::copy(&old, &new).unwrap();
            }
            if !kind.is_symlink() {
                fs::set_permissions(&new, facts.permissions()).unwrap();
            }
            let (user, group) = from.owner(&old, &facts);
            to.give(&new, user, group).unwrap();
        }
    }
    let _ = fs::remove_dir_all(at);
    let to = Machine::open(at, None);
    fs::create_dir_all(&to.state).unwrap();
    for entry in fs::read_dir(&from.state).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() != "owners" && entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), to.state.join(entry.file_name())).unwrap();
        }
    }
    fs::create_dir(&to.root).unwrap();
    owned(from, &to, Path::new(""));
    to
}

/// Every file of the data with its content.
fn data_of(machine: &Machine) -> BTreeMap<String, String> {
    let stores = ENTRIES
        .iter()
        .filter(|line| line.1 == Kind::Data && line.4 == Kept::Yes);
    let folders: Vec<String> = stores.map(|line| format!("{}/", line.0)).collect();
    let mut data = machine.picture();
    data.retain(|path, _| folders.iter().any(|folder| path.starts_with(folder)));
    data
}

/// Fails unless every file of `data` is still there as it was.
fn unchanged(machine: &Machine, data: &BTreeMap<String, String>, about: &str) {
    let now = data_of(machine);
    for (path, was) in data {
        assert_eq!(now.get(path), Some(was), "{about}: {path}");
    }
}

/// Takes `path` away, or puts an empty folder of another owner there, and then runs
/// `uninstall` and `install` while a process of a launch is alive.
fn without(fetched: &Fetched, state: &Machine, path: &str, empty: bool, about: &str) {
    let name = format!("steps-kind-case-{:?}", std::thread::current().id());
    let at = folder_for(&name);
    let machine = duplicate(state, &at);
    let about = format!("{about}: {path} empty={empty}");
    fs::rename(machine.at(path), at.join("away")).unwrap();
    if empty {
        machine.make_folder(path, (7, 7), 0o755);
    }
    machine.set("survivors", "4711\n");
    let data = data_of(&machine);
    let installer = machine.installer(&fetched.list);

    let seen = installer.uninstall(false, false);
    unchanged(&machine, &data, &format!("{about}: {seen:?}"));
    match &seen {
        Ok(left) => {
            let there = |path: &str| fs::symlink_metadata(machine.at(path)).is_ok();
            for &(path, _, _, _, kept) in ENTRIES {
                // The record of kept data belongs to it, and `begun` to what waits.
                let kept = kept == Kept::Yes && !left.data.is_empty();
                let waits = path == PLACE && there(BEGUN);
                assert!(
                    !there(path) || is_named(left, path) || kept || waits,
                    "{about}: {path} {left:?}"
                );
            }
            for (kind, name) in accounts() {
                let there = machine.number(kind, name).unwrap().is_some();
                let kept = !left.data.is_empty() && name != ACCOUNTS[1];
                assert!(!there || is_named(left, name) || kept, "{about}: {left:?}");
            }
            assert!(!machine.has("active"), "{about}: {left:?}");
        }
        Err(Stop::Refused(_)) => {}
        Err(stop) => panic!("{about}: {stop:?}"),
    }

    let seen = installer.install(&fetched.sources());
    assert!(seen.is_err(), "{about}: the range was given out");
    unchanged(&machine, &data, &format!("{about}: {seen:?}"));
    machine.set("survivors", "");
    let seen = installer.install(&fetched.sources());
    unchanged(&machine, &data, &format!("{about}: {seen:?}"));
}

/// **Something that is missing never proves anything.** Each path of ours is taken away,
/// and once more an empty folder of another owner is put in its place: after each step of
/// `install` and of `uninstall`, with and without `--remove-data`, and for a finished
/// installation. No data goes that wasn't asked for, nothing says that all is gone while
/// something of ours is there, and no range of IDs is given out while a process has one.
#[test]
fn nothing_that_is_missing_or_empty_is_taken_as_proof() {
    let fetched = fetched("kind");
    let tried = std::sync::Mutex::new(BTreeSet::new());
    let cases = AtomicUsize::new(0);
    let each_path = |machine: &Machine, about: &str| {
        // Steps that left the same behind are tried once.
        let mut state = format!("{:?}{}", machine.picture(), machine.has("active"));
        if let Some(record) = fs::read(machine.at(BEGUN))
            .ok()
            .and_then(|text| Record::parse(&text).ok())
        {
            state = state.replace(&record.random, "r");
        }
        if !tried.lock().unwrap().insert(state) {
            return;
        }
        let records = [BEGUN, NEXT, WANTS];
        for path in ENTRIES.iter().map(|line| line.0).chain(records) {
            if fs::symlink_metadata(machine.at(path)).is_err() {
                continue;
            }
            for empty in [false, true] {
                without(&fetched, machine, path, empty, about);
                cases.fetch_add(1, Ordering::Relaxed);
            }
        }
    };
    for command in ["install", "uninstall", "remove"] {
        each_step(|step| {
            let name = format!("kind-{command}-{step}");
            let (machine, at) = Machine::new(&name);
            let installer = machine.installer(&fetched.list);
            if command != "install" {
                installer.install(&fetched.sources()).unwrap();
                use_it(&machine);
            }
            let more = killed(&at, &fetched, command, step);
            // From the start of the units on, a launch can have run.
            if command == "install" && (machine.has("active") || machine.at(INSTALLED).exists()) {
                use_it(&machine);
            }
            each_path(&machine, &format!("{command} at {step}"));
            fs::remove_dir_all(at).unwrap();
            more
        });
    }
    let cases = cases.into_inner();
    assert!(cases > 1000, "{cases}");
}

/// A power cut must not leave the next boot to start units on half an installation. So
/// whatever starts them goes before any data does.
#[test]
fn where_a_store_is_gone_nothing_starts_a_unit_at_boot() {
    let fetched = fetched("boot");
    let stores = stores();
    let wanted = format!("{WANTS}/");
    let links = ENTRIES.iter().filter(|line| line.0.starts_with(&wanted));
    let links: Vec<&str> = links.map(|line| line.0).collect();
    assert!(!links.is_empty());
    for (command, unfinished) in [("uninstall", true), ("remove", true), ("remove", false)] {
        let seen = AtomicUsize::new(0);
        each_step(|step| {
            let (machine, at) = match unfinished {
                true => nearly_installed(&format!("boot-{step}"), &fetched),
                false => {
                    let (machine, at) = Machine::new(&format!("boot-{step}"));
                    let installer = machine.installer(&fetched.list);
                    installer.install(&fetched.sources()).unwrap();
                    use_it(&machine);
                    (machine, at)
                }
            };
            let there = |path: &&str| fs::symlink_metadata(machine.at(path)).is_ok();
            assert!(stores.iter().all(there) && links.iter().all(there));
            let more = killed(&at, &fetched, command, step);
            if !stores.iter().all(there) {
                seen.fetch_add(1, Ordering::Relaxed);
                assert!(!links.iter().any(there), "{command} at {step}");
            }
            fs::remove_dir_all(at).unwrap();
            more
        });
        let seen = seen.into_inner();
        match command {
            "remove" => assert!(seen > 10, "{unfinished}"),
            _ => assert_eq!(seen, 0),
        }
    }
}

/// Only the `sums` of the record says what our programs were.
#[test]
fn another_sums_vouches_for_nothing() {
    let fetched = fetched("other-sums");
    let (machine, _) = Machine::new("other-sums");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let program = "/opt/zcage/zcage-helper";
    fs::write(machine.at(program), "changed").unwrap();
    let was = hex(b"this is zcage-helper");
    let text = Fetched::sums_text().replace(&was, &hex(b"changed"));
    assert_ne!(text, Fetched::sums_text());
    fs::write(machine.at("/opt/zcage/sums"), text).unwrap();
    let left = installer.uninstall(true, false).unwrap();
    assert!(is_named(&left, program), "{left:?}");
    assert!(machine.at(program).exists());
}

/// The folders of the data that nothing but `--remove-data` takes away.
fn stores() -> Vec<&'static str> {
    let stores = ENTRIES
        .iter()
        .filter(|line| line.1 == Kind::Data && line.4 == Kept::Yes);
    stores.map(|line| line.0).collect()
}

/// A boot takes what ran and all of `/run`. Then the units start that have a link, and
/// from then on a launch can have run.
fn boot(machine: &Machine) {
    let _ = fs::remove_file(machine.state.join("active"));
    let _ = fs::remove_dir_all(machine.at("/run/zcage"));
    if fs::symlink_metadata(machine.at(WANTS).join("zcage-audit.service")).is_ok() {
        use_it(machine);
        machine.set("active", "zcage-audit.service");
    }
}

/// What can happen to a record or to a store beside a kill.
#[derive(Clone, Copy, Debug)]
enum Damage {
    Nothing,
    /// This line of this record isn't there.
    Lacks(&'static str, usize),
    /// This record ends in the middle of this line.
    Cut(&'static str, usize),
    Gone(&'static str),
    Linked(&'static str),
    Owned(&'static str),
}

fn damages(machine: &Machine) -> Vec<Damage> {
    let mut damages = vec![Damage::Nothing];
    for record in [BEGUN, INSTALLED] {
        let lines = fs::read_to_string(machine.at(record)).map_or(0, |text| text.lines().count());
        for line in 0..lines {
            damages.extend([Damage::Lacks(record, line), Damage::Cut(record, line)]);
        }
    }
    for store in stores() {
        if machine.at(store).is_dir() {
            damages.extend([
                Damage::Gone(store),
                Damage::Linked(store),
                Damage::Owned(store),
            ]);
        }
    }
    damages
}

fn damage(machine: &Machine, away: &Path, what: Damage) {
    let write = |record: &str, change: &dyn Fn(Vec<&str>) -> String| {
        let text = fs::read_to_string(machine.at(record)).unwrap();
        machine.put_right(record, &change(text.split_inclusive('\n').collect()));
    };
    match what {
        Damage::Nothing => {}
        Damage::Lacks(record, line) => write(record, &|mut lines| {
            lines.remove(line);
            lines.concat()
        }),
        Damage::Cut(record, line) => write(record, &|lines| {
            let half = &lines[line][..lines[line].len() / 2];
            lines[..line].concat() + half
        }),
        Damage::Gone(store) => fs::rename(machine.at(store), away).unwrap(),
        Damage::Linked(store) => {
            fs::rename(machine.at(store), away).unwrap();
            symlink(away, machine.at(store)).unwrap();
        }
        Damage::Owned(store) => machine.dress(store, (7, 7), 0o700),
    }
}

/// Every folder and file of every store, and of the one that was moved away.
fn bytes_of_stores(machine: &Machine, away: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut folders: Vec<PathBuf> = stores().iter().map(|store| machine.at(store)).collect();
    folders.push(away.to_owned());
    while let Some(path) = folders.pop() {
        let Ok(facts) = fs::symlink_metadata(&path) else {
            continue;
        };
        if facts.is_dir() {
            found.insert(path.clone(), Vec::new());
            folders.extend(
                fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        } else if facts.is_file() {
            found.insert(path.clone(), fs::read(path).unwrap());
        }
    }
    found
}

/// **The rule itself: without `--remove-data` no byte of a store goes.** After each step of
/// `install`, on a new machine and beside kept data, of `uninstall` and of the removal of
/// data, with and without a boot after it: each line of either record is cut or taken
/// away, and each store is moved away, replaced by a link or given to somebody else. Then
/// the commands that keep the data run, one after the other, also an installation that
/// fails.
#[test]
fn without_the_removal_of_data_no_byte_of_a_store_goes() {
    let fetched = fetched("rule");
    let spoiled = crate::fetched("rule-spoiled");
    // The last unit is wrong, so this fails with every store made and no link yet.
    fs::write(spoiled.folder.join("units/zcage-helper@.service"), "bad").unwrap();
    let tried = std::sync::Mutex::new(BTreeSet::new());
    let cases = AtomicUsize::new(0);
    // Kills after which the last line is of a store that is there.
    let placed = AtomicUsize::new(0);
    let each_damage = |state: &Machine, about: &str| {
        // Steps that left the same behind are tried once.
        let mut same = format!("{:?}{}", state.picture(), state.has("active"));
        if let Some(record) = fs::read(state.at(BEGUN))
            .ok()
            .and_then(|text| Record::parse(&text).ok())
        {
            same = same.replace(&record.random, "r");
        }
        if !tried.lock().unwrap().insert(same) {
            return;
        }
        let name = format!("steps-rule-case-{:?}", std::thread::current().id());
        let at = folder_for(&name);
        for what in damages(state) {
            let machine = duplicate(state, &at);
            let away = at.join("away");
            damage(&machine, &away, what);
            // Without the checks of [`Commands`]: they take the records to be whole.
            let installer = machine.installer(&fetched.list).0;
            let mut were = bytes_of_stores(&machine, &away);
            for command in [
                "a failing install before the links",
                "install",
                "uninstall",
                "a failing install",
                "uninstall",
            ] {
                let fails = match command {
                    "a failing install" => "start",
                    _ => "",
                };
                machine.set("fails", fails);
                // What the command before left is as it is.
                if let Ok(begun) = File::open(machine.at(BEGUN)) {
                    machine.is_synced(&begun);
                }
                let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
                let said = match command {
                    "uninstall" => format!("{:?}", installer.uninstall(false, false)),
                    "a failing install before the links" => {
                        format!("{:?}", installer.install(&spoiled.sources()))
                    }
                    _ => format!("{:?}", installer.install(&fetched.sources())),
                };
                let are = bytes_of_stores(&machine, &away);
                for (path, was) in &were {
                    assert_eq!(
                        are.get(path),
                        Some(was),
                        "{about} {what:?} {command}: {said}"
                    );
                }
                were = are;
            }
            cases.fetch_add(1, Ordering::Relaxed);
        }
    };
    for command in ["install", "install beside data", "uninstall", "remove"] {
        each_step(|step| {
            let name = format!("rule-{}-{step}", command.replace(' ', "-"));
            let (machine, at) = Machine::new(&name);
            let installer = machine.installer(&fetched.list);
            if command != "install" {
                installer.install(&fetched.sources()).unwrap();
                use_it(&machine);
            }
            if command == "install beside data" {
                installer.uninstall(false, false).unwrap();
            }
            let word = command.split(' ').next().unwrap();
            let more = killed(&at, &fetched, word, step);
            let record = fs::read(machine.at(BEGUN)).ok();
            let record = record.and_then(|text| Record::parse(&text).ok());
            if command == "install"
                && let Some(&Thing::Path(last)) = record.as_ref().and_then(|r| r.made.last())
                && stores().contains(&last)
                && machine.at(last).is_dir()
            {
                // What is there keeps its line, or the next installation would refuse it.
                let case = folder_for(&format!("{name}-last"));
                let copy = duplicate(&machine, &case);
                let installer = copy.installer(&fetched.list);
                installer.uninstall(false, false).unwrap();
                let kept = Record::parse(&fs::read(copy.at(INSTALLED)).unwrap()).unwrap();
                assert!(kept.all().any(|t| t == Thing::Path(last)), "{step}: {last}");
                installer.install(&fetched.sources()).unwrap();
                placed.fetch_add(1, Ordering::Relaxed);
                fs::remove_dir_all(case).unwrap();
            }
            // Something in each store that is there, so that every one has a byte to lose.
            for store in stores() {
                if machine.at(store).is_dir() {
                    fs::write(machine.at(store).join("mine"), "x").unwrap();
                }
            }
            for booted in [false, true] {
                if booted {
                    boot(&machine);
                }
                each_damage(&machine, &format!("{command} at {step}, booted {booted}"));
            }
            fs::remove_dir_all(at).unwrap();
            more
        });
    }
    assert!(placed.into_inner() >= stores().len());
    let cases = cases.into_inner();
    println!("{cases} cases");
    assert!(cases > 3000, "{cases}");
}

/// The record of kept data says that nothing ran only if nothing can have: no
/// installation here made a link for the boot or started a unit.
#[test]
fn kept_data_says_that_nothing_ran_only_where_nothing_can_have() {
    let fetched = fetched("never");
    let never = |machine: &Machine| {
        let text = fs::read(machine.at(INSTALLED)).unwrap();
        Record::parse(&text).unwrap().never_ran
    };
    let link = format!("{WANTS}/zcage-audit.service");
    // All stores are there, and no link yet.
    let step = first_with(&fetched, "/var/lib/zcage/usage");
    let (machine, at) = Machine::new("never");
    let installer = machine.installer(&fetched.list);
    assert!(killed(&at, &fetched, "install", step));
    installer.uninstall(false, false).unwrap();
    assert!(never(&machine));
    // An installation on it is killed after its links: from then on something can have run,
    // although it made no store.
    let case = folder_for("steps-never-on-top");
    let on_top = (0..)
        .find_map(|step| {
            let copy = duplicate(&machine, &case);
            assert!(killed(&case, &fetched, "install", step));
            fs::symlink_metadata(copy.at(&link)).is_ok().then_some(copy)
        })
        .unwrap();
    on_top
        .installer(&fetched.list)
        .uninstall(false, false)
        .unwrap();
    assert!(!never(&on_top));
    // A whole installation on it, and then only the data.
    installer.install(&fetched.sources()).unwrap();
    installer.uninstall(false, false).unwrap();
    assert!(!never(&machine));
    // And it stays so through an installation that is killed at any step before its links,
    // also one that makes a store anew: here the record lacks its line, and it is gone.
    let store = "/var/lib/zcage/usage";
    fs::remove_dir_all(machine.at(store)).unwrap();
    let text = fs::read_to_string(machine.at(INSTALLED)).unwrap();
    let without: String = text
        .split_inclusive('\n')
        .filter(|line| !line.trim_end().ends_with(store))
        .collect();
    assert_ne!(without, text);
    fs::write(machine.at(INSTALLED), without).unwrap();
    let before_the_links = (0..)
        .take_while(|&step| {
            let copy = duplicate(&machine, &case);
            assert!(killed(&case, &fetched, "install", step));
            let linked = fs::symlink_metadata(copy.at(&link)).is_ok();
            if !linked {
                copy.installer(&fetched.list)
                    .uninstall(false, false)
                    .unwrap();
                assert!(!never(&copy), "{step}");
            }
            !linked
        })
        .count();
    assert!(before_the_links > 20, "{before_the_links}");
    // A killed one with its links.
    let (machine, _) = nearly_installed("never-linked", &fetched);
    machine
        .installer(&fetched.list)
        .uninstall(false, false)
        .unwrap();
    assert!(!never(&machine));
    // One that fails after its links.
    let (machine, _) = Machine::new("never-fails");
    machine.set("fails", "start");
    let seen = machine.installer(&fetched.list).install(&fetched.sources());
    assert!(matches!(seen, Err(Stop::Failed(..))), "{seen:?}");
    assert!(!never(&machine));
}

/// What `install` looks for is what the collector's `init` leaves in its folders.
#[test]
fn a_store_is_whole_as_the_collectors_init_leaves_it() {
    let root = folder_for("steps-init-names");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let folders = INIT.map(|(path, _)| root.join(path.rsplit('/').next().unwrap()));
    zcage_audit_store::Store::init(&folders[0]).unwrap();
    zcage_audit_collector::evidence::Files::init(&folders[1]).unwrap();
    zcage_audit_collector::evidence::Keys::init(&folders[2]).unwrap();
    for ((_, whole), folder) in INIT.into_iter().zip(folders) {
        match whole {
            Some(name) => assert!(folder.join(name).is_file(), "{name}"),
            None => assert!(fs::read_dir(folder).unwrap().next().is_none()),
        }
    }
}

/// What the collector's real `init` leaves counts as untouched, and one record doesn't.
#[test]
fn only_what_the_collectors_init_leaves_counts_as_untouched() {
    let fetched = fetched("untouched");
    let segment = "zcageseg and records";
    let records: &[(&str, &str)] = &[
        ("store/audit/segment-0000000000000001", segment),
        ("store/audit/new-file", segment),
        (
            "store/evidence/0123456789abcdef0123456789abcdef",
            "evidence",
        ),
        ("usage/usage", "usage"),
        ("launches/1000-1", "a launch"),
        ("keys/key-ffffffffffffffffffffffffffffffff", "a second key"),
        ("store/audit/other", "zcage audit store "),
        ("old/earlier", "an earlier store"),
        ("keys/other", "a file that init never makes"),
    ];
    // A kill can leave the file that `format` is made in empty or partly written.
    let half = [
        ("store/audit/new-file", ""),
        ("store/audit/new-file", "zcage au"),
    ];
    // And no file that `init` makes is this long.
    let long = format!("zcage audit store {}", "1".repeat(300));
    let long = ("store/audit/new-file", long.as_str());
    let used = records.iter().copied().chain([long]);
    let cases = [(None, false)]
        .into_iter()
        .chain(half.map(|file| (Some(file), false)))
        .chain(used.map(|file| (Some(file), true)));
    for (file, used) in cases {
        let (machine, at) = Machine::new("untouched");
        let step = first_with(&fetched, "/var/lib/zcage/usage");
        assert!(killed(&at, &fetched, "install", step));
        let installer = machine.installer(&fetched.list);
        installer.uninstall(false, false).unwrap();
        let [store, evidence, keys] = INIT.map(|(path, _)| machine.at(path));
        for folder in [&store, &evidence, &keys] {
            fs::remove_dir_all(folder).unwrap();
        }
        zcage_audit_store::Store::init(&store).unwrap();
        zcage_audit_collector::evidence::Files::init(&evidence).unwrap();
        zcage_audit_collector::evidence::Keys::init(&keys).unwrap();
        if let Some((path, text)) = file {
            fs::write(machine.at(&format!("/var/lib/zcage/{path}")), text).unwrap();
        }
        let (user, group) = (ACCOUNTS[0], ACCOUNTS[0]);
        for folder in [&store, &evidence, &keys] {
            let user = machine.number(Id::User, user).unwrap().unwrap();
            let group = machine.number(Id::Group, group).unwrap().unwrap();
            machine.give(folder, user, group).unwrap();
        }
        // As a kill leaves it right before the last step of `init`.
        let current = keys.join("current");
        fs::rename(&current, keys.join("current.new")).unwrap();
        let seen = installer.install(&fetched.sources());
        let Err(Stop::Refused(why)) = seen else {
            panic!("{file:?}: {seen:?}");
        };
        let why = why.join("\n");
        let removes = why.contains("uninstall --remove-data");
        assert_eq!(removes, !used, "{file:?}: {why}");
        assert_eq!(why.contains("put it back"), used, "{file:?}: {why}");
        // Whole, it is used as it is.
        fs::rename(keys.join("current.new"), &current).unwrap();
        installer.install(&fetched.sources()).unwrap();
    }
}

/// SEC-AUD-005: empty stores are begun only where nothing ever ran on them, and a store that
/// something ran on is used only if it is whole.
#[test]
fn only_stores_that_nothing_ran_on_are_begun() {
    let fetched = fetched("begins");
    let refused = |machine: &Machine| {
        let before = machine.picture();
        let seen = machine.installer(&fetched.list).install(&fetched.sources());
        let Err(Stop::Refused(why)) = seen else {
            panic!("{seen:?}");
        };
        assert_eq!(machine.picture(), before, "{why:?}");
        why.join("\n")
    };
    let [audit, evidence, keys] = INIT.map(|(path, _)| path);
    // Killed with the first store begun and before its links.
    let step = first_with(&fetched, &format!("{audit}/format"));
    let (machine, at) = Machine::new("begins-partly");
    assert!(killed(&at, &fetched, "install", step));
    let installer = machine.installer(&fetched.list);
    installer.uninstall(false, false).unwrap();
    let why = refused(&machine);
    assert!(why.contains(audit) && !why.contains(keys), "{why}");
    assert!(why.contains("uninstall --remove-data"), "{why}");
    installer.uninstall(true, false).unwrap();
    installer.install(&fetched.sources()).unwrap();
    // A whole installation was here, and its stores are used as they are.
    installer.uninstall(false, false).unwrap();
    installer.install(&fetched.sources()).unwrap();
    installer.uninstall(false, false).unwrap();
    // One is not whole.
    let current = machine.at(&format!("{keys}/current"));
    let kept = fs::read(&current).unwrap();
    fs::rename(&current, machine.at(&format!("{keys}/other"))).unwrap();
    let why = refused(&machine);
    assert!(why.contains(keys) && !why.contains(audit), "{why}");
    assert!(!why.contains("--remove-data"), "{why}");
    fs::rename(machine.at(&format!("{keys}/other")), &current).unwrap();
    assert_eq!(fs::read(&current).unwrap(), kept);
    // All three are empty, as where a disk isn't mounted.
    for path in [audit, evidence, keys] {
        for entry in fs::read_dir(machine.at(path)).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
    }
    let why = refused(&machine);
    assert!(why.contains(audit) && why.contains(keys), "{why}");
    assert!(!why.contains("--remove-data"), "{why}");
}

/// SEC-AUD-005: two limits of when `init` runs, as the design publishes them.
#[test]
fn the_published_limits_of_when_init_runs() {
    let fetched = fetched("limits");
    let [_, evidence, keys] = INIT.map(|(path, _)| path);
    let refused = |machine: &Machine| {
        let seen = machine.installer(&fetched.list).install(&fetched.sources());
        let Err(Stop::Refused(why)) = seen else {
            panic!("{seen:?}");
        };
        why.join("\n")
    };
    // A damaged `begun` lost `never-run`. Killed before `init`, the stores are empty or not
    // made yet, and they too are to be put back.
    for made in ["/var/lib/zcage/launches", keys] {
        let (machine, at) = Machine::new("limits-lost");
        let step = first_with(&fetched, made);
        assert!(killed(&at, &fetched, "install", step));
        let begun = fs::read_to_string(machine.at(BEGUN)).unwrap();
        let without = begun.replace("\nnever-run\n", "\n");
        assert_ne!(without, begun);
        fs::write(machine.at(BEGUN), without).unwrap();
        machine.is_synced(&File::open(machine.at(BEGUN)).unwrap());
        let installer = machine.installer(&fetched.list);
        installer.uninstall(false, false).unwrap();
        let why = refused(&machine);
        assert!(why.contains("put it back"), "{made}: {why}");
        assert!(!why.contains("--remove-data"), "{made}: {why}");
    }
    // Something ran, and the folder of evidence alone is on a disk that isn't mounted.
    let (machine, _) = Machine::new("limits-evidence");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    installer.uninstall(false, false).unwrap();
    fs::write(machine.at(evidence).join("kept"), "evidence").unwrap();
    fs::rename(machine.at(evidence), machine.state.join("disk")).unwrap();
    fs::create_dir(machine.at(evidence)).unwrap();
    // A folder of somebody else there is noticed.
    machine.dress(evidence, (0, 0), 0o755);
    let why = refused(&machine);
    assert!(why.contains(evidence), "{why}");
    // One as zcage made it, which the disk was mounted over, is not.
    let collector = [Id::User, Id::Group].map(|k| machine.number(k, ACCOUNTS[0]).unwrap());
    let collector = (collector[0].unwrap(), collector[1].unwrap());
    machine.dress(evidence, collector, 0o700);
    installer.install(&fetched.sources()).unwrap();
}

/// `begun` can have lost any line or be gone: kept data never says that nothing ran beside
/// what was recorded.
#[test]
fn a_damaged_beginning_never_makes_kept_data_say_that_nothing_ran() {
    let fetched = fetched("lie");
    let link = format!("{WANTS}/zcage-audit.service");
    let cases = AtomicUsize::new(0);
    std::thread::scope(|s| {
        // On a new machine, and on kept data that rightly says that nothing ran.
        for on_top in [false, true] {
            let (fetched, link, cases) = (&fetched, &link, &cases);
            spawn(s, move || {
                let name = format!("lie-{on_top}");
                let (base, at) = Machine::new(&name);
                if on_top {
                    let step = first_with(fetched, "/var/lib/zcage/usage");
                    assert!(killed(&at, fetched, "install", step));
                    base.installer(&fetched.list)
                        .uninstall(false, false)
                        .unwrap();
                }
                let state = folder_for(&format!("steps-{name}-state"));
                let case = folder_for(&format!("steps-{name}-case"));
                for step in 0.. {
                    let machine = duplicate(&base, &state);
                    if !killed(&state, fetched, "install", step) {
                        break;
                    }
                    let linked = fs::symlink_metadata(machine.at(link)).is_ok();
                    if !linked || !machine.at(BEGUN).exists() {
                        continue;
                    }
                    boot(&machine);
                    // A collector that ran writes what is used.
                    fs::write(machine.at("/var/lib/zcage/usage/usage"), "usage").unwrap();
                    for what in damages(&machine) {
                        let gone = matches!(what, Damage::Nothing);
                        if !matches!(
                            what,
                            Damage::Nothing | Damage::Lacks(BEGUN, _) | Damage::Cut(BEGUN, _)
                        ) {
                            continue;
                        }
                        // Once as it is, and once with `begun` moved away.
                        for moved in [false, true] {
                            if moved && !gone {
                                continue;
                            }
                            let copy = duplicate(&machine, &case);
                            damage(&copy, &case.join("away"), what);
                            if moved {
                                fs::rename(copy.at(BEGUN), case.join("moved")).unwrap();
                            }
                            if let Ok(begun) = File::open(copy.at(BEGUN)) {
                                copy.is_synced(&begun);
                            }
                            let works = STARTING.read().unwrap_or_else(|e| e.into_inner());
                            let said = copy.installer(&fetched.list).0.uninstall(false, false);
                            drop(works);
                            let kept = fs::read(copy.at(INSTALLED)).ok();
                            let kept = kept.and_then(|text| Record::parse(&text).ok());
                            let Some(kept) = kept.filter(|_| !copy.at(BEGUN).exists()) else {
                                continue;
                            };
                            // And the line itself is right wherever a command could know.
                            if !moved {
                                assert!(!kept.never_ran, "{step} {what:?}: {said:?}");
                            }
                            cases.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    let cases = cases.into_inner();
    assert!(cases > 500, "{cases}");
}

/// A kill in the middle of `init` leaves stores that nothing ran on. Whatever `begun` has
/// lost then, they aren't taken for used ones.
#[test]
fn a_kill_in_the_middle_of_init_is_never_taken_as_use() {
    let fetched = fetched("init-kill");
    let (mut partly, mut cases) = (0, 0);
    let case = folder_for("steps-init-kill-case");
    let away = folder_for("steps-init-kill-away");
    for step in first_with(&fetched, "/var/lib/zcage/keys").. {
        let (machine, at) = Machine::new("init-kill");
        assert!(killed(&at, &fetched, "install", step));
        if fs::symlink_metadata(machine.at(&format!("{WANTS}/zcage-audit.service"))).is_ok() {
            break;
        }
        let holds = |(path, _): (&str, Option<&str>)| {
            fs::read_dir(machine.at(path)).is_ok_and(|mut all| all.next().is_some())
        };
        let whole = machine.at("/var/lib/zcage/keys/current").is_file();
        if !INIT.into_iter().any(holds) || whole || !machine.at(BEGUN).exists() {
            continue;
        }
        partly += 1;
        for what in damages(&machine) {
            if !matches!(
                what,
                Damage::Nothing | Damage::Lacks(BEGUN, _) | Damage::Cut(BEGUN, _)
            ) {
                continue;
            }
            let copy = duplicate(&machine, &case);
            damage(&copy, &away, what);
            if let Ok(begun) = File::open(copy.at(BEGUN)) {
                copy.is_synced(&begun);
            }
            let installer = copy.installer(&fetched.list);
            let works = STARTING.read().unwrap_or_else(|e| e.into_inner());
            let said = installer.0.uninstall(false, false);
            drop(works);
            let kept = fs::read(copy.at(INSTALLED)).ok();
            let kept = kept.and_then(|text| Record::parse(&text).ok());
            let Some(kept) = kept.filter(|_| !copy.at(BEGUN).exists()) else {
                continue;
            };
            let Err(Stop::Refused(why)) = installer.install(&fetched.sources()) else {
                continue;
            };
            let why = why.join("\n");
            // Only a record that has lost the line `never-run` itself says "put it back".
            if why.contains("put it back") {
                assert!(!kept.never_ran, "{step} {what:?}: {said:?} {why}");
            }
            if why.contains("was begun by") {
                assert!(why.contains("uninstall --remove-data"), "{why}");
                cases += 1;
            }
        }
    }
    // Undamaged, each of them names how to get on.
    assert!(partly > 3 && cases >= partly, "{partly} {cases}");
}

/// SEC-AUD-005: a store that the record of kept data lists is never made anew where it is
/// missing, also where the record says `never-run` and the others hold only what `init`
/// leaves.
#[test]
fn a_listed_store_that_is_missing_stops_install_whatever_never_run_says() {
    let fetched = fetched("listed-missing");
    let step = first_with(&fetched, "/var/lib/zcage/keys/current");
    for store in stores() {
        let (machine, at) = Machine::new("listed-missing");
        assert!(killed(&at, &fetched, "install", step));
        let installer = machine.installer(&fetched.list);
        installer.uninstall(false, false).unwrap();
        let text = fs::read(machine.at(INSTALLED)).unwrap();
        let kept = Record::parse(&text).unwrap();
        assert!(kept.never_ran, "{store}");
        assert!(
            kept.all().any(|thing| thing == Thing::Path(store)),
            "{store}"
        );
        fs::remove_dir_all(machine.at(store)).unwrap();
        let before = machine.picture();
        let seen = installer.install(&fetched.sources());
        let why = vec![format!("{store} is missing beside kept data")];
        assert_eq!(seen, Err(Stop::Refused(why)));
        assert_eq!(machine.picture(), before, "{store}");
    }
}

/// SEC-GOV-005: kept data whose stores are begun, and that nothing ran on, still says so
/// while the next installation is being made, up to the links for the boot.
#[test]
fn begun_stores_keep_never_run_until_the_links_for_the_boot() {
    let fetched = fetched("keeps-never");
    let (machine, at) = Machine::new("keeps-never");
    let step = first_with(&fetched, "/var/lib/zcage/keys/current");
    assert!(killed(&at, &fetched, "install", step));
    let installer = machine.installer(&fetched.list);
    installer.uninstall(false, false).unwrap();
    let case = folder_for("steps-keeps-never-case");
    let mut seen = 0;
    for step in 0.. {
        let copy = duplicate(&machine, &case);
        let was_killed = killed(&case, &fetched, "install", step);
        let link = copy.at(&format!("{WANTS}/zcage-audit.service"));
        if !was_killed || fs::symlink_metadata(link).is_ok() {
            break;
        }
        let text = fs::read(copy.at(BEGUN)).ok();
        if let Some(record) = text.and_then(|text| Record::parse(&text).ok()) {
            assert!(record.never_ran, "{step}");
            seen += 1;
        }
    }
    assert!(seen > 3, "{seen}");
}

/// `install` reads `never-run` only beside six stores that hold nothing but what `init`
/// leaves.
#[test]
fn never_run_counts_only_beside_empty_stores() {
    let fetched = fetched("read-never");
    let usage = "/var/lib/zcage/usage";
    for used in [true, false] {
        let (machine, at) = Machine::new("read-never");
        assert!(killed(
            &at,
            &fetched,
            "install",
            first_with(&fetched, "/var/lib/zcage/keys/current")
        ));
        let installer = machine.installer(&fetched.list);
        installer.uninstall(false, false).unwrap();
        let never = || {
            let text = fs::read(machine.at(INSTALLED)).unwrap();
            Record::parse(&text).unwrap().never_ran
        };
        assert!(never());
        if used {
            fs::write(machine.at("/var/lib/zcage/store/audit/store"), "a record").unwrap();
        } else {
            // A store that isn't there, and whose line the record has lost.
            fs::remove_dir(machine.at(usage)).unwrap();
            let text = fs::read_to_string(machine.at(INSTALLED)).unwrap();
            let without: String = text
                .split_inclusive('\n')
                .filter(|line| !line.trim_end().ends_with(usage))
                .collect();
            assert_ne!(without, text);
            machine.put_right(INSTALLED, &without);
        }
        installer.install(&fetched.sources()).unwrap();
        assert!(!never(), "{used}");
    }
}

/// A store that nobody can look into counts as one with something in it. So the kept data
/// stops saying `never-run`, although no link was made and nothing else is used.
#[test]
fn a_store_that_cannot_be_looked_into_counts_as_used() {
    let fetched = fetched("unread");
    let usage = "/var/lib/zcage/usage";
    let (machine, at) = Machine::new("unread");
    assert!(killed(
        &at,
        &fetched,
        "install",
        first_with(&fetched, usage)
    ));
    let installer = machine.installer(&fetched.list);
    installer.uninstall(false, false).unwrap();
    let never = || {
        let text = fs::read(machine.at(INSTALLED)).unwrap();
        Record::parse(&text).unwrap().never_ran
    };
    assert!(never());
    // An installation on it, killed when it has only begun.
    let case = folder_for("steps-unread-case");
    let begun_at = |step| {
        let copy = duplicate(&machine, &case);
        assert!(killed(&case, &fetched, "install", step));
        copy.at(BEGUN).exists()
    };
    let step = (0..).find(|&step| begun_at(step)).unwrap();
    assert!(killed(&at, &fetched, "install", step));
    fs::rename(machine.at(usage), at.join("away")).unwrap();
    symlink(at.join("away"), machine.at(usage)).unwrap();
    installer.uninstall(false, false).unwrap();
    assert!(!never());
}

/// An installation that fails can be killed while it cleans up. What it leaves can be
/// installed on, on a new machine and on kept data that lacks a store.
#[test]
fn a_failing_installation_can_be_killed_while_it_cleans_up() {
    let good = fetched("cleaned");
    let bad = fetched("cleaned-bad");
    fs::write(bad.folder.join("units/zcage-helper@.service"), "bad").unwrap();
    // The stores that an earlier installation made before it was killed.
    for first in [None, Some("launches"), Some("store/audit")] {
        let at_first = first.map(|store| first_with(&good, &format!("/var/lib/zcage/{store}")));
        let mut kills = 0;
        for step in 0.. {
            let (machine, at) = Machine::new("cleaned");
            let before = machine.picture();
            let installer = machine.installer(&good.list);
            if let Some(at_first) = at_first {
                assert!(killed(&at, &good, "install", at_first));
                installer.uninstall(false, false).unwrap();
            }
            let kept = machine.picture();
            if !killed(&at, &bad, "failing install", step) {
                break;
            }
            if machine.picture() == kept {
                continue;
            }
            installer.uninstall(false, false).unwrap();
            let again = installer.install(&good.sources());
            again.unwrap_or_else(|stop| panic!("{first:?} {step}: {stop:?}"));
            installer.uninstall(true, false).unwrap();
            assert_eq!(machine.picture(), before, "{first:?} {step}");
            kills += 1;
        }
        assert!(kills > 80, "{first:?}: {kills}");
    }
}

/// Used data, a kept record that lost the line of a store, and on it a killed installation
/// whose new one somebody removed by hand. A clean-up takes no line for that where a store
/// holds something, so `install` is no more willing than with the record as it was.
#[test]
fn beside_used_data_a_clean_up_takes_only_the_last_line() {
    let fetched = fetched("used-lacks");
    let usage = "/var/lib/zcage/usage";
    let (machine, at) = Machine::new("used-lacks");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    let begun = first_with(&fetched, "/var/lib/zcage/keys/current");
    assert!(killed(&at, &fetched, "install", begun));
    installer.uninstall(false, false).unwrap();
    let data = machine.at("/var/lib/zcage/store/audit/store");
    fs::write(&data, "many records").unwrap();
    fs::remove_dir(machine.at(usage)).unwrap();
    let text = fs::read_to_string(machine.at(INSTALLED)).unwrap();
    let without: String = text
        .split_inclusive('\n')
        .filter(|line| !line.trim_end().ends_with(usage))
        .collect();
    assert_ne!(without, text);
    machine.put_right(INSTALLED, &without);
    let case = folder_for("steps-used-lacks-case");
    let made = |step| {
        let copy = duplicate(&machine, &case);
        assert!(killed(&case, &fetched, "install", step));
        copy.at(AUDIT_UNIT).exists()
    };
    let step = (0..).find(|&step| made(step)).unwrap();
    assert!(killed(&at, &fetched, "install", step));
    fs::remove_dir(machine.at(usage)).unwrap();
    installer.uninstall(false, false).unwrap();
    assert_eq!(fs::read(&data).unwrap(), b"many records");
    let seen = installer.install(&fetched.sources());
    let Err(Stop::Refused(why)) = seen else {
        panic!("{seen:?}");
    };
    let why = why.join("\n");
    assert!(why.contains("usage is missing beside kept data"), "{why}");
    installer.uninstall(true, false).unwrap();
    assert_eq!(machine.picture(), before);
}

/// Kept data that says `never-run`, and on it an installation that was killed with its boot
/// links made. The machine boots.
#[test]
fn an_owner_removed_by_hand_keeps_its_number_in_the_kept_record() {
    let fetched = fetched("by-hand");
    let (machine, at) = Machine::new("by-hand");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    let step = first_with(&fetched, "/var/lib/zcage/usage");
    assert!(killed(&at, &fetched, "install", step));
    installer.uninstall(false, false).unwrap();
    let link = format!("{WANTS}/zcage-audit.service");
    let case = folder_for("steps-by-hand-case");
    let linked = |step| {
        let copy = duplicate(&machine, &case);
        assert!(killed(&case, &fetched, "install", step));
        fs::symlink_metadata(copy.at(&link)).is_ok()
    };
    let step = (0..).find(|&step| linked(step)).unwrap();
    assert!(killed(&at, &fetched, "install", step));
    boot(&machine);
    machine.remove(Id::User, ACCOUNTS[0]).unwrap();
    machine.remove(Id::Group, ACCOUNTS[0]).unwrap();
    if let Ok(begun) = File::open(machine.at(BEGUN)) {
        machine.is_synced(&begun);
    }
    let works = STARTING.read().unwrap_or_else(|e| e.into_inner());
    machine
        .installer(&fetched.list)
        .0
        .uninstall(false, false)
        .unwrap();
    let left = machine
        .installer(&fetched.list)
        .0
        .uninstall(true, false)
        .unwrap();
    drop(works);
    assert_eq!(uncounted(Ok(left)), Ok(Left::default()));
    assert_eq!(machine.picture(), before);
}

/// Kept data that wrongly says `never-run`, and an installation whose first sync fails. It
/// has written nothing, so it fails and isn't stuck.
#[test]
fn a_failed_first_sync_beside_used_kept_data_is_a_plain_failure() {
    let fetched = fetched("first-sync");
    for sync in 0..3 {
        let (machine, at) = Machine::new("first-sync");
        let step = first_with(&fetched, "/var/lib/zcage/keys/current");
        assert!(killed(&at, &fetched, "install", step));
        let installer = machine.installer(&fetched.list);
        installer.uninstall(false, false).unwrap();
        use_it(&machine);
        let bad = Machine {
            bad: Some(sync),
            ..Machine::open(&at, None)
        };
        let works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        let seen = bad.installer(&fetched.list).0.install(&fetched.sources());
        drop(works);
        let Err(Stop::Failed(why, _)) = seen else {
            panic!("{sync}: {seen:?}");
        };
        assert!(why.contains("a bad disk"), "{sync}: {why}");
        installer.uninstall(false, false).unwrap();
        installer.install(&fetched.sources()).unwrap();
    }
}

/// No store goes while a boot can still start a unit, also where the record has lost the
/// line of the link, and where nobody can look.
#[test]
fn no_data_goes_while_a_boot_could_start_a_unit() {
    let fetched = fetched("could-start");
    let link = format!("{WANTS}/zcage-audit.service");
    let kept = |machine: &Machine, about: &str| {
        let seen = machine.installer(&fetched.list).0.uninstall(true, false);
        let Err(Stop::Stuck(why)) = seen else {
            panic!("{about}: {seen:?}");
        };
        assert!(why.contains("so a boot could start"), "{about}: {why}");
        for store in stores() {
            assert!(machine.at(store).is_dir(), "{about}: {store}");
        }
    };
    // Killed before its end, with a link to another target and a unit that was changed.
    let (machine, _) = nearly_installed("could-start", &fetched);
    use_it(&machine);
    fs::remove_file(machine.at(&link)).unwrap();
    symlink("../zcage-audit.service", machine.at(&link)).unwrap();
    fs::write(machine.at(AUDIT_UNIT), "changed").unwrap();
    if let Ok(begun) = File::open(machine.at(BEGUN)) {
        machine.is_synced(&begun);
    }
    let works = STARTING.read().unwrap_or_else(|e| e.into_inner());
    kept(&machine, "another target");
    drop(works);
    // The folder of the links is a link that leads to itself.
    let (machine, at) = Machine::new("could-not-look");
    machine
        .installer(&fetched.list)
        .install(&fetched.sources())
        .unwrap();
    use_it(&machine);
    fs::rename(machine.at(WANTS), at.join("away")).unwrap();
    symlink("multi-user.target.wants", machine.at(WANTS)).unwrap();
    let works = STARTING.read().unwrap_or_else(|e| e.into_inner());
    kept(&machine, "nobody can look");
    drop(works);
}

/// A beginning can have been cut in its lines of what is kept. The record beside it has
/// them all, and it isn't replaced by a shorter one.
#[test]
fn a_beginning_that_was_cut_takes_no_line_from_the_kept_record() {
    let fetched = fetched("cut-kept");
    let (machine, at) = Machine::new("cut-kept");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    use_it(&machine);
    installer.uninstall(false, false).unwrap();
    let good = fs::read_to_string(machine.at(INSTALLED)).unwrap();
    let kept = |text: &str| -> BTreeSet<String> {
        let kept = text.lines().filter_map(|line| line.strip_prefix("kept "));
        kept.map(str::to_owned).collect()
    };
    let case = folder_for("steps-cut-kept-case");
    let begun_at = |step| {
        let copy = duplicate(&machine, &case);
        assert!(killed(&case, &fetched, "install", step));
        copy.at(BEGUN).exists()
    };
    let step = (0..).find(|&step| begun_at(step)).unwrap();
    assert!(killed(&at, &fetched, "install", step));
    let begun = fs::read_to_string(machine.at(BEGUN)).unwrap();
    let cut: String = begun.split_inclusive('\n').take(9).collect();
    machine.put_right(BEGUN, &cut);
    if let Ok(begun) = File::open(machine.at(BEGUN)) {
        machine.is_synced(&begun);
    }
    let works = STARTING.read().unwrap_or_else(|e| e.into_inner());
    machine
        .installer(&fetched.list)
        .0
        .uninstall(false, false)
        .unwrap();
    drop(works);
    let now = fs::read_to_string(machine.at(INSTALLED)).unwrap();
    assert!(kept(&now).is_superset(&kept(&good)), "{now}");
    installer.install(&fetched.sources()).unwrap();
}

/// After a failed `install`, a second one would be refused. So what waits for a process
/// names `uninstall`.
#[test]
fn what_a_failed_installation_leaves_to_wait_is_named_with_uninstall() {
    let fetched = fetched("late");
    let (machine, _) = Machine::new("late");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    installer.uninstall(false, false).unwrap();
    machine.set("fails", "start");
    machine.set("late survivor", "");
    let seen = installer.install(&fetched.sources());
    let Err(Stop::Failed(_, left)) = seen else {
        panic!("{seen:?}");
    };
    assert_eq!(
        left.other,
        ["zcage-tasks is still used by 4711. Run uninstall when that has ended"]
    );
}

/// A link for the boot starts its unit whatever it points to.
#[test]
fn no_data_goes_while_a_boot_link_stays() {
    let fetched = fetched("other-link");
    let (machine, _) = Machine::new("other-link");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    use_it(&machine);
    let link = format!("{WANTS}/zcage-audit.service");
    fs::remove_file(machine.at(&link)).unwrap();
    symlink("../zcage-audit.service", machine.at(&link)).unwrap();
    let seen = installer.uninstall(true, false);
    let Err(Stop::Stuck(why)) = seen else {
        panic!("{seen:?}");
    };
    assert!(why.starts_with(&format!("{link} stays")), "{why}");
    for store in stores() {
        assert!(machine.at(store).is_dir(), "{store}");
    }
    fs::remove_file(machine.at(&link)).unwrap();
    assert_eq!(
        uncounted(installer.uninstall(true, false)),
        Ok(Left::default())
    );
    assert_eq!(machine.picture(), before);
}

/// `install` doesn't send to an `uninstall` that would send back.
#[test]
fn without_a_record_both_commands_answer_the_same() {
    let fetched = fetched("no-record-answers");
    let (machine, _) = Machine::new("no-record");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let mine = "/var/lib/zcage/mine";
    fs::write(machine.at(mine), "a stranger's").unwrap();
    let left = installer.uninstall(true, false).unwrap();
    assert_eq!(left.other, [format!("{PLACE} is not empty")]);
    let why = |seen: Result<(), Stop>| match seen {
        Err(Stop::Refused(why)) => why,
        seen => panic!("{seen:?}"),
    };
    // Only what isn't ours is left, and we removed the records ourselves.
    let empty = why(installer.uninstall(false, false).map(drop));
    assert_eq!(empty, why(installer.install(&fetched.sources())));
    assert!(
        empty[0].starts_with(&format!("{PLACE} is not empty")),
        "{empty:?}"
    );
    fs::remove_file(machine.at(mine)).unwrap();
    assert_eq!(installer.uninstall(false, false), Ok(Left::default()));
    // A record that is lost, and what somebody then left in place by hand.
    installer.install(&fetched.sources()).unwrap();
    fs::remove_file(machine.at(INSTALLED)).unwrap();
    let lost = why(installer.uninstall(false, false).map(drop));
    assert_eq!(lost, why(installer.install(&fetched.sources())));
    assert!(lost[0].starts_with(INSTALLED), "{lost:?}");
}

/// What has a name under which something is half made is looked for too, and so are a
/// setting or a store that no record has, and the tasks' account beside kept data.
#[test]
fn what_no_record_has_is_named() {
    let fetched = fetched("unrecorded");
    let (machine, _) = Machine::new("unrecorded-half");
    let installer = machine.installer(&fetched.list);
    let half = "/etc/.zcage-0123456789abcdef0123456789abcdef";
    fs::create_dir(machine.at(half)).unwrap();
    let seen = installer.uninstall(false, false);
    let Err(Stop::Refused(why)) = seen else {
        panic!("{seen:?}");
    };
    assert!(why.contains(&format!("{half} is there")), "{why:?}");

    let (machine, _) = Machine::new("unrecorded");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    installer.uninstall(false, false).unwrap();
    let tasks = ACCOUNTS[1];
    machine.set("user", &format!("{}{tasks} 9\n", machine.read("user")));
    let left = installer.uninstall(false, false).unwrap();
    assert_eq!(left.other, [format!("{tasks} is there")]);
    // A record without the line of a store: the removal of data can't take it, so it
    // says that it is there.
    let text = fs::read_to_string(machine.at(INSTALLED)).unwrap();
    let audit = "make path /var/lib/zcage/store/audit\n";
    assert!(text.contains(audit), "{text}");
    machine.put_right(INSTALLED, &text.replace(audit, ""));
    let left = installer.uninstall(true, false).unwrap();
    assert!(is_named(&left, "/var/lib/zcage/store/audit"), "{left:?}");
}

/// Also when their account is gone, the record still says which IDs the tasks had.
#[test]
fn the_processes_of_tasks_are_looked_for_by_the_recorded_numbers() {
    let fetched = fetched("range");
    let (machine, _) = Machine::new("range");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    for file in ["user-ids", "group-ids"] {
        machine.set(file, "");
    }
    installer.uninstall(false, false).unwrap();
    assert_eq!(machine.read("range"), "Some(500000)");
    machine.set("range", "");
    installer.install(&fetched.sources()).unwrap();
    assert_eq!(machine.read("range"), "Some(500000)");
}

/// `installed` gets its name only when it is whole. So a cut or missing line is damage,
/// and nothing is removed by such a record.
#[test]
fn a_record_of_an_installation_that_lacks_a_line_is_not_ours() {
    let fetched = fetched("lacks");
    let (machine, _) = Machine::new("lacks");
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let whole = fs::read_to_string(machine.at(INSTALLED)).unwrap();
    let lines: Vec<&str> = whole.split_inclusive('\n').collect();
    let without = |gone: &str| {
        let others = lines
            .iter()
            .filter(|line| !line.ends_with(&format!("{gone}\n")));
        others.copied().collect::<String>()
    };
    let last = lines.last().unwrap();
    for (text, odd) in [
        (without(AUDIT_UNIT), "lacks a line"),
        (without("/var/lib/zcage/keys"), "lacks a line"),
        (without("zcage-tasks 500000"), "lacks a line"),
        (
            whole[..whole.len() - last.len() / 2].to_owned(),
            "ends in the middle of a line",
        ),
    ] {
        assert_ne!(text, whole);
        machine.put_right(INSTALLED, &text);
        for data in [false, true] {
            let seen = installer.uninstall(data, false);
            let Err(Stop::Refused(why)) = seen else {
                panic!("{odd}: {seen:?}");
            };
            assert!(why[0].contains(odd), "{why:?}");
        }
        assert!(machine.has("active"));
    }
}

/// Both links for the boot are there before the first line of what a start makes. So a
/// boot can have started everything.
#[test]
fn a_link_for_the_boot_counts_as_a_start() {
    let fetched = fetched("linked");
    let link = format!("{WANTS}/zcage-audit.service");
    let step = first_with(&fetched, &link);
    for missing in [AUDIT_UNIT, "/var/lib/zcage/launches"] {
        let (machine, at) = Machine::new("linked");
        assert!(killed(&at, &fetched, "install", step));
        let record = fs::read_to_string(machine.at(BEGUN)).unwrap();
        assert!(!record.contains(" path /run/"), "{record}");
        boot(&machine);
        if missing == AUDIT_UNIT {
            fs::remove_file(machine.at(missing)).unwrap();
        } else {
            fs::rename(machine.at(missing), at.join("away")).unwrap();
        }
        let left = machine
            .installer(&fetched.list)
            .uninstall(false, false)
            .unwrap();
        assert!(
            machine.read("stopped").contains("zcage-audit.service"),
            "{left:?}"
        );
        no_unit_runs(&machine);
        assert!(machine.at(KEY).exists(), "{missing}");
    }
}

/// Kills alone leave nothing that somebody would have to put back.
#[test]
fn after_kills_alone_nothing_is_to_be_put_back() {
    let fetched = fetched("kills-alone");
    for first in ["launches", "store/audit"] {
        let at_first = first_with(&fetched, &format!("/var/lib/zcage/{first}"));
        let mut kills = 0;
        for step in 0.. {
            let (machine, at) = Machine::new("kills-alone");
            let installer = machine.installer(&fetched.list);
            assert!(killed(&at, &fetched, "install", at_first));
            installer.uninstall(false, false).unwrap();
            if !killed(&at, &fetched, "install", step) {
                break;
            }
            if installer.uninstall(false, false).is_err() {
                continue;
            }
            if let Err(stop) = installer.install(&fetched.sources()) {
                let why = format!("{stop:?}");
                assert!(!why.contains("put it back"), "{first} {step}: {why}");
                assert!(
                    why.contains("uninstall --remove-data"),
                    "{first} {step}: {why}"
                );
            }
            kills += 1;
        }
        assert!(kills > 100, "{first}: {kills}");
    }
}

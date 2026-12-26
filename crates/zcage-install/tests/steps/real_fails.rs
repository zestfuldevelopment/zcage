//! SEC-GOV-005, SEC-AUD-005: what a command answers when a call of the machine itself
//! fails in the middle of it.
//!
//! **The steps run on the made-up machine, and one call of one kind goes to
//! [`Real`],** with a made-up program that fails in the place of the system's. The calls
//! after it go to the made-up machine again, unless the failure is to stay.

use super::*;
#[path = "../made_up/script.rs"]
mod script;
use script::script;
use std::io::{BufRead, BufReader};
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_install::real::Real;

/// Where the process that removes finds its machine and its downloads.
const DEAF: &str = "ZCAGE_TEST_NOBODY_READS";

struct Mixed<'a> {
    machine: &'a Machine,
    real: Real,
    /// The call that goes to `real`, and whether it still does after the first time.
    call: &'static str,
    stays: bool,
    failed: Cell<bool>,
    /// Only root can start a program as another user.
    own: (u32, u32),
}

/// A program that fails, at every word or only at `systemctl`'s word `at`.
fn failing(folder: &Path, program: &str, at: Option<&str>) {
    let fails = "echo made up >&2; exit 1";
    let text = match at {
        None => fails.to_owned(),
        Some(word) => format!("case \"$4\" in {word}) {fails};; show) echo inactive;; esac"),
    };
    let path = folder.join(program);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    script(&path, &text, |command| {
        let _starting = STARTING.write().unwrap_or_else(|e| e.into_inner());
        command.spawn()
    });
}

impl<'a> Mixed<'a> {
    fn new(machine: &'a Machine, call: &'static str, word: Option<&str>) -> Mixed<'a> {
        let root = machine.state.join("real");
        fs::create_dir_all(root.join("etc")).unwrap();
        let range = format!("{}:500000:3072\n", ACCOUNTS[1]);
        for file in ["subuid", "subgid"] {
            fs::write(root.join("etc").join(file), &range).unwrap();
        }
        let tools = root.join("tools");
        for program in [
            "usr/sbin/groupadd",
            "usr/sbin/groupdel",
            "usr/sbin/useradd",
            "usr/sbin/userdel",
            "usr/sbin/usermod",
            "usr/bin/getent",
        ] {
            failing(&tools, program, None);
        }
        failing(&tools, "usr/bin/systemctl", word);
        failing(&root, "opt/zcage/zcage-audit-collector", None);
        // The accounts of this computer are only read.
        let real_root = match call {
            "getent" => PathBuf::from("/"),
            _ => root,
        };
        let facts = fs::metadata("/proc/self").unwrap();
        Mixed {
            machine,
            real: Real {
                root: real_root,
                tools,
                ..Real::new()
            },
            call,
            stays: false,
            failed: Cell::new(false),
            own: (facts.uid(), facts.gid()),
        }
    }

    /// Whether this call goes to `real`.
    fn is(&self, call: &str) -> bool {
        self.call == call && (self.stays || !self.failed.replace(true))
    }

    fn installer<'b>(&'b self, list: &'b List) -> Installer<'b, Mixed<'a>> {
        Installer {
            root: &self.machine.root,
            list,
            cpu: Cpu::HERE,
            system: self,
        }
    }

    /// Runs `command` with an installer on this.
    ///
    /// **It has [`STARTING`] to itself,** because a command here takes its lock and also
    /// starts programs. A child of this command has the lock of a command in another
    /// thread, and a child of another thread has this one's, each until its own program
    /// begins. A further command then finds that "another command is working".
    fn run<T>(&self, list: &List, command: impl FnOnce(&Installer<Mixed<'a>>) -> T) -> T {
        let _alone = STARTING.write().unwrap_or_else(|e| e.into_inner());
        command(&self.installer(list))
    }
}

impl System for Mixed<'_> {
    fn lacks(&self) -> Vec<String> {
        self.machine.lacks()
    }

    fn number(&self, kind: Id, name: &str) -> io::Result<Option<u32>> {
        match self.is("getent") {
            true => self.real.number(kind, name),
            false => self.machine.number(kind, name),
        }
    }

    fn free(&self, kind: Id) -> io::Result<u32> {
        self.machine.free(kind)
    }

    fn add(&self, kind: Id, name: &str, number: u32) -> io::Result<()> {
        match self.is("add") {
            true => self.real.add(kind, name, number),
            false => self.machine.add(kind, name, number),
        }
    }

    fn remove(&self, kind: Id, name: &str) -> io::Result<()> {
        match self.is("remove") {
            true => self.real.remove(kind, name),
            false => self.machine.remove(kind, name),
        }
    }

    fn begin_store(&self, ids: (u32, u32), lock: &File) -> io::Result<()> {
        match self.is("begin_store") {
            true => self.real.begin_store(self.own, lock),
            false => self.machine.begin_store(ids, lock),
        }
    }

    fn count(
        &self,
        store: &Path,
        evidence: &Path,
        ids: (u32, u32),
        lock: &File,
    ) -> io::Result<(u64, u64)> {
        match self.is("count") {
            true => self.real.count(store, evidence, self.own, lock),
            false => self.machine.count(store, evidence, ids, lock),
        }
    }

    fn reload(&self) -> io::Result<()> {
        match self.is("reload") {
            true => self.real.reload(),
            false => self.machine.reload(),
        }
    }

    fn start(&self, units: &[&str]) -> io::Result<()> {
        match self.is("start") {
            true => self.real.start(units),
            false => self.machine.start(units),
        }
    }

    fn close(&self) -> io::Result<bool> {
        match self.is("close") {
            true => self.real.close(),
            false => self.machine.close(),
        }
    }

    fn open(&self) -> io::Result<()> {
        match self.is("open") {
            true => self.real.open(),
            false => self.machine.open(),
        }
    }

    fn stop(&self, units: &[&str]) -> io::Result<()> {
        match self.is("stop") {
            true => self.real.stop(units),
            false => self.machine.stop(units),
        }
    }

    fn launches(&self) -> io::Result<Vec<String>> {
        match self.is("launches") {
            true => self.real.launches(),
            false => self.machine.launches(),
        }
    }

    fn survivors(&self, first: Option<u32>) -> io::Result<Vec<String>> {
        self.machine.survivors(first)
    }

    fn recover(&self) -> io::Result<Unsettled> {
        self.machine.recover()
    }

    fn ask<'a>(
        &'a self,
        words: &[&std::ffi::OsStr],
        ids: (u32, u32),
        lock: &File,
    ) -> io::Result<Box<dyn Asked + 'a>> {
        self.machine.ask(words, ids, lock)
    }

    fn tell(&self, what: &str) {
        if !self.is("tell") {
            return self.machine.tell(what);
        }
        self.real.tell(what);
        // What comes next is written only when the reader is gone.
        let gone = self.machine.state.join("closed");
        let end = Instant::now() + Duration::from_secs(20);
        while !gone.exists() {
            assert!(Instant::now() < end, "nobody closes it");
            sleep(Duration::from_millis(10));
        }
    }

    fn before(&self) {
        self.machine.before();
    }

    fn sync(&self, file: &File) -> io::Result<()> {
        self.machine.sync(file)
    }

    fn owner(&self, path: &Path, facts: &Metadata) -> (u32, u32) {
        self.machine.owner(path, facts)
    }

    fn give(&self, path: &Path, user: u32, group: u32) -> io::Result<()> {
        self.machine.give(path, user, group)
    }
}

/// The answer names the program and what it wrote.
fn names(why: &str, program: &str) {
    assert!(why.contains(program) && why.contains("made up"), "{why}");
}

/// **What the installation made is taken away again,** and the answer says why. Once the
/// links for the boot were there, something may have run, so the stores stay and are named.
#[test]
fn a_failed_call_of_an_installation_is_named_and_only_data_stays() {
    let fetched = fetched("real-install");
    for (call, word, program, linked) in [
        ("add", None, "/usr/sbin/groupadd", false),
        (
            "begin_store",
            None,
            "/opt/zcage/zcage-audit-collector",
            false,
        ),
        ("reload", Some("daemon-reload"), "/usr/bin/systemctl", true),
        ("start", Some("start"), "/usr/bin/systemctl", true),
    ] {
        let (machine, _) = Machine::new(&format!("real-{call}"));
        let before = machine.picture();
        let mixed = Mixed::new(&machine, call, word);
        let seen = mixed.run(&fetched.list, |on| on.install(&fetched.sources()));
        let Err(Stop::Failed(why, left)) = &seen else {
            panic!("{call}: {seen:?}");
        };
        names(why, program);
        assert_eq!(left.other, Vec::<String>::new(), "{call}");
        assert_eq!(!left.data.is_empty(), linked, "{call}: {left:?}");
        if linked {
            uncounted(machine.installer(&fetched.list).uninstall(true, false)).unwrap();
        }
        assert_eq!(machine.picture(), before, "{call}");
    }
    // One that stays also stops the cleaning up, and then `uninstall` goes on.
    let (machine, _) = Machine::new("real-stays");
    let before = machine.picture();
    let mut mixed = Mixed::new(&machine, "reload", Some("daemon-reload"));
    mixed.stays = true;
    let seen = mixed.run(&fetched.list, |on| on.install(&fetched.sources()));
    let Err(Stop::Stuck(why)) = &seen else {
        panic!("{seen:?}");
    };
    names(why, "/usr/bin/systemctl");
    uncounted(machine.installer(&fetched.list).uninstall(false, false)).unwrap();
    uncounted(machine.installer(&fetched.list).uninstall(true, false)).unwrap();
    assert_eq!(machine.picture(), before);
    // Before the first change.
    let (machine, _) = Machine::new("real-getent");
    let before = machine.picture();
    let mixed = Mixed::new(&machine, "getent", None);
    let seen = mixed.run(&fetched.list, |on| on.install(&fetched.sources()));
    let Err(Stop::Refused(why)) = &seen else {
        panic!("{seen:?}");
    };
    names(&why.join(", "), "/usr/bin/getent");
    assert_eq!(machine.picture(), before);
}

/// **It stops half-way, and the same command goes on.**
#[test]
fn a_failed_call_of_an_uninstall_is_named_and_the_same_command_goes_on() {
    let fetched = fetched("real-uninstall");
    for (call, word, program) in [
        ("remove", None, "/usr/sbin/"),
        ("reload", Some("daemon-reload"), "/usr/bin/systemctl"),
        ("stop", Some("stop"), "/usr/bin/systemctl"),
        ("close", Some("stop"), "/usr/bin/systemctl"),
        ("open", Some("start"), "/usr/bin/systemctl"),
    ] {
        let (machine, _) = Machine::new(&format!("real-un-{call}"));
        let before = machine.picture();
        machine
            .installer(&fetched.list)
            .install(&fetched.sources())
            .unwrap();
        if call == "open" {
            machine.set("late", "1000-9\n");
        }
        let mixed = Mixed::new(&machine, call, word);
        let seen = mixed.run(&fetched.list, |on| on.uninstall(true, false));
        let Err(Stop::Stuck(why)) = &seen else {
            panic!("{call}: {seen:?}");
        };
        names(why, program);
        if ["close", "open"].contains(&call) {
            assert!(
                why.contains("systemctl start zcage-sockets.service"),
                "{why}"
            );
            machine.set("late", "");
            machine.set("running", "");
        }
        uncounted(machine.installer(&fetched.list).uninstall(true, false)).unwrap();
        assert_eq!(machine.picture(), before, "{call}");
    }
    let (machine, _) = Machine::new("real-launches");
    machine
        .installer(&fetched.list)
        .install(&fetched.sources())
        .unwrap();
    let now = machine.picture();
    let mixed = Mixed::new(&machine, "launches", Some("list-units"));
    let seen = mixed.run(&fetched.list, |on| on.uninstall(true, false));
    let Err(Stop::Refused(why)) = &seen else {
        panic!("{seen:?}");
    };
    names(&why.join(", "), "/usr/bin/systemctl");
    assert_eq!(machine.picture(), now);
    // A store that can't be counted doesn't stop the removal, and is named.
    let mixed = Mixed::new(&machine, "count", None);
    let left = mixed
        .run(&fetched.list, |on| on.uninstall(true, false))
        .unwrap();
    let not = left.records.expect("a count").not_counted;
    assert!(!not.is_empty(), "{not:?}");
    for line in &not {
        names(line, "/opt/zcage/zcage-audit-collector");
    }
}

/// The uninstall in a process of its own, with [`Real::tell`] writing to its real stderr.
#[test]
fn removes_while_somebody_reads_the_first_line() {
    let Some(what) = std::env::var_os(DEAF) else {
        return;
    };
    let what = what.into_string().unwrap();
    let (at, fetched) = what.split_once('|').unwrap();
    let fetched = Fetched::open(fetched.into());
    let machine = Machine::open(Path::new(at), None);
    let mut mixed = Mixed::new(&machine, "tell", None);
    mixed.stays = true;
    mixed
        .run(&fetched.list, |on| on.uninstall(true, false))
        .unwrap();
}

/// SEC-GOV-005: **as with `uninstall --remove-data 2>&1 | head -1`.** The next line comes
/// after the units have stopped and before the first removal.
#[test]
fn a_removal_goes_to_its_end_when_nobody_reads_any_more() {
    let fetched = fetched("deaf");
    let (machine, at) = Machine::new("deaf");
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    let what = format!("{}|{}", at.display(), fetched.folder.display());
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["real_fails::removes_while_somebody_reads_the_first_line"])
        .args(["--exact", "--nocapture"])
        .env(DEAF, what)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let starting = STARTING.write().unwrap_or_else(|e| e.into_inner());
    let mut removing = command.spawn().unwrap();
    drop(starting);
    let mut reader = BufReader::new(removing.stderr.take().unwrap());
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    let told = "zcage-install: these stores will be removed";
    assert!(first.starts_with(told), "{first}");
    drop(reader);
    fs::write(machine.state.join("closed"), "").unwrap();
    assert!(removing.wait().unwrap().success());
    assert_eq!(machine.picture(), before);
}

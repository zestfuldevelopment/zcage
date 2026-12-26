//! SEC-AUD-005, SEC-RES-004: a new store takes the place of the one in use. At every step
//! there is one whole store with its own evidence, and no byte of the old one is lost.
//!
//! **The collector's program is made up,** and so are the helper and systemd. The store's
//! lock is a real one. What the program has to do is in `docs/design/zb-m1-new-store.md`.

use super::*;
use rustix::fs::{FlockOperation, flock};
use std::cell::RefMut;
use std::ffi::OsStr;
use std::time::Duration;

pub const PLACE_OF: [&str; 2] = ["/var/lib/zcage/store", "/var/lib/zcage/old"];
pub const FORMAT: &str = "/var/lib/zcage/store/audit/format";
pub const RECORDS: &str = "/var/lib/zcage/store/audit/store";
/// The segment that is kept ready.
const READY: &str = "/var/lib/zcage/store/audit/ready";
const USAGE: &str = "/var/lib/zcage/usage/usage";
const OF_COLLECTOR: &str = "zcage-audit.service";
const SPACE: &str = "300 0 129";

pub fn format(id: char) -> String {
    let id = String::from(id).repeat(32);
    format!("zcage audit store 1\nrecords 1\nstore {id}\n")
}

/// What the new store's first record says about the old one.
fn began(records: Option<&str>) -> String {
    let last = records.map_or("nothing".to_owned(), |text| hex(text.as_bytes()));
    format!("began after {last}\n")
}

/// The collector's program at work, as far as the installer sees it.
struct Program<'a> {
    machine: &'a Machine,
    line: io::Result<Vec<u8>>,
    more: Vec<u8>,
    code: i32,
    runs: bool,
}

impl Asked for Program<'_> {
    fn line(&mut self, most: usize, within: Duration) -> io::Result<Vec<u8>> {
        assert!(most < 1000 && within <= Duration::from_secs(600));
        std::mem::replace(&mut self.line, Ok(Vec::new()))
    }

    fn runs(&mut self) -> io::Result<bool> {
        Ok(self.runs)
    }

    fn end(self: Box<Self>, _: Duration) -> io::Result<(Vec<u8>, i32)> {
        match self.code {
            // A signal.
            -1 => Err(io::Error::other("it was ended")),
            code => Ok((self.more.clone(), code)),
        }
    }
}

impl Drop for Program<'_> {
    fn drop(&mut self) {
        self.machine.holds.borrow_mut().take();
        self.machine.works.set(false);
    }
}

impl Machine {
    /// The lock of whoever uses the store in this folder. `None` if somebody has it.
    fn lock_of(&self, folder: &Path) -> Option<File> {
        // Without this file there is nothing that anybody could use.
        let file = File::open(folder.join("format")).or_else(|_| File::open(folder));
        let file = file.unwrap_or_else(|_| File::open(&self.state).unwrap());
        flock(&file, FlockOperation::NonBlockingLockExclusive).ok()?;
        Some(file)
    }

    fn append(&self, path: &Path, text: &str) -> io::Result<()> {
        File::options()
            .append(true)
            .open(path)?
            .write_all(text.as_bytes())
    }

    fn runs(&self, unit: &str) -> bool {
        self.read("active").lines().any(|line| line == unit)
    }

    /// Whether anybody can ask for a launch.
    fn takes_launches(&self) -> bool {
        self.runs(SOCKETS) || !self.member_sockets().is_empty()
    }

    fn member_sockets(&self) -> Vec<String> {
        let active = self.read("active");
        let sockets = active.lines().filter(|unit| is_member_socket(unit));
        sockets.map(str::to_owned).collect()
    }

    /// The collector begins with the store in place, unless somebody has it.
    pub fn made_up_start(&self, units: &[&str]) -> io::Result<()> {
        // Whatever was asked has ended, or it could still write somewhere.
        assert!(!self.works.get() && self.holds.borrow().is_none());
        let fails = self.read("fails");
        let now = self.read("asked").ends_with(&self.read("fails after"));
        if let Some(unit) = fails.strip_prefix("unit ")
            && now
            && units.contains(&unit)
        {
            // What the service would have made isn't there either.
            let gone = |u: &str| u == unit || (unit == SOCKETS && is_member_socket(u));
            let active = self.read("active");
            let others: Vec<&str> = active.lines().filter(|u| !gone(u)).collect();
            self.set("active", &others.join("\n"));
            return Err(io::Error::other(format!("{unit} did not start")));
        }
        let mut hand = self.hand.borrow_mut();
        if units.contains(&OF_COLLECTOR) && hand.is_none() && self.at(FORMAT).exists() {
            let lock = self.lock_of(&self.at("/var/lib/zcage/store/audit"));
            assert!(lock.is_some(), "somebody else has the store");
        }
        // From now on it is the unit's.
        hand.take();
        Ok(())
    }

    pub fn made_up_stop(&self, units: &[&str]) -> io::Result<()> {
        if units.contains(&OF_COLLECTOR) {
            self.hand.borrow_mut().take();
        }
        self.fails("stop")?;
        // Each launch gets its outcome, and for that the collector has to run.
        if units == ["zcage-helper@.service"] {
            self.launches_end()?;
            if self.read("fails") == "end" {
                self.set("running", "1000-9");
            }
        }
        Ok(())
    }

    fn launches_end(&self) -> io::Result<()> {
        assert!(self.runs(OF_COLLECTOR) && !self.takes_launches());
        for name in self.read("running").lines() {
            self.append(&self.at(RECORDS), &format!("end of {name}\n"))?;
        }
        self.set("running", "");
        Ok(())
    }

    pub fn made_up_pause(&self) {
        self.pauses.set(self.pauses.get() + 1);
        if self.read("ends after") == self.pauses.get().to_string() {
            self.launches_end().unwrap();
        }
    }

    pub fn made_up_recover(&self) -> io::Result<Unsettled> {
        let dead = self.read("fails") == format!("unit {OF_COLLECTOR}");
        assert!((dead || self.runs(OF_COLLECTOR)) && !self.takes_launches());
        assert_eq!(self.read("running"), "");
        self.fails("recover")?;
        let text = self.read("unsettled");
        let of = |what: &str| {
            let lines = text.lines().filter_map(|line| line.strip_prefix(what));
            lines.map(|line| line.trim().to_owned()).collect()
        };
        Ok(Unsettled {
            open: of("open"),
            ends: of("ends"),
            damaged: of("damaged"),
        })
    }

    /// Called at each step. **The store in use is another one only while the old one is
    /// locked,** and it always has its records and its evidence.
    pub fn the_store_was_locked(&self) {
        if let Some(step) = self.by_hand
            && step == self.step.get()
        {
            self.by_hand_now();
        }
        let now = fs::read_to_string(self.at(FORMAT)).ok();
        let mut before: RefMut<Option<String>> = self.in_use.borrow_mut();
        if let (Some(before), Some(now)) = (&*before, &now)
            && before != now
            && *now == format('b')
            && self.at(BEGUN).exists()
        {
            assert!(self.holds.borrow().is_some(), "swapped without the lock");
            assert!(self.at(RECORDS).exists());
            // The names of its two folders are on the disk too.
            let store = fs::metadata(self.at(PLACE_OF[0])).unwrap();
            assert!(self.synced.borrow().contains_key(&key(&store)));
            assert!(self.at("/var/lib/zcage/store/evidence").is_dir());
        }
        *before = now;
        // The two folders of the trial, while nothing has been stopped yet.
        let mut place = fs::read_dir(self.at(PLACE)).into_iter().flatten().flatten();
        if self.runs(SOCKETS) && place.any(|half| half.path().join("2").is_dir()) {
            self.set("tried", "yes");
        }
    }

    /// Somebody starts the collector's unit. It works with the store in place, if it can.
    fn by_hand_now(&self) {
        if self.runs(OF_COLLECTOR) || !self.at(FORMAT).exists() {
            return;
        }
        let Some(lock) = self.lock_of(&self.at("/var/lib/zcage/store/audit")) else {
            self.set("by hand", "found it in use");
            return;
        };
        self.append(&self.at(RECORDS), "by hand\n").unwrap();
        self.set("by hand", "worked");
        *self.hand.borrow_mut() = Some(lock);
    }

    pub fn made_up_ask<'a>(
        &'a self,
        words: &[&OsStr],
        ids: (u32, u32),
        lock: &File,
    ) -> io::Result<Box<dyn Asked + 'a>> {
        let collector = [Id::User, Id::Group].map(|k| self.number(k, ACCOUNTS[0]).unwrap());
        assert_eq!([Some(ids.0), Some(ids.1)], collector);
        let place = fs::metadata(self.at(PLACE)).unwrap();
        assert_eq!(lock.metadata()?.ino(), place.ino());
        assert!(!self.works.replace(true));
        let words: Vec<&str> = words.iter().map(|word| word.to_str().unwrap()).collect();
        self.set("asked", &format!("{}{}\n", self.read("asked"), words[0]));
        self.fails(&format!("ask {}", words[0]))
            .inspect_err(|_| self.works.set(false))?;
        // The end of an answer that is made up as a whole.
        let made_up = self.read(&format!("says {}", words[0]));
        let said = match words[0] {
            "space" => self.space(&words[1..]),
            "next" => self.next(&words[1..], ids),
            "close" => self.close(&words[1..]),
            "about" => self.about(&words[1..]),
            word => panic!("{word}"),
        };
        let (said, code) = said.inspect_err(|_| {
            self.holds.take();
            self.works.set(false);
        })?;
        let mut program = Program {
            machine: self,
            line: Ok(said.into_bytes()),
            more: Vec::new(),
            code,
            runs: self.read("fails") != "next ends early",
        };
        if !made_up.is_empty() {
            match made_up.as_str() {
                "nothing in time" => program.line = Err(io::Error::other("it took too long")),
                "a signal" => (program.line, program.code) = (Ok(Vec::new()), -1),
                "more" => program.more = vec![b'x'],
                "bytes" => program.line = Ok(vec![0xff, b'\n']),
                other => program.line = Ok(other.as_bytes().to_vec()),
            }
        }
        Ok(Box::new(program))
    }

    /// One answer for each time it is asked, and the last one from then on.
    fn space(&self, words: &[&str]) -> io::Result<(String, i32)> {
        let [records, place] = words else {
            panic!("{words:?}");
        };
        assert_eq!(Path::new(records), self.at("/var/lib/zcage/store/audit"));
        assert_eq!(Path::new(place), self.at(PLACE));
        let text = self.read("space");
        let mut answers: Vec<&str> = text.lines().collect();
        let answer = answers.first().copied().unwrap_or(SPACE).to_owned();
        if answers.len() > 1 {
            answers.remove(0);
            self.set("space", &answers.join("\n"));
        }
        match answer.parse::<i32>() {
            Ok(code) => Ok((String::new(), code)),
            Err(_) => Ok((format!("{answer}\n"), 0)),
        }
    }

    fn next(&self, words: &[&str], ids: (u32, u32)) -> io::Result<(String, i32)> {
        let [old, records, evidence, usage, how @ ..] = words else {
            panic!("{words:?}");
        };
        let how: Vec<&str> = how.to_vec();
        assert!(["", "give-back", "broken", "give-back broken"].contains(&&*how.join(" ")));
        let (old, records) = (Path::new(old), Path::new(records));
        assert_eq!(old, self.at("/var/lib/zcage/store/audit"));
        assert_eq!(Path::new(usage), self.at("/var/lib/zcage/usage"));
        assert!(!self.runs(OF_COLLECTOR) && !self.takes_launches());
        // What was synced of the folder above says nothing about these two.
        let above = fs::metadata(records.parent().unwrap())?;
        self.synced.borrow_mut().remove(&key(&above));
        // Both are empty and the collector's own.
        for folder in [records, Path::new(evidence)] {
            assert_eq!(fs::read_dir(folder)?.count(), 0);
            let facts = fs::symlink_metadata(folder)?;
            assert_eq!(self.owner(folder, &facts), ids);
            assert_eq!(facts.mode() & 0o7777, 0o700);
        }
        self.before();
        let Some(lock) = self.lock_of(old) else {
            return Ok((String::new(), 1));
        };
        *self.holds.borrow_mut() = Some(lock);
        let format = fs::read_to_string(old.join("format")).unwrap_or_default();
        let text = fs::read_to_string(old.join("store")).ok();
        let text = text.filter(|text| format.contains("\nstore ") && !text.contains("damaged"));
        // The kernel lets the collector read only its own.
        let owner = fs::symlink_metadata(old).map(|facts| self.owner(old, &facts));
        let text = text.filter(|_| owner.is_ok_and(|owner| owner == ids));
        if text.is_none() && !how.contains(&"broken") {
            return Ok((String::new(), 3));
        }
        if how.contains(&"give-back") {
            self.before();
            let _ = fs::remove_file(old.join("ready"));
            self.set("gave back", "yes");
        }
        if self.read("fails") == "no space for next" {
            return Ok((String::new(), 4));
        }
        for (name, content) in [
            ("store", began(text.as_deref())),
            ("ready", String::new()),
            ("format", self::format('b')),
        ] {
            self.before();
            fs::write(records.join(name), content)?;
            if self.sync(&File::open(records.join(name))?).is_err() {
                return Ok((String::new(), 1));
            }
        }
        if self.read("fails") == "next at its end" {
            return Ok((String::new(), 1));
        }
        // **Its last change.**
        let empty = text.is_none() || self.has("behind");
        if empty {
            self.before();
            fs::write(Path::new(usage).join("usage"), "empty")?;
        }
        self.before();
        let id = "b".repeat(32);
        let read = if text.is_some() { "read" } else { "unread" };
        let kept = if empty { "empty" } else { "kept" };
        Ok((format!("{id} {read} {kept}\n"), 0))
    }

    /// It asks for no lock, because the collector may work with the store.
    fn about(&self, words: &[&str]) -> io::Result<(String, i32)> {
        let [records, evidence] = words else {
            panic!("{words:?}");
        };
        let (records, evidence) = (Path::new(records), Path::new(evidence));
        assert_eq!(records.parent(), evidence.parent());
        let text = fs::read_to_string(records.join("store")).unwrap_or_default();
        if !records.join("format").exists() || text.contains("damaged") {
            return Ok((String::new(), 3));
        }
        let (many, left) = (text.lines().count(), fs::read_dir(evidence)?.count());
        Ok((format!("{many} 2026-12-01 2026-12-24 {left}\n"), 0))
    }

    fn close(&self, words: &[&str]) -> io::Result<(String, i32)> {
        let [old] = words else { panic!("{words:?}") };
        let old = Path::new(old);
        assert!(old.starts_with(self.at("/var/lib/zcage/old")));
        self.before();
        if self.has("old in use") {
            return Ok((String::new(), 1));
        }
        let _lock = self.lock_of(old).expect("nobody uses the old store");
        if !old.join("format").exists() || !old.join("store").exists() {
            return Ok((String::new(), 3));
        }
        self.append(&old.join("store"), "began again\n")?;
        self.before();
        self.append(&old.join("store"), "end new_store\n")?;
        self.before();
        let _ = fs::remove_file(old.join("ready"));
        Ok((String::new(), 0))
    }
}

impl Commands<'_> {
    /// **The rule for every case here.** After a refusal nothing has changed. If it failed,
    /// the old store is in use, all units run, and nothing half-made is there. If it is
    /// stuck, `begun` is there and the answer names the next command.
    pub fn new_store(&self, end: bool, broken: bool) -> Result<NewStore, Stop> {
        let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        let machine = self.0.system;
        if machine.at(BEGUN).is_file() {
            machine.is_synced(&File::open(machine.at(BEGUN)).unwrap());
        }
        let (mut before, marks) = (machine.picture(), machine.marks());
        let made = self.made();
        let finishes = made.iter().any(|record| record.new.is_some());
        machine.in_use.take();
        let old = fs::read_to_string(machine.at(FORMAT)).ok();
        let seen = self.0.new_store(end, broken);
        assert!(!machine.works.get() && machine.holds.borrow().is_none());
        // Nothing changes the machine from here on, so one picture serves every check.
        let after = machine.picture();
        match &seen {
            Err(Stop::Refused(why)) => {
                assert_eq!(after, before, "refused: {why:?}");
                assert_eq!(machine.marks(), marks, "refused: {why:?}");
            }
            Err(Stop::Failed(why, left)) => {
                assert_eq!(*left, Left::default(), "{why}");
                assert!(why.contains("The old store is still in use"), "{why}");
                assert_eq!(fs::read_to_string(machine.at(FORMAT)).ok(), old, "{why}");
                nothing_half_made(machine);
                all_run(machine);
            }
            Err(Stop::Stuck(why)) => {
                let over = machine.bad.is_some() || machine.swap.is_some();
                assert!(over || machine.at(BEGUN).exists(), "stuck: {why}");
                assert!(why.contains("run new-store again") || over, "{why}");
            }
            Ok(done) => {
                assert!(done.old.starts_with("/var/lib/zcage/old/"), "{done:?}");
                assert!(machine.at(&done.old).is_dir(), "{done:?}");
                nothing_half_made(machine);
                all_run(machine);
                // The whole store has moved, whatever was in it and whoever owns it. Only
                // the collector's program writes to the first of these and removes the other.
                for (path, was) in before.iter().filter(|_| !finishes) {
                    let Some(rest) = path.strip_prefix(PLACE_OF[0]) else {
                        continue;
                    };
                    if !["/audit/store", "/audit/ready"].contains(&rest) {
                        let now = after.get(&format!("{}{rest}", done.old));
                        assert_eq!(now, Some(was), "{path}");
                    }
                }
                before.retain(|path, _| !path.starts_with(PLACE_OF[0]));
            }
        }
        others_are_the_same(machine, &before, &after, &made);
        seen
    }
}

pub fn all_run(machine: &Machine) {
    let mut members: Vec<String> = machine.read("members").lines().map(member_socket).collect();
    members.sort();
    assert_eq!(machine.member_sockets(), members);
    for line in ENTRIES {
        if line.1 == (Kind::Unit { standing: true }) {
            let unit = line.0.rsplit('/').next().unwrap();
            assert!(machine.runs(unit), "{unit} doesn't run");
        }
        assert!(line.1 != Kind::Socket || machine.at(line.0).exists());
    }
}

pub fn nothing_half_made(machine: &Machine) {
    assert!(!machine.at(BEGUN).exists());
    let there = machine.picture().into_keys();
    let half: Vec<String> = there
        .filter(|path| path.contains("/.zcage-") || path.ends_with("/.begun"))
        .collect();
    assert_eq!(half, Vec::<String>::new());
}

/// An installation that was used, with a whole store.
pub fn used(name: &str, fetched: &Fetched) -> (Machine, PathBuf) {
    let (machine, at) = Machine::new(name);
    machine
        .installer(&fetched.list)
        .install(&fetched.sources())
        .unwrap();
    use_it(&machine);
    fs::write(machine.at(FORMAT), format('a')).unwrap();
    // The test put another store's ID there, and no command of the installer.
    machine.in_use.take();
    fs::write(machine.at(RECORDS), "many records\n").unwrap();
    fs::write(machine.at(READY), "").unwrap();
    (machine, at)
}

fn stores(machine: &Machine) -> Vec<String> {
    let names = fs::read_dir(machine.at("/var/lib/zcage/old")).unwrap();
    let names = names.map(|name| name.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<String> = names
        .map(|name| format!("/var/lib/zcage/old/{name}"))
        .filter(|path| path != EARLIER)
        .collect();
    names.sort();
    names
}

/// What the store in this folder says, up to the end that `close` gave it.
fn records(machine: &Machine, folder: &str) -> Option<String> {
    let text = fs::read_to_string(machine.at(&format!("{folder}/audit/store"))).ok()?;
    Some(text.split("began again\n").next().unwrap().to_owned())
}

/// **At any moment there is one whole store in use, and every byte of the old one.**
/// Returns whether the new one is in use.
fn is_whole(machine: &Machine, about: &str) -> bool {
    let id = fs::read_to_string(machine.at(FORMAT)).unwrap();
    let new = id == format('b');
    assert!(new || id == format('a'), "{about}: {id}");
    let others = stores(machine);
    let evidence = |store: &str| fs::read(machine.at(&format!("{store}/evidence/1"))).ok();
    let old = match new {
        false => {
            // The other is the new one, and empty.
            for other in &others {
                assert_eq!(evidence(other), None, "{about}");
            }
            PLACE_OF[0].to_owned()
        }
        true => {
            assert_eq!(others.len(), 1, "{about}: {others:?}");
            let left = fs::read_dir(machine.at("/var/lib/zcage/store/evidence")).unwrap();
            assert_eq!(left.count(), 0, "{about}");
            others[0].clone()
        }
    };
    assert_eq!(evidence(&old).as_deref(), Some(&b"evidence"[..]), "{about}");
    let text = records(machine, &old).unwrap();
    assert!(text.starts_with("many records\n"), "{about}: {text}");
    if new {
        let first = records(machine, PLACE_OF[0]).unwrap();
        // Nobody wrote to the old one after its last record was read.
        assert!(first.starts_with(&began(Some(&text))), "{about}: {first}");
    }
    for (path, text) in [
        (format!("{EARLIER}/audit/store"), "old records"),
        (format!("{EARLIER}/evidence/1"), "old evidence"),
        ("/var/lib/zcage/keys/1".to_owned(), "a key"),
        (USAGE.to_owned(), "usage"),
        ("/var/lib/zcage/launches/1000-1".to_owned(), "a launch"),
    ] {
        let there = fs::read_to_string(machine.at(&path)).unwrap();
        assert_eq!(there, text, "{about}: {path}");
    }
    new
}

/// The new store is in use, and the old one has its end.
fn is_done(machine: &Machine, about: &str) {
    assert!(is_whole(machine, about), "{about}");
    nothing_half_made(machine);
    all_run(machine);
    let old = stores(machine).remove(0);
    let text = fs::read_to_string(machine.at(&format!("{old}/audit/store"))).unwrap();
    assert!(
        text.ends_with("began again\nend new_store\n"),
        "{about}: {text}"
    );
    // It has given its space back.
    assert!(
        !machine.at(&format!("{old}/audit/ready")).exists(),
        "{about}"
    );
}

pub fn why(seen: Result<NewStore, Stop>) -> String {
    match seen {
        Err(Stop::Refused(why)) => format!("refused: {}", why.join(". ")),
        Err(Stop::Failed(why, _)) => format!("failed: {why}"),
        Err(Stop::Stuck(why)) => format!("stuck: {why}"),
        Ok(done) => format!("done: {}", done.notes.join(". ")),
    }
}

#[test]
fn a_new_store_takes_the_place_of_the_one_in_use() {
    let fetched = fetched("new");
    let (machine, _) = Machine::new("new");
    let clean = machine.picture();
    let (machine, _) = used("new", &fetched);
    let installer = machine.installer(&fetched.list);
    let installed = fs::read(machine.at(INSTALLED)).unwrap();
    let before = machine.picture();
    let done = installer.new_store(false, false).unwrap();
    assert_eq!(done.notes, Vec::<String>::new());
    assert_eq!(stores(&machine), std::slice::from_ref(&done.old));
    is_done(&machine, "new");
    assert_eq!(machine.read("asked"), "space\nspace\nnext\nclose\n");
    assert_eq!(machine.read("tried"), "yes");
    assert_eq!(fs::read(machine.at(INSTALLED)).unwrap(), installed);
    assert_eq!(installer.check().unwrap(), Vec::<String>::new());
    // Nothing else is different, with owners and modes.
    let mut after = machine.picture();
    for (path, was) in &before {
        let now = after.remove(path);
        if !path.starts_with(PLACE_OF[0]) {
            assert_eq!(now.as_ref(), Some(was), "{path}");
        } else if !path.contains("/audit/") && !path.contains("/evidence/") {
            assert_eq!(now.as_ref(), Some(was), "{path}");
            let old = path.replacen(PLACE_OF[0], &done.old, 1);
            assert_eq!(after.remove(&old).as_ref(), Some(was), "{old}");
        }
    }
    assert!(
        after.keys().all(|path| path.starts_with(&done.old)),
        "{after:?}"
    );
    // The next one works the same way, and all of them stay until the data goes.
    fs::write(machine.at(FORMAT), format('c')).unwrap();
    installer.new_store(false, false).unwrap();
    assert_eq!(stores(&machine).len(), 2);
    let left = installer.uninstall(false, false).unwrap();
    assert!(left.data.contains(&PLACE_OF[1].to_owned()), "{left:?}");
    assert_eq!(stores(&machine).len(), 2);
    assert!(why(installer.new_store(false, false)).contains("not installed"));
    installer.uninstall(true, false).unwrap();
    assert_eq!(machine.picture(), clean);
    assert!(why(installer.new_store(false, false)).contains("not installed"));
}

/// Nobody begins a launch while the store is changed: every member's socket stops, also that
/// of somebody who has been removed from the group. Afterwards the service makes them from
/// the group's list as it is then. The unit of the service may have failed, and then
/// somebody has started a socket by hand.
#[test]
fn every_members_socket_stops_and_is_made_anew() {
    let fetched = fetched("new-members");
    for service_runs in [true, false] {
        let (machine, _) = used("new-members", &fetched);
        let mut active: BTreeSet<String> =
            machine.read("active").lines().map(str::to_owned).collect();
        active.extend(["1000", "1001"].map(member_socket));
        if !service_runs {
            active.remove(SOCKETS);
        }
        machine.set("active", &active.into_iter().collect::<Vec<_>>().join("\n"));
        // 1001 has left the group, and nobody has reloaded the service.
        machine.set("members", "1000");
        // The fake asserts on the way that nobody can ask for a launch.
        machine
            .installer(&fetched.list)
            .new_store(false, false)
            .unwrap();
        assert_eq!(
            machine.member_sockets(),
            [member_socket("1000")],
            "{service_runs}"
        );
        assert!(machine.runs(SOCKETS), "{service_runs}");
    }
}

/// How somebody goes on after a kill.
const AFTER: [&str; 4] = ["new-store", "restart", "uninstall", "remove"];

#[test]
fn a_new_store_can_be_killed_at_any_step() {
    let fetched = fetched("new-kill");
    let clean = Machine::new("new-kill").0.picture();
    std::thread::scope(|s| {
        for after in AFTER {
            let (fetched, clean) = (&fetched, &clean);
            spawn(s, move || {
                let swapped = AtomicUsize::new(0);
                let steps = each_step(|step| {
                    let name = format!("new-kill-{after}-{step}");
                    let (machine, at) = used(&name, fetched);
                    if !killed(&at, fetched, "new-store", step) {
                        is_done(&machine, &name);
                        fs::remove_dir_all(at).unwrap();
                        return false;
                    }
                    let new = is_whole(&machine, &name);
                    swapped.fetch_add(usize::from(new), Ordering::Relaxed);
                    goes_on(&machine, fetched, after, new, clean, &name);
                    fs::remove_dir_all(at).unwrap();
                    true
                });
                let swapped = swapped.into_inner();
                assert!(swapped > 10 && steps - swapped > 30, "{swapped} of {steps}");
            });
        }
    });
}

fn goes_on(
    machine: &Machine,
    fetched: &Fetched,
    after: &str,
    new: bool,
    clean: &BTreeMap<String, String>,
    about: &str,
) {
    let installer = machine.installer(&fetched.list);
    let begun = machine.at(BEGUN).exists();
    if begun {
        let Err(Stop::Refused(why)) = installer.install(&fetched.sources()) else {
            panic!("{about}: it installed");
        };
        assert!(why.concat().contains("Run new-store again"), "{why:?}");
        assert_eq!(installer.check().unwrap(), ["a command did not finish"]);
    }
    if after == "restart" && begun {
        // It starts the units with the store that is in place.
        let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        machine.is_synced(&File::open(machine.at(BEGUN)).unwrap());
        let units = ENTRIES
            .iter()
            .filter(|l| l.1 == Kind::Unit { standing: true });
        let units: Vec<&str> = units.map(|l| l.0.rsplit('/').next().unwrap()).collect();
        machine.start(&units).unwrap();
        machine
            .append(&machine.at(RECORDS), "after a restart\n")
            .unwrap();
    }
    match after {
        "new-store" | "restart" => {
            // Before its first change and after its last one it is a further command.
            if !begun && new {
                return;
            }
            machine.set("asked", "");
            assert_eq!(
                installer.new_store(false, false).unwrap().notes,
                [""; 0],
                "{about}"
            );
            is_done(machine, about);
            // After the swap it only finishes.
            let asked = machine.read("asked");
            assert_eq!(asked == "close\n", new, "{about}: {asked}");
        }
        _ => {
            let left = installer.uninstall(false, false).unwrap();
            assert_eq!(left.other, Vec::<String>::new(), "{about}");
            no_unit_runs(machine);
            assert_eq!(is_whole(machine, about), new, "{about}");
            assert_eq!(stores(machine).len(), usize::from(new), "{about}");
            nothing_half_made(machine);
            if after == "remove" {
                assert_eq!(
                    uncounted(installer.uninstall(true, false)),
                    Ok(Left::default())
                );
                assert_eq!(machine.picture(), *clean, "{about}");
            } else {
                // The kept data is good for the next installation.
                installer.install(&fetched.sources()).unwrap();
                assert_eq!(is_whole(machine, about), new, "{about}");
            }
        }
    }
}

/// The command that goes on is killed as well, and so is an uninstall.
#[test]
fn what_goes_on_after_a_kill_can_be_killed_too() {
    let fetched = fetched("new-twice");
    let clean = Machine::new("new-twice").0.picture();
    // Right after a new store got its place in `old`, and right after the swap.
    let (machine, _) = used("new-twice", &fetched);
    let steps = std::sync::Mutex::new(BTreeMap::new());
    drop(machine);
    each_step(|step| {
        let (machine, at) = used(&format!("new-twice-{step}"), &fetched);
        let there = killed(&at, &fetched, "new-store", step);
        let state = (stores(&machine).len(), is_whole(&machine, "look"));
        if there && machine.at(BEGUN).exists() {
            let mut steps = steps.lock().unwrap();
            let first = steps.entry(state).or_insert(step);
            *first = step.min(*first);
        }
        fs::remove_dir_all(at).unwrap();
        there
    });
    let steps = steps.into_inner().unwrap();
    assert_eq!(steps.len(), 3, "{steps:?}");
    std::thread::scope(|s| {
        for (state, first) in steps {
            for command in ["new-store", "uninstall"] {
                let (fetched, clean) = (&fetched, &clean);
                spawn(s, move || {
                    each_step(|step| {
                        let name = format!("new-twice-{first}-{command}-{step}");
                        let (machine, at) = used(&name, fetched);
                        assert!(killed(&at, fetched, "new-store", first));
                        let there = killed(&at, fetched, command, step);
                        let new = is_whole(&machine, &name);
                        assert!(new || !state.1, "{name}");
                        let installer = machine.installer(&fetched.list);
                        if command == "new-store" && machine.at(BEGUN).exists() {
                            installer.new_store(false, false).unwrap();
                            is_done(&machine, &name);
                        }
                        installer.uninstall(false, false).unwrap();
                        assert!(is_whole(&machine, &name) || !new, "{name}");
                        installer.uninstall(true, false).unwrap();
                        assert_eq!(machine.picture(), *clean, "{name}");
                        fs::remove_dir_all(at).unwrap();
                        there
                    });
                });
            }
        }
    });
}

#[test]
fn after_a_failed_sync_there_is_one_whole_store() {
    let fetched = fetched("new-bad");
    let ends = std::sync::Mutex::new(BTreeSet::new());
    let syncs = each_step(|bad| {
        let name = format!("new-bad-{bad}");
        let (made, at) = used(&name, &fetched);
        let machine = Machine {
            bad: Some(bad),
            ..Machine::open(&at, None)
        };
        let seen = machine.installer(&fetched.list).new_store(false, false);
        let there = machine.syncs.get() > bad;
        let new = is_whole(&machine, &name);
        let how = why(seen);
        ends.lock()
            .unwrap()
            .insert(how.split(':').next().unwrap().to_owned());
        // It never says that the old one is in use when it isn't.
        assert_eq!(
            how.contains("the new store is in use") || how.starts_with("done"),
            new
        );
        let installer = made.installer(&fetched.list);
        if made.at(BEGUN).exists() {
            assert!(how.starts_with("stuck"), "{name}: {how}");
            installer.new_store(false, false).unwrap();
            is_done(&made, &name);
        } else if new {
            is_done(&made, &name);
            // Another command would begin a further store, so it says that all is done.
            assert!(how.starts_with("done"), "{name}: {how}");
            assert_eq!(how.contains("a bad disk"), there, "{name}: {how}");
        }
        installer.uninstall(true, false).unwrap();
        fs::remove_dir_all(at).unwrap();
        there
    });
    assert!(syncs > 15, "{syncs}");
    let ends = ends.into_inner().unwrap();
    assert_eq!(ends, ["done", "failed", "stuck"].map(str::to_owned).into());
}

/// The machine after a kill, and the folder in `old` that this command would use. With
/// `swapped` the new store is in use.
pub fn stopped(name: &str, fetched: &Fetched, swapped: bool) -> (Machine, PathBuf, String) {
    for step in 5.. {
        let (machine, at) = used(name, fetched);
        assert!(killed(&at, fetched, "new-store", step));
        if swapped && !is_whole(&machine, name) {
            continue;
        }
        let begun = Record::parse(&fs::read(machine.at(BEGUN)).unwrap()).unwrap();
        assert_eq!(begun.new.is_some(), swapped);
        return (machine, at, format!("{}/{}", PLACE_OF[1], begun.random));
    }
    unreachable!()
}

/// The kill can come between the swap and its sync. Once `begun` is gone, nobody would
/// notice that a power cut brought the old store back.
#[test]
fn the_swap_is_synced_before_its_record_goes() {
    let fetched = fetched("new-sync");
    for command in ["new-store", "uninstall"] {
        for bad in [0, 1] {
            let (made, at, _) = stopped("new-sync", &fetched, true);
            let machine = Machine {
                bad: Some(bad),
                ..Machine::open(&at, None)
            };
            let installer = machine.installer(&fetched.list);
            let stuck = match command {
                "new-store" => matches!(installer.new_store(false, false), Err(Stop::Stuck(_))),
                _ => matches!(installer.uninstall(false, false), Err(Stop::Stuck(_))),
            };
            assert!(stuck && made.at(BEGUN).exists(), "{command} {bad}");
            made.installer(&fetched.list)
                .new_store(false, false)
                .unwrap();
            is_done(&made, command);
        }
    }
}

/// Only what has the new store's ID is removed from `old`.
#[test]
fn a_folder_with_the_name_of_ours_stays() {
    let fetched = fetched("new-stranger");
    for command in ["new-store", "uninstall"] {
        for id in [None, Some('a'), Some('b'), Some('c')] {
            let about = format!("{command} {id:?}");
            let (machine, _, path) = stopped("new-stranger", &fetched, false);
            fs::create_dir_all(machine.at(&format!("{path}/audit"))).unwrap();
            fs::create_dir_all(machine.at(&format!("{path}/evidence"))).unwrap();
            if let Some(id) = id {
                fs::write(machine.at(&format!("{path}/audit/format")), format(id)).unwrap();
            }
            let there = machine.picture();
            let there: Vec<_> = there
                .iter()
                .filter(|(at, _)| at.starts_with(&path))
                .collect();
            let installer = machine.installer(&fetched.list);
            let stuck = match command {
                "new-store" => why(installer.new_store(false, false)),
                _ => format!("{:?}", installer.uninstall(true, false)),
            };
            assert!(
                stuck.contains("is something else. Move it away"),
                "{about}: {stuck}"
            );
            assert!(machine.at(BEGUN).exists(), "{about}");
            let now = machine.picture();
            assert!(
                there.iter().all(|(at, is)| now.get(*at) == Some(is)),
                "{about}"
            );
            fs::rename(machine.at(&path), machine.state.join("moved")).unwrap();
            installer.new_store(false, false).unwrap();
            is_done(&machine, &about);
        }
    }
}

/// The ID is all that tells the two apart. If the store in use has lost it after the swap,
/// or has another one, the folder in `old` is the store with everything in it.
#[test]
fn a_store_in_use_that_is_not_recognised_keeps_the_old_one() {
    let fetched = fetched("new-unknown");
    let short = "zcage audit store 1\nrecords 1\nsto";
    let third = format('c');
    let lost = "the store in use, /var/lib/zcage/store, has no ID that can be read";
    for (now, which) in [
        (None, lost),
        (Some(short), lost),
        (Some(&*third), "neither"),
    ] {
        for command in ["new-store", "new-store broken", "uninstall"] {
            let about = format!("{command} {now:?}");
            let (machine, _, path) = stopped("new-unknown", &fetched, true);
            let installer = machine.installer(&fetched.list);
            // What `stores` says of the folder in `old`.
            let listed = || {
                let mut stores = installer.stores().unwrap().into_iter();
                let name = path.rsplit('/').next();
                stores.find(|store| store.name.as_deref() == name).unwrap()
            };
            assert!(!listed().may_have_all, "{about}");
            match now {
                Some(now) => fs::write(machine.at(FORMAT), now).unwrap(),
                None => fs::remove_file(machine.at(FORMAT)).unwrap(),
            }
            let of_old = || {
                let all = machine.picture().into_iter();
                all.filter(|(at, _)| at.starts_with(&path))
                    .collect::<Vec<_>>()
            };
            let there = of_old();
            let seen = match command {
                "uninstall" => format!("{:?}", installer.uninstall(true, false)),
                _ => why(installer.new_store(false, command.ends_with("broken"))),
            };
            let kept = format!("{path} can hold everything recorded so far, so don't delete it");
            assert_eq!(seen.matches(&kept).count(), 1, "{about}: {seen}");
            assert!(seen.contains(which), "{about}: {seen}");
            for wrong in ["something else", "still in place"] {
                assert!(!seen.contains(wrong), "{about}: {seen}");
            }
            assert!(machine.at(BEGUN).exists(), "{about}");
            assert_eq!(of_old(), there, "{about}");
            let store = listed();
            let inside = store.inside.as_ref().unwrap();
            assert_eq!((inside.records, inside.evidence), (1, 1), "{about}");
            let note = ", which can hold everything recorded so far: ";
            assert!(store.to_string().contains(note), "{about}: {store}");
            // What the answer says is a way on.
            fs::rename(machine.at(&path), machine.state.join("moved")).unwrap();
            let broken = which == lost;
            installer.new_store(false, broken).unwrap();
            nothing_half_made(&machine);
        }
    }
}

/// If the folder in `old` is gone again, or is the new store, the old one is in place, and
/// the answer goes on saying so.
#[test]
fn the_old_store_is_said_to_be_in_place_where_that_is_known() {
    let fetched = fetched("new-known");
    let place = "The old store is still in place";
    let begun = |machine: &Machine| Record::parse(&fs::read(machine.at(BEGUN)).ok()?).ok();
    let of = |record: &Record| format!("{}/{}", PLACE_OF[1], record.random);

    // A sync fails after the new one has its name in `old`, so it is removed again, and
    // then a unit doesn't start.
    let mut seen_it = false;
    for bad in 0.. {
        let (_, at) = used("new-known", &fetched);
        let machine = Machine {
            bad: Some(bad),
            ..Machine::open(&at, None)
        };
        machine.set("fails", "unit zcage-audit.service");
        machine.set("fails after", "next\n");
        let seen = why(machine.installer(&fetched.list).new_store(false, false));
        let removed = begun(&machine)
            .is_some_and(|begun| begun.new.is_some() && !machine.at(&of(&begun)).exists());
        if removed && !is_whole(&machine, "removed") {
            assert!(seen.contains(place), "{bad}: {seen}");
            seen_it = true;
        }
        if machine.syncs.get() <= bad {
            break;
        }
    }
    assert!(seen_it);

    // It is still there and can't be removed, and the store in use has lost its ID.
    for step in 5.. {
        let (machine, at) = used("new-known", &fetched);
        assert!(killed(&at, &fetched, "new-store", step));
        let Some(record) = begun(&machine).filter(|record| record.new.is_some()) else {
            continue;
        };
        if !machine.at(&of(&record)).exists() {
            continue;
        }
        assert!(!is_whole(&machine, "renamed"));
        fs::remove_file(machine.at(FORMAT)).unwrap();
        let installer = machine.installer(&fetched.list);
        // The new one is no old store, whatever has become of the one in use.
        let names = installer.stores().unwrap().into_iter();
        let mut names = names.filter_map(|store| store.name);
        assert!(names.all(|name| name != record.random));
        // A folder that can't be opened, where the new one would be moved to.
        let half = machine.at(&format!("/var/lib/zcage/.zcage-{}", record.random));
        let shut = half.join("shut");
        let mode = |mode| fs::set_permissions(&shut, PermissionsExt::from_mode(mode)).unwrap();
        fs::create_dir_all(&shut).unwrap();
        mode(0);
        if fs::read_dir(&shut).is_ok() {
            eprintln!("not checked: root can look into it all the same");
            return;
        }
        // Not by the rule for every case, because a picture can't look into it either.
        let works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        machine.is_synced(&File::open(machine.at(BEGUN)).unwrap());
        let seen = why(installer.0.new_store(false, false));
        drop(works);
        mode(0o700);
        assert!(seen.starts_with("stuck"), "{seen}");
        assert!(seen.contains(place), "{seen}");
        installer.new_store(false, true).unwrap();
        break;
    }
}

/// `begun` of a new store has no numbers, so nothing works without the other record.
#[test]
fn the_record_of_the_installation_is_needed_to_go_on() {
    let fetched = fetched("new-record");
    for swapped in [false, true] {
        for what in [
            "missing",
            "only data",
            "a new store",
            "another installation",
            "nothing in it",
        ] {
            let (machine, ..) = stopped("new-record", &fetched, swapped);
            let good = fs::read_to_string(machine.at(INSTALLED)).unwrap();
            match what {
                "missing" => fs::remove_file(machine.at(INSTALLED)).unwrap(),
                "only data" => {
                    let mut record = Record::parse(good.as_bytes()).unwrap();
                    record.doing = Doing::Uninstall;
                    fs::write(machine.at(INSTALLED), record.text()).unwrap();
                }
                "another installation" => {
                    fs::write(machine.at(INSTALLED), another_record(&good)).unwrap();
                }
                "a new store" => {
                    let _ = fs::copy(machine.at(BEGUN), machine.at(INSTALLED)).unwrap();
                }
                _ => fs::write(machine.at(INSTALLED), "").unwrap(),
            }
            let installer = machine.installer(&fetched.list);
            // Both rules for every case show that nothing has changed.
            for seen in [
                installer.new_store(false, false).map(drop),
                installer.uninstall(false, false).map(drop),
                installer.uninstall(true, true).map(drop),
            ] {
                let Err(Stop::Refused(why)) = seen else {
                    panic!("{what}: {seen:?}");
                };
                let then = [
                    "needs the one that was there. Put the record back",
                    "Once it is back, run new-store or uninstall",
                ];
                assert!(
                    why[0].starts_with(INSTALLED) && then.iter().all(|t| why[0].contains(t)),
                    "{why:?}"
                );
            }
            let _ = fs::remove_file(machine.at(INSTALLED));
            fs::write(machine.at(INSTALLED), good).unwrap();
            machine.dress(INSTALLED, (0, 0), 0o644);
            installer.new_store(false, false).unwrap();
            is_done(&machine, what);
        }
    }
    // Alone it is no record of an installation either.
    let (machine, ..) = stopped("new-record", &fetched, false);
    fs::rename(machine.at(BEGUN), machine.at(INSTALLED)).unwrap();
    let installer = machine.installer(&fetched.list);
    for seen in [
        installer.new_store(false, false).map(drop),
        installer.uninstall(true, false).map(drop),
    ] {
        let Err(Stop::Refused(why)) = seen else {
            panic!("{seen:?}");
        };
        assert!(why[0].contains("says something else than ours"), "{why:?}");
    }
}

/// It finds the store in use, or works with the one in place. Nothing is written into the
/// wrong one.
#[test]
fn the_collector_can_be_started_by_hand_at_any_step() {
    let fetched = fetched("new-hand");
    let ends = std::sync::Mutex::new(BTreeSet::new());
    each_step(|step| {
        let name = format!("new-hand-{step}");
        let (_, at) = used(&name, &fetched);
        let machine = Machine {
            by_hand: Some(step),
            ..Machine::open(&at, None)
        };
        let seen = machine.installer(&fetched.list).new_store(false, false);
        let new = is_whole(&machine, &name);
        assert_eq!(new, seen.is_ok(), "{name}: {seen:?}");
        let hand = machine.read("by hand");
        let written = [PLACE_OF[0].to_owned()].into_iter().chain(stores(&machine));
        let written = written.filter(|s| records(&machine, s).unwrap().contains("by hand"));
        assert_eq!(written.count(), usize::from(hand == "worked"), "{name}");
        ends.lock().unwrap().insert((hand, new));
        let there = machine.step.get() > step;
        fs::remove_dir_all(at).unwrap();
        there
    });
    let ends = ends.into_inner().unwrap();
    for end in [
        ("worked", false),
        ("worked", true),
        ("found it in use", true),
    ] {
        assert!(
            ends.contains(&(end.0.to_owned(), end.1)),
            "{end:?}: {ends:?}"
        );
    }
}

/// Whatever somebody puts in the place of a folder or a record, nothing behind it changes,
/// and the command goes on once it is put back.
#[test]
fn a_folder_or_record_that_is_swapped_is_not_followed() {
    let fetched = fetched("new-swap");
    std::thread::scope(|s| {
        for path in [PLACE_OF[0], PLACE_OF[1], BEGUN, INSTALLED] {
            for how in ["link", "plain", "other"] {
                // In the place of a folder there is only a link.
                if how != "link" && PLACE_OF.contains(&path) {
                    continue;
                }
                let fetched = &fetched;
                spawn(s, move || swap(fetched, path, how));
            }
        }
    });
}

/// `other` is a record that reads as well as ours.
fn swap(fetched: &Fetched, path: &'static str, how: &str) {
    let swapped = AtomicUsize::new(0);
    each_step(|step| {
        let about = format!("new-swap-{}-{how}-{step}", path.rsplit('/').next().unwrap());
        let (made, at) = used(&about, fetched);
        let strange = made.state.join("strange");
        if PLACE_OF.contains(&path) {
            // It looks like a store.
            for folder in ["audit", "evidence"] {
                fs::create_dir_all(strange.join(folder)).unwrap();
                fs::write(strange.join(folder).join("store"), "a stranger's").unwrap();
            }
            fs::write(strange.join("audit/format"), format('s')).unwrap();
        } else {
            fs::write(&strange, "a stranger's").unwrap();
        }
        if how != "link" {
            fs::write(made.state.join(how), "a stranger's").unwrap();
        }
        let machine = Machine {
            swap: Some((step, path)),
            ..Machine::open(&at, None)
        };
        let marks = |at: &Path| {
            let state = Machine {
                root: at.to_owned(),
                ..Machine::open(at, None)
            };
            state.marks()
        };
        let before = marks(&strange);
        let works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        let seen = machine.installer(&fetched.list).0.new_store(false, false);
        drop(works);
        assert_eq!(marks(&strange), before, "{about}: {seen:?}");
        let away = machine.state.join("away");
        if away.exists() {
            swapped.fetch_add(1, Ordering::Relaxed);
            if how == "other" {
                // Neither replaced nor removed, and named unless the command was over.
                let now = fs::read_to_string(made.at(path)).unwrap_or_default();
                let was = fs::read_to_string(&away).unwrap();
                assert!(
                    now != was && now == another_record(&was),
                    "{about}: {seen:?}"
                );
                let named = match &seen {
                    Ok(_) => path == INSTALLED || step + 1 == machine.step.get(),
                    Err(Stop::Stuck(why)) => why.contains(path),
                    Err(Stop::Failed(..) | Stop::Refused(_)) => false,
                };
                assert!(named, "{about}: {seen:?}");
            }
            // Right before the swap the link itself goes into `old`, and nobody follows it.
            let at = match made.at(path).is_symlink() || made.at(path).is_file() {
                true => made.at(path),
                false => made.at(&stores(&made)[0]),
            };
            fs::remove_file(&at).unwrap_or_else(|e| panic!("{about}: {e} {seen:?}"));
            fs::rename(away, at).unwrap();
        }
        // Somebody has repaired it.
        is_whole(&made, &about);
        let installer = made.installer(&fetched.list);
        if made.at(BEGUN).exists() {
            installer.new_store(false, false).unwrap();
            is_done(&made, &about);
        }
        installer.uninstall(true, false).unwrap();
        let there = machine.step.get() > step;
        fs::remove_dir_all(at).unwrap();
        there
    });
    let swapped = swapped.into_inner();
    assert!(swapped > 10, "{path}: {swapped}");
}

#[test]
fn it_waits_for_launches_or_ends_them() {
    let fetched = fetched("new-launches");
    let new = || {
        let (machine, at) = used("new-launches", &fetched);
        machine.set("running", "1000-4\n");
        (machine, at)
    };
    // (when it ends by itself, end them, the answer, the pauses)
    for (after, end, says, pauses) in [
        ("5", false, "done", 5),
        ("1260", false, "done", 1260),
        ("", true, "done", 0),
        (
            "",
            false,
            "failed: these launches did not end in 21 minutes: 1000-4",
            1260,
        ),
    ] {
        let (machine, _) = new();
        machine.set("ends after", after);
        let seen = why(machine.installer(&fetched.list).new_store(end, false));
        assert!(seen.starts_with(says), "{seen}");
        assert_eq!(machine.pauses.get(), pauses, "{seen}");
        let done = is_whole(&machine, &seen);
        assert_eq!(done, says == "done");
        // Its end is the last record of the old store. The rule above shows that the new
        // one names it.
        let old = if done {
            &stores(&machine)[0]
        } else {
            PLACE_OF[0]
        };
        let text = records(&machine, old).unwrap();
        assert_eq!(text.ends_with("end of 1000-4\n"), done, "{text}");
        assert_eq!(machine.read("told").contains("1000-4"), !end);
    }
    let (machine, _) = new();
    machine.set("fails", "end");
    let seen = why(machine.installer(&fetched.list).new_store(true, false));
    assert!(seen.contains("could not be ended: 1000-9"), "{seen}");
    assert!(!is_whole(&machine, &seen));
}

#[test]
fn a_launch_that_is_not_over_stops_it() {
    let fetched = fetched("new-unsettled");
    // (what the helper says, the word, what the answer has, whether it goes on)
    for (unsettled, broken, says, goes_on) in [
        (
            "open 1000-4 by a process",
            false,
            "1000-4 by a process",
            false,
        ),
        (
            "open 1000-4 by a process",
            true,
            "1000-4 by a process",
            false,
        ),
        ("ends 1000-4 no room", false, "1000-4 no room", false),
        (
            "ends 1000-4 no room",
            true,
            "goes into the new store: 1000-4 no room",
            true,
        ),
        (
            "damaged 1000-4",
            false,
            "nobody will know the end of a launch: 1000-4",
            true,
        ),
        ("damaged 1000-4", true, "it isn't broken", false),
        ("", true, "it isn't broken", false),
    ] {
        let (machine, _) = used("new-unsettled", &fetched);
        machine.set("unsettled", unsettled);
        let seen = why(machine.installer(&fetched.list).new_store(false, broken));
        assert!(seen.contains(says), "{unsettled}: {seen}");
        assert_eq!(seen.starts_with("done"), goes_on, "{unsettled}: {seen}");
        assert_eq!(
            is_whole(&machine, unsettled),
            goes_on,
            "{unsettled}: {seen}"
        );
    }
}

/// The old one has every byte that it had, also if that is not much.
#[test]
fn a_broken_store_needs_the_word_and_stays_as_it_is() {
    let fetched = fetched("new-broken");
    let audit = "/var/lib/zcage/store/audit";
    let evidence = "/var/lib/zcage/store/evidence";
    type Break<'a> = &'a dyn Fn(&Machine);
    let broken: [(&str, Break); 7] = [
        ("damaged", &|m| fs::write(m.at(RECORDS), "damaged").unwrap()),
        ("no records", &|m| fs::remove_file(m.at(RECORDS)).unwrap()),
        ("no format", &|m| fs::remove_file(m.at(FORMAT)).unwrap()),
        ("another format", &|m| {
            fs::write(m.at(FORMAT), "other 7\n").unwrap()
        }),
        ("no evidence", &|m| {
            fs::remove_dir_all(m.at(evidence)).unwrap();
            fs::write(m.at(RECORDS), "damaged").unwrap();
        }),
        ("no audit", &|m| fs::remove_dir_all(m.at(audit)).unwrap()),
        ("nothing", &|m| {
            fs::remove_dir_all(m.at(audit)).unwrap();
            fs::remove_dir_all(m.at(evidence)).unwrap();
        }),
    ];
    for (about, break_it) in broken {
        let (machine, _) = used("new-broken", &fetched);
        break_it(&machine);
        let picture = |folder: &str| -> BTreeMap<String, String> {
            let all = machine.picture().into_iter();
            all.filter_map(|(path, is)| Some((path.strip_prefix(folder)?.to_owned(), is)))
                .collect()
        };
        let before = picture(PLACE_OF[0]);
        let installer = machine.installer(&fetched.list);
        let seen = why(installer.new_store(false, false));
        assert!(!seen.starts_with("done"), "{about}: {seen}");
        assert!(seen.contains("--old-store-is-broken"), "{about}: {seen}");
        assert_eq!(fs::read_to_string(machine.at(USAGE)).unwrap(), "usage");
        assert_eq!(picture(PLACE_OF[0]), before, "{about}");
        let done = installer.new_store(false, true).unwrap();
        let notes = done.notes.join(". ");
        for note in [
            "could not be read",
            "allowance begins empty",
            "no record of its end",
        ] {
            // What is there of this one can still be written to.
            let closed = about == "damaged" || about == "no evidence" || about == "another format";
            let expected = note != "no record of its end" || !closed;
            assert_eq!(notes.contains(note), expected, "{about}: {notes}");
        }
        assert_eq!(fs::read_to_string(machine.at(USAGE)).unwrap(), "empty");
        assert_eq!(
            fs::read_to_string(machine.at(RECORDS)).unwrap(),
            began(None)
        );
        let mut after = picture(&done.old);
        for path in ["/audit/ready", "/audit/store"] {
            if let (Some(was), Some(now)) = (before.get(path), after.get(path)) {
                let was = was.trim_end_matches('"');
                assert!(now.starts_with(was), "{about}: {now}");
            }
            after.remove(path);
        }
        for (path, was) in &before {
            if !["/audit/ready", "/audit/store"].contains(&path.as_str()) {
                assert_eq!(after.get(path), Some(was), "{about}: {path}");
            }
        }
        installer.uninstall(true, false).unwrap();
    }
}

/// A new store is no way around a limit, and a command that went back takes nobody's
/// allowance.
#[test]
fn allowances_begin_empty_only_if_they_are_behind_and_only_at_the_end() {
    let fetched = fetched("new-usage");
    for fails in ["", "ask next", "no space for next", "next at its end"] {
        let (machine, _) = used("new-usage", &fetched);
        machine.set("behind", "");
        machine.set("fails", fails);
        let seen = why(machine.installer(&fetched.list).new_store(false, false));
        assert_eq!(
            seen.contains("allowance begins empty"),
            fails.is_empty(),
            "{seen}"
        );
        assert_eq!(seen.starts_with("done"), fails.is_empty(), "{seen}");
        let usage = fs::read_to_string(machine.at(USAGE)).unwrap();
        assert_eq!(usage, if fails.is_empty() { "empty" } else { "usage" });
    }
}

#[test]
fn too_little_space_changes_nothing() {
    let fetched = fetched("new-space");
    // (each look, the answer, whether the old store gives its space back before)
    for (space, says, back) in [
        ("129 0 129", "done", false),
        ("129 64 129", "done", false),
        ("128 1 129", "done", true),
        ("65 64 129", "done", true),
        (
            "64 64 129",
            "refused: there is too little space for a new store: 1 bytes",
            false,
        ),
        (
            "0 0 129",
            "refused: there is too little space for a new store: 129 bytes",
            false,
        ),
        (
            "129 0 129\n64 64 129",
            "failed: there is too little space for a new store: 1 b",
            false,
        ),
        ("129 0 129\n65 64 129", "done", true),
        ("1", "refused: the collector can't tell the space: 1", false),
        (
            "129 0 129\n1",
            "failed: the collector can't tell the space: 1",
            false,
        ),
    ] {
        let (machine, _) = used("new-space", &fetched);
        machine.set("space", space);
        let seen = why(machine.installer(&fetched.list).new_store(false, false));
        assert!(seen.starts_with(says), "{space}: {seen}");
        let done = is_whole(&machine, space);
        assert_eq!(done, says == "done", "{space}");
        assert_eq!(machine.read("gave back") == "yes", back, "{space}");
        // The old store keeps what it needs to go on.
        assert!(machine.at(READY).exists(), "{space}");
        if says.starts_with("refused") {
            assert_eq!(machine.read("asked"), "space\n");
            assert!(!machine.has("stopped"));
        }
    }
    // Somebody else is quicker after the second look.
    let (machine, _) = used("new-space", &fetched);
    machine.set("space", "65 64 129");
    machine.set("fails", "no space for next");
    let seen = why(machine.installer(&fetched.list).new_store(false, false));
    assert!(
        seen.starts_with("failed: there is too little space"),
        "{seen}"
    );
    assert!(!is_whole(&machine, &seen) && !machine.at(READY).exists());
}

/// Anything but the agreed answer counts as a failure, and so does no answer.
#[test]
fn another_answer_of_the_collector_is_refused() {
    let fetched = fetched("new-answers");
    let id = "b".repeat(32);
    let odd = |text: &str| text.to_owned();
    let space = [
        "129 0",
        "129 0 129",
        "129 0 129 0\n",
        "129  0 129\n",
        " 129 0 129\n",
        "129 0 129 \n",
        "+129 0 129\n",
        "0129 0 129\n",
        "-1 0 129\n",
        "a 0 129\n",
        "\n",
        "more",
        "bytes",
        "nothing in time",
        "a signal",
        "99999999999999999999 0 129\n",
        "129 0 129\r\n",
        "129\t0 129\n",
    ];
    let next = [
        id.clone(),
        format!("{id} read kept"),
        format!("{id} unread kept\n"),
        format!("{id} read\n"),
        format!("{id} read kept more\n"),
        format!("{id} kept read\n"),
        format!("{id}  read kept\n"),
        format!("{} read kept\n", &id[1..]),
        format!("{} read kept\n", id.to_uppercase()),
        // Another one than in the new store.
        format!("{} read kept\n", "c".repeat(32)),
        odd("\n"),
        odd("bytes"),
        odd("nothing in time"),
        odd("a signal"),
    ];
    let space = space.map(|says| ("space", odd(says)));
    for (word, says) in space.into_iter().chain(next.map(|says| ("next", says))) {
        let (machine, _) = used("new-answers", &fetched);
        machine.set(&format!("says {word}"), &says);
        let seen = machine.installer(&fetched.list).new_store(false, false);
        let right = match word {
            "space" => matches!(seen, Err(Stop::Refused(_))),
            _ => matches!(seen, Err(Stop::Failed(..))),
        };
        assert!(right, "{word} {says:?}: {seen:?}");
        assert!(!is_whole(&machine, &says));
    }
    for fails in [
        "ask next",
        "ask space",
        "next ends early",
        "recover",
        "stop",
    ] {
        let (machine, _) = used("new-answers", &fetched);
        machine.set("fails", fails);
        let seen = why(machine.installer(&fetched.list).new_store(false, false));
        assert!(!seen.starts_with("done"), "{fails}: {seen}");
        assert!(!is_whole(&machine, fails));
    }
}

/// After the swap nothing goes back, so the answer only says what is missing.
#[test]
fn an_old_store_without_an_end_is_said_and_stops_nothing() {
    let fetched = fetched("new-close");
    for (name, value) in [
        ("old in use", ""),
        ("fails", "ask close"),
        ("says close", "nothing in time"),
        ("says close", "a signal"),
        ("says close", "something\n"),
        ("says close", "more"),
    ] {
        let (machine, _) = used("new-close", &fetched);
        machine.set(name, value);
        let done = machine
            .installer(&fetched.list)
            .new_store(false, false)
            .unwrap();
        assert!(
            done.notes.concat().contains("no record of its end"),
            "{done:?}"
        );
        assert!(is_whole(&machine, value));
    }
}

#[test]
fn a_unit_that_does_not_start_is_named_and_the_command_goes_on() {
    let fetched = fetched("new-units");
    let units = ENTRIES
        .iter()
        .filter(|l| l.1 == Kind::Unit { standing: true });
    for unit in units.map(|l| l.0.rsplit('/').next().unwrap()) {
        // The second look finds too little, so it goes back.
        for (space, new) in [(SPACE, true), ("129 0 129\n0 0 129", false)] {
            let after = if new { "close\n" } else { "space\nspace\n" };
            let about = format!("{unit} {new}");
            let (machine, _) = used("new-units", &fetched);
            machine.set("space", space);
            machine.set("fails", &format!("unit {unit}"));
            machine.set("fails after", after);
            let installer = machine.installer(&fetched.list);
            for _ in 0..2 {
                let seen = why(installer.new_store(false, false));
                assert!(seen.starts_with("stuck"), "{about}: {seen}");
                let place = match new {
                    true => format!(
                        "the new store is in use and the old one is in {}",
                        stores(&machine)[0]
                    ),
                    false => "The old store is still in place".to_owned(),
                };
                for part in [unit, "journalctl -u", "run new-store again", &place] {
                    assert!(seen.contains(part), "{about} {part}: {seen}");
                }
                assert_eq!(is_whole(&machine, &about), new);
                assert!(machine.at(BEGUN).exists(), "{about}");
                let refused = installer.install(&fetched.sources());
                assert!(matches!(refused, Err(Stop::Refused(_))), "{about}");
            }
            machine.set("fails", "");
            machine.set("space", SPACE);
            installer.new_store(false, false).unwrap();
            is_done(&machine, &about);
        }
    }
}

/// The collector can't start with such a folder, however good the records are.
#[test]
fn a_store_with_an_odd_folder_can_be_put_right_or_replaced() {
    let fetched = fetched("new-folder");
    for path in [
        "/var/lib/zcage/store/audit",
        "/var/lib/zcage/store/evidence",
    ] {
        for what in ["is missing", "has another owner", "has another mode"] {
            let about = format!("{path} {what}");
            let (machine, _) = used("new-folder", &fetched);
            let ids = [Id::User, Id::Group].map(|k| machine.number(k, ACCOUNTS[0]).unwrap());
            let ids = (ids[0].unwrap(), ids[1].unwrap());
            match what {
                "is missing" => fs::rename(machine.at(path), machine.state.join("real")).unwrap(),
                "has another owner" => machine.dress(path, (7, 7), 0o700),
                _ => machine.dress(path, ids, 0o755),
            }
            let installer = machine.installer(&fetched.list);
            let seen = why(installer.new_store(false, false));
            assert!(seen.starts_with(&format!("refused: {about}. ")), "{seen}");
            let right = seen.find("Put that right").unwrap();
            assert!(
                right < seen.find("--old-store-is-broken").unwrap(),
                "{seen}"
            );
            let id = |folder: &str| fs::read(machine.at(&format!("{folder}/audit/format"))).ok();
            let (evidence, first) = (format!("{}/evidence/1", PLACE_OF[0]), id(PLACE_OF[0]));
            let evidence = fs::read(machine.at(&evidence)).ok();
            let done = installer.new_store(false, true).unwrap();
            assert_eq!(id(PLACE_OF[0]), Some(format('b').into_bytes()), "{about}");
            // The old one is as it was.
            assert_eq!(id(&done.old), first, "{about}");
            let there = fs::read(machine.at(&format!("{}/evidence/1", done.old))).ok();
            assert_eq!(there, evidence, "{about}");
            // Now it is good, and the word is refused again.
            let seen = why(installer.new_store(false, true));
            assert!(seen.contains("it isn't broken"), "{about}: {seen}");
        }
    }
}

/// With the word, a collector that doesn't start with the broken store is no reason to
/// stop. Without it the answer names the word.
#[test]
fn a_collector_that_does_not_start_needs_the_word() {
    let fetched = fetched("new-dead");
    for (good, broken) in [(false, false), (false, true), (true, false), (true, true)] {
        let (machine, _) = used("new-dead", &fetched);
        if !good {
            fs::write(machine.at(RECORDS), "damaged").unwrap();
        }
        machine.set("fails", &format!("unit {OF_COLLECTOR}"));
        // A good store has another reason, and so it stays.
        let begins = broken && !good;
        machine.set("fails after", if begins { "space\n" } else { "" });
        let installer = machine.installer(&fetched.list);
        let seen = why(installer.new_store(false, broken));
        assert_eq!(seen.starts_with("done"), begins, "{seen}");
        let id = fs::read_to_string(machine.at(FORMAT)).unwrap();
        assert_eq!(id == format('b'), begins, "{seen}");
        if begins {
            continue;
        }
        assert!(
            seen.starts_with("stuck") && seen.contains(OF_COLLECTOR),
            "{seen}"
        );
        if broken {
            let first = seen.split(", and then ").next().unwrap();
            for part in [
                "it isn't broken",
                "wouldn't help against this",
                OF_COLLECTOR,
            ] {
                assert!(first.contains(part), "{part}: {seen}");
            }
        } else {
            let hint = "If that says that the store can't be read, --old-store-is-broken";
            assert!(seen.contains(hint), "{seen}");
            // Nobody could take the ends of launches, so nothing goes on.
            assert_eq!(machine.read("asked"), "space\n", "{seen}");
        }
        // What the answer says works.
        machine.set("fails", "");
        installer.new_store(false, !good).unwrap();
        assert!(!good || is_whole(&machine, &seen));
    }
}

/// Only a whole installation of this list gets a new store.
#[test]
fn what_is_not_right_is_refused_before_anything_changes() {
    let fetched = fetched("new-refused");
    let old = PLACE_OF[1];
    type Break<'a> = &'a dyn Fn(&Machine);
    let cases: [(&str, Break); 9] = [
        ("missing", &|m| fs::remove_dir_all(m.at(old)).unwrap()),
        ("another owner", &|m| m.dress(old, (7, 0), 0o755)),
        ("another mode", &|m| m.dress(PLACE_OF[0], (0, 0), 0o777)),
        ("another mode", &|m| {
            m.dress("/var/lib/zcage/store/audit", (980, 989), 0o755)
        }),
        ("something else", &|m| {
            fs::rename(m.at(PLACE_OF[0]), m.state.join("real")).unwrap();
            symlink(m.state.join("real"), m.at(PLACE_OF[0])).unwrap();
        }),
        ("missing", &|m| {
            fs::remove_dir_all(m.at("/var/lib/zcage/usage")).unwrap()
        }),
        ("Only the one with list", &|m| {
            let mut record = Record::parse(&fs::read(m.at(INSTALLED)).unwrap()).unwrap();
            record.list += 1;
            fs::write(m.at(INSTALLED), record.text()).unwrap();
        }),
        ("not installed", &|m| {
            fs::remove_file(m.at(INSTALLED)).unwrap()
        }),
        ("something else. Move it away", &|m| {
            fs::write(m.at("/var/lib/zcage/.begun"), "a stranger's").unwrap();
            m.dress("/var/lib/zcage/.begun", (7, 7), 0o666);
        }),
    ];
    for (says, break_it) in cases {
        let (machine, _) = used("new-refused", &fetched);
        break_it(&machine);
        let seen = why(machine.installer(&fetched.list).new_store(true, false));
        assert!(
            seen.starts_with("refused") && seen.contains(says),
            "{says}: {seen}"
        );
        assert!(!machine.has("stopped"));
    }
    // An unfinished command of another kind goes first.
    for state in ["install", "uninstall", "remove"] {
        let (machine, ..) = unfinished("new-refused", &fetched, state);
        let seen = why(machine.installer(&fetched.list).new_store(true, true));
        assert!(seen.contains("Run uninstall first"), "{state}: {seen}");
    }
}

/// While one works, no other does.
#[test]
fn it_holds_the_lock_of_all_commands() {
    let fetched = fetched("new-lock");
    let (machine, _) = used("new-lock", &fetched);
    let lock = File::open(machine.at(PLACE)).unwrap();
    flock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
    let seen = why(machine.installer(&fetched.list).new_store(false, false));
    assert!(seen.contains("another command is working"), "{seen}");
}

#[test]
fn its_record_has_only_the_id_of_the_new_store() {
    let first = format!(
        "zcage-install 2 new-store {NUMBER} {} {} {}",
        "0".repeat(32),
        "1".repeat(64),
        "2".repeat(64)
    );
    let new = format!("new {}", "b".repeat(32));
    for good in [format!("{first}\n"), format!("{first}\n{new}\n")] {
        let record = Record::parse(good.as_bytes()).unwrap();
        assert_eq!(record.doing, Doing::NewStore);
        assert_eq!(record.text(), good);
    }
    let install = first.replacen("new-store", "install", 1);
    for bad in [
        format!("{first}\n{new}\n{new}\n"),
        format!("{first}\n{new}0\n"),
        format!("{first}\n{}\n", &new[..35]),
        format!("{first}\n{}\n", new.to_uppercase()),
        format!("{first}\nnew \n"),
        format!("{first}\nnew ../../../etc/zcage/0123456789ab\n"),
        format!("{first}\nmake path /etc/zcage\n"),
        format!("{first}\nkept path /etc/zcage\n"),
        format!("{first}\nnever-run\n"),
        format!(
            "{}\nnever-run\nold {}\n",
            first.replacen("new-store", "remove-store", 1),
            "b".repeat(32)
        ),
        format!("{install}\n{new}\n"),
        format!("{}\n", first.replacen("new-store", "newer-store", 1)),
        // It begins only beside the record of an installation.
        format!("{}\n", first.replacen(&"2".repeat(64), "none", 1)),
        format!(
            "{}\n",
            first.replacen(&format!(" {}", "2".repeat(64)), "", 1)
        ),
        format!(
            "{}\n",
            first.replacen("zcage-install 2", "zcage-install 1", 1)
        ),
    ] {
        assert!(Record::parse(bad.as_bytes()).is_err(), "{bad}");
    }
}

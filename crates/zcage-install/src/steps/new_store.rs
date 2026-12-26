//! The steps that put a new audit store in the place of the one in use (SEC-AUD-005,
//! SEC-RES-004). The design is in `docs/design/zb-m1-new-store.md`.
//!
//! **There is a whole store at every moment.** The new one is finished beside the old one,
//! and the two change places in one step of the kernel's. Only the collector's program
//! reads or writes what is inside a store. This one looks at nothing but its ID.

use super::*;
use crate::record::hex;
use crate::system::{Asked, Unsettled};
use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::time::Duration;

pub(super) const STORE: &str = "/var/lib/zcage/store";
const RECORDS: &str = "/var/lib/zcage/store/audit";
const EVIDENCE: &str = "/var/lib/zcage/store/evidence";
pub(super) const OLD: &str = "/var/lib/zcage/old";
const USAGE: &str = "/var/lib/zcage/usage";
pub(super) const COLLECTOR: &str = "zcage-audit:zcage-audit";
/// Gives each member a socket. A stop of it stops them, and its start makes them anew
/// from the group's list as it is then.
pub(super) const SOCKETS: &str = "zcage-sockets.service";
/// Every member's socket, also one that the service no longer counts as its own.
const EVERY_SOCKET: &str = "zcage-helper@.socket";
/// What each connection to the helper runs in.
const ONE_LAUNCH: &str = "zcage-helper@.service";

/// A task has 10 minutes at most, its unit 20, and its clean-up one more.
const LONGEST: Duration = Duration::from_secs(21 * 60);
const PAUSE: Duration = Duration::from_secs(1);
/// For looking at names and sizes.
const LOOK: Duration = Duration::from_secs(10);
/// For reading a store and writing a few records.
pub(super) const WORK: Duration = Duration::from_secs(600);
/// More than any answer of the collector's program has.
const LINE: usize = 200;
/// More than the three lines of a store's `format` file.
const FORMAT: u64 = 256;

const BROKEN: &str = "--old-store-is-broken";

/// What the collector's program returns if a store can't be read.
const UNREAD: i32 = 3;
const NO_SPACE: i32 = 4;

/// A new store is in use.
#[derive(Debug, PartialEq, Eq)]
pub struct NewStore {
    /// Where the old one is.
    pub old: String,
    /// What an administrator should know besides.
    pub notes: Vec<String>,
}

/// What the new store needs, and whether the old one has to give its space back for it.
struct Space {
    give_back: bool,
}

/// The new store's ID and what `next` found out.
struct Made {
    id: String,
    read: bool,
    allowances_kept: bool,
}

fn old_place(record: &Record) -> String {
    format!("{OLD}/{}", record.random)
}

impl<S: System> Installer<'_, S> {
    /// Puts a new store in the place of the one in use. `end` ends the launches that run,
    /// and without it they are waited for. `broken` says that the old store can't be read
    /// or takes no more records.
    ///
    /// [`Stop::Failed`] means that the old store is in use as before.
    pub fn new_store(&self, end: bool, broken: bool) -> Result<NewStore, Stop> {
        let (lock, begun, installed) = self.opened(Doing::NewStore)?;
        let ids = self.ids(&installed, COLLECTOR);
        let ids = ids.map_or_else(|| refused("the collector has no known number"), Ok)?;

        // A kill or a unit that didn't start came after the swap.
        if let Some(begun) = &begun
            && self.is_swapped(begun)
        {
            // Its sync may be missing.
            return match self.no_new_store(begun) {
                Ok(()) => self.complete(&lock, begun, ids, Vec::new()),
                Err(why) => Err(self.unfinished(begun, &why)),
            };
        }
        self.stores_are_ours(ids, broken).or_else(refused)?;
        if begun.is_none() {
            // Nobody should wait for launches only to hear this.
            self.space(&lock, ids).or_else(refused)?;
        }
        let mut record = self.new_record(Doing::NewStore, &installed)?;
        // What a killed one left goes before its record does.
        let cleared = begun.as_ref().map_or(Ok(()), |old| self.no_new_store(old));
        let made = cleared.and_then(|()| self.begin(&record, begun.as_ref()));
        let made = made.and_then(|()| self.change(&lock, &mut record, ids, end, broken));
        match made {
            Ok(notes) => self.complete(&lock, &record, ids, notes),
            // Only its sync failed.
            Err(why) if self.is_swapped(&record) => Err(self.unfinished(&record, &why)),
            Err(why) => Err(self.go_back(why, begun.as_ref(), &record)),
        }
    }

    /// What both commands about a store need: a whole installation of this list, and
    /// `begun` only if it is of the same kind. The lock is held until the file is closed.
    /// The installation's record gets its own digest as [`Record::over`].
    pub(super) fn opened(&self, doing: Doing) -> Result<(File, Option<Record>, Record), Stop> {
        let there = self.place_is_there();
        if !there.or_else(|why| self.no_place(why, put_back))? {
            return refused("zcage is not installed");
        }
        let lock = self.lock().or_else(refused)?;
        self.next_is_ours().or_else(refused)?;
        let begun = self.record(BEGUN).map_err(no_record).or_else(refused)?;
        let installed = match &begun {
            Some(begun) if begun.doing != doing => return refused(go_on_with(begun)),
            Some(begun) => {
                same_list(begun)?;
                let installed = self.older(begun).or_else(refused)?;
                installed.map(|record| Record {
                    over: begun.over.clone(),
                    ..record
                })
            }
            None => {
                let found = self.read(INSTALLED).map_err(no_record).or_else(refused)?;
                found.map(|(record, digest)| Record {
                    over: Some(digest),
                    ..record
                })
            }
        };
        let Some(installed) = installed.filter(|record| record.doing == Doing::Install) else {
            return refused("zcage is not installed");
        };
        same_list(&installed)?;
        self.look(&[Some(&installed)])?;
        Ok((lock, begun, installed))
    }

    pub(super) fn new_record(&self, doing: Doing, installed: &Record) -> Result<Record, Stop> {
        let mut random = [0; 16];
        getrandom(&mut random, GetRandomFlags::empty()).or_else(|e| refused(e.to_string()))?;
        Ok(Record {
            doing,
            list: NUMBER,
            random: random.iter().map(|b| format!("{b:02x}")).collect(),
            sums: installed.sums.clone(),
            over: installed.over.clone(),
            // It is begun in a whole installation, where something can have run.
            never_ran: false,
            kept: Vec::new(),
            made: Vec::new(),
            new: None,
            old: None,
        })
    }

    /// Everything from the first change to the swap. Until then the old store is in use.
    fn change(
        &self,
        lock: &File,
        record: &mut Record,
        ids: (u32, u32),
        end: bool,
        broken: bool,
    ) -> Done<Vec<String>> {
        self.can_swap(record)?;
        let stop = |units: &[&str]| {
            self.system.before();
            self.system.stop(units).map_err(why("the units"))
        };
        // Nobody begins a launch from here on. Not the slice, because everything that runs
        // is in it.
        stop(&[SOCKETS, EVERY_SOCKET])?;
        // A killed command can have stopped it, and it takes the ends. One with a broken store
        // may not start, and then the helper says which ends it couldn't hand over.
        self.system.before();
        let dead = match self.start(&standing(of_collector)) {
            Err(why) if !broken => {
                return Err(format!(
                    "{why}. If that says that the store can't be read, \
                     {BROKEN} begins a new one"
                ));
            }
            started => started.err(),
        };
        self.wait(end)?;
        let unsettled = self.system.recover().map_err(why("the launches"))?;
        let mut notes = settled(&unsettled, broken)?;
        stop(&standing(of_collector))?;

        let space = self.space(lock, ids)?;
        let half = format!("{PLACE}/{}", half_name(record));
        self.new_folder(&self.at(&half)).map_err(why(STORE))?;
        self.finish_folder(&half, (0, 0), 0o755)?;
        for folder in ["audit", "evidence"] {
            let path = format!("{half}/{folder}");
            self.new_folder(&self.at(&path)).map_err(why(&path))?;
            self.finish_folder(&path, ids, 0o700)?;
        }
        let (mut next, made) = self.next_store(lock, &half, ids, &space, broken)?;
        // A wrong word would leave a good store behind.
        if broken && made.read && unsettled.ends.is_empty() && self.folders_are_right(ids).is_ok() {
            let good = "the old store can be read, so it isn't broken";
            return Err(match dead {
                Some(why) => format!("{good}, and a new one wouldn't help against this: {why}"),
                None => good.to_owned(),
            });
        }
        for folder in ["audit", "evidence"] {
            let path = format!("{half}/{folder}");
            self.is_right(&path, Kind::Data, ids, 0o700)?;
        }
        if self.id(&half) != Some(made.id.clone()) {
            return Err("the new store has another ID than its maker said".to_owned());
        }
        self.sync_folder(&half)?;

        // From here on `old` can have either of the two, and the ID says which.
        let before = record.clone();
        record.new = Some(made.id);
        self.begin(record, Some(&before))?;
        let old = old_place(record);
        self.system.before();
        self.exchange(&half, &old, RenameFlags::NOREPLACE)?;
        // Without the lock on the old store, somebody could have begun to write to it.
        if !next.runs().map_err(why("the collector"))? {
            return Err("the collector ended too early".to_owned());
        }
        // Nothing else may get into `old` in the place of a store.
        self.stores_are_ours(ids, broken)?;
        self.system.before();
        self.exchange(STORE, &old, RenameFlags::EXCHANGE)?;
        self.system.before();
        // It has no more to say. If it couldn't end, it is gone all the same.
        let _ = next.end(LOOK);

        if !made.allowances_kept {
            notes.push(
                "every member's allowance begins empty, so the next launches wait a little"
                    .to_owned(),
            );
        }
        if !made.read {
            notes.push("the old store could not be read to its end".to_owned());
        }
        Ok(notes)
    }

    /// The new store is in place, and nothing uses the old one any more.
    fn complete(
        &self,
        lock: &File,
        record: &Record,
        ids: (u32, u32),
        mut notes: Vec<String>,
    ) -> Result<NewStore, Stop> {
        let old = old_place(record);
        self.system.before();
        // Whatever becomes of it, going back would help nobody.
        if let Err(why) = self.close(lock, &old, ids) {
            notes.push(format!(
                "the old store has no record of its end, because {why}. The new one names its \
                 last record. It may also hold space on the disk that it doesn't use"
            ));
        }
        self.system.before();
        let done = self.start(&standing(|_| true)).and_then(|()| {
            self.system.before();
            self.take_begun(record)
        });
        self.system.before();
        match done {
            Ok(()) => {}
            // Only the sync failed. Another command would begin a further store.
            Err(why) if matches!(self.facts(BEGUN), Ok(None)) => notes.push(format!(
                "{why}. All is done, but if {BEGUN} is there again after the next start of the \
                 computer, run new-store once more. It only finishes this"
            )),
            Err(why) => return Err(self.unfinished(record, &why)),
        }
        Ok(NewStore { old, notes })
    }

    fn start(&self, units: &[&str]) -> Done {
        let started = self.system.start(units);
        started.map_err(|e| format!("{e}. `journalctl -u` with the unit's name says why"))
    }

    fn unfinished(&self, record: &Record, why: &str) -> Stop {
        let old = old_place(record);
        self.stuck(format!(
            "the new store is in use and the old one is in {old}, but {why}. \
             Repair that, and then run new-store again. It only finishes this"
        ))
    }

    /// Before the swap. What was made goes, and the old store is used again.
    fn go_back(&self, why: String, killed: Option<&Record>, record: &Record) -> Stop {
        let back = || -> Done {
            // It can be the one of a killed command, or this one's without the new ID, if this
            // command didn't get as far. Any other isn't ours.
            let first = Record {
                new: None,
                ..record.clone()
            };
            let begun = self.record(BEGUN)?;
            if let Some(begun) = &begun {
                if ![killed, Some(&first), Some(record)].contains(&Some(begun)) {
                    return Err(format!("{BEGUN} is another record"));
                }
                self.no_new_store(begun)?;
            }
            self.system.before();
            self.start(&standing(|_| true))?;
            self.system.before();
            if let Some(begun) = &begun {
                self.take_begun(begun)?;
            }
            let mut left = Left::default();
            self.take_next(&mut left)?;
            left.other.first().cloned().map_or(Ok(()), Err)
        };
        match back() {
            Ok(()) => Stop::Failed(
                format!("{why}. The old store is still in use"),
                Left::default(),
            ),
            Err(then) => {
                // Both can have met the same.
                let said = match why == then {
                    true => why,
                    false => format!("{why}, and then {then}"),
                };
                let begun = self.record(BEGUN).ok().flatten();
                let next = match begun.and_then(|begun| self.unrecognised(&begun)) {
                    Some(_) => "Then run new-store again",
                    None => {
                        "The old store is still in place. Repair that, and then run new-store again"
                    }
                };
                self.stuck(format!("{said}. {next}"))
            }
        }
    }

    /// Removes a new store that isn't in use. **What is in `old` goes only if it has the new
    /// one's ID and the one in use has another.** It gets a half-made name first, because
    /// without its ID the rest of it could no longer be told from an old store.
    pub(super) fn no_new_store(&self, record: &Record) -> Done {
        let half = format!("{PLACE}/{}", half_name(record));
        let gone = |path: &str| match self.take_tree(path, tree::remove) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            done => done.map_err(why(path)),
        };
        gone(&half)?;
        let old = old_place(record);
        if self.is_swapped(record) {
            // Once the record is gone, a power cut must not bring the old one back.
            return self.sync_both();
        }
        if self.facts(&old)?.is_none() {
            return Ok(());
        }
        if record.new.is_none() || self.id(&old) != record.new {
            let why = self.unrecognised(record);
            return Err(why.unwrap_or_else(|| format!("{old} is something else. Move it away")));
        }
        self.system.before();
        self.exchange(&old, &half, RenameFlags::NOREPLACE)?;
        gone(&half)
    }

    /// For a record that isn't swapped: what to say if the folder of its name in `old` isn't
    /// known to be the new store either. **It can then have everything that was recorded,**
    /// so nothing may call it something else, or say which store is in place.
    fn unrecognised(&self, record: &Record) -> Option<String> {
        let new = record.new.as_ref()?;
        let old = old_place(record);
        if matches!(self.facts(&old), Ok(None)) || self.id(&old).as_ref() == Some(new) {
            return None;
        }
        let which = match self.id(STORE) {
            Some(_) => format!("neither the store in use nor {old} has the ID of the new store"),
            None => format!("the store in use, {STORE}, has no ID that can be read"),
        };
        Some(format!(
            "{which}. {old} can hold everything recorded so far, so don't delete it. \
             Move it away and keep it"
        ))
    }

    /// Whether the new store of this record is the one in use.
    pub(super) fn is_swapped(&self, record: &Record) -> bool {
        record.new.is_some() && self.id(STORE) == record.new
    }

    /// The ID of the store below `folder`, if it has one that can be read.
    pub(super) fn id(&self, folder: &str) -> Option<String> {
        let file = self.file(&format!("{folder}/audit/format")).ok()?;
        let mut text = String::new();
        file.take(FORMAT).read_to_string(&mut text).ok()?;
        // As the collector reads it.
        let id = text.lines().nth(2)?.strip_prefix("store ")?;
        hex(id, 32).then(|| id.to_owned())
    }

    pub(super) fn is_right(&self, path: &str, kind: Kind, ids: (u32, u32), mode: u32) -> Done {
        let facts = self.facts(path)?.ok_or(format!("{path} is missing"))?;
        let fits = self.fits(path, &facts, kind, ids, mode);
        fits.map_err(|odd| format!("{path} {odd}"))
    }

    /// The collector can't start with a store if one of them is something else.
    fn folders_are_right(&self, ids: (u32, u32)) -> Done {
        self.is_right(RECORDS, Kind::Data, ids, 0o700)?;
        self.is_right(EVIDENCE, Kind::Data, ids, 0o700)
    }

    /// Both have to be here and on one mount, or they can't be swapped. What is wrong with
    /// the two folders in a store only matters if it isn't `broken`.
    fn stores_are_ours(&self, ids: (u32, u32), broken: bool) -> Done {
        for (path, kind, ids, mode) in [
            (STORE, Kind::Folder, (0, 0), 0o755),
            (OLD, Kind::Data, (0, 0), 0o755),
            (USAGE, Kind::Data, ids, 0o700),
        ] {
            self.is_right(path, kind, ids, mode)?;
        }
        if !broken {
            self.folders_are_right(ids).map_err(|odd| {
                format!("{odd}. Put that right. If you can't, {BROKEN} begins a new store")
            })?;
        }
        let place = self.folder(PLACE).map_err(why(PLACE))?;
        for path in [STORE, OLD] {
            let name = CString::new(name(path)).map_err(|e| e.to_string())?;
            tree::enter(place.as_fd(), &name).map_err(|e| {
                let e = io::Error::from(e);
                format!("{path} has to be on the same disk as {PLACE}: {e}")
            })?;
        }
        Ok(())
    }

    /// Swaps two empty folders of our own, to see that the filesystem can.
    fn can_swap(&self, record: &Record) -> Done {
        let half = format!("{PLACE}/{}", half_name(record));
        let (one, other) = (format!("{half}/1"), format!("{half}/2"));
        for path in [&half, &one, &other] {
            self.new_folder(&self.at(path)).map_err(why(path))?;
        }
        self.system.before();
        self.exchange(&one, &other, RenameFlags::EXCHANGE)
            .map_err(|e| format!("this filesystem can't swap two folders: {e}"))?;
        self.take_tree(&half, tree::remove).map_err(why(&half))
    }

    /// Renames, or swaps, without following a link and without replacing anything.
    pub(super) fn exchange(&self, one: &str, other: &str, how: RenameFlags) -> Done {
        let done = self.folder(above(one)).and_then(|from| {
            let to = self.folder(above(other))?;
            renameat_with(&from, name(one), &to, name(other), how)?;
            self.system.sync(&from)?;
            self.system.sync(&to)
        });
        done.map_err(why(one))
    }

    fn finish_folder(&self, path: &str, ids: (u32, u32), mode: u32) -> Done {
        self.finish(&self.at(path), ids, mode).map_err(why(path))
    }

    pub(super) fn sync_folder(&self, path: &str) -> Done {
        let folder = self.folder(path);
        folder
            .and_then(|folder| self.system.sync(&folder))
            .map_err(why(path))
    }

    /// Until no launch runs. No new one can begin by now.
    fn wait(&self, end: bool) -> Done {
        let mut waited = Duration::ZERO;
        loop {
            let running = self.system.launches().map_err(why("the launches"))?;
            let names = running.join(", ");
            if running.is_empty() {
                return Ok(());
            }
            if end {
                self.system.before();
                self.system
                    .stop(&[ONE_LAUNCH])
                    .map_err(why("the launches"))?;
                let running = self.system.launches().map_err(why("the launches"))?;
                return match running.is_empty() {
                    true => Ok(()),
                    false => {
                        let names = running.join(", ");
                        Err(format!("these launches could not be ended: {names}"))
                    }
                };
            }
            if waited >= LONGEST {
                return Err(format!("these launches did not end in 21 minutes: {names}"));
            }
            if waited.is_zero() {
                self.system.tell(&format!(
                    "waiting for these launches, 21 minutes at most: {names}. \
                     Until then nobody can start one"
                ));
            }
            self.system.pause(PAUSE);
            waited += PAUSE;
        }
    }

    fn space(&self, lock: &File, ids: (u32, u32)) -> Done<Space> {
        let (records, place) = (self.at(RECORDS), self.at(PLACE));
        let words = ["space".as_ref(), records.as_os_str(), place.as_os_str()];
        let line = match self.said(&words, ids, lock, LOOK)? {
            Ok(line) => line,
            Err(code) => return Err(format!("the collector can't tell the space: {code}")),
        };
        let numbers: Vec<u64> = line.split(' ').map_while(|n| n.parse().ok()).collect();
        let whole = numbers.iter().map(u64::to_string).collect::<Vec<_>>();
        let [free, back, needed] = numbers[..] else {
            return Err(odd_answer(&line));
        };
        if whole.join(" ") != line {
            return Err(odd_answer(&line));
        }
        let all = free.saturating_add(back);
        match needed.checked_sub(all) {
            Some(missing) if missing > 0 => Err(format!(
                "there is too little space for a new store: {missing} bytes are missing. \
                 `ls {OLD}` shows whether there are old stores"
            )),
            _ => Ok(Space {
                give_back: free < needed,
            }),
        }
    }

    /// Makes the new store. The old one is locked until what is returned is dropped.
    fn next_store<'a>(
        &'a self,
        lock: &File,
        half: &str,
        ids: (u32, u32),
        space: &Space,
        broken: bool,
    ) -> Done<(Box<dyn Asked + 'a>, Made)> {
        let paths = [
            self.at(RECORDS),
            self.at(&format!("{half}/audit")),
            self.at(&format!("{half}/evidence")),
            self.at(USAGE),
        ];
        let mut words: Vec<&OsStr> = vec!["next".as_ref()];
        words.extend(paths.iter().map(|path| path.as_os_str()));
        if space.give_back {
            words.push("give-back".as_ref());
        }
        if broken {
            words.push("broken".as_ref());
        }
        self.system.before();
        let failed = why("the collector");
        let mut next = self.system.ask(&words, ids, lock).map_err(&failed)?;
        let line = next.line(LINE, WORK).map_err(&failed)?;
        if line.is_empty() {
            let (_, code) = next.end(LOOK).map_err(&failed)?;
            return Err(match code {
                UNREAD => "the old store can't be read. If it is broken for good, \
                           --old-store-is-broken begins a new one all the same"
                    .to_owned(),
                NO_SPACE => "there is too little space for a new store".to_owned(),
                code => format!("the collector made no new store: {code}"),
            });
        }
        let line = one_line(&line)?;
        let made = match line.split(' ').collect::<Vec<_>>()[..] {
            [id, read @ ("read" | "unread"), kept @ ("kept" | "empty")] if hex(id, 32) => Made {
                id: id.to_owned(),
                read: read == "read",
                allowances_kept: kept == "kept",
            },
            _ => return Err(odd_answer(&line)),
        };
        if !made.read && !broken {
            return Err(odd_answer(&line));
        }
        Ok((next, made))
    }

    fn close(&self, lock: &File, old: &str, ids: (u32, u32)) -> Done {
        let path = format!("{old}/audit");
        self.is_right(&path, Kind::Data, ids, 0o700)?;
        let records = self.at(&path);
        let words = ["close".as_ref(), records.as_os_str()];
        match self.said(&words, ids, lock, WORK)? {
            Ok(line) if line.is_empty() => Ok(()),
            Ok(line) => Err(odd_answer(&line)),
            Err(UNREAD) => Err("it can't be read".to_owned()),
            Err(NO_SPACE) => Err("there is no space".to_owned()),
            Err(code) => Err(format!("the collector could not write it: {code}")),
        }
    }

    /// The whole answer of the collector's program, or the number that it returned.
    pub(super) fn said(
        &self,
        words: &[&OsStr],
        ids: (u32, u32),
        lock: &File,
        within: Duration,
    ) -> Done<Result<String, i32>> {
        let failed = why("the collector");
        let mut asked = self.system.ask(words, ids, lock).map_err(&failed)?;
        let line = asked.line(LINE, within).map_err(&failed)?;
        let (more, code) = asked.end(within).map_err(&failed)?;
        if code != 0 {
            return Ok(Err(code));
        }
        if !more.is_empty() {
            return Err("the collector said more than one line".to_owned());
        }
        match line.is_empty() {
            true => Ok(Ok(String::new())),
            false => one_line(&line).map(Ok),
        }
    }
}

/// The standing units that `wanted` takes, by their names.
fn standing(wanted: impl Fn(&str) -> bool) -> Vec<&'static str> {
    let units = ENTRIES
        .iter()
        .filter(|line| line.1 == Kind::Unit { standing: true });
    let units = units.map(|line| &line.0[UNITS.len()..]);
    units.filter(|unit| wanted(unit)).collect()
}

fn of_collector(unit: &str) -> bool {
    unit.starts_with("zcage-audit")
}

/// What speaks against going on, and otherwise what an administrator should know.
fn settled(unsettled: &Unsettled, broken: bool) -> Done<Vec<String>> {
    let Unsettled {
        open,
        ends,
        damaged,
    } = unsettled;
    if !open.is_empty() {
        return Err(format!(
            "these launches are not over: {}. A restart of the computer ends what still runs",
            open.join(", ")
        ));
    }
    if !ends.is_empty() && !broken {
        return Err(format!(
            "the old store didn't take the end of these launches: {}",
            ends.join(", ")
        ));
    }
    let ends = ends
        .iter()
        .map(|end| format!("the end of a launch goes into the new store: {end}"));
    let damaged = damaged
        .iter()
        .map(|file| format!("nobody will know the end of a launch: {file}"));
    Ok(ends.chain(damaged).collect())
}

fn one_line(line: &[u8]) -> Done<String> {
    let text = std::str::from_utf8(line).ok();
    let text = text.and_then(|text| text.strip_suffix('\n'));
    let plain = |text: &&str| text.bytes().all(|b| (b' '..=b'~').contains(&b));
    text.filter(plain)
        .map(str::to_owned)
        .ok_or("the collector's answer is no line of text".to_owned())
}

pub(super) fn odd_answer(line: &str) -> String {
    format!("the collector's answer {line:?} is not understood")
}

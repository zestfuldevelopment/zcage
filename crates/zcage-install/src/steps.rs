//! The steps of an installation and of taking it away again (SEC-GOV-005, SEC-PLAT-003).
//!
//! **It can be killed anywhere.** Each step is written down and synced before it is taken,
//! nothing is ever half there under its real name, and [`Installer::uninstall`] works from
//! every such state. It removes only what looks as this program would have made it, and
//! names the rest. The design is in `docs/design/zb-m1-artifacts.md`.

use crate::entries::{ACCOUNTS, ENTRIES, FROM_OTHERS, NUMBER, THERE_BEFORE};
mod count;
mod new_store;
mod old_stores;

pub use count::Counted;
pub use new_store::NewStore;
pub(crate) use new_store::WORK;
pub use old_stores::{Inside, Removed, Stored, Stores};

use crate::record::{
    self, BEGUN, Doing, INSTALLED, Kind as Id, NEXT, PLACE, PROGRAMS, Record, TASKS, Thing, WANTS,
    same,
};
use crate::system::System;
use crate::{Kept, Kind, Line, What, all, tree, unpack};
use rustix::fs::{
    AtFlags, Dir, FlockOperation, OFlags, RenameFlags, flock, renameat, renameat_with, unlinkat,
};
use rustix::io::Errno;
use rustix::rand::{GetRandomFlags, getrandom};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{
    DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink,
};
use std::path::{Path, PathBuf};
use zcage_artifacts::{Cpu, List};
use zcage_protocol::setting::{Limits, numbers};

/// Far more than the digests of our own files take.
const SUMS_MOST: u64 = 1 << 16;
/// The normal value of `audit.json`.
const AUDIT: &str = "{\"format\": 1, \"evidence_days\": 30}\n";
const UNITS: &str = "/etc/systemd/system/";

/// Why a command didn't do what it was asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// Nothing was changed.
    Refused(Vec<String>),
    /// What was made is gone again, except for what is named here.
    Failed(String, Left),
    /// It ended in the middle. `uninstall` goes on, and after `new-store` that does too.
    Stuck(String),
}

/// What an uninstall didn't remove.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Left {
    /// Data that stays because it should, also what an unfinished installation made.
    /// Only the removal of data takes it away.
    pub data: Vec<String>,
    /// It has a name of ours and is something else, or is still in use.
    pub other: Vec<String>,
    /// What the stores held at the end. Nothing if there was no question of that.
    pub records: Option<Counted>,
}

pub struct Installer<'a, S: System> {
    /// `/`, and in a test an ordinary folder.
    pub root: &'a Path,
    pub list: &'a List,
    pub cpu: Cpu,
    pub system: &'a S,
}

/// Where an administrator has the files, and the digest of `sums` from another place.
pub struct Sources<'a> {
    pub build: &'a Path,
    pub downloads: &'a Path,
    pub sums: &'a str,
}

/// The name in `sums` and the SHA-256 of each program and unit.
type Sums = BTreeMap<String, String>;
/// A record and the SHA-256 of its file.
type Found = (Record, String);
type Done<T = ()> = Result<T, String>;

fn refused<T>(why: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Refused(vec![why.into()]))
}

fn why(path: &str) -> impl Fn(io::Error) -> String {
    move |e| format!("{path}: {e}")
}

fn line_of(path: &str) -> Option<&'static Line> {
    ENTRIES.iter().find(|line| line.0 == path)
}

fn above(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(above, _)| above)
}

fn name(path: &str) -> &str {
    &path[above(path).len() + 1..]
}

/// The kernel met a link, or something else that is no folder.
fn no_folder(e: &io::Error) -> bool {
    matches!(Errno::from_io_error(e), Some(Errno::LOOP | Errno::NOTDIR))
}

fn below(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|p| p.starts_with('/'))
}

/// Units make these when they start, and take the sockets away when they stop.
fn of_units(path: &str) -> bool {
    path.starts_with("/run/")
}

/// Every unit was in its place before one was started, or could start at a boot. So from
/// then on one that is something else was ours, and before that it can be somebody else's.
fn started(record: &Record) -> bool {
    let may_run = |path| of_units(path) || below(path, WANTS);
    let mut made = record.made.iter();
    made.any(|thing| matches!(thing, Thing::Path(path) if may_run(path)))
}

/// The name of a program or unit in `sums`.
fn name_in_sums(line: &Line) -> Option<String> {
    let name = line.0.rsplit('/').next()?;
    match line.1 {
        Kind::Program => Some(name.to_owned()),
        Kind::Unit { .. } => Some(format!("units/{name}")),
        _ => None,
    }
}

/// `sha256sum` writes this form too. It has exactly our programs and units.
pub fn sums(text: &[u8]) -> Done<Sums> {
    let text = std::str::from_utf8(text).map_err(|_| "sums is no text".to_owned())?;
    let mut sums = Sums::new();
    for line in text.lines() {
        let (digest, name) = line.split_once("  ").ok_or("sums has another form")?;
        let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        if digest.len() != 64 || !digest.bytes().all(hex) {
            return Err(format!("sums has no digest for {name:?}"));
        }
        if sums.insert(name.to_owned(), digest.to_owned()).is_some() {
            return Err(format!("sums has {name:?} twice"));
        }
    }
    let wanted: BTreeSet<String> = ENTRIES.iter().filter_map(name_in_sums).collect();
    let found: BTreeSet<String> = sums.keys().cloned().collect();
    match wanted.symmetric_difference(&found).next() {
        Some(name) if wanted.contains(name) => Err(format!("sums lacks {name:?}")),
        Some(name) => Err(format!("sums has {name:?}, which is not on the list")),
        None => Ok(sums),
    }
}

/// What an installation writes into a setting. Another file has none.
fn normal(path: &str) -> Option<String> {
    match path {
        Limits::PATH => Some(Limits::NORMAL.text()),
        "/etc/zcage/audit.json" => Some(AUDIT.to_owned()),
        _ => None,
    }
}

/// Whether an administrator's settings can be used. Another file is never one.
fn setting(path: &str, text: &[u8]) -> bool {
    match path {
        Limits::PATH => Limits::parse(text).is_some(),
        "/etc/zcage/audit.json" => numbers(text).is_some_and(|all| {
            let days = all.get("evidence_days");
            all.len() == 2
                && all.get("format") == Some(&1)
                && days.is_some_and(|days| (1..=3650).contains(days))
        }),
        _ => false,
    }
}

fn put_back(folder: &str) -> String {
    let say = no_folder_at(folder);
    format!("{say}, so nothing in it can be removed. Put the folder back, and then run uninstall")
}

fn no_folder_at(path: &str) -> String {
    format!("{path} is no folder")
}

/// Without its record nobody can say what belongs to an installation.
fn no_record(odd: String) -> String {
    format!(
        "{odd}. Put the record back. Without it, remove by hand what `zcage-install list` names, \
         but not what it marks as data: {} stay with all that is in them, and so does the \
         account {}, which owns records",
        data_folders().join(" and "),
        ACCOUNTS[0]
    )
}

/// The folders that hold all data. No other listed folder above them is kept.
fn data_folders() -> Vec<&'static str> {
    let folders = ENTRIES.iter().filter(|line| line.4 == Kept::Yes);
    let folders = folders.filter(|line| line_of(above(line.0)).is_none());
    folders.map(|line| line.0).collect()
}

/// A folder of data, which an ordinary uninstall keeps.
fn is_store(line: &Line) -> bool {
    line.1 == Kind::Data && line.4 == Kept::Yes
}

/// What an uninstall that keeps the data still has in its record that is its own.
fn of_data(thing: &Thing) -> bool {
    match thing {
        Thing::Path(path) => line_of(path).is_some_and(|line| line.4 == Kept::Yes),
        Thing::Account(..) => true,
    }
}

/// Whether one of `said` begins with `name` and says something about it.
fn is_named(said: &[String], name: &str) -> bool {
    let about = |l: &String| {
        l.strip_prefix(name)
            .is_some_and(|rest| rest.starts_with([' ', ':']))
    };
    said.iter().any(about)
}

/// Nobody knows whether it is needed after all, so the advice is never to delete it.
fn move_away(path: &str) -> String {
    format!("Move {path} away, keep it, and then run uninstall")
}

/// Another list has other digests and folders, so nothing would look like ours.
fn same_list(record: &Record) -> Result<(), Stop> {
    match record.list {
        NUMBER => Ok(()),
        list => refused(format!(
            "this program has list {NUMBER}. Only the one with list {list} can go on"
        )),
    }
}

/// What finishes this command, for another one that can't begin before.
fn go_on_with(begun: &Record) -> String {
    match (begun.doing, &begun.old) {
        (Doing::NewStore, _) => "a new store was not finished. Run new-store again".to_owned(),
        (Doing::RemoveStore, Some(old)) => {
            format!("an old store was not removed to its end. Run remove-store {old} again")
        }
        _ => "an earlier command did not finish. Run uninstall first".to_owned(),
    }
}

fn may_go_on(running: &[String], end: bool) -> Result<(), Stop> {
    if running.is_empty() || end {
        return Ok(());
    }
    let names = running.iter();
    let running = names.map(|name| format!("the launch {name} is running"));
    Err(Stop::Refused(running.collect()))
}

impl<S: System> Installer<'_, S> {
    /// Installs everything on the list. If it returns an error, nothing of it is there,
    /// or the error names what is.
    pub fn install(&self, from: &Sources) -> Result<(), Stop> {
        let lacks = self.system.lacks();
        if !lacks.is_empty() {
            return Err(Stop::Refused(lacks));
        }
        let (text, sums) = self.source_sums(from).or_else(refused)?;
        let there = self.place_is_there();
        let there = there.or_else(|why| self.no_place(why, no_folder_at))?;
        let held = match there {
            true => Some(self.lock().or_else(refused)?),
            false => None,
        };
        let (problems, old) = self.obstacles().or_else(refused)?;
        if !problems.is_empty() {
            return Err(Stop::Refused(problems));
        }
        let begins = self.begins_stores(old.as_ref().map(|old| &old.0))?;
        let mut random = [0; 16];
        getrandom(&mut random, GetRandomFlags::empty()).or_else(|e| refused(e.to_string()))?;
        let mut record = Record {
            doing: Doing::Install,
            list: NUMBER,
            random: random.iter().map(|b| format!("{b:02x}")).collect(),
            sums: from.sums.to_owned(),
            kept: match &old {
                Some(old) => self.kept(&old.0).or_else(refused)?,
                None => Vec::new(),
            },
            // Where this installation begins the stores, nothing ran on them. Also where
            // one isn't there: an earlier installation may have been killed before it
            // made that one.
            never_ran: old
                .as_ref()
                .is_none_or(|old| old.0.never_ran && (begins || self.stores_are_untouched())),
            over: old.map(|(_, digest)| digest),
            made: Vec::new(),
            new: None,
            old: None,
        };
        let lock = match held {
            Some(lock) => lock,
            None => {
                self.system.before();
                // Two at once: only one of them makes it.
                let mut new = DirBuilder::new();
                let made = new.mode(0o755).create(self.at(PLACE));
                made.map_err(why(PLACE)).or_else(refused)?;
                let lock = self.lock().map_err(|why| self.stuck(why))?;
                record.made.push(Thing::Path(PLACE));
                lock
            }
        };
        let made = match there {
            true => Ok(()),
            // Whatever the caller's `umask` is.
            false => {
                let set = self.finish(&self.at(PLACE), (0, 0), 0o755);
                set.map_err(why(PLACE))
                    .and_then(|()| self.sync_above(PLACE))
            }
        };
        // What this run has put into place, known without the record.
        let mut placed = Vec::new();
        let made = made.and_then(|()| self.begin(&record, None));
        let init = begins.then_some(&lock);
        let made =
            made.and_then(|()| self.make(&mut record, from, (&text, &sums), init, &mut placed));
        let done = match made {
            Ok(()) => Ok(()),
            // Only the sync of the last step failed. Its record is needed from here on.
            Err(why) if self.is_whole(&record) => Err(self.stuck(format!(
                "{why}. zcage is installed, but it may be half there after a power cut. \
                 Run uninstall, and then install it again"
            ))),
            Err(why) => {
                // Once something may have run on a store, this run's memory of having
                // made it says nothing about what is in it.
                if placed.iter().any(|path| below(path, WANTS)) {
                    placed.clear();
                }
                match self.clean(&mut record, &placed, &lock) {
                    Ok(left) => Err(Stop::Failed(why, left)),
                    Err(then) => Err(self.stuck(format!("{why}, and then {then}"))),
                }
            }
        };
        drop(lock);
        done
    }

    /// Takes away what an installation or an unfinished command left. The data stays
    /// unless `data` is set. Running launches are ended only if `launches` is.
    pub fn uninstall(&self, data: bool, launches: bool) -> Result<Left, Stop> {
        let there = self.place_is_there();
        if !there.or_else(|why| self.no_place(why, put_back))? {
            self.nothing_is_there(false)?;
            return Ok(Left::default());
        }
        let lock = self.lock().or_else(refused)?;
        let mut left = self.take_away(data, launches, &lock)?;
        self.name_the_rest(&mut left);
        Ok(left)
    }

    /// [`Installer::uninstall`], when [`PLACE`] is there and locked.
    fn take_away(&self, data: bool, launches: bool, lock: &File) -> Result<Left, Stop> {
        self.next_is_ours().or_else(refused)?;
        let running = self.system.launches().map_err(why("the launches"));
        let running = running.or_else(refused)?;
        let stuck = |why| self.stuck(why);
        let mut left = Left::default();
        // From then on nothing is a refusal any more.
        let mut changed = false;
        // What this command has finished of an earlier one.
        let mut finished = None;
        // Which stores go is said once.
        let mut told = false;
        let begun = self.record(BEGUN).map_err(no_record);
        if let Some(mut record) = begun.or_else(refused)? {
            // This command can replace or remove it. Which of the two records is the
            // stranger comes before anything about `--remove-data`.
            let older = self.older(&record).or_else(refused)?;
            if record.doing == Doing::Remove && !data {
                return refused("half of the data may be gone, so only --remove-data goes on");
            }
            // Also a killed uninstall can have left programs, with the digests of its list.
            same_list(&record)?;
            may_go_on(&running, launches)?;
            changed = true;
            if matches!(record.doing, Doing::NewStore | Doing::RemoveStore) {
                self.look(&[older.as_ref()])?;
                // Nothing of the installation was changed. Of the two stores only one that
                // is new and not in use goes, and then this is an ordinary uninstall.
                match record.doing {
                    Doing::NewStore => self.no_new_store(&record),
                    _ => self
                        .tell_part_removed(&record)
                        .and_then(|()| self.no_removed_store(&record)),
                }
                .map_err(stuck)?;
                self.system.before();
                self.take_begun(&record).map_err(stuck)?;
            } else {
                // With `data`, that of an earlier installation goes in the same command.
                self.look(&[Some(&record), older.as_ref().filter(|_| data)])?;
                if data {
                    self.tell_what_goes(&record);
                    told = true;
                }
                self.close_helper(&record, launches)?;
                let doing = record.doing;
                left = self.clean(&mut record, &[], lock).map_err(stuck)?;
                let gone = self.facts(PLACE).map_err(stuck)?.is_none();
                let waits = self.facts(BEGUN).map_err(stuck)?.is_some();
                if gone || waits || doing == Doing::Remove {
                    return Ok(left);
                }
            }
            finished = Some(record);
        }
        let known = |(record, digest): &Found| match &finished {
            // Its own record is there now, or else the one that was beside it.
            Some(ended) if ended.doing == Doing::Uninstall => record == ended,
            Some(ended) => ended.over.as_ref() == Some(digest),
            None => true,
        };
        let found = self.read(INSTALLED).and_then(|found| match found {
            Some(found) if !known(&found) => Err(format!("{INSTALLED} is another record")),
            found => Ok(found),
        });
        let mut record = match found {
            Ok(Some((record, digest))) => Record {
                over: Some(digest),
                ..record
            },
            Err(odd) if changed => {
                if !left.other.contains(&odd) {
                    left.other.push(odd);
                }
                return Ok(left);
            }
            Err(odd) => return refused(no_record(odd)),
            // What else is left was named.
            Ok(None) if changed => {
                if !left.data.is_empty() {
                    left.other
                        .push(no_record(format!("{INSTALLED} is missing")));
                }
                return Ok(left);
            }
            // Nothing was made yet, or nothing is left but the folder.
            Ok(None) => {
                self.nothing_is_there(true)?;
                self.last(&mut left).map_err(stuck)?;
                return Ok(left);
            }
        };
        if record.doing == Doing::Uninstall && !data {
            if !changed {
                left.data = self.data().or_else(refused)?;
                // A kill while a record was begun leaves this.
                self.take_next(&mut left).map_err(stuck)?;
            }
            return Ok(left);
        }
        let late = |stop| match stop {
            Stop::Refused(why) if changed => stuck(why.join(", ")),
            stop => stop,
        };
        match record.doing {
            // Only data is left, and that has no digests. From here on it is this list's
            // removal, so that this program can go on with it after a kill.
            Doing::Uninstall => record.list = NUMBER,
            _ => same_list(&record).map_err(late)?,
        }
        may_go_on(&running, launches).map_err(late)?;
        self.look(&[Some(&record)]).map_err(late)?;
        // That installation is taken away. Only its data and accounts are still its own, so
        // a unit or a folder that somebody has made since is not.
        if record.doing == Doing::Uninstall {
            record.kept.retain(of_data);
            record.made.retain(of_data);
        } else {
            // A whole installation: something can have run.
            record.never_ran = false;
        }
        if data && !told {
            self.tell_what_goes(&record);
        }
        self.close_helper(&record, launches).map_err(late)?;
        record.doing = if data {
            Doing::Remove
        } else {
            Doing::Uninstall
        };
        self.begin(&record, None).map_err(stuck)?;
        let more = self.clean(&mut record, &[], lock).map_err(stuck)?;
        left.other.extend(more.other);
        left.data = more.data;
        left.records = more.records.or(left.records);
        Ok(left)
    }

    /// What is not as the list and the record say. Nothing is changed.
    pub fn check(&self) -> Done<Vec<String>> {
        match (self.record(BEGUN)?, self.record(INSTALLED)?) {
            (Some(_), _) => Ok(vec!["a command did not finish".to_owned()]),
            (None, Some(record)) if record.doing == Doing::Install => self.differences(&record),
            (None, record) => {
                let mut said = vec!["zcage is not installed".to_owned()];
                // Without a record, nothing says that this is all.
                if record.is_none() {
                    let found = self.survey(|line| line.0 != PLACE)?.into_iter();
                    let found = found.chain(self.accounts_there()?);
                    said.extend(found.map(|name| format!("{name} is there")));
                }
                Ok(said)
            }
        }
    }

    /// Whether anything is at `path`. It also looks through a link above it, because it
    /// only names what it finds.
    fn seen(&self, path: &str) -> Done<bool> {
        match fs::symlink_metadata(self.at(path)) {
            Ok(_) => Ok(true),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                Ok(false)
            }
            Err(e) => Err(why(path)(e)),
        }
    }

    /// Everything of the list that is there and that `about` asks for, and whatever has a
    /// name under which something is half made.
    fn survey(&self, about: impl Fn(&Line) -> bool) -> Done<Vec<String>> {
        let mut found = Vec::new();
        for line in ENTRIES.iter().filter(|line| about(line)) {
            if self.seen(line.0)? {
                found.push(line.0.to_owned());
            }
        }
        for folder in ENTRIES.iter().map(|l| above(l.0)).collect::<BTreeSet<_>>() {
            let entries = match fs::read_dir(self.at(folder)) {
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    continue;
                }
                entries => entries.map_err(why(folder))?,
            };
            for entry in entries {
                let name = entry.map_err(why(folder))?.file_name();
                if let Some(name) = name.to_str().filter(|name| name.starts_with(HALF)) {
                    found.push(format!("{folder}/{name}"));
                }
            }
        }
        Ok(found)
    }

    /// Which of our group and accounts there are, whatever their numbers.
    fn accounts_there(&self) -> Done<Vec<String>> {
        let mut found: Vec<String> = Vec::new();
        for (kind, account) in record::accounts() {
            let there = self.system.number(kind, account).map_err(why(account))?;
            if there.is_some() && !found.iter().any(|f| f == account) {
                found.push(account.to_owned());
            }
        }
        Ok(found)
    }

    /// **Without a record, nothing missing shows that all is gone.** So everything on the
    /// list and our accounts are looked for. If any is there, or [`PLACE`] has something
    /// in it, this refuses and nothing is changed.
    fn nothing_is_there(&self, place: bool) -> Result<(), Stop> {
        let mut found = self.survey(|line| line.0 != PLACE).or_else(refused)?;
        found.extend(self.accounts_there().or_else(refused)?);
        if found.is_empty() {
            // Also our own removal of the records can leave this.
            if place && !self.place_is_empty().or_else(refused)? {
                return refused(format!(
                    "{PLACE} is not empty. Move away what is in it, and then run uninstall"
                ));
            }
            return Ok(());
        }
        let first = no_record(format!(
            "{INSTALLED} is missing. If a removal with --remove-data named what is there, \
             remove that by hand"
        ));
        let found = found.into_iter().map(|name| format!("{name} is there"));
        Err(Stop::Refused([first].into_iter().chain(found).collect()))
    }

    /// Names whatever of ours is there, isn't kept data and isn't named yet. **So each run
    /// says it,** also the one after a kill that came between the last step and the answer.
    fn name_the_rest(&self, left: &mut Left) {
        // If nothing is said to stay, then nothing of ours may stay without a name.
        let all = left.data.is_empty();
        // With its record, it waits for processes to end.
        let waits = !matches!(self.facts(BEGUN), Ok(None));
        let found = self.survey(|line| line.0 != PLACE && (all || line.4 == Kept::No));
        let found = found.and_then(|found| Ok((found, self.accounts_there()?)));
        let (found, accounts) = match found {
            Ok(found) => found,
            // The command has done its work, so this is only said.
            Err(why) => return left.other.push(why),
        };
        for path in found {
            if !is_named(&left.other, &path) {
                left.other.push(format!("{path} is there"));
            }
        }
        // Kept data has its accounts. The tasks' account is only kept for a process.
        for account in accounts {
            let kept = !all && account != TASKS;
            let waiting = waits && account == TASKS;
            if !kept && !waiting && !is_named(&left.other, &account) {
                left.other.push(format!("{account} is there"));
            }
        }
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    /// Of the thing itself and not of what a link names. If one of our own folders is
    /// something else by now, nothing below it is ours.
    fn facts(&self, path: &str) -> Done<Option<Metadata>> {
        for (at, _) in path.match_indices('/').skip(1) {
            let above = &path[..at];
            match fs::symlink_metadata(self.at(above)) {
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Ok(facts) if facts.is_dir() => {}
                Ok(_) if THERE_BEFORE.iter().any(|b| *b == above || below(b, above)) => {
                    return Err(no_folder_at(above));
                }
                Ok(_) => return Ok(None),
                Err(e) => return Err(why(above)(e)),
            }
        }
        match fs::symlink_metadata(self.at(path)) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            facts => facts.map(Some).map_err(why(path)),
        }
    }

    /// The system's folders and everything above them, each with what it is now. If one is
    /// something else, nothing below it is looked at.
    fn system_folders(&self) -> Done<Vec<(&'static str, Option<Metadata>)>> {
        let above = |path: &'static str| path.match_indices('/').map(move |(at, _)| &path[..at]);
        let folders = THERE_BEFORE
            .iter()
            .flat_map(|path| above(path).chain([*path]));
        let mut found: Vec<(_, Option<Metadata>)> = Vec::new();
        // The first is the top itself.
        for at in folders.collect::<BTreeSet<_>>().into_iter().skip(1) {
            let behind = |(folder, facts): &(&str, Option<Metadata>)| {
                below(at, folder) && facts.as_ref().is_some_and(|facts| !facts.is_dir())
            };
            if !found.iter().any(behind) {
                found.push((at, self.facts(at)?));
            }
        }
        Ok(found)
    }

    /// Which of them are something else than a folder. One that is missing is not.
    fn no_folders(&self) -> Done<Vec<&'static str>> {
        let found = self.system_folders()?.into_iter();
        let odd = found.filter(|(_, facts)| facts.as_ref().is_some_and(|f| !f.is_dir()));
        Ok(odd.map(|(at, _)| at).collect())
    }

    /// **What is behind a link in place of a system's folder may still be ours,** because an
    /// administrator can have moved it. Without the record nobody would know. So nothing is
    /// changed until the folder is back, if anything in `records` belongs into it.
    fn look(&self, records: &[Option<&Record>]) -> Result<(), Stop> {
        let mut odd = self.no_folders().or_else(refused)?;
        odd.retain(|folder| {
            records.iter().flatten().any(|record| {
                let mut paths = record.all().filter_map(|thing| match thing {
                    Thing::Path(path) => Some(path),
                    Thing::Account(..) => None,
                });
                // If we made it, it is one of our own folders.
                let ours = *folder == WANTS && record.all().any(|t| t == Thing::Path(WANTS));
                !ours && paths.any(|path| below(path, folder))
            })
        });
        match odd.is_empty() {
            true => Ok(()),
            false => Err(Stop::Refused(odd.into_iter().map(put_back).collect())),
        }
    }

    /// [`PLACE`] can't be used, perhaps because of a folder above it.
    fn no_place<T>(&self, why: String, say: fn(&str) -> String) -> Result<T, Stop> {
        match self.no_folders().or_else(refused)? {
            odd if odd.is_empty() => refused(why),
            odd => Err(Stop::Refused(odd.into_iter().map(say).collect())),
        }
    }

    /// A system's folder can also become something else in the middle of a command. Then the
    /// record stays, and the next `uninstall` goes on when the folder is back.
    fn stuck(&self, why: String) -> Stop {
        let odd = self.no_folders().unwrap_or_default().into_iter();
        let why = [why].into_iter().chain(odd.map(put_back));
        Stop::Stuck(why.collect::<Vec<_>>().join(". "))
    }

    /// **The one way to a folder that something is read in or removed from.** The kernel
    /// follows no link at any part of `path` and takes nothing but a folder.
    fn folder(&self, path: &str) -> io::Result<File> {
        tree::open(self.root, path, OFlags::DIRECTORY)
    }

    /// A plain file, in the same way. Nothing waits for a pipe.
    fn file(&self, path: &str) -> io::Result<File> {
        let file = tree::open(self.root, path, OFlags::NONBLOCK)?;
        match file.metadata()?.is_file() {
            true => Ok(file),
            false => Err(io::Error::other("it is no plain file")),
        }
    }

    fn text(&self, path: &str) -> io::Result<Vec<u8>> {
        let mut text = Vec::new();
        self.file(path)?.read_to_end(&mut text)?;
        Ok(text)
    }

    /// Whether a folder has anything in it but `known`.
    fn has_more(&self, path: &str, known: &[&str]) -> io::Result<bool> {
        let other = |name: &Vec<u8>| !known.iter().any(|k| k.as_bytes() == name);
        Ok(self.names(path)?.iter().any(other))
    }

    /// The names in a folder.
    fn names(&self, path: &str) -> io::Result<Vec<Vec<u8>>> {
        let mut names = Vec::new();
        for entry in Dir::read_from(self.folder(path)?)? {
            let name = entry?.file_name().to_bytes().to_vec();
            if name != b"." && name != b".." {
                names.push(name);
            }
        }
        Ok(names)
    }

    /// Whether a store holds anything that the collector's `init` doesn't leave there, also
    /// one that was killed. **No record goes into what passes here:** the audit store
    /// writes records into `segment-…`, and evidence, usage and launches are files of
    /// their own.
    fn more_than_init(&self, path: &str) -> io::Result<bool> {
        match path {
            STORE => {
                if self.has_more(path, &MADE_BY_INIT)? {
                    return Ok(true);
                }
                // A new part of the log is made under the same name as `format`, so the
                // content is looked at too.
                for name in self.names(path)? {
                    let file = self.file(&format!("{path}/{}", String::from_utf8_lossy(&name)))?;
                    let mut text = Vec::new();
                    file.take(FORMAT_MOST + 1).read_to_end(&mut text)?;
                    let format =
                        text.starts_with(FORMAT_BEGINS) || FORMAT_BEGINS.starts_with(&text);
                    if !format || text.len() as u64 > FORMAT_MOST {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            // One key, perhaps not whole yet. A second one is somebody's work.
            KEYS => {
                let mut keys = BTreeSet::new();
                for name in self.names(path)? {
                    let name = name.strip_suffix(b".new").unwrap_or(&name);
                    if name == b"current" {
                        continue;
                    }
                    let id = name.strip_prefix(b"key-");
                    if !id.is_some_and(|id| id.len() == 32 && id.iter().all(u8::is_ascii_hexdigit))
                    {
                        return Ok(true);
                    }
                    keys.insert(name.to_vec());
                }
                Ok(keys.len() > 1)
            }
            _ => self.has_more(path, &[]),
        }
    }

    /// Removes one file, link or empty folder.
    fn unlink(&self, path: &str, flags: AtFlags) -> io::Result<()> {
        let folder = self.folder(above(path))?;
        unlinkat(&folder, name(path), flags)?;
        self.system.sync(&folder)
    }

    /// Whether the last step of an installation was taken.
    fn is_whole(&self, record: &Record) -> bool {
        let installed = self.record(INSTALLED).ok().flatten();
        matches!(self.facts(BEGUN), Ok(None)) && installed.as_ref() == Some(record)
    }

    /// Held until the file is closed, also by a kill.
    fn lock(&self) -> Done<File> {
        let at = self.at(PLACE);
        let locked = self.folder(PLACE).and_then(|file| {
            flock(&file, FlockOperation::NonBlockingLockExclusive)?;
            // Another command may have removed it in between.
            let (held, there) = (file.metadata()?, fs::symlink_metadata(&at)?);
            match (held.dev(), held.ino()) == (there.dev(), there.ino()) {
                true => Ok(file),
                false => Err(ErrorKind::NotFound.into()),
            }
        });
        locked.map_err(|e| format!("another command is working in {PLACE}: {e}"))
    }

    /// Whether [`PLACE`] is there. It says what may be removed, so nobody else's is used.
    fn place_is_there(&self) -> Done<bool> {
        let Some(facts) = self.facts(PLACE)? else {
            return Ok(false);
        };
        let owner = self.system.owner(&self.at(PLACE), &facts);
        // A kill can come before its mode is set.
        match facts.is_dir() && owner == (0, 0) && facts.mode() & 0o7777 & !0o755 == 0 {
            true => Ok(true),
            false => {
                let right = "It has to be a folder with the owner root:root and the mode 755";
                Err(format!("{PLACE} is not ours. {right}"))
            }
        }
    }

    /// A kill can leave a file there, with any content and before its owner and mode are
    /// set. Then it has the caller's group, and only root can use it.
    fn next_is_ours(&self) -> Done {
        let Some(facts) = self.facts(NEXT)? else {
            return Ok(());
        };
        let owner = self.system.owner(&self.at(NEXT), &facts);
        let most = if owner.1 == 0 { 0o644 } else { 0o600 };
        match facts.is_file() && owner.0 == 0 && facts.mode() & 0o7777 & !most == 0 {
            true => Ok(()),
            false => Err(format!("{NEXT} is something else. Move it away")),
        }
    }

    /// Whether nothing is in [`PLACE`] but what a kill can leave.
    fn place_is_empty(&self) -> Done<bool> {
        let more = self.has_more(PLACE, &[name(NEXT)]).map_err(why(PLACE))?;
        Ok(!more)
    }

    fn record(&self, path: &str) -> Done<Option<Record>> {
        Ok(self.read(path)?.map(|(record, _)| record))
    }

    fn read(&self, path: &str) -> Done<Option<Found>> {
        let Some(facts) = self.facts(path)? else {
            return Ok(None);
        };
        self.fits(path, &facts, Kind::Text, (0, 0), 0o644)
            .map_err(|odd| format!("{path} {odd}"))?;
        let text = self.text(path).map_err(why(path))?;
        let record = Record::parse(&text).map_err(|odd| format!("{path}: {odd}"))?;
        // It gets its name only when it is whole. So unlike `begun`, a cut line or a
        // missing one isn't what a kill leaves.
        if path == INSTALLED {
            // Only these two end with one.
            if !matches!(record.doing, Doing::Install | Doing::Uninstall) {
                return Err(format!("{path} says something else than ours"));
            }
            if !text.ends_with(b"\n") {
                return Err(format!("{path} ends in the middle of a line"));
            }
            if record.doing == Doing::Install && record.list == NUMBER && lacks_a_line(&record) {
                return Err(format!("{path} lacks a line"));
            }
        }
        let digest = unpack::digest(&text[..]).map_err(why(path))?;
        Ok(Some((record, digest)))
    }

    /// The record that `begun` was written beside. **It is there with exactly that content,
    /// or there was none and there is none now.** Anything else isn't ours, and this command
    /// would replace or remove it, or leave data without a name.
    fn older(&self, begun: &Record) -> Done<Option<Record>> {
        // A removal takes this record away right before its own, which has all of its lines.
        let removal = begun.doing == Doing::Remove;
        let odd = match self.read(INSTALLED) {
            Ok(None) if removal || begun.over.is_none() => return Ok(None),
            Ok(None) => format!("{INSTALLED} is missing"),
            Ok(Some((older, digest))) if begun.over.as_ref() == Some(&digest) => {
                return Ok(Some(older));
            }
            // Either can be the stranger. Without `begun`, data goes only with --remove-data,
            // and without `installed` it could go with a plain uninstall. The `begun` of a
            // command about a store lists nothing that was there, so it needs the record back.
            Ok(Some(_)) if !matches!(begun.doing, Doing::NewStore | Doing::RemoveStore) => {
                return Err(format!(
                    "{INSTALLED} is another record than the one that {BEGUN} was begun beside. {}",
                    move_away(BEGUN)
                ));
            }
            Ok(Some(_)) => format!("{INSTALLED} is another record"),
            Err(odd) => odd,
        };
        Err(match removal || begun.over.is_none() {
            true => format!("{odd}. {BEGUN} doesn't need it. {}", move_away(INSTALLED)),
            false => {
                let needs = no_record(format!("{odd}. {BEGUN} needs the one that was there"));
                let next = match begun.doing {
                    Doing::NewStore => "Once it is back, run new-store or uninstall".to_owned(),
                    Doing::RemoveStore => {
                        "Once it is back, run remove-store or uninstall".to_owned()
                    }
                    _ => format!("{BEGUN} lists what was there, with the numbers of its owners"),
                };
                format!("{needs}. {next}")
            }
        })
    }

    fn source_sums(&self, from: &Sources) -> Done<(Vec<u8>, Sums)> {
        let mut text = Vec::new();
        let file = unpack::plain(&from.build.join("sums")).map_err(why("sums"))?;
        let read = file.take(SUMS_MOST).read_to_end(&mut text);
        read.map_err(why("sums"))?;
        if unpack::digest(&text[..]).map_err(why("sums"))? != from.sums {
            return Err("sums has another digest than the one that was given".to_owned());
        }
        let sums = sums(&text)?;
        Ok((text, sums))
    }

    /// Everything that speaks against an installation, and the record of kept data.
    fn obstacles(&self) -> Done<(Vec<String>, Option<Found>)> {
        let mut problems = Vec::new();
        // Its range would be given out again, with each of the numbers free.
        let kept = self.record(INSTALLED).ok().flatten();
        let range = kept.and_then(|kept| kept.number(Id::UserIds, TASKS));
        let survivors = self.system.survivors(range).map_err(why("the processes"))?;
        if !survivors.is_empty() {
            let who = survivors.join(", ");
            problems.push(format!("{TASKS} is still used by {who}"));
        }
        let mut odd = false;
        for (at, facts) in self.system_folders()? {
            match facts {
                None if at == WANTS => {}
                None => problems.push(format!("{at} is missing")),
                Some(facts) => {
                    let owner = self.system.owner(&self.at(at), &facts);
                    if !facts.is_dir() {
                        odd = true;
                        problems.push(no_folder_at(at));
                    } else if owner.0 != 0 || facts.mode() & 0o022 != 0 {
                        problems.push(format!("others can change {at}"));
                    }
                }
            }
        }
        // Nothing can be said about what is below it.
        if odd {
            return Ok((problems, None));
        }
        if self.facts(BEGUN)?.is_some() {
            let begun = self.record(BEGUN).ok().flatten();
            problems.push(match &begun {
                Some(begun) => go_on_with(begun),
                None => "an earlier command did not finish. Run uninstall first".to_owned(),
            });
            return Ok((problems, None));
        }
        problems.extend(self.next_is_ours().err());
        let found = self.read(INSTALLED).map_err(no_record)?;
        let old = found.as_ref().map(|(old, _)| old);
        match old {
            Some(old) if old.doing != Doing::Uninstall => {
                problems.push("zcage is installed already".to_owned());
                return Ok((problems, None));
            }
            // Going back would bring back what was withdrawn since.
            Some(old) if old.list > NUMBER => {
                let list = old.list;
                problems.push(format!("the data is from the newer list {list}"));
            }
            Some(_) => {}
            None if self.facts(PLACE)?.is_some() => {
                // What `uninstall` would answer, so that the two send nobody in a circle.
                match self.nothing_is_there(true) {
                    Err(Stop::Refused(why)) => problems.extend(why),
                    _ => problems.push(format!("{PLACE} is there already. Run uninstall first")),
                }
                return Ok((problems, None));
            }
            None => {}
        }
        for &(path, kind, owner, mode, kept) in ENTRIES {
            if path == INSTALLED || below(path, PROGRAMS) {
                continue;
            }
            // Only what the record of kept data has is taken over.
            let listed =
                old.filter(|old| kept == Kept::Yes && old.all().any(|t| t == Thing::Path(path)));
            match (self.facts(path)?, listed) {
                // A store is never made anew where one should be.
                (None, Some(_)) => problems.push(format!("{path} is missing beside kept data")),
                (None, None) => {}
                (Some(facts), Some(old)) => {
                    let fits = self.ids(old, owner).ok_or("has no known owner");
                    let fits = fits.and_then(|ids| self.fits(path, &facts, kind, ids, mode));
                    if let Err(odd) = fits {
                        problems.push(format!("{path} {odd}"));
                    } else if kind == Kind::Text {
                        let text = self.text(path).map_err(why(path))?;
                        if !setting(path, &text) {
                            problems.push(format!("{path} can't be used"));
                        }
                    }
                }
                (Some(_), None) => problems.push(format!("{path} is there already")),
            }
        }
        for (kind, name) in record::accounts() {
            let there = self.system.number(kind, name).map_err(why(name))?;
            let old = old.and_then(|old| old.number(kind, name));
            match (there, old) {
                // An uninstall keeps these. The tasks' only if a process survived.
                (None, Some(_)) if name != TASKS => {
                    problems.push(format!("{name} is missing beside kept data"));
                }
                (None, _) => {}
                (Some(id), Some(old)) if id == old => {}
                (Some(_), _) => problems.push(format!("{name} is there already")),
            }
        }
        Ok((problems, found))
    }

    /// What of `old` is still there. [`Installer::obstacles`] has looked at all of it.
    fn kept(&self, old: &Record) -> Done<Vec<Thing>> {
        let mut kept = Vec::new();
        for thing in old.all() {
            let stays = match thing {
                Thing::Path(path) => line_of(path).is_some_and(|line| line.4 == Kept::Yes),
                Thing::Account(kind, name, _) => {
                    let number = self.system.number(kind, name);
                    number.map_err(why(name))?.is_some()
                }
            };
            if stays {
                kept.push(thing);
            }
        }
        Ok(kept)
    }

    /// Fails unless the record at `path` is `record`, as a whole.
    fn is_still(&self, path: &str, record: Option<&Record>) -> Done {
        match (self.record(path)?, record) {
            (found, record) if found.as_ref() == record => Ok(()),
            (None, _) => Err(format!("{path} is missing")),
            (Some(_), _) => Err(format!("{path} is another record")),
        }
    }

    /// Writes the beginning of a record. It appears as a whole, and takes the place of
    /// `before`.
    fn begin(&self, record: &Record, before: Option<&Record>) -> Done {
        self.system.before();
        self.next_is_ours()?;
        match self.unlink(NEXT, AtFlags::empty()) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(why(NEXT)(e)),
            _ => {}
        }
        self.write(NEXT, record.text().as_bytes())?;
        self.system.before();
        self.is_still(NEXT, Some(record))?;
        self.is_still(BEGUN, before)?;
        self.rename_in_place(NEXT, BEGUN)
    }

    /// The only rename that may replace something. The caller has looked at both.
    fn rename_in_place(&self, from: &str, to: &str) -> Done {
        let done = self.folder(PLACE).and_then(|folder| {
            renameat(&folder, name(from), &folder, name(to))?;
            self.system.sync(&folder)
        });
        done.map_err(why(to))
    }

    /// Writes down one more step and then nothing else: the caller takes it.
    fn next(&self, record: &mut Record, thing: Thing) -> Done {
        self.system.before();
        self.is_still(BEGUN, Some(record))?;
        // It follows no link and waits for no pipe.
        let flags = OFlags::WRONLY | OFlags::APPEND | OFlags::NONBLOCK;
        let written = tree::open(self.root, BEGUN, flags).and_then(|mut file| {
            file.write_all(record::made(&thing).as_bytes())?;
            self.system.sync(&file)
        });
        // If only the sync failed, the line is there all the same.
        let mut longer = record.clone();
        longer.made.push(thing);
        if written.is_ok() || self.is_still(BEGUN, Some(&longer)).is_ok() {
            *record = longer;
        }
        written.map_err(why(BEGUN))?;
        self.system.before();
        Ok(())
    }

    /// A new file of root's.
    fn write(&self, path: &str, content: &[u8]) -> Done {
        let at = self.at(path);
        self.system.before();
        let mut new = OpenOptions::new();
        let new = new.write(true).create_new(true).mode(0o600);
        let made = new.open(&at).and_then(|mut file| {
            self.system.before();
            file.write_all(content)
        });
        made.map_err(why(path))?;
        self.finish(&at, (0, 0), 0o644).map_err(why(path))
    }

    /// Sets the owner and the mode, whatever the caller's `umask` is, and syncs.
    fn finish(&self, at: &Path, (user, group): (u32, u32), mode: u32) -> io::Result<()> {
        self.system.before();
        self.system.give(at, user, group)?;
        fs::set_permissions(at, Permissions::from_mode(mode))?;
        self.system.sync(&File::open(at)?)
    }

    fn sync_above(&self, path: &str) -> Done {
        let above = above(path);
        let done = self
            .folder(above)
            .and_then(|folder| self.system.sync(&folder));
        done.map_err(why(above))
    }

    fn ids(&self, record: &Record, owner: &str) -> Option<(u32, u32)> {
        let (user, group) = owner.split_once(':')?;
        Some((
            record.number(Id::User, user)?,
            record.number(Id::Group, group)?,
        ))
    }

    /// Every step from the accounts to the end.
    fn make(
        &self,
        record: &mut Record,
        from: &Sources,
        (text, sums): (&[u8], &Sums),
        init: Option<&File>,
        placed: &mut Vec<&'static str>,
    ) -> Done {
        for (kind, name) in record::accounts() {
            if record.number(kind, name).is_some() {
                continue;
            }
            let id = match (kind, record.number(Id::UserIds, name)) {
                // The two ranges are the same numbers.
                (Id::GroupIds, Some(first)) => first,
                _ => self.system.free(kind).map_err(why(name))?,
            };
            self.next(record, Thing::Account(kind, name, id))?;
            self.system.add(kind, name, id).map_err(why(name))?;
        }
        // The links that start units at a boot come last.
        let at_boot = |line: &&Line| below(line.0, WANTS);
        for line in ENTRIES.iter().filter(|line| !at_boot(line)) {
            self.put(record, from, (text, sums), line, placed)?;
        }
        if let Some(lock) = init {
            let (_, _, owner, ..) = line_of(STORE).ok_or("no store is on the list")?;
            let ids = self.ids(record, owner).ok_or("the store has no owner")?;
            self.system.before();
            let made = self.system.begin_store(ids, lock);
            made.map_err(why("the store"))?;
        }
        // From here on the record says that something can have run, so the stores are begun
        // by now.
        for line in ENTRIES.iter().filter(at_boot) {
            self.put(record, from, (text, sums), line, placed)?;
        }
        for (path, ..) in ENTRIES.iter().filter(|line| of_units(line.0)) {
            self.next(record, Thing::Path(path))?;
        }
        let standing = |line: &&Line| line.1 == Kind::Unit { standing: true };
        let units = ENTRIES.iter().filter(standing);
        let units: Vec<&str> = units.map(|line| &line.0[UNITS.len()..]).collect();
        self.system.reload().map_err(why("the units"))?;
        self.system.before();
        self.system.start(&units).map_err(why("the units"))?;
        let problems = self.differences(record)?;
        if !problems.is_empty() {
            return Err(problems.join(", "));
        }
        self.end(record)
    }

    /// Makes the thing of one line, if this command has to, and puts it into its place.
    fn put(
        &self,
        record: &mut Record,
        from: &Sources,
        (text, sums): (&[u8], &Sums),
        line: &Line,
        placed: &mut Vec<&'static str>,
    ) -> Done {
        let (path, kind, owner, mode, _) = *line;
        let there = record.all().any(|thing| thing == Thing::Path(path));
        if there || path == INSTALLED || of_units(path) || below(path, PROGRAMS) {
            return Ok(());
        }
        if above(path) == WANTS && self.facts(WANTS)?.is_none() {
            self.next(record, Thing::Path(WANTS))?;
            let half = self.half(record, WANTS);
            self.new_folder(&half).map_err(why(WANTS))?;
            self.place(&half, WANTS, (0, 0), Some(0o755), placed)?;
        }
        let ids = self
            .ids(record, owner)
            .ok_or(format!("{path} has no owner"))?;
        self.next(record, Thing::Path(path))?;
        let half = self.half(record, path);
        let mut mode = Some(mode);
        match kind {
            _ if path == PROGRAMS => self.programs(&half, from, text, sums)?,
            Kind::Folder | Kind::Data => self.new_folder(&half).map_err(why(path))?,
            Kind::Link(target) => {
                symlink(target, &half).map_err(why(path))?;
                mode = None;
            }
            Kind::Unit { .. } => self.own(line, from, sums, &half)?,
            Kind::Text => {
                let content = normal(path).ok_or(format!("{path} has no maker"))?;
                let new = OpenOptions::new().write(true).create_new(true).open(&half);
                let made = new.and_then(|mut file| file.write_all(content.as_bytes()));
                made.map_err(why(path))?;
            }
            // They are in a folder of ours or made by a unit.
            Kind::Program | Kind::Socket => return Err(format!("{path} has no maker")),
        }
        self.place(&half, path, ids, mode, placed)?;
        Ok(())
    }

    /// What was begun is finished.
    fn end(&self, record: &Record) -> Done {
        self.system.before();
        self.is_still(BEGUN, Some(record))?;
        self.older(record)?;
        self.rename_in_place(BEGUN, INSTALLED)?;
        self.system.before();
        Ok(())
    }

    /// Where `path` is made. The record has checked the form of the random part.
    fn half(&self, record: &Record, path: &str) -> PathBuf {
        self.at(&format!("{}/{}", above(path), half_name(record)))
    }

    fn new_folder(&self, at: &Path) -> io::Result<()> {
        self.system.before();
        DirBuilder::new().mode(0o700).create(at)
    }

    /// Puts what is whole now into its place. **It replaces nothing.**
    fn place(
        &self,
        half: &Path,
        path: &'static str,
        ids: (u32, u32),
        mode: Option<u32>,
        placed: &mut Vec<&'static str>,
    ) -> Done {
        match mode {
            Some(mode) => self.finish(half, ids, mode),
            None => self.system.give(half, ids.0, ids.1),
        }
        .map_err(why(path))?;
        self.system.before();
        let done = self.folder(above(path)).and_then(|folder| {
            // Both are in the same folder.
            let half = half.file_name().unwrap_or_default();
            renameat_with(&folder, half, &folder, name(path), RenameFlags::NOREPLACE)?;
            placed.push(path);
            self.system.sync(&folder)
        });
        done.map_err(why(path))
    }

    /// One of our own programs or units, if it has the digest from `sums`.
    fn own(&self, line: &Line, from: &Sources, sums: &Sums, to: &Path) -> Done {
        let name = name_in_sums(line).unwrap_or_default();
        let digest = sums.get(&name).ok_or(format!("sums lacks {name:?}"))?;
        self.system.before();
        unpack::listed(&from.build.join(&name), to, digest).map_err(|e| e.to_string())
    }

    /// The whole folder `/opt/zcage`, in `half`.
    fn programs(&self, half: &Path, from: &Sources, text: &[u8], sums: &Sums) -> Done {
        self.new_folder(half).map_err(why(PROGRAMS))?;
        for line in ENTRIES.iter().filter(|line| below(line.0, PROGRAMS)) {
            let to = half.join(&line.0[PROGRAMS.len() + 1..]);
            match line.1 {
                Kind::Folder => self.new_folder(&to).map_err(why(line.0))?,
                Kind::Text => fs::write(&to, text).map_err(why(line.0))?,
                _ => self.own(line, from, sums, &to)?,
            }
            self.finish(&to, (0, 0), line.3).map_err(why(line.0))?;
        }
        let work = half.join("work");
        self.new_folder(&work).map_err(why(PROGRAMS))?;
        for &(name, folder, versions) in FROM_OTHERS {
            let mut to = half.join(&folder[PROGRAMS.len() + 1..]);
            if versions {
                let artifact = self.list.accepted(name, self.cpu);
                to.push(artifact.ok_or(format!("the list has no {name}"))?.version);
            }
            self.system.before();
            unpack::artifact(self.list, name, self.cpu, from.downloads, &work, &to)
                .map_err(|e| e.to_string())?;
        }
        self.system.before();
        fs::remove_dir(&work).map_err(why(PROGRAMS))
    }

    /// Whether something is what this program makes under that name.
    fn fits(
        &self,
        path: &str,
        facts: &Metadata,
        kind: Kind,
        ids: (u32, u32),
        mode: u32,
    ) -> Result<(), &'static str> {
        let at = self.at(path);
        let found = facts.file_type();
        let right = match kind {
            Kind::Folder | Kind::Data => found.is_dir(),
            Kind::Program | Kind::Text | Kind::Unit { .. } => found.is_file(),
            Kind::Link(target) => {
                found.is_symlink() && fs::read_link(&at).is_ok_and(|to| to == Path::new(target))
            }
            Kind::Socket => found.is_socket(),
        };
        if !right {
            return Err("is something else");
        }
        if self.system.owner(&at, facts) != ids {
            return Err("has another owner");
        }
        // The mode of a link means nothing.
        if !found.is_symlink() && facts.mode() & 0o7777 != mode {
            return Err("has another mode");
        }
        Ok(())
    }

    /// The same for an entry, with the digest of a file that never changes.
    fn is_ours(
        &self,
        record: &Record,
        sums: Option<&Sums>,
        path: &str,
        what: What,
        facts: &Metadata,
    ) -> Done {
        let odd = |odd: &str| format!("{path} {odd}");
        let digest = match what {
            What::Ours(kind) => {
                let line = line_of(path).ok_or(odd("is not on the list"))?;
                let ids = self.ids(record, line.2).ok_or(odd("has no known owner"))?;
                self.fits(path, facts, kind, ids, line.3).map_err(odd)?;
                match name_in_sums(line) {
                    Some(name) => {
                        let digest = sums.and_then(|sums| sums.get(&name));
                        digest
                            .ok_or(odd("can't be compared without sums"))?
                            .as_str()
                    }
                    None if path == SUMS => record.sums.as_str(),
                    None => return Ok(()),
                }
            }
            What::FolderOfOthers => {
                return self
                    .fits(path, facts, Kind::Folder, (0, 0), 0o755)
                    .map_err(odd);
            }
            What::FileOfOthers(digest, _) => {
                let mode = if facts.mode() & 0o100 != 0 {
                    0o755
                } else {
                    0o644
                };
                self.fits(path, facts, Kind::Program, (0, 0), mode)
                    .map_err(odd)?;
                digest
            }
        };
        let found = self.file(path).and_then(unpack::digest);
        match found.map_err(why(path))? == digest {
            true => Ok(()),
            false => Err(odd("has another content")),
        }
    }

    /// The digests of our own files, if `sums` is the one of the record.
    fn sums_there(&self, record: &Record) -> Option<Sums> {
        let facts = self.facts(SUMS).ok()??;
        self.fits(SUMS, &facts, Kind::Text, (0, 0), 0o644).ok()?;
        // Read once: what is compared is what is used.
        let text = self.text(SUMS).ok()?;
        let digest = unpack::digest(&text[..]).ok()?;
        (digest == record.sums).then(|| sums(&text).ok())?
    }

    /// What is missing or something else than the list says.
    fn differences(&self, record: &Record) -> Done<Vec<String>> {
        let mut problems = Vec::new();
        let sums = self.sums_there(record);
        for (path, what) in all(ENTRIES, self.list, self.cpu)? {
            // It is there only when all is finished.
            if path == INSTALLED {
                continue;
            }
            match self.facts(&path)? {
                None => problems.push(format!("{path} is missing")),
                Some(facts) => {
                    let ours = self.is_ours(record, sums.as_ref(), &path, what, &facts);
                    problems.extend(ours.err());
                }
            }
        }
        for (kind, name) in record::accounts() {
            let there = self.system.number(kind, name).map_err(why(name))?;
            if there.is_none() || there != record.number(kind, name) {
                problems.push(format!("{name} is not as it was made"));
            }
        }
        Ok(problems)
    }

    /// The data that is there.
    fn data(&self) -> Done<Vec<String>> {
        let mut data = Vec::new();
        for line in ENTRIES.iter().filter(|line| line.4 == Kept::Yes) {
            if line.0 != INSTALLED && self.facts(line.0)?.is_some() {
                data.push(line.0.to_owned());
            }
        }
        Ok(data)
    }

    /// Takes away what `record` says, as far as [`Record::doing`] goes. It can be killed
    /// anywhere, and the next time goes on from there. `record` is then what was finished.
    ///
    /// **Without `--remove-data` no store goes that this run didn't make itself,** and
    /// nothing that is missing, changed or written down decides otherwise. `mine` are the
    /// stores that a failing installation made before anything could run on them.
    fn clean(&self, record: &mut Record, mine: &[&str], lock: &File) -> Done<Left> {
        let mut left = Left::default();
        let sums = self.sums_there(record);
        let started = started(record);
        // Nothing of a launch or of the collector may work while files go.
        let units = self.units(record, sums.as_ref())?;
        if !units.is_empty() {
            self.system.before();
            self.system.stop(&units).map_err(why("the units"))?;
        }
        // **After the collector stopped, and before anything goes.** Where nothing ever ran
        // there is nothing to count.
        let nothing_ran = record.never_ran && !self.stores_are_used();
        if record.doing != Doing::Install && !nothing_ran {
            let counted = self.count(record, sums.as_ref(), lock);
            // With no store at all, as after a killed removal, there is nothing to say.
            if counted.stores > 0 || !counted.not_counted.is_empty() {
                if record.doing == Doing::Remove {
                    self.system.tell(&counted.said("to be removed"));
                } else if !counted.not_counted.is_empty() {
                    self.system.tell(&counted.said("kept"));
                }
                left.records = Some(counted);
            }
        }
        // **Before any line goes.** What is half made in `store` is found by the lines of
        // the two folders there, and the step below drops the line of one that isn't there.
        self.half_made(record)?;
        // An installation that leaves a store ends as an uninstall does, so that its
        // owners stay with it.
        if record.doing == Doing::Install {
            // **A record can have lost a line.** So the stores are looked at, and the record
            // that this one was begun beside is asked too.
            let ran = started || self.stores_are_used();
            let older = self.older(record)?;
            let says = record.never_ran || older.as_ref().is_some_and(|older| older.never_ran);
            // The record of kept data also has to say that something can have run now.
            let mut leaves = ran && says && !record.kept.is_empty();
            for line in ENTRIES.iter().filter(|line| is_store(line)) {
                let known = mine.contains(&line.0) || record.kept.contains(&Thing::Path(line.0));
                leaves |= !known && self.facts(line.0)?.is_some();
            }
            // A first `begun` that couldn't be written has nothing of this run to keep.
            if leaves && !(record.made.is_empty() && self.facts(BEGUN)?.is_none()) {
                let before = record.clone();
                // The digest stays. It is `none`, or that of the record of kept data.
                record.doing = Doing::Uninstall;
                record.never_ran &= !ran;
                // It can also have been cut in its lines of what is kept.
                if let Some(older) = &older {
                    // Its own lines stay, also one of an owner that was removed by hand:
                    // only that line still has the number.
                    let mut kept = self.kept(older)?;
                    kept.retain(|thing| !record.all().any(|known| same(&known, thing)));
                    record.kept.extend(kept);
                }
                // The next installation would miss what a line names and isn't there. A kill
                // leaves the last line so. Where this installation started nothing and no
                // store holds anything, a clean-up that was killed leaves more, and all of
                // them go.
                let first = match ran {
                    false => 0,
                    true => record.made.len().saturating_sub(1),
                };
                for at in (first..record.made.len()).rev() {
                    if let Thing::Path(path) = record.made[at]
                        && line_of(path).is_some_and(|line| line.4 == Kept::Yes)
                        && self.facts(path)?.is_none()
                    {
                        record.made.remove(at);
                    }
                }
                self.begin(record, Some(&before))?;
            }
        }

        let goes = |thing: &Thing| match (record.doing, thing) {
            (Doing::Install, thing) => record.made.contains(thing),
            (Doing::Remove, _) => true,
            (Doing::NewStore | Doing::RemoveStore, _) => false,
            (Doing::Uninstall, Thing::Path(path)) => {
                line_of(path).is_none_or(|line| line.4 == Kept::No)
            }
            (Doing::Uninstall, Thing::Account(_, name, _)) => *name == TASKS,
        };
        let going: Vec<Thing> = record.all().filter(goes).collect();
        let all = all(ENTRIES, self.list, self.cpu)?;
        let mut unit_files = false;
        // The digests are needed until every program and unit is gone. **What starts units
        // at boot goes first,** so that a power cut doesn't leave them to start on half an
        // installation. Then the stores, `launches` last of them, and then the rest.
        let turn = |line: &&Line| match () {
            () if below(line.0, WANTS) => 0,
            () if is_store(line) => 1,
            () => 2,
        };
        let mut order: Vec<&Line> = ENTRIES.iter().rev().collect();
        order.sort_by_key(turn);
        for line in order {
            let path = line.0;
            if path == PLACE || !going.contains(&Thing::Path(path)) {
                continue;
            }
            // Also a link with another target starts its unit at the next boot.
            if record.doing == Doing::Remove && is_store(line) && self.facts(path)?.is_some() {
                // Every one of the list: a record can have lost the line of a link that is
                // there. It is looked for as a boot would, also behind a link above it, and
                // **if nobody can look, it is there.**
                let links = ENTRIES.iter().map(|line| line.0);
                for link in links.filter(|link| below(link, WANTS)) {
                    let stays = match self.seen(link) {
                        Ok(false) => continue,
                        Ok(true) => format!("{link} stays"),
                        Err(why) => why,
                    };
                    return Err(format!(
                        "{stays}, so a boot could start its unit while the data goes. \
                         Remove it, and then run uninstall --remove-data again"
                    ));
                }
            }
            unit_files |= path.starts_with(UNITS);
            if path != PROGRAMS {
                let ours = above(path) == WANTS && going.contains(&Thing::Path(WANTS));
                match self.take(record, sums.as_ref(), path, What::Ours(line.1), &mut left) {
                    // We made this folder. If it is something else by now, nothing below it
                    // is ours, and it is named below.
                    Err(_) if ours && self.facts(WANTS)?.is_some_and(|w| !w.is_dir()) => {}
                    done => done?,
                }
                continue;
            }
            let inside = all.iter().rev().filter(|(path, _)| below(path, PROGRAMS));
            let (last, inside): (Vec<_>, Vec<_>) = inside.partition(|(path, _)| *path == SUMS);
            for (path, what) in inside.into_iter().chain(last) {
                self.take(record, sums.as_ref(), path, *what, &mut left)?;
            }
            self.take(record, sums.as_ref(), path, What::Ours(line.1), &mut left)?;
        }
        if going.contains(&Thing::Path(WANTS))
            && let Some(facts) = self.facts(WANTS)?
        {
            if let Err(odd) = self.fits(WANTS, &facts, Kind::Folder, (0, 0), 0o755) {
                left.other.push(format!("{WANTS} {odd}"));
            } else {
                self.system.before();
                // Somebody else may use it by now, and then it stays.
                let gone = self.unlink(WANTS, AtFlags::REMOVEDIR);
                self.gone(WANTS, gone, &mut left)?;
            }
        }
        if unit_files {
            self.system.before();
            self.system.reload().map_err(why("the units"))?;
        }
        let waits = self.take_accounts(record, &going, &mut left)?;

        if record.doing == Doing::Uninstall {
            left.data = self.data()?;
            self.end(record)?;
            return Ok(left);
        }
        self.system.before();
        let older = self.older(record)?;
        if record.doing == Doing::Remove && older.is_some() {
            let gone = self.unlink(INSTALLED, AtFlags::empty());
            gone.map_err(why(INSTALLED))?;
        }
        if !waits {
            self.system.before();
            self.take_begun(record)?;
        }
        if record.doing == Doing::Install && !record.kept.is_empty() {
            left.data = self.data()?;
            // A beginning that could not be synced is still there.
            self.take_next(&mut left)?;
        } else if !waits {
            self.last(&mut left)?;
        }
        Ok(left)
    }

    /// The units to stop.
    fn units(&self, record: &Record, sums: Option<&Sums>) -> Done<Vec<&'static str>> {
        let started = started(record);
        let mut units = Vec::new();
        for line in ENTRIES {
            let begun = record.all().any(|thing| thing == Thing::Path(line.0));
            if let (Kind::Unit { .. }, true) = (line.1, begun) {
                let ours = match self.facts(line.0)? {
                    Some(facts) => {
                        let what = What::Ours(line.1);
                        self.is_ours(record, sums, line.0, what, &facts).is_ok()
                    }
                    None => false,
                };
                // Also one without its file can still run.
                if started || ours {
                    units.push(&line.0[UNITS.len()..]);
                }
            }
        }
        Ok(units)
    }

    /// Somebody can ask for a launch between the question which ones run and their end. So
    /// nobody can from here on, and then the question comes again. **If one runs, it goes
    /// on,** and the socket is opened again.
    fn close_helper(&self, record: &Record, end: bool) -> Result<(), Stop> {
        let sums = self.sums_there(record);
        let units = self.units(record, sums.as_ref()).or_else(refused)?;
        // Whoever ends them all anyway needs no second question.
        if end || !units.contains(&new_store::SOCKETS) {
            return Ok(());
        }
        let shut = format!(
            "perhaps nobody can start a launch now, and `systemctl start {}` takes that back",
            new_store::SOCKETS
        );
        self.system.before();
        let was_open = self.system.close();
        let was_open =
            was_open.map_err(|e| Stop::Stuck(format!("{}: {e}. So {shut}", new_store::SOCKETS)))?;
        let running = self.system.launches().map_err(why("the launches"));
        let answer = running
            .or_else(refused)
            .and_then(|running| may_go_on(&running, end));
        if let Err(stop) = &answer
            && was_open
        {
            self.system.before();
            if let Err(e) = self.system.open() {
                let why = match stop {
                    Stop::Refused(why) => why.join(", "),
                    other => format!("{other:?}"),
                };
                return Err(Stop::Stuck(format!(
                    "{why}, and then {}: {e}. So {shut}",
                    new_store::SOCKETS
                )));
            }
        }
        answer
    }

    /// Whether this installation begins the stores, with the collector's `init`. **Only
    /// where nothing ever ran on them may empty ones be begun.** Otherwise an empty one is
    /// also what a disk that isn't mounted looks like.
    fn begins_stores(&self, old: Option<&Record>) -> Result<bool, Stop> {
        let Some(old) = old else {
            return Ok(true);
        };
        let (mut begun_in, mut broken) = (Vec::new(), Vec::new());
        for (path, last) in INIT {
            let facts = self.facts(path).or_else(refused)?;
            let there = facts.is_some_and(|facts| facts.is_dir());
            if there
                && self
                    .has_more(path, &[])
                    .map_err(why(path))
                    .or_else(refused)?
            {
                begun_in.push(path);
            }
            let whole = match last {
                Some(last) => {
                    let facts = self.facts(&format!("{path}/{last}")).or_else(refused)?;
                    facts.is_some_and(|facts| facts.is_file())
                }
                None => there,
            };
            if !whole {
                broken.push(path);
            }
        }
        // Where a store holds more than `init` leaves, something ran, whatever is written.
        if old.never_ran && !self.stores_are_used() {
            let begun = |path| {
                format!(
                    "{path} was begun by an installation that never finished, so no launch \
                     was possible. Run uninstall --remove-data, and then install"
                )
            };
            return match (begun_in.is_empty(), broken.is_empty()) {
                (true, _) => Ok(true),
                // The `init` was finished, and only the installation was not.
                (false, true) => Ok(false),
                (false, false) => Err(Stop::Refused(begun_in.into_iter().map(begun).collect())),
            };
        }
        let broken_by = |path| {
            format!(
                "{path} is empty or not whole, although something ran on the stores here. \
                 The others may hold what was recorded, so put it back. Is a disk not mounted?"
            )
        };
        match broken.is_empty() {
            true => Ok(false),
            false => Err(Stop::Refused(broken.into_iter().map(broken_by).collect())),
        }
    }

    /// Whether every store is there and holds only what `init` leaves. **Only then does
    /// `never-run` count.**
    fn stores_are_untouched(&self) -> bool {
        let mut stores = ENTRIES.iter().filter(|line| is_store(line));
        stores.all(|line| matches!(self.more_than_init(line.0), Ok(false)))
    }

    /// Whether a store holds more than `init` leaves. One that nobody can look into counts
    /// as one that does, and one that isn't there doesn't.
    fn stores_are_used(&self) -> bool {
        let mut stores = ENTRIES.iter().filter(|line| is_store(line));
        stores.any(|line| match self.more_than_init(line.0) {
            Ok(more) => more,
            Err(e) => e.kind() != ErrorKind::NotFound,
        })
    }

    /// Whatever has the random name was never finished, so it can have any content.
    fn half_made(&self, record: &Record) -> Done {
        let paths = record.all().filter_map(|thing| match thing {
            Thing::Path(path) if !of_units(path) => Some(above(path)),
            _ => None,
        });
        for folder in paths.collect::<BTreeSet<_>>() {
            let half = format!("{folder}/{}", half_name(record));
            // If ours is something else by now, what is behind it isn't ours.
            match self.take_tree(&half, tree::remove) {
                Err(e) if no_folder(&e) || e.kind() == ErrorKind::NotFound => {}
                done => done.map_err(why(folder))?,
            }
        }
        Ok(())
    }

    fn take_tree(&self, path: &str, how: tree::How) -> io::Result<()> {
        let name = CString::new(name(path))?;
        let folder = self.folder(above(path))?;
        how(&folder, &name, &|| self.system.before())?;
        self.system.sync(&folder)
    }

    /// What was ours can become something else, or get something new in it, right before it
    /// is removed. Then it stays and is named.
    fn gone(&self, path: &str, done: io::Result<()>, left: &mut Left) -> Done {
        match done {
            Err(e) if e.kind() == ErrorKind::DirectoryNotEmpty => {
                left.other.push(format!("{path} is not empty"));
            }
            // For instance a mount point.
            Err(e) if e.kind() == ErrorKind::ResourceBusy => {
                left.other.push(format!("{path} is in use"));
            }
            // If it is a folder above, that is named when its own turn comes.
            Err(e) if no_folder(&e) || e.kind() == ErrorKind::NotFound => {
                if self.facts(path)?.is_some() {
                    left.other.push(format!("{path} is something else"));
                }
            }
            done => done.map_err(why(path))?,
        }
        Ok(())
    }

    /// Removes one entry if it is ours, and names it otherwise.
    fn take(
        &self,
        record: &Record,
        sums: Option<&Sums>,
        path: &str,
        what: What,
        left: &mut Left,
    ) -> Done {
        let Some(facts) = self.facts(path)? else {
            return Ok(());
        };
        if let Err(odd) = self.is_ours(record, sums, path, what, &facts) {
            left.other.push(odd);
            return Ok(());
        }
        // Whoever changed a setting before the end would miss it.
        if let (Doing::Install, Some(normal)) = (record.doing, normal(path))
            && self.text(path).ok().as_deref() != Some(normal.as_bytes())
        {
            left.other.push(format!("{path} has another content"));
            return Ok(());
        }
        if what == What::Ours(Kind::Data) {
            let gone = self.take_tree(path, tree::remove_folder);
            return self.gone(path, gone, left);
        }
        self.system.before();
        let flags = match facts.is_dir() {
            true => AtFlags::REMOVEDIR,
            false => AtFlags::empty(),
        };
        self.gone(path, self.unlink(path, flags), left)
    }

    /// Each by itself, because a kill can come between any two of them. A user has to go
    /// before its group. If it returns true, some have to wait for processes to end. Then
    /// the record stays, or nobody would know later whose they are.
    fn take_accounts(&self, record: &Record, going: &[Thing], left: &mut Left) -> Done<bool> {
        let mut waits = false;
        let range = record.number(Id::UserIds, TASKS);
        let survivors = self.system.survivors(range).map_err(why("the processes"))?;
        for (kind, name) in record::accounts().into_iter().rev() {
            let number = going.iter().find_map(|thing| match *thing {
                Thing::Account(k, n, number) if (k, n) == (kind, name) => Some(number),
                _ => None,
            });
            let (Some(number), Some(there)) =
                (number, self.system.number(kind, name).map_err(why(name))?)
            else {
                continue;
            };
            let user = kind == Id::Group
                && self
                    .system
                    .number(Id::User, name)
                    .map_err(why(name))?
                    .is_some();
            if there != number {
                left.other
                    .push(format!("{name} has the number {there} and not {number}"));
            } else if name == TASKS && !survivors.is_empty() {
                // Nobody else may get numbers that are still in use.
                let mut why = format!("{name} is still used by {}", survivors.join(", "));
                if record.doing != Doing::Uninstall {
                    waits = true;
                    // After a failed `install`, a second one would be refused.
                    why += match record.doing {
                        Doing::Install => ". Run uninstall when that has ended",
                        _ => ". Run the same command again when that has ended",
                    };
                }
                // Once is enough for the account, its group and both ranges.
                if !left.other.contains(&why) {
                    left.other.push(why);
                }
            } else if user {
                // The system removes no group that a user has.
                left.other
                    .push(format!("{name} is still the group of a user"));
            } else {
                self.system.before();
                self.system.remove(kind, name).map_err(why(name))?;
            }
        }
        Ok(waits)
    }

    /// Removes `begun`, and only if it is `record`. It is missing if it could not be begun.
    fn take_begun(&self, record: &Record) -> Done {
        if self.facts(BEGUN)?.is_none() {
            return Ok(());
        }
        self.is_still(BEGUN, Some(record))?;
        self.unlink(BEGUN, AtFlags::empty()).map_err(why(BEGUN))
    }

    /// Removes what a kill left of a record that was being written.
    fn take_next(&self, left: &mut Left) -> Done {
        self.system.before();
        match self.next_is_ours() {
            Ok(()) => self.gone(NEXT, self.unlink(NEXT, AtFlags::empty()), left),
            Err(odd) => {
                left.other.push(odd);
                Ok(())
            }
        }
    }

    /// The last step: [`PLACE`] itself, if it is empty.
    fn last(&self, left: &mut Left) -> Done {
        self.take_next(left)?;
        self.system.before();
        self.gone(PLACE, self.unlink(PLACE, AtFlags::REMOVEDIR), left)?;
        self.system.before();
        Ok(())
    }
}

/// The stores that the collector's `init` begins, and in each the file that it writes to
/// make it whole. The folder of evidence stays empty.
pub const INIT: [(&str, Option<&str>); 3] = [
    (STORE, Some("format")),
    ("/var/lib/zcage/store/evidence", None),
    (KEYS, Some("current")),
];
/// Where the collector keeps the records.
const STORE: &str = "/var/lib/zcage/store/audit";
/// Where it keeps the keys.
const KEYS: &str = "/var/lib/zcage/keys";
/// What the audit store's folder has after `init`, or while it works.
const MADE_BY_INIT: [&str; 2] = ["format", "new-file"];
/// How the file `format` begins, and more than it ever has.
const FORMAT_BEGINS: &[u8] = b"zcage audit store ";
const FORMAT_MOST: u64 = 256;
/// Whether the record of a finished installation lacks something of this list.
fn lacks_a_line(record: &Record) -> bool {
    let has = |path| record.all().any(|thing| thing == Thing::Path(path));
    let paths = ENTRIES.iter().map(|line| line.0);
    let mut paths = paths.filter(|path| *path != INSTALLED && !below(path, PROGRAMS));
    let accounts = record::accounts();
    let mut accounts = accounts.into_iter();
    paths.any(|path| !has(path)) || accounts.any(|(kind, name)| record.number(kind, name).is_none())
}

/// The digests of our own files.
const SUMS: &str = "/opt/zcage/sums";

/// How the name of whatever is half made begins.
const HALF: &str = ".zcage-";

fn half_name(record: &Record) -> String {
    format!("{HALF}{}", record.random)
}

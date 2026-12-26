//! Lists the stores, and removes an old one for good (SEC-AUD-005, SEC-GOV-005). The
//! design is in `docs/design/zb-m1-new-store.md`.
//!
//! **What is inside a store comes from the collector's program.** This one looks only at
//! sizes, and it removes a store without looking into any of its files.

use super::new_store::{COLLECTOR, OLD, STORE, WORK, odd_answer};
use super::*;
use crate::record::hex;
use std::fmt::{Display, Formatter};

/// What the collector's program found in a store.
#[derive(Debug, PartialEq, Eq)]
pub struct Inside {
    pub records: u64,
    /// The earliest and the latest day of all records in UTC, as `2026-12-24`. `None`
    /// without a record.
    pub days: Option<(String, String)>,
    /// How many pieces are left.
    pub evidence: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Stored {
    /// `None` for the store in use.
    pub name: Option<String>,
    /// What it takes on the disk, or why nobody can say it.
    pub bytes: Result<u64, String>,
    /// Or why nobody can say it.
    pub inside: Result<Inside, String>,
    /// A `new-store` isn't finished and neither of its two stores is recognised as the new
    /// one, so this old one can be the store with all that was recorded.
    pub may_have_all: bool,
}

/// **Whatever is wrong with one of them, the others are here too.**
#[derive(Debug, PartialEq, Eq)]
pub struct Stores {
    /// The one in use, and then the old ones by their names.
    pub stores: Vec<Stored>,
    /// Why there can be more old ones than these.
    pub more: Option<String>,
}

/// An old store is gone.
#[derive(Debug, PartialEq, Eq)]
pub struct Removed {
    pub notes: Vec<String>,
}

impl Display for Stored {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        f.write_str(self.name.as_deref().unwrap_or("in use"))?;
        if self.may_have_all {
            f.write_str(", which can hold everything recorded so far")?;
        }
        match &self.bytes {
            Ok(bytes) => write!(f, ": {bytes} bytes, ")?,
            Err(why) => write!(f, ": its size is not known ({why}), ")?,
        }
        let Inside {
            records,
            days,
            evidence,
        } = match &self.inside {
            Ok(inside) => inside,
            Err(why) => return write!(f, "and nobody can say what is in it: {why}"),
        };
        write!(f, "{records} records")?;
        if let Some((first, last)) = days {
            write!(f, " from {first} to {last}")?;
        }
        write!(f, ", {evidence} pieces of evidence")
    }
}

fn half_of(record: &Record) -> String {
    format!("{PLACE}/{}", half_name(record))
}

impl<S: System> Installer<'_, S> {
    /// Changes nothing, and doesn't wait for another command.
    pub fn stores(&self) -> Done<Stores> {
        let installed = match self.place_is_there()? {
            true => self.record(INSTALLED)?,
            false => None,
        };
        let installed = installed.filter(|record| record.doing == Doing::Install);
        let installed = installed.ok_or("zcage is not installed")?;
        let ids = self.ids(&installed, COLLECTOR);
        let ids = ids.ok_or("the collector has no known number")?;
        // Without the lock, because this handle never asked for it.
        let place = self.folder(PLACE).map_err(why(PLACE))?;
        let begun = self.record(BEGUN)?;
        let begun = begun.filter(|begun| begun.doing == Doing::NewStore);
        let of_begun = |name: &str| begun.as_ref().filter(|begun| begun.random == name);
        // A new store that isn't in use yet is no old one. It has the name of `begun` and
        // its ID, and before there is an ID, nothing of ours has that name.
        let is_new = |name: &str| {
            of_begun(name).is_some_and(|begun| {
                begun.new.is_none() || self.id(&format!("{OLD}/{name}")) == begun.new
            })
        };
        let (all, more) = match self.names(OLD) {
            Ok(all) => (all, None),
            Err(e) => (Vec::new(), Some(why(OLD)(e))),
        };
        // Anything else is not a store of ours.
        let all = all
            .into_iter()
            .filter_map(|name| String::from_utf8(name).ok());
        let mut names: Vec<String> = all.filter(|name| hex(name, 32) && !is_new(name)).collect();
        names.sort();
        let names = [None].into_iter().chain(names.into_iter().map(Some));
        let stores = names.map(|name| {
            let mut stored = self.stored(&place, name, ids);
            // It is asked after the folder's ID, so a swap in between shows here.
            let begun = stored.name.as_deref().and_then(of_begun);
            stored.may_have_all = begun.is_some_and(|begun| !self.is_swapped(begun));
            stored
        });
        Ok(Stores {
            stores: stores.collect(),
            more,
        })
    }

    fn stored(&self, lock: &File, name: Option<String>, ids: (u32, u32)) -> Stored {
        let path = match &name {
            Some(name) => format!("{OLD}/{name}"),
            None => STORE.to_owned(),
        };
        Stored {
            name,
            bytes: self.on_disk(&path).map_err(why(&path)),
            inside: self.inside(lock, &path, ids),
            may_have_all: false,
        }
    }

    /// What the folder at `path` takes on the disk. `stores` and an uninstall say the same.
    pub(super) fn on_disk(&self, path: &str) -> io::Result<u64> {
        let folder = self.folder(above(path))?;
        tree::size(&folder, &CString::new(super::name(path))?)
    }

    fn inside(&self, lock: &File, store: &str, ids: (u32, u32)) -> Done<Inside> {
        let (records, evidence) = (format!("{store}/audit"), format!("{store}/evidence"));
        // The collector's program would follow a link.
        self.is_right(store, Kind::Folder, (0, 0), 0o755)?;
        self.is_right(&records, Kind::Data, ids, 0o700)?;
        self.is_right(&evidence, Kind::Data, ids, 0o700)?;
        let (records, evidence) = (self.at(&records), self.at(&evidence));
        let words = ["about".as_ref(), records.as_os_str(), evidence.as_os_str()];
        match self.said(&words, ids, lock, WORK)? {
            Ok(line) => inside(&line).ok_or(odd_answer(&line)),
            Err(code) => Err(format!("the collector can't read it: {code}")),
        }
    }

    /// Removes the old store `name` for good, or goes on with that after a kill.
    ///
    /// [`Stop::Failed`] means that it is still there as before.
    pub fn remove_store(&self, name: &str) -> Result<Removed, Stop> {
        if !hex(name, 32) {
            return refused(format!(
                "{name:?} is no name of an old store. `zcage-install stores` shows them"
            ));
        }
        let (lock, begun, installed) = self.opened(Doing::RemoveStore)?;
        let old = format!("{OLD}/{name}");
        if let Some(begun) = &begun {
            if begun.old.as_deref() != Some(name) {
                return refused(go_on_with(begun));
            }
            return self.take_store(begun, &old);
        }
        let ids = self.ids(&installed, COLLECTOR);
        let ids = ids.map_or_else(|| refused("the collector has no known number"), Ok)?;
        self.is_right(OLD, Kind::Data, (0, 0), 0o755)
            .or_else(refused)?;
        if self.facts(&old).or_else(refused)?.is_none() {
            return refused(format!(
                "there is no old store {name}. `zcage-install stores` shows them"
            ));
        }
        self.is_right(&old, Kind::Data, (0, 0), 0o755)
            .or_else(refused)?;
        let stored = self.stored(&lock, Some(name.to_owned()), ids);
        // What has no size can't be deleted either, such as another mount in it.
        stored.bytes.clone().or_else(refused)?;
        self.system.tell(&format!("this removes {stored}"));
        let record = Record {
            old: Some(name.to_owned()),
            ..self.new_record(Doing::RemoveStore, &installed)?
        };
        match self.begin(&record, None) {
            Ok(()) => self.take_store(&record, &old),
            Err(why) => Err(self.store_stays(&record, &old, why)),
        }
    }

    /// From its new name on it counts as removed.
    fn take_store(&self, record: &Record, old: &str) -> Result<Removed, Stop> {
        let there = self.facts(old).map_err(|why| self.half_gone(old, &why))?;
        if there.is_some() {
            self.system.before();
            let moved = self.exchange(old, &half_of(record), RenameFlags::NOREPLACE);
            if let Err(why) = moved {
                // With a half-made name there too, only the record says whose that is.
                return Err(match (self.facts(old), self.facts(&half_of(record))) {
                    (Ok(Some(_)), Ok(None)) => self.store_stays(record, old, why),
                    _ => self.half_gone(old, &why),
                });
            }
        }
        let done = self.no_removed_store(record).and_then(|()| {
            self.system.before();
            self.take_begun(record)
        });
        self.system.before();
        match done {
            Ok(()) => Ok(Removed { notes: Vec::new() }),
            Err(why) if matches!(self.facts(BEGUN), Ok(None)) => Ok(Removed {
                notes: vec![format!(
                    "{why}. The store is gone, but if {BEGUN} is there again after the next \
                     start of the computer, run the same command once more"
                )],
            }),
            Err(why) => Err(self.half_gone(old, &why)),
        }
    }

    /// The two folders that a store is moved between. If somebody has removed `old`, there
    /// is nothing left to sync in it, and the way out must not depend on it.
    pub(super) fn sync_both(&self) -> Done {
        if self.facts(OLD)?.is_some() {
            self.sync_folder(OLD)?;
        }
        self.sync_folder(PLACE)
    }

    fn half_gone(&self, old: &str, why: &str) -> Stop {
        let name = name(old);
        self.stuck(format!(
            "{why}. The old store {name} may be gone in part. Repair that, and then run \
             remove-store {name} again"
        ))
    }

    /// Nothing of the store was touched, so the command is taken back.
    fn store_stays(&self, record: &Record, old: &str, why: String) -> Stop {
        let mut left = Left::default();
        let back = self.take_begun(record);
        let back = back.and_then(|()| self.take_next(&mut left));
        match (back, left.other.first()) {
            (Ok(()), None) => Stop::Failed(format!("{why}. {old} is still there"), Left::default()),
            (Ok(()), Some(then)) => self.half_gone(old, &format!("{why}, and then {then}")),
            (Err(then), _) => self.half_gone(old, &format!("{why}, and then {then}")),
        }
    }

    /// For an uninstall, before the rest goes. **A part of a store is in no count,** so it is
    /// named as that.
    pub(super) fn tell_part_removed(&self, record: &Record) -> Done {
        if let Some(name) = &record.old
            && self.facts(&half_of(record))?.is_some()
        {
            self.system.tell(&format!(
                "not counted: the old store {name}. remove-store had begun to remove it, and \
                 what is left of it goes now"
            ));
        }
        Ok(())
    }

    /// What `remove-store` had already moved away. **A store that still has its name
    /// stays,** also if a killed command was about to remove it.
    pub(super) fn no_removed_store(&self, record: &Record) -> Done {
        // A power cut must not bring its name back once a part of it is gone.
        self.sync_both()?;
        match self.take_tree(&half_of(record), tree::remove) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            done => done.map_err(why(&half_of(record))),
        }
    }
}

/// `<records> <first day> <last day> <pieces of evidence>`, with `-` for no day.
fn inside(line: &str) -> Option<Inside> {
    let [records, first, last, evidence] = line.split(' ').collect::<Vec<_>>().try_into().ok()?;
    let number = |text: &str| {
        let number: u64 = text.parse().ok()?;
        (number.to_string() == text).then_some(number)
    };
    let records = number(records)?;
    let days = match (records, first, last) {
        (0, "-", "-") => None,
        (1.., first, last) if day(first) && day(last) && first <= last => {
            Some((first.to_owned(), last.to_owned()))
        }
        _ => return None,
    };
    Some(Inside {
        records,
        days,
        evidence: number(evidence)?,
    })
}

fn day(text: &str) -> bool {
    let form = text.bytes().enumerate().all(|(at, b)| match at {
        4 | 7 => b == b'-',
        _ => b.is_ascii_digit(),
    });
    form && text.len() == 10
        && ("01"..="12").contains(&&text[5..7])
        && ("01"..="31").contains(&&text[8..])
}

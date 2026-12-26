//! How much there is in the stores, for an uninstall (SEC-GOV-005, SEC-AUD-004). Only the
//! collector's program reads what is in a store. This one looks at names and sizes.
//!
//! **Nothing here changes anything, and what nobody could count never counts as empty.**

use super::*;

/// What the store in use and the old ones held.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counted {
    pub records: u64,
    pub evidence: u64,
    /// How many stores the two numbers are of.
    pub stores: usize,
    /// The stores that nobody could count, each with its size and why. What is in them is
    /// in neither number.
    pub not_counted: Vec<String>,
}

impl Counted {
    /// For whoever waits. `what` is `removed` or `kept`.
    pub fn said(&self, what: &str) -> String {
        let at_least = match self.not_counted[..] {
            [] => "",
            _ => "at least ",
        };
        let mut said = match self.stores {
            0 => format!("How many records and pieces of evidence are {what} is not known.\n"),
            _ => format!(
                "Records {what}: {at_least}{}. Pieces of evidence {what}: {at_least}{}.\n",
                self.records, self.evidence
            ),
        };
        for store in &self.not_counted {
            said += &format!("Not counted: {store}\n");
        }
        said
    }
}

impl<S: System> Installer<'_, S> {
    /// The store in use and every old one. **The collector has to be stopped.**
    pub(super) fn count(&self, record: &Record, sums: Option<&Sums>, lock: &File) -> Counted {
        let collector = self.collector(record, sums);
        let (stores, not_counted) = self.every_store();
        let mut counted = Counted {
            not_counted,
            ..Counted::default()
        };
        for store in stores {
            let one = collector.clone();
            match one.and_then(|ids| self.count_one(&store, ids, lock)) {
                Ok((records, evidence)) => {
                    counted.records = counted.records.saturating_add(records);
                    counted.evidence = counted.evidence.saturating_add(evidence);
                    counted.stores += 1;
                }
                Err(why) => {
                    let store = self.with_size(&store);
                    counted.not_counted.push(format!("{store}: {why}"));
                }
            }
        }
        counted
    }

    /// Says which stores a removal takes, before anything is stopped for it. Only names and
    /// sizes are read, so the collector may be running.
    pub(super) fn tell_what_goes(&self, record: &Record) {
        let (stores, unknown) = self.every_store();
        let named: Vec<String> = stores.iter().map(|store| self.with_size(store)).collect();
        let named = named.into_iter().chain(unknown).collect::<Vec<_>>();
        if named.is_empty() {
            return;
        }
        let follows = match record.never_ran && !self.stores_are_used() {
            true => "Nothing ran on them",
            false => "How many records they have follows once the units have stopped",
        };
        self.system.tell(&format!(
            "these stores will be removed: {}. {follows}",
            named.join(", ")
        ));
    }

    /// The store in use and every old one, and what nobody could look into. After a killed
    /// removal there may be none any more.
    fn every_store(&self) -> (Vec<String>, Vec<String>) {
        let (mut stores, mut unknown) = (Vec::new(), Vec::new());
        match self.old_stores() {
            Ok(old) => stores = old,
            Err(why) => unknown.push(format!("what is in {OLD}: {why}")),
        }
        match self.facts(STORES) {
            Ok(Some(_)) => stores.insert(0, STORES.to_owned()),
            Ok(None) if stores.is_empty() => {}
            Ok(None) => unknown.push(format!("{STORES} is not there")),
            Err(why) => unknown.push(format!("{STORES}: {why}")),
        }
        (stores, unknown)
    }

    fn with_size(&self, store: &str) -> String {
        match size(&self.at(store)) {
            Ok(bytes) => format!("{store} ({bytes} bytes)"),
            Err(e) => format!("{store} (size unknown: {e})"),
        }
    }

    /// The IDs of the collector's account, if its program can be asked as that.
    fn collector(&self, record: &Record, sums: Option<&Sums>) -> Done<(u32, u32)> {
        let facts = self.facts(PROGRAM)?;
        let facts = facts.ok_or("the collector is not there any more")?;
        let what = What::Ours(Kind::Program);
        self.is_ours(record, sums, PROGRAM, what, &facts)
            .map_err(|odd| format!("{PROGRAM} {odd}"))?;
        // By now the number can be somebody else's.
        let number = |kind| {
            let ours = record.number(kind, AUDITOR);
            let now = self.system.number(kind, AUDITOR).map_err(why(AUDITOR))?;
            let same = ours.filter(|_| now == ours);
            same.ok_or(format!("{AUDITOR} has another number by now"))
        };
        Ok((number(Id::User)?, number(Id::Group)?))
    }

    /// Every entry of `old`, also one that is no store.
    fn old_stores(&self) -> Done<Vec<String>> {
        if self.facts(OLD)?.is_none() {
            return Ok(Vec::new());
        }
        let mut names = self.names(OLD).map_err(why(OLD))?;
        names.sort();
        let name = |name: Vec<u8>| format!("{OLD}/{}", String::from_utf8_lossy(&name));
        Ok(names.into_iter().map(name).collect())
    }

    /// The collector follows what it is given, so each of the three has to be a folder of
    /// its own and no link.
    fn count_one(&self, store: &str, ids: (u32, u32), lock: &File) -> Done<(u64, u64)> {
        let records = format!("{store}/audit");
        let evidence = format!("{store}/evidence");
        for path in [store, &records, &evidence] {
            let facts = self.facts(path)?;
            if !facts.is_some_and(|facts| facts.is_dir()) {
                return Err(no_folder_at(path));
            }
        }
        let (records, evidence) = (self.at(&records), self.at(&evidence));
        let count = self.system.count(&records, &evidence, ids, lock);
        count.map_err(|e| e.to_string())
    }
}

/// The sizes of all files below `folder`, without following a link. A running collector
/// renames files, so one that is gone when it is looked at counts as nothing.
fn size(folder: &Path) -> io::Result<u64> {
    let facts = fs::symlink_metadata(folder)?;
    if !facts.is_dir() {
        return Ok(facts.len());
    }
    let mut all = 0u64;
    for entry in fs::read_dir(folder)? {
        match size(&entry?.path()) {
            Ok(bytes) => all = all.saturating_add(bytes),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(all)
}

const PROGRAM: &str = "/opt/zcage/zcage-audit-collector";
/// The stores are this account's.
const AUDITOR: &str = "zcage-audit";
/// Where the store in use is.
const STORES: &str = "/var/lib/zcage/store";
const OLD: &str = "/var/lib/zcage/old";

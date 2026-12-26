//! The file that says what an installation is about to make (SEC-GOV-005, SEC-PLAT-003).
//!
//! It is `begun` while a command works and `installed` afterwards. **It only selects from
//! the compiled list:** a line with anything else refuses the whole file. The design is in
//! `docs/design/zb-m1-artifacts.md`, "If the installer is killed".

use crate::entries::{ACCOUNTS, ENTRIES, MEMBERS};
use std::fmt::Write;

/// Where the file is. It is the first thing that is made and the last to go.
pub const PLACE: &str = "/var/lib/zcage";
pub const BEGUN: &str = "/var/lib/zcage/begun";
pub const INSTALLED: &str = "/var/lib/zcage/installed";
/// The file while its beginning is written.
pub const NEXT: &str = "/var/lib/zcage/.begun";
/// It is made as a whole, so nothing in it has a line of its own.
pub const PROGRAMS: &str = "/opt/zcage";
/// A folder of the system that a machine may not have yet.
pub const WANTS: &str = "/etc/systemd/system/multi-user.target.wants";
/// It owns the range of IDs.
pub const TASKS: &str = "zcage-tasks";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Doing {
    Install,
    /// The data stays.
    Uninstall,
    /// The data goes too.
    Remove,
    /// A new store takes the place of the one in use. Nothing is installed or removed.
    NewStore,
    /// An old store goes for good. Nothing else is removed.
    RemoveStore,
}

/// What the system's tools change one after another, so each is looked at by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Group,
    User,
    /// The user IDs that an account owns, by the first.
    UserIds,
    GroupIds,
}

const KINDS: [(Kind, &str); 4] = [
    (Kind::Group, "group"),
    (Kind::User, "user"),
    (Kind::UserIds, "user-ids"),
    (Kind::GroupIds, "group-ids"),
];
const DOING: [(Doing, &str); 5] = [
    (Doing::Install, "install"),
    (Doing::Uninstall, "uninstall"),
    (Doing::Remove, "remove"),
    (Doing::NewStore, "new-store"),
    (Doing::RemoveStore, "remove-store"),
];

/// The line of [`Record::never_ran`], right after the first.
const NEVER_RAN: &str = "never-run";

/// There was no `installed`.
const NONE: &str = "none";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Thing {
    Path(&'static str),
    /// With the number that it has or will get.
    Account(Kind, &'static str, u32),
}

/// Every group, account and range, in the order in which they are made.
pub fn accounts() -> Vec<(Kind, &'static str)> {
    let groups = [&[MEMBERS], ACCOUNTS].concat();
    let groups = groups.into_iter().map(|name| (Kind::Group, name));
    let users = ACCOUNTS.iter().map(|&name| (Kind::User, name));
    let ranges = [(Kind::UserIds, TASKS), (Kind::GroupIds, TASKS)];
    groups.chain(users).chain(ranges).collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub doing: Doing,
    /// The number of the list.
    pub list: u32,
    /// Part of the name of whatever is only half made.
    pub random: String,
    /// The SHA-256 of `sums`.
    pub sums: String,
    /// The SHA-256 of the `installed` that the command found, if there was one. **It says
    /// so only while the file is `begun`.** In `installed` nobody reads it.
    pub over: Option<String>,
    /// **No installation here has made a link for the boot or started a unit,** so
    /// nothing can have run on the data. It is read in a record of kept data: a later
    /// installation may begin such data anew. Without the line, something can have run.
    ///
    /// **Whoever reads it: it counts only if all six stores are there at that moment and
    /// hold nothing but what the collector's `init` leaves.** A record can be one that no
    /// command can correct, because what was begun beside it is gone. `install` also takes
    /// it over where it begins the stores itself.
    pub never_ran: bool,
    /// What was there before, from an earlier installation.
    pub kept: Vec<Thing>,
    pub made: Vec<Thing>,
    /// The ID of the new store, once there is one. Whether it has taken the place of the
    /// old one is seen by the ID that is there.
    pub new: Option<String>,
    /// The name of the old store that is being removed.
    pub old: Option<String>,
}

impl Record {
    pub fn all(&self) -> impl Iterator<Item = Thing> {
        self.kept.iter().chain(&self.made).copied()
    }

    /// The number of a user or group. Root has 0.
    pub fn number(&self, kind: Kind, name: &str) -> Option<u32> {
        if name == "root" {
            return Some(0);
        }
        self.all().find_map(|thing| match thing {
            Thing::Account(k, n, number) if k == kind && n == name => Some(number),
            _ => None,
        })
    }

    pub fn text(&self) -> String {
        let doing = DOING.iter().find(|d| d.0 == self.doing);
        let doing = doing.map_or("", |d| d.1);
        let (list, random, sums) = (self.list, &self.random, &self.sums);
        let over = self.over.as_deref().unwrap_or(NONE);
        let mut text = format!("zcage-install 2 {doing} {list} {random} {sums} {over}\n");
        if self.never_ran {
            text += NEVER_RAN;
            text += "\n";
        }
        for thing in &self.kept {
            let _ = write!(text, "kept {}", line(thing));
        }
        for thing in &self.made {
            text += &made(thing);
        }
        if let Some(new) = &self.new {
            let _ = writeln!(text, "new {new}");
        }
        if let Some(old) = &self.old {
            let _ = writeln!(text, "old {old}");
        }
        text
    }

    /// **A last line that was cut short is left out,** because its step was never taken.
    /// Everything else that is not as written is an error.
    pub fn parse(text: &[u8]) -> Result<Record, String> {
        let whole = text.iter().rposition(|&b| b == b'\n');
        let text = std::str::from_utf8(&text[..whole.map_or(0, |at| at + 1)]);
        let text = text.map_err(|_| "it is no text".to_owned())?;
        let mut lines = text.lines();
        let first = lines.next().unwrap_or_default();
        let odd = |line: &str| format!("the line {line:?} is not one of ours");
        let [name, format, doing, list, random, sums, over] = words(first).ok_or(odd(first))?;
        if name != "zcage-install" || format != "2" {
            return Err(odd(first));
        }
        let doing = DOING.iter().find(|d| d.1 == doing).ok_or(odd(first))?.0;
        let over = Some(over).filter(|over| *over != NONE);
        // The first becomes part of a path, and the others are compared with a digest.
        if !hex(random, 32) || !hex(sums, 64) || over.is_some_and(|over| !hex(over, 64)) {
            return Err(odd(first));
        }
        let mut record = Record {
            doing,
            list: number(list).ok_or(odd(first))?,
            random: random.to_owned(),
            sums: sums.to_owned(),
            over: over.map(str::to_owned),
            never_ran: false,
            kept: Vec::new(),
            made: Vec::new(),
            new: None,
            old: None,
        };
        let mut lines = lines.peekable();
        record.never_ran = lines.next_if_eq(&NEVER_RAN).is_some();
        for line in lines {
            let (how, what) = line.split_once(' ').ok_or(odd(line))?;
            // Each of these has one line and no other.
            let (own, place) = match record.doing {
                Doing::NewStore => ("new", Some(&mut record.new)),
                Doing::RemoveStore => ("old", Some(&mut record.old)),
                _ => ("", None),
            };
            if let Some(place) = place {
                if how != own || !hex(what, 32) || place.is_some() {
                    return Err(odd(line));
                }
                *place = Some(what.to_owned());
                continue;
            }
            let thing = thing(what).ok_or(odd(line))?;
            if record.all().any(|other| same(&other, &thing)) {
                return Err(odd(line));
            }
            match how {
                "kept" if record.made.is_empty() => record.kept.push(thing),
                "make" => record.made.push(thing),
                _ => return Err(odd(line)),
            }
        }
        // Both only begin in a whole installation, where something can have run.
        let of_store = matches!(record.doing, Doing::NewStore | Doing::RemoveStore);
        if of_store && record.over.is_none() {
            return Err("it doesn't say beside which record it was begun".to_owned());
        }
        if of_store && record.never_ran {
            return Err(odd(NEVER_RAN));
        }
        // It is written as a whole, so the name is never missing.
        if record.doing == Doing::RemoveStore && record.old.is_none() {
            return Err("it doesn't name the old store".to_owned());
        }
        Ok(record)
    }
}

/// The line that is written before `thing` is made.
pub fn made(thing: &Thing) -> String {
    format!("make {}", line(thing))
}

fn line(thing: &Thing) -> String {
    match thing {
        Thing::Path(path) => format!("path {path}\n"),
        Thing::Account(kind, name, number) => {
            let kind = KINDS.iter().find(|k| k.0 == *kind);
            format!("{} {name} {number}\n", kind.map_or("", |k| k.1))
        }
    }
}

fn thing(text: &str) -> Option<Thing> {
    if let Some([_, path]) = words(text).filter(|w| w[0] == "path") {
        let inside = |path: &str| path.starts_with(PROGRAMS) && path != PROGRAMS;
        let ours = ENTRIES.iter().map(|line| line.0).chain([WANTS]);
        let mut ours = ours.filter(|path| !inside(path) && *path != INSTALLED);
        return ours.find(|ours| *ours == path).map(Thing::Path);
    }
    let [kind, name, id] = words(text)?;
    let kind = KINDS.iter().find(|k| k.1 == kind)?.0;
    let known = accounts().into_iter().find(|a| *a == (kind, name))?;
    // Nothing here ever belongs to root.
    let id = number(id).filter(|&id| id != 0)?;
    Some(Thing::Account(kind, known.1, id))
}

/// Whether both lines are for one thing.
pub(crate) fn same(one: &Thing, other: &Thing) -> bool {
    match (one, other) {
        (Thing::Path(one), Thing::Path(other)) => one == other,
        (Thing::Account(a, b, _), Thing::Account(c, d, _)) => (a, b) == (c, d),
        _ => false,
    }
}

fn words<const N: usize>(text: &str) -> Option<[&str; N]> {
    text.split(' ').collect::<Vec<_>>().try_into().ok()
}

/// One way to write each number.
fn number(text: &str) -> Option<u32> {
    let number: u32 = text.parse().ok()?;
    (number.to_string() == text).then_some(number)
}

pub(crate) fn hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

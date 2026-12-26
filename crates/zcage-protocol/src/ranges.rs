//! The numbers that tasks run as, from the computer's own lists (SEC-ISO-005,
//! SEC-AUTH-002). The helper and the audit collector both use this, so they cannot
//! disagree.
//!
//! The tasks' account has one range of user IDs in `/etc/subuid` and one of group IDs in
//! `/etc/subgid`. Only root can write these files and the two lists of accounts, and
//! **only files that are root's and that nobody else can write are read.** No program is
//! asked and no directory, so nothing that a user can write decides a number.
//!
//! **One reading is one [`Lists`].** Whoever checks a range and then uses its numbers takes
//! both from the same one.
//!
//! **Not seen:** an account or a range that only a company directory knows, and what
//! another program takes without writing it down, as `systemd-nspawn` does from 524288 on.

use crate::members::{Accounts, COLLECTOR, TASKS_ACCOUNT, numbers_of};
use crate::setting::Limits;
use std::ops::RangeInclusive;
#[cfg(unix)]
use std::{fs, io, path::Path};

/// How many numbers each range has: three for each slot.
pub const IDS: u32 = 3 * Limits::MOST_LAUNCHES;
/// Numbers that are nobody's to give away: root, `nobody`, and the two that stand for "no
/// user" in 16 and in 32 bits.
const NOBODYS: [u32; 4] = [0, 65534, 65535, u32::MAX];

/// The four files, as they were read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lists {
    /// `/etc/passwd`.
    pub users: String,
    /// `/etc/group`.
    pub groups: String,
    /// `/etc/subuid`. Empty if there is none.
    pub subuid: String,
    /// `/etc/subgid`. Empty if there is none.
    pub subgid: String,
}

/// Why a range cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    /// The tasks' account has none.
    Missing,
    /// It has not [`IDS`] numbers.
    WrongSize,
    /// The account has more than one.
    Doubled,
    /// A number of it is in another range, is a user's or a group's, or is nobody's to give.
    Overlapping,
    /// A line of the file says nothing that is understood, so what it gives is not known.
    Unclear,
}

impl Wrong {
    pub fn name(self) -> &'static str {
        match self {
            Wrong::Missing => "range_missing",
            Wrong::WrongSize => "range_wrong_size",
            Wrong::Doubled => "range_doubled",
            Wrong::Overlapping => "range_overlapping",
            Wrong::Unclear => "range_file_unclear",
        }
    }
}

/// A range that has passed. Only [`Lists`] makes one, so it has [`IDS`] numbers, the last
/// one is an ID as well, and none of them is nobody's to give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    first: u32,
}

impl Block {
    /// The three numbers of a slot, or `None` for a slot that there is not.
    pub fn slot(self, slot: u16) -> Option<[u32; 3]> {
        let slot = u32::from(slot);
        // The last number of the last slot is the last of the range, so no sum goes over.
        const _: () = assert!(IDS == 3 * Limits::MOST_LAUNCHES);
        let first = (slot < Limits::MOST_LAUNCHES).then(|| self.first + 3 * slot)?;
        Some([first, first + 1, first + 2])
    }
}

/// The name, the first number and how many, of a line of `/etc/subuid` or `/etc/subgid`.
/// Each number is `None` if the line does not say it.
fn entry(line: &str) -> (&str, Option<u32>, Option<u32>, bool) {
    let mut parts = line.split(':');
    let owner = parts.next().unwrap_or_default();
    let mut number = || parts.next().and_then(|part| part.parse().ok());
    let (first, count) = (number(), number());
    (owner, first, count, parts.next().is_none())
}

/// The lines that say something.
fn said(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
}

impl Lists {
    /// Reads the four files in `etc`. The folder and each file have to belong to `owner`,
    /// and nobody else may write to any of them. The programs give `/etc` and 0, and a test
    /// its own folder and user.
    ///
    /// **An error means that nobody may be served,** because who is a member and which
    /// numbers are the tasks' is not known. A list of ranges that is not there gives none.
    #[cfg(unix)]
    pub fn read(etc: &Path, owner: u32) -> io::Result<Lists> {
        use std::os::unix::fs::MetadataExt;
        let why = |path: &Path, why: &str| {
            let said = format!("{}: {why}", path.display());
            io::Error::new(io::ErrorKind::InvalidData, said)
        };
        let only_theirs = |facts: &fs::Metadata| facts.uid() == owner && facts.mode() & 0o022 == 0;
        let folder = fs::metadata(etc)?;
        if !folder.is_dir() || !only_theirs(&folder) {
            return Err(why(etc, "somebody else could change the folder"));
        }
        let file = |name: &str, may_be_absent: bool| -> io::Result<String> {
            let path = etc.join(name);
            // Opening a link would follow it, and opening a pipe would wait.
            let seen = match fs::symlink_metadata(&path) {
                Err(e) if may_be_absent && e.kind() == io::ErrorKind::NotFound => {
                    return Ok(String::new());
                }
                seen => seen.map_err(|e| why(&path, &e.to_string()))?,
            };
            if !seen.is_file() {
                return Err(why(&path, "no regular file"));
            }
            // Only root can have put something else there since. **What was opened may be
            // a newer file than what was seen,** because the system's tools replace these
            // files whole. So it is asked about itself.
            let mut file = fs::File::open(&path)?;
            let facts = file.metadata()?;
            if !facts.is_file() || !only_theirs(&facts) {
                return Err(why(&path, "somebody else could change it"));
            }
            let mut bytes = Vec::new();
            io::Read::read_to_end(&mut file, &mut bytes)?;
            // As `text::read` does it: a user can put bytes into their own line.
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        };
        Ok(Lists {
            users: file("passwd", false)?,
            groups: file("group", false)?,
            subuid: file("subuid", true)?,
            subgid: file("subgid", true)?,
        })
    }

    /// The range of user IDs that tasks run as.
    pub fn user_range(&self) -> Result<Block, Wrong> {
        self.range(&self.subuid)
    }

    /// The range of group IDs.
    pub fn group_range(&self) -> Result<Block, Wrong> {
        self.range(&self.subgid)
    }

    /// Who is who, with the numbers that neither program listens to.
    pub fn accounts<'a>(&'a self, reserved: &'a [RangeInclusive<u32>]) -> Accounts<'a> {
        Accounts {
            users: &self.users,
            groups: &self.groups,
            reserved,
        }
    }

    /// Every number that a line of the tasks' account gives, good or not, and the numbers
    /// of zcage's own accounts. So a range that no launch may use still keeps its numbers
    /// from asking.
    pub fn reserved(&self) -> Vec<RangeInclusive<u32>> {
        let mut reserved = numbers_of(COLLECTOR, &self.users);
        reserved.extend(numbers_of(TASKS_ACCOUNT, &self.users));
        let owners = self.tasks_owners();
        for line in said(&self.subuid).chain(said(&self.subgid)) {
            if let (owner, Some(first), Some(count @ 1..), _) = entry(line)
                && owners.iter().any(|o| o == owner)
            {
                reserved.push(first..=first.saturating_add(count - 1));
            }
        }
        reserved
    }

    /// What a line of a range can call the tasks' account: its name, or its number.
    fn tasks_owners(&self) -> Vec<String> {
        let mut owners = vec![TASKS_ACCOUNT.to_owned()];
        for line in said(&self.users) {
            let mut parts = line.split(':');
            if parts.next() == Some(TASKS_ACCOUNT)
                && let Some(number) = parts.nth(1)
            {
                owners.push(number.to_owned());
            }
        }
        owners
    }

    fn range(&self, ranges: &str) -> Result<Block, Wrong> {
        let owners = self.tasks_owners();
        let (mut theirs, mut others) = (Vec::new(), Vec::new());
        for line in said(ranges) {
            let (owner, Some(first), Some(count), true) = entry(line) else {
                return Err(Wrong::Unclear);
            };
            // A range of none takes no number, but it is there.
            let last = first.checked_add(count.saturating_sub(1));
            let last = last.ok_or(Wrong::Unclear)?;
            match owners.iter().any(|o| o == owner) {
                true => theirs.push((first, count)),
                false if count > 0 => others.push((first, last)),
                false => {}
            }
        }
        let (first, count) = match theirs[..] {
            [] => return Err(Wrong::Missing),
            [only] => only,
            _ => return Err(Wrong::Doubled),
        };
        if count != IDS {
            return Err(Wrong::WrongSize);
        }
        // It cannot go over, because each line was looked at.
        let ours = first..=first + (IDS - 1);
        let in_another = others
            .iter()
            .any(|(from, to)| from <= ours.end() && to >= ours.start());
        // The user and the first group of each account, and each group.
        let users = said(&self.users).flat_map(|line| line.split(':').skip(2).take(2));
        let groups = said(&self.groups).filter_map(|line| line.split(':').nth(2));
        let taken = users
            .chain(groups)
            .filter_map(|number| number.parse().ok())
            .chain(NOBODYS)
            .any(|number| ours.contains(&number));
        match in_another || taken {
            true => Err(Wrong::Overlapping),
            false => Ok(Block { first }),
        }
    }
}

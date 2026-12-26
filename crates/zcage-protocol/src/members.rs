//! Who may ask the helper and the collector (SEC-AUTH-002).
//!
//! The kernel says who connected. Whether that user may ask is decided by the list
//! of members as it is now, because an old session keeps a group that its user has
//! been taken out of. Both programs use this, so they cannot disagree.
//!
//! **Only the files of this computer count.** A user that only a company directory
//! knows is refused as unknown.

use std::ops::RangeInclusive;

/// The group whose members may ask.
pub const GROUP: &str = "zcage";
/// The kernel shows this number for a user that it cannot name here. All Sentries
/// run as it too.
const NOBODY: u32 = 65534;

/// The collector's account. It never asks for a sandbox.
pub const COLLECTOR: &str = "zcage-audit";
/// The account that owns the ranges of numbers that tasks run as
/// ([`ranges`](crate::ranges)). It never asks either.
pub const TASKS_ACCOUNT: &str = "zcage-tasks";

/// Who connected, as the kernel saw it at that moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    pub user: u32,
    pub group: u32,
}

/// What this computer says about its users.
pub struct Accounts<'a> {
    /// The text of `/etc/passwd`.
    pub users: &'a str,
    /// The text of `/etc/group`.
    pub groups: &'a str,
    /// The numbers of zcage's own accounts, and all that tasks run as.
    pub reserved: &'a [RangeInclusive<u32>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// zcage would read a task's files with root's rights.
    Root,
    /// One of zcage's own numbers, whatever the group says.
    Reserved,
    /// This number has no name here, or more than one.
    UnknownUser,
    /// The group is not here, or is here more than once.
    UnknownGroup,
    NotAMember,
}

impl Refused {
    pub fn name(self) -> &'static str {
        match self {
            Refused::Root => "caller_is_root",
            Refused::Reserved => "caller_is_reserved",
            Refused::UnknownUser => "caller_unknown",
            Refused::UnknownGroup => "group_unknown",
            Refused::NotAMember => "caller_not_a_member",
        }
    }
}

/// The user and group number of the account `name`, for the reserved ones.
pub fn numbers_of(name: &str, users: &str) -> Vec<RangeInclusive<u32>> {
    let named = lines::<7>(users).filter(|line| line[0] == name);
    let numbers = named.flat_map(|line| [line[2].parse(), line[3].parse()]);
    numbers.flatten().map(|number| number..=number).collect()
}

/// The members of the group, for an access list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Members {
    /// Every user that may ask, in the order of their numbers.
    pub users: Vec<u32>,
    /// Names on the group's list that get nothing, and why. They keep nobody else out.
    pub left_out: Vec<(String, Refused)>,
}

pub fn members(accounts: &Accounts) -> Result<Members, Refused> {
    let mut found = Members::default();
    for name in names(accounts)?.split(',').filter(|name| !name.is_empty()) {
        let mut known = false;
        let named = lines::<7>(accounts.users).filter(|line| line[0] == name && !broken(name));
        for line in named {
            let (Ok(user), Ok(group)) = (line[2].parse(), line[3].parse()) else {
                continue;
            };
            known = true;
            match may_ask(Caller { user, group }, accounts) {
                Ok(()) => found.users.push(user),
                Err(why) => found.left_out.push((name.to_owned(), why)),
            }
        }
        if !known {
            let unknown = (name.to_owned(), Refused::UnknownUser);
            found.left_out.push(unknown);
        }
    }
    found.users.sort_unstable();
    found.users.dedup();
    Ok(found)
}

/// The group's own list, with commas.
fn names<'a>(accounts: &Accounts<'a>) -> Result<&'a str, Refused> {
    // name:password:number:members
    let group = lines::<4>(accounts.groups).filter(|line| line[0] == GROUP);
    let [.., names] = only(group).ok_or(Refused::UnknownGroup)?;
    Ok(names)
}

/// Whether `caller` may ask. Only the group's own list of members counts, and not
/// that somebody has it as their first group.
pub fn may_ask(caller: Caller, accounts: &Accounts) -> Result<(), Refused> {
    if caller.user == 0 {
        return Err(Refused::Root);
    }
    let reserved = |number| {
        number == NOBODY
            || number == u32::MAX
            || accounts.reserved.iter().any(|r| r.contains(&number))
    };
    if reserved(caller.user) || reserved(caller.group) {
        return Err(Refused::Reserved);
    }
    // name:password:number:group:about:home:shell
    let named = lines::<7>(accounts.users).filter(|line| line[2].parse() == Ok(caller.user));
    let [name, ..] = only(named).ok_or(Refused::UnknownUser)?;
    if broken(name) {
        return Err(Refused::UnknownUser);
    }
    let member = names(accounts)?.split(',').any(|member| member == name);
    member.then_some(()).ok_or(Refused::NotAMember)
}

/// Whether a name holds what [`text::read`](crate::text::read) puts for a byte that is
/// no text. Such a name is nobody's: two different names would else be the same one.
fn broken(name: &str) -> bool {
    name.contains(char::REPLACEMENT_CHARACTER)
}

/// The lines with exactly `N` parts and a name. The system skips the others too.
fn lines<const N: usize>(text: &str) -> impl Iterator<Item = [&str; N]> {
    text.lines()
        .filter_map(|line| line.split(':').collect::<Vec<_>>().try_into().ok())
        .filter(|parts: &[&str; N]| !parts[0].is_empty() && !parts[0].starts_with(['#', '+', '-']))
}

/// The one thing in `all`, if there is exactly one.
fn only<T>(mut all: impl Iterator<Item = T>) -> Option<T> {
    let first = all.next()?;
    all.next().is_none().then_some(first)
}

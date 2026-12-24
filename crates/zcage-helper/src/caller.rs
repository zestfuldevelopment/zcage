//! Who may ask the helper (SEC-AUTH-002).
//!
//! The kernel says who connected. Whether that user may ask is decided by the list
//! of members as it is now, because an old session keeps a group that its user has
//! been taken out of.
//!
//! **Only the files of this computer count.** A user that only a company directory
//! knows is refused as unknown.

use rustix::net::sockopt::socket_peercred;
use std::io;
use std::ops::RangeInclusive;
use std::os::unix::net::UnixStream;

/// The group whose members may ask.
pub const GROUP: &str = "zcage";
/// The kernel shows this number for a user that it cannot name here. All Sentries
/// run as it too.
const NOBODY: u32 = 65534;

/// Who connected, as the kernel saw it at that moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    pub user: u32,
    pub group: u32,
}

impl Caller {
    pub fn of(connection: &UnixStream) -> io::Result<Caller> {
        let seen = socket_peercred(connection)?;
        Ok(Caller {
            user: seen.uid.as_raw(),
            group: seen.gid.as_raw(),
        })
    }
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

/// Every user that may ask, in the order of their numbers.
pub fn members(accounts: &Accounts) -> Result<Vec<u32>, Refused> {
    let mut members = Vec::new();
    for line in lines::<7>(accounts.users) {
        let (Ok(user), Ok(group)) = (line[2].parse(), line[3].parse()) else {
            continue;
        };
        match may_ask(Caller { user, group }, accounts) {
            Ok(()) => members.push(user),
            Err(Refused::UnknownGroup) => return Err(Refused::UnknownGroup),
            Err(_) => {}
        }
    }
    members.sort_unstable();
    Ok(members)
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
    // name:password:number:members
    let group = lines::<4>(accounts.groups).filter(|line| line[0] == GROUP);
    let [.., members] = only(group).ok_or(Refused::UnknownGroup)?;
    let member = members.split(',').any(|member| member == name);
    member.then_some(()).ok_or(Refused::NotAMember)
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

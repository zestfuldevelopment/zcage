//! Looks at the real machine for [`preflight`](crate::preflight) (SEC-PLAT-002).
//!
//! **Each look says what was seen and judges nothing.** What could not be read is `None`,
//! so it counts as "not checked" and never as missing or as fine. Nothing here starts a
//! program or mounts anything. Only [`groups`] changes something: it makes one empty
//! control group and removes it again.
//!
//! **Only [`namespaces`] and [`call_filter`] are used by a launch today.** The others need
//! the helper's own unit and the account of the tasks.

use crate::group::Group;
use crate::preflight::{Groups, NAMESPACES};
use std::fs;
use std::io;
use std::path::Path;

/// What gVisor's own filters answer to a call: let it go on, give an error, send a
/// signal, or end the process.
const ACTIONS: [&str; 4] = ["allow", "errno", "trap", "kill_process"];
/// The name of the group that is made for a look.
const LOOK: &str = "check";
/// Any numbers that no group has by itself, so that a limit that was not set shows.
const LIMITS: [(&str, &str, &str); 3] = [
    ("cpu", "cpu.max", "50000 100000"),
    ("memory", "memory.max", "67108864"),
    ("pids", "pids.max", "17"),
];

/// `None` if the file is not there, and an error if that is not known.
fn read(at: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(at) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// How many bytes of memory the kernel has. `proc` is where it shows itself.
pub fn memory(proc: &Path) -> Option<u64> {
    let text = read(&proc.join("meminfo")).ok()??;
    let line = text.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
    let kib: u64 = line.trim().strip_suffix(" kB")?.parse().ok()?;
    kib.checked_mul(1024)
}

/// Each kind of namespace that a sandbox gets and the kernel has, with how many of it the
/// machine allows. `proc` is where the kernel shows itself.
pub fn namespaces(proc: &Path) -> Option<Vec<(String, u64)>> {
    let mut found = Vec::new();
    let kinds = fs::read_dir(proc.join("self/ns")).ok()?;
    let mut kinds = kinds.collect::<io::Result<Vec<_>>>().ok()?;
    kinds.retain(|kind| NAMESPACES.iter().any(|ours| kind.file_name() == *ours));
    for kind in kinds {
        let name = kind.file_name().into_string().ok()?;
        let limit = proc.join(format!("sys/user/max_{name}_namespaces"));
        let most = fs::read_to_string(limit).ok()?.trim_end().parse().ok()?;
        found.push((name, most));
    }
    Some(found)
}

/// Whether the kernel can filter system calls, with each answer that gVisor's own filters
/// give.
pub fn call_filter(proc: &Path) -> Option<bool> {
    let kernel = proc.join("sys/kernel");
    match read(&kernel.join("seccomp/actions_avail")).ok()? {
        Some(text) => {
            let has = |action: &&str| text.split_whitespace().any(|a| a == *action);
            Some(ACTIONS.iter().all(has))
        }
        // The kernel shows this file whenever it has filters. But if it shows nothing at
        // all here, nobody knows.
        None => kernel.join("osrelease").exists().then_some(false),
    }
}

/// How many IDs each range has that `file` gives to `account`, in the form of
/// `/etc/subuid` and `/etc/subgid`. A line about the account that says no such number
/// counts as a range of none, so it is not passed over.
pub fn ranges(file: &Path, account: &str) -> Option<Vec<u32>> {
    let text = read(file).ok()?.unwrap_or_default();
    let theirs = text
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| *name == account);
    let count = |range: &str| {
        let (first, count) = range.split_once(':')?;
        let (first, count): (u32, u32) = (first.parse().ok()?, count.parse().ok()?);
        // The last one has to be an ID as well.
        first.checked_add(count).map(|_| count)
    };
    Some(theirs.map(|(_, range)| count(range).unwrap_or(0)).collect())
}

/// Makes a group below `parent`, sets each limit, reads it back and removes the group.
/// `mounts` is the text of `/proc/self/mountinfo`. `parent` holds no process and may be
/// changed: it hands its controllers on.
///
/// An error means that nobody knows, or that the group is still there.
pub fn groups(parent: &Path, mounts: &str) -> io::Result<Groups> {
    let mut found = Groups {
        only_version_2: only_version_2(mounts),
        ..Groups::default()
    };
    // One by one, because the kernel takes none of them if it does not have one.
    for (controller, ..) in LIMITS {
        // What came of it is seen at the limits.
        let _ = fs::write(
            parent.join("cgroup.subtree_control"),
            format!("+{controller}"),
        );
    }
    let group = Group::make(parent.join(LOOK))?;
    let seen = look(&group, &mut found);
    group.remove()?;
    seen.map(|()| found)
}

fn look(group: &Group, found: &mut Groups) -> io::Result<()> {
    let sets = |file: &str, value: &str| {
        // Without it, the kernel does not have it or the parent does not hand it on. A
        // write would try to make it, and the kernel calls that "permission denied".
        if !group.path().join(file).try_exists()? {
            return Ok(false);
        }
        group.limit(&[(file, value.to_owned())])
    };
    for (controller, file, value) in LIMITS {
        if sets(file, value)? {
            found.limited.push(controller.to_owned());
        }
    }
    found.swap_limit = sets("memory.swap.max", "0")?;
    found.kill = group.path().join("cgroup.kill").try_exists()?;
    Ok(())
}

/// Whether control groups of version 2 are mounted where they belong, and none of
/// version 1 is mounted anywhere.
pub fn only_version_2(mounts: &str) -> bool {
    // number, parent, device, root, place, options and more, `-`, kind
    let all = mounts.lines().filter_map(|line| {
        let (mount, filesystem) = line.split_once(" - ")?;
        Some((mount.split(' ').nth(4)?, filesystem.split(' ').next()?))
    });
    let (mut second, mut first) = (false, false);
    for (place, kind) in all {
        second |= kind == "cgroup2" && place == crate::group::ROOT;
        first |= kind == "cgroup";
    }
    second && !first
}

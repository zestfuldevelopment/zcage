//! Who each process of the sandbox is on the host (SEC-ISO-005, GV19).

use crate::spec::Ids;
use std::fs;

/// The host user of gVisor's own kernel, the Sentry. All tasks share it.
pub const SENTRY: u32 = 65534;

/// Whether `status`, the text of `/proc/<pid>/status`, shows a process of the
/// sandbox as planned: one user throughout, the group that goes with that user, and
/// no other. Returns that user, or `None`.
pub fn planned(status: &str, ids: Ids) -> Option<u32> {
    let numbers = |name: &str| -> Option<Vec<u32>> {
        let line = status.lines().find_map(|l| l.strip_prefix(name))?;
        line.split_whitespace().map(|n| n.parse().ok()).collect()
    };
    let user = *numbers("Uid:")?.first()?;
    let group = match user {
        SENTRY => SENTRY,
        _ if user == ids.files.user => ids.files.group,
        _ => return None,
    };
    let all_same = numbers("Uid:")? == [user; 4] && numbers("Gid:")? == [group; 4];
    let no_groups = numbers("Groups:")?.is_empty();
    (all_same && no_groups).then_some(user)
}

/// The capabilities that `runsc` leaves its file server, in the task's own user
/// namespace: to change owners, to pass permission checks and to change its root.
const FILE_SERVER: u64 = 0x4_001f;

/// What the Sentry starts with, in a user namespace of its own, and what the
/// program that unmounts its `/proc` keeps until the start: `CAP_SETPCAP`,
/// `CAP_SYS_CHROOT`, `CAP_SYS_PTRACE` and `CAP_SYS_ADMIN`.
const SENTRY_AT_FIRST: u64 = 0x2c_0100;

/// Whether `status` shows a process of `user` in the state that it has to be in
/// before the start (GV22).
///
/// - A file server is in its last state: exactly its capabilities, no way to gain
///   more, and a filter for its system calls.
/// - The Sentry has given up every capability. It filters its calls only during
///   the start, before any code of the task runs.
/// - Any other process beside the Sentry has no more than the Sentry had at first.
fn ready(status: &str, user: u32, ids: Ids) -> bool {
    let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name));
    let capabilities = |name| u64::from_str_radix(field(name)?.trim(), 16).ok();
    let (Some(held), Some(used)) = (capabilities("CapPrm:"), capabilities("CapEff:")) else {
        return false;
    };
    let is = |name, want| field(name).is_some_and(|v| v.trim() == want);
    if user == ids.files.user {
        let exact = held == FILE_SERVER && used == FILE_SERVER;
        exact && is("NoNewPrivs:", "1") && is("Seccomp:", "2")
    } else if first_of_its_namespace(status) {
        held == 0 && used == 0
    } else {
        (held | used) & !SENTRY_AT_FIRST == 0
    }
}

/// The last number is the process's ID in the innermost namespace.
fn first_of_its_namespace(status: &str) -> bool {
    let ids = status.lines().find_map(|l| l.strip_prefix("NSpid:"));
    ids.and_then(|l| l.split_whitespace().next_back()) == Some("1")
}

/// What the processes of a sandbox look like together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    Planned,
    /// The users are right, but one has not given up what it has to.
    NotReady,
    /// As `NotReady`, and one of them is a zombie with other threads.
    Zombie,
    /// This does not get better by waiting.
    Wrong,
}

/// Looks at each of `processes`. A file server and exactly one Sentry have to be
/// among them. `see` gets the facts of each.
pub fn look(processes: &[u32], ids: Ids, see: impl FnMut(u32, &str)) -> Seen {
    // One that has ended since then has no text.
    let texts = processes.iter().filter_map(|process| {
        let text = fs::read_to_string(format!("/proc/{process}/status")).ok()?;
        Some((*process, text))
    });
    judge(texts, ids, see)
}

fn judge(
    processes: impl Iterator<Item = (u32, String)>,
    ids: Ids,
    mut see: impl FnMut(u32, &str),
) -> Seen {
    let (mut servers, mut sentries) = (0, 0);
    let mut all_ready = true;
    let mut zombie = false;
    for (process, status) in processes {
        see(process, &status);
        let Some(user) = planned(&status, ids) else {
            return Seen::Wrong;
        };
        // Linux lists a zombie in a control group only while other threads of it
        // still run. The Sentry looks like that for a moment while it starts itself
        // again. What the threads may do is not in this text.
        if status.lines().any(|l| l.starts_with("State:\tZ")) {
            zombie = true;
            continue;
        }
        all_ready &= ready(&status, user, ids);
        if user == ids.files.user {
            servers += 1;
        } else if first_of_its_namespace(&status) {
            sentries += 1;
        }
    }
    match servers > 0 && sentries == 1 {
        _ if zombie => Seen::Zombie,
        false => Seen::Wrong,
        true if all_ready => Seen::Planned,
        true => Seen::NotReady,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::Id;

    const fn id(user: u32, group: u32) -> Id {
        Id { user, group }
    }

    /// The two ranges start at different numbers.
    const IDS: Ids = Ids {
        writer: id(1, 4),
        files: id(700_000, 800_000),
        workload: id(3, 6),
    };

    fn status(uid: &str, gid: &str, groups: &str) -> String {
        format!("Name:\tx\nUid:\t{uid}\nGid:\t{gid}\nGroups:\t{groups}\nCapEff:\t0\n")
    }

    #[test]
    fn only_the_two_planned_users_pass() {
        let four = |n: u32| [n; 4].map(|n| n.to_string()).join("\t");
        for (user, group, want) in [
            (700_000, 800_000, Some(700_000)),
            (65534, 65534, Some(65534)),
            // Each user has one group, and it is not the user's number.
            (700_000, 700_000, None),
            (65534, 800_000, None),
            (0, 0, None),
            (1, 4, None),
            (3, 6, None),
        ] {
            assert_eq!(planned(&status(&four(user), &four(group), ""), IDS), want);
        }
        let (files, its) = (four(700_000), four(800_000));
        // Root's group, as the trial found it, or any other.
        assert_eq!(planned(&status(&files, &its, "0 "), IDS), None);
        assert_eq!(planned(&status(&files, &its, "800000 "), IDS), None);
        assert_eq!(planned(&status(&files, &four(0), ""), IDS), None);
        let saved = "700000\t700000\t0\t700000";
        assert_eq!(planned(&status(saved, &its, ""), IDS), None);
        assert_eq!(planned("Name:\tx\n", IDS), None);
    }

    #[test]
    fn this_test_is_no_process_of_a_sandbox() {
        assert_eq!(look(&[std::process::id()], IDS, |_, _| ()), Seen::Wrong);
        assert_eq!(look(&[], IDS, |_, _| ()), Seen::Wrong);
    }

    /// A process of `user` with the ID `inner` in its own namespace.
    fn process(user: u32, inner: u32, capabilities: &str, no_new: u8, filter: u8) -> String {
        let four = |n: u32| [n; 4].map(|n| n.to_string()).join("\t");
        let of_the_files = user == IDS.files.user;
        let group = if of_the_files { IDS.files.group } else { user };
        let (four, its) = (four(user), four(group));
        format!(
            "Name:\texe\nState:\tS (sleeping)\nUid:\t{four}\nGid:\t{its}\nGroups:\t \n\
             NSpid:\t4711\t{inner}\nCapPrm:\t{capabilities}\nCapEff:\t{capabilities}\n\
             NoNewPrivs:\t{no_new}\nSeccomp:\t{filter}\n"
        )
    }

    fn judged(all: &[&String]) -> Seen {
        let all = all.iter().map(|s| (1, (*s).clone()));
        judge(all, IDS, |_, _| ())
    }

    const ALL: &str = "000001ffffffffff";
    const SERVER: &str = "000000000004001f";
    const FIRST: &str = "00000000002c0100";
    const NONE: &str = "0000000000000000";

    /// GV22. The first two are what sandbox runs on GitHub showed.
    #[test]
    fn gv22_a_file_server_has_to_be_in_its_last_state() {
        let sentry = process(SENTRY, 1, NONE, 0, 0);
        let last = process(IDS.files.user, 1, SERVER, 1, 2);
        assert_eq!(judged(&[&last, &sentry]), Seen::Planned);
        for (capabilities, no_new, filter) in [
            (ALL, 0, 0),
            (SERVER, 0, 0),
            (ALL, 1, 2),
            ("000000000024001f", 1, 2),
            // Fewer is not its last state either.
            ("000000000000001f", 1, 2),
            (NONE, 0, 0),
            (NONE, 1, 2),
            (SERVER, 0, 2),
            (SERVER, 1, 0),
            (SERVER, 1, 1),
            ("", 1, 2),
        ] {
            let not_yet = process(IDS.files.user, 1, capabilities, no_new, filter);
            assert_eq!(judged(&[&not_yet, &sentry]), Seen::NotReady, "{not_yet}");
            // One that is ready does not speak for another.
            assert_eq!(judged(&[&last, &not_yet, &sentry]), Seen::NotReady);
        }
        // What it could take back counts as well.
        let kept = last.replace(&format!("CapPrm:\t{SERVER}"), &format!("CapPrm:\t{ALL}"));
        assert_eq!(judged(&[&kept, &sentry]), Seen::NotReady);
    }

    /// The Sentry starts itself again, or only the first thread of something ended.
    #[test]
    fn gv22_nothing_starts_beside_a_zombie() {
        let last = process(700_000, 1, SERVER, 1, 2);
        let sentry = process(SENTRY, 1, NONE, 0, 0);
        let beside = process(SENTRY, 6, FIRST, 0, 0);
        let zombie = |p: &String| p.replace("S (sleeping)", "Z (zombie)");
        assert_eq!(judged(&[&last, &sentry, &beside]), Seen::Planned);
        assert_eq!(judged(&[&last, &zombie(&sentry), &beside]), Seen::Zombie);
        assert_eq!(judged(&[&zombie(&last), &sentry, &beside]), Seen::Zombie);
        assert_eq!(judged(&[&last, &sentry, &zombie(&beside)]), Seen::Zombie);
        // Without one, a missing process does not come back.
        assert_eq!(judged(&[&last, &beside]), Seen::Wrong);
        // It excuses no wrong user, not even its own.
        let root = process(0, 7, NONE, 0, 0);
        assert_eq!(judged(&[&last, &zombie(&sentry), &root]), Seen::Wrong);
        assert_eq!(judged(&[&last, &sentry, &zombie(&root)]), Seen::Wrong);
    }

    #[test]
    fn gv22_the_sentry_has_to_have_given_up_everything() {
        let last = process(IDS.files.user, 1, SERVER, 1, 2);
        let sentry = process(SENTRY, 1, NONE, 0, 0);
        let first = process(SENTRY, 1, FIRST, 0, 0);
        assert_eq!(judged(&[&last, &first]), Seen::NotReady);
        let kept = sentry.replace(&format!("CapPrm:\t{NONE}"), &format!("CapPrm:\t{FIRST}"));
        assert_eq!(judged(&[&last, &kept]), Seen::NotReady);
        // The program that unmounts `/proc`, and a stub.
        let beside = process(SENTRY, 9, FIRST, 0, 0);
        let stub = process(SENTRY, 12, NONE, 1, 2);
        assert_eq!(judged(&[&last, &sentry, &beside, &stub]), Seen::Planned);
        let more = process(SENTRY, 9, "00000000002c0101", 0, 0);
        assert_eq!(judged(&[&last, &sentry, &more]), Seen::NotReady);
        // Neither can stand in for the Sentry, and there is one.
        assert_eq!(judged(&[&last, &beside, &stub]), Seen::Wrong);
        assert_eq!(judged(&[&last, &sentry, &sentry]), Seen::Wrong);
    }

    #[test]
    fn waiting_does_not_help_a_wrong_user() {
        let last = process(IDS.files.user, 1, SERVER, 1, 2);
        let sentry = process(SENTRY, 1, NONE, 0, 0);
        let root = process(0, 7, SERVER, 1, 2);
        assert_eq!(judged(&[&last, &sentry, &root]), Seen::Wrong);
        assert_eq!(judged(&[&last]), Seen::Wrong);
        assert_eq!(judged(&[&sentry]), Seen::Wrong);
    }
}

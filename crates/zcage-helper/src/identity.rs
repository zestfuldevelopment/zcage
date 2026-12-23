//! Who each process of the sandbox is on the host (SEC-ISO-005, GV19).

use crate::spec::Ids;
use std::fs;

/// The host user of gVisor's own kernel, the Sentry. All tasks share it.
const SENTRY: u32 = 65534;

/// Whether `status`, the text of `/proc/<pid>/status`, shows a process of the
/// sandbox as planned: one user throughout, that user's own group, and no other.
/// Returns that user, or `None`.
pub fn planned(status: &str, ids: Ids) -> Option<u32> {
    let numbers = |name: &str| -> Option<Vec<u32>> {
        let line = status.lines().find_map(|l| l.strip_prefix(name))?;
        line.split_whitespace().map(|n| n.parse().ok()).collect()
    };
    let user = *numbers("Uid:")?.first()?;
    let all_same = numbers("Uid:")? == [user; 4] && numbers("Gid:")? == [user; 4];
    let no_groups = numbers("Groups:")?.is_empty();
    let known = user == ids.files || user == SENTRY;
    (all_same && no_groups && known).then_some(user)
}

/// The capabilities that `runsc` leaves its file server, in the task's own user
/// namespace: to change owners, to pass permission checks and to change its root.
const FILE_SERVER: u64 = 0x4_001f;

/// Whether `status` shows a file server that has locked itself in: no other
/// capability, no way to gain one, and a filter for its system calls (GV22).
pub fn locked(status: &str) -> bool {
    let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name));
    let capabilities = |name| u64::from_str_radix(field(name)?.trim(), 16).ok();
    let few = |name| capabilities(name).is_some_and(|c| c & !FILE_SERVER == 0);
    let is = |name, want| field(name).is_some_and(|v| v.trim() == want);
    few("CapEff:") && few("CapPrm:") && is("NoNewPrivs:", "1") && is("Seccomp:", "2")
}

/// What the processes of a sandbox look like together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    Planned,
    /// The users are right, but a file server has not locked itself in yet.
    NotLocked,
    /// This does not get better by waiting.
    Wrong,
}

/// Looks at each of `processes`. Both the file server and the Sentry have to be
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
    let mut users = Vec::new();
    let mut all_locked = true;
    for (process, status) in processes {
        // One that has ended can still have a state.
        if status.lines().any(|l| l.starts_with("State:\tZ")) {
            continue;
        }
        see(process, &status);
        let Some(user) = planned(&status, ids) else {
            return Seen::Wrong;
        };
        all_locked &= user != ids.files || locked(&status);
        users.push(user);
    }
    match users.contains(&ids.files) && users.contains(&SENTRY) {
        false => Seen::Wrong,
        true if all_locked => Seen::Planned,
        true => Seen::NotLocked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDS: Ids = Ids {
        writer: 1,
        files: 700_000,
        workload: 3,
    };

    fn status(uid: &str, gid: &str, groups: &str) -> String {
        format!("Name:\tx\nUid:\t{uid}\nGid:\t{gid}\nGroups:\t{groups}\nCapEff:\t0\n")
    }

    #[test]
    fn only_the_two_planned_users_pass() {
        let four = |n: u32| [n; 4].map(|n| n.to_string()).join("\t");
        for (user, want) in [
            (700_000, Some(700_000)),
            (65534, Some(65534)),
            (0, None),
            (1, None),
            (3, None),
        ] {
            assert_eq!(planned(&status(&four(user), &four(user), ""), IDS), want);
        }
        let files = four(700_000);
        // Root's group, as the trial found it, or any other.
        assert_eq!(planned(&status(&files, &files, "0 "), IDS), None);
        assert_eq!(planned(&status(&files, &files, "700000 "), IDS), None);
        assert_eq!(planned(&status(&files, &four(0), ""), IDS), None);
        let saved = "700000\t700000\t0\t700000";
        assert_eq!(planned(&status(saved, &files, ""), IDS), None);
        assert_eq!(planned("Name:\tx\n", IDS), None);
    }

    #[test]
    fn this_test_is_no_process_of_a_sandbox() {
        assert_eq!(look(&[std::process::id()], IDS, |_, _| ()), Seen::Wrong);
        assert_eq!(look(&[], IDS, |_, _| ()), Seen::Wrong);
    }

    /// A process of `user` with these capabilities, `NoNewPrivs` and `Seccomp`.
    fn process(user: u32, capabilities: &str, no_new: u8, filter: u8) -> String {
        let four = [user; 4].map(|n| n.to_string()).join("\t");
        format!(
            "Name:\texe\nState:\tS (sleeping)\nUid:\t{four}\nGid:\t{four}\nGroups:\t \n\
             CapPrm:\t{capabilities}\nCapEff:\t{capabilities}\nNoNewPrivs:\t{no_new}\n\
             Seccomp:\t{filter}\n"
        )
    }

    fn judged(all: &[&String]) -> Seen {
        let all = all.iter().map(|s| (1, (*s).clone()));
        judge(all, IDS, |_, _| ())
    }

    /// GV22. The first three are what sandbox runs on GitHub showed.
    #[test]
    fn gv22_a_file_server_has_to_lock_itself_in() {
        let sentry = process(SENTRY, "00000000002c0100", 0, 0);
        let locked = process(IDS.files, "000000000004001f", 1, 2);
        assert_eq!(judged(&[&locked, &sentry]), Seen::Planned);
        for (capabilities, no_new, filter) in [
            ("000001ffffffffff", 0, 0),
            ("000000000004001f", 0, 0),
            ("000001ffffffffff", 1, 2),
            ("000000000024001f", 1, 2),
            ("000000000004001f", 0, 2),
            ("000000000004001f", 1, 0),
            ("000000000004001f", 1, 1),
            ("", 1, 2),
        ] {
            let not_yet = process(IDS.files, capabilities, no_new, filter);
            assert_eq!(judged(&[&not_yet, &sentry]), Seen::NotLocked, "{not_yet}");
            // One that is locked in does not speak for another.
            assert_eq!(judged(&[&locked, &not_yet, &sentry]), Seen::NotLocked);
        }
        // What it could take back counts as well.
        let kept = locked.replace("CapPrm:\t000000000004001f", "CapPrm:\t000001ffffffffff");
        assert_eq!(judged(&[&kept, &sentry]), Seen::NotLocked);
        // Waiting does not help here.
        let root = process(0, "000000000004001f", 1, 2);
        assert_eq!(judged(&[&locked, &sentry, &root]), Seen::Wrong);
        assert_eq!(judged(&[&locked]), Seen::Wrong);
        assert_eq!(judged(&[&sentry]), Seen::Wrong);
    }
}

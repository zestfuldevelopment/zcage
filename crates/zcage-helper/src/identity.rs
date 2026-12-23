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

/// Whether every one of `processes` is as planned, and both the file server and
/// the Sentry are among them. `see` gets the facts of each.
pub fn all_planned(processes: &[u32], ids: Ids, mut see: impl FnMut(u32, &str)) -> bool {
    let mut users = Vec::new();
    for process in processes {
        // One that has ended since then has no text, or no more than a state.
        let Ok(status) = fs::read_to_string(format!("/proc/{process}/status")) else {
            continue;
        };
        if status.lines().any(|l| l.starts_with("State:\tZ")) {
            continue;
        }
        see(*process, &status);
        match planned(&status, ids) {
            Some(user) => users.push(user),
            None => return false,
        }
    }
    users.contains(&ids.files) && users.contains(&SENTRY)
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
        assert!(!all_planned(&[std::process::id()], IDS, |_, _| ()));
        assert!(!all_planned(&[], IDS, |_, _| ()));
    }
}

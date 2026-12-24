//! SEC-PLAT-002: what is read of a machine for the preflight. The machines are folders
//! that a test makes, and what cannot be read is never taken for missing or for fine.
//!
//! `ZCAGE_USER_UNITS=yes cargo test -p zcage-helper --test facts` also looks at real
//! control groups, in a unit of the caller's own that ends with the test, without root.
#![cfg(target_os = "linux")]

mod common;

use std::fs::{self, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use zcage_helper::facts::{call_filter, groups, memory, namespaces, ranges};
use zcage_helper::group;
use zcage_helper::preflight::{Facts, Groups, IDS, NAMESPACES, judge};
use zcage_protocol::message::Reason;
use zcage_protocol::message::needs::{Condition as C, State};

fn write(at: PathBuf, text: &str) {
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    fs::write(at, text).unwrap();
}

/// A made-up `/proc` with everything in it.
fn proc(name: &str) -> PathBuf {
    let proc = common::folder(name);
    write(proc.join("sys/kernel/osrelease"), "7.0.0\n");
    let actions = "kill_process kill_thread trap errno user_notif trace log allow\n";
    write(proc.join("sys/kernel/seccomp/actions_avail"), actions);
    for kind in NAMESPACES.iter().chain(&["time", "pid_for_children"]) {
        write(proc.join("self/ns").join(kind), "");
    }
    for kind in NAMESPACES {
        write(proc.join(limit(kind)), "100\n");
    }
    proc
}

fn limit(kind: &str) -> String {
    format!("sys/user/max_{kind}_namespaces")
}

fn state(facts: Facts, condition: C) -> State {
    judge(&facts, &[]).state(condition)
}

#[test]
fn a_namespace_that_is_missing_or_not_allowed_fails() {
    let seen = |proc: &Path| {
        let namespaces = namespaces(proc);
        let facts = Facts {
            namespaces,
            ..Facts::default()
        };
        state(facts, C::Namespaces)
    };
    let fails = State::Fails(Reason::Namespaces);
    let machine = proc("facts-ns");
    assert_eq!(seen(&machine), State::Holds);
    for kind in NAMESPACES {
        fs::write(machine.join(limit(kind)), "0\n").unwrap();
        assert_eq!(seen(&machine), fails, "{kind} is not allowed");
        for text in ["", "many\n", "-1\n"] {
            fs::write(machine.join(limit(kind)), text).unwrap();
            assert_eq!(seen(&machine), State::NotChecked, "{kind}: {text:?}");
        }
        fs::remove_file(machine.join(limit(kind))).unwrap();
        assert_eq!(seen(&machine), State::NotChecked, "{kind} has no limit");
        // The limit alone says nothing about the kernel.
        fs::write(machine.join(limit(kind)), "100\n").unwrap();
        let shown = machine.join("self/ns").join(kind);
        fs::remove_file(&shown).unwrap();
        assert_eq!(seen(&machine), fails, "no {kind}");
        fs::write(shown, "").unwrap();
    }
    assert_eq!(seen(&machine), State::Holds);
    fs::remove_dir_all(machine.join("self")).unwrap();
    assert_eq!(seen(&machine), State::NotChecked);
}

#[test]
fn a_kernel_without_every_answer_to_a_call_fails() {
    let machine = proc("facts-filter");
    let actions = machine.join("sys/kernel/seccomp/actions_avail");
    assert_eq!(call_filter(&machine), Some(true));
    for missing in ["allow", "errno", "trap", "kill_process"] {
        let all = ["allow", "errno", "trap", "kill_process", "log"];
        let rest: Vec<&str> = all.into_iter().filter(|a| *a != missing).collect();
        fs::write(&actions, rest.join(" ")).unwrap();
        assert_eq!(call_filter(&machine), Some(false), "{missing}");
    }
    // A part of a name is not the name.
    fs::write(&actions, "allowed errno trap kill_process").unwrap();
    assert_eq!(call_filter(&machine), Some(false));

    fs::remove_file(&actions).unwrap();
    assert_eq!(call_filter(&machine), Some(false));
    fs::create_dir(&actions).unwrap();
    assert_eq!(call_filter(&machine), None, "it cannot be read");
    fs::remove_dir_all(machine.join("sys")).unwrap();
    assert_eq!(call_filter(&machine), None, "nothing is shown");
}

#[test]
fn only_one_whole_range_of_the_tasks_account_holds() {
    let file = common::folder("facts-ranges").join("subuid");
    let seen = |text: &str| {
        fs::write(&file, text).unwrap();
        let user_ids = ranges(&file, "zcage-tasks");
        let facts = Facts {
            user_ids,
            ..Facts::default()
        };
        state(facts, C::UserIds)
    };
    let good = format!("ann:100000:65536\nzcage-tasks:165536:{IDS}\n");
    assert_eq!(seen(&good), State::Holds);
    let fails = State::Fails(Reason::NoIdentity);
    for text in [
        "".to_owned(),
        "ann:100000:65536\n".to_owned(),
        // Another account whose name only begins or ends like it.
        format!("zcage-tasks2:1:{IDS}\nmy-zcage-tasks:1:{IDS}\n"),
        format!("zcage-tasks:165536:{}\n", IDS - 1),
        // Two, of which one would do. One that says nothing is one too.
        format!("{good}zcage-tasks:300000:{IDS}\n"),
        format!("{good}zcage-tasks:300000:\n"),
        format!("{good}zcage-tasks:x\n"),
        format!("zcage-tasks::{IDS}\n"),
        format!("zcage-tasks:-1:{IDS}\n"),
        // It would go past the last number.
        format!("zcage-tasks:4294967295:{IDS}\n"),
        format!("zcage-tasks:165536:{IDS}:1\n"),
    ] {
        assert_eq!(seen(&text), fails, "{text:?}");
    }
    // No file is no range, and one that cannot be read is no answer.
    fs::remove_file(&file).unwrap();
    assert_eq!(ranges(&file, "zcage-tasks"), Some(vec![]));
    fs::create_dir(&file).unwrap();
    assert_eq!(ranges(&file, "zcage-tasks"), None);
}

const VERSION_2: &str = "30 24 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw\n";

/// In an ordinary folder nothing is a control group, so this shows the rules and not the
/// kernel.
#[test]
fn a_group_that_stays_is_never_passed_over() {
    let parent = common::folder("facts-groups");
    let look = parent.join("check");
    fs::create_dir(&look).unwrap();
    let error = groups(&parent, VERSION_2).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists, "it is not ours");
    fs::remove_dir(&look).unwrap();
    assert_eq!(groups(&parent, VERSION_2).unwrap().limited, [""; 0]);
    assert!(!look.exists());

    // Somebody puts something into it meanwhile, so that it cannot be removed.
    std::thread::scope(|scope| {
        scope.spawn(|| while fs::write(look.join("x"), "").is_err() {});
        loop {
            match groups(&parent, VERSION_2) {
                Ok(_) => assert!(!look.exists(), "it is still there, and nobody says so"),
                Err(e) => break assert_eq!(e.kind(), ErrorKind::DirectoryNotEmpty),
            }
        }
    });
}

/// Makes `name` run again inside a unit of the caller's own, and waits for it.
fn in_a_unit(name: &str) {
    if std::env::var_os("ZCAGE_USER_UNITS").is_none_or(|v| v != "yes") {
        let _ = writeln!(std::io::stderr(), "NOT RUN: {name}, not asked for");
        return;
    }
    assert!(!rustix::process::geteuid().is_root(), "never as root");
    let run = Command::new("systemd-run")
        .args(["--user", "--wait", "--pipe", "--collect", "--quiet"])
        .args([
            "--property=Delegate=cpu memory pids",
            "--setenv=ZCAGE_IN_UNIT=yes",
        ])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{said}");
    // A name that no test has would run none and succeed.
    let out = String::from_utf8_lossy(&run.stdout);
    assert!(out.contains("1 passed"), "{out}");
}

/// The unit's own group, with this process moved out of the way into one below it.
fn unit() -> (PathBuf, String) {
    let text = fs::read_to_string("/proc/self/cgroup").unwrap();
    let unit = group::own(text.trim_end()).unwrap();
    let own = group::Group::make(unit.join("test")).unwrap();
    own.add(std::process::id()).unwrap();
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    (unit, mounts)
}

fn names(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).unwrap();
    let folders = entries.flatten().filter(|e| e.path().is_dir());
    folders
        .map(|e| e.file_name().into_string().unwrap())
        .collect()
}

#[test]
fn real_groups_take_every_limit_and_none_is_left() {
    if std::env::var_os("ZCAGE_IN_UNIT").is_none() {
        return in_a_unit("real_groups_take_every_limit_and_none_is_left");
    }
    let (unit, mounts) = unit();
    let all = Groups {
        only_version_2: true,
        kill: true,
        swap_limit: true,
        limited: ["cpu", "memory", "pids"].map(str::to_owned).to_vec(),
    };
    // Twice, because the first one has to be gone.
    assert_eq!(groups(&unit, &mounts).unwrap(), all);
    assert_eq!(groups(&unit, &mounts).unwrap(), all);
    assert_eq!(names(&unit), ["test"]);

    // Version 1 beside it, and version 2 in another place.
    let beside = format!("{mounts}40 30 0:30 / /mnt/v1 rw - cgroup cgroup rw,cpu\n");
    assert!(!groups(&unit, &beside).unwrap().only_version_2);
    let elsewhere = VERSION_2.replace("/sys/fs/cgroup", "/mnt");
    assert!(!groups(&unit, &elsewhere).unwrap().only_version_2);

    // Whoever may not make a group learns nothing.
    fs::set_permissions(&unit, Permissions::from_mode(0o500)).unwrap();
    let denied = groups(&unit, &mounts).unwrap_err();
    fs::set_permissions(&unit, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(denied.kind(), ErrorKind::PermissionDenied);
}

/// `check.no-controller`, as far as it goes without root. systemd can give a unit more
/// than it asked for, so a group between the two leaves one controller out.
#[test]
fn a_controller_that_the_parent_does_not_get_is_named() {
    if std::env::var_os("ZCAGE_IN_UNIT").is_none() {
        return in_a_unit("a_controller_that_the_parent_does_not_get_is_named");
    }
    let (unit, mounts) = unit();
    for (missing, condition) in [
        ("cpu", C::CpuController),
        ("memory", C::MemoryController),
        ("pids", C::PidsController),
    ] {
        let all = ["cpu", "memory", "pids"];
        let on = all.map(|c| format!("{}{c}", if c == missing { '-' } else { '+' }));
        fs::write(unit.join("cgroup.subtree_control"), on.join(" ")).unwrap();
        let parent = group::Group::make(unit.join("between")).unwrap();
        let seen = groups(parent.path(), &mounts).unwrap();
        assert_eq!(names(parent.path()), Vec::<String>::new());
        parent.remove().unwrap();

        // Without the controller of memory there is no limit for swap either.
        assert_eq!(seen.swap_limit, missing != "memory");
        let groups = Some(seen);
        let facts = Facts {
            groups,
            ..Facts::default()
        };
        let found = judge(&facts, &[]);
        let failed = found.failed().map(|(condition, _)| condition);
        let mut wanted = vec![C::TestedSystem, condition];
        if missing == "memory" {
            wanted.insert(1, C::ControlGroups);
        }
        assert_eq!(failed.collect::<Vec<_>>(), wanted, "{missing}");
    }
}

#[test]
fn the_memory_of_the_machine_is_read_or_not_known() {
    let proc = common::folder("facts-memory");
    assert_eq!(memory(&proc), None);
    let file = |text: &str| {
        write(proc.join("meminfo"), text);
        memory(&proc)
    };
    let usual = "MemTotal:       16384 kB\nMemFree:         1 kB\n";
    assert_eq!(file(usual), Some(16 << 20));
    assert_eq!(file("MemFree: 1 kB\nMemTotal: 2 kB\n"), Some(2048));
    for bad in [
        "",
        "MemFree: 1 kB\n",
        "MemTotal: 1\n",
        "MemTotal: 1 MB\n",
        "MemTotal: x kB\n",
        "MemTotal: -1 kB\n",
        "MemTotal: 18446744073709551615 kB\n",
    ] {
        assert_eq!(file(bad), None, "{bad}");
    }
    assert!(memory(Path::new("/proc")).unwrap() > 64 << 20);
}

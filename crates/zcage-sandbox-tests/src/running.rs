//! What each process of a sandbox may be while its task runs (SEC-ISO-005).
//!
//! **The expected values come from gVisor's source at `release-20261222.0`, and
//! were written down before the first run that looked.** With `--directfs=false`,
//! `--network=none` and `--platform=systrap`:
//!
//! | Process | Expected | Source |
//! | --- | --- | --- |
//! | File server, one | The task's own user, in the user namespace of the spec. Six capabilities in all five sets, and a filter | `runsc/cmd/gofer.go`: `caps`, `goferCaps`, `filter.Install` |
//! | Sentry, one, the first process of its namespace | 65534, in a user namespace that holds only that user. No capability in any set, and a filter | `pkg/test/sandboxposture/expected.go`: `Expected`. `runsc/sandbox/sandbox.go`: `createSandboxProcess` |
//! | Stubs, two or more, which run the task's code | As the Sentry, whose children they are | `pkg/sentry/platform/systrap/subprocess_linux.go`: `forkStub`. `systrap_unsafe.go`: `clone`, which makes a process for each thread |
//!
//! Each of them has a network with loopback only: `createSandboxProcess` in
//! `runsc/sandbox/sandbox.go` and `createGoferProcess` in
//! `runsc/container/container.go` start both in an empty one.
//!
//! The programs that unmount `/proc` have ended by then, because the Sentry waits
//! for its own just before it filters its system calls. Systrap needs no program
//! that holds files.

/// `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`,
/// `CAP_FSETID` and `CAP_SYS_CHROOT`.
const FILE_SERVER: &str = "000000000004001f";
const NONE: &str = "0000000000000000";
const SENTRY: u32 = 65534;
/// One stub process and one thread of it, which has a process ID of its own.
const FEWEST_STUBS: usize = 2;

/// The files of one process in `/proc`, as text.
#[derive(Clone, Debug, Default)]
pub struct Process {
    /// `status` of each of its threads.
    pub threads: Vec<String>,
    pub uid_map: String,
    pub gid_map: String,
    /// `net/dev`: the interfaces of its network, seen from outside.
    pub network: String,
}

/// The names of the interfaces, after two lines of headings.
fn interfaces(process: &Process) -> Vec<&str> {
    let lines = process.network.lines().skip(2);
    lines
        .map(|l| l.split_once(':').map_or(l, |(name, _)| name).trim())
        .collect()
}

/// Whether each of them has a network, and nothing in it but loopback.
pub fn only_loopback(processes: &[Process]) -> bool {
    !processes.is_empty() && processes.iter().all(|p| interfaces(p) == ["lo"])
}

/// One field of a status or a map, with single spaces.
fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn field(status: &str, name: &str) -> String {
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'));
    line.map_or_else(|| "missing".to_owned(), words)
}

/// Whether this thread has ended. The first one of a process is listed for as long
/// as others of it run.
pub fn is_zombie(status: &str) -> bool {
    field(status, "State").starts_with('Z')
}

/// The facts of one process on one line.
pub fn facts(process: &Process) -> String {
    let first = process.threads.first().map_or("", String::as_str);
    let shown = [
        "Name",
        "State",
        "NSpid",
        "Uid",
        "Gid",
        "Groups",
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapBnd",
        "CapAmb",
        "NoNewPrivs",
        "Seccomp",
    ]
    .map(|name| format!("{name} [{}]", field(first, name)));
    format!(
        "{} threads [{}] uid_map [{}] gid_map [{}] interfaces [{}]",
        shown.join(" "),
        process.threads.len(),
        words(&process.uid_map),
        words(&process.gid_map),
        interfaces(process).join(" ")
    )
}

/// Whether every thread has only `user`, no other group, exactly `capabilities` in
/// each set, no way to gain more, a filter for its system calls, and no network but
/// loopback (SEC-NET-001).
fn is(process: &Process, user: u32, capabilities: &str, map: &str) -> bool {
    let four = [user; 4].map(|u| u.to_string()).join(" ");
    let wanted = [
        ("Uid", four.as_str()),
        ("Gid", &four),
        ("Groups", ""),
        ("CapInh", capabilities),
        ("CapPrm", capabilities),
        ("CapEff", capabilities),
        ("CapBnd", capabilities),
        ("CapAmb", capabilities),
        ("NoNewPrivs", "1"),
        ("Seccomp", "2"),
    ];
    let thread =
        |status: &String| !is_zombie(status) && wanted.iter().all(|(n, v)| field(status, n) == *v);
    !process.threads.is_empty()
        && process.threads.iter().all(thread)
        && words(&process.uid_map) == map
        && words(&process.gid_map) == map
        && interfaces(process) == ["lo"]
}

/// Whether `processes` are exactly what the table above says. `files` is the user
/// of this task's file server, and `files_map` its user namespace.
pub fn judge(processes: &[Process], files: u32, files_map: &str) -> Result<String, String> {
    let (mut servers, mut sentries, mut stubs) = (0, 0, 0);
    let sentry_map = format!("{SENTRY} {SENTRY} 1");
    for process in processes {
        let first = process.threads.first().map_or("", String::as_str);
        // The last number is the ID in the innermost namespace.
        let first_there = field(first, "NSpid").split(' ').next_back() == Some("1");
        if is(process, files, FILE_SERVER, files_map) && first_there {
            servers += 1;
        } else if is(process, SENTRY, NONE, &sentry_map) {
            *(if first_there {
                &mut sentries
            } else {
                &mut stubs
            }) += 1;
        } else {
            return Err(format!("not planned: {}", facts(process)));
        }
    }
    let found = format!("{servers} file server, {sentries} Sentry, {stubs} stubs");
    if servers == 1 && sentries == 1 && stubs >= FEWEST_STUBS {
        Ok(found)
    } else {
        Err(format!("not the planned number: {found}"))
    }
}

/// Whether a task saw exactly these variables, each once and in any order, and then
/// exactly these arguments in their order. gVisor keeps the variables in a Go map
/// (`runsc/specutils/specutils.go`, `ResolveEnvs`), so their order is random.
pub fn has_environment(lines: &[&str], variables: &[&str], arguments: &[&str]) -> bool {
    let Some((seen, rest)) = lines.split_at_checked(variables.len()) else {
        return false;
    };
    let sorted = |all: &[&str]| {
        let mut all: Vec<String> = all.iter().map(|v| (*v).to_owned()).collect();
        all.sort();
        all
    };
    let wanted: Vec<String> = arguments.iter().map(|a| format!("argument {a}")).collect();
    sorted(seen) == sorted(variables) && rest == wanted
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILES: u32 = 900_001;
    const MAP: &str = "0 900001 1 1000 900002 1";
    const NETWORK: &str = "Inter-|   Receive  |  Transmit\n face |bytes    packets|bytes\n    \
                           lo:       0       0       0\n";

    fn process(user: u32, inner: u32, capabilities: &str) -> Process {
        let four = [user; 4].map(|u| u.to_string()).join("\t");
        let sets = ["Inh", "Prm", "Eff", "Bnd", "Amb"]
            .map(|s| format!("Cap{s}:\t{capabilities}\n"))
            .concat();
        let status = format!(
            "Name:\texe\nState:\tS (sleeping)\nUid:\t{four}\nGid:\t{four}\nGroups:\t \nNSpid:\t77\t{inner}\n{sets}\
             NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"
        );
        let map = if user == FILES {
            "         0     900001          1\n      1000     900002          1\n"
        } else {
            "     65534      65534          1\n"
        };
        Process {
            threads: vec![status.clone(), status],
            uid_map: map.to_owned(),
            gid_map: map.to_owned(),
            network: NETWORK.to_owned(),
        }
    }

    fn planned() -> Vec<Process> {
        vec![
            process(FILES, 1, FILE_SERVER),
            process(SENTRY, 1, NONE),
            process(SENTRY, 9, NONE),
            process(SENTRY, 10, NONE),
        ]
    }

    #[test]
    fn the_planned_processes_pass() {
        let mut all = planned();
        assert!(judge(&all, FILES, MAP).is_ok());
        all.push(process(SENTRY, 11, NONE));
        assert!(judge(&all, FILES, MAP).is_ok());
    }

    #[test]
    fn each_missing_one_fails() {
        for n in 0..4 {
            let mut all = planned();
            all.remove(n);
            assert!(judge(&all, FILES, MAP).is_err(), "{n}");
        }
        assert!(judge(&[], FILES, MAP).is_err());
    }

    #[test]
    fn one_too_many_or_an_unknown_one_fails() {
        for more in [
            process(FILES, 1, FILE_SERVER),
            process(FILES, 5, FILE_SERVER),
            process(SENTRY, 1, NONE),
            process(0, 7, NONE),
            process(FILES + 1, 7, NONE),
            // The program that unmounts `/proc`, if it were still there.
            process(SENTRY, 7, "00000000002c0100"),
            Process::default(),
        ] {
            let mut all = planned();
            all.push(more);
            assert!(judge(&all, FILES, MAP).is_err());
        }
    }

    /// Also when only the last thread differs.
    #[test]
    fn each_fact_counts_in_every_thread() {
        for n in 0..4 {
            let own = if n == 0 { FILE_SERVER } else { NONE };
            let user = if n == 0 { FILES } else { SENTRY };
            let mut changes: Vec<(String, String)> = ["Inh", "Prm", "Eff", "Bnd", "Amb"]
                .iter()
                .map(|s| {
                    (
                        format!("Cap{s}:\t{own}"),
                        format!("Cap{s}:\t00000000002c0100"),
                    )
                })
                .collect();
            for (from, to) in [
                ("S (sleeping)", "Z (zombie)"),
                ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
                ("Seccomp:\t2", "Seccomp:\t0"),
                ("Groups:\t \n", "Groups:\t0 \n"),
                ("Seccomp:\t2\n", ""),
            ] {
                changes.push((from.to_owned(), to.to_owned()));
            }
            for id in ["Uid", "Gid"] {
                changes.push((format!("{id}:\t{user}"), format!("{id}:\t0")));
            }
            for (from, to) in changes {
                let mut all = planned();
                let last = all[n].threads.last_mut().unwrap();
                let changed = last.replace(&from, &to);
                assert_ne!(*last, changed, "{from}");
                *last = changed;
                assert!(judge(&all, FILES, MAP).is_err(), "{n} {from}");
            }
            // The host's own user namespace.
            for of_groups in [false, true] {
                let mut all = planned();
                let host = "0 0 4294967295\n".to_owned();
                if of_groups {
                    all[n].gid_map = host;
                } else {
                    all[n].uid_map = host;
                }
                assert!(judge(&all, FILES, MAP).is_err(), "{n}");
            }
            let more = format!("{NETWORK}  eth0: 1 1 1\n");
            let other = NETWORK.replace("lo:", "eth0:");
            let none = NETWORK.lines().take(2).collect::<Vec<_>>().join("\n");
            for network in [more, other, none, String::new()] {
                let mut all = planned();
                all[n].network = network;
                assert!(judge(&all, FILES, MAP).is_err(), "{n}");
            }
        }
    }

    #[test]
    fn only_the_order_of_the_variables_is_free() {
        let is = |lines: &[&str]| has_environment(lines, &["PATH=/", "HOME=/"], &["/p", "a", "b"]);
        assert!(is(&[
            "PATH=/",
            "HOME=/",
            "argument /p",
            "argument a",
            "argument b"
        ]));
        assert!(is(&[
            "HOME=/",
            "PATH=/",
            "argument /p",
            "argument a",
            "argument b"
        ]));
        for wrong in [
            &[
                "PATH=/",
                "HOME=/",
                "argument /p",
                "argument b",
                "argument a",
            ][..],
            &[
                "PATH=/",
                "HOME=/",
                "X=1",
                "argument /p",
                "argument a",
                "argument b",
            ],
            &[
                "PATH=/",
                "HOME=/",
                "PATH=/",
                "argument /p",
                "argument a",
                "argument b",
            ],
            &[
                "PATH=/",
                "PATH=/",
                "argument /p",
                "argument a",
                "argument b",
            ],
            &[
                "PATH=/",
                "HOME=/x",
                "argument /p",
                "argument a",
                "argument b",
            ],
            &["PATH=/", "argument /p", "argument a", "argument b"],
            &[
                "PATH=/",
                "argument /p",
                "HOME=/",
                "argument a",
                "argument b",
            ],
            &["PATH=/", "HOME=/", "argument /p", "argument a"],
            &[
                "PATH=/",
                "HOME=/",
                "argument /p",
                "argument a",
                "argument b",
                "argument c",
            ],
            &["PATH=/"],
            &[],
        ] {
            assert!(!is(wrong), "{wrong:?}");
        }
    }
}

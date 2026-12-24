//! SEC-ISO-003: the list of system calls for each profile. The finished filter is
//! compared with the list, for every call that gVisor knows and on both CPUs. The list
//! is compared with gVisor's table, with the measured calls and with the design.
//!
//! **This shows what `runsc` is told.** `run.calls-*` in the sandbox tests show what
//! it does.
#![cfg(target_os = "linux")]

mod common;

use common::filter::{Answer, TABLE, answer, known};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use zcage_artifacts::list::GVISOR;
use zcage_helper::calls::{Calls, Cpu, ENOSYS, EPERM, filter, of};

const DESIGN: &str = include_str!("../../../docs/design/zb-m1-calls.md");
const MEASURED: &str = include_str!("../../zcage-sandbox-tests/tools/measured-calls.txt");
/// These were measured, now or in ZCAG-68, and are refused on purpose. Programs go on without them.
const LEFT_OUT: [&str; 4] = ["clone3", "fchmodat2", "io_uring_enter", "io_uring_setup"];
/// The upper half of an argument, which the kernel does not read here.
const UPPER: u64 = 0xffff_ffff_0000_0000;

fn explorer() -> &'static Calls {
    of("explorer").unwrap()
}

fn place(cpu: Cpu) -> usize {
    match cpu {
        Cpu::X86_64 => 0,
        Cpu::Arm64 => 1,
    }
}

/// The calls whose answer differs from the list, on one CPU.
fn differ(filter: &Value, cpu: Cpu) -> BTreeSet<String> {
    differ_in(filter, cpu, None)
}

/// The same for one call only, if one is given.
fn differ_in(filter: &Value, cpu: Cpu, only: Option<&str>) -> BTreeSet<String> {
    let calls = explorer();
    let allowed = calls.allowed(cpu);
    let refused: Vec<_> = calls.refused.on(cpu).collect();
    let mut wrong = BTreeSet::new();
    let here = known().into_iter().filter(|k| k.on[place(cpu)]);
    for call in here.filter(|k| only.is_none_or(|only| only == k.name)) {
        let name = call.name;
        let mut expect = |value: u64, at: usize, wanted: Answer| {
            let mut arguments = [0; 6];
            arguments[at] = value;
            if answer(filter, name, arguments) != wanted {
                wrong.insert(name.to_owned());
            }
        };
        if let Some(l) = calls.limited.iter().find(|l| l.call == name) {
            let at = l.argument as usize;
            let no = Answer::Error(l.otherwise.into());
            for bit in 0..64 {
                let value = 1 << bit;
                let good = l.values.contains(&(value & l.mask));
                expect(value, at, if good { Answer::Allowed } else { no });
            }
            for value in l.values {
                expect(*value, at, Answer::Allowed);
                expect(value | !l.mask, at, Answer::Allowed);
                for bit in 0..64 {
                    let near = value ^ (1 << bit);
                    let good = l.values.contains(&(near & l.mask));
                    expect(near, at, if good { Answer::Allowed } else { no });
                }
            }
            continue;
        }
        let wanted = match name {
            n if allowed.contains(&n) => Answer::Allowed,
            n if refused.contains(&n) => Answer::Error(EPERM.into()),
            _ => Answer::Error(ENOSYS.into()),
        };
        for value in [0, 1, u64::MAX] {
            expect(value, 0, wanted);
        }
    }
    // A call that this gVisor does not know yet.
    if answer(filter, "a_later_call", [0; 6]) != Answer::Error(ENOSYS.into()) {
        wrong.insert("a_later_call".to_owned());
    }
    wrong
}

#[test]
fn every_call_gets_what_the_list_says() {
    for cpu in Cpu::ALL {
        assert_eq!(differ(&explorer().filter(cpu), cpu), BTreeSet::new());
    }
}

#[test]
fn the_values_that_matter_most() {
    for cpu in Cpu::ALL {
        let filter = explorer().filter(cpu);
        let ask = |call, first, second| answer(&filter, call, [first, second, 0, 0, 0, 0]);
        let error = Answer::Error;
        // Every `CLONE_NEW*` flag, with the flags of an ordinary child.
        let child = 0x0120_0011;
        assert_eq!(ask("clone", child, 0), Answer::Allowed);
        for flag in [
            0x80,
            0x2_0000,
            0x200_0000,
            0x400_0000,
            0x800_0000,
            0x1000_0000,
            0x2000_0000,
            0x4000_0000,
        ] {
            assert_eq!(ask("clone", child | flag, 0), error(1), "{flag:x}");
        }
        assert_eq!(ask("clone3", 0, 0), error(38));
        // AF_UNIX, and then IPv4, IPv6, netlink and packets.
        assert_eq!(ask("socket", 1, 1), Answer::Allowed);
        for family in [0, 2, 10, 16, 17] {
            assert_eq!(ask("socket", family, 1), error(97));
            assert_eq!(ask("socket", family | UPPER, 1), error(97));
        }
        // TCGETS, and then TIOCSTI, which types for the user, and FICLONE.
        assert_eq!(ask("ioctl", 0, 0x5401), Answer::Allowed);
        assert_eq!(ask("ioctl", 0, 0x5401 | UPPER), Answer::Allowed);
        for request in [0x5412, 0x4004_9409, 0x5412 | UPPER] {
            assert_eq!(ask("ioctl", 0, request), error(25));
        }
        // PR_SET_NAME, and then PR_SET_SECCOMP and PR_SET_DUMPABLE.
        assert_eq!(ask("prctl", 15, 0), Answer::Allowed);
        for option in [22, 4] {
            assert_eq!(ask("prctl", option, 0), error(22));
        }
        for call in [
            "mknodat", "ptrace", "unshare", "mount", "setuid", "bpf", "setns",
        ] {
            assert_eq!(ask(call, 0, 0), error(1), "{call}");
        }
        for call in ["memfd_create", "io_uring_setup", "seccomp", "execveat"] {
            assert_eq!(ask(call, 0, 0), error(38), "{call}");
        }
    }
}

/// Takes each part of the filter away, or changes it.
#[test]
fn a_changed_filter_is_noticed() {
    for cpu in Cpu::ALL {
        let good = explorer().filter(cpu);
        let count = good["syscalls"].as_array().unwrap().len();
        let limited: usize = explorer().limited.iter().map(|l| l.values.len() + 1).sum();
        assert_eq!(count, limited + 2);
        let notices = |what: &str, change: &dyn Fn(&mut Value)| {
            let mut changed = good.clone();
            change(&mut changed);
            assert_ne!(changed, good, "{what} changed nothing");
            assert_ne!(differ(&changed, cpu), BTreeSet::new(), "{what}");
        };
        notices("a default of allow", &|f| {
            f["defaultAction"] = json!("SCMP_ACT_ALLOW");
        });
        notices("another default error", &|f| {
            f["defaultErrnoRet"] = json!(1)
        });
        notices("no rules", &|f| f["syscalls"] = json!([]));
        let rules = |f: &mut Value| f["syscalls"].as_array_mut().unwrap().clone();
        for n in 0..count {
            notices(&format!("no rule {n}"), &|f| {
                f["syscalls"].as_array_mut().unwrap().remove(n);
            });
            let names = good["syscalls"][n]["names"].as_array().unwrap();
            for (at, name) in names.iter().enumerate() {
                let mut changed = good.clone();
                let left = changed["syscalls"][n]["names"].as_array_mut().unwrap();
                left.remove(at);
                let wrong = differ_in(&changed, cpu, name.as_str());
                assert_eq!(wrong.len(), 1, "rule {n} without {name}");
            }
            if good["syscalls"][n].get("args").is_some() {
                notices(&format!("rule {n} for every value"), &|f| {
                    f["syscalls"][n].as_object_mut().unwrap().remove("args");
                });
                for (part, value) in [("index", 5), ("value", 0), ("valueTwo", 7)] {
                    notices(&format!("rule {n}, {part}"), &|f| {
                        f["syscalls"][n]["args"][0][part] = json!(value);
                    });
                }
            }
        }
        // The rule that refuses a call, moved before those that allow a value of it.
        let mut start = 0;
        for l in explorer().limited {
            let last = start + l.values.len();
            notices(&format!("{} refused first", l.call), &|f| {
                let mut moved = rules(f);
                let refuse = moved.remove(last);
                moved.insert(start, refuse);
                f["syscalls"] = moved.into();
            });
            start = last + 1;
        }
    }
}

#[test]
fn a_profile_without_a_list_gets_nothing() {
    for name in ["", "Explorer", "explorer2", "builder"] {
        assert!(of(name).is_none(), "{name}");
        let filter = filter(name);
        for call in known() {
            let said = answer(&filter, call.name, [1; 6]);
            assert_eq!(said, Answer::Error(38), "{}", call.name);
        }
    }
    assert_eq!(
        filter("explorer"),
        explorer().filter(Cpu::here().expect("a CPU with a list"))
    );
}

/// `runsc` skips a name that it does not know, and only its log says so.
#[test]
fn runsc_knows_every_name() {
    assert!(TABLE.contains(&format!(" at {GVISOR},")), "another version");
    let known = known();
    assert_eq!(known.len(), 385);
    let find = |name: &str| known.iter().find(|k| k.name == name);
    for cpu in Cpu::ALL {
        let has = |name: &str| find(name).is_some_and(|k| k.on[place(cpu)]);
        let works = |name: &str| has(name) && find(name).is_some_and(|k| k.works);
        let limited = explorer().limited.iter().map(|l| l.call);
        for name in explorer().allowed(cpu).into_iter().chain(limited) {
            assert!(works(name), "{name} on {cpu:?}");
        }
        for name in explorer().refused.on(cpu) {
            assert!(has(name), "{name} on {cpu:?}");
        }
    }
    let only: Vec<_> = explorer().allowed.iter().collect();
    for group in only.into_iter().chain([&explorer().refused]) {
        for name in group.x86_64 {
            assert!(!find(name).unwrap().on[1], "ARM64 has {name} too");
        }
    }
}

#[test]
fn no_name_is_there_twice() {
    for cpu in Cpu::ALL {
        let mut all = explorer().allowed(cpu);
        all.extend(explorer().refused.on(cpu));
        all.extend(explorer().limited.iter().map(|l| l.call));
        let once: BTreeSet<_> = all.iter().collect();
        assert_eq!(once.len(), all.len());
    }
}

#[test]
fn every_measured_call_is_allowed_or_left_out_on_purpose() {
    let mut seen = 0;
    for line in MEASURED.lines().filter(|l| !l.starts_with('#')) {
        let words: Vec<_> = line.split(' ').collect();
        let [name, x86_64, arm64] = words[..] else {
            panic!("{line:?}")
        };
        for (cpu, count) in [(Cpu::X86_64, x86_64), (Cpu::Arm64, arm64)] {
            if count == "0" {
                continue;
            }
            seen += 1;
            let listed = explorer().allowed(cpu).contains(&name)
                || explorer().limited.iter().any(|l| l.call == name);
            assert_eq!(listed, !LEFT_OUT.contains(&name), "{name} on {cpu:?}");
        }
    }
    assert_eq!(seen, 123 + 113);
}

/// The words in code marks of one cell.
fn names(cell: &str) -> Vec<&str> {
    cell.split('`').skip(1).step_by(2).collect()
}

/// The rows of the design's table that starts with this heading.
fn table(heading: &str) -> Vec<Vec<&'static str>> {
    let at = DESIGN.find(heading).expect(heading);
    let rows = DESIGN[at..].lines().take_while(|l| l.starts_with('|'));
    rows.skip(2)
        .map(|row| {
            let row = row.trim_start_matches("| ").trim_end_matches(" |");
            row.split(" | ").collect()
        })
        .collect()
}

#[test]
fn the_design_names_the_same_calls() {
    let sorted = |mut names: Vec<&'static str>| {
        names.sort_unstable();
        names
    };
    let rows = table("| Group, and why a read-only task needs it |");
    assert_eq!(rows.len(), explorer().allowed.len());
    for (row, group) in rows.iter().zip(explorer().allowed) {
        assert!(row[0].contains(&format!("**{}.**", group.what)), "{row:?}");
        let both = [names(row[1]), names(row[2])].concat();
        let x86_64 = [names(row[3]), names(row[4])].concat();
        assert_eq!(sorted(both), sorted(group.both.to_vec()), "{}", group.what);
        assert_eq!(sorted(x86_64), sorted(group.x86_64.to_vec()));
    }
    let limited = table("| Call | Allowed | Otherwise |");
    let calls: Vec<_> = limited.iter().map(|row| names(row[0])[0]).collect();
    let listed: Vec<_> = explorer().limited.iter().map(|l| l.call).collect();
    assert_eq!(calls, listed);
    for (row, l) in limited.iter().zip(explorer().limited) {
        // The mask is what the design says about `clone`.
        let said = names(row[1]);
        if l.call == "clone" {
            assert_eq!(said, [format!("0x{:x}", l.mask)]);
        } else {
            assert_eq!(said.len(), l.values.len(), "{}", l.call);
        }
        let error = match l.otherwise {
            1 => "EPERM",
            22 => "EINVAL",
            25 => "ENOTTY",
            97 => "EAFNOSUPPORT",
            _ => "?",
        };
        assert_eq!(names(row[2]), [error]);
    }
    let refused = table("| On both CPUs | Only on x86-64 |");
    assert_eq!(names(refused[0][0]), explorer().refused.both);
    assert_eq!(names(refused[0][1]), explorer().refused.x86_64);
}

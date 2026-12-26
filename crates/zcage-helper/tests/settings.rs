//! SEC-ISO-001, SEC-ISO-003, SEC-RES-001: every gVisor setting (GV) of
//! `docs/decisions/0001-linux-backend.md` that shows in the finished
//! specification or command line.
//!
//! [`wrong`] is written apart from the code that builds them, from that
//! document. Each test then takes one setting away and must see that one named.
//! **This shows what `runsc` is told, not what it does.** GV5's read-back and
//! GV19 need root and are not tested here. `runsc.rs` tests GV17 and GV18.
#![cfg(target_os = "linux")]

mod common;

use common::filter::{Answer, answer};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use zcage_helper::calls::filter;
use zcage_helper::runsc::{Runsc, Streams};
use zcage_helper::spec::{Id, Ids, Place, config, expected_limits};

const CGROUP: &str = "/zcage/task-1/sandbox";

/// Everything that `runsc` is told in order to make the sandbox.
#[derive(Clone)]
struct Told {
    config: Value,
    create: Vec<String>,
}

fn id(user: u32, group: u32) -> Id {
    Id { user, group }
}

fn told() -> Told {
    let place = Place {
        image: Path::new("/opt/zcage/image"),
        copies: Path::new("/run/zcage/task-1/copies"),
        cgroup: CGROUP,
        // The two ranges start at different numbers, so a mix-up shows.
        ids: Ids {
            writer: id(700_001, 800_001),
            files: id(700_002, 800_002),
            workload: id(700_003, 800_003),
        },
    };
    let runsc = Runsc {
        program: "/opt/zcage/runsc".into(),
        states: "/run/zcage/state".into(),
    };
    let (stdin, _) = std::io::pipe().unwrap();
    let (_, stdout) = std::io::pipe().unwrap();
    let stderr = stdout.try_clone().unwrap();
    let streams = Streams {
        stdin,
        stdout,
        stderr,
    };
    let create = runsc.create("task-1", Path::new("/run/zcage/task-1"), streams);
    Told {
        config: config(&common::order(), place),
        create: create
            .get_args()
            .map(|a| a.to_str().unwrap().to_owned())
            .collect(),
    }
}

/// The names of the settings that are missing or wrong. "other" is anything that
/// no setting asks for.
fn wrong(told: &Told) -> BTreeSet<&'static str> {
    let mut wrong = BTreeSet::new();
    let mut need = |ok: bool, name| {
        if !ok {
            wrong.insert(name);
        }
    };

    // Each flag exactly once and with this value. All others are refused.
    let (flags, rest): (Vec<&str>, Vec<&str>) = {
        let all: Vec<&str> = told.create.iter().map(String::as_str).collect();
        let is_flag = |a: &&str| a.starts_with("--") || a.starts_with("/run/zcage/state");
        let verb = all.iter().take_while(|a| is_flag(a)).count();
        (all[..verb].to_vec(), all[verb..].to_vec())
    };
    need(
        rest == ["create", "--bundle", "/run/zcage/task-1", "task-1"],
        "GV12",
    );
    let known = [
        ("--network=none", "GV1"),
        ("--device-cgroup=enforce", "GV4"),
        ("--sandbox-creation-cpu-policy=1x", "GV6"),
        ("--sandbox-lifecycle-cpu-policy=1x", "GV6"),
        ("--overlay2=none", "GV8"),
        ("--oci-seccomp=true", "GV10"),
        ("--control-rpc-stop-timeout=15s", "GV12"),
        ("--directfs=false", "GV11"),
        ("--platform=systrap", "GV15"),
        ("--host-uds=none", "GV15"),
        ("--host-fifo=none", "GV15"),
        ("--character-device-policy=emulated-only", "other"),
        ("--host-settings=check", "GV23"),
        ("--sidecar-release-enforcement-policy=ALWAYS", "GV18"),
    ];
    for (flag, name) in known {
        need(flags.iter().filter(|f| **f == flag).count() == 1, name);
    }
    for flag in &flags {
        let name = flag.split('=').next().unwrap();
        let twice = known.iter().find(|k| k.0.split('=').next() == Some(name));
        let blame = match name {
            "--rootless" => "GV2",
            "--ignore-cgroups" => "GV3",
            "--allow-flag-override" => "GV7",
            "--no-root-container" => "GV12",
            "--shared-root" => "GV21",
            n if n.starts_with("/run/zcage/state") => "GV21",
            n if [
                "debug",
                "strace",
                "profile",
                "log-packets",
                "TESTONLY",
                "trace",
            ]
            .iter()
            .any(|part| n.contains(part)) =>
            {
                "GV14"
            }
            _ => twice.map_or("other", |k| k.1),
        };
        let allowed = known.iter().any(|k| k.0 == *flag)
            || ["--root", "/run/zcage/state/task-1"].contains(flag);
        need(allowed, blame);
    }

    let c = &told.config;
    let keys = |v: &Value| -> Vec<String> {
        let mut k: Vec<_> = v
            .as_object()
            .into_iter()
            .flatten()
            .map(|m| m.0.clone())
            .collect();
        k.sort();
        k
    };
    need(c.get("annotations").is_none(), "GV7");
    // `hooks` would run programs on the host, as root.
    let top = [
        "hostname",
        "linux",
        "mounts",
        "ociVersion",
        "process",
        "root",
    ];
    need(
        keys(c)
            .iter()
            .all(|k| k == "annotations" || top.contains(&k.as_str())),
        "other",
    );
    need(c["root"]["readonly"] == true, "GV8");
    // Nothing that this checker does not know, at any depth that has names.
    let known = |at: &str, names: &[&str]| {
        let found = c.pointer(at).map(&keys).unwrap_or_default();
        found.iter().all(|k| names.contains(&k.as_str()))
    };
    let deeper = [
        ("/root", &["path", "readonly"][..]),
        (
            "/process",
            &[
                "args",
                "capabilities",
                "cwd",
                "env",
                "noNewPrivileges",
                "rlimits",
                "terminal",
                "user",
            ],
        ),
        (
            "/linux",
            &[
                "cgroupsPath",
                "gidMappings",
                "namespaces",
                "resources",
                "seccomp",
                "uidMappings",
            ],
        ),
        ("/linux/resources", &["cpu", "devices", "memory", "pids"]),
        ("/linux/resources/memory", &["limit", "swap"]),
        ("/linux/resources/pids", &["limit"]),
        (
            "/linux/seccomp",
            &["defaultAction", "defaultErrnoRet", "syscalls"],
        ),
        (
            "/process/capabilities",
            &[
                "ambient",
                "bounding",
                "effective",
                "inheritable",
                "permitted",
            ],
        ),
    ];
    for (at, names) in deeper {
        need(known(at, names), "other");
    }
    // The same for each entry of a list.
    let entries = [
        ("/mounts", &["destination", "type", "source", "options"][..]),
        ("/process/rlimits", &["type", "soft", "hard"]),
        ("/linux/namespaces", &["type", "path"]),
        (
            "/linux/seccomp/syscalls",
            &["names", "action", "errnoRet", "args"],
        ),
    ];
    for (at, names) in entries {
        let count = c.pointer(at).and_then(Value::as_array).map_or(0, Vec::len);
        for n in 0..count {
            need(known(&format!("{at}/{n}"), names), "other");
        }
    }

    let p = &c["process"];
    need(
        p["terminal"] == false && p.get("consoleSize").is_none(),
        "GV17",
    );
    need(p["env"] == json!(["PATH=/", "HOME=/"]), "GV20");
    need(p["noNewPrivileges"] == true, "other");
    need(p["user"] == json!({ "uid": 1000, "gid": 1000 }), "other");
    need(
        p["cwd"] == "/" && p["args"] == json!(["/probe", "read=/in", "two words", ""]),
        "other",
    );
    need(
        p["rlimits"].as_array().is_some_and(|r| r.len() <= 2),
        "other",
    );
    let caps = &p["capabilities"];
    for set in [
        "bounding",
        "effective",
        "permitted",
        "inheritable",
        "ambient",
    ] {
        need(caps[set] == json!([]), "other");
    }
    let limit = |kind: &str| p["rlimits"].as_array()?.iter().find(|r| r["type"] == kind);
    let processes = limit("RLIMIT_NPROC");
    need(
        processes.is_some_and(|r| r["soft"] == 32 && r["hard"] == 32),
        "GV13",
    );

    // Exactly these three mounts. Every one that can be written has a size.
    let mounts = c["mounts"].as_array().cloned().unwrap_or_default();
    let mount = |at: &str| mounts.iter().find(|m| m["destination"] == at);
    let has = |m: Option<&Value>, wanted: &[&str]| {
        let options = m.and_then(|m| m["options"].as_array().cloned());
        let options = options.unwrap_or_default();
        options.len() == wanted.len() && wanted.iter().all(|w| options.contains(&json!(w)))
    };
    need(
        mount("/tmp").is_some_and(|m| m["type"] == "tmpfs")
            && has(
                mount("/tmp"),
                &["nosuid", "nodev", "noexec", "size=1048576"],
            ),
        "GV9",
    );
    need(
        mount("/in").is_some_and(|m| m["source"] == "/run/zcage/task-1/copies")
            && has(mount("/in"), &["bind", "ro", "nosuid", "nodev"]),
        "other",
    );
    let places: BTreeSet<_> = mounts
        .iter()
        .map(|m| m["destination"].clone().to_string())
        .collect();
    let extra = places
        .iter()
        .any(|p| !["\"/proc\"", "\"/tmp\"", "\"/in\""].contains(&p.as_str()));
    need(!extra && places.len() == mounts.len(), "other");

    let l = &c["linux"];
    need(l["cgroupsPath"] == CGROUP, "GV5");
    let r = &l["resources"];
    need(
        r["devices"] == json!([{ "allow": false, "access": "rwm" }]),
        "GV4",
    );
    need(
        r["cpu"] == json!({ "quota": 50_000, "period": 100_000 }),
        "GV6",
    );
    need(r["memory"]["limit"] == 536_870_912, "GV5");
    need(r["memory"]["swap"] == 536_870_912, "GV16");
    need(r["pids"]["limit"] == 1024, "GV5");
    // An allowlist: what it does not name is refused. `calls.rs` tests the list.
    let asked = |call, first| answer(&l["seccomp"], call, [first, 0, 0, 0, 0, 0]);
    let refused = ["mount", "ptrace", "bpf", "mknodat"]
        .iter()
        .all(|call| asked(call, 0) == Answer::Error(1));
    need(
        l["seccomp"]["defaultAction"] == "SCMP_ACT_ERRNO"
            && asked("a_later_call", 0) == Answer::Error(38)
            && asked("read", 0) == Answer::Allowed
            && asked("clone", 0x1000_0000) == Answer::Error(1)
            && refused,
        "GV10",
    );
    // Exactly the list of this launch's profile, and nothing beside it.
    need(l["seccomp"] == filter("explorer"), "GV10");

    let spaces: Vec<&Value> = l["namespaces"].as_array().into_iter().flatten().collect();
    let has_space = |kind: &str| spaces.iter().any(|n| n["type"] == kind);
    need(has_space("network"), "GV1");
    need(spaces.len() <= 6, "other");
    for kind in ["pid", "ipc", "uts", "mount", "user"] {
        need(has_space(kind), "other");
    }
    // A namespace with a path would join one that exists.
    need(spaces.iter().all(|n| n.get("path").is_none()), "other");
    let map = |files: u32, workload: u32| {
        json!([
            { "containerID": 0, "hostID": files, "size": 1 },
            { "containerID": 1000, "hostID": workload, "size": 1 },
        ])
    };
    need(l["uidMappings"] == map(700_002, 700_003), "other");
    need(l["gidMappings"] == map(800_002, 800_003), "other");
    wrong
}

/// Changes one thing and expects exactly `name` to be reported.
#[track_caller]
fn takes(name: &'static str, change: impl FnOnce(&mut Told)) {
    let mut changed = told();
    change(&mut changed);
    assert_eq!(wrong(&changed), BTreeSet::from([name]));
}

fn drop_flag(name: &'static str, flag: &str) {
    takes(name, |t| {
        let before = t.create.len();
        t.create.retain(|a| a.split('=').next() != Some(flag));
        assert_eq!(t.create.len() + 1, before, "{flag} was not there once");
    });
}

fn add_flag(name: &'static str, flag: &str) {
    takes(name, |t| t.create.insert(0, flag.to_owned()));
}

fn set(name: &'static str, at: &str, value: Value) {
    takes(name, |t| {
        let old = t.config.pointer_mut(at).expect("nothing there to change");
        assert_ne!(*old, value);
        *old = value;
    });
}

fn remove(name: &'static str, at: &str, member: &str) {
    takes(name, |t| {
        let parent = t.config.pointer_mut(at).unwrap().as_object_mut().unwrap();
        parent.remove(member).expect("nothing there to remove");
    });
}

#[test]
fn everything_is_set() {
    assert_eq!(wrong(&told()), BTreeSet::new());
}

#[test]
fn gv1_no_network() {
    drop_flag("GV1", "--network");
    add_flag("GV1", "--network=host");
    takes("GV1", |t| {
        let spaces = t.config["linux"]["namespaces"].as_array_mut().unwrap();
        spaces.retain(|n| n["type"] != "network");
    });
}

#[test]
fn gv2_never_rootless() {
    add_flag("GV2", "--rootless");
}

#[test]
fn gv3_never_without_control_groups() {
    add_flag("GV3", "--ignore-cgroups");
}

#[test]
fn gv4_devices_are_refused() {
    drop_flag("GV4", "--device-cgroup");
    remove("GV4", "/linux/resources", "devices");
}

#[test]
fn gv5_an_own_control_group_with_limits() {
    remove("GV5", "/linux", "cgroupsPath");
    remove("GV5", "/linux/resources", "pids");
    set("GV5", "/linux/resources/memory/limit", json!(-1));
}

#[test]
fn gv6_cpu_is_limited_from_the_beginning() {
    drop_flag("GV6", "--sandbox-creation-cpu-policy");
    drop_flag("GV6", "--sandbox-lifecycle-cpu-policy");
    // Without a quota in the specification, both flags do nothing.
    remove("GV6", "/linux/resources", "cpu");
}

#[test]
fn gv7_no_annotation() {
    takes("GV7", |t| {
        t.config["annotations"] = json!({ "dev.gvisor.flag.host-uds": "open" });
    });
    add_flag("GV7", "--allow-flag-override");
}

#[test]
fn gv8_nothing_writes_to_the_root() {
    drop_flag("GV8", "--overlay2");
    set("GV8", "/root/readonly", json!(false));
}

#[test]
fn gv9_tmp_has_a_size() {
    takes("GV9", |t| {
        let mounts = t.config["mounts"].as_array_mut().unwrap();
        mounts.retain(|m| m["destination"] != "/tmp");
    });
    set(
        "GV9",
        "/mounts/1/options",
        json!(["nosuid", "nodev", "noexec"]),
    );
}

#[test]
fn gv10_system_calls_are_filtered() {
    drop_flag("GV10", "--oci-seccomp");
    remove("GV10", "/linux", "seccomp");
}

#[test]
fn gv11_files_go_through_the_file_server() {
    drop_flag("GV11", "--directfs");
}

#[test]
fn gv12_create_start_and_wait_are_separate() {
    takes("GV12", |t| {
        let verb = t.create.iter_mut().find(|a| *a == "create").unwrap();
        *verb = "run".to_owned();
    });
    add_flag("GV12", "--no-root-container");
    // How long the Sentry still says how the task ended.
    drop_flag("GV12", "--control-rpc-stop-timeout");
    add_flag("GV12", "--control-rpc-stop-timeout=0s");
}

#[test]
fn gv13_processes_are_limited() {
    takes("GV13", |t| {
        let limits = t.config["process"]["rlimits"].as_array_mut().unwrap();
        limits.retain(|r| r["type"] != "RLIMIT_NPROC");
    });
    // A higher hard limit could be raised to from inside.
    set("GV13", "/process/rlimits/0/hard", json!(64));
}

#[test]
fn gv14_nothing_is_debugged() {
    for flag in [
        "--debug",
        "--strace",
        "--profile",
        "--log-packets",
        "--TESTONLY-unsafe-nonroot",
    ] {
        add_flag("GV14", flag);
    }
}

#[test]
fn gv15_no_endpoint_of_the_host() {
    drop_flag("GV15", "--platform");
    drop_flag("GV15", "--host-uds");
    drop_flag("GV15", "--host-fifo");
}

#[test]
fn gv16_no_swap() {
    remove("GV16", "/linux/resources/memory", "swap");
    set("GV16", "/linux/resources/memory/swap", json!(1 << 30));
}

#[test]
fn gv17_no_terminal() {
    set("GV17", "/process/terminal", json!(true));
}

#[test]
fn gv18_companions_must_match_the_release() {
    drop_flag("GV18", "--sidecar-release-enforcement-policy");
}

#[test]
fn gv20_the_environment_is_exact() {
    set("GV20", "/process/env", json!(["PATH=/"]));
    set(
        "GV20",
        "/process/env",
        json!(["PATH=/", "HOME=/", "TOKEN=x"]),
    );
}

#[test]
fn gv23_runsc_changes_no_setting_of_the_host() {
    drop_flag("GV23", "--host-settings");
    for other in ["adjust", "enforce", "ignore"] {
        takes("GV23", |t| {
            let flag = t
                .create
                .iter_mut()
                .find(|a| a.starts_with("--host-settings"));
            *flag.unwrap() = format!("--host-settings={other}");
        });
    }
}

#[test]
fn gv21_each_task_has_its_own_state() {
    let state = |t: &Told| t.create.iter().position(|a| a == "--root").unwrap() + 1;
    // One folder for all tasks, or the folder of another one.
    takes("GV21", |t| {
        let at = state(t);
        t.create[at] = "/run/zcage/state".to_owned();
    });
    takes("GV21", |t| {
        let at = state(t);
        t.create[at] = "/run/zcage/state/task-2".to_owned();
    });
    add_flag("GV21", "--shared-root=/run/zcage/state");
    // Every later command looks in the same place.
    let runsc = Runsc {
        program: "/opt/zcage/runsc".into(),
        states: "/run/zcage/state".into(),
    };
    for command in [runsc.start("a"), runsc.wait("a"), runsc.delete("a")] {
        let arguments: Vec<_> = command.get_args().collect();
        assert_eq!(arguments[..2], ["--root", "/run/zcage/state/a"]);
    }
}

#[test]
fn nothing_else_is_there() {
    takes("other", |t| {
        t.config["hooks"] = json!({ "prestart": [{ "path": "/bin/true" }] });
    });
    takes("other", |t| {
        let mounts = t.config["mounts"].as_array_mut().unwrap();
        mounts.push(json!({ "destination": "/host", "type": "bind", "source": "/" }));
    });
    set("other", "/linux/uidMappings/0/hostID", json!(0));
    takes("other", |t| {
        let spaces = t.config["linux"]["namespaces"].as_array_mut().unwrap();
        spaces.push(json!({ "type": "time" }));
    });
    // An earlier or later rule could allow a call again.
    for first in [true, false] {
        takes("GV10", |t| {
            let rules = &mut t.config["linux"]["seccomp"]["syscalls"];
            let rules = rules.as_array_mut().unwrap();
            let at = if first { 0 } else { rules.len() };
            let allow = json!({ "names": ["bpf"], "action": "SCMP_ACT_ALLOW" });
            rules.insert(at, allow);
        });
    }
    takes("GV10", |t| {
        t.config["linux"]["seccomp"]["defaultAction"] = json!("SCMP_ACT_ALLOW");
    });
    // A member that nobody asked for, wherever there are names.
    for at in [
        "",
        "/root",
        "/process",
        "/process/capabilities",
        "/linux",
        "/linux/resources",
        "/linux/resources/memory",
        "/linux/resources/pids",
        "/mounts/0",
        "/mounts/1",
        "/mounts/2",
        "/process/rlimits/0",
        "/linux/namespaces/0",
    ] {
        takes("other", |t| {
            let members = t.config.pointer_mut(at).unwrap().as_object_mut().unwrap();
            members.insert("devices2".to_owned(), json!([]));
        });
    }
    // The filter is compared as a whole too, so there it is both.
    for at in ["/linux/seccomp", "/linux/seccomp/syscalls/0"] {
        let mut t = told();
        t.config.pointer_mut(at).unwrap()["devices2"] = json!([]);
        assert_eq!(wrong(&t), BTreeSet::from(["GV10", "other"]));
    }
    for (at, member) in [
        ("/linux", "sysctl"),
        ("/linux", "devices"),
        ("/process", "apparmorProfile"),
    ] {
        takes("other", |t| {
            t.config.pointer_mut(at).unwrap()[member] = json!({})
        });
    }
    set(
        "other",
        "/process/capabilities/bounding",
        json!(["CAP_SYS_ADMIN"]),
    );
    set(
        "other",
        "/mounts/2/options",
        json!(["bind", "nosuid", "nodev"]),
    );
    add_flag("other", "--unknown=1");
}

#[test]
fn the_limits_to_read_back_are_those_that_were_set() {
    let limits = expected_limits(&common::order());
    let want = [
        ("cpu.max", "50000 100000"),
        ("memory.max", "536870912"),
        ("memory.swap.max", "0"),
        ("pids.max", "1024"),
    ];
    assert_eq!(
        limits.map(|(f, v)| (f, v)),
        want.map(|(f, v)| (f, v.to_owned()))
    );
}

//! SEC-GOV-005, SEC-ISO-005: what the installer asks of the machine itself, as far as it
//! can be tried without root.
//!
//! The system's own tools for accounts work on made-up files in an ordinary folder, and
//! made-up programs take the places of the others. The machine's own accounts are only read.
//! `user_units.rs` tries systemd.
#![cfg(target_os = "linux")]

#[path = "made_up/mod.rs"]
mod made_up;

use made_up::{GROUP, PASSWD, made_up};
use rustix::fs::{FlockOperation, flock};
use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_install::entries::{ACCOUNTS, IDS, MEMBERS};
use zcage_install::real::{Real, in_range};
use zcage_install::record::{Kind, accounts};
use zcage_install::system::System;

/// Every file without the copies that the tools keep of the one before.
fn files(machine: &Real) -> BTreeMap<PathBuf, String> {
    let etc = fs::read_dir(machine.root.join("etc")).unwrap();
    let paths = etc.map(|entry| entry.unwrap().path());
    let paths = paths.filter(|path| !path.to_str().unwrap().ends_with('-'));
    paths
        .map(|path| (path.clone(), fs::read_to_string(path).unwrap()))
        .collect()
}

#[test]
fn accounts_are_made_and_removed_by_the_systems_own_tools() {
    let machine = made_up("accounts", "me:100000:65536\n");
    let before = files(&machine);
    let mut made = BTreeMap::new();
    for (kind, name) in accounts() {
        assert_eq!(machine.number(kind, name).unwrap(), None, "{name}");
        let number = match (kind, made.get(&(Kind::UserIds as u8, name))) {
            (Kind::GroupIds, Some(first)) => *first,
            _ => machine.free(kind).unwrap(),
        };
        machine.add(kind, name, number).unwrap();
        assert_eq!(machine.number(kind, name).unwrap(), Some(number));
        // A second one with the same name is refused.
        let accounts = matches!(kind, Kind::User | Kind::Group);
        assert!(!accounts || machine.add(kind, name, number - 1).is_err());
        made.insert((kind as u8, name), number);
    }
    let after = files(&machine);
    let text = |file: &str| after[&machine.root.join("etc").join(file)].as_str();
    // 999 belongs to a group already, and no user may have it either.
    assert_eq!(
        text("group").strip_prefix(GROUP).unwrap(),
        "zcage:x:998:\nzcage-audit:x:997:\nzcage-tasks:x:996:\n"
    );
    assert_eq!(
        text("passwd").strip_prefix(PASSWD).unwrap(),
        "zcage-audit:x:995:997:zcage:/nonexistent:/usr/sbin/nologin\n\
         zcage-tasks:x:994:996:zcage:/nonexistent:/usr/sbin/nologin\n"
    );
    for file in ["subuid", "subgid"] {
        assert_eq!(
            text(file),
            format!("me:100000:65536\nzcage-tasks:165536:{IDS}\n")
        );
    }
    // No password lets anybody in.
    for name in ACCOUNTS {
        assert!(text("shadow").contains(&format!("\n{name}:!:")), "{name}");
    }
    // Each by itself, and a user before its group, as the steps do it.
    for (kind, name) in accounts().into_iter().rev() {
        // The tool takes the group of the same name along with the user.
        if machine.number(kind, name).unwrap().is_some() {
            machine.remove(kind, name).unwrap();
        }
        assert_eq!(machine.number(kind, name).unwrap(), None, "{name}");
    }
    assert_eq!(files(&machine), before);
}

#[test]
fn a_failed_tool_says_why() {
    let machine = made_up("fails", "");
    machine.add(Kind::Group, MEMBERS, 990).unwrap();
    let why = machine
        .add(Kind::Group, "another", 990)
        .unwrap_err()
        .to_string();
    assert!(why.contains("groupadd") && why.contains("990"), "{why}");
    let why = machine
        .remove(Kind::User, "nobody-here")
        .unwrap_err()
        .to_string();
    assert!(
        why.contains("userdel") && why.contains("does not exist"),
        "{why}"
    );
    // A group that a user has can't go, so the steps name it.
    assert!(machine.remove(Kind::Group, "me").is_err());
}

#[test]
fn a_range_overlaps_nothing() {
    let free = |ranges: &str| made_up("ranges", ranges).free(Kind::UserIds);
    assert_eq!(free("").unwrap(), 100_000);
    assert_eq!(free("me:100000:65536\n").unwrap(), 165_536);
    // Another order, a hole that is too small, one that just fits, and one inside.
    let small = IDS - 1;
    let after = 100_010 + small;
    assert_eq!(
        free(&format!("b:{after}:10\na:100000:10\n")).unwrap(),
        after + 10
    );
    let after = 100_010 + IDS;
    assert_eq!(
        free(&format!("b:{after}:10\na:100000:10\n")).unwrap(),
        100_010
    );
    assert_eq!(free("a:100000:5000\nb:100100:10\n").unwrap(), 105_000);
    assert_eq!(free("a:99000:1001\n\n# a:1:1\nb:5:0\n").unwrap(), 100_001);
    // Whatever nobody understands could be somebody's range.
    for odd in ["a:1\n", "a:x:5\n", "a:1:2:3\n", "a:4294967295:2\n"] {
        assert!(free(odd).is_err(), "{odd}");
    }
    assert!(
        free("a:100000:600000001\n").is_err(),
        "it would be over the limit"
    );

    // One file alone is enough, in any order, and so is an account with such a number.
    let machine = made_up("ranges", "");
    let etc = machine.root.join("etc");
    fs::write(etc.join("subuid"), "b:103072:10\na:100000:10\n").unwrap();
    assert_eq!(machine.free(Kind::UserIds).unwrap(), 103_082);
    fs::write(etc.join("subuid"), "").unwrap();
    fs::write(etc.join("subgid"), "me:100000:65536\n").unwrap();
    assert_eq!(machine.free(Kind::UserIds).unwrap(), 165_536);
    fs::write(
        etc.join("passwd"),
        format!("{PASSWD}far:x:165600:1000::/:/bin/sh\n"),
    )
    .unwrap();
    assert_eq!(machine.free(Kind::UserIds).unwrap(), 165_601);
    fs::write(etc.join("login.defs"), "SUB_GID_MIN 300000\n").unwrap();
    assert_eq!(machine.free(Kind::UserIds).unwrap(), 300_000);
    fs::write(etc.join("login.defs"), "SUB_GID_MIN many\n").unwrap();
    assert!(machine.free(Kind::UserIds).is_err());
}

/// So the steps leave it and name it.
#[test]
fn a_range_that_is_not_as_we_make_it_is_not_ours() {
    for ranges in [
        "zcage-tasks:165536:3071\n",
        "zcage-tasks:165536:3072\nzcage-tasks:300000:3072\n",
        "zcage-tasks:165536\n",
    ] {
        let machine = made_up("odd", ranges);
        for kind in [Kind::UserIds, Kind::GroupIds] {
            assert_eq!(machine.number(kind, "zcage-tasks").unwrap(), Some(0));
            assert!(machine.remove(kind, "zcage-tasks").is_err());
        }
        assert!(files(&machine).values().any(|text| text == ranges));
        // Its number 0 is no range either, or root's processes would be survivors.
        assert!(machine.survivors(None).unwrap().is_empty());
    }
}

/// Without a change: what this computer itself answers.
#[test]
fn the_machine_itself_is_asked_in_the_same_way() {
    let machine = Real::new();
    for kind in [Kind::User, Kind::Group] {
        assert_eq!(machine.number(kind, "root").unwrap(), Some(0));
        assert_eq!(machine.number(kind, "zcage-nobody-has-this").unwrap(), None);
        let free = machine.free(kind).unwrap();
        assert!((1..1000).contains(&free));
        for database in ["passwd", "group"] {
            let asked = Command::new("getent")
                .args([database, &free.to_string()])
                .output();
            assert_eq!(asked.unwrap().status.code(), Some(2), "{free}");
        }
    }
    assert!(machine.free(Kind::UserIds).unwrap() >= 100_000);
    // No release was reviewed for any system yet, so a normal build never installs.
    let lacks = machine.lacks();
    let refused = lacks.iter().any(|lack| lack.contains("not_evaluated"));
    assert!(
        refused || !zcage_helper::evaluated::SYSTEMS.is_empty(),
        "{lacks:?}"
    );
}

#[test]
fn a_process_with_an_id_of_the_tasks_is_a_survivor() {
    let own = format!("process {}", std::process::id());
    let facts = fs::metadata("/proc/self").unwrap();
    let (user, group) = (facts.uid(), facts.gid());
    assert!(user > 1 && group > 1, "not as root");
    let has = |machine: &Real| machine.survivors(None).unwrap().contains(&own);
    let machine = made_up("survivors", "");
    assert!(machine.survivors(None).unwrap().is_empty());
    let write = |file: &str, text: String| {
        fs::write(machine.root.join("etc").join(file), text).unwrap();
    };
    for (file, id) in [("subuid", user), ("subgid", group)] {
        for (first, ours) in [(id, true), (id - 1, true), (id + 1, false)] {
            write(file, format!("zcage-tasks:{first}:{IDS}\n"));
            assert_eq!(has(&machine), ours, "{file} {first} {id}");
        }
        write(file, String::new());
    }
    write(
        "passwd",
        format!("{PASSWD}zcage-tasks:x:{user}:1::/:/bin/false\n"),
    );
    assert!(has(&machine));
    write("passwd", PASSWD.to_owned());
    write("group", format!("{GROUP}zcage-tasks:x:{group}:\n"));
    assert!(has(&machine));
    write("group", GROUP.to_owned());

    // By the number in the record, when the account and its ranges are gone.
    assert!(!has(&machine));
    let recorded = |first| machine.survivors(Some(first)).unwrap().contains(&own);
    assert!(recorded(user) && recorded(user - 1) && !recorded(user + 1));
    // And by a group that it has besides its own.
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let groups = status.lines().find_map(|l| l.strip_prefix("Groups:"));
    let mut groups = groups.unwrap().split_whitespace();
    match groups.find(|other| other.parse() != Ok(group)) {
        Some(other) => {
            write("group", format!("{GROUP}zcage-tasks:x:{other}:\n"));
            assert!(has(&machine), "{other}");
        }
        None => eprintln!("not tried: this user has no further group"),
    }
}

#[test]
fn the_number_of_root_is_never_free() {
    let machine = made_up("root-number", "");
    let etc = machine.root.join("etc");
    let limits = "SYS_UID_MIN 0\nSYS_UID_MAX 0\nSYS_GID_MIN 0\nSYS_GID_MAX 0\n";
    fs::write(etc.join("login.defs"), limits).unwrap();
    // Also where no line says who has it.
    fs::write(etc.join("passwd"), "").unwrap();
    fs::write(etc.join("group"), "").unwrap();
    assert!(machine.free(Kind::User).is_err());
    assert!(machine.free(Kind::Group).is_err());
}

#[test]
fn a_range_has_its_first_and_its_last_id() {
    let ours = [99_999, 100_000, 103_071, 103_072, 0].map(|id| in_range(100_000, id));
    assert_eq!(ours, [false, true, true, false, false]);
    assert!(in_range(u32::MAX - 1, u32::MAX));
}

#[test]
fn a_launch_is_known_by_its_slot() {
    let machine = made_up("slots", "");
    let slots = machine.root.join("run/zcage/ids");
    fs::create_dir_all(&slots).unwrap();
    let name = format!("1000-{}", "0a".repeat(16));
    symlink(format!("{name}:1048576"), slots.join("7")).unwrap();
    assert_eq!(machine.launches().unwrap(), [name]);
    // What nobody understands could be one.
    fs::write(slots.join("8"), "").unwrap();
    assert!(machine.launches().is_err());
}

/// An ordinary folder with made-up programs, and this user's own IDs.
struct MadeUp {
    machine: Real,
    ids: (u32, u32),
    lock: File,
}

impl MadeUp {
    fn new(name: &str) -> MadeUp {
        let mut machine = made_up(name, "");
        machine.tools = machine.root.join("tools");
        let facts = fs::metadata("/proc/self").unwrap();
        assert_ne!(facts.uid(), 0, "not as root");
        let lock = File::open(&machine.root).unwrap();
        MadeUp {
            machine,
            ids: (facts.uid(), facts.gid()),
            lock,
        }
    }

    /// A program at `path` below the folder. **Only a test has a shell script here.**
    fn program(&self, path: &str, text: &str) {
        let at = self.machine.root.join(path);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(&at, format!("#!/bin/sh\n{text}\n")).unwrap();
        fs::set_permissions(at, Permissions::from_mode(0o755)).unwrap();
    }

    fn collector(&self, text: &str) {
        self.program("opt/zcage/zcage-audit-collector", text);
    }

    fn data(&self, folder: &str) -> PathBuf {
        self.machine.root.join("var/lib/zcage").join(folder)
    }

    fn count(&self) -> std::io::Result<(u64, u64)> {
        let [store, evidence] = ["store/audit", "store/evidence"].map(|f| self.data(f));
        self.machine.count(&store, &evidence, self.ids, &self.lock)
    }

    fn begin(&self) -> std::io::Result<()> {
        self.machine.begin_store(self.ids, &self.lock)
    }
}

/// Two numbers in one line, and nothing else is an answer.
#[test]
fn the_records_are_counted_by_the_collector() {
    let mut made = MadeUp::new("count");
    let count = |made: &MadeUp, text: &str| {
        made.collector(text);
        made.count()
    };
    let data = made.data("");
    let data = data.to_str().unwrap();
    let words = format!("count {data}store/audit {data}store/evidence {data}keys");
    let right = format!("test \"$*\" = \"{words}\" && echo 12 3");
    assert_eq!(count(&made, &right).unwrap(), (12, 3));
    assert_eq!(count(&made, "echo 0 0").unwrap(), (0, 0));
    for odd in [
        "",
        "echo 12",
        "echo 1 2 3",
        "echo 01 2",
        "echo +1 2",
        "echo -1 2",
        "printf '1 2'",
        "echo 1 2; echo",
        "echo ' 1 2'",
    ] {
        let why = count(&made, odd).unwrap_err().to_string();
        assert!(why.contains("two numbers"), "{odd}: {why}");
    }
    let why = count(&made, "echo 1 2; echo damaged >&2; exit 1").unwrap_err();
    assert!(why.to_string().contains("damaged"), "{why}");
    count(&made, "echo 1 2").unwrap();
    // Only root can run it as somebody else, so here that is an error.
    made.ids.0 += 1;
    assert!(made.count().is_err());
    made.ids.0 -= 1;
    made.machine.patience = Duration::from_millis(200);
    let why = count(&made, "exec sleep 30").unwrap_err().to_string();
    assert!(why.contains("in time"), "{why}");
}

/// The collector gets its three folders and the word, and nothing of our environment.
#[test]
fn the_store_is_begun_by_the_collector() {
    let mut made = MadeUp::new("store");
    let said = made.machine.root.join("said");
    let write = |made: &MadeUp, end: &str| {
        made.collector(&format!(
            "{{ echo \"$@\"; id -u; id -g; env; }} > {said:?}\n{end}"
        ));
    };
    write(&made, "");
    made.begin().unwrap();
    let data = made.data("");
    let data = data.to_str().unwrap();
    let text = fs::read_to_string(&said).unwrap();
    let mut lines = text.lines();
    let first = format!("init {data}store/audit {data}store/evidence {data}keys");
    assert_eq!(lines.next(), Some(&*first));
    assert_eq!(lines.next(), Some(&*made.ids.0.to_string()));
    assert_eq!(lines.next(), Some(&*made.ids.1.to_string()));
    assert_eq!(names(lines), ["LC_ALL"]);
    // Only root can run it as somebody else, so here that is an error.
    for other in [(1, 0), (0, 1)] {
        made.ids = (made.ids.0 + other.0, made.ids.1 + other.1);
        assert!(made.begin().is_err());
        made.ids = (made.ids.0 - other.0, made.ids.1 - other.1);
    }
    write(&made, "echo the disk is full >&2; exit 1");
    let why = made.begin().unwrap_err().to_string();
    assert!(why.contains("the disk is full"), "{why}");
}

/// The names of the variables in what `env` printed, without those that the shell adds.
fn names<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut names: Vec<_> = lines
        .filter_map(|line| line.split_once('='))
        .map(|(name, _)| name)
        .filter(|name| !["PWD", "OLDPWD", "SHLVL", "_"].contains(name))
        .collect();
    names.sort_unstable();
    names
}

const TOOLS: [&str; 7] = [
    "usr/bin/getent",
    "usr/sbin/groupadd",
    "usr/sbin/groupdel",
    "usr/bin/systemctl",
    "usr/sbin/useradd",
    "usr/sbin/userdel",
    "usr/sbin/usermod",
];

/// Puts a program in the place of each of the system's tools. It writes down how it was
/// started and then does `text`.
fn made_up_tools(made: &MadeUp, text: &str) -> PathBuf {
    let calls = made.machine.root.join("calls");
    for tool in TOOLS {
        let name = tool.rsplit('/').next().unwrap();
        let write = format!("{{ echo \"{name} $*\"; env; }} >> {calls:?}");
        made.program(&format!("tools/{tool}"), &format!("{write}\n{text}"));
    }
    calls
}

/// Each call, without the environment.
fn calls(at: &Path) -> Vec<String> {
    let text = fs::read_to_string(at).unwrap_or_default();
    let tools: Vec<&str> = TOOLS.map(|t| t.rsplit('/').next().unwrap()).to_vec();
    let call = |line: &&str| tools.iter().any(|t| line.starts_with(&format!("{t} ")));
    text.lines().filter(call).map(str::to_owned).collect()
}

/// **No shell, a full name for each program, and nothing in the environment but what is
/// listed.** The made-up ones are started through the same names below another folder.
#[test]
fn each_tool_is_started_by_its_name_with_nothing_of_our_environment() {
    assert_eq!(Real::new().tools, Path::new("/"));
    assert_eq!(Real::new().environment, []);
    let made = MadeUp::new("tools");
    let calls_at = made_up_tools(&made, "");
    let machine = &made.machine;
    let root = machine.root.to_str().unwrap();
    let name = "zcage-tasks";
    machine.add(Kind::Group, name, 990).unwrap();
    machine.add(Kind::User, name, 980).unwrap();
    machine.add(Kind::UserIds, name, 500_000).unwrap();
    machine.add(Kind::GroupIds, name, 500_000).unwrap();
    machine.remove(Kind::User, name).unwrap();
    machine.remove(Kind::Group, name).unwrap();
    let ids = format!("500000-{}", 500_000 + IDS - 1);
    assert_eq!(
        calls(&calls_at),
        [
            format!("groupadd --prefix {root} --system --gid 990 {name}"),
            format!(
                "useradd --prefix {root} --system --no-log-init --uid 980 --gid {name} \
                 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin \
                 --comment zcage {name}"
            ),
            format!("usermod --prefix {root} --add-subuids {ids} {name}"),
            format!("usermod --prefix {root} --add-subgids {ids} {name}"),
            format!("userdel --prefix {root} {name}"),
            format!("groupdel --prefix {root} {name}"),
        ]
    );
    let text = fs::read_to_string(calls_at).unwrap();
    let mut seen = names(text.lines());
    seen.dedup();
    assert_eq!(seen, ["LC_ALL"]);
}

/// What `systemctl` says when nothing runs.
const NOTHING_RUNS: &str = "case \"$4\" in show) echo inactive;; esac";

fn asked(at: &Path) -> Vec<String> {
    let first = "systemctl --system --no-ask-password --no-pager ";
    let asked = calls(at).into_iter();
    asked
        .map(|call| call.strip_prefix(first).unwrap().to_owned())
        .collect()
}

/// **`systemctl stop` without a name is an error, and `reset-failed` without one forgets
/// every failed unit of the machine.** So neither is ever asked. A template's name means
/// its instances, and only a stop of the slice asks whether anything is left in it.
#[test]
fn a_stop_never_asks_without_a_name() {
    let mut made = MadeUp::new("stop");
    let calls_at = made_up_tools(&made, NOTHING_RUNS);
    // A process is in the slice, as while a launch runs.
    made.machine.groups = made.machine.root.join("groups");
    let slice = made.machine.groups.join("zcage.slice");
    fs::create_dir_all(&slice).unwrap();
    fs::write(slice.join("cgroup.procs"), "1\n").unwrap();
    let machine = &made.machine;
    let stop = |units: &[&str]| {
        let _ = fs::remove_file(&calls_at);
        let done = machine.stop(units).map_err(|e| e.to_string());
        (done, asked(&calls_at))
    };
    let (done, asked_for) = stop(&["zcage-helper@.service"]);
    done.unwrap();
    assert_eq!(
        asked_for,
        [
            "stop zcage-helper@*.service",
            "reset-failed zcage-helper@*.service",
        ]
    );
    // Sockets first, and it looks that none of them listens any more.
    let (done, asked_for) = stop(&["zcage-helper@.service", "zcage-helper@.socket"]);
    done.unwrap();
    assert_eq!(asked_for[0], "stop zcage-helper@*.socket", "{asked_for:?}");
    assert!(asked_for[1].starts_with("list-units "), "{asked_for:?}");
    assert_eq!(asked_for[2], "stop zcage-helper@*.service", "{asked_for:?}");
    // The service that starts the members' sockets stops before them and with them.
    // Otherwise one that is still starting could start a socket that was stopped already.
    let (done, asked_for) = stop(&["zcage-helper@.socket", "zcage-sockets.service"]);
    done.unwrap();
    let first = asked_for.iter().find(|call| call.starts_with("stop "));
    assert_eq!(
        first.map(String::as_str),
        Some("stop zcage-sockets.service zcage-helper@*.socket"),
        "{asked_for:?}"
    );
    // Nothing at all.
    let (done, asked_for) = stop(&[]);
    done.unwrap();
    assert_eq!(asked_for, [""; 0]);
    let (done, _) = stop(&["zcage.slice"]);
    let why = done.unwrap_err();
    assert!(why.contains("still run in zcage.slice"), "{why}");
    // One that goes on after its stop is an error.
    made_up_tools(&made, "case \"$4\" in show) echo active;; esac");
    let (done, _) = stop(&["zcage-audit.service"]);
    let why = done.unwrap_err();
    assert!(why.contains("zcage-audit.service still runs"), "{why}");
}

/// One that has just begun has no slot yet. After a while it is named by its unit.
#[test]
fn a_launch_without_a_slot_is_waited_for_and_then_named() {
    let made = MadeUp::new("no-slot");
    let unit = "zcage-helper@7-1000.service";
    let list = format!("case \"$4\" in list-units) echo '{unit} loaded active';; esac");
    made_up_tools(&made, &list);
    let since = Instant::now();
    assert_eq!(made.machine.launches().unwrap(), [unit]);
    assert!(since.elapsed() >= Duration::from_secs(5));
}

#[test]
fn each_tool_that_is_missing_is_said() {
    let made = MadeUp::new("no-tools");
    let lacks = made.machine.lacks();
    for tool in TOOLS {
        let lack = format!("the system has no /{tool}");
        assert!(lacks.contains(&lack), "{tool}: {lacks:?}");
    }
    made_up_tools(&made, "");
    let lacks = made.machine.lacks();
    assert!(!lacks.iter().any(|l| l.contains("/usr/")), "{lacks:?}");
}

#[test]
fn what_a_new_store_needs_is_not_there_yet() {
    let made = MadeUp::new("not-yet");
    let calls_at = made_up_tools(&made, "");
    made.collector(&format!("echo started >> {calls_at:?}"));
    let why = made.machine.recover().unwrap_err().to_string();
    assert!(why.contains("a new store can't be begun"), "{why}");
    let asked = made.machine.ask(&[], made.ids, &made.lock);
    let why = asked.err().expect("not built yet").to_string();
    assert!(why.contains("a new store can't be begun"), "{why}");
    assert!(!calls_at.exists(), "nothing was started");
}

/// Where the process that [`a_killed_installer_leaves_the_lock_held`] starts finds its
/// folder and its word.
const HOLDS: &str = "ZCAGE_TEST_HOLDS_THE_LOCK";

/// The installer in a process of its own, so that it can be killed.
#[test]
fn holds_the_lock() {
    let Some(what) = std::env::var_os(HOLDS) else {
        return;
    };
    let what = what.into_string().unwrap();
    let (name, word) = what.split_once(' ').unwrap();
    let machine = Real {
        root: PathBuf::from(name),
        ..Real::new()
    };
    let lock = File::open(machine.root.join("place")).unwrap();
    flock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
    let facts = fs::metadata("/proc/self").unwrap();
    let made = MadeUp {
        machine,
        ids: (facts.uid(), facts.gid()),
        lock,
    };
    let done = match word {
        "init" => made.begin(),
        _ => made.count().map(drop),
    };
    done.unwrap();
}

fn until(what: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !what() {
        assert!(Instant::now() < end, "it never happens");
        sleep(Duration::from_millis(10));
    }
}

/// **The lock is held until the collector's program has ended, also if the installer is
/// killed before.** So no other command begins while it still writes.
#[test]
fn a_killed_installer_leaves_the_lock_held() {
    for word in ["init", "count"] {
        let made = MadeUp::new(&format!("holds-{word}"));
        let root = &made.machine.root;
        let (place, started, end) = (root.join("place"), root.join("started"), root.join("end"));
        fs::create_dir(&place).unwrap();
        // It ends by itself after a while, whatever happens to this test.
        made.collector(&format!(
            "echo > {started:?}\nn=0\nwhile [ ! -e {end:?} ] && [ $n -lt 1000 ]; do\n  \
             sleep 0.03\n  n=$((n + 1))\ndone\necho 1 2"
        ));
        let mut installer = Command::new(std::env::current_exe().unwrap())
            .args(["holds_the_lock", "--exact", "--nocapture"])
            .env(HOLDS, format!("{} {word}", root.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let free = || {
            let other = File::open(&place).unwrap();
            flock(&other, FlockOperation::NonBlockingLockExclusive).is_ok()
        };
        until(|| started.exists());
        assert!(!free(), "{word}");
        installer.kill().unwrap();
        installer.wait().unwrap();
        sleep(Duration::from_millis(100));
        assert!(!free(), "{word}: the program still runs");
        fs::write(&end, "").unwrap();
        until(free);
    }
}

/// **It has to be impossible to change a machine by running the tests.** So the program is
/// only started as an ordinary user, who is refused before anything is read or changed.
#[test]
fn only_root_can_change_the_machine() {
    let run = |words: &[&str]| {
        let program = env!("CARGO_BIN_EXE_zcage-install");
        let output = Command::new(program).args(words).output().unwrap();
        assert!(
            output.stdout.is_empty() && !output.status.success(),
            "{words:?}"
        );
        String::from_utf8(output.stderr).unwrap()
    };
    assert_ne!(fs::metadata("/proc/self").unwrap().uid(), 0, "not as root");
    let digest = "0".repeat(64);
    for words in [
        &["install", "/nowhere", "/nowhere", &digest][..],
        &["uninstall"],
        &["uninstall", "--remove-data"],
        &["uninstall", "--end-launches", "--remove-data"],
        &["check"],
    ] {
        assert_eq!(
            run(words),
            "zcage-install: only root can do this, and nothing was changed\n",
            "{words:?}"
        );
    }
    for words in [
        &[][..],
        &["install"],
        &["install", "/nowhere", "/nowhere"],
        &["uninstall", "--remove-dat"],
        &["uninstall", "--remove-data", "--remove-data"],
        &["check", "all"],
        &["list", "all"],
        &["new-store"],
    ] {
        assert!(run(words).contains("it takes one of these"), "{words:?}");
    }
}

/// Whoever reads may have gone, as after `| head -1`. The command ends as it would.
#[test]
fn a_reader_that_has_gone_changes_no_exit_status() {
    assert_ne!(fs::metadata("/proc/self").unwrap().uid(), 0, "not as root");
    for (word, status) in [("list", 0), ("check", 1)] {
        let gone = || {
            let (read, write) = std::io::pipe().unwrap();
            drop(read);
            Stdio::from(write)
        };
        let program = env!("CARGO_BIN_EXE_zcage-install");
        let done = Command::new(program)
            .arg(word)
            .stdout(gone())
            .stderr(gone())
            .status();
        assert_eq!(done.unwrap().code(), Some(status), "{word}");
    }
}

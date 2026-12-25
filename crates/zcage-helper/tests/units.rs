//! SEC-ISO-005, SEC-AUTH-002, SEC-RES-002: every setting of the unit files, held
//! against a second list. A setting that is missing, new, changed or in another section
//! fails, and so does a file in `packaging/units` that was changed by hand.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;
use zcage_helper::{order, sockets, unit_group, units};
use zcage_protocol::time;

/// Section and setting, with the reason in the design.
const SLICE: &[(&str, &str, &str)] = &[("Unit", "Description", "Everything of zcage")];
/// No `RemainAfterExit`, or a second start would do nothing. No `Requires` or `Wants`, or it
/// would start the collector.
const RECOVERY: &[(&str, &str, &str)] = &[
    (
        "Unit",
        "Description",
        "Settles the launches of zcage that were interrupted",
    ),
    ("Unit", "After", "zcage-audit.service"),
    ("Service", "Type", "oneshot"),
    ("Service", "ExecStart", "/opt/zcage/zcage-helper recover"),
    ("Service", "Slice", "zcage.slice"),
    ("Service", "TimeoutStartSec", "200"),
];
const SOCKETS: &[(&str, &str, &str)] = &[
    ("Unit", "Description", "A socket for each member of zcage"),
    // Nobody can connect before what a restart interrupted is settled.
    ("Unit", "Requires", "zcage-recover.service"),
    ("Unit", "After", "zcage-recover.service"),
    ("Service", "Type", "oneshot"),
    // Otherwise its stop would do nothing, and the sockets would stay.
    ("Service", "RemainAfterExit", "yes"),
    ("Service", "ExecStart", "/opt/zcage/zcage-helper sockets"),
    ("Service", "ExecReload", "/opt/zcage/zcage-helper sockets"),
    ("Service", "Slice", "zcage.slice"),
    // By default a unit of this type has no limit.
    ("Service", "TimeoutStartSec", "60"),
    ("Install", "WantedBy", "multi-user.target"),
];
const SOCKET: &[(&str, &str, &str)] = &[
    (
        "Unit",
        "Description",
        "Where member %i asks zcage for a sandbox",
    ),
    // A stop of all sockets is one of that unit.
    ("Unit", "PartOf", "zcage-sockets.service"),
    ("Unit", "Requires", "sysinit.target"),
    ("Unit", "After", "zcage-recover.service sysinit.target"),
    // With the default ones, the boot has a cycle.
    ("Unit", "DefaultDependencies", "no"),
    ("Unit", "Conflicts", "shutdown.target"),
    ("Unit", "Before", "shutdown.target"),
    ("Socket", "ListenStream", "/run/zcage/helper/%i.sock"),
    // The kernel refuses everybody but the member and root.
    ("Socket", "Slice", "zcage.slice"),
    ("Socket", "SocketUser", "%i"),
    ("Socket", "SocketGroup", "root"),
    ("Socket", "SocketMode", "0600"),
    ("Socket", "Accept", "yes"),
    ("Socket", "RemoveOnStop", "yes"),
    ("Socket", "MaxConnections", "24"),
    ("Socket", "TriggerLimitIntervalSec", "0"),
    // Ten starts a second.
    ("Socket", "PollLimitIntervalSec", "2"),
    ("Socket", "PollLimitBurst", "20"),
];
const SERVICE: &[(&str, &str, &str)] = &[
    ("Unit", "Description", "One launch of zcage"),
    // In `Service`, systemd would pass over it.
    ("Unit", "CollectMode", "inactive-or-failed"),
    ("Service", "Type", "notify"),
    ("Service", "NotifyAccess", "main"),
    ("Service", "ExecStart", "/opt/zcage/zcage-helper"),
    ("Service", "ExecStopPost", "/opt/zcage/zcage-helper settle"),
    ("Service", "Slice", "zcage.slice"),
    ("Service", "PrivateMounts", "yes"),
    ("Service", "StandardInput", "socket"),
    ("Service", "StandardOutput", "journal"),
    ("Service", "StandardError", "journal"),
    ("Service", "WatchdogSec", "30"),
    ("Service", "WatchdogSignal", "SIGKILL"),
    ("Service", "RuntimeMaxSec", "1200"),
    ("Service", "TimeoutStopSec", "60"),
    ("Service", "KillSignal", "SIGKILL"),
    ("Service", "KillMode", "control-group"),
    // `runsc` ends without one of them, so none can go alone. More is not needed.
    ("Service", "Delegate", "cpu cpuset io memory pids"),
    ("Service", "OOMPolicy", "continue"),
];

type Settings = BTreeMap<(String, String), String>;

/// Each setting may be there once. Two would add up or replace each other.
fn read(text: &str) -> Settings {
    let mut section = "";
    let mut all = Settings::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name;
            continue;
        }
        let (name, value) = line.split_once('=').expect(line);
        let before = all.insert((section.into(), name.into()), value.into());
        assert_eq!(before, None, "{name} is there twice");
    }
    all
}

#[test]
fn each_setting_is_as_the_design_says() {
    let wanted = [
        ("zcage.slice", SLICE),
        ("zcage-recover.service", RECOVERY),
        ("zcage-sockets.service", SOCKETS),
        ("zcage-helper@.socket", SOCKET),
        ("zcage-helper@.service", SERVICE),
    ];
    let made = units::all();
    assert_eq!(made.len(), wanted.len());
    for ((name, text), (file, settings)) in made.iter().zip(wanted) {
        assert_eq!(*name, file);
        let wanted: Settings = settings
            .iter()
            .map(|(s, n, v)| ((s.to_string(), n.to_string()), v.to_string()))
            .collect();
        assert_eq!(read(text), wanted, "{file}");
    }
}

#[test]
fn the_files_are_what_the_code_makes() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/units");
    let mut files: Vec<String> = fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        // The collector's have a test of their own.
        .filter(|name| !name.starts_with("zcage-audit"))
        .collect();
    files.sort();
    let mut made = units::all().map(|(name, _)| name);
    made.sort();
    assert_eq!(files, made);
    for (name, text) in units::all() {
        assert_eq!(
            fs::read_to_string(folder.join(name)).unwrap(),
            text,
            "{name}"
        );
    }
}

/// The programs look for the same names, and the longest task is what an order may ask.
#[test]
fn the_units_and_the_programs_mean_the_same() {
    let [slice, recover, all, socket, service] =
        units::all().map(|(name, text)| (name, read(&text)));
    let get = |all: &Settings, name: &str| all[&("Socket".to_owned(), name.to_owned())].clone();
    let of_member = |text: String| text.replace("%i", "1000");
    let listens = of_member(get(&socket.1, "ListenStream"));
    assert_eq!(Path::new(&listens), sockets::of(1000));
    assert_eq!(socket.0.replace("@.", "@1000."), sockets::unit(1000));
    // Each socket belongs to the unit that stops them all.
    let part = &socket.1[&("Unit".to_owned(), "PartOf".to_owned())];
    assert_eq!(part, all.0);
    let limit = &all.1[&("Service".to_owned(), "TimeoutStartSec".to_owned())];
    assert_eq!(*limit, time::SOCKETS.as_secs().to_string());
    assert_eq!(unit_group::SLICE, format!("/{}", slice.0));
    assert_eq!(format!("{}.service", unit_group::INSTANCE), service.0);
    // systemd starts the service with the socket's own name.
    let of = |file: &str| file.split(['.', '@']).next().unwrap().to_owned();
    assert_eq!(of(socket.0), of(service.0));
    assert_eq!(time::TASK.as_millis(), order::CAPS.wall_ms.into());
    // The longest stop, as the design publishes it. No other setting may give one of
    // the five stages another time.
    let stop = &service.1[&("Service".to_owned(), "TimeoutStopSec".to_owned())];
    let stop: u64 = stop.parse().unwrap();
    assert_eq!(time::STOPPED.as_secs(), 5 * stop);
    assert_eq!(time::STOPPED.as_secs(), 300);
    let limit = &recover.1[&("Service".to_owned(), "TimeoutStartSec".to_owned())];
    assert_eq!(*limit, time::RECOVERED.as_secs().to_string());
    let changes = |name: &str| name.starts_with("Timeout") && name != "TimeoutStopSec";
    assert!(!service.1.keys().any(|(_, name)| changes(name)));
    #[cfg(feature = "test-only")]
    {
        let installed = zcage_helper::task::INSTALLED;
        assert_eq!(units::PROGRAM, format!("{installed}/zcage-helper"));
    }
}

/// What `systemd-analyze` says about a start of these units. It reads files only, and
/// starts nothing. `None` where the program is missing.
fn verified(name: &str, socket: impl Fn(String) -> String) -> Option<String> {
    let at = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&at);
    fs::create_dir_all(&at).unwrap();
    let mut files = Vec::new();
    let packaged = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/units");
    for entry in fs::read_dir(packaged).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let mut text = fs::read_to_string(entry.path()).unwrap();
        if name == "zcage-helper@.socket" {
            text = socket(text);
        }
        // As if it were installed, with one member.
        for (key, wants) in read(&text) {
            if key == ("Install".to_owned(), "WantedBy".to_owned()) {
                let wants = at.join(format!("{wants}.wants"));
                fs::create_dir_all(&wants).unwrap();
                let instance = name.replace("@.", "@1.");
                symlink(at.join(&name), wants.join(instance)).unwrap();
            }
        }
        fs::write(at.join(&name), text).unwrap();
        files.push(at.join(name.replace("@.", "@1.")));
    }
    let run = Command::new("systemd-analyze")
        .args(["verify", "--man=no", "--generators=no"])
        .args(files)
        // A boot starts these, and only with them is there a cycle to see.
        .args(["basic.target", "multi-user.target"])
        // Ours first, then this computer's.
        .env("SYSTEMD_UNIT_PATH", format!("{}:", at.display()))
        .env("LC_ALL", "C")
        .output();
    match run {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        run => Some(String::from_utf8(run.unwrap().stderr).unwrap()),
    }
}

/// A cycle would make systemd leave something out at boot, and that can be every socket
/// of the computer.
#[test]
fn the_units_wait_for_nothing_that_waits_for_them() {
    let Some(said) = verified("units", |socket| socket) else {
        // Not `eprintln!`, which nobody sees when a test passes.
        let _ = writeln!(
            io::stderr(),
            "NOT RUN: the order of the units, because systemd-analyze is missing"
        );
        return;
    };
    assert!(!said.contains("cycle"), "{said}");
    // The same question finds the cycle that a socket has by default, whoever wants it.
    for wants in ["sockets.target", "multi-user.target"] {
        let by_default = |socket: String| {
            let line = "DefaultDependencies=no\n";
            assert!(socket.contains(line));
            socket.replace(line, "") + &format!("\n[Install]\nWantedBy={wants}\n")
        };
        let said = verified("units-by-default", by_default).unwrap();
        assert!(said.contains("cycle"), "{wants}: {said}");
    }
}

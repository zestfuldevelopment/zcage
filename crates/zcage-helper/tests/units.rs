//! SEC-ISO-005, SEC-AUTH-002, SEC-RES-002: every setting of the unit files, held
//! against a second list. A setting that is missing, new, changed or in another section
//! fails, and so does a file in `packaging/units` that was changed by hand.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use zcage_helper::{caller, connection, order, unit_group, units};
use zcage_protocol::time;

/// Section and setting, with the reason in the design.
const SLICE: &[(&str, &str, &str)] = &[("Unit", "Description", "Everything of zcage")];
const SOCKET: &[(&str, &str, &str)] = &[
    ("Unit", "Description", "Where zcage asks for a sandbox"),
    // Nothing starts before what a restart interrupted is settled.
    ("Unit", "Requires", "zcage-recover.service"),
    ("Unit", "After", "zcage-recover.service"),
    ("Socket", "ListenStream", "/run/zcage/helper.sock"),
    // The kernel refuses everybody else.
    ("Socket", "SocketUser", "root"),
    ("Socket", "SocketGroup", "zcage"),
    ("Socket", "SocketMode", "0660"),
    ("Socket", "Accept", "yes"),
    ("Socket", "MaxConnections", "64"),
    ("Socket", "TriggerLimitIntervalSec", "0"),
    ("Install", "WantedBy", "sockets.target"),
];
const SERVICE: &[(&str, &str, &str)] = &[
    ("Unit", "Description", "One launch of zcage"),
    // In `Service`, systemd would pass over it.
    ("Unit", "CollectMode", "inactive-or-failed"),
    ("Service", "Type", "notify"),
    ("Service", "NotifyAccess", "main"),
    ("Service", "ExecStart", "/opt/zcage/own/zcage-helper"),
    (
        "Service",
        "ExecStopPost",
        "/opt/zcage/own/zcage-helper settle",
    ),
    ("Service", "Slice", "zcage.slice"),
    ("Service", "StandardInput", "socket"),
    ("Service", "StandardOutput", "journal"),
    ("Service", "StandardError", "journal"),
    ("Service", "WatchdogSec", "30"),
    ("Service", "WatchdogSignal", "SIGKILL"),
    ("Service", "RuntimeMaxSec", "1200"),
    ("Service", "TimeoutStopSec", "60"),
    ("Service", "KillSignal", "SIGKILL"),
    ("Service", "KillMode", "control-group"),
    ("Service", "Delegate", "cpu memory pids io"),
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
        ("zcage-helper.socket", SOCKET),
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
    let [slice, socket, service] = units::all().map(|(name, text)| (name, read(&text)));
    let get = |all: &Settings, name: &str| all[&("Socket".to_owned(), name.to_owned())].clone();
    assert_eq!(get(&socket.1, "ListenStream"), connection::SOCKET);
    assert_eq!(get(&socket.1, "SocketGroup"), caller::GROUP);
    assert_eq!(unit_group::SLICE, format!("/{}", slice.0));
    assert_eq!(format!("{}.service", unit_group::INSTANCE), service.0);
    // systemd starts the service with the socket's own name.
    let of = |file: &str| file.split(['.', '@']).next().unwrap().to_owned();
    assert_eq!(of(socket.0), of(service.0));
    assert_eq!(time::TASK.as_millis(), order::CAPS.wall_ms.into());
}

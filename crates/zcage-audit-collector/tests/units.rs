//! SEC-AUD-004: what the unit files have to say for the collector to get its two
//! sockets, and to stay down once it has ended. Nothing here runs systemd.

use std::fs;
use std::path::Path;

fn unit(name: &str) -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("units")
        .join(name);
    let text = fs::read_to_string(path).unwrap();
    let said = |line: &&str| !line.starts_with('#') && !line.is_empty();
    text.lines().filter(said).map(str::to_owned).collect()
}

/// The values of every line that sets `key`.
fn values<'a>(unit: &'a [String], key: &str) -> Vec<&'a str> {
    let set = |line: &'a String| line.strip_prefix(key)?.strip_prefix('=');
    unit.iter().filter_map(set).collect()
}

#[test]
fn the_sockets_are_those_that_the_program_is_told_to_expect() {
    let service = unit("zcage-audit.service");
    let start: Vec<&str> = values(&service, "ExecStart")[0].split(' ').collect();
    let [_, _, helper, launcher] = start[..] else {
        panic!("{start:?}");
    };
    let both = "zcage-audit-helper.socket zcage-audit-launcher.socket";
    for key in ["Requires", "After", "Sockets"] {
        assert_eq!(values(&service, key), [both], "{key}");
    }
    for (role, path, group, mode) in [
        ("helper", helper, "root", "0600"),
        ("launcher", launcher, "zcage", "0660"),
    ] {
        let socket = unit(&format!("zcage-audit-{role}.socket"));
        let is = |key, value| assert_eq!(values(&socket, key), [value], "{role} {key}");
        is("ListenStream", path);
        is("FileDescriptorName", role);
        is("Service", "zcage-audit.service");
        is("SocketUser", "root");
        is("SocketGroup", group);
        is("SocketMode", mode);
    }
}

#[test]
fn nothing_but_the_boot_or_an_administrator_starts_it_again() {
    let service = unit("zcage-audit.service");
    assert_eq!(values(&service, "Restart"), ["no"]);
    assert_eq!(values(&service, "WantedBy"), ["multi-user.target"]);
    for role in ["helper", "launcher"] {
        let socket = unit(&format!("zcage-audit-{role}.socket"));
        assert_eq!(values(&socket, "BindsTo"), ["zcage-audit.service"]);
        // No unit wants a socket at boot.
        assert!(values(&socket, "WantedBy").is_empty());
        assert!(!socket.contains(&"[Install]".to_owned()));
    }
}

#[test]
fn it_runs_in_the_slice_that_holds_everything_of_zcage() {
    let service = unit("zcage-audit.service");
    assert_eq!(values(&service, "Slice"), ["zcage.slice"]);
}

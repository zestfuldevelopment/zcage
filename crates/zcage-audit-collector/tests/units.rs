//! SEC-AUD-004: every setting of the collector's units in `packaging/units`,
//! with its section, held against a second list. A setting that is missing, new,
//! changed or in another section fails. systemd only logs one in the wrong
//! section and goes on without it. Nothing here runs systemd.

use std::fs;
use std::path::Path;

const HELPER: &str = "/run/zcage/audit/helper.sock";
const LAUNCHER: &str = "/run/zcage/audit/launcher.sock";
const SOCKETS: &str = "zcage-audit-helper.socket zcage-audit-launcher.socket";

type Setting = (String, String, String);

/// Every setting of a unit, in its order.
fn unit(name: &str) -> Vec<Setting> {
    let units = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/units");
    let text = fs::read_to_string(units.join(name)).unwrap();
    let mut section = "";
    let mut settings = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name;
            continue;
        }
        let (name, value) = line.split_once('=').expect(line);
        settings.push((section.to_owned(), name.to_owned(), value.to_owned()));
    }
    settings
}

#[track_caller]
fn holds(name: &str, wanted: &[(&str, &str, &str)]) {
    let wanted: Vec<Setting> = wanted
        .iter()
        .map(|&(section, name, value)| (section.into(), name.into(), value.into()))
        .collect();
    assert_eq!(unit(name), wanted, "{name}");
}

#[test]
fn the_service_stays_down_once_it_has_ended_and_needs_both_sockets() {
    let folders = "/var/lib/zcage/store/audit /var/lib/zcage/store/evidence /var/lib/zcage/keys";
    let start = format!("/opt/zcage/zcage-audit-collector {folders} {HELPER} {LAUNCHER}");
    holds(
        "zcage-audit.service",
        &[
            ("Unit", "Description", "zcage audit collector"),
            ("Unit", "Requires", SOCKETS),
            ("Unit", "After", SOCKETS),
            // What waited for it is sent at each of its starts.
            ("Unit", "Wants", "zcage-recover.service"),
            ("Service", "User", "zcage-audit"),
            ("Service", "Group", "zcage-audit"),
            ("Service", "Slice", "zcage.slice"),
            ("Service", "Sockets", SOCKETS),
            ("Service", "ExecStart", &start),
            ("Service", "Restart", "no"),
            ("Service", "LimitCORE", "0"),
            ("Service", "LimitNOFILE", "1024"),
            ("Service", "NoNewPrivileges", "yes"),
            ("Service", "CapabilityBoundingSet", ""),
            ("Service", "ProtectSystem", "strict"),
            (
                "Service",
                "ReadWritePaths",
                "/var/lib/zcage/store/audit /var/lib/zcage/store/evidence",
            ),
            ("Service", "ProtectHome", "yes"),
            ("Service", "InaccessiblePaths", "/tmp /var/tmp"),
            ("Service", "PrivateNetwork", "yes"),
            ("Install", "WantedBy", "multi-user.target"),
        ],
    );
}

/// Neither has an `Install` section, so no unit wants one at boot.
#[test]
fn each_socket_ends_with_the_service_and_is_the_one_that_the_program_expects() {
    for (role, path, group, mode, description) in [
        ("helper", HELPER, "root", "0600", "the helper's socket"),
        (
            "launcher",
            LAUNCHER,
            "zcage",
            "0660",
            "the launcher's socket",
        ),
    ] {
        let description = format!("zcage audit collector, {description}");
        let mut wanted = vec![
            ("Unit", "Description", description.as_str()),
            ("Unit", "BindsTo", "zcage-audit.service"),
            ("Socket", "ListenStream", path),
            ("Socket", "Service", "zcage-audit.service"),
            ("Socket", "FileDescriptorName", role),
            ("Socket", "SocketUser", "root"),
            ("Socket", "SocketGroup", group),
            ("Socket", "SocketMode", mode),
        ];
        // Only this one has members to name.
        if role == "launcher" {
            let names = "/opt/zcage/zcage-helper members";
            wanted.push(("Socket", "ExecStartPost", names));
        }
        wanted.push(("Socket", "RemoveOnStop", "yes"));
        holds(&format!("zcage-audit-{role}.socket"), &wanted);
    }
}

/// SEC-AUD-005: the sandbox jobs make the collector's folders by hand. With another folder
/// than the unit names, the collector finds no store there and every case fails.
#[test]
fn the_sandbox_jobs_use_the_folders_that_the_unit_names() {
    let start = unit("zcage-audit.service")
        .into_iter()
        .find(|setting| setting.1 == "ExecStart")
        .expect("ExecStart")
        .2;
    let folders: Vec<&str> = start.split(' ').skip(1).take(3).collect();
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |file: &str| fs::read_to_string(repository.join(file)).unwrap();

    // A command that goes on in the next line is one line here.
    let workflow = read(".github/workflows/sandbox.yml")
        .replace("\r\n", "\n")
        .replace("\\\n", " ");
    let lines: Vec<Vec<&str>> = workflow
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    let after = |words: &str| {
        let words: Vec<&str> = words.split(' ').collect();
        let mut found = lines.iter().filter_map(|line| {
            let at = line.windows(words.len()).position(|w| w == words)?;
            Some(line[at + words.len()..].to_vec())
        });
        let one = found.next().expect("the command");
        assert_eq!(found.next(), None, "the command is there twice");
        one
    };
    let made = after("sudo install -d -o zcage-audit -g zcage-audit -m 0700");
    assert_eq!(made, folders, "made");
    let init = after("/opt/zcage/zcage-audit-collector init");
    assert_eq!(init, folders, "init");
    for folder in &folders {
        let owned = format!("owned {folder} 'zcage-audit zcage-audit 700'");
        assert!(workflow.lines().any(|l| l.trim() == owned), "{owned}");
    }

    let cases = read("crates/zcage-sandbox-tests/src/machine.rs");
    let store = format!("pub const STORE: &str = \"{}\";", folders[0]);
    assert!(cases.lines().any(|l| l == store), "{store}");
}

//! **A proof file:** every change needs the proof owner's approval (SEC-GOV-004).
//!
//! Everything that an installation puts on a machine, except the files from others.
//!
//! It has data only. The rules are in `lib.rs`. gVisor's files and those of the image
//! come from the reviewed list in `zcage-artifacts`, which each launch uses too.
//! `packaging/admin-install.toml` is written from both.

use crate::Kept::{No, Yes};
use crate::Kind::{Data, Folder, Link, Program, Socket, Text, Unit};
use crate::Line;

/// The number of this list. It grows with each release whose list differs.
pub const NUMBER: u32 = 1;

/// Folders that belong to the system. They are never on the list, and an installation
/// adds nothing anywhere else.
pub const THERE_BEFORE: &[&str] = &[
    "/etc",
    "/etc/systemd/system",
    "/etc/systemd/system/multi-user.target.wants",
    "/opt",
    "/run",
    "/usr/local/bin",
    "/var/lib",
];

/// The path, what it is, the user and group that own it, its mode, and whether an
/// uninstall leaves it there unless it is told to remove the data.
///
/// A folder comes before what is in it.
#[rustfmt::skip]
pub const ENTRIES: &[Line] = &[
    ("/opt/zcage", Folder, "root:root", 0o755, No),
    ("/opt/zcage/zcage", Program, "root:root", 0o755, No),
    ("/opt/zcage/zcage-helper", Program, "root:root", 0o755, No),
    ("/opt/zcage/zcage-copy-writer", Program, "root:root", 0o755, No),
    ("/opt/zcage/zcage-audit-collector", Program, "root:root", 0o755, No),
    // Needed for the uninstall.
    ("/opt/zcage/zcage-install", Program, "root:root", 0o755, No),
    // The digests of the programs above and of the units.
    ("/opt/zcage/sums", Text, "root:root", 0o644, No),
    ("/opt/zcage/image", Folder, "root:root", 0o755, No),
    ("/usr/local/bin/zcage", Link("/opt/zcage/zcage"), "root:root", 0o777, No),

    // An administrator may have changed a setting.
    ("/etc/zcage", Folder, "root:root", 0o755, Yes),
    ("/etc/zcage/limits.json", Text, "root:root", 0o644, Yes),
    ("/etc/zcage/audit.json", Text, "root:root", 0o644, Yes),

    // The records, the evidence and its keys stay or go together.
    ("/var/lib/zcage", Folder, "root:root", 0o755, Yes),
    ("/var/lib/zcage/installed", Text, "root:root", 0o644, Yes),
    ("/var/lib/zcage/launches", Data, "root:root", 0o700, Yes),
    // One folder, so that a new store takes the place of both in one step.
    ("/var/lib/zcage/store", Folder, "root:root", 0o755, Yes),
    ("/var/lib/zcage/store/audit", Data, "zcage-audit:zcage-audit", 0o700, Yes),
    ("/var/lib/zcage/store/evidence", Data, "zcage-audit:zcage-audit", 0o700, Yes),
    // Earlier stores with their evidence. The collector can't move one.
    ("/var/lib/zcage/old", Data, "root:root", 0o755, Yes),
    ("/var/lib/zcage/keys", Data, "zcage-audit:zcage-audit", 0o700, Yes),
    ("/var/lib/zcage/usage", Data, "zcage-audit:zcage-audit", 0o700, Yes),

    ("/run/zcage", Folder, "root:root", 0o755, No),
    ("/run/zcage/audit", Folder, "root:root", 0o755, No),
    ("/run/zcage/audit/helper.sock", Socket, "root:root", 0o600, No),
    ("/run/zcage/audit/launcher.sock", Socket, "root:zcage", 0o660, No),
    // One socket for each member, named by their number and theirs alone.
    ("/run/zcage/helper", Data, "root:root", 0o755, No),
    ("/run/zcage/ids", Data, "root:root", 0o700, No),
    ("/run/zcage/stop", Data, "root:root", 0o700, No),
    ("/run/zcage/work", Data, "root:root", 0o700, No),

    ("/etc/systemd/system/zcage.slice", Unit { standing: true }, "root:root", 0o644, No),
    ("/etc/systemd/system/zcage-audit.service", Unit { standing: true }, "root:root", 0o644, No),
    ("/etc/systemd/system/zcage-audit-helper.socket", Unit { standing: true }, "root:root", 0o644, No),
    ("/etc/systemd/system/zcage-audit-launcher.socket", Unit { standing: true }, "root:root", 0o644, No),
    ("/etc/systemd/system/zcage-recover.service", Unit { standing: true }, "root:root", 0o644, No),
    ("/etc/systemd/system/zcage-sockets.service", Unit { standing: true }, "root:root", 0o644, No),
    ("/etc/systemd/system/zcage-helper@.socket", Unit { standing: false }, "root:root", 0o644, No),
    ("/etc/systemd/system/zcage-helper@.service", Unit { standing: false }, "root:root", 0o644, No),
    ("/etc/systemd/system/multi-user.target.wants/zcage-audit.service", Link("/etc/systemd/system/zcage-audit.service"), "root:root", 0o777, No),
    ("/etc/systemd/system/multi-user.target.wants/zcage-sockets.service", Link("/etc/systemd/system/zcage-sockets.service"), "root:root", 0o777, No),
];

/// What the installation takes from others: its name on the reviewed list, the folder
/// above it, and whether its version is a folder of its own.
pub const FROM_OTHERS: &[(&str, &str, bool)] = &[
    ("gvisor", "/opt/zcage/gvisor", false),
    (IMAGE, "/opt/zcage/image", true),
];

/// The name of the one whose folder, the one of its version, is the unpacked image
/// itself. The list of the installation marks it.
pub const IMAGE: &str = "image";

/// Nobody can log in as one of these. Each has a group of the same name.
pub const ACCOUNTS: &[&str] = &["zcage-audit", "zcage-tasks"];

/// Whoever is in it may use zcage. Nobody is, after an installation.
pub const MEMBERS: &str = "zcage";

/// What each one in [`MEMBERS`] gets of their own, with their user number in place of
/// `{uid}`: a unit that stands, and its socket with path, owner and group, and mode.
/// `zcage-sockets.service` makes both and not the installer, so they are not in [`ENTRIES`].
pub const MEMBER_UNIT: &str = "zcage-helper@{uid}.socket";
pub const MEMBER_SOCKET: (&str, &str, u32) = ("/run/zcage/helper/{uid}.sock", "{uid}:root", 0o600);

/// The words of the command that runs as root after somebody joins or leaves [`MEMBERS`].
/// It is not in `packaging/admin-install.toml`: whoever reads that refuses the whole list
/// for a key that it doesn't know.
pub const AFTER_JOIN: [&str; 3] = ["systemctl", "reload", "zcage-sockets.service"];

/// How many user IDs, and how many group IDs, `zcage-tasks` owns: three for each of the
/// 1,024 slots.
pub const IDS: u32 = 3072;

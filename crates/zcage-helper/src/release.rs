//! Checks every file that root or the sandbox will run, before any of them runs
//! (SEC-GOV-005, GV18).
//!
//! **What is left open:** the files are read here and run later. Nobody but root
//! can change them in between, because every folder above them is root's. A
//! change by root itself is not noticed.

use rustix::fs::{Mode, OFlags};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use zcage_protocol::message::Reason;

/// The gVisor release that every setting was checked against.
pub const GVISOR: &str = "release-20261222.0";

/// The path of each file of that release below its folder, and its SHA-256.
#[cfg(target_arch = "aarch64")]
pub const GVISOR_FILES: &[(&str, &str)] = &[
    (
        "runsc",
        "ad08517b5b4e2f02ea1a2f9edfbaed9bd35606349606385bc539199f14bfa765",
    ),
    (
        "containerd-shim-runsc-v1",
        "c1b90623c8f1e1f3745701a00c8ac03353f0c1bf0ea0744c1dfec45d93d627ad",
    ),
    (
        "gvisor-bin/checkpointgofer",
        "1aec444b46748c327f1af6c202f04ce657c2d63aea75e41084f5f72064145fba",
    ),
    (
        "gvisor-bin/runsc-metric-server",
        "bbad6237de62457e927d51e0557d0d049ab4f06e025b92a924ca22ad44e85cf6",
    ),
    (
        "gvisor-bin/runsc-netgofer",
        "065c8edf31b2ee71f72d4bd61b7c039ab1a3b976ee6f468351a974e8efb42f20",
    ),
    (
        "gvisor-bin/runsc-fd-parking",
        "ffdcac4bc1ccee8254e06e3c45bb807b2052d766837f5c52a21049f9795d3f5b",
    ),
    (
        "gvisor-bin/gvisor-sentry-prewarmer",
        "a6ce2cb44c06071543c1236ee13dbab56905ae2db29c4ebb3ea04bdc14e4335e",
    ),
    (
        "gvisor-bin/gvisor-proc-umounter",
        "c58adb3e05f2d8116a28b4588a17bdb07975b00bdc5a617d14ce08037ab5da36",
    ),
    (
        "gvisor-bin/gvisor_sentry",
        "7e5b5ec77f86a7f54a0c02ac760997ed95327f2998dc7e575062eea769bcb40a",
    ),
];
#[cfg(target_arch = "x86_64")]
pub const GVISOR_FILES: &[(&str, &str)] = &[
    (
        "runsc",
        "8673cdabf4d07dbbef61799ee1c75d6320f048edfcaee8188e83bb865af54f48",
    ),
    (
        "containerd-shim-runsc-v1",
        "06712d1461561cf9076684210a36ea1281158d25ab10dc4f10195fc91da7750a",
    ),
    (
        "gvisor-bin/checkpointgofer",
        "110ede7ccc9320ec26f9381f67b05fa9f6ec073ad60b7834b0cbd7ee736f4594",
    ),
    (
        "gvisor-bin/runsc-metric-server",
        "d31d28800aababac39215704eaf483b1867c429a0c207291a0ff71d76cac3abb",
    ),
    (
        "gvisor-bin/runsc-netgofer",
        "7a15ef2f9ac47f0f1f142badb06b7f1bbb93785114aebb29fb830aef134ed530",
    ),
    (
        "gvisor-bin/runsc-fd-parking",
        "731dec557c22cada6664ad617ad22c597627d1b69511aab52c4ee249552cb56a",
    ),
    (
        "gvisor-bin/gvisor-sentry-prewarmer",
        "e93a0d2c15c1a9803d0b30ecc9445aca549a9fb4f01343f81031ccdee2cf9f18",
    ),
    (
        "gvisor-bin/gvisor-proc-umounter",
        "62e0e37cdcebba6e991218e262fa08c0681ac71e4b479c45796769305c52f8aa",
    ),
    (
        "gvisor-bin/gvisor_sentry",
        "0893d9a6693738b7d29e498cc6ff0945308533c4a7b7c962411ff51a83f649c5",
    ),
];

/// Checks that `folder` holds exactly the listed files with these digests, and
/// that only `owner` can change any of it.
pub fn check<'a>(
    folder: &Path,
    owner: u32,
    files: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), Reason> {
    let mut wanted: BTreeMap<PathBuf, &str> = files
        .into_iter()
        .map(|(path, digest)| (folder.join(path), digest))
        .collect();
    let mut folders = vec![folder.to_owned()];
    // A folder is checked before it is listed, so what it lists stays true.
    while let Some(folder) = folders.pop() {
        let facts = fs::symlink_metadata(&folder).map_err(missing)?;
        if !facts.is_dir() || !only_changed_by(owner, &facts) {
            return Err(Reason::ReleaseChanged);
        }
        for entry in fs::read_dir(&folder).map_err(missing)? {
            let path = entry.map_err(missing)?.path();
            if fs::symlink_metadata(&path).map_err(missing)?.is_dir() {
                folders.push(path);
                continue;
            }
            let digest = wanted.remove(&path).ok_or(Reason::ReleaseChanged)?;
            // Everything is asked of the one open file.
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let file = rustix::fs::open(&path, flags, Mode::empty());
            let file = File::from(file.map_err(|e| missing(e.into()))?);
            let facts = file.metadata().map_err(missing)?;
            let same = facts.is_file()
                && only_changed_by(owner, &facts)
                && sha256(file).map_err(missing)? == digest;
            if !same {
                return Err(Reason::ReleaseChanged);
            }
        }
    }
    wanted
        .is_empty()
        .then_some(())
        .ok_or(Reason::ReleaseMissing)
}

/// Checks that nobody but root can replace `path` or a folder above it. It must
/// be absolute and may not pass through a link.
pub fn only_root_can_replace(path: &Path) -> Result<(), Reason> {
    if !path.is_absolute() {
        return Err(Reason::ReleaseChanged);
    }
    for step in path.ancestors() {
        let facts = fs::symlink_metadata(step).map_err(missing)?;
        if facts.is_symlink() || !only_changed_by(0, &facts) {
            return Err(Reason::ReleaseChanged);
        }
    }
    Ok(())
}

fn only_changed_by(owner: u32, facts: &Metadata) -> bool {
    facts.uid() == owner && facts.mode() & 0o022 == 0
}

fn missing(e: io::Error) -> Reason {
    match e.kind() {
        io::ErrorKind::NotFound => Reason::ReleaseMissing,
        _ => Reason::ReleaseChanged,
    }
}

fn sha256(mut file: File) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

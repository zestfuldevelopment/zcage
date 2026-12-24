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
use zcage_artifacts::{Cpu, List, Other};
use zcage_protocol::message::Reason;

/// Checks that `folder` holds exactly the listed files with these digests, and
/// that only `owner` can change any of it.
pub fn check<'a>(
    folder: &Path,
    owner: u32,
    files: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), Reason> {
    check_and_name(folder, owner, files, |_| Reason::ReleaseChanged)
}

/// The same for the one version of `name` that `list` accepts on this CPU. If a file
/// is another one that the list knows, the refusal says which kind.
pub fn check_artifact(folder: &Path, owner: u32, list: &List, name: &str) -> Result<(), Reason> {
    let accepted = list
        .accepted(name, Cpu::HERE)
        .ok_or(Reason::ReleaseMissing)?;
    check_and_name(
        folder,
        owner,
        accepted.files.iter().copied(),
        |digest| match list.other(name, Cpu::HERE, digest) {
            Other::Withdrawn => Reason::ReleaseWithdrawn,
            Other::TooOld => Reason::ReleaseTooOld,
            Other::WrongCpu => Reason::ReleaseWrongCpu,
            Other::Unlisted => Reason::ReleaseChanged,
        },
    )
}

fn check_and_name<'a>(
    folder: &Path,
    owner: u32,
    files: impl IntoIterator<Item = (&'a str, &'a str)>,
    named: impl Fn(&str) -> Reason,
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
            let listed = wanted.remove(&path);
            // Everything is asked of the one open file.
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let file = rustix::fs::open(&path, flags, Mode::empty());
            let file = File::from(file.map_err(|e| missing(e.into()))?);
            let facts = file.metadata().map_err(missing)?;
            if !facts.is_file() || !only_changed_by(owner, &facts) {
                return Err(Reason::ReleaseChanged);
            }
            // Also of a file that is not listed: it may belong to an older version.
            let digest = sha256(file).map_err(missing)?;
            if listed != Some(&digest) {
                return Err(named(&digest));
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

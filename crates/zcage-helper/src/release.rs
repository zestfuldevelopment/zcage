//! Checks every file that root or the sandbox will run, before any of them runs
//! (SEC-GOV-005, GV18).
//!
//! **What is left open:** the files are read here and run later. Nobody but root
//! can change them in between, because every folder above them is root's. A
//! change by root itself is not noticed.

use rustix::fs::{Mode, OFlags};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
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
    check_and_name(folder, owner, files, |_| Reason::ReleaseChanged)?;
    Ok(())
}

/// The same for the one version of `name` that `list` accepts on this CPU. If a file
/// is another one that the list knows, the refusal says which kind.
pub fn check_artifact(folder: &Path, owner: u32, list: &List, name: &str) -> Result<(), Reason> {
    check_artifact_for(Cpu::HERE, folder, owner, list, name)
}

/// The same for `cpu`. Whoever builds an image needs it for both.
pub fn check_artifact_for(
    cpu: Cpu,
    folder: &Path,
    owner: u32,
    list: &List,
    name: &str,
) -> Result<(), Reason> {
    let accepted = list.accepted(name, cpu).ok_or(Reason::ReleaseMissing)?;
    let named = |digest: &str| match list.other(name, cpu, digest) {
        Other::Withdrawn => Reason::ReleaseWithdrawn,
        Other::TooOld => Reason::ReleaseTooOld,
        Other::WrongCpu => Reason::ReleaseWrongCpu,
        Other::Unlisted => Reason::ReleaseChanged,
    };
    let found = check_and_name(folder, owner, accepted.files(), named)?;
    // Each folder has to be there, also an empty one, and there is no other.
    let wanted = accepted.all_folders();
    let wanted: BTreeSet<PathBuf> = wanted.into_iter().map(|path| folder.join(path)).collect();
    if !wanted.is_subset(&found) {
        return Err(Reason::ReleaseMissing);
    }
    (wanted == found)
        .then_some(())
        .ok_or(Reason::ReleaseChanged)
}

/// Returns every folder below `folder`.
fn check_and_name<'a>(
    folder: &Path,
    owner: u32,
    files: impl IntoIterator<Item = (&'a str, &'a str)>,
    named: impl Fn(&str) -> Reason,
) -> Result<BTreeSet<PathBuf>, Reason> {
    let mut found = BTreeSet::new();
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
                found.insert(path.clone());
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
        .then_some(found)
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

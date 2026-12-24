//! What it takes from a store to put a new one in its place (SEC-AUD-005,
//! SEC-RES-004). The design is in `docs/design/zb-m1-new-store.md`.
//!
//! Nothing here reads a key or changes a byte of a record.

use crate::Error;
use crate::format::{FORMAT_FILE, NEW_FILE, segment_name, segment_number};
use crate::space;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Keeps a writer away from a store until it is dropped.
#[derive(Debug)]
pub struct Lock {
    /// It is locked for as long as it is open.
    _format: Option<File>,
}

/// Locks the store in `dir` against a writer, without reading or changing it. A
/// folder without a `format` file is one that no writer opens, so there is
/// nothing to lock.
pub fn lock(dir: &Path) -> Result<Lock, Error> {
    let path = dir.join(FORMAT_FILE);
    match fs::symlink_metadata(&path) {
        // Anything else is no store either, and opening a pipe would hang.
        Ok(found) if found.is_file() => {}
        Ok(_) => return Ok(Lock { _format: None }),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Lock { _format: None }),
        Err(e) => return Err(e.into()),
    }
    let file = File::open(path)?;
    file.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => Error::InUse,
        TryLockError::Error(e) => e.into(),
    })?;
    Ok(Lock {
        _format: Some(file),
    })
}

/// The path of the last segment in `dir`, if it has one.
fn last_segment(dir: &Path) -> io::Result<Option<std::path::PathBuf>> {
    let mut last = None;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let number = name.to_str().and_then(segment_number);
        last = last.max(number);
    }
    Ok(last.map(|number| dir.join(segment_name(number))))
}

/// What the store in `dir` takes on the disk without using it, if `keep` bytes
/// stay behind the end of its last segment. Only names and sizes are read. 0 for
/// whatever can't be looked at.
pub fn spare(dir: &Path, keep: u64) -> u64 {
    let held = |path: &Path| {
        let found = fs::symlink_metadata(path).ok()?;
        found.is_file().then(|| (found.blocks() * 512, found.len()))
    };
    let ready = held(&dir.join(NEW_FILE)).map_or(0, |(taken, _)| taken);
    let last = last_segment(dir).ok().flatten();
    let behind = last
        .and_then(|path| held(&path))
        .map_or(0, |(taken, length)| {
            taken.saturating_sub(length.saturating_add(keep))
        });
    ready.saturating_add(behind)
}

/// Gives back what [`spare`] counts: the segment that was kept ready goes, and
/// the space behind the end of the last one, but for `keep` bytes. No byte of a
/// record changes. **Only under a [`lock`].**
pub fn give_back(dir: &Path, keep: u64) -> io::Result<()> {
    match fs::remove_file(dir.join(NEW_FILE)) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    if let Some(path) = last_segment(dir)?
        && fs::symlink_metadata(&path)?.is_file()
    {
        let file = OpenOptions::new().write(true).open(path)?;
        space::give_back(&file)?;
        if keep > 0 {
            // If somebody takes it first, the last records need other space.
            space::take(&file, file.metadata()?.len().saturating_add(keep));
        }
    }
    File::open(dir)?.sync_all()
}

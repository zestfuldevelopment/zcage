//! Files of the system that any user of the computer can put bytes into (SEC-AUTH-002,
//! SEC-RES-002): `/etc/passwd`, where a user can change their own line, and the table
//! of mounts, where a user can make a mount of their own.
//!
//! **Read as strict UTF-8, one such byte would take the whole file away from
//! everybody.** Here the bytes that are no text are replaced, so they cost only the
//! line that they are in. A replaced byte is never `:`, a blank or the end of a line,
//! so every field keeps its place. No line is left out: a number that is there twice
//! still is.

use std::io;
use std::path::Path;

/// The text of the file.
pub fn read(path: &Path) -> io::Result<String> {
    Ok(String::from_utf8_lossy(&std::fs::read(path)?).into_owned())
}

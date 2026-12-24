//! Why the owner's stores cannot be used.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// One file or folder that keeps the stores from being used. There is no default
/// and no older copy in its place, so nothing starts.
#[derive(Debug, PartialEq, Eq)]
pub struct Unusable {
    /// Where it is. Empty if it is about the user of this program.
    pub path: PathBuf,
    pub why: Fault,
}

/// None of these holds text from a file.
#[derive(Debug, PartialEq, Eq)]
pub enum Fault {
    /// Only Linux has a place for the stores yet.
    Unsupported,
    /// zcage does not work for root.
    Root,
    /// The program runs with the rights of another user or group than its own.
    TwoUsers,
    /// The user has no home folder in `/etc/passwd`, or two lines there.
    UnknownUser,
    Missing,
    /// It is a link, and none is followed.
    Link,
    NotAFolder,
    /// A pipe, a socket, a folder or a device.
    NotAFile,
    /// It belongs to this user.
    OtherOwner(u32),
    OthersCanWrite,
    /// The file has a second name, which may lie in a workspace.
    SeveralNames,
    Unreadable(io::ErrorKind),
    TooLarge,
    /// It changed while the stores were read.
    Changed,
    /// It is not JSON, or repeats a member.
    NotJson {
        line: usize,
        column: usize,
    },
    /// Another version, or none that is known.
    UnknownFormat,
    /// The place is a JSON Pointer, without names that only the file has.
    Wrong {
        at: String,
        what: &'static str,
    },
}

impl Unusable {
    pub(crate) fn new(path: impl AsRef<Path>, why: Fault) -> Unusable {
        Unusable {
            path: path.as_ref().to_owned(),
            why,
        }
    }
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if !self.path.as_os_str().is_empty() {
            // Quoted, because a path can hold any character.
            write!(f, "{:?}: ", self.path)?;
        }
        write!(f, "{}", self.why)
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Fault::Unsupported => write!(f, "zcage can start nothing on this system yet"),
            Fault::Root => write!(f, "zcage does not work for root"),
            Fault::TwoUsers => write!(f, "this program runs with another user's rights"),
            Fault::UnknownUser => write!(f, "no single line with a home folder for this user"),
            Fault::Missing => write!(f, "is missing"),
            Fault::Link => write!(f, "is a link, and zcage follows none here"),
            Fault::NotAFolder => write!(f, "is not a folder"),
            Fault::NotAFile => write!(f, "is not a regular file"),
            Fault::OtherOwner(user) => write!(f, "belongs to user {user}"),
            Fault::OthersCanWrite => {
                write!(f, "others can write to it. `chmod go-w` on it repairs that")
            }
            Fault::SeveralNames => write!(f, "has a second name (a hard link)"),
            Fault::Unreadable(why) => write!(f, "cannot be read: {why}"),
            Fault::TooLarge => write!(f, "is too large"),
            Fault::Changed => write!(f, "changed while it was read"),
            Fault::NotJson { line, column } => {
                write!(f, "is not valid JSON at line {line}, column {column}")
            }
            Fault::UnknownFormat => {
                write!(f, "has a format that this version of zcage does not know")
            }
            // The place of the document itself is empty.
            Fault::Wrong { at, what } if at.is_empty() => write!(f, "{what}"),
            Fault::Wrong { at, what } => write!(f, "{at:?} {what}"),
        }
    }
}

impl std::error::Error for Unusable {}

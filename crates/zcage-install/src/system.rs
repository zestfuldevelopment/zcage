//! What an installation needs of a machine besides its files.
//!
//! **Only a test fills it so far.** The real one, with the system's tools for accounts and
//! systemd, comes with the installation as root.

use crate::record::Kind;
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::fs::{MetadataExt, lchown};
use std::path::Path;

pub trait System {
    /// What the machine lacks for zcage. Nothing is changed if there is anything.
    fn lacks(&self) -> Vec<String>;

    /// The number of a group or user, or the first of a range. `None` if there is none.
    fn number(&self, kind: Kind, name: &str) -> io::Result<Option<u32>>;
    /// A number that nothing uses. For [`Kind::UserIds`] it is the first of a range that
    /// is free for users and for groups.
    fn free(&self, kind: Kind) -> io::Result<u32>;
    /// A user gets the group of the same name.
    fn add(&self, kind: Kind, name: &str, number: u32) -> io::Result<()>;
    fn remove(&self, kind: Kind, name: &str) -> io::Result<()>;

    /// The unit files have changed.
    fn reload(&self) -> io::Result<()>;
    /// Returns when all are ready, and with them what they need.
    fn start(&self, units: &[&str]) -> io::Result<()>;
    /// Returns when these and everything that they started are gone. One that isn't
    /// running is no error, and one without its file is stopped all the same. **A
    /// template's name, as `zcage-helper@.service`, means all of its instances.**
    fn stop(&self, units: &[&str]) -> io::Result<()>;
    /// The launches that run now.
    fn launches(&self) -> io::Result<Vec<String>>;
    /// Processes that still have one of the tasks' IDs. `first` is the first of them, if a
    /// record says it: then it can be found even when the tasks' account is gone.
    fn survivors(&self, first: Option<u32>) -> io::Result<Vec<String>>;

    /// Called before each change. A test ends the process here.
    fn before(&self) {}
    fn sync(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }
    /// The user and group that own what is at `path`.
    fn owner(&self, _path: &Path, facts: &Metadata) -> (u32, u32) {
        (facts.uid(), facts.gid())
    }
    fn give(&self, path: &Path, user: u32, group: u32) -> io::Result<()> {
        lchown(path, Some(user), Some(group))
    }
}

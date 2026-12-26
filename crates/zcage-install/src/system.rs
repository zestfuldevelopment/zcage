//! What an installation needs of a machine besides its files.
//!
//! **Only a test fills it so far.** The real one, with the system's tools for accounts and
//! systemd, comes with the installation as root.

use crate::record::Kind;
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::fs::{MetadataExt, lchown};
use std::path::Path;
use std::time::Duration;

/// What the helper couldn't settle. Each says which launch, and why.
#[derive(Debug, Default)]
pub struct Unsettled {
    /// Something of it still runs, or only another version can read its file.
    pub open: Vec<String>,
    /// It is over, and the collector didn't take its end.
    pub ends: Vec<String>,
    /// Its file can't be read, so nobody will ever know its end.
    pub damaged: Vec<String>,
}

/// The collector's program at work. **If it is dropped, the process is ended first, and is
/// gone when that returns.** Otherwise it could still write where something is removed.
pub trait Asked {
    /// Its first line with the newline, `most` bytes at most. Less, if its output ends
    /// before. An error if neither comes `within` this time.
    fn line(&mut self, most: usize, within: Duration) -> io::Result<Vec<u8>>;
    /// Whether it still runs.
    fn runs(&mut self) -> io::Result<bool>;
    /// Ends its input and waits for its end. Whatever else it said, one byte is enough, and
    /// the number that it returned. An error if a signal ended it, or if it took too long.
    fn end(self: Box<Self>, within: Duration) -> io::Result<(Vec<u8>, i32)>;
}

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

    /// Makes the empty store, the folder of evidence and the first key, as this user and
    /// group. Their folders are there and empty. It gets `lock` as [`ask`](System::ask)
    /// does, so that no other command begins while it still writes.
    fn begin_store(&self, ids: (u32, u32), lock: &File) -> io::Result<()>;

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

    /// The helper settles every launch that is over and hands its end to the collector.
    fn recover(&self) -> io::Result<Unsettled>;
    /// Starts the collector's program with these words, as this user and group and with
    /// nothing of the environment. It gets `lock` as its handle 3, so the lock is held
    /// until it has ended too, also if this process is killed before.
    fn ask<'a>(
        &'a self,
        words: &[&OsStr],
        ids: (u32, u32),
        lock: &File,
    ) -> io::Result<Box<dyn Asked + 'a>>;
    /// Waits for launches to end.
    fn pause(&self, long: Duration) {
        std::thread::sleep(long);
    }
    /// Something that whoever waits wants to know.
    fn tell(&self, _what: &str) {}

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

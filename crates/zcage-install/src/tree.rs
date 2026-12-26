//! Removes a folder with everything in it, **without following a link and without
//! entering another mount** (SEC-GOV-005). The kernel checks both at each step down.

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, Stat, fstat, openat, openat2, statat,
    unlinkat,
};
use rustix::io::Errno;
use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

/// Opens what is at `path` below `root`. **The kernel follows no link at any part of it.**
/// Only what is above `root` is looked up as usual.
pub fn open(root: &Path, path: &str, flags: OFlags) -> io::Result<File> {
    let top = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let root = openat(CWD, root, top, Mode::empty())?;
    let path = match path.trim_start_matches('/') {
        "" => ".",
        path => path,
    };
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | flags;
    let inside = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
    Ok(openat2(&root, path, flags, Mode::empty(), inside)?.into())
}

/// One of the two ways to remove something. The last one is called before each step.
pub type How = fn(&File, &CStr, &dyn Fn()) -> io::Result<()>;

/// Removes `name` in the folder `parent`: a file, a link, or a folder with its content.
/// It is no error if nothing is there.
pub fn remove(parent: &File, name: &CStr, before: &dyn Fn()) -> io::Result<()> {
    match one(parent, name, before) {
        Err(Errno::NOENT) => Ok(()),
        done => Ok(done?),
    }
}

/// Removes the folder `name` with its content. Anything else is an error and stays.
pub fn remove_folder(parent: &File, name: &CStr, before: &dyn Fn()) -> io::Result<()> {
    before();
    Ok(whole(parent.as_fd(), name, before)?)
}

/// What a folder with everything in it takes on the disk. It follows no link and enters no
/// other mount. What goes away meanwhile doesn't count.
pub fn size(parent: impl AsFd, name: &CStr) -> io::Result<u64> {
    let folder = enter(parent, name)?;
    // The kernel counts in units of 512 bytes, whatever the filesystem uses.
    let mut size = blocks(&fstat(&folder)?);
    for entry in Dir::read_from(&folder)? {
        let name = entry?.file_name().to_owned();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let facts = match statat(&folder, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => continue,
            facts => facts?,
        };
        size += match FileType::from_raw_mode(facts.st_mode) {
            FileType::Directory => match self::size(&folder, &name) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
                size => size?,
            },
            _ => blocks(&facts),
        };
    }
    Ok(size)
}

fn blocks(facts: &Stat) -> u64 {
    u64::try_from(facts.st_blocks).unwrap_or_default() * 512
}

fn one(parent: impl AsFd, name: &CStr, before: &dyn Fn()) -> Result<(), Errno> {
    let parent = parent.as_fd();
    before();
    match unlinkat(parent, name, AtFlags::empty()) {
        Err(Errno::ISDIR) => {}
        done => return done,
    }
    whole(parent, name, before)
}

fn whole(parent: BorrowedFd, name: &CStr, before: &dyn Fn()) -> Result<(), Errno> {
    let folder = enter(parent, name)?;
    let mut names = Vec::new();
    for entry in Dir::read_from(&folder)? {
        let name = entry?.file_name().to_owned();
        if !matches!(name.to_bytes(), b"." | b"..") {
            names.push(name);
        }
    }
    for name in names {
        one(&folder, &name, before)?;
    }
    before();
    unlinkat(parent, name, AtFlags::REMOVEDIR)
}

/// The folder `name`, if it is one of its own and on the same mount.
pub fn enter(parent: impl AsFd, name: &CStr) -> Result<OwnedFd, Errno> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let inside = ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS;
    openat2(parent, name, flags, Mode::empty(), inside)
}

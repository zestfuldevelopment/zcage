//! Removes a folder with everything in it, **without following a link and without
//! entering another mount** (SEC-GOV-005). The kernel checks both at each step down.

use rustix::fs::{AtFlags, CWD, Dir, Mode, OFlags, ResolveFlags, openat, openat2, unlinkat};
use rustix::io::Errno;
use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

/// Opens a folder. A link to one is an error, and nothing waits for a pipe.
pub fn folder(path: &Path) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(openat(CWD, path, flags, Mode::empty())?.into())
}

/// Removes `name` in the folder `parent`: a file, a link, or a folder with its content.
/// It is no error if nothing is there. `before` is called before each step.
pub fn remove(parent: &Path, name: &CStr, before: &dyn Fn()) -> io::Result<()> {
    let parent = folder(parent)?;
    match one(&parent, name, before) {
        Err(Errno::NOENT) => Ok(()),
        done => Ok(done?),
    }
}

fn one(parent: impl AsFd, name: &CStr, before: &dyn Fn()) -> Result<(), Errno> {
    let parent = parent.as_fd();
    before();
    match unlinkat(parent, name, AtFlags::empty()) {
        Err(Errno::ISDIR) => {}
        done => return done,
    }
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

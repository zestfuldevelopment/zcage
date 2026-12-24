//! The two things the host must do: open the chosen directory, and issue IDs.

#[cfg(target_os = "linux")]
mod imp {
    use crate::Unresolved;
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    use rustix::io::Errno;
    use rustix::rand::{GetRandomFlags, getrandom};
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    pub(crate) type Directory = OwnedFd;

    /// Opens `path` without following any link, then checks on the open handle
    /// that it is the directory with this device and inode. So there is no time
    /// between the check and the use in which the path can change what is used.
    pub(crate) fn open(path: &Path, device: u64, inode: u64) -> Result<Directory, Unresolved> {
        if !path.is_absolute() {
            return Err(Unresolved::NotAbsolute);
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let handle = openat2(CWD, path, flags, Mode::empty(), ResolveFlags::NO_SYMLINKS).map_err(
            |e| match e {
                Errno::LOOP => Unresolved::Link,
                Errno::NOTDIR => Unresolved::NotADirectory,
                _ => Unresolved::Unavailable,
            },
        )?;
        let handle = File::from(handle);
        let found = handle.metadata().map_err(|_| Unresolved::Unavailable)?;
        if (found.dev(), found.ino()) != (device, inode) {
            return Err(Unresolved::Replaced);
        }
        Ok(handle.into())
    }

    /// A random 128-bit ID, so that an ID names one thing across runs.
    pub(crate) fn fresh_id() -> Option<u128> {
        let mut bytes = [0u8; 16];
        let filled = getrandom(&mut bytes[..], GetRandomFlags::empty()).ok()?;
        (filled == bytes.len()).then(|| u128::from_le_bytes(bytes))
    }
}

/// Other hosts cannot launch. A directory has no value here, so no launch order
/// can exist.
#[cfg(not(target_os = "linux"))]
mod imp {
    use crate::Unresolved;
    use std::path::Path;

    pub(crate) enum Directory {}

    pub(crate) fn open(_: &Path, _: u64, _: u64) -> Result<Directory, Unresolved> {
        Err(Unresolved::Unavailable)
    }

    pub(crate) fn fresh_id() -> Option<u128> {
        None
    }
}

pub(crate) use imp::{Directory, fresh_id, open};

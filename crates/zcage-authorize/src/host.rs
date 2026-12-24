//! What the host must do for a decision: open the chosen directory, say what it
//! touches, and issue IDs.

#[cfg(target_os = "linux")]
mod imp {
    use crate::Unresolved;
    use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags, openat2, statx};
    use rustix::io::Errno;
    use rustix::rand::{GetRandomFlags, getrandom};
    use std::fs::File;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    pub(crate) type Directory = OwnedFd;

    /// Opens `path` without following any link, then checks on the open handle
    /// that it is the directory with this device and inode that was made at `created`.
    /// So there is no time between the check and the use in which the path can change
    /// what is used.
    ///
    /// **Device and inode alone are not enough:** a filesystem can give both to a new
    /// directory as soon as the old one is deleted, and ext4 does. One that was made
    /// again within the same second still passes, and so does any on a filesystem that
    /// does not know when a directory was made.
    pub(crate) fn open(
        path: &Path,
        device: u64,
        inode: u64,
        created: u64,
    ) -> Result<Directory, Unresolved> {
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
        let made = made(&handle).ok_or(Unresolved::Unavailable)?;
        if (found.dev(), found.ino(), made) != (device, inode, created) {
            return Err(Unresolved::Replaced);
        }
        Ok(handle.into())
    }

    /// When this was made, in whole seconds. 0 if the filesystem does not say.
    pub(crate) fn made(directory: impl AsFd) -> Option<u64> {
        let found = statx(directory, c"", AtFlags::EMPTY_PATH, StatxFlags::BTIME).ok()?;
        match found.stx_mask & StatxFlags::BTIME.bits() {
            0 => Some(0),
            _ => u64::try_from(found.stx_btime.tv_sec).ok(),
        }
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

    pub(crate) fn open(_: &Path, _: u64, _: u64, _: u64) -> Result<Directory, Unresolved> {
        Err(Unresolved::Unavailable)
    }

    pub(crate) fn fresh_id() -> Option<u128> {
        None
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::made;
pub(crate) use imp::{Directory, fresh_id, open};

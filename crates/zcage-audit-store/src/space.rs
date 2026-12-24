//! Space on the disk that is taken before it is written to (SEC-RES-004). A
//! number in a program is no space on a disk that somebody else fills.

use std::fs::File;
use std::io;

/// What became of taking space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum Space {
    Taken,
    /// The filesystem has no way to. The store works without the promise.
    Cannot,
    /// A full disk or a quota, and anything else that went wrong.
    Full,
}

/// Takes `length` bytes for `file`, whose visible length stays as it is. After
/// `Full`, part of it may be taken.
#[cfg(target_os = "linux")]
pub(crate) fn take(file: &File, length: u64) -> Space {
    use rustix::fs::{FallocateFlags, fallocate};

    loop {
        match fallocate(file, FallocateFlags::KEEP_SIZE, 0, length) {
            Ok(()) => return Space::Taken,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return failed(e),
        }
    }
}

#[cfg(target_os = "linux")]
fn failed(e: rustix::io::Errno) -> Space {
    use rustix::io::Errno;

    match e {
        Errno::OPNOTSUPP | Errno::NOSYS => Space::Cannot,
        _ => Space::Full,
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn take(_file: &File, _length: u64) -> Space {
    Space::Cannot
}

/// Gives back what is taken behind the end of `file`. No byte of it changes.
pub(crate) fn give_back(file: &File) -> io::Result<()> {
    file.set_len(file.metadata()?.len())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use rustix::io::Errno;

    #[test]
    fn only_a_filesystem_that_has_no_way_is_let_off() {
        for e in [Errno::OPNOTSUPP, Errno::NOSYS] {
            assert_eq!(failed(e), Space::Cannot, "{e:?}");
        }
        for e in [
            Errno::NOSPC,
            Errno::DQUOT,
            Errno::IO,
            Errno::PERM,
            Errno::FBIG,
        ] {
            assert_eq!(failed(e), Space::Full, "{e:?}");
        }
    }
}

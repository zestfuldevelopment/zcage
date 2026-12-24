//! What the helper sees of the machine (SEC-ISO-005, SEC-FS-002).
//!
//! Its unit gives it mounts of its own (`PrivateMounts=yes`). In them it mounts two
//! things. It unmounts them at the end. After a crash, both are gone with the last
//! process of the launch:
//!
//! - its own control group in the place of all of them. `runsc` turns on every
//!   controller from the top down to its own group, and the top is now the unit's.
//! - an empty filesystem in memory for the files of this launch.
//!
//! **Nothing is mounted unless the mounts are its own.** Otherwise the whole machine
//! would lose sight of its control groups.

use crate::group;
use crate::unit_group::Unit;
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_change, unmount,
};
use rustix::thread::UnshareFlags;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

/// The files of one launch. Outside of it, this folder is empty.
pub const WORK: &str = "/run/zcage/work";
/// For notes, sockets and the specification. The copies have a mount of their own.
const ROOM: &std::ffi::CStr = c"size=16m,nr_inodes=1024,mode=0755,noswap";

#[derive(Debug)]
pub enum Refused {
    /// Its mounts are those of the machine, or nobody can tell.
    SharedMounts,
    /// What it sees is not the group of its unit.
    OtherGroup,
    Failed(&'static str, io::Error),
}

/// Whether two names of a mount namespace, as `/proc/<process>/ns/mnt` gives them, are
/// known and different.
fn apart(own: io::Result<impl AsRef<Path>>, machine: io::Result<impl AsRef<Path>>) -> bool {
    matches!((own, machine), (Ok(own), Ok(machine)) if own.as_ref() != machine.as_ref())
}

/// Shows this process only what is its own. It has to be directly in the group of
/// `unit`, because that becomes the top of what it sees.
pub fn enter(unit: &Unit) -> Result<(), Refused> {
    let failed = |what| move |e: io::Error| Refused::Failed(what, e);
    let name = |process| fs::read_link(format!("/proc/{process}/ns/mnt"));
    if !apart(name("self"), name("1")) {
        return Err(Refused::SharedMounts);
    }
    let private = MountPropagationFlags::PRIVATE | MountPropagationFlags::REC;
    mount_change("/", private).map_err(|e| failed("its mounts")(e.into()))?;

    let wanted = fs::metadata(unit.path()).map_err(failed("its group"))?;
    own_group().map_err(failed("its control groups"))?;
    let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    mount("cgroup2", group::ROOT, "cgroup2", flags, None)
        .map_err(|e| failed("its control groups")(e.into()))?;
    let seen = fs::metadata(group::ROOT).map_err(failed("its group"))?;
    let text = fs::read_to_string("/proc/self/cgroup").map_err(failed("its group"))?;
    if text != "0::/\n" || seen.ino() != wanted.ino() {
        return Err(Refused::OtherGroup);
    }

    let mut folder = DirBuilder::new();
    folder.recursive(true).mode(0o755);
    folder.create(WORK).map_err(failed("its folder"))?;
    let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    mount("tmpfs", WORK, "tmpfs", flags, ROOM).map_err(|e| failed("its folder")(e.into()))
}

/// Takes both mounts away again, so that nothing that the helper mounted is left when it
/// says so. The launch's files have to be closed, and it can look at no group afterwards.
pub fn leave() -> io::Result<()> {
    let files = unmount(WORK, UnmountFlags::NOFOLLOW);
    // Also if the first one stays.
    unmount(group::ROOT, UnmountFlags::NOFOLLOW)?;
    Ok(files?)
}

/// A control group namespace whose top is the group that this process is in.
fn own_group() -> io::Result<()> {
    // Not marked as unsafe because of handles, which this flag has nothing to do with.
    // The helper has one thread.
    #[expect(deprecated, reason = "this crate has no unsafe code")]
    rustix::thread::unshare(UnshareFlags::NEWCGROUP).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unit_group::SLICE;

    #[test]
    fn mounts_that_may_be_the_machines_are_left_alone() {
        let there = |name: &'static str| Ok::<_, io::Error>(name);
        let unknown = || Err::<&str, _>(io::ErrorKind::PermissionDenied.into());
        assert!(apart(there("mnt:[1]"), there("mnt:[2]")));
        assert!(!apart(there("mnt:[1]"), there("mnt:[1]")));
        assert!(!apart(there("mnt:[1]"), unknown()));
        assert!(!apart(unknown(), there("mnt:[1]")));

        // An ordinary user cannot look at the first process, so this ends there.
        let text = format!("0::{SLICE}/zcage-helper@1-2-3.service\n");
        let unit = Unit::find(&text, SLICE, 3).unwrap();
        let before = fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(matches!(enter(&unit), Err(Refused::SharedMounts)));
        assert_eq!(fs::read_to_string("/proc/self/mountinfo").unwrap(), before);
    }
}

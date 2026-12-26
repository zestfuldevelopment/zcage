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
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_change, mount_move, unmount,
};
use rustix::thread::UnshareFlags;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use zcage_protocol::text;

/// The files of one launch. Outside of it, this folder is empty.
pub const WORK: &str = "/run/zcage/work";
/// Only until its control groups are where they belong.
const GROUPS: &str = "/run/zcage/work/groups";
/// For notes, sockets and the specification. The copies have a mount of their own.
const ROOM: &std::ffi::CStr = c"size=16m,nr_inodes=1024,mode=0755,noswap";

#[derive(Debug)]
pub enum Refused {
    /// Its mounts are those of the machine, or nobody can tell.
    SharedMounts,
    /// What it sees is not the group of its unit.
    OtherGroup,
    Failed(&'static str, String),
}

/// Whether two names of a mount namespace, as `/proc/<process>/ns/mnt` gives them, are
/// known and different.
fn apart(own: io::Result<impl AsRef<Path>>, machine: io::Result<impl AsRef<Path>>) -> bool {
    matches!((own, machine), (Ok(own), Ok(machine)) if own.as_ref() != machine.as_ref())
}

/// The lines of `mountinfo` for the two places where the helper mounts, the lowest first.
fn at_our_places(mountinfo: &str) -> Vec<&str> {
    let ours = |line: &&str| matches!(line.split(' ').nth(4), Some(group::ROOT | WORK));
    mountinfo.lines().filter(ours).collect()
}

/// Which mounts are at the two places, by their numbers. The rest of a line changes with
/// the control group namespace of the one who reads it.
fn numbers(mountinfo: &str) -> Vec<String> {
    let number = |line: &str| line.split(' ').next().unwrap_or_default().to_owned();
    at_our_places(mountinfo).into_iter().map(number).collect()
}

/// The mounts as this process sees them. A user can mount at a path of their own with
/// any bytes in it, and the unit's mounts are a copy of the machine's.
pub(crate) fn mountinfo() -> io::Result<String> {
    mountinfo_in(Path::new("/proc/self/mountinfo"))
}

fn mountinfo_in(file: &Path) -> io::Result<String> {
    text::read(file)
}

/// `what` failed, and what is at the two places now.
fn failed(what: &'static str) -> impl Fn(io::Error) -> Refused {
    move |e| {
        let seen = match mountinfo() {
            Ok(text) => at_our_places(&text).join("\n"),
            Err(e) => e.to_string(),
        };
        Refused::Failed(what, format!("{e}. Mounts:\n{seen}"))
    }
}

/// What [`enter`] mounted, for [`View::leave`].
#[derive(Clone, Debug, Default)]
pub struct View {
    /// The mounts at the two places before.
    before: Vec<String>,
}

/// Shows this process only what is its own. It has to be directly in the group of
/// `unit`, because that becomes the top of what it sees.
pub fn enter(unit: &Unit) -> Result<View, Refused> {
    let name = |process| fs::read_link(format!("/proc/{process}/ns/mnt"));
    if !apart(name("self"), name("1")) {
        return Err(Refused::SharedMounts);
    }
    let private = MountPropagationFlags::PRIVATE | MountPropagationFlags::REC;
    mount_change("/", private).map_err(|e| failed("make its mounts private")(e.into()))?;
    let before = numbers(&mountinfo().map_err(failed("read its mounts"))?);

    let mut folder = DirBuilder::new();
    folder.recursive(true).mode(0o755);
    folder.create(WORK).map_err(failed("make its folder"))?;
    let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    mount("tmpfs", WORK, "tmpfs", flags, ROOM).map_err(|e| failed("mount its folder")(e.into()))?;

    // The kernel has one filesystem for all control groups, also in another namespace, and
    // refuses to mount one where it is already. It lets one be moved there.
    let wanted = fs::metadata(unit.path()).map_err(failed("look at its unit's group"))?;
    own_group().map_err(failed("make its control group namespace"))?;
    fs::create_dir(GROUPS).map_err(failed("make a folder for its control groups"))?;
    mount("cgroup2", GROUPS, "cgroup2", flags, None)
        .map_err(|e| failed("mount its control groups")(e.into()))?;
    mount_move(GROUPS, group::ROOT).map_err(|e| failed("move its control groups")(e.into()))?;
    fs::remove_dir(GROUPS).map_err(failed("remove the folder of its control groups"))?;

    let seen = fs::metadata(group::ROOT).map_err(failed("look at its control groups"))?;
    let text = fs::read_to_string("/proc/self/cgroup");
    let text = text.map_err(failed("read its own group"))?;
    if text != "0::/\n" || seen.ino() != wanted.ino() {
        return Err(Refused::OtherGroup);
    }
    Ok(View { before })
}

impl View {
    /// Takes both mounts away again, so that nothing that the helper mounted is left when it
    /// says so, and looks whether the machine's own are there again. The launch's files have
    /// to be closed, and it can look at no group afterwards.
    pub fn leave(&self) -> io::Result<()> {
        // Neither is below the other. Both are tried, also if one stays.
        let files = unmount(WORK, UnmountFlags::NOFOLLOW);
        let groups = unmount(group::ROOT, UnmountFlags::NOFOLLOW);
        let text = mountinfo()?;
        let what = match (files, groups) {
            (Err(e), _) => format!("unmount its folder: {e}"),
            (_, Err(e)) => format!("unmount its control groups: {e}"),
            _ if numbers(&text) != self.before => "not the mounts of before".to_owned(),
            _ => return Ok(()),
        };
        let seen = at_our_places(&text).join("\n");
        Err(io::Error::other(format!("{what}. Mounts:\n{seen}")))
    }
}

/// A control group namespace whose top is the group that this process is in.
fn own_group() -> io::Result<()> {
    // Not marked as unsafe because of handles, which this flag has nothing to do with.
    // The helper has one thread here. That stays true with the one that ends a task at
    // its time limit (`ender`) only because that one starts after the view is entered.
    #[expect(deprecated, reason = "this crate has no unsafe code")]
    rustix::thread::unshare(UnshareFlags::NEWCGROUP).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unit_group::SLICE;

    /// SEC-FS-002: a path of a user's own mount is any bytes, and it stops nobody
    /// from reading the other lines.
    #[test]
    fn a_mount_with_any_bytes_in_its_path_hides_no_line() {
        let file = std::env::temp_dir().join(format!("zc-mountinfo-{}", std::process::id()));
        let bytes = b"1 1 0:1 / /a\xff rw - t t rw\n2 1 0:2 / /run/zcage/work rw - t t rw\n";
        std::fs::write(&file, bytes).unwrap();
        let text = mountinfo_in(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.lines().nth(1).unwrap().contains(" /run/zcage/work "));
    }

    #[test]
    fn the_mounts_at_both_places_are_found_by_their_numbers() {
        const MACHINE: &str = "\
22 1 8:1 / / rw - ext4 /dev/sda1 rw
41 31 0:35 / /sys/fs/cgroup rw,nosuid,nodev,noexec shared:10 - cgroup2 cgroup2 rw
50 22 0:40 / /run/zcage/worker rw - tmpfs none rw
";
        const OURS: &str = "\
90 22 0:70 / /run/zcage/work rw - tmpfs tmpfs rw
91 41 0:35 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw
92 90 0:71 / /run/zcage/work/task/copies ro - tmpfs none rw
";
        assert_eq!(numbers(MACHINE), ["41"]);
        let both = format!("{MACHINE}{OURS}");
        assert_eq!(numbers(&both), ["41", "90", "91"]);
        // As a namespace without the machine's top shows it.
        let inside = MACHINE.replace("0:35 / ", "0:35 /../.. ");
        assert_eq!(numbers(&inside), numbers(MACHINE));
        let Refused::Failed("this", said) = failed("this")(io::ErrorKind::Other.into()) else {
            panic!("another answer");
        };
        assert!(said.contains(". Mounts:\n"), "{said}");
    }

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

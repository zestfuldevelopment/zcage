//! The filesystem in memory that holds the copies (SEC-ISO-005, SEC-FS-001).
//!
//! Root makes it, gives it to the writer and seals it. **Root opens nothing in
//! it.**

use crate::spec::Id;
use rustix::fs::CWD;
use rustix::io::Errno;
use rustix::mount::{
    FsOpenFlags, FsPickFlags, MountFlags, UnmountFlags, fsconfig_reconfigure, fsconfig_set_flag,
    fsopen, fspick, mount, unmount,
};
use std::ffi::CString;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_protocol::message::{Limits, Reason};
use zcage_protocol::time::UNMOUNT;

/// What the filesystem may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    pub bytes: u64,
    /// Files, folders and links, and the top folder.
    pub entries: u64,
}

/// Room for everything that `limits` allow. Each file wastes up to one page at
/// its end, and a link with a long target takes a whole one.
pub fn room(limits: &Limits, page: u64) -> Room {
    let entries = u64::from(limits.input_entries);
    Room {
        bytes: (limits.input_bytes + entries * page).next_multiple_of(page),
        entries: entries + 1,
    }
}

/// The memory that the writer may use: a full filesystem, what the kernel keeps
/// for each entry, and the program itself. Copies count as its memory.
pub fn writer_memory(room: Room) -> u64 {
    const PER_ENTRY: u64 = 4 << 10;
    const PROGRAM: u64 = 32 << 20;
    room.bytes + room.entries * PER_ENTRY + PROGRAM
}

/// Mounts a new filesystem on `at` for the user `writer`.
///
/// This uses the older `mount` call on purpose. The newer `fsmount` returns a
/// handle, and for that the kernel opens the top folder as root. The trace of the
/// second sandbox run showed it.
///
/// `at` is a path, and `mount` would follow a link there. **Only root can change
/// the folder that it is in,** so nobody can put anything else in its place.
pub fn make(at: &Path, writer: Id, room: Room) -> Result<(), Reason> {
    can_do_without_swap()?;
    let guards = MountFlags::NOSUID | MountFlags::NODEV;
    let options = CString::new(asked(writer, room)).map_err(|_| Reason::HostFailure)?;
    // Never tried again without `noswap`.
    mount("tmpfs", at, "tmpfs", guards, options.as_c_str()).map_err(failed)
}

fn asked(writer: Id, room: Room) -> String {
    let Room { bytes, entries } = room;
    let Id { user, group } = writer;
    format!("size={bytes},nr_inodes={entries},mode=0755,uid={user},gid={group},noswap")
}

/// Offers `noswap` to a filesystem that is never made or mounted. The kernel
/// refuses it if it is too old, and anywhere but on the host itself. `mount` gives
/// one error for every bad option, so this is what tells the reason.
pub fn can_do_without_swap() -> Result<(), Reason> {
    let fs = fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC).map_err(failed)?;
    fsconfig_set_flag(fs.as_fd(), "noswap").map_err(|_| Reason::Noswap)
}

/// Makes the whole filesystem read-only, not only this one mount of it. The
/// kernel refuses while a file in it is open for writing.
pub fn seal(at: &Path) -> Result<(), Reason> {
    let flags = FsPickFlags::FSPICK_CLOEXEC | FsPickFlags::FSPICK_SYMLINK_NOFOLLOW;
    let not_sealed = |_| Reason::CopiesNotSealed;
    let fs = fspick(CWD, at, flags).map_err(not_sealed)?;
    fsconfig_set_flag(fs.as_fd(), "ro").map_err(not_sealed)?;
    // Without it the kernel refuses, because it would turn swap on again.
    fsconfig_set_flag(fs.as_fd(), "noswap").map_err(not_sealed)?;
    fsconfig_reconfigure(fs.as_fd()).map_err(not_sealed)
}

/// Unmounts it, which deletes the copies. It never leaves one behind unseen.
pub fn remove(at: &Path) -> Result<(), Errno> {
    let deadline = Instant::now() + UNMOUNT;
    loop {
        match unmount(at, UnmountFlags::NOFOLLOW) {
            // A process that just ended can still hold it for a moment.
            Err(Errno::BUSY) if Instant::now() < deadline => sleep(Duration::from_millis(5)),
            other => return other,
        }
    }
}

/// Unmounts whatever is on `at`, one or several. None is no error.
pub fn remove_all(at: &Path) -> Result<(), Errno> {
    loop {
        match remove(at) {
            Ok(()) => {}
            Err(Errno::INVAL | Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

/// Whether any mount is at `folder` or below it. `mountinfo` is the text of
/// `/proc/self/mountinfo`. **Only the place of each mount is looked at.** The rest of a
/// line is free text for whoever made the mount, who may be any user of the computer.
pub fn any_left(mountinfo: &str, folder: &str) -> bool {
    mountinfo.lines().any(|line| {
        let rest = line
            .split(' ')
            .nth(4)
            .and_then(|at| at.strip_prefix(folder));
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

fn failed(_: Errno) -> Reason {
    Reason::HostFailure
}

/// The options that the kernel shows for the one filesystem mounted on `at`, from
/// the text of `/proc/self/mountinfo`: of the filesystem as a whole, then of this
/// mount. `None` if there is none or several.
pub fn options<'a>(mountinfo: &'a str, at: &Path) -> Option<(Vec<&'a str>, Vec<&'a str>)> {
    let mut found = mountinfo.lines().filter_map(|line| {
        let (mount, whole) = line.split_once(" - ")?;
        let mount: Vec<&str> = mount.split(' ').collect();
        let here = mount.get(4)?.as_bytes() == at.as_os_str().as_bytes();
        let whole: Vec<&str> = whole.split(' ').collect();
        let tmpfs = *whole.first()? == "tmpfs";
        (here && tmpfs).then(|| {
            let split = |s: &'a str| s.split(',').collect();
            Some((split(whole.get(2)?), split(mount.get(5)?)))
        })?
    });
    let only = found.next()?;
    found.next().is_none().then_some(only)
}

/// Whether what the kernel shows is what was asked for, sealed or not.
pub fn is_as_asked(mountinfo: &str, at: &Path, writer: Id, room: Room, sealed: bool) -> bool {
    let Some((whole, mount)) = options(mountinfo, at) else {
        return false;
    };
    let size = format!("size={}k", room.bytes / 1024);
    let entries = format!("nr_inodes={}", room.entries);
    let (user, group) = (
        format!("uid={}", writer.user),
        format!("gid={}", writer.group),
    );
    let access = if sealed { "ro" } else { "rw" };
    [access, "noswap", "mode=755", &size, &entries, &user, &group]
        .iter()
        .all(|o| whole.contains(o))
        && ["nosuid", "nodev"].iter().all(|o| mount.contains(o))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: Room = Room {
        bytes: 1 << 20,
        entries: 101,
    };
    /// Its group has another number than its user.
    const WRITER: Id = Id { user: 9, group: 7 };
    const LINE: &str = "99 25 0:55 / /run/zcage/tasks/1/copies rw,nosuid,nodev,relatime shared:9 - tmpfs none rw,size=1024k,nr_inodes=101,mode=755,uid=9,gid=7,noswap,inode64\n";

    fn shown(text: &str, sealed: bool) -> bool {
        is_as_asked(
            text,
            Path::new("/run/zcage/tasks/1/copies"),
            WRITER,
            ROOM,
            sealed,
        )
    }

    #[test]
    fn what_the_kernel_shows_is_compared() {
        assert!(shown(LINE, false));
        assert!(!shown(LINE, true));
        let sealed = LINE.replace("none rw,", "none ro,");
        assert!(shown(&sealed, true));
        // Only this mount is read-only, so another mount of it could write.
        let half = LINE.replace("copies rw,", "copies ro,");
        assert!(!shown(&half, true));
        for part in [
            ",noswap",
            ",nr_inodes=101",
            "size=1024k,",
            ",mode=755",
            ",uid=9",
            ",gid=7",
            ",nosuid",
            ",nodev",
        ] {
            let without = LINE.replacen(part, "", 1);
            assert_ne!(without, LINE);
            assert!(!shown(&without, false), "{part}");
        }
    }

    /// SEC-RES-002: only a mount at the place or below it counts.
    #[test]
    fn a_mount_that_is_left_is_seen() {
        const WORK: &str = "/run/zcage/work";
        let at = |place: &str, source: &str| {
            let line = format!("404 37 0:5 / {place} rw - tmpfs {source} rw\n");
            any_left(&format!("{LINE}{line}"), WORK)
        };
        assert!(at(WORK, "tmpfs"));
        assert!(at("/run/zcage/work/task/copies", "none"));
        // The source is free text, also for a user who mounts at a place of their own.
        assert!(!at("/home/a/x", WORK));
        assert!(!at("/home/a/x", "/run/zcage/work/task"));
        assert!(!at("/run/zcage/workshop", "none"));
        assert!(!at("/home/a/run/zcage/work", "none"));
        assert!(!any_left(LINE, WORK));
    }

    /// SEC-RES-002: a user can mount at a path of their own with any bytes in it. That
    /// takes nothing from what is read about the other mounts.
    #[test]
    fn a_stranger_s_mount_with_bytes_that_are_no_text_hides_nothing() {
        let file = std::env::temp_dir().join(format!("zc-mounts-{}", std::process::id()));
        let stranger: &[u8] = b"500 37 0:9 / /home/a/\xff\xfe rw - fuse \xc3 rw\n";
        let ours = "404 37 0:5 / /run/zcage/work rw - tmpfs tmpfs rw\n";
        let all = [stranger, LINE.as_bytes(), ours.as_bytes()].concat();
        std::fs::write(&file, all).unwrap();
        let read = zcage_protocol::text::read(&file);
        std::fs::remove_file(&file).unwrap();
        let text = read.unwrap();
        assert_eq!(text.lines().count(), 3);
        assert!(shown(&text, false));
        assert!(any_left(&text, "/run/zcage/work"));
    }

    #[test]
    fn nothing_to_unmount_is_no_error() {
        assert_eq!(remove_all(Path::new("/nothing/here")), Ok(()));
    }

    #[test]
    fn exactly_one_filesystem_may_be_there() {
        assert!(!shown("", false));
        assert!(!shown(&LINE.repeat(2), false));
        assert!(!shown(&LINE.replace("/1/copies", "/2/copies"), false));
        assert!(!shown(&LINE.replace("- tmpfs", "- ext4"), false));
    }

    #[test]
    fn nothing_is_left_out_of_the_mount() {
        assert_eq!(
            asked(WRITER, ROOM),
            "size=1048576,nr_inodes=101,mode=0755,uid=9,gid=7,noswap"
        );
    }

    #[test]
    fn there_is_room_for_the_most_that_may_come() {
        let limits = crate::order::CAPS;
        let page = 4096;
        let room = room(&limits, page);
        // Every entry a link with the longest target, or a file with one byte
        // over a page, together with all the content.
        let links = u64::from(limits.input_entries) * page;
        assert!(room.bytes >= links);
        assert!(room.bytes >= limits.input_bytes + links);
        assert_eq!(room.bytes % page, 0);
        assert!(writer_memory(room) > room.bytes);
    }
}

//! Finds the owner's stores and reads them (SEC-POL-004, SEC-CFG-002).
//!
//! The place is `.config/zcage` in the home folder that `/etc/passwd` gives for the
//! user that the kernel reports. **Nothing else can choose it,** and no variable is
//! read. Nothing here writes.
//!
//! Every check is made on an open folder or file, and the bytes come from the same
//! one. So a name that is swapped in between changes nothing that is read.

use crate::unusable::{Fault, Unusable};
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags, Stat, fstat, openat2, statat,
};
use rustix::io::Errno;
use rustix::process::{getegid, geteuid, getgid, getuid};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

/// The four files, and the most bytes that each may have.
pub(crate) const FILES: [(&str, u64); 4] = [
    ("policy.json", zcage_policy_loader::MAX_BYTES as u64),
    ("resources.json", 256 * 1024),
    ("profiles.json", 64 * 1024),
    ("settings.json", 64 * 1024),
];
/// The only one that may be missing.
const SETTINGS: &str = "settings.json";
/// The folders of an installed zcage.
const INSTALLED: [&str; 4] = ["/etc/zcage", "/opt/zcage", "/run/zcage", "/var/lib/zcage"];
/// Far more folders than one path can have below each other.
const DEEPEST: usize = 4096;

/// Device and inode of a folder that is there now.
pub(crate) type Id = (u64, u64);

pub(crate) struct Found {
    /// In the order of [`FILES`].
    pub bytes: [Option<Vec<u8>>; 4],
    /// The owner's folder, for messages.
    pub folder: PathBuf,
    pub own: Own,
}

/// zcage's folders.
pub(crate) struct Own(Vec<Way>);

struct Way {
    /// `None`: it is not there, because zcage is not installed.
    folder: Option<Id>,
    /// Every folder above it that is there.
    above: Vec<Id>,
}

impl Own {
    #[cfg(any(test, feature = "fixtures"))]
    pub(crate) fn none() -> Own {
        Own(Vec::new())
    }

    /// Whether a folder is one of these, lies in one or contains one, or will once it is
    /// there. `up` is [`way_up`] from it.
    pub(crate) fn touches(&self, up: &[Id]) -> bool {
        let lies_in = |own: &Way| own.folder.is_some_and(|own| up.contains(&own));
        self.0
            .iter()
            .any(|own| lies_in(own) || own.above.contains(&up[0]))
    }
}

/// The user of this program, if zcage can work for them.
pub(crate) fn user() -> Result<u32, Unusable> {
    let users = (getuid().as_raw(), geteuid().as_raw());
    let groups = (getgid().as_raw(), getegid().as_raw());
    allowed(users, groups).map_err(|why| Unusable::new("", why))
}

/// Each is the real one and the effective one.
pub(crate) fn allowed(users: (u32, u32), groups: (u32, u32)) -> Result<u32, Fault> {
    match users {
        (real, effective) if real != effective || groups.0 != groups.1 => Err(Fault::TwoUsers),
        (0, _) => Err(Fault::Root),
        (user, _) => Ok(user),
    }
}

/// The home folder of `user` in the text of `/etc/passwd`. A number that has no name
/// there or more than one has none, as for the helper's `may_ask`.
pub(crate) fn home(user: u32, passwd: &str) -> Option<&Path> {
    // name:password:number:group:about:home:shell
    let mut named = passwd.lines().filter_map(|line| {
        let parts: [&str; 7] = line.split(':').collect::<Vec<_>>().try_into().ok()?;
        let real = !parts[0].is_empty() && !parts[0].starts_with(['#', '+', '-']);
        (real && parts[2].parse() == Ok(user)).then_some(parts[5])
    });
    let home = named.next().filter(|home| home.starts_with('/'))?;
    named.next().is_none().then(|| Path::new(home))
}

/// Reads the stores of `user`. `root` stands for `/`, and `meanwhile` is called with
/// each file's name once it is open and checked, or found missing. Both are for tests.
pub(crate) fn read(
    root: &Path,
    user: u32,
    passwd: &str,
    mut meanwhile: impl FnMut(&str),
) -> Result<Found, Unusable> {
    let home = home(user, passwd).ok_or(Unusable::new("/etc/passwd", Fault::UnknownUser))?;
    let start = openat2(CWD, root, FOLDER, Mode::empty(), ResolveFlags::empty());
    let mut path = PathBuf::from("/");
    let fault = |path: &Path, fault| Unusable::new(path, fault);
    let mut folder = start.map_err(|e| fault(&path, seen(e)))?;
    let facts = fstat(&folder).map_err(|e| fault(&path, seen(e)))?;
    checked(&facts, user, FileType::Directory).map_err(|why| fault(&path, why))?;
    let mut up = vec![id(&facts)];
    for part in home.join(".config/zcage").components() {
        let name = match part {
            Component::RootDir => continue,
            Component::Normal(name) => name,
            _ => return Err(Unusable::new("/etc/passwd", Fault::UnknownUser)),
        };
        path.push(name);
        let next = openat2(&folder, name, FOLDER, Mode::empty(), HERE);
        folder = next.map_err(|e| fault(&path, seen(e)))?;
        let facts = fstat(&folder).map_err(|e| fault(&path, seen(e)))?;
        checked(&facts, user, FileType::Directory).map_err(|why| fault(&path, why))?;
        up.insert(0, id(&facts));
    }

    let mut bytes = [const { None }; 4];
    // Each file stays open until the last look, so that no new one gets its number.
    let mut looks: [Option<(File, Stat)>; 4] = [const { None }; 4];
    for (n, (name, most)) in FILES.into_iter().enumerate() {
        let one = file(folder.as_fd(), name, most, user, &mut meanwhile);
        match one {
            Ok((text, look)) => (bytes[n], looks[n]) = (Some(text), Some(look)),
            Err(Fault::Missing) if name == SETTINGS => meanwhile(name),
            Err(why) => return Err(fault(&path.join(name), why)),
        }
    }
    // All four as they were at one moment, and not some old and some new.
    for ((name, _), look) in FILES.into_iter().zip(looks) {
        let now = statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW);
        let same = match (&look, now) {
            (Some((_open, look)), Ok(now)) => same(look, &now),
            (None, Err(Errno::NOENT)) => true,
            _ => false,
        };
        if !same {
            return Err(fault(&path.join(name), Fault::Changed));
        }
    }

    let mut own = vec![Way {
        folder: Some(up.remove(0)),
        above: up,
    }];
    for name in INSTALLED {
        let at = root.join(&name[1..]);
        let found = installed(&at).map_err(|e| fault(Path::new(name), seen(e)))?;
        own.push(found);
    }
    Ok(Found {
        bytes,
        folder: path,
        own: Own(own),
    })
}

const FOLDER: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);
/// Beneath the folder and through no link.
pub(crate) const HERE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// The bytes of one store, the open file, and the look at it from before they were read.
fn file(
    folder: BorrowedFd,
    name: &str,
    most: u64,
    user: u32,
    meanwhile: &mut impl FnMut(&str),
) -> Result<(Vec<u8>, (File, Stat)), Fault> {
    // A pipe opens at once this way, and is then refused.
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let stay = HERE | ResolveFlags::NO_XDEV;
    let open = openat2(folder, name, flags, Mode::empty(), stay).map_err(seen)?;
    let facts = fstat(&open).map_err(seen)?;
    checked(&facts, user, FileType::RegularFile)?;
    meanwhile(name);
    let mut bytes = Vec::new();
    let open = File::from(open);
    (&open)
        .take(most + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Fault::Unreadable(e.kind()))?;
    match bytes.len() as u64 > most {
        true => Err(Fault::TooLarge),
        false => Ok((bytes, (open, facts))),
    }
}

/// Whether only root and the user can change this. A list of further users shows in
/// the group's bits, because the kernel keeps the list's mask there.
pub(crate) fn checked(facts: &Stat, user: u32, kind: FileType) -> Result<(), Fault> {
    let folder = kind == FileType::Directory;
    if FileType::from_raw_mode(facts.st_mode) != kind {
        return Err(if folder {
            Fault::NotAFolder
        } else {
            Fault::NotAFile
        });
    }
    if facts.st_uid != user && !(folder && facts.st_uid == 0) {
        return Err(Fault::OtherOwner(facts.st_uid));
    }
    if facts.st_mode & 0o022 != 0 {
        return Err(Fault::OthersCanWrite);
    }
    if !folder && facts.st_nlink != 1 {
        return Err(Fault::SeveralNames);
    }
    Ok(())
}

pub(crate) fn seen(e: Errno) -> Fault {
    match e {
        Errno::NOENT => Fault::Missing,
        Errno::LOOP => Fault::Link,
        Errno::NOTDIR => Fault::NotAFolder,
        // A socket, a device without a driver, or something mounted over the file.
        Errno::NXIO | Errno::NODEV | Errno::XDEV => Fault::NotAFile,
        other => Fault::Unreadable(other.kind()),
    }
}

pub(crate) fn same(a: &Stat, b: &Stat) -> bool {
    let facts = |s: &Stat| {
        (
            (
                s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_size, s.st_nlink,
            ),
            (s.st_mtime, s.st_mtime_nsec, s.st_ctime, s.st_ctime_nsec),
        )
    };
    facts(a) == facts(b)
}

fn id(facts: &Stat) -> Id {
    (facts.st_dev, facts.st_ino)
}

/// One of the installed folders. The user may not be allowed into it, so the way up
/// begins above it. Links are followed: what counts is where it is. The folders above
/// a link count as well, because the next version may be installed there.
fn installed(at: &Path) -> Result<Way, Errno> {
    let open = |path: &Path| match openat2(CWD, path, FOLDER, Mode::empty(), ResolveFlags::empty())
    {
        Ok(folder) => Ok(Some(folder)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e),
    };
    let mut places = vec![at.to_owned()];
    let mut folder = None;
    match fs::canonicalize(at) {
        Ok(real) => {
            folder = Some(id(&fstat(open(&real)?.ok_or(Errno::NOENT)?)?));
            places.push(real);
        }
        // Nothing there at all. A link that leads nowhere is an error instead, because
        // nobody can say where the folder will be.
        Err(e) if e.kind() == ErrorKind::NotFound && fs::symlink_metadata(at).is_err() => {}
        Err(e) => return Err(Errno::from_io_error(&e).unwrap_or(Errno::IO)),
    }
    let mut above = Vec::new();
    for place in places {
        for parent in place.ancestors().skip(1) {
            if let Some(parent) = open(parent)? {
                above.extend(way_up(&parent)?);
                break;
            }
        }
    }
    Ok(Way { folder, above })
}

/// This folder and each one above it. A second mount of a folder shows the same
/// device and inode, so the path that led here makes no difference.
pub(crate) fn way_up(folder: &impl AsFd) -> Result<Vec<Id>, Errno> {
    let mut up = vec![id(&fstat(folder)?)];
    let mut here: OwnedFd = openat2(folder, c"..", FOLDER, Mode::empty(), ResolveFlags::empty())?;
    while up.len() < DEEPEST {
        let next = id(&fstat(&here)?);
        // `/` is its own parent.
        if up.last() == Some(&next) {
            return Ok(up);
        }
        up.push(next);
        here = openat2(&here, c"..", FOLDER, Mode::empty(), ResolveFlags::empty())?;
    }
    Err(Errno::NAMETOOLONG)
}

/// The way up from the folder at `path` now, if there is one that this user can reach.
pub(crate) fn way_up_from(path: &Path) -> Option<Vec<Id>> {
    let folder = openat2(CWD, path, FOLDER, Mode::empty(), ResolveFlags::empty()).ok()?;
    way_up(&folder).ok()
}

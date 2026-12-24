//! One socket for each member (SEC-AUTH-002, SEC-RES-002).
//!
//! A member who floods their own holds up nobody else. The socket is theirs, so a new
//! member gets in without a new login, and the kernel refuses everybody else but root.
//!
//! **Its name only says in which queue somebody waits.** Who asks comes from the kernel,
//! and [`crate::caller::may_ask_at`] refuses if that is somebody else than the name says.

use crate::access;
use crate::unit_group::{INSTANCE, number};
use rustix::fs::{FileType, lstat};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Where the sockets are. The unit files use it too.
pub const FOLDER: &str = "/run/zcage/helper";

/// Where this member's launchers connect.
pub fn of(user: u32) -> PathBuf {
    within(Path::new(FOLDER), user)
}

fn within(folder: &Path, user: u32) -> PathBuf {
    folder.join(format!("{user}.sock"))
}

/// Whose socket it is, if the path is exactly one that [`of`] makes.
pub fn user_of(path: &Path) -> Option<u32> {
    user_within(Path::new(FOLDER), path)
}

fn user_within(folder: &Path, path: &Path) -> Option<u32> {
    let name = path.file_name()?.to_str()?;
    let user = number(name.strip_suffix(".sock")?)?;
    // Compared as bytes, because a path with `//` or `/./` counts as the same otherwise.
    (within(folder, user).as_os_str() == path.as_os_str()).then_some(user)
}

/// The unit of this member's socket.
pub fn unit(user: u32) -> String {
    format!("{INSTANCE}{user}.socket")
}

/// Those of `users` whose socket is there as it should be: theirs, and for nobody else.
pub fn have_one(folder: &Path, users: &[u32]) -> Vec<u32> {
    let has = |user: &u32| {
        lstat(within(folder, *user)).is_ok_and(|seen| {
            FileType::from_raw_mode(seen.st_mode) == FileType::Socket
                && seen.st_mode & 0o7777 == 0o600
                && seen.st_uid == *user
        })
    };
    users.iter().copied().filter(has).collect()
}

/// Names on the collector's socket each of `users` who has one here. **So nobody gets
/// further at the collector than at the helper.**
pub fn name_on(collector: &Path, folder: &Path, users: &[u32]) -> io::Result<Vec<u32>> {
    let named = have_one(folder, users);
    access::set(collector, &named)?;
    Ok(named)
}

/// What [`follow`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Followed {
    /// Members with a socket.
    pub with: Vec<u32>,
    /// Members whose socket is missing or wrong. They keep nobody else out.
    pub without: Vec<u32>,
    /// Not members, and their socket is still there. The helper refuses them.
    pub still_there: Vec<u32>,
}

/// Gives each of `users` a socket, takes it from everybody else, and then names those who
/// have one on the collector's socket, if that is there.
///
/// `systemctl` gets a word and the units that it is about. A launch that runs goes on, and
/// so does a socket that stays.
pub fn follow(
    folder: &Path,
    collector: &Path,
    users: &[u32],
    mut systemctl: impl FnMut(&str, &[String]) -> io::Result<()>,
) -> io::Result<Followed> {
    let missing_is_fine = |done: io::Result<()>| match done {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        done => done,
    };
    // Whoever is no member any more is off the list, whatever happens below.
    missing_is_fine(access::set(collector, &[]))?;

    let others = || -> io::Result<Vec<u32>> {
        let mut others = existing(folder)?;
        others.retain(|user| !users.contains(user));
        Ok(others)
    };
    for (word, about) in [("stop", others()?), ("start", users.to_vec())] {
        if about.is_empty() {
            continue;
        }
        let units: Vec<String> = about.into_iter().map(unit).collect();
        // One that fails is no reason to leave out the rest. What counts is seen below.
        if let Err(e) = systemctl(word, &units) {
            eprintln!("helper: {word} of the sockets: {e}");
        }
    }
    let with = have_one(folder, users);
    missing_is_fine(access::set(collector, &with))?;
    Ok(Followed {
        without: users
            .iter()
            .copied()
            .filter(|u| !with.contains(u))
            .collect(),
        still_there: others()?,
        with,
    })
}

/// Everybody who has something under the name of a socket.
fn existing(folder: &Path) -> io::Result<Vec<u32>> {
    let entries = match fs::read_dir(folder) {
        // The recovery makes the folder, and otherwise systemd does with the first socket.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut found = Vec::new();
    for entry in entries {
        found.extend(user_within(folder, &entry?.path()));
    }
    found.sort_unstable();
    Ok(found)
}

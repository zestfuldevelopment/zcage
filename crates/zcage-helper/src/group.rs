//! Control groups (SEC-RES-001, SEC-RES-002).

use crate::watchdog::Watchdog;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zcage_protocol::time::EMPTY;

/// Where the control groups are mounted.
pub const ROOT: &str = "/sys/fs/cgroup";
/// What the helper's unit is given and hands on to the groups below it. `runsc` does not
/// start without `cpuset` and `io`, although neither has a value here.
pub const CONTROLLERS: [&str; 5] = ["cpu", "cpuset", "io", "memory", "pids"];

/// One control group that this helper made, or that `runsc` made for it.
#[derive(Debug)]
pub struct Group(PathBuf);

impl Group {
    /// Makes the group. It is an error if it exists, because it could then have
    /// processes and limits of its own (GV5).
    pub fn make(path: PathBuf) -> io::Result<Group> {
        fs::create_dir(&path)?;
        Ok(Group(path))
    }

    /// A group that another program made, or will make.
    pub fn at(path: PathBuf) -> Group {
        Group(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn exists(&self) -> bool {
        self.0.exists()
    }

    /// Whether it is known that there is no such group. **If nobody can look, it may
    /// be there,** which [`exists`](Group::exists) does not tell apart.
    pub fn is_gone(&self) -> bool {
        matches!(self.0.try_exists(), Ok(false))
    }

    /// Lets the groups below this one have limits.
    pub fn share_controllers(&self) -> io::Result<()> {
        let all = CONTROLLERS.map(|name| format!("+{name}")).join(" ");
        fs::write(self.0.join("cgroup.subtree_control"), all)
    }

    /// Sets each limit and reads it back.
    pub fn limit(&self, limits: &[(&str, String)]) -> io::Result<bool> {
        for (file, value) in limits {
            fs::write(self.0.join(file), value)?;
        }
        self.has(limits)
    }

    /// Whether every limit is in force with exactly this value.
    pub fn has(&self, limits: &[(&str, String)]) -> io::Result<bool> {
        for (file, value) in limits {
            if fs::read_to_string(self.0.join(file))?.trim_end() != value {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn add(&self, process: u32) -> io::Result<()> {
        fs::write(self.0.join("cgroup.procs"), process.to_string())
    }

    pub fn processes(&self) -> io::Result<Vec<u32>> {
        let text = fs::read_to_string(self.0.join("cgroup.procs"))?;
        text.lines()
            .map(|line| line.parse().map_err(io::Error::other))
            .collect()
    }

    /// Ends everything in the group and below it, and waits until it is gone.
    pub fn end_all(&self, watch: &mut Watchdog) -> io::Result<()> {
        if !self.exists() {
            return Ok(());
        }
        let deadline = Instant::now() + EMPTY;
        // Again and again: the kernel passes over a process whose first thread is
        // already being ended (`__cgroup_kill`). From its source, that is also so
        // while a process starts itself again from another thread, and lives on.
        // No test has shown it.
        loop {
            fs::write(self.0.join("cgroup.kill"), "1")?;
            if self.empties(Duration::from_millis(5), watch)? {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    }

    /// Waits until nothing is left in the group and below it, and ends nothing.
    pub fn empties(&self, within: Duration, watch: &mut Watchdog) -> io::Result<bool> {
        let deadline = Instant::now() + within;
        let empty = watch.until(deadline, || Ok(self.is_empty()?.then_some(())))?;
        Ok(empty.is_some())
    }

    /// Whether nothing is in the group and below it now.
    pub fn is_empty(&self) -> io::Result<bool> {
        let events = fs::read_to_string(self.0.join("cgroup.events"))?;
        Ok(events.lines().any(|line| line == "populated 0"))
    }

    /// Removes the group, which must be empty. One that is gone is no error.
    pub fn remove(&self) -> io::Result<()> {
        match fs::remove_dir(&self.0) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

/// The group that this process is in, by the text of `/proc/self/cgroup`.
pub fn own(text: &str) -> Option<PathBuf> {
    let path = text.lines().find_map(|line| line.strip_prefix("0::/"))?;
    Some(Path::new(ROOT).join(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-RES-002: if nobody can look for a group, it may be there.
    #[test]
    fn a_group_that_nobody_can_look_for_is_not_gone() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!("zc-gone-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let group = Group::at(folder.join("group"));
        assert!(group.is_gone());
        let set = |mode| fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
        set(0o000);
        // Root can search any folder.
        let looked = group.path().try_exists().is_ok();
        let gone = group.is_gone();
        set(0o700);
        fs::remove_dir_all(&folder).unwrap();
        match looked {
            true => eprintln!("NOT RUN: this user can search every folder"),
            false => assert!(!gone),
        }
    }

    #[test]
    fn its_own_group_is_found() {
        let found = own("0::/system.slice/a.service\n").unwrap();
        assert_eq!(found, Path::new("/sys/fs/cgroup/system.slice/a.service"));
        assert_eq!(own("0::/\n").unwrap(), Path::new("/sys/fs/cgroup"));
        // Only the older kind of control groups, which cannot do this.
        assert_eq!(own("4:memory:/x\n"), None);
    }
}

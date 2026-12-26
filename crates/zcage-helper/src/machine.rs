//! The real machine for [`settle`](crate::settle) (SEC-RES-002, SEC-AUD-005).
//!
//! **It ends processes only through a control group that it holds open,** and never by
//! their number. It goes from the root of the groups to the unit step by step and follows
//! no link. So whatever is under the same name later is not touched.
//!
//! An error is never taken for "nothing is there". Otherwise a launch whose processes still
//! run would be called over, and its user IDs would go to another.
//!
//! **It has to run where the whole machine is seen:** before the helper has its own view, or
//! in a program without one.

use crate::delivery::{Collector, NotSaid};
use crate::group::ROOT;
use crate::launch_file::{Disk, Folder, LaunchFile, Name};
use crate::launch_state::UnitGroup;
use crate::places::Places;
use crate::settle::{End, Halted, Host, Log, Recovered, Settler};
use crate::stops::Stops;
use crate::unit_group::{Part, SLICE, user_in};
use rustix::fs::{CWD, Dir, Mode, OFlags, fstat, fstatfs, openat, statat};
use rustix::io::Errno;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_protocol::time::RECORD;

const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
/// The kernel's number for its newer kind of control groups (`CGROUP2_SUPER_MAGIC`).
const CGROUP2: u64 = 0x6367_7270;
/// Between two rounds of [`Machine::end`].
const LOOK: Duration = Duration::from_millis(5);
/// What the kernel says of a group that was removed while it was held.
const REMOVED: [Errno; 2] = [Errno::NOENT, Errno::NODEV];

/// The root of the machine's control groups, held open.
#[derive(Debug)]
pub struct Groups(OwnedFd);

impl Groups {
    pub fn open() -> io::Result<Groups> {
        Groups::whole(Path::new(ROOT))
    }

    /// **Only the root of the whole machine will do.** Anywhere else no unit of ours would be
    /// found, and each launch would be taken for one that is gone.
    fn whole(path: &Path) -> io::Result<Groups> {
        let root = openat(CWD, path, folder(), Mode::empty())?;
        if fstatfs(&root)?.f_type as u64 != CGROUP2 {
            return Err(io::Error::other("no control groups of the newer kind"));
        }
        // Each group has this file but the first one. A control group namespace can show
        // another group in its place.
        match statat(
            &root,
            "cgroup.events",
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Err(Errno::NOENT) => Ok(Groups(root)),
            Ok(_) => Err(io::Error::other("not the root of all control groups")),
            Err(e) => Err(e.into()),
        }
    }
}

/// The slots, below the folder of what exists only until a restart.
const SLOTS: &str = "ids";
/// The marks of a stop.
pub(crate) const STOPS: &str = "stop";
/// Each launch mounts its files over this one.
const WORK: &str = "work";

/// Where [`crate::sockets`] has the members' sockets. systemd would make it only with the
/// first of them, and an installation without members needs it too.
const SOCKETS: &str = "helper";

/// Makes the folders that a restart has taken away. One that is there stays as it is.
pub fn make_folders(running: &Path) -> io::Result<()> {
    // A member has to get through to their own socket.
    for (name, mode) in [
        (SLOTS, 0o700),
        (STOPS, 0o700),
        (WORK, 0o700),
        (SOCKETS, 0o755),
    ] {
        match DirBuilder::new().mode(mode).create(running.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            other => other?,
        }
    }
    Ok(())
}

/// Everything that belongs to the launches of all, held open.
#[derive(Debug)]
pub struct Held {
    groups: Groups,
    pub places: Places,
    launches: Folder,
    stops: Stops,
}

impl Held {
    /// `running` has what [`make_folders`] made.
    pub fn open(groups: Groups, running: &Path, launches: &Path) -> io::Result<Held> {
        Ok(Held {
            groups,
            places: Places::open(&running.join(SLOTS))?,
            launches: Folder::open(launches)?,
            stops: Stops::open(&running.join(STOPS))?,
        })
    }

    /// The marks of stops.
    pub fn stops(&self) -> &Stops {
        &self.stops
    }

    fn with<T>(&self, socket: &Path, work: impl FnOnce(&Settler<Machine>) -> T) -> T {
        let collector = Collector {
            socket,
            within: Duration::ZERO,
        };
        work(&Settler {
            launches: &self.launches,
            stops: &self.stops,
            host: &Machine {
                groups: &self.groups,
                places: &self.places,
                collector,
            },
        })
    }

    /// As [`Settler::recover`]. `socket` is the collector's.
    pub fn recover(
        &self,
        socket: &Path,
        from: Option<Name>,
        most: usize,
        until: Instant,
        before: impl FnMut(),
    ) -> Result<Recovered, Box<Halted>> {
        self.with(socket, |settler| settler.recover(from, most, until, before))
    }

    /// Settles the launch of the unit that this process stops, and finds it until `until`.
    /// `Ok(None)`: the unit has none that is not over.
    pub fn settle_unit(
        &self,
        socket: &Path,
        unit: &str,
        until: Instant,
        log: &mut Log,
    ) -> io::Result<Option<(Name, End)>> {
        let user = user_in(unit).ok_or_else(|| io::Error::other("no unit of the helper's"))?;
        self.with(socket, |settler| {
            let group = settler.host.group(unit)?;
            let (_, inode) = group.ok_or_else(|| io::Error::other("the unit has no group"))?;
            let group = UnitGroup {
                unit: unit.to_owned(),
                boot_id: boot_id()?,
                inode,
            };
            let name = settler.launch_of(user, &group, until)?;
            Ok(name.map(|name| (name, settler.settle(name, log))))
        })
    }
}

/// What `settle` does to the real machine.
#[derive(Debug)]
pub struct Machine<'a> {
    pub groups: &'a Groups,
    pub places: &'a Places,
    /// Its own limit is not used here: `settle` says how long it may take.
    pub collector: Collector<'a>,
}

impl Host for Machine<'_> {
    /// The folder of the unit's group.
    type Group = OwnedFd;

    fn boot_id(&self) -> io::Result<u128> {
        boot_id()
    }

    fn group(&self, unit: &str) -> io::Result<Option<(OwnedFd, u64)>> {
        if user_in(unit).is_none() {
            return Err(io::Error::other("no unit of the helper's has this name"));
        }
        let slice = SLICE.trim_start_matches('/');
        // The slice goes with its last unit.
        let Some(slice) = open(&self.groups.0, slice)? else {
            return Ok(None);
        };
        let Some(unit) = open(&slice, unit)? else {
            return Ok(None);
        };
        let inode = fstat(&unit)?.st_ino;
        Ok(Some((unit, inode)))
    }

    /// It goes on with the other parts if there is an error with one of them.
    fn end(&self, unit: &OwnedFd, until: Instant) -> io::Result<Vec<u32>> {
        loop {
            let mut fault = None;
            let mut alive = false;
            // The helper and `runsc` first. Only they can start something in another part or
            // move something there. So if they are gone, what is seen as empty stays so.
            for part in Part::ALL {
                match end_part(unit, part) {
                    Ok(some) => alive |= some,
                    Err(e) => fault = fault.or(Some(e)),
                }
            }
            let late = Instant::now() >= until;
            match fault {
                Some(e) if late || !alive => return Err(e),
                None if !alive => return Ok(Vec::new()),
                None if late => return who_is_left(unit),
                _ => sleep(LOOK),
            }
        }
    }

    fn give_back(&self, slot: u16, name: Name) -> io::Result<()> {
        self.places.give_back(slot, name)
    }

    fn send<D: Disk>(&self, file: &mut LaunchFile<D>, within: Duration) -> Result<(), NotSaid> {
        let collector = Collector {
            within,
            ..self.collector
        };
        collector.send(file)
    }

    fn recovered(&self) -> Result<(), NotSaid> {
        let collector = Collector {
            within: RECORD,
            ..self.collector
        };
        collector.recovered()
    }
}

/// This start of the machine.
pub fn boot_id() -> io::Result<u128> {
    let text = fs::read_to_string(BOOT_ID)?;
    read_boot_id(&text).ok_or_else(|| io::Error::other("the boot ID cannot be read"))
}

/// Only as the kernel writes it.
fn read_boot_id(text: &str) -> Option<u128> {
    let text = text.strip_suffix('\n')?;
    let id = u128::from_str_radix(&text.replace('-', ""), 16).ok()?;
    let hex = format!("{id:032x}");
    let parts = [
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    ];
    (parts.join("-") == text).then_some(id)
}

/// A folder and not a link to one.
fn folder() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// `None` only if nothing has this name.
fn open(at: &OwnedFd, name: &str) -> io::Result<Option<OwnedFd>> {
    match openat(at, name, folder(), Mode::empty()) {
        Ok(held) => Ok(Some(held)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Ends all in one part and below it, once. `true`: it has to be looked at again. The kernel
/// can pass over a process, as [`Group::end_all`](crate::group::Group::end_all) says.
fn end_part(unit: &OwnedFd, part: Part) -> io::Result<bool> {
    // One that was never made, or that systemd has removed, is empty.
    let Some(group) = open(unit, part.name())? else {
        return Ok(false);
    };
    let Some(events) = read(&group, "cgroup.events")? else {
        return Ok(true);
    };
    let state = events.lines().find_map(|l| l.strip_prefix("populated "));
    match state {
        Some("0") => Ok(false),
        Some("1") => {
            let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let done = openat(&group, "cgroup.kill", flags, Mode::empty())
                .map_err(io::Error::from)
                .and_then(|file| File::from(file).write_all(b"1"));
            match done {
                Err(e) if !removed(&e) => Err(e),
                _ => Ok(true),
            }
        }
        _ => Err(io::Error::other(
            "the group does not say whether it is empty",
        )),
    }
}

/// The processes that are still in the four parts, also in the groups below them.
fn who_is_left(unit: &OwnedFd) -> io::Result<Vec<u32>> {
    let mut groups = Vec::new();
    for part in Part::ALL {
        groups.extend(open(unit, part.name())?);
    }
    let mut left = Vec::new();
    while let Some(group) = groups.pop() {
        let Some(processes) = read(&group, "cgroup.procs")? else {
            continue;
        };
        for line in processes.lines() {
            left.push(line.parse().map_err(io::Error::other)?);
        }
        for entry in Dir::read_from(&group)? {
            let entry = entry?;
            let name = entry.file_name().to_str().map_err(io::Error::other)?;
            if entry.file_type().is_dir() && name != "." && name != ".." {
                groups.extend(open(&group, name)?);
            }
        }
    }
    left.sort_unstable();
    // Nobody to name does not mean that nobody is there.
    match left.is_empty() {
        true => Err(io::Error::other(
            "not empty, and no process of it was found",
        )),
        false => Ok(left),
    }
}

/// A file of a held group. `None`: the group has been removed.
fn read(group: impl AsFd, name: &str) -> io::Result<Option<String>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut text = String::new();
    let done = openat(group, name, flags, Mode::empty())
        .map_err(io::Error::from)
        .and_then(|file| File::from(file).read_to_string(&mut text));
    match done {
        Ok(_) => Ok(Some(text)),
        Err(e) if removed(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn removed(e: &io::Error) -> bool {
    REMOVED
        .iter()
        .any(|one| e.raw_os_error() == Some(one.raw_os_error()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch_file::Folder;
    use crate::launch_state::{Entry, Kind, Message, Opened, UnitGroup};
    use crate::settle::{End, Settler};
    use crate::stops::Stops;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread::scope;
    use zcage_protocol::message::Label;
    use zcage_protocol::message::audit::{Event, Said, encode};

    const UNIT: &str = "zcage-helper@7-4242-1000.service";
    const OTHER: &str = "zcage-helper@8-4243-1000.service";
    /// More than a test needs on a busy machine.
    const LONG: Duration = Duration::from_secs(20);

    /// A folder with groups that are ordinary files. A thread of the test does what the kernel
    /// does: it ends the processes of a group when `cgroup.kill` is written.
    struct Made {
        at: PathBuf,
        groups: Groups,
        places: Places,
    }

    impl Made {
        fn new(test: &str) -> Made {
            let name = format!("zcage-machine-{}-{test}", std::process::id());
            let at = std::env::temp_dir().join(name);
            let _ = fs::remove_dir_all(&at);
            fs::create_dir_all(at.join("groups/zcage.slice")).unwrap();
            for folder in ["slots", "launches", "stop"] {
                fs::create_dir(at.join(folder)).unwrap();
            }
            let root = openat(CWD, at.join("groups"), folder(), Mode::empty()).unwrap();
            Made {
                groups: Groups(root),
                places: Places::open(&at.join("slots")).unwrap(),
                at,
            }
        }

        fn unit(&self, unit: &str) -> PathBuf {
            self.at.join("groups/zcage.slice").join(unit)
        }

        fn part(&self, part: &str) -> PathBuf {
            self.unit(UNIT).join(part)
        }

        fn machine(&self) -> Machine<'_> {
            Machine {
                groups: &self.groups,
                places: &self.places,
                collector: Collector {
                    socket: Path::new("/nonexistent"),
                    within: Duration::ZERO,
                },
            }
        }

        fn held(&self) -> OwnedFd {
            self.machine().group(UNIT).unwrap().unwrap().0
        }

        fn end(&self, within: Duration) -> io::Result<Vec<u32>> {
            let until = Instant::now() + within;
            self.machine().end(&self.held(), until)
        }
    }

    impl Drop for Made {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.at);
        }
    }

    /// A group with these processes.
    fn group(at: &Path, processes: &[u32]) {
        fs::create_dir_all(at).unwrap();
        fs::write(at.join("cgroup.kill"), "").unwrap();
        fill(at, processes);
    }

    fn fill(at: &Path, processes: &[u32]) {
        let lines: String = processes.iter().map(|p| format!("{p}\n")).collect();
        fs::write(at.join("cgroup.procs"), lines).unwrap();
        // Always whole for whoever reads it.
        let state = u8::from(!processes.is_empty());
        fs::write(at.join("new"), format!("populated {state}\nfrozen 0\n")).unwrap();
        fs::rename(at.join("new"), at.join("cgroup.events")).unwrap();
    }

    /// The slot has the number of the request.
    fn opened(request_id: u128, boot_id: u128, inode: u64) -> Opened {
        Opened {
            user: 1000,
            request_id,
            session: Label::new("a-session").unwrap(),
            slot: request_id as u16,
            group: UnitGroup {
                unit: UNIT.to_owned(),
                boot_id,
                inode,
            },
        }
    }

    fn was_killed(at: &Path) -> bool {
        !fs::read(at.join("cgroup.kill")).unwrap().is_empty()
    }

    /// Runs `work` while the kernel's stand-in calls `on_kill` with the number of kills that
    /// each of these groups has had.
    fn with_kernel<T>(
        groups: &[PathBuf],
        on_kill: impl Fn(&Path, usize) + Sync,
        work: impl FnOnce() -> T,
    ) -> (T, usize) {
        let (over, kills) = (AtomicBool::new(false), AtomicUsize::new(0));
        let done = scope(|scope| {
            scope.spawn(|| {
                let mut each = vec![0; groups.len()];
                while !over.load(Ordering::Relaxed) {
                    for (at, count) in groups.iter().zip(&mut each) {
                        if was_killed(at) {
                            *count += 1;
                            kills.fetch_add(1, Ordering::Relaxed);
                            on_kill(at, *count);
                            // Last, or a slow machine sees the processes of before and
                            // kills once more.
                            fs::write(at.join("cgroup.kill"), "").unwrap();
                        }
                    }
                    sleep(Duration::from_millis(1));
                }
            });
            let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
            over.store(true, Ordering::Relaxed);
            done
        });
        let done = done.unwrap_or_else(|e| std::panic::resume_unwind(e));
        (done, kills.into_inner())
    }

    #[test]
    fn all_four_parts_are_ended_and_nothing_else() {
        let made = Made::new("all");
        let parts = ["helper", "setup", "writer", "sandbox"].map(|p| made.part(p));
        for (part, process) in parts.iter().zip(1..) {
            group(part, &[process]);
        }
        // Another launch's, and a group of ours that nobody named.
        let others = [made.unit(OTHER).join("sandbox"), made.part(".control")];
        others.iter().for_each(|other| group(other, &[99]));
        group(&made.unit(UNIT), &[]);
        let (left, kills) = with_kernel(&parts, |at, _| fill(at, &[]), || made.end(LONG));
        assert_eq!(left.unwrap(), [0; 0]);
        assert!(kills >= 4);
        assert!(!others.iter().any(|other| was_killed(other)));
        assert!(!was_killed(&made.unit(UNIT)));
    }

    #[test]
    fn what_survives_a_kill_gets_another_one() {
        let made = Made::new("again");
        let sandbox = made.part("sandbox");
        group(&sandbox, &[10, 11]);
        // The others were never made.
        let on_kill = |at: &Path, count| match count {
            1..=3 => fill(at, &[10 + count as u32, 20]),
            _ => fill(at, &[]),
        };
        let (left, kills) = with_kernel(&[sandbox], on_kill, || made.end(LONG));
        assert_eq!((left.unwrap(), kills), (vec![], 4));
    }

    #[test]
    fn who_stays_is_named_after_the_whole_time() {
        let made = Made::new("stays");
        // Empty itself, with something in a group below it.
        let sandbox = made.part("sandbox");
        group(&sandbox, &[1]);
        fs::write(sandbox.join("cgroup.procs"), "").unwrap();
        group(&sandbox.join("below/more"), &[43]);
        fs::write(sandbox.join("below/cgroup.procs"), "42\n").unwrap();
        group(&made.part("writer"), &[7]);
        group(&made.part("helper"), &[]);
        let within = Duration::from_millis(200);
        let since = Instant::now();
        assert_eq!(made.end(within).unwrap(), [7, 42, 43]);
        assert!(since.elapsed() >= within);
        // It is not empty, and nobody can say who is in it. That is not "nobody".
        fs::remove_dir_all(sandbox.join("below")).unwrap();
        fs::write(made.part("writer/cgroup.procs"), "").unwrap();
        let why = made.end(Duration::ZERO).unwrap_err().to_string();
        assert!(why.contains("no process of it was found"), "{why}");
        // A folder that says nothing at all is not one that was removed.
        fs::remove_dir_all(made.unit(UNIT)).unwrap();
        fs::create_dir_all(made.part("setup")).unwrap();
        assert!(made.end(Duration::ZERO).is_err());
    }

    /// Each error is one, and does not keep the other parts from being ended.
    #[test]
    fn what_cannot_be_looked_at_is_not_empty() {
        type Break = fn(&Made);
        let breaks: [(&str, Break); 5] = [
            ("link", |made| {
                group(&made.at.join("elsewhere"), &[5]);
                symlink(made.at.join("elsewhere"), made.part("helper")).unwrap();
            }),
            ("file", |made| fs::write(made.part("helper"), "").unwrap()),
            ("nonsense", |made| {
                group(&made.part("helper"), &[]);
                fs::write(made.part("helper/cgroup.events"), "populated 2\n").unwrap();
            }),
            ("linked events", |made| {
                group(&made.part("helper"), &[]);
                let events = made.part("helper/cgroup.events");
                fs::rename(&events, made.at.join("events")).unwrap();
                symlink(made.at.join("events"), events).unwrap();
            }),
            ("linked kill", |made| {
                group(&made.part("helper"), &[6]);
                let kill = made.part("helper/cgroup.kill");
                fs::rename(&kill, made.at.join("kill")).unwrap();
                symlink(made.at.join("kill"), kill).unwrap();
            }),
        ];
        for (what, damage) in breaks {
            let made = Made::new(&format!("broken-{}", what.replace(' ', "-")));
            let sandbox = made.part("sandbox");
            group(&sandbox, &[1]);
            damage(&made);
            let on_kill = |at: &Path, _| fill(at, &[]);
            let (left, kills) = with_kernel(&[sandbox], on_kill, || made.end(LONG));
            assert!(left.is_err() && kills > 0, "{what}: {left:?}, {kills}");
            for untouched in ["elsewhere/cgroup.kill", "kill"] {
                let text = fs::read(made.at.join(untouched)).unwrap_or_default();
                assert!(text.is_empty(), "{what}");
            }
        }
    }

    /// The helper moves something into the sandbox's group between two looks. Each look at
    /// a group waits here until the test has answered it.
    #[test]
    fn who_can_move_something_is_looked_at_first() {
        let made = Made::new("order");
        for part in ["helper", "sandbox"] {
            group(&made.part(part), &[]);
            let events = made.part(part).join("cgroup.events");
            fs::remove_file(&events).unwrap();
            let mode = Mode::RUSR | Mode::WUSR;
            rustix::fs::mknodat(CWD, &events, rustix::fs::FileType::Fifo, mode, 0).unwrap();
        }
        let over = AtomicBool::new(false);
        let answer = || {
            // The process is in the helper's group until something has been looked at.
            let mut place = "helper";
            while !over.load(Ordering::Relaxed) {
                for part in ["helper", "sandbox"] {
                    let flags = OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
                    let events = made.part(part).join("cgroup.events");
                    // It opens only while somebody waits for it.
                    let Ok(pipe) = openat(CWD, &events, flags, Mode::empty()) else {
                        continue;
                    };
                    if was_killed(&made.part("sandbox")) {
                        place = "nowhere";
                    }
                    let here = u8::from(place == part);
                    let _ = File::from(pipe).write_all(format!("populated {here}\n").as_bytes());
                    // Before the next look at anything. A kill of the helper comes too late.
                    if place == "helper" {
                        place = "sandbox";
                    }
                }
                sleep(Duration::from_millis(1));
            }
        };
        let left = scope(|scope| {
            scope.spawn(answer);
            let left = made.end(LONG);
            over.store(true, Ordering::Relaxed);
            left
        });
        assert_eq!(left.unwrap(), [0; 0]);
        let killed = was_killed(&made.part("sandbox"));
        assert!(killed, "it was left in the sandbox");
    }

    #[test]
    fn only_a_unit_of_ours_is_opened_and_no_link_is_followed() {
        let made = Made::new("unit");
        let machine = made.machine();
        assert!(machine.group(UNIT).unwrap().is_none());
        group(&made.unit(UNIT), &[]);
        let (_, inode) = machine.group(UNIT).unwrap().unwrap();
        assert_eq!(inode, fs::metadata(made.unit(UNIT)).unwrap().ino());

        fs::create_dir(made.at.join("groups/zcage.slice/plain")).unwrap();
        for name in [
            "",
            ".",
            "..",
            "plain",
            "../zcage.slice",
            "zcage-helper@x.service",
        ] {
            assert!(machine.group(name).is_err(), "{name:?}");
        }
        symlink(made.unit(UNIT), made.unit(OTHER)).unwrap();
        assert!(machine.group(OTHER).is_err());
        // The same with the slice. Without it no unit runs.
        let slice = made.at.join("groups/zcage.slice");
        fs::rename(&slice, made.at.join("slice")).unwrap();
        assert!(machine.group(UNIT).unwrap().is_none());
        symlink(made.at.join("slice"), &slice).unwrap();
        assert!(machine.group(UNIT).is_err());
    }

    /// After the comparison, another unit gets the name.
    #[test]
    fn the_group_that_was_compared_is_the_one_that_is_ended() {
        let made = Made::new("held");
        group(&made.part("sandbox"), &[1]);
        let held = made.held();
        let old = made.at.join("groups/old");
        fs::rename(made.unit(UNIT), &old).unwrap();
        group(&made.part("sandbox"), &[2]);
        let left = made.machine().end(&held, Instant::now()).unwrap();
        assert_eq!(left, [1]);
        assert!(was_killed(&old.join("sandbox")));
        assert!(!was_killed(&made.part("sandbox")));
        // And one that has been removed is empty.
        fs::remove_dir_all(&old).unwrap();
        assert!(
            made.machine()
                .end(&held, Instant::now())
                .unwrap()
                .is_empty()
        );
        assert!(!was_killed(&made.part("sandbox")));
    }

    #[test]
    fn a_slot_goes_only_from_the_folder_that_is_held() {
        let made = Made::new("slot");
        let name = |request_id| Name {
            user: 1000,
            request_id,
        };
        let slot = made.at.join("slots/7");
        symlink(format!("{}:5", name(1).text()), &slot).unwrap();
        made.machine().give_back(7, name(2)).unwrap();
        assert!(fs::read_link(&slot).is_ok());
        made.machine().give_back(7, name(1)).unwrap();
        assert!(fs::read_link(&slot).is_err());
        made.machine().give_back(7, name(1)).unwrap();
        // A folder that somebody put in its place.
        fs::rename(made.at.join("slots"), made.at.join("was")).unwrap();
        fs::create_dir(made.at.join("slots")).unwrap();
        symlink(format!("{}:5", name(1).text()), &slot).unwrap();
        made.machine().give_back(7, name(1)).unwrap();
        assert!(fs::read_link(&slot).is_ok());
        symlink(made.at.join("was"), made.at.join("link")).unwrap();
        assert!(Places::open(&made.at.join("link")).is_err());
        fs::write(made.at.join("was/7"), "").unwrap();
        assert!(made.machine().give_back(7, name(1)).is_err());
    }

    /// All together, with a real launch file and no collector.
    #[test]
    fn a_launch_is_settled_on_it() {
        let made = Made::new("whole");
        let launches = Folder::open(&made.at.join("launches")).unwrap();
        let stops = Stops::open(&made.at.join("stop")).unwrap();
        let machine = made.machine();
        let settler = Settler {
            launches: &launches,
            stops: &stops,
            host: &machine,
        };
        let sandbox = made.part("sandbox");
        group(&sandbox, &[1]);
        let inode = fs::metadata(made.unit(UNIT)).unwrap().ino();
        let boot = boot_id().unwrap();
        // The last one is ours. The others have its name and are another start or unit.
        for (request_id, boot_id, inode) in
            [(1, boot ^ 1, inode), (2, boot, inode + 1), (3, boot, inode)]
        {
            let name = Name {
                user: 1000,
                request_id,
            };
            let slot = made.at.join("slots").join(request_id.to_string());
            symlink(format!("{}:5", name.text()), &slot).unwrap();
            // Not dropped: other tests start programs meanwhile. See `let_go`.
            let file = launches.begin(opened(request_id, boot_id, inode)).unwrap();
            file.let_go().unwrap();
            let mut log = Vec::new();
            let settle = || settler.settle(name, &mut log);
            let on_kill = |at: &Path, _| fill(at, &[]);
            let (end, kills) = with_kernel(std::slice::from_ref(&sandbox), on_kill, settle);
            assert_eq!(end, End::Over, "{request_id}: {log:?}");
            assert_eq!(kills > 0, request_id == 3, "{request_id}");
            assert!(fs::read_link(&slot).is_err(), "{request_id}");
        }
    }

    /// `settle` has less and less time for it, whatever the collector's own limit is.
    #[test]
    fn the_collector_gets_the_time_that_settle_gives_it() {
        let made = Made::new("collector");
        let socket = made.at.join("socket");
        let _never_answers = UnixListener::bind(&socket).unwrap();
        let launches = Folder::open(&made.at.join("launches")).unwrap();
        let mut file = launches.begin(opened(1, 0, 0)).unwrap();
        let said = Said {
            event_id: 1,
            epoch: 2,
            sequence: 1,
            at: Duration::ZERO,
            event: Event::SessionStarted,
        };
        let message = Message {
            kind: Kind::SessionStarted,
            sequence: 1,
            event_id: 1,
            bytes: encode(&said).unwrap(),
        };
        file.add(&Entry::Message(message)).unwrap();
        for (own, within) in [(LONG, 100), (Duration::ZERO, 200)] {
            let mut machine = made.machine();
            machine.collector.socket = &socket;
            machine.collector.within = own;
            let within = Duration::from_millis(within);
            let since = Instant::now();
            let sent = machine.send(&mut file, within);
            assert!(matches!(sent, Err(NotSaid::NotYet(_))), "{sent:?}");
            assert!(since.elapsed() >= within && since.elapsed() < LONG / 2);
        }
    }

    #[test]
    fn the_boot_id_is_read_as_the_kernel_writes_it() {
        assert_eq!(boot_id().unwrap(), boot_id().unwrap());
        let good = "01234567-89ab-4def-8123-456789abcdef\n";
        assert_eq!(
            read_boot_id(good),
            Some(0x0123_4567_89ab_4def_8123_4567_89ab_cdef)
        );
        for bad in [
            "",
            "\n",
            good.trim(),
            &good.to_uppercase(),
            &good.replacen('0', "", 1),
            &good.replace('-', ""),
            &good.replacen('0', "+", 1),
            &format!("{good}\n"),
        ] {
            assert_eq!(read_boot_id(bad), None, "{bad:?}");
        }
    }

    /// Reads only. A machine without these groups cannot show it.
    #[test]
    fn only_the_root_of_the_real_groups_is_taken() {
        let made = Made::new("root");
        assert!(Groups::whole(&made.at.join("groups")).is_err());
        let Ok(groups) = Groups::open() else {
            println!("SKIPPED: this process does not see the root of the control groups");
            return;
        };
        let below = fs::read_dir(ROOT).unwrap().find_map(|entry| {
            let path = entry.unwrap().path();
            path.join("cgroup.events").exists().then_some(path)
        });
        assert!(Groups::whole(&below.unwrap()).is_err());
        assert_eq!(
            fstat(&groups.0).unwrap().st_ino,
            fs::metadata(ROOT).unwrap().ino()
        );
    }

    impl Made {
        /// Its folder is also that of `/run/zcage`, with the slots under their real name.
        fn all(&self) -> Held {
            make_folders(&self.at).unwrap();
            let root = openat(CWD, self.at.join("groups"), folder(), Mode::empty()).unwrap();
            Held::open(Groups(root), &self.at, &self.at.join("launches")).unwrap()
        }

        /// A launch whose helper has died right after it had its slot.
        fn launch(&self, held: &mut Held, user: u32, id: u128, unit: &str) -> Name {
            group(&self.unit(unit).join("sandbox"), &[]);
            let name = Name {
                user,
                request_id: id,
            };
            let mut opened = opened(id, boot_id().unwrap(), 0);
            opened.user = user;
            opened.group.unit = unit.to_owned();
            opened.group.inode = fs::metadata(self.unit(unit)).unwrap().ino();
            let shares = crate::places::Shares {
                members: 1,
                launches: 16,
                memory: 1 << 40,
                largest: 1 << 30,
            };
            let free = held.places.find(name, 1, &shares, Instant::now() + LONG);
            let free = free.unwrap();
            opened.slot = free.number();
            // Not dropped: other tests start programs meanwhile. See `let_go`.
            held.launches.begin(opened).unwrap().let_go().unwrap();
            free.take().unwrap();
            name
        }

        fn slots(&self) -> usize {
            fs::read_dir(self.at.join(SLOTS)).unwrap().count()
        }
    }

    #[test]
    fn a_stop_settles_the_launch_of_its_own_unit_only() {
        let made = Made::new("stop");
        let mut held = made.all();
        let nobody = Path::new("/nonexistent");
        let mut log = Log::new();
        // The same user has two, and another user one.
        const THIRD: &str = "zcage-helper@9-4244-1001.service";
        let ours = made.launch(&mut held, 1000, 5, UNIT);
        made.launch(&mut held, 1000, 6, OTHER);
        made.launch(&mut held, 1001, 5, THIRD);
        assert_eq!(made.slots(), 3);
        let mut settle = |unit: &str| {
            let until = Instant::now() + LONG;
            held.settle_unit(nobody, unit, until, &mut log)
        };
        assert_eq!(settle(UNIT).unwrap(), Some((ours, End::Over)));
        assert_eq!(made.slots(), 2);
        // systemd also runs it after a helper that has done everything itself.
        assert_eq!(settle(UNIT).unwrap(), None);
        assert_eq!(made.slots(), 2);
        // The unit that it stops always has a group, so without one nothing is sure.
        assert!(settle("zcage-helper@1-1-1000.service").is_err());
        assert!(settle("zcage-audit.service").is_err());
        assert_eq!(made.slots(), 2);
        assert_eq!(log, Log::new());
    }

    #[test]
    fn a_recovery_settles_all_and_is_told_before_each() {
        let made = Made::new("recover");
        let mut held = made.all();
        let names = [1, 2, 3].map(|id| made.launch(&mut held, 1000, id, UNIT));
        let until = Instant::now() + LONG;
        let mut told = 0;
        let some = held.recover(Path::new("/nonexistent"), None, 2, until, || told += 1);
        let some = some.unwrap();
        assert_eq!(some.done, [(names[0], End::Over), (names[1], End::Over)]);
        assert_eq!((some.left, told, made.slots()), (vec![names[2]], 2, 1));
        // Twice is as good as once, and the folders stay as they are.
        make_folders(&made.at).unwrap();
        for wanted in [&names[2..], &[]] {
            let rest = held.recover(Path::new("/nonexistent"), None, 9, until, || ());
            let rest = rest.unwrap();
            // Everything is over, so the real host tries to tell the collector.
            let log = rest.log.join("\n");
            assert!(!rest.rooms_freed, "{log}");
            assert!(log.contains("the collector was not told"), "{log}");
            let rest = rest.done;
            assert_eq!(rest.iter().map(|d| d.0).collect::<Vec<_>>(), wanted);
            assert_eq!(made.slots(), 0);
        }
    }

    #[test]
    fn only_the_folder_of_sockets_is_open_to_others() {
        let made = Made::new("folders");
        fs::remove_dir(made.at.join("stop")).unwrap();
        make_folders(&made.at).unwrap();
        let mode = |name: &str| fs::metadata(made.at.join(name)).unwrap().mode() & 0o777;
        assert_eq!([SLOTS, STOPS, WORK].map(mode), [0o700; 3]);
        assert_eq!(mode(SOCKETS), 0o755);
        assert_eq!(
            Path::new("/run/zcage").join(SOCKETS),
            Path::new(crate::sockets::FOLDER)
        );
        assert!(make_folders(&made.at.join("nothing")).is_err());
    }
}

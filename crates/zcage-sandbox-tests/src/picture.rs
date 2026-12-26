//! What is on a machine, and what an installation changed on it (SEC-GOV-005,
//! SEC-PLAT-003).
//!
//! **A picture has names, owners, modes, times and digests, and no content.** It still names
//! every file of the machine, so [it stays in a folder of root's](private) and is never
//! published. Only what differs is, and [some names not even then](Names). The permission to
//! do this on GitHub's machines, and its limits, are ZCAG-47.
//!
//! What was added has to be the list in both directions. Everything else has to be as it
//! was, except for [what the system's own tools write](left_by_tools).
//!
//! **What stays unseen:** outside what is [read](READ), a change that leaves a file's size
//! and times as they were.

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use zcage_artifacts::{Cpu, List};
use zcage_install::entries::{ACCOUNTS, ENTRIES, IDS, MEMBERS};
use zcage_install::{Kept, Kind, What, all};

/// They are no places on a disk. Mounts and control groups are looked at on their own.
const NO_DISK: [&str; 3] = ["/dev", "/proc", "/sys"];
/// Content is read here only, and compared. Elsewhere size, number and times say whether a
/// file is still the same, and they can stay as they were: root can make them up, and a
/// program that has a file in its memory can write to it without a new time for a while.
///
/// What is below `/run` here is written anew by each reload of systemd, by its generators,
/// netplan or systemd itself, so only the content says whether a file is another. Of
/// cloud-init's folder one file is read, the empty one by which its generator says that
/// cloud-init is on. The folder can hold what the cloud told the machine about itself.
const READ: [&str; 11] = [
    "/etc",
    "/opt/zcage",
    "/var/lib/zcage",
    "/run/cloud-init/enabled",
    "/run/systemd/generator",
    "/run/systemd/generator.early",
    "/run/systemd/generator.late",
    "/run/systemd/network",
    "/run/systemd/system",
    "/run/systemd/systemd-units-load",
    "/run/udev/rules.d",
];
/// Where the journal keeps a file for each stream from a unit, named by two numbers.
const STREAMS: &str = "/run/systemd/journal/streams";
/// What systemd makes for the audit service, which runs with a `/tmp` of its own.
const PROPAGATE: &str = "/run/systemd/propagate/zcage-audit.service";
/// The two sockets of the audit service keep a control group outside our slice.
const SOCKET_GROUPS: [&str; 2] = [
    "/system.slice/zcage-audit-helper.socket",
    "/system.slice/zcage-audit-launcher.socket",
];
/// The files that accounts are in. The first two and the last two have a number in the
/// third field.
const ACCOUNT_FILES: [&str; 6] = [
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/subuid",
    "/etc/subgid",
];
const WANTS: &str = "/etc/systemd/system/multi-user.target.wants";
/// The attribute with a program's file capabilities.
pub const CAPABILITY: &str = "security.capability";
/// A place that such a machine changes by itself, and the kinds of change that it excuses
/// there. [`Change::Facts`] is never excused, whatever stands here. A path that ends in `/.`
/// means that path alone, and nothing that is in it.
pub type Place = (&'static str, &'static [Change]);
/// Each was seen in a run of the pictures and then decided on. A file is a better entry than
/// a folder, where one holds.
pub const BY_ITSELF: &[Place] = &[
    // Indexes that `mandb` makes and `systemd-tmpfiles` clears. Which languages there are
    // differs between images. The installation runs showed only removals: `man-db` also
    // adds and rewrites indexes when its timer fires between two pictures.
    (
        "/var/cache/man",
        &[Change::Added, Change::Removed, Change::Content],
    ),
    // Empty files that say when a timer last ran. Which timers run differs between runs.
    // A timer's first firing adds its file, which no installation run happened to show.
    ("/var/lib/systemd/timers", &[Change::Added, Change::Content]),
    // One file for each day of the month, so no single one holds, and a new day of a new
    // machine adds one.
    ("/var/log/sysstat", &[Change::Added, Change::Content]),
    // snapd writes its state at times of its own.
    ("/var/lib/snapd/state.json", &[Change::Content]),
    (
        "/var/lib/containers/storage/storage.lock",
        &[Change::Content],
    ),
    // The agent of the machine's cloud. It adds, removes and rewrites files in its folder
    // on its own, and zcage never writes there. A new file that gives rights or that others
    // can write to is still a finding, and so is another owner or mode.
    ("/var/log/waagent.log", &[Change::Content]),
    (
        "/var/lib/waagent",
        &[Change::Added, Change::Removed, Change::Content],
    ),
    // systemd makes the folder for the first unit that somebody makes while it runs. What
    // is in it are units that root runs. The picture run 51956447430 showed it added on
    // both CPUs; no installation run passed it over.
    ("/run/systemd/transient/.", &[Change::Added]),
    // The agent collects its logs in a scope with this name, at times of its own. It was
    // added during the installation run 51958866903 and removed during later ones.
    (
        "/run/systemd/transient/collect-logs.scope/.",
        &[Change::Added, Change::Removed],
    ),
    (
        "/run/systemd/units/invocation:collect-logs.scope/.",
        &[Change::Added, Change::Removed],
    ),
    // The log of cloud-init's own generator, which each reload of systemd runs again. It
    // is not read, as the rest of that folder isn't.
    (
        "/run/cloud-init/cloud-init-generator.log/.",
        &[Change::Content],
    ),
];
/// Changes of it say that the system's packages changed.
const PACKAGES: &str = "/var/lib/dpkg/status";
/// What is said then, beside every other finding.
pub const UPDATED: &str = "the system updated its packages meanwhile";
/// Names below these folders may hold something private to the machine, so only numbers
/// are said of what is there. The folders with `runner` in their name have the runner's own
/// program.
const HELD_BACK: [&str; 20] = [
    "/tmp",
    "/var/tmp",
    "/root",
    "/home",
    "/run/user",
    "/var/lib/waagent",
    "/var/lib/cloud",
    "/var/log/azure",
    "/var/lib/amazon",
    "/var/log/amazon",
    "/run/cloud-init",
    "/run/systemd/netif",
    "/run/sudo",
    "/var/lib/dhcp",
    "/var/spool/cron",
    "/opt/actions-runner",
    "/opt/runner",
    "/opt/runner-cache",
    "/home/actions-runner",
    "/home/runner",
];
/// More lines than this are not printed, and their number is.
pub const LINES: usize = 300;

/// What is at one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Thing {
    /// As in `ls`: `-`, `d`, `l`, `s`, `p`, `c` or `b`.
    pub kind: char,
    pub user: u32,
    pub group: u32,
    pub mode: u32,
    /// Device, number, size, and the times of the last change of content and of anything.
    pub stamp: String,
    pub digest: Option<String>,
    pub link: Option<String>,
    /// Its file capabilities, as the machine keeps them.
    pub caps: Option<String>,
}

/// One line of a file with accounts, without its content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub name: String,
    pub number: Option<u32>,
    pub digest: String,
}

/// Paths are written so that every byte can be seen, and none has a tab or a new line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Picture {
    pub things: BTreeMap<String, Thing>,
    pub accounts: BTreeMap<String, Vec<Line>>,
    pub mounts: BTreeSet<String>,
    /// Only those with a name of ours.
    pub groups: BTreeSet<String>,
    /// Paths that went away while the picture was taken. What is below one is not known.
    pub went: BTreeSet<String>,
    /// Paths that became something else while the picture was taken.
    pub changed: BTreeSet<String>,
    /// The machine's name, which is never said.
    pub host: String,
    /// How long the machine had been up, in hundredths of a second.
    pub taken: u64,
}

/// The two looks that a walk has at a thing. A test changes the folder in between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Its name was listed. Now what it is is asked.
    Look,
    /// Now it is opened.
    Open,
}

/// What a second look finds.
enum Found<T> {
    Here(T),
    Went,
    Changed,
}

/// How far a machine is, compared with the time before the installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Installed,
    /// Uninstalled, and the data stayed.
    Kept,
    /// Uninstalled with the data.
    Gone,
    /// Nothing was to be changed, as after a refusal. What was there before may be ours.
    Same,
}

fn inside(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn seen(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

fn at(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// The SHA-256 of everything in `from`, as the list of an installation writes it.
fn digest(mut from: impl Read) -> io::Result<String> {
    let mut sum = Sha256::new();
    let mut part = vec![0; 1 << 16];
    loop {
        match from.read(&mut part)? {
            0 => return Ok(sum.finalize().iter().map(|b| format!("{b:02x}")).collect()),
            read => sum.update(&part[..read]),
        }
    }
}

/// The folder of [`HELD_BACK`] that this is below.
fn held(path: &str) -> Option<&'static str> {
    let mut below = HELD_BACK.iter().copied();
    below.find(|folder| path != *folder && inside(path, folder))
}

/// What may be said of a name.
#[derive(Clone, Debug, Default)]
pub struct Names {
    hosts: Vec<String>,
}

impl Names {
    pub fn new<'a>(hosts: impl IntoIterator<Item = &'a str>) -> Names {
        let mut all = Vec::new();
        for host in hosts {
            let short = host.split('.').next().unwrap_or_default();
            all.extend([host, short].map(str::to_ascii_lowercase));
        }
        all.retain(|host| !host.is_empty());
        Names { hosts: all }
    }

    /// A path as it may be printed.
    pub fn say(&self, path: &str) -> String {
        match held(path) {
            // Of a name in cloud-init's folder its ending is said too, and nothing else.
            Some(folder @ "/run/cloud-init") => {
                let known = [".log", ".json", ".txt"];
                let ending = known.into_iter().find(|end| path.ends_with(end));
                let ending = ending.unwrap_or("something else");
                format!("{folder}/(a name held back that ends in {ending})")
            }
            Some(folder) => format!("{folder}/(a name held back)"),
            None => self.mask(path),
        }
    }

    /// With `*` for addresses, long hexadecimal numbers, UUIDs and the machine's name.
    pub fn mask(&self, text: &str) -> String {
        let bytes = text.as_bytes();
        let mut hidden = vec![false; bytes.len()];
        let lower = text.to_ascii_lowercase();
        for host in &self.hosts {
            for (start, _) in lower.as_bytes().windows(host.len()).enumerate() {
                if lower.as_bytes()[start..].starts_with(host.as_bytes()) {
                    hidden[start..start + host.len()].fill(true);
                }
            }
        }
        for start in 0..bytes.len() {
            let rest = &bytes[start..];
            // Wherever it starts: what hides too much does no harm here.
            let found = [uuid(rest), mac(rest), ipv4(rest)];
            let length = found.into_iter().flatten().max().unwrap_or(0);
            hidden[start..start + length].fill(true);
        }
        for (start, run) in runs(bytes, |b| b.is_ascii_hexdigit()) {
            if run.len() >= 12 {
                hidden[start..start + run.len()].fill(true);
            }
        }
        // IPv6: shortened, or with all eight parts.
        for (start, run) in runs(bytes, |b| b.is_ascii_hexdigit() || b == b':') {
            let colons = run.iter().filter(|b| **b == b':').count();
            if run.windows(2).any(|two| two == b"::") || colons >= 7 {
                hidden[start..start + run.len()].fill(true);
            }
        }
        let mut said = String::new();
        for (i, c) in text.char_indices() {
            if !hidden[i] {
                said.push(c);
            } else if i == 0 || !hidden[i - 1] {
                said.push('*');
            }
        }
        said
    }
}

/// Each longest run of bytes that fit, with its start.
fn runs(bytes: &[u8], fits: fn(u8) -> bool) -> impl Iterator<Item = (usize, &[u8])> {
    let mut start = 0;
    std::iter::from_fn(move || {
        start += bytes[start..].iter().position(|b| fits(*b))?;
        let rest = &bytes[start..];
        let length = rest.iter().position(|b| !fits(*b)).unwrap_or(rest.len());
        let found = (start, &rest[..length]);
        start += length;
        Some(found)
    })
}

fn hex(bytes: &[u8]) -> usize {
    bytes.iter().take_while(|b| b.is_ascii_hexdigit()).count()
}

/// How long the separator is that `bytes` starts with. systemd writes `-` as `\x2d` in the
/// names of its units, and a picture writes that `\` twice.
fn separator(bytes: &[u8], any_of: &[&'static str]) -> Option<&'static str> {
    let found = any_of.iter().find(|s| bytes.starts_with(s.as_bytes()));
    found.copied()
}

const DASHES: [&str; 4] = ["-", "_", "\\x2d", "\\\\x2d"];

/// The length of groups with this many hexadecimal digits, joined by one of the separators.
fn groups(bytes: &[u8], sizes: &[usize], joined_by: &[&'static str]) -> Option<usize> {
    let mut length = 0;
    let mut first = None;
    for (i, size) in sizes.iter().enumerate() {
        if i > 0 {
            let found = separator(&bytes[length..], joined_by)?;
            if *first.get_or_insert(found) != found {
                return None;
            }
            length += found.len();
        }
        let digits = hex(&bytes[length..]);
        // More digits after the last group are no harm.
        if digits < *size || i + 1 < sizes.len() && digits != *size {
            return None;
        }
        length += size;
    }
    Some(length)
}

fn uuid(bytes: &[u8]) -> Option<usize> {
    groups(bytes, &[8, 4, 4, 4, 12], &DASHES)
}

fn mac(bytes: &[u8]) -> Option<usize> {
    let joined = [&[":"][..], &DASHES].concat();
    groups(bytes, &[2; 6], &joined)
}

/// Four numbers joined the same way each time, the first three up to 255. A version that
/// looks like that is hidden too.
fn ipv4(bytes: &[u8]) -> Option<usize> {
    let joined = [&["."][..], &DASHES].concat();
    let mut length = 0;
    let mut first = None;
    for part in 0..4 {
        if part > 0 {
            let found = separator(&bytes[length..], &joined)?;
            if *first.get_or_insert(found) != found {
                return None;
            }
            length += found.len();
        }
        let rest = &bytes[length..];
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        let small = digits <= 3 && str::from_utf8(&rest[..digits]).ok()?.parse::<u8>().is_ok();
        if digits == 0 || part < 3 && !small {
            return None;
        }
        length += digits;
    }
    Some(length)
}

/// Opens a folder as the one that was looked at. A link in its place is not followed.
fn open_folder(path: &Path, id: (u64, u64)) -> io::Result<Found<File>> {
    let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let opened = rustix::fs::open(path, how, Mode::empty());
    opened_as(opened.map(File::from).map_err(io::Error::from), id, true)
}

/// Opens a file as the one that was looked at. **A link in its place is not followed, and a
/// pipe doesn't make us wait.**
fn open_file(path: &Path, id: (u64, u64)) -> io::Result<Found<File>> {
    let how = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed();
    let opened = File::options().read(true).custom_flags(how).open(path);
    opened_as(opened, id, false)
}

fn opened_as(opened: io::Result<File>, id: (u64, u64), folder: bool) -> io::Result<Found<File>> {
    Ok(match found(opened)? {
        Found::Here(file) => {
            let facts = file.metadata()?;
            let same = (facts.dev(), facts.ino()) == id && facts.is_dir() == folder;
            match same && (folder || facts.is_file()) {
                true => Found::Here(file),
                false => Found::Changed,
            }
        }
        other => other,
    })
}

/// A thing that is gone, or is something else by now, is no error, because a machine goes on
/// working.
fn found<T>(answer: io::Result<T>) -> io::Result<Found<T>> {
    let error = match answer {
        Ok(value) => return Ok(Found::Here(value)),
        Err(error) => error,
    };
    match Errno::from_io_error(&error) {
        Some(Errno::NOENT) => Ok(Found::Went),
        // A link, no folder any more, or a socket.
        Some(Errno::LOOP | Errno::NOTDIR | Errno::NXIO) => Ok(Found::Changed),
        _ => Err(error),
    }
}

/// The capabilities of a file, or another attribute in a test.
fn attribute_of(path: &Path, attribute: &str) -> io::Result<Found<Option<String>>> {
    let mut value = [0u8; 256];
    match rustix::fs::lgetxattr(path, attribute, &mut value) {
        Ok(length) => {
            let value = value[..length].iter().map(|b| format!("{b:02x}"));
            Ok(Found::Here(Some(value.collect())))
        }
        // It has none, or its filesystem has no such thing.
        Err(Errno::NODATA | Errno::NOTSUP) => Ok(Found::Here(None)),
        Err(error) => Ok(match found(Err::<(), _>(error.into()))? {
            Found::Went => Found::Went,
            _ => Found::Changed,
        }),
    }
}

impl Picture {
    /// `leave_out` are the folders of whoever takes it. What goes, or becomes something
    /// else, while this works is [noted](Picture::went). What can't be read is an error.
    pub fn take(root: &Path, leave_out: &[String]) -> io::Result<Picture> {
        Picture::take_with(root, leave_out, CAPABILITY, &mut |_, _| {})
    }

    /// The same with another attribute, and with something to do before each look.
    pub fn take_with(
        root: &Path,
        leave_out: &[String],
        attribute: &str,
        before: &mut dyn FnMut(Step, &str),
    ) -> io::Result<Picture> {
        // Both are needed: a picture without them isn't whole.
        let read = |path: &str| {
            let done = fs::read(at(root, path));
            done.map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))
        };
        let uptime = read("/proc/uptime")?;
        let uptime = uptime.split(|b| *b == b' ').next().unwrap_or_default();
        let digits: Vec<u8> = uptime.iter().copied().filter(|b| *b != b'.').collect();
        let taken = str::from_utf8(&digits).ok().and_then(|d| d.parse().ok());
        let mut picture = Picture {
            taken: taken.ok_or_else(|| io::Error::other("/proc/uptime: no number"))?,
            host: seen(read("/proc/sys/kernel/hostname")?.trim_ascii()),
            ..Picture::default()
        };
        picture.walk(root, leave_out, attribute, before)?;
        picture.accounts(root)?;
        let mounts = read("/proc/self/mountinfo")?;
        // The kernel has written spaces and backslashes so that they can be seen.
        let place = |line: &[u8]| {
            let place = line.split(|b| *b == b' ').nth(4)?;
            let parts = place.split(|b| *b == b'\\').map(seen);
            Some(parts.collect::<Vec<_>>().join("\\"))
        };
        picture.mounts = mounts.split(|b| *b == b'\n').filter_map(place).collect();
        picture.groups(root)?;
        Ok(picture)
    }

    /// Keeps what was found, or notes why there is nothing.
    fn still<T>(&mut self, found: io::Result<Found<T>>, name: &str) -> io::Result<Option<T>> {
        match found {
            Ok(Found::Here(value)) => return Ok(Some(value)),
            Ok(Found::Went) => drop(self.went.insert(name.to_owned())),
            Ok(Found::Changed) => drop(self.changed.insert(name.to_owned())),
            Err(error) => {
                let name = Names::new([self.host.as_str()]).say(name);
                return Err(io::Error::new(error.kind(), format!("{name}: {error}")));
            }
        }
        Ok(None)
    }

    fn walk(
        &mut self,
        root: &Path,
        leave_out: &[String],
        attribute: &str,
        before: &mut dyn FnMut(Step, &str),
    ) -> io::Result<()> {
        let top = fs::symlink_metadata(root)?;
        let mut folders = vec![(root.to_owned(), String::new(), (top.dev(), top.ino()))];
        while let Some((folder, above, id)) = folders.pop() {
            let shown = if above.is_empty() { "/" } else { &above };
            before(Step::Open, shown);
            let Some(open) = self.still(open_folder(&folder, id), shown)? else {
                continue;
            };
            // Through the open folder, so that nothing above it can be swapped meanwhile.
            let pinned = PathBuf::from(format!("/proc/self/fd/{}", open.as_raw_fd()));
            let listed = fs::read_dir(&pinned).and_then(|entries| {
                let names = entries.map(|entry| entry.map(|entry| entry.file_name()));
                names.collect::<io::Result<Vec<_>>>()
            });
            let Some(listed) = self.still(found(listed), shown)? else {
                continue;
            };
            for file in listed {
                let path = pinned.join(&file);
                let name = format!("{above}/{}", seen(file.as_bytes()));
                let skipped = NO_DISK.iter().any(|skip| *skip == name);
                if skipped || leave_out.contains(&name) {
                    continue;
                }
                before(Step::Look, &name);
                let looked = found(fs::symlink_metadata(&path));
                let Some(facts) = self.still(looked, &name)? else {
                    continue;
                };
                let id = (facts.dev(), facts.ino());
                let mut thing = Thing {
                    kind: kind(&facts.file_type()),
                    user: facts.uid(),
                    group: facts.gid(),
                    mode: facts.mode() & 0o7777,
                    stamp: format!(
                        "{} {} {} {}.{} {}.{}",
                        facts.dev(),
                        facts.ino(),
                        facts.size(),
                        facts.mtime(),
                        facts.mtime_nsec(),
                        facts.ctime(),
                        facts.ctime_nsec()
                    ),
                    digest: None,
                    link: None,
                    caps: None,
                };
                if facts.is_dir() {
                    folders.push((folder.join(&file), name.clone(), id));
                } else if facts.is_symlink() {
                    before(Step::Open, &name);
                    let to = match fs::read_link(&path) {
                        // It is no link any more.
                        Err(e) if e.kind() == ErrorKind::InvalidInput => Ok(Found::Changed),
                        to => found(to),
                    };
                    let Some(to) = self.still(to, &name)? else {
                        continue;
                    };
                    thing.link = Some(seen(to.as_os_str().as_bytes()));
                } else if facts.is_file() {
                    before(Step::Open, &name);
                    if READ.iter().any(|folder| inside(&name, folder)) {
                        let digest = open_file(&path, id).and_then(|file| match file {
                            Found::Here(file) => digest(file).map(Found::Here),
                            Found::Went => Ok(Found::Went),
                            Found::Changed => Ok(Found::Changed),
                        });
                        let Some(digest) = self.still(digest, &name)? else {
                            continue;
                        };
                        thing.digest = Some(digest);
                    }
                    let caps = attribute_of(&path, attribute);
                    let Some(caps) = self.still(caps, &name)? else {
                        continue;
                    };
                    thing.caps = caps;
                }
                self.things.insert(name, thing);
            }
            // A folder that was removed lists nothing, and that is no empty folder.
            if open.metadata()?.nlink() == 0 {
                self.went.insert(shown.to_owned());
            }
        }
        Ok(())
    }

    fn accounts(&mut self, root: &Path) -> io::Result<()> {
        for file in ACCOUNT_FILES {
            let Some(text) = there(fs::read(at(root, file)), file)? else {
                continue;
            };
            let lines = text.split(|byte| *byte == b'\n').map(|line| {
                let mut fields = line.split(|byte| *byte == b':');
                let name = seen(fields.next().unwrap_or_default());
                let number = fields.nth(1).filter(|_| !file.ends_with("shadow"));
                let number = number.and_then(|n| str::from_utf8(n).ok()?.parse().ok());
                let digest = digest(line)?;
                Ok(Line {
                    name,
                    number,
                    digest,
                })
            });
            let lines = lines.collect::<io::Result<_>>()?;
            self.accounts.insert(file.to_owned(), lines);
        }
        Ok(())
    }

    fn groups(&mut self, root: &Path) -> io::Result<()> {
        let top = at(root, "/sys/fs/cgroup");
        let mut folders = vec![top.clone()];
        while let Some(folder) = folders.pop() {
            let shown = "/sys/fs/cgroup";
            for entry in there(fs::read_dir(&folder), shown)?.into_iter().flatten() {
                let Some(entry) = there(entry, shown)? else {
                    continue;
                };
                if !there(entry.file_type(), shown)?.is_some_and(|kind| kind.is_dir()) {
                    continue;
                }
                let path = entry.path();
                let below = path.strip_prefix(&top).map_err(io::Error::other)?;
                let name = seen(below.as_os_str().as_bytes());
                if name.contains("zcage") {
                    self.groups.insert(format!("/{name}"));
                }
                folders.push(path);
            }
        }
        Ok(())
    }

    /// One line for each part, which [`Picture::read`] understands.
    pub fn text(&self) -> String {
        let mut text = String::new();
        let or = |value: &Option<String>| value.clone().unwrap_or_default();
        let _ = writeln!(text, "host\t{}\ntaken\t{}", self.host, self.taken);
        for (path, t) in &self.things {
            let (digest, link, caps) = (or(&t.digest), or(&t.link), or(&t.caps));
            let _ = writeln!(
                text,
                "{}\t{}\t{}\t{:o}\t{}\t{digest}\t{link}\t{caps}\t{path}",
                t.kind, t.user, t.group, t.mode, t.stamp
            );
        }
        for (file, lines) in &self.accounts {
            // Also if it has no line.
            let _ = writeln!(text, "file\t{file}");
            for line in lines {
                let number = or(&line.number.map(|n| n.to_string()));
                let _ = writeln!(text, "line\t{}\t{number}\t{}", line.digest, line.name);
            }
        }
        let sets = [
            ("mount", &self.mounts),
            ("group", &self.groups),
            ("went", &self.went),
            ("changed", &self.changed),
        ];
        for (word, all) in sets {
            for path in all {
                let _ = writeln!(text, "{word}\t{path}");
            }
        }
        // A picture that was cut off is none.
        text + "end\n"
    }

    pub fn read(text: &str) -> Result<Picture, String> {
        let mut picture = Picture::default();
        let mut file = None;
        // The end is a line of its own: a path can end in the same letters.
        let text = text
            .strip_suffix("\nend\n")
            .ok_or("the picture has no end")?;
        let mut taken = None;
        for (number, line) in text.split('\n').enumerate() {
            // Never the line itself: it has a name and a digest.
            let odd = || format!("line {} is not understood", number + 1);
            let fields: Vec<&str> = line.split('\t').collect();
            let some = |text: &str| (!text.is_empty()).then(|| text.to_owned());
            match fields[..] {
                ["host", name] => picture.host = name.to_owned(),
                ["taken", when] => taken = Some(when.parse().map_err(|_| odd())?),
                ["went", path] => drop(picture.went.insert(path.to_owned())),
                ["changed", path] => drop(picture.changed.insert(path.to_owned())),
                ["file", path] => {
                    picture.accounts.insert(path.to_owned(), Vec::new());
                    file = Some(path);
                }
                ["line", digest, number, name] => {
                    let lines = file.and_then(|file| picture.accounts.get_mut(file));
                    let number = some(number).map(|n| n.parse()).transpose();
                    lines.ok_or_else(odd)?.push(Line {
                        name: name.to_owned(),
                        number: number.map_err(|_| odd())?,
                        digest: digest.to_owned(),
                    });
                }
                ["mount", path] => drop(picture.mounts.insert(path.to_owned())),
                ["group", path] => drop(picture.groups.insert(path.to_owned())),
                [kind, user, group, mode, stamp, digest, link, caps, path] => {
                    let thing = Thing {
                        kind: kind.chars().next().ok_or_else(odd)?,
                        user: user.parse().map_err(|_| odd())?,
                        group: group.parse().map_err(|_| odd())?,
                        mode: u32::from_str_radix(mode, 8).map_err(|_| odd())?,
                        stamp: stamp.to_owned(),
                        digest: some(digest),
                        link: some(link),
                        caps: some(caps),
                    };
                    picture.things.insert(path.to_owned(), thing);
                }
                _ => return Err(odd()),
            }
        }
        picture.taken = taken.ok_or("the picture doesn't say when it was taken")?;
        if picture.things.is_empty() {
            return Err("the picture has nothing in it".to_owned());
        }
        Ok(picture)
    }

    fn number(&self, file: &str, name: &str) -> Option<u32> {
        if name == "root" {
            return Some(0);
        }
        let lines = self.accounts.get(file)?;
        lines.iter().find(|line| line.name == name)?.number
    }
}

/// A new file for a picture. Its folder is made if it is missing. It has to belong to
/// whoever takes the picture, and nobody else may enter it.
pub fn private(path: &Path) -> io::Result<File> {
    let folder = path.parent().filter(|_| path.is_absolute());
    let folder = folder.ok_or(io::Error::other("not an absolute path"))?;
    match DirBuilder::new().mode(0o700).create(folder) {
        // Then it is looked at like one that was made before.
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let facts = fs::symlink_metadata(folder)?;
    let own = fs::metadata("/proc/self")?.uid();
    if !facts.is_dir() || facts.uid() != own || facts.mode() & 0o077 != 0 {
        return Err(io::Error::other("others can enter its folder"));
    }
    let mut new = File::options();
    new.write(true).create_new(true).mode(0o600).open(path)
}

/// For the few places with names of our own: whether there is one. `path` is printed.
fn there<T>(answer: io::Result<T>, path: &str) -> io::Result<Option<T>> {
    match answer {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        // A control group that was just removed.
        Err(e) if Errno::from_io_error(&e) == Some(Errno::NODEV) => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("{path}: {e}"))),
        Ok(value) => Ok(Some(value)),
    }
}

fn kind(kind: &fs::FileType) -> char {
    match kind {
        _ if kind.is_dir() => 'd',
        _ if kind.is_symlink() => 'l',
        _ if kind.is_socket() => 's',
        _ if kind.is_fifo() => 'p',
        _ if kind.is_char_device() => 'c',
        _ if kind.is_block_device() => 'b',
        _ => '-',
    }
}

/// How one path differs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Removed,
    /// Its owner, its mode, or what it is.
    Facts,
    Content,
}

/// Every path that differs, apart from what is at or below one that
/// [went or changed during a picture](unsure). A comparison [doesn't leave that out](judged).
pub fn changes(before: &Picture, after: &Picture) -> BTreeMap<String, Change> {
    let unsure = unsure(before, after);
    let mut changes = differences(before, after);
    changes.retain(|path, _| !unsure.keys().any(|u| inside(path, u)));
    changes
}

/// The same with nothing left out.
fn differences(before: &Picture, after: &Picture) -> BTreeMap<String, Change> {
    let mut changes = BTreeMap::new();
    for (path, old) in &before.things {
        let change = match after.things.get(path) {
            None => Change::Removed,
            Some(new) => {
                let other = match (&old.digest, &new.digest) {
                    // The content was read both times, so size and times have no say.
                    (Some(old), Some(new)) => old != new,
                    _ => old.stamp != new.stamp,
                };
                match new.kind {
                    _ if facts(old) != facts(new) => Change::Facts,
                    '-' if other => Change::Content,
                    _ => continue,
                }
            }
        };
        changes.insert(path.clone(), change);
    }
    let new = after.things.keys();
    let new = new.filter(|path| !before.things.contains_key(*path));
    changes.extend(new.map(|path| (path.clone(), Change::Added)));
    changes
}

fn facts(t: &Thing) -> (char, u32, u32, u32, &Option<String>, &Option<String>) {
    (t.kind, t.user, t.group, t.mode, &t.link, &t.caps)
}

/// The paths that one of the pictures couldn't look at to the end, and why.
fn unsure<'a>(before: &'a Picture, after: &'a Picture) -> BTreeMap<&'a str, &'static str> {
    unsure_in(before).chain(unsure_in(after)).collect()
}

/// The same of one picture.
fn unsure_in(picture: &Picture) -> impl Iterator<Item = (&str, &'static str)> {
    let changed = picture.changed.iter();
    let changed = changed.map(|p| (p.as_str(), "changed during"));
    let went = picture.went.iter().map(|p| (p.as_str(), "went during"));
    changed.chain(went)
}

fn in_order(before: &Picture, after: &Picture) -> Result<(), String> {
    match before.taken < after.taken {
        true => Ok(()),
        false => Err("the second picture isn't later than the first".to_owned()),
    }
}

/// How many there are, and at most the first [`LINES`] of them.
pub fn first(lines: &[String]) -> String {
    let mut text = match lines.len() {
        all if all > LINES => format!("the first {LINES} of {all} lines:\n"),
        all => format!("{all} lines:\n"),
    };
    for line in lines.iter().take(LINES) {
        let _ = writeln!(text, "{line}");
    }
    text
}

/// How many of each kind, and of each owner.
#[derive(Default)]
struct Numbers {
    kinds: BTreeMap<&'static str, usize>,
    owners: BTreeMap<String, usize>,
}

/// What of the differences is said: a line for each, or only numbers for a held back name.
#[derive(Default)]
struct Said {
    lines: Vec<String>,
    held: BTreeMap<&'static str, Numbers>,
    top: BTreeMap<String, usize>,
}

impl Said {
    fn path(&mut self, path: &str, kind: &'static str, of: Option<&Thing>, line: String) {
        let first = path
            .match_indices('/')
            .nth(1)
            .map_or("/", |(i, _)| &path[..i]);
        *self.top.entry(first.to_owned()).or_default() += 1;
        let Some(folder) = held(path) else {
            return self.lines.push(line);
        };
        let numbers = self.held.entry(folder).or_default();
        *numbers.kinds.entry(kind).or_default() += 1;
        if let Some(thing) = of {
            let owner = format!("{}:{}", thing.user, thing.group);
            *numbers.owners.entry(owner).or_default() += 1;
        }
    }
}

fn counted<K: std::fmt::Display>(numbers: &BTreeMap<K, usize>) -> String {
    let all: Vec<String> = numbers.iter().map(|(k, n)| format!("{k} {n}")).collect();
    all.join(", ")
}

/// What differs, as it may be printed, whoever did it. **It has no content, no digest and
/// no link's target.**
pub fn report(before: &Picture, after: &Picture) -> Result<String, String> {
    in_order(before, after)?;
    let names = Names::new([before.host.as_str(), after.host.as_str()]);
    let mut said = Said::default();
    for (file, what, name) in account_lines(before, after) {
        let name = names.mask(&name);
        said.lines
            .push(format!("{file}: a line of \"{name}\" {what}"));
    }
    for path in before.mounts.symmetric_difference(&after.mounts) {
        let what = match after.mounts.contains(path) {
            true => "Mount added",
            false => "Mount removed",
        };
        said.path(path, what, None, format!("{}: {what}", names.mask(path)));
    }
    for path in before.groups.symmetric_difference(&after.groups) {
        let what = match after.groups.contains(path) {
            true => "added",
            false => "removed",
        };
        said.lines
            .push(format!("{}: a control group {what}", names.mask(path)));
    }
    let others = said.lines.len()
        + said
            .held
            .values()
            .flat_map(|n| n.kinds.values())
            .sum::<usize>();
    let changes = changes(before, after);
    for (path, change) in &changes {
        let (old, new) = (before.things.get(path), after.things.get(path));
        let short = |t: &Thing| format!("{}{:o} {}:{}", t.kind, t.mode, t.user, t.group);
        let mut line = format!("{}: {change:?}", names.mask(path));
        if let (Change::Facts, Some(old), Some(new)) = (change, old, new) {
            let _ = write!(line, ", {} -> {}", short(old), short(new));
            line += if old.link == new.link {
                ""
            } else {
                ", leads elsewhere"
            };
            line += if old.caps == new.caps {
                ""
            } else {
                ", other capabilities"
            };
        } else if let Some(thing) = new.or(old) {
            let _ = write!(line, ", {}", short(thing));
            line += if thing.caps.is_some() {
                ", with capabilities"
            } else {
                ""
            };
        }
        let kind = match change {
            Change::Added => "Added",
            Change::Removed => "Removed",
            Change::Facts => "Facts",
            Change::Content => "Content",
        };
        said.path(path, kind, new.or(old), line);
    }
    let differences = others + changes.len();
    let top = counted(&said.top);
    let unsure = unsure(before, after);
    for (path, why) in &unsure {
        let what = match *why {
            "went during" => "Went during a picture",
            _ => "Changed during a picture",
        };
        said.path(path, what, None, format!("{}: {what}", names.mask(path)));
    }
    let mut text = format!(
        "compared: {} places before, {} after\ndifferences: {differences}\n\
         went or changed during a picture, and not compared: {}\n",
        before.things.len(),
        after.things.len(),
        unsure.len()
    );
    let _ = writeln!(text, "differences by top folder: {top}");
    for (folder, numbers) in &said.held {
        let _ = write!(
            text,
            "below {folder}, names held back: {}",
            counted(&numbers.kinds)
        );
        // A mount has no owner.
        if !numbers.owners.is_empty() {
            let _ = write!(text, "; owners {}", counted(&numbers.owners));
        }
        text += "\n";
    }
    Ok(text + &first(&said.lines))
}

/// The lines of the account files that differ: the file, how, and the name.
fn account_lines(before: &Picture, after: &Picture) -> Vec<(&'static str, &'static str, String)> {
    let mut all = Vec::new();
    for file in ACCOUNT_FILES {
        let of = |picture: &Picture| {
            let mut lines: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for line in picture.accounts.get(file).into_iter().flatten() {
                let of_name = lines.entry(line.name.clone()).or_default();
                of_name.push(line.digest.clone());
            }
            lines
        };
        let (old, new) = (of(before), of(after));
        for name in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
            let what = match (old.get(name), new.get(name)) {
                (None, _) => "added",
                (_, None) => "removed",
                (old, new) if old != new => "changed",
                _ => continue,
            };
            all.push((file, what, name.clone()));
        }
    }
    all
}

/// Whether it gives away rights: it runs as another user or group, has capabilities, or
/// others than its owner can write to it. The mode of a link means nothing.
fn gives_rights(thing: &Thing) -> bool {
    thing.caps.is_some() || thing.kind != 'l' && thing.mode & 0o6022 != 0
}

/// The place that changes by itself and excuses this, if one does. None excuses another
/// owner, mode, target or capability, nor a new file that [gives away
/// rights](gives_rights), nor other content in one that does.
fn listed(
    places: &[Place],
    path: &str,
    change: &Change,
    old: Option<&Thing>,
    now: Option<&Thing>,
) -> Option<&'static str> {
    let allowed = match change {
        Change::Removed => true,
        Change::Content => ![old, now].into_iter().flatten().any(gives_rights),
        Change::Added => now.is_some_and(|thing| !gives_rights(thing)),
        Change::Facts => false,
    };
    let at = |&(place, kinds): &Place| covers(place, path).filter(|_| kinds.contains(change));
    places.iter().find_map(at).filter(|_| allowed)
}

/// The name of the [place](Place) if the path is in it.
fn covers(place: &'static str, path: &str) -> Option<&'static str> {
    let (name, there) = match place.strip_suffix("/.") {
        Some(alone) => (alone, path == alone),
        None => (place, inside(path, place)),
    };
    there.then_some(name)
}

/// The paths that went or changed while one of these pictures was taken and may not have,
/// with which of the two. What is below such a path wasn't seen, so it can hide anything.
/// It may only where a place that changes by itself lets things be removed, and never if
/// the path has our name or is above something of ours.
pub fn not_whole<'a>(
    pictures: &[&'a Picture],
    by_itself: &[Place],
) -> Vec<(&'a str, &'static str)> {
    let ours = |path: &str| {
        let listed = ENTRIES.iter().any(|line| inside(line.0, path));
        let mut there = pictures.iter().flat_map(|picture| picture.things.keys());
        path.contains("zcage") || listed || there.any(|t| t.contains("zcage") && inside(t, path))
    };
    let may = |path: &str| {
        let goes = |&(place, kinds): &Place| {
            kinds.contains(&Change::Removed) && covers(place, path).is_some()
        };
        by_itself.iter().any(goes) && !ours(path)
    };
    let mut found = BTreeMap::new();
    for picture in pictures {
        found.extend(unsure_in(picture));
    }
    found.retain(|path, _| !may(path));
    found.into_iter().collect()
}

/// Where the system's own tools wrote what [`left_by_tools`] passes over.
fn tools_place(path: &str) -> &'static str {
    match path.starts_with("/var/log/") {
        true => "/var/log (the log service)",
        false => "/etc (the tools for accounts)",
    }
}

/// How many changes each place passed over, so that a reader sees if one excuses more than
/// it should.
fn said_of(passed: &BTreeMap<&str, [usize; 3]>) -> Vec<String> {
    let line = |(place, numbers): (&&str, &[usize; 3])| {
        let kinds = ["added", "removed", "content"];
        let counted: Vec<String> = numbers
            .iter()
            .zip(kinds)
            .filter(|(number, _)| **number > 0)
            .map(|(number, kind)| format!("{number} {kind}"))
            .collect();
        format!("passed over in {place}: {}", counted.join(", "))
    };
    passed.iter().map(line).collect()
}

/// What the system's tools for accounts, and its log service, may leave. The page of the
/// installation names the same.
pub fn left_by_tools(path: &str, change: &Change) -> bool {
    let copy = path.strip_suffix('-');
    if copy.is_some_and(|of| ACCOUNT_FILES.contains(&of)) || path == "/etc/.pwd.lock" {
        return matches!(change, Change::Added | Change::Content);
    }
    let Some(log) = path.strip_prefix("/var/log/") else {
        return false;
    };
    match change {
        Change::Content => ["auth.log", "syslog"].contains(&log) || log.starts_with("journal/"),
        // A full one is put aside and a new one begun.
        Change::Added => log.starts_with("journal/"),
        _ => false,
    }
}

/// What a comparison of an installation's two pictures says.
pub struct Judged {
    /// Each thing that isn't as it should be.
    pub odd: Vec<String>,
    /// For each place that changes by itself, and for what the system's tools leave, how
    /// many changes were passed over there.
    pub passed: Vec<String>,
    /// How many paths went or changed while one of the two pictures was taken, in places
    /// where that is no finding too.
    pub unsure: usize,
}

/// The findings of [`judged`].
pub fn odd(
    before: &Picture,
    after: &Picture,
    stage: Stage,
    by_itself: &[Place],
    list: (&List, Cpu),
) -> Result<Vec<String>, String> {
    judged(before, after, stage, by_itself, list).map(|judged| judged.odd)
}

/// What should be there and isn't, and what is there and shouldn't be. Each finding is
/// written [as it may be printed](Names).
///
/// `by_itself` are places that such a machine changes without us, and [`BY_ITSELF`] outside
/// a test. **It never excuses a path with our name.**
pub fn judged(
    before: &Picture,
    after: &Picture,
    stage: Stage,
    by_itself: &[Place],
    (list, cpu): (&List, Cpu),
) -> Result<Judged, String> {
    in_order(before, after)?;
    let names = Names::new([before.host.as_str(), after.host.as_str()]);
    let mut odd = Vec::new();
    let mut expected = BTreeMap::new();
    let installs = stage != Stage::Same;
    for (path, what) in all(ENTRIES, list, cpu)?.into_iter().filter(|_| installs) {
        if before.things.contains_key(&path) {
            return Err(format!("{path} was there before"));
        }
        let kept = ENTRIES.iter().any(|l| l.0 == path && l.4 == Kept::Yes);
        if stage == Stage::Installed || stage == Stage::Kept && kept {
            expected.insert(path, what);
        }
    }
    for (path, what) in &expected {
        match after.things.get(path) {
            None => odd.push(format!("{}: missing", names.say(path))),
            Some(thing) => {
                if let Err(why) = fits(after, path, *what, thing) {
                    odd.push(format!("{}: {why}", names.say(path)));
                }
            }
        }
    }
    let data = |path: &str, thing: &Thing| {
        let mut above = ENTRIES.iter().filter(|line| line.1 == Kind::Data);
        above.any(|line| {
            let user = line.2.split(':').next().unwrap_or_default();
            expected.contains_key(line.0)
                && inside(path, line.0)
                && after.number("/etc/passwd", user) == Some(thing.user)
                && thing.caps.is_none()
                && (thing.kind == 'l' || thing.mode & 0o077 == 0)
        })
    };
    // Each of our services that runs has a stream into the journal. As many new ones as
    // there are such services, and no more.
    let running = |group: &&String| inside(group, "/zcage.slice") && group.ends_with(".service");
    let mut streams = match stage {
        Stage::Installed => after.groups.iter().filter(running).count(),
        _ => 0,
    };
    let mut passed: BTreeMap<&str, [usize; 3]> = BTreeMap::new();
    // Nothing is left out: what was seen is judged, also below a path that went or changed.
    for (path, change) in differences(before, after) {
        let (old, now) = (before.things.get(&path), after.things.get(&path));
        let added = now.filter(|_| change == Change::Added);
        // The place that passes it over, if it is one that changes without us.
        let mut over = None;
        let excused = match added {
            _ if expected.contains_key(&path) => true,
            // Its lines are looked at below.
            _ if ACCOUNT_FILES.contains(&&*path) => change == Change::Content,
            Some(thing) if data(&path, thing) => true,
            Some(thing) if path == WANTS && stage == Stage::Installed => {
                (thing.kind, thing.user, thing.group, thing.mode) == ('d', 0, 0, 0o755)
            }
            // systemd's own note about a unit that runs: a link of root's, for a unit
            // that the installation put there.
            Some(thing) if path.starts_with("/run/systemd/units/invocation:zcage") => {
                let unit = path.trim_start_matches("/run/systemd/units/invocation:");
                stage == Stage::Installed
                    && (thing.kind, thing.user, thing.group) == ('l', 0, 0)
                    && thing.caps.is_none()
                    && expected.contains_key(&format!("/etc/systemd/system/{unit}"))
            }
            Some(thing) if path == PROPAGATE && stage == Stage::Installed => {
                (thing.kind, thing.user, thing.group) == ('d', 0, 0) && !gives_rights(thing)
            }
            Some(thing) if streams > 0 && stream(&path, thing) => {
                streams -= 1;
                over = Some(STREAMS);
                true
            }
            _ if path.contains("zcage") => false,
            // A copy of passwords is for root alone, and none is for others to change.
            Some(thing) if left_by_tools(&path, &change) => {
                let secret = path.contains("shadow") && thing.mode & 0o007 != 0;
                // They make files and folders, and no links.
                let theirs = matches!(thing.kind, '-' | 'd') && thing.user == 0;
                let right = theirs && !gives_rights(thing) && !secret;
                over = right.then_some(tools_place(&path));
                right
            }
            _ => {
                let mut both = [old, now].into_iter().flatten();
                over = match left_by_tools(&path, &change) {
                    true => (!both.any(gives_rights)).then_some(tools_place(&path)),
                    false => listed(by_itself, &path, &change, old, now),
                };
                over.is_some()
            }
        };
        let kind = match change {
            Change::Added => Some(0),
            Change::Removed => Some(1),
            Change::Content => Some(2),
            Change::Facts => None,
        };
        if let (Some(place), Some(kind)) = (over, kind) {
            passed.entry(place).or_default()[kind] += 1;
        }
        if !excused {
            odd.push(format!("{}: {change:?}", names.say(&path)));
        }
    }
    // While installed the audit service and its sockets run, so these have to be there.
    if stage == Stage::Installed {
        if !after.things.contains_key(PROPAGATE) {
            odd.push(format!("{PROPAGATE}: missing"));
        }
        for group in SOCKET_GROUPS {
            if !after.groups.contains(group) {
                odd.push(format!("{group}: no control group"));
            }
        }
    }
    for (path, why) in not_whole(&[before, after], by_itself) {
        odd.push(format!("{}: {why} a picture", names.say(path)));
    }
    accounts(before, after, stage, &names, &mut odd);
    for path in after.mounts.symmetric_difference(&before.mounts) {
        odd.push(format!("{}: a mount that is new or gone", names.say(path)));
    }
    for path in &after.groups {
        let there_before = stage == Stage::Same && before.groups.contains(path);
        let ours = inside(path, "/zcage.slice") || SOCKET_GROUPS.contains(&path.as_str());
        if !there_before && (stage != Stage::Installed || !ours) {
            odd.push(format!("{}: a control group", names.mask(path)));
        }
    }
    if stage != Stage::Same && !before.groups.is_empty() {
        return Err("a control group of ours was there before".to_owned());
    }
    // First, so that no limit of lines cuts it off. It takes no other finding's place.
    if differences(before, after).contains_key(PACKAGES) {
        odd.insert(0, UPDATED.to_owned());
    }
    let passed = said_of(&passed);
    let unsure = unsure(before, after).len();
    Ok(Judged {
        odd,
        passed,
        unsure,
    })
}

/// Whether this is a stream into the journal as journald keeps one: two numbers, and for
/// root alone.
fn stream(path: &str, thing: &Thing) -> bool {
    let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let name = path.strip_prefix(STREAMS).and_then(|p| p.strip_prefix('/'));
    let numbered = name
        .and_then(|name| name.split_once(':'))
        .is_some_and(|(device, file)| number(device) && number(file));
    let for_root = (thing.kind, thing.user, thing.group, thing.mode) == ('-', 0, 0, 0o600);
    numbered && for_root && thing.caps.is_none()
}

/// Each line that was there still is, in its order, and the new ones are ours.
fn accounts(
    before: &Picture,
    after: &Picture,
    stage: Stage,
    names_said: &Names,
    odd: &mut Vec<String>,
) {
    let [auditor, tasks] = ACCOUNTS else {
        return odd.push("other accounts than this comparison knows".to_owned());
    };
    for file in ACCOUNT_FILES {
        let of = |picture: &Picture| picture.accounts.get(file).cloned().unwrap_or_default();
        let (old, new) = (of(before), of(after));
        let mut rest = old.iter().peekable();
        let mut added = Vec::new();
        for line in &new {
            match rest.next_if_eq(&line) {
                Some(_) => {}
                None => added.push(line),
            }
        }
        for line in rest {
            let name = names_said.mask(&line.name);
            odd.push(format!("{file}: the line of {name:?} is changed or gone"));
        }
        let ranges = file.starts_with("/etc/sub");
        let mut names = match (stage, ranges) {
            (Stage::Installed, true) => vec![*tasks],
            (Stage::Installed, false) => vec![*auditor, *tasks],
            (Stage::Kept, false) => vec![*auditor],
            _ => Vec::new(),
        };
        if file.contains("group") || file.contains("gshadow") {
            let has = matches!(stage, Stage::Installed | Stage::Kept);
            names.extend(has.then_some(MEMBERS));
        }
        for line in added {
            let known = names.iter().position(|name| *name == line.name);
            let right = !ranges || line.number == Some(IDS);
            match known.filter(|_| right) {
                Some(place) => drop(names.remove(place)),
                None => {
                    let name = names_said.mask(&line.name);
                    odd.push(format!("{file}: a line of {name:?} that isn't ours"));
                }
            }
        }
        for name in names {
            odd.push(format!("{file}: no line of {name}"));
        }
    }
}

fn fits(after: &Picture, path: &str, what: What, thing: &Thing) -> Result<(), String> {
    let (kind, owner, mode, link, digest) = match what {
        What::FolderOfOthers => ('d', "root:root", 0o755, None, None),
        What::FileOfOthers(digest, _) => ('-', "root:root", 0, None, Some(digest)),
        What::Ours(kind) => {
            let line = ENTRIES.iter().find(|line| line.0 == path);
            let line = line.ok_or("not on the list")?;
            let (letter, link) = match kind {
                Kind::Folder | Kind::Data => ('d', None),
                Kind::Link(to) => ('l', Some(to)),
                Kind::Socket => ('s', None),
                Kind::Program | Kind::Text | Kind::Unit { .. } => ('-', None),
            };
            (letter, line.2, line.3, link, None)
        }
    };
    let (user, group) = owner.split_once(':').unwrap_or_default();
    let user = after
        .number("/etc/passwd", user)
        .ok_or("its owner is missing")?;
    let group = after
        .number("/etc/group", group)
        .ok_or("its group is missing")?;
    if thing.kind != kind || thing.link.as_deref() != link {
        return Err("it is something else".to_owned());
    }
    if thing.caps.is_some() {
        return Err("it has capabilities".to_owned());
    }
    if (thing.user, thing.group) != (user, group) {
        return Err(format!("it belongs to {}:{}", thing.user, thing.group));
    }
    let right = match (kind, digest) {
        ('l', _) => true,
        // Which of them can be started is on the installer's own list.
        (_, Some(_)) => [0o644, 0o755].contains(&thing.mode),
        _ => thing.mode == mode,
    };
    if !right {
        return Err(format!("its mode is {:o}", thing.mode));
    }
    if digest.is_some_and(|digest| thing.digest.as_deref() != Some(digest)) {
        return Err("it has another content".to_owned());
    }
    Ok(())
}

/// Whether none of this many units runs, by their states as `systemctl show` prints them,
/// on lines of their own or on one. Fewer or more states than units say nothing.
pub fn units_at_rest(states: &str, units: usize) -> bool {
    let resting = |state: &&str| matches!(*state, "inactive" | "failed");
    let states: Vec<&str> = states.split_whitespace().collect();
    states.len() == units && states.iter().all(resting)
}

/// How often [`between_runs`] waits before it gives up.
const WAITS: usize = 30;
/// How many pictures that aren't whole it takes before it gives up.
const TORN: usize = 4;

/// What `zcage-picture take` says of the picture it took: how large it is, how long that
/// took and at how many places it isn't [whole](not_whole). Only the numbers.
pub fn taken_line(name: &str, things: usize, seconds: f64, torn: usize) -> String {
    format!("picture {name}: {things} things, walk {seconds:.1} s, not whole at {torn}\n")
}

/// Whether that line says that the picture is whole. A line that says nothing of it doesn't.
pub fn says_whole(line: &str) -> bool {
    line.trim_end().ends_with(", not whole at 0")
}

/// What `take` gives while the units that tidy up are at rest and none of them ran
/// meanwhile. A running unit has folders, links and a stream in the journal, which would
/// be in the picture, so the picture is taken again rather than any of those excused.
///
/// `at_rest` gives nothing while such a unit runs, and else when each was last started.
/// `take` says too whether its picture is [whole](not_whole), and one that isn't is taken
/// again.
pub fn between_runs<T>(
    mut at_rest: impl FnMut() -> Result<Option<String>, String>,
    mut take: impl FnMut() -> Result<(T, bool), String>,
    mut wait: impl FnMut(),
) -> Result<T, String> {
    let mut torn = 0;
    for _ in 0..WAITS {
        if let Some(before) = at_rest()? {
            let (taken, whole) = take()?;
            if at_rest()? == Some(before) {
                if whole {
                    return Ok(taken);
                }
                torn += 1;
                if torn == TORN {
                    return Err(format!(
                        "something went or changed during each of {TORN} pictures"
                    ));
                }
            }
        }
        wait();
    }
    Err("a unit that tidies up ran at every try".to_owned())
}

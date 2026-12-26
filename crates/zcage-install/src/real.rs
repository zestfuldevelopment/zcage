//! The machine itself: the system's own tools for accounts, and systemd (SEC-GOV-005,
//! SEC-ISO-005).
//!
//! **Only absolute paths, a fixed environment and no shell.** A tool that ends with an
//! error is an error here, and what it wrote is in the message.
//!
//! Nothing here was run as root yet. The tests use the real tools on made-up files, made-up
//! programs in their places, and a user's own systemd.
//!
//! **It can't ask for a new store.** The words of the collector's program and of the helper
//! for that aren't built, so [`ask`](System::ask) and [`recover`](System::recover) say so.

use crate::entries::{ACCOUNTS, IDS};
use crate::record::Kind;
use crate::steps::INIT;
use crate::system::{Asked, System, Unsettled};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_helper::evaluated::SYSTEMS;
use zcage_helper::facts;
use zcage_helper::places::Places;
use zcage_helper::preflight::{Facts, judge};

/// Everything that an installation or an uninstall starts, apart from our own collector.
const TOOLS: [&str; 7] = [
    GETENT, GROUPADD, GROUPDEL, SYSTEMCTL, USERADD, USERDEL, USERMOD,
];
const GETENT: &str = "/usr/bin/getent";
const GROUPADD: &str = "/usr/sbin/groupadd";
const GROUPDEL: &str = "/usr/sbin/groupdel";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const USERADD: &str = "/usr/sbin/useradd";
const USERDEL: &str = "/usr/sbin/userdel";
const USERMOD: &str = "/usr/sbin/usermod";
const COLLECTOR: &str = "/opt/zcage/zcage-audit-collector";
const NO_NEW_STORE: &str = "a new store can't be begun with this version";

const SLICE: &str = "zcage.slice";
/// The helper's slots, one for each launch.
const SLOTS: &str = "/run/zcage/ids";
/// It starts a socket for each member, and a stop of it stops them.
const HELPER: &str = "zcage-sockets.service";
/// They are named too, because systemd waits only for what it was told to stop.
const SOCKETS: &str = "zcage-helper@*.socket";
/// Each launch, and each question to the helper.
const INSTANCES: &str = "zcage-helper@*.service";
/// How long a question to the helper may take, and the end of a process.
const SOON: Duration = Duration::from_secs(5);

/// [`Real::new`] is the machine. A test takes other values, and none of them comes from
/// outside of the program.
pub struct Real {
    /// `/`.
    pub root: PathBuf,
    /// `/`. Where the system's tools are, so that each is started by its full name.
    pub tools: PathBuf,
    /// Whose systemd: `--system`.
    pub manager: &'static str,
    /// Where that one has our slice.
    pub groups: PathBuf,
    /// What the tools find in their environment, besides the language.
    pub environment: Vec<(String, String)>,
    /// How long the collector may count.
    pub patience: Duration,
}

fn other(why: String) -> io::Error {
    io::Error::other(why)
}

impl Default for Real {
    fn default() -> Real {
        Real::new()
    }
}

impl Real {
    pub fn new() -> Real {
        Real {
            root: PathBuf::from("/"),
            tools: PathBuf::from("/"),
            manager: "--system",
            groups: PathBuf::from(zcage_helper::group::ROOT),
            environment: Vec::new(),
            patience: Duration::from_secs(60),
        }
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn tool(&self, program: &str) -> PathBuf {
        self.tools.join(program.trim_start_matches('/'))
    }

    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("LC_ALL", "C")
            .envs(self.environment.iter().cloned())
            .current_dir("/")
            .stdin(Stdio::null());
        command
    }

    /// Runs it to its end, whatever that is.
    fn ends<A: AsRef<OsStr>>(&self, program: &str, arguments: &[A]) -> io::Result<Output> {
        let output = self.command(&self.tool(program)).args(arguments).output();
        output.map_err(|e| other(format!("{program}: {e}")))
    }

    fn run<A: AsRef<OsStr>>(&self, program: &str, arguments: &[A]) -> io::Result<String> {
        said(program, self.ends(program, arguments)?)
    }

    /// One of the tools for accounts.
    fn account(&self, program: &str, arguments: &[&str]) -> io::Result<()> {
        let mut all = Vec::new();
        if self.root != Path::new("/") {
            all.extend([OsStr::new("--prefix"), self.root.as_os_str()]);
        }
        all.extend(arguments.iter().map(OsStr::new));
        self.run(program, &all).map(drop)
    }

    /// The collector with one word and three folders. It refuses to run as root: what root
    /// made there, it couldn't write. **It gets `lock` as its standard input,** which none
    /// of these words reads, so the lock is held until it has ended.
    fn collector(
        &self,
        word: &str,
        folders: [&Path; 3],
        (user, group): (u32, u32),
        lock: &File,
    ) -> io::Result<Command> {
        let mut collector = self.command(&self.at(COLLECTOR));
        collector.arg(word).args(folders).uid(user).gid(group);
        collector.stdin(Stdio::from(lock.try_clone()?));
        Ok(collector)
    }

    fn systemctl(&self, arguments: &[&str]) -> io::Result<Output> {
        let first = [self.manager, "--no-ask-password", "--no-pager"];
        self.ends(SYSTEMCTL, &[&first, arguments].concat())
    }

    /// Whether systemd has one of `units` running or on its way.
    fn active(&self, unit: &str) -> io::Result<bool> {
        let show = ["show", "--property=ActiveState", "--value", unit];
        let state = said(SYSTEMCTL, self.systemctl(&show)?)?;
        Ok(!matches!(state.trim(), "inactive" | "failed"))
    }

    fn read(&self, path: &str) -> io::Result<String> {
        fs::read_to_string(self.at(path)).map_err(|e| other(format!("{path}: {e}")))
    }

    /// The lines of `/etc/passwd` or `/etc/group`, with what the system knows from
    /// elsewhere, such as a directory of an organization.
    fn everybody(&self, database: &str) -> io::Result<String> {
        let mut all = self.read(&format!("/etc/{database}"))?;
        if self.root == Path::new("/") {
            all += "\n";
            all += &self.run(GETENT, &[database])?;
        }
        Ok(all)
    }

    /// The same for one name or number. A directory doesn't have to list everybody, but
    /// it answers a question.
    fn one(&self, database: &str, key: &str) -> io::Result<Option<u32>> {
        let find = |text: &str| {
            let mut found = text.lines().filter_map(line);
            found.find_map(|(name, id)| (name == key || id.to_string() == key).then_some(id))
        };
        if let Some(id) = find(&self.read(&format!("/etc/{database}"))?) {
            return Ok(Some(id));
        }
        if self.root != Path::new("/") {
            return Ok(None);
        }
        let output = self.ends(GETENT, &[database, key])?;
        match output.status.code() {
            // It has none.
            Some(2) => Ok(None),
            _ => {
                let text = said(GETENT, output)?;
                let id = find(&text).ok_or(other(format!("{database} has an odd {key:?}")))?;
                Ok(Some(id))
            }
        }
    }

    /// A limit in `login.defs`.
    fn limit(&self, name: &str, normal: u32) -> io::Result<u32> {
        let text = self.read("/etc/login.defs")?;
        let mut set = text.lines().filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some(name)).then(|| words.next().and_then(|n| n.parse().ok()))
        });
        set.next().map_or(Ok(normal), |value| {
            value.ok_or(other(format!("/etc/login.defs has an odd {name}")))
        })
    }

    /// The first numbers of a range that nobody has, neither as a range nor as an account.
    fn free_range(&self) -> io::Result<u32> {
        let from = self.limit("SUB_UID_MIN", 100_000)?;
        let from = from.max(self.limit("SUB_GID_MIN", 100_000)?);
        let to = self.limit("SUB_UID_MAX", 600_100_000)?;
        let to = to.min(self.limit("SUB_GID_MAX", 600_100_000)?);
        let mut taken: Vec<(u32, u32)> = Vec::new();
        for file in [SUBUID, SUBGID] {
            for text in self.read(file)?.lines() {
                if text.trim().is_empty() || text.starts_with('#') {
                    continue;
                }
                let odd = || {
                    other(format!(
                        "{file} has a line that nobody understands: {text:?}"
                    ))
                };
                let (_, first, count) = range(text).ok_or_else(odd)?;
                if count > 0 {
                    taken.push((first, first.checked_add(count - 1).ok_or_else(odd)?));
                }
            }
        }
        for database in ["passwd", "group"] {
            let all = self.everybody(database)?;
            taken.extend(all.lines().filter_map(line).map(|(_, id)| (id, id)));
        }
        taken.sort_unstable();
        let mut first = from;
        for (start, end) in taken {
            // It ends before this one, or behind it is the next chance.
            if first.checked_add(IDS - 1).is_none_or(|last| last >= start) && end >= first {
                first = end.checked_add(1).ok_or(other("no range is free".into()))?;
            }
        }
        match first.checked_add(IDS - 1) {
            Some(last) if last <= to => Ok(first),
            _ => Err(other("no range of user IDs is free".to_owned())),
        }
    }

    /// The processes in our slice, also in the groups below it.
    fn in_slice(&self) -> io::Result<Vec<u32>> {
        let mut found = Vec::new();
        let mut folders = vec![self.groups.join(SLICE)];
        while let Some(folder) = folders.pop() {
            // A group can go at any moment, and then nothing is in it.
            match fs::read_to_string(folder.join("cgroup.procs")) {
                Ok(text) => found.extend(text.lines().filter_map(|n| n.parse::<u32>().ok())),
                Err(e) if gone(&e) => continue,
                Err(e) => return Err(e),
            }
            match fs::read_dir(&folder) {
                Ok(entries) => {
                    for entry in entries {
                        let entry = entry?;
                        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                            folders.push(entry.path());
                        }
                    }
                }
                Err(e) if gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(found)
    }

    /// Every process with an ID of `zcage-tasks`, its own or one of its ranges.
    fn of_tasks(&self, recorded: Option<u32>) -> io::Result<Vec<u32>> {
        let name = ACCOUNTS[1];
        let theirs = |own, range| -> io::Result<_> {
            let own = self.number(own, name)?;
            // One that isn't as we make it has 0, and root's IDs are no task's.
            let first = self.number(range, name)?.filter(|&first| first != 0);
            Ok(move |id: u32| own == Some(id) || first.is_some_and(|first| in_range(first, id)))
        };
        let user = theirs(Kind::User, Kind::UserIds)?;
        let group = theirs(Kind::Group, Kind::GroupIds)?;
        let mut found = Vec::new();
        for entry in fs::read_dir("/proc")? {
            let name = entry?.file_name();
            let Some(process) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
                continue;
            };
            // It can end at any moment.
            let status = match fs::read_to_string(format!("/proc/{process}/status")) {
                Ok(status) => status,
                Err(e) if gone(&e) => continue,
                Err(e) => return Err(e),
            };
            let has = |key: &str, ours: &dyn Fn(u32) -> bool| {
                let ids = status.lines().find_map(|line| line.strip_prefix(key));
                let mut ids = ids.unwrap_or_default().split_whitespace();
                ids.any(|id| id.parse().is_ok_and(ours))
            };
            // Also by the number in the record, when the account is gone.
            let recorded = |id| recorded.is_some_and(|first| first != 0 && in_range(first, id));
            if has("Uid:", &user)
                || has("Uid:", &recorded)
                || has("Gid:", &group)
                || has("Groups:", &group)
            {
                found.push(process);
            }
        }
        Ok(found)
    }
}

const SUBUID: &str = "/etc/subuid";
const SUBGID: &str = "/etc/subgid";

/// A group of processes, or a process, that is there no more.
fn gone(e: &io::Error) -> bool {
    let codes = [rustix::io::Errno::NODEV, rustix::io::Errno::SRCH];
    let codes = codes.map(|code| Some(code.raw_os_error()));
    e.kind() == io::ErrorKind::NotFound || codes.contains(&e.raw_os_error())
}

/// What it wrote, or an error with why it failed.
fn said(program: &str, output: Output) -> io::Result<String> {
    if output.status.success() {
        return String::from_utf8(output.stdout).map_err(io::Error::other);
    }
    let why = String::from_utf8_lossy(&output.stderr);
    let why = why.trim().replace('\n', ", ");
    Err(other(format!("{program}: {}: {why}", output.status)))
}

/// The name and the number of a line in `/etc/passwd` or `/etc/group`.
fn line(text: &str) -> Option<(&str, u32)> {
    let mut parts = text.split(':');
    let name = parts.next()?;
    Some((name, parts.nth(1)?.parse().ok()?))
}

/// The name, the first number and how many, in `/etc/subuid` or `/etc/subgid`.
fn range(text: &str) -> Option<(&str, u32, u32)> {
    let mut parts = text.split(':');
    let found = (
        parts.next()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(found)
}

impl System for Real {
    fn lacks(&self) -> Vec<String> {
        let mut lacks = Vec::new();
        for tool in TOOLS {
            if !self.tool(tool).is_file() {
                lacks.push(format!("the system has no {tool}"));
            }
        }
        // It is there only while systemd runs the system.
        if !Path::new("/run/systemd/system").is_dir() {
            lacks.push("systemd doesn't run this system".to_owned());
        }
        for file in [SUBUID, SUBGID, "/etc/login.defs"] {
            if !self.at(file).is_file() {
                lacks.push(format!("the system has no {file}"));
            }
        }
        // The same rules as before a launch, as far as they can be known without a unit.
        let proc = Path::new("/proc");
        let mut facts = Facts::of_system("explorer");
        facts.namespaces = facts::namespaces(proc);
        facts.call_filter = facts::call_filter(proc);
        for (condition, why) in judge(&facts, SYSTEMS).failed() {
            lacks.push(format!("zcage can't run here: {}", condition.lacks(why)));
        }
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        if !facts::only_version_2(&mounts) {
            lacks.push("zcage can't run here: control groups of version 2 alone".to_owned());
        }
        lacks
    }

    /// **A range that is not as we make it has the number 0,** which no record has.
    fn number(&self, kind: Kind, name: &str) -> io::Result<Option<u32>> {
        let file = match kind {
            Kind::User => return self.one("passwd", name),
            Kind::Group => return self.one("group", name),
            Kind::UserIds => SUBUID,
            Kind::GroupIds => SUBGID,
        };
        let text = self.read(file)?;
        let theirs = text
            .lines()
            .filter(|line| line.split(':').next() == Some(name));
        Ok(match theirs.collect::<Vec<_>>()[..] {
            [] => None,
            [line] => Some(match range(line) {
                Some((_, first, IDS)) => first,
                _ => 0,
            }),
            _ => Some(0),
        })
    }

    fn free(&self, kind: Kind) -> io::Result<u32> {
        let (least, most) = match kind {
            Kind::User => ("SYS_UID_MIN", "SYS_UID_MAX"),
            Kind::Group => ("SYS_GID_MIN", "SYS_GID_MAX"),
            Kind::UserIds | Kind::GroupIds => return self.free_range(),
        };
        let (least, most) = (self.limit(least, 100)?, self.limit(most, 999)?);
        // From the top, as the system's tools do. No user has a group's number or the
        // other way round, so that nobody takes one for the other.
        for id in (least.max(1)..=most).rev() {
            let key = id.to_string();
            if self.one("passwd", &key)?.is_none() && self.one("group", &key)?.is_none() {
                return Ok(id);
            }
        }
        Err(other("no number for a system account is free".to_owned()))
    }

    fn add(&self, kind: Kind, name: &str, number: u32) -> io::Result<()> {
        let id = number.to_string();
        match kind {
            Kind::Group => self.account(GROUPADD, &["--system", "--gid", &id, name]),
            // Without `--no-log-init` it would write to the machine's log of logins.
            Kind::User => self.account(
                USERADD,
                &[
                    "--system",
                    "--no-log-init",
                    "--uid",
                    &id,
                    "--gid",
                    name,
                    "--no-create-home",
                    "--home-dir",
                    "/nonexistent",
                    "--shell",
                    "/usr/sbin/nologin",
                    "--comment",
                    "zcage",
                    name,
                ],
            ),
            Kind::UserIds => self.account(USERMOD, &["--add-subuids", &first_last(number)?, name]),
            Kind::GroupIds => self.account(USERMOD, &["--add-subgids", &first_last(number)?, name]),
        }
    }

    fn remove(&self, kind: Kind, name: &str) -> io::Result<()> {
        let first = || {
            let first = self.number(kind, name)?.filter(|&first| first != 0);
            first_last(first.ok_or(other(format!("{name} has another range")))?)
        };
        match kind {
            Kind::Group => self.account(GROUPDEL, &[name]),
            // It takes the group along, if nobody else is in it.
            Kind::User => self.account(USERDEL, &[name]),
            Kind::UserIds => self.account(USERMOD, &["--del-subuids", &first()?, name]),
            Kind::GroupIds => self.account(USERMOD, &["--del-subgids", &first()?, name]),
        }
    }

    fn begin_store(&self, ids: (u32, u32), lock: &File) -> io::Result<()> {
        let folders = INIT.map(|(path, _)| self.at(path));
        let folders = folders.each_ref().map(PathBuf::as_path);
        let output = self.collector("init", folders, ids, lock)?.output();
        let output = output.map_err(|e| other(format!("{COLLECTOR}: {e}")))?;
        said(COLLECTOR, output).map(drop)
    }

    fn count(
        &self,
        store: &Path,
        evidence: &Path,
        ids: (u32, u32),
        lock: &File,
    ) -> io::Result<(u64, u64)> {
        let keys = self.at(INIT[2].0);
        let mut collector = self.collector("count", [store, evidence, &keys], ids, lock)?;
        let collector = collector.stdout(Stdio::piped()).stderr(Stdio::piped());
        let started = collector.spawn();
        let mut running = started.map_err(|e| other(format!("{COLLECTOR}: {e}")))?;
        let until = Instant::now() + self.patience;
        while running.try_wait()?.is_none() {
            if Instant::now() >= until {
                running.kill()?;
                running.wait()?;
                return Err(other(format!("{COLLECTOR}: it didn't end in time")));
            }
            sleep(Duration::from_millis(20));
        }
        let text = said(COLLECTOR, running.wait_with_output()?)?;
        let numbers = text
            .strip_suffix('\n')
            .and_then(|line| line.split_once(' '));
        let number = |text: &str| text.parse().ok().filter(|n: &u64| n.to_string() == text);
        numbers
            .and_then(|(records, evidence)| Some((number(records)?, number(evidence)?)))
            .ok_or_else(|| other(format!("{COLLECTOR}: it didn't answer with two numbers")))
    }

    fn close(&self) -> io::Result<bool> {
        let open = self.active(HELPER)? || self.listed(SOCKETS)?.is_some();
        self.stop_all(&[HELPER, SOCKETS])?;
        self.none_listens(SOCKETS)?;
        Ok(open)
    }

    fn open(&self) -> io::Result<()> {
        self.start(&[HELPER])
    }

    fn recover(&self) -> io::Result<Unsettled> {
        Err(other(format!(
            "{NO_NEW_STORE}: the helper can't be asked to settle launches"
        )))
    }

    fn ask<'a>(&'a self, _: &[&OsStr], _: (u32, u32), _: &File) -> io::Result<Box<dyn Asked + 'a>> {
        Err(other(format!(
            "{NO_NEW_STORE}: the collector's program has no words for it"
        )))
    }

    /// **Whoever reads may have gone,** as after `| head -1`, and the command goes on all
    /// the same. `eprint!` would end the program there, in the middle of a removal.
    fn tell(&self, what: &str) {
        let end = if what.ends_with('\n') { "" } else { "\n" };
        let _ = write!(io::stderr(), "zcage-install: {what}{end}");
    }

    fn reload(&self) -> io::Result<()> {
        said(SYSTEMCTL, self.systemctl(&["daemon-reload"])?).map(drop)
    }

    fn start(&self, units: &[&str]) -> io::Result<()> {
        said(SYSTEMCTL, self.systemctl(&[&["start"], units].concat())?).map(drop)
    }

    fn stop(&self, units: &[&str]) -> io::Result<()> {
        // First nobody new comes, and then each launch ends. The collector is last, because
        // they still have records for it.
        if units.contains(&HELPER) {
            self.close()?;
        }
        let (mut templates, rest): (Vec<&str>, Vec<&str>) =
            units.iter().copied().partition(|unit| unit.contains("@."));
        templates.sort_by_key(|unit| !unit.ends_with(".socket"));
        let instances: Vec<String> = templates
            .iter()
            .map(|unit| unit.replace("@.", "@*."))
            .collect();
        for pattern in &instances {
            self.stop_all(&[pattern])?;
            if pattern.ends_with(".socket") {
                self.none_listens(pattern)?;
            }
        }
        // **Without a name, `stop` is an error, and `reset-failed` would reset every unit of
        // the machine.**
        if !rest.is_empty() {
            self.stop_all(&rest)?;
        }
        for unit in &rest {
            if self.active(unit)? {
                return Err(other(format!("{unit} still runs")));
            }
        }
        // systemd would remember a failed unit after its file is gone. It has nothing to
        // forget of the others, and says so.
        let mut forget: Vec<&str> = instances.iter().map(String::as_str).collect();
        forget.extend(&rest);
        if !forget.is_empty() {
            self.systemctl(&[&["reset-failed"], &forget[..]].concat())?;
        }
        // Launches go on where only sockets or the collector stop.
        if !units.contains(&SLICE) {
            return Ok(());
        }

        // Only a process of a task may be left, and `survivors` names it.
        let until = Instant::now() + SOON;
        loop {
            let tasks = self.of_tasks(None)?;
            let mut left = self.in_slice()?;
            left.retain(|process| !tasks.contains(process));
            if left.is_empty() {
                return Ok(());
            }
            if Instant::now() >= until {
                return Err(other(format!(
                    "these processes still run in {SLICE}: {left:?}"
                )));
            }
            sleep(Duration::from_millis(20));
        }
    }

    fn launches(&self) -> io::Result<Vec<String>> {
        let until = Instant::now() + SOON;
        loop {
            let folder = self.at(SLOTS);
            let taken = match Places::open(&folder) {
                Err(e) if gone(&e) => Vec::new(),
                places => places?.taken()?,
            };
            if !taken.is_empty() {
                return Ok(taken.into_iter().map(|name| name.text()).collect());
            }
            // One that has just begun has no slot yet. A question to the helper never gets
            // one, and is soon over.
            match self.listed(INSTANCES)? {
                None => return Ok(Vec::new()),
                Some(unit) if Instant::now() >= until => return Ok(vec![unit]),
                Some(_) => sleep(Duration::from_millis(50)),
            }
        }
    }

    fn survivors(&self, first: Option<u32>) -> io::Result<Vec<String>> {
        let all = self.of_tasks(first)?;
        Ok(all
            .iter()
            .map(|process| format!("process {process}"))
            .collect())
    }
}

impl Real {
    /// One of the units with such a name that runs or is on its way. Not one that has
    /// failed: nothing of it runs.
    fn listed(&self, pattern: &str) -> io::Result<Option<String>> {
        let state = "--state=activating,active,reloading,deactivating";
        let list = ["list-units", "--plain", "--no-legend", state, pattern];
        let units = said(SYSTEMCTL, self.systemctl(&list)?)?;
        let mut names = units.lines().filter_map(|l| l.split_whitespace().next());
        Ok(names.next().map(str::to_owned))
    }

    fn none_listens(&self, pattern: &str) -> io::Result<()> {
        match self.listed(pattern)? {
            None => Ok(()),
            Some(socket) => Err(other(format!("{socket} still listens"))),
        }
    }

    fn stop_all(&self, units: &[&str]) -> io::Result<()> {
        let output = self.systemctl(&[&["stop"], units].concat())?;
        // One of them isn't known, and the others were stopped.
        match output.status.code() {
            Some(5) => Ok(()),
            _ => said(SYSTEMCTL, output).map(drop),
        }
    }
}

/// Whether `id` is in our range that begins with `first`.
pub fn in_range(first: u32, id: u32) -> bool {
    id.checked_sub(first).is_some_and(|after| after < IDS)
}

/// Every range has the same length.
fn first_last(first: u32) -> io::Result<String> {
    let last = first.checked_add(IDS - 1);
    let last = last.ok_or(other("the range is too high".to_owned()))?;
    Ok(format!("{first}-{last}"))
}

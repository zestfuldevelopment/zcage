//! What `zcage-helper` is, and nothing else: it serves the one connection that systemd gave
//! it, gives the members their sockets, or ends launches whose helpers are gone. The tests' own program is this with one change
//! (SEC-NET-001, SEC-ISO-002).

use crate::caller::{self, Accounts};
use crate::channel::Channel;
use crate::connection;
use crate::machine::{Groups, Held, make_folders};
use crate::settle::{End, Log, OLD_ROOMS_FREE};
use crate::task::{self, RUNNING, Trial};
use crate::unit_group::{SLICE, Unit, stopped_by};
use crate::watchdog::Watchdog;
use crate::{audit, guard, release, sockets};
use rustix::fs::Mode;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use zcage_protocol::ranges::Lists;
use zcage_protocol::time::{ANSWER, RECOVER, WATCHDOG};

/// Where the collector listens for launchers.
const COLLECTORS: &str = "/run/zcage/audit/launcher.sock";

/// Does all of it, with `arguments` as in `zcage-helper`. `change` comes last before the
/// connection is looked at, and the helper's own does nothing.
pub fn main(
    arguments: impl Iterator<Item = OsString>,
    change: impl FnOnce(&mut Trial),
) -> ExitCode {
    let image = Path::new(guard::IMAGE_DATA);
    let variable = |name: &str| std::env::var_os(name);
    if let Err(reason) = guard::only_on_a_disposable_machine(variable, image) {
        eprintln!("helper: refused: {}", reason.name());
        return ExitCode::from(2);
    }
    match run(arguments, change) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("helper: failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(
    arguments: impl Iterator<Item = OsString>,
    change: impl FnOnce(&mut Trial),
) -> io::Result<()> {
    // Before this program opens anything itself.
    let open = connection::open_handles()?;
    if !rustix::process::geteuid().is_root() || !rustix::process::getuid().is_root() {
        return Err(io::Error::other("it has to be root"));
    }
    // Before anything else, so that no process of a launch has any (GV19).
    rustix::thread::set_thread_groups(&[])?;
    if !rustix::process::getgroups()?.is_empty() {
        return Err(io::Error::other("it still has groups"));
    }
    rustix::process::umask(Mode::from(0o022));
    std::env::set_current_dir("/")?;

    let words: Option<Vec<String>> = arguments.map(|a| a.into_string().ok()).collect();
    let words = words.unwrap_or_else(|| vec![String::new()]);
    // Before anything is read that these two can do without.
    match &words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["settle"] => return settle(),
        ["recover"] => return recover(),
        _ => {}
    }
    // One reading: who may ask, and the numbers that a launch takes, come from the same.
    // If it cannot be trusted, nobody is served.
    let lists = Lists::read(Path::new("/etc"), 0)?;
    let reserved = lists.reserved();
    let accounts = lists.accounts(&reserved);
    if let [word @ ("members" | "sockets")] =
        &words.iter().map(String::as_str).collect::<Vec<_>>()[..]
    {
        let members = caller::members(&accounts).map_err(|why| refused(why.name()))?;
        for (name, why) in &members.left_out {
            eprintln!("helper: left out: {name:?}: {}", why.name());
        }
        let (folder, collector) = (Path::new(sockets::FOLDER), Path::new(COLLECTORS));
        if *word == "members" {
            let named = sockets::name_on(collector, folder, &members.users)?;
            eprintln!("helper: named: {named:?}");
            return Ok(());
        }
        let done = sockets::follow(folder, collector, &members.users, systemctl)?;
        eprintln!("helper: sockets: {done:?}");
        return Ok(());
    }
    let mut trial = trial(&words).ok_or_else(|| refused("these arguments mean nothing"))?;
    change(&mut trial);
    serve(&open, &lists, &accounts, trial)
}

/// What is held for a word that has no launch of its own.
fn held() -> io::Result<Held> {
    let launches = Path::new(audit::LAUNCHES);
    for folder in [Path::new(RUNNING), launches] {
        let only_roots = release::only_root_can_replace(folder);
        only_roots.map_err(|_| refused("others can change a folder of the launches"))?;
    }
    Held::open(Groups::open()?, Path::new(RUNNING), launches)
}

/// The stop command of a launch's unit. systemd runs it after every end of the helper, also
/// a good one, and then there is nothing to do.
fn settle() -> io::Result<()> {
    let group = fs::read_to_string("/proc/self/cgroup")?;
    let unit = stopped_by(&group, SLICE).ok_or_else(|| refused("no unit is being stopped"))?;
    let mut log = Log::new();
    let socket = Path::new(audit::SOCKET);
    let done = held()?.settle_unit(socket, &unit, Instant::now() + ANSWER, &mut log);
    for line in log {
        eprintln!("helper: settle: {line}");
    }
    let Some((name, end)) = done? else {
        eprintln!("helper: settle: nothing to do");
        return Ok(());
    };
    eprintln!("helper: settle: {}: {end:?}", name.text());
    match end {
        End::Over | End::Records => Ok(()),
        End::Running | End::Remains | End::Unusable | End::Version(_) => {
            Err(refused("the launch is not settled"))
        }
    }
}

/// Settles all launches that a restart or a crash interrupted. **An error keeps every member
/// from asking for a launch,** so it is one only if another zcage wrote a file, or if nobody
/// could look. A launch that cannot be ended is named, and keeps its slot.
fn recover() -> io::Result<()> {
    make_folders(Path::new(RUNNING))?;
    let held = held()?;
    let until = Instant::now() + RECOVER;
    let socket = Path::new(audit::SOCKET);
    let done = held.recover(socket, None, usize::MAX, until, || ());
    let (done, halted) = match done {
        Ok(done) => (done, None),
        Err(halted) => (halted.before, Some(halted.why)),
    };
    for line in done.log {
        eprintln!("helper: recover: {line}");
    }
    for (name, end) in done.done {
        eprintln!("helper: recover: {}: {end:?}", name.text());
    }
    for name in done.left {
        eprintln!("helper: recover: {}: not looked at", name.text());
    }
    if done.rooms_freed {
        eprintln!("{OLD_ROOMS_FREE}");
    }
    match halted {
        None => Ok(()),
        Some(why) => Err(refused(&format!("the launches: {why:?}"))),
    }
}

/// Only fixed words and numbers get here, and nothing of the environment.
fn systemctl(word: &str, units: &[String]) -> io::Result<()> {
    let mut command = Command::new("/usr/bin/systemctl");
    command.env_clear().stdin(Stdio::null());
    let ended = command.arg(word).arg("--").args(units).status()?;
    match ended.success() {
        true => Ok(()),
        false => Err(io::Error::other(ended.to_string())),
    }
}

fn refused(why: &str) -> io::Error {
    io::Error::other(why.to_owned())
}

/// Whoever is refused in here has not been listened to, and hears nothing.
fn serve(open: &[i32], lists: &Lists, accounts: &Accounts, trial: Trial) -> io::Result<()> {
    let variable = |name: &str| std::env::var_os(name);
    let (stream, owner) = connection::take(variable, open).map_err(|why| refused(why.name()))?;
    let caller = caller::of(&stream)?;
    let group = fs::read_to_string("/proc/self/cgroup")?;
    let unit = Unit::find(&group, SLICE, caller.user).map_err(|why| refused(why.name()))?;
    let mut watch =
        Watchdog::new(variable, std::process::id(), WATCHDOG).map_err(|why| refused(why.name()))?;
    watch.ready()?;
    if let Err(why) = caller::may_ask_at(owner, caller, accounts) {
        eprintln!("helper: refused: {why} for user {}", caller.user);
        return Ok(());
    }
    let members = caller::members(accounts).map_err(|why| refused(why.name()))?;
    let members = u32::try_from(members.users.len()).map_err(io::Error::other)?;
    let channel = Channel::new(stream)?;
    task::serve(channel, trial, &unit, members, lists, &mut watch)
}

fn trial(arguments: &[String]) -> Option<Trial> {
    let mut trial = Trial::default();
    for argument in arguments {
        match argument.split_once('=') {
            None if argument == "old-way" => trial.old_way = true,
            None if argument == "start-fails" => trial.start_fails = true,
            None if argument == "keep-open" => trial.keep_open = true,
            Some(("late", n)) => trial.late = Duration::from_secs(n.parse().ok()?),
            _ => return None,
        }
    }
    Some(trial)
}

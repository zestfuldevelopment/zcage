//! `zcage-helper [CHANGE...]`: serves the one launcher whose connection systemd gave it
//! as its standard input, and ends. The tests of the exit status give changes, as in
//! `task::Trial`.
//!
//! `zcage-helper sockets`: gives each member a socket, and takes it from everybody else.
//! `zcage-sockets.service` runs it.
//!
//! `zcage-helper members`: names the members with a socket on the collector's. That one's
//! unit runs it. **It starts no unit,** because the helper's sockets wait for the
//! collector.
//!
//! **Test-only.** It is built only with the feature `test-only`, which no release
//! build can have, and it runs only on a GitHub-hosted machine.
//!
//! Exit status 0 means that nothing is left on the machine, whatever happened to
//! the task. 2 means that it refused to run at all.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use rustix::fs::Mode;
    use std::fs;
    use std::io;
    use std::path::Path;
    use std::process::{Command, ExitCode, Stdio};
    use std::time::Duration;
    use zcage_helper::caller::{self, Accounts, COLLECTOR};
    use zcage_helper::channel::Channel;
    use zcage_helper::connection;
    use zcage_helper::unit_group::{SLICE, Unit};
    use zcage_helper::watchdog::Watchdog;
    use zcage_helper::{guard, sockets, task};
    use zcage_protocol::time::WATCHDOG;

    /// Where the collector listens for launchers.
    const COLLECTORS: &str = "/run/zcage/audit/launcher.sock";

    pub fn main() -> ExitCode {
        let image = Path::new(guard::IMAGE_DATA);
        let variable = |name: &str| std::env::var_os(name);
        if let Err(reason) = guard::only_on_a_disposable_machine(variable, image) {
            eprintln!("helper: refused: {}", reason.name());
            return ExitCode::from(2);
        }
        match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("helper: failed: {e}");
                ExitCode::FAILURE
            }
        }
    }

    fn run() -> io::Result<()> {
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

        let words: Option<Vec<String>> = std::env::args_os()
            .skip(1)
            .map(|a| a.into_string().ok())
            .collect();
        let words = words.unwrap_or_else(|| vec![String::new()]);
        let users = fs::read_to_string("/etc/passwd")?;
        let groups = fs::read_to_string("/etc/group")?;
        let mut reserved = caller::numbers_of(COLLECTOR, &users);
        reserved.push(caller::TASKS);
        let accounts = Accounts {
            users: &users,
            groups: &groups,
            reserved: &reserved,
        };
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
        let trial = trial(&words).ok_or_else(|| refused("these arguments mean nothing"))?;
        serve(&open, &accounts, trial)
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
    fn serve(open: &[i32], accounts: &Accounts, trial: task::Trial) -> io::Result<()> {
        let variable = |name: &str| std::env::var_os(name);
        let (stream, owner) =
            connection::take(variable, open).map_err(|why| refused(why.name()))?;
        let caller = caller::of(&stream)?;
        let group = fs::read_to_string("/proc/self/cgroup")?;
        let unit = Unit::find(&group, SLICE, caller.user).map_err(|why| refused(why.name()))?;
        let mut watch = Watchdog::new(variable, std::process::id(), WATCHDOG)
            .map_err(|why| refused(why.name()))?;
        watch.ready()?;
        if let Err(why) = caller::may_ask_at(owner, caller, accounts) {
            eprintln!("helper: refused: {why} for user {}", caller.user);
            return Ok(());
        }
        task::serve(Channel::new(stream)?, trial, &unit, &mut watch)
    }

    fn trial(arguments: &[String]) -> Option<task::Trial> {
        let mut trial = task::Trial::default();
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
}

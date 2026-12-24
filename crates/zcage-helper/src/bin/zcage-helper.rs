//! `zcage-helper SOCKET [CHANGE...]`: waits for one launcher on SOCKET, serves it
//! and ends. The tests of the exit status give changes, as in `task::Trial`.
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
    use std::fs::{self, Permissions};
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::process::ExitCode;
    use std::time::Duration;
    use zcage_helper::channel::Channel;
    use zcage_helper::{guard, release, task};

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

        let mut arguments = std::env::args_os().skip(1);
        let socket = arguments.next();
        let socket = socket.ok_or_else(|| io::Error::other("it needs a socket"))?;
        let rest: Option<Vec<String>> = arguments.map(|a| a.into_string().ok()).collect();
        let trial = trial(&rest.unwrap_or_else(|| vec![String::new()]))
            .ok_or_else(|| io::Error::other("these arguments mean nothing"))?;
        let socket = Path::new(&socket);
        let folder = socket.parent().unwrap_or(Path::new(""));
        release::only_root_can_replace(folder)
            .map_err(|_| io::Error::other("others can change the socket's folder"))?;
        let listener = UnixListener::bind(socket)?;
        // Anybody may ask. S1 authenticates nobody and runs on machines that
        // have nobody else.
        fs::set_permissions(socket, Permissions::from_mode(0o666))?;
        let accepted = listener.accept();
        fs::remove_file(socket)?;
        task::serve(Channel::new(accepted?.0)?, trial)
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

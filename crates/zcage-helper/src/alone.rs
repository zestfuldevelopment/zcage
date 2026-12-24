//! One launch by a helper that root starts by hand, and that makes its own socket.
//! `zcage-helper` is this and nothing else. The tests' own program is this with one
//! change (SEC-NET-001, SEC-ISO-002).

use crate::channel::Channel;
use crate::task::{self, Trial};
use crate::{guard, release};
use rustix::fs::Mode;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

/// Does all of it, with `arguments` as in `zcage-helper`. `change` comes last, and the
/// helper's own does nothing.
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
    mut arguments: impl Iterator<Item = OsString>,
    change: impl FnOnce(&mut Trial),
) -> io::Result<()> {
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

    let socket = arguments.next();
    let socket = socket.ok_or_else(|| io::Error::other("it needs a socket"))?;
    let rest: Option<Vec<String>> = arguments.map(|a| a.into_string().ok()).collect();
    let mut trial = trial(&rest.unwrap_or_else(|| vec![String::new()]))
        .ok_or_else(|| io::Error::other("these arguments mean nothing"))?;
    change(&mut trial);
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

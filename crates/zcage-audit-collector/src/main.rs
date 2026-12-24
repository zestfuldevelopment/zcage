//! The collector's program. systemd starts it with the two sockets:
//!
//! ```text
//! zcage-audit-collector <store folder> <helper's socket> <launcher's socket>
//! zcage-audit-collector init <store folder>
//! ```
//!
//! It runs until SIGTERM or SIGINT, or until the store takes nothing more. A
//! store that is missing or not understood is left as it is, and every message
//! is refused.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod handles;

#[cfg(target_os = "linux")]
mod program {
    use crate::handles;
    use signal_hook::consts::{SIGINT, SIGTERM};
    use std::ffi::OsString;
    use std::fs;
    use std::io;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;
    use zcage_audit_collector::service::{Limits, start, user_of};
    use zcage_audit_store::Store;
    use zcage_protocol::members::{Accounts, Caller, TASKS, may_ask};
    use zcage_protocol::message::Label;

    pub fn run(arguments: &[OsString]) -> Result<(), String> {
        // What root writes here, the collector's user could no longer.
        if rustix::process::geteuid().is_root() {
            return Err("the collector does not run as root".into());
        }
        match arguments {
            [word, store] if word == "init" => {
                Store::init(Path::new(store)).map_err(|e| format!("the store: {e}"))
            }
            [store, helper, launcher] => serve(store.as_ref(), helper.as_ref(), launcher.as_ref()),
            _ => Err(
                "arguments: <store> <helper's socket> <launcher's socket>, or: init <store>".into(),
            ),
        }
    }

    /// The user of a launcher has to be a member now. A session that is older than their
    /// removal still has the group, so the kernel lets it in. Root is the helper, and
    /// whoever runs the collector writes the store itself.
    fn member_of(peer: &UnixStream) -> io::Result<u32> {
        let user = user_of(peer)?;
        if user == 0 || user == rustix::process::geteuid().as_raw() {
            return Ok(user);
        }
        let group = rustix::net::sockopt::socket_peercred(peer)?.gid.as_raw();
        let accounts = Accounts {
            users: &fs::read_to_string("/etc/passwd")?,
            groups: &fs::read_to_string("/etc/group")?,
            reserved: &[TASKS],
        };
        may_ask(Caller { user, group }, &accounts)
            .map_err(|why| io::Error::new(io::ErrorKind::PermissionDenied, why.name()))?;
        Ok(user)
    }

    fn serve(store: &Path, helper: &Path, launcher: &Path) -> Result<(), String> {
        // Before anything is written, so that a stop never cuts a record off.
        let asked = Arc::new(AtomicBool::new(false));
        for signal in [SIGTERM, SIGINT] {
            signal_hook::flag::register(signal, asked.clone())
                .map_err(|e| format!("signals: {e}"))?;
        }
        let sockets = handles::take(helper, launcher)?;
        let name = rustix::system::uname();
        let host = name.nodename().to_str().ok().and_then(Label::new);
        let host = host.ok_or("the host's name cannot go into a record")?;
        let running = start(store, sockets, host, Box::new(member_of), Limits::default())
            .map_err(|e| format!("the store: {e}"))?;
        if running.found.is_none() {
            eprintln!("the store is missing or not understood: every message is refused");
        }
        while !asked.load(Ordering::SeqCst) && !running.failed() {
            thread::sleep(Duration::from_millis(100));
        }
        let failed = running.failed();
        let stopped = running.stop();
        // A later sync can succeed without the data being there, so the program
        // ends and only the boot or an administrator starts it again.
        if failed {
            return Err("the collector can write no more".into());
        }
        stopped.map_err(|e| format!("the end of the session: {e}"))
    }
}

#[cfg(not(target_os = "linux"))]
mod program {
    pub fn run(_: &[std::ffi::OsString]) -> Result<(), String> {
        Err("the collector runs on Linux only".into())
    }
}

fn main() -> std::process::ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    match program::run(&arguments) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("zcage-audit-collector: {why}");
            std::process::ExitCode::FAILURE
        }
    }
}

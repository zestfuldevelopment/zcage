//! The collector's program. systemd starts it with the two sockets:
//!
//! ```text
//! zcage-audit-collector <store folder> <evidence folder> <key folder>
//!                       <helper's socket> <launcher's socket>
//! zcage-audit-collector init <store folder> <evidence folder> <key folder>
//! zcage-audit-collector new-key <key folder>
//! zcage-audit-collector count <store folder> <evidence folder> <key folder>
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
    use std::io::{self, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;
    use zcage_audit_collector::evidence::{Evidence, Files, Keys, unused};
    use zcage_audit_collector::launchers::Launchers;
    use zcage_audit_collector::service::{Limits, start};
    use zcage_audit_collector::setting;
    use zcage_audit_store::Store;
    use zcage_protocol::members::Caller;
    use zcage_protocol::message::Label;

    pub fn run(arguments: &[OsString]) -> Result<(), String> {
        // What root writes here, the collector's user could no longer.
        if rustix::process::geteuid().is_root() {
            return Err("the collector does not run as root".into());
        }
        match arguments {
            [word, store, evidence, keys] if word == "init" => {
                init(store.as_ref(), evidence.as_ref(), keys.as_ref())
            }
            [word, store, evidence, _keys] if word == "count" => {
                count(store.as_ref(), evidence.as_ref())
            }
            [word, keys] if word == "new-key" => {
                let made = Keys::at(Path::new(keys)).new_key();
                made.map(drop).map_err(|e| format!("the keys: {e}"))
            }
            [store, evidence, keys, helper, launcher] => serve(
                store.as_ref(),
                Evidence::at(evidence.as_ref(), keys.as_ref(), Path::new(setting::PATH)),
                helper.as_ref(),
                launcher.as_ref(),
            ),
            _ => Err(
                "arguments: <store> <evidence> <keys> <helper's socket> <launcher's socket>, \
                      or: init <store> <evidence> <keys>, or: new-key <keys>, \
                      or: count <store> <evidence> <keys>"
                    .into(),
            ),
        }
    }

    /// Makes the three folders of an installation. **A key is made only with a
    /// new store**: over one that is there, evidence would become unreadable
    /// without anybody asking for that.
    fn init(store: &Path, evidence: &Path, keys: &Path) -> Result<(), String> {
        for folder in [store, evidence, keys] {
            if !unused(folder).map_err(|e| format!("{folder:?}: {e}"))? {
                return Err(format!("{folder:?} is not empty"));
            }
        }
        Store::init(store).map_err(|e| format!("the store: {e}"))?;
        Files::init(evidence).map_err(|e| format!("the evidence: {e}"))?;
        Keys::init(keys).map_err(|e| format!("the keys: {e}"))?;
        Ok(())
    }

    /// Prints how many records and pieces of evidence there are, for an
    /// uninstall. Nothing is changed.
    fn count(store: &Path, evidence: &Path) -> Result<(), String> {
        let (records, pieces) = zcage_audit_store::count(store, evidence).map_err(|e| match e {
            zcage_audit_store::Error::InUse => "the collector is running".to_owned(),
            e => e.to_string(),
        })?;
        writeln!(io::stdout(), "{records} {pieces}").map_err(|e| format!("the numbers: {e}"))
    }

    fn serve(
        store: &Path,
        evidence: Evidence,
        helper: &Path,
        launcher: &Path,
    ) -> Result<(), String> {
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
        let own = rustix::process::geteuid().as_raw();
        let launchers = Launchers::new("/etc/passwd".into(), "/etc/group".into(), own);
        let say = |why: &str| eprintln!("{why}");
        // Said at the start as well, and not only when the first launcher comes.
        let _ = launchers.lists(say);
        let user_of = move |peer: &UnixStream| {
            let seen = rustix::net::sockopt::socket_peercred(peer)?;
            let (user, group) = (seen.uid.as_raw(), seen.gid.as_raw());
            launchers.user(Caller { user, group }, say)
        };
        let limits = Limits::default();
        let running = start(store, evidence, sockets, host, Box::new(user_of), limits)
            .map_err(|e| format!("the store: {e}"))?;
        if running.found.is_none() {
            eprintln!("the store is missing or not understood: every message is refused");
        }
        match &running.held {
            Some(Err(e)) => eprintln!("the folder of evidence cannot be read: {e}"),
            Some(Ok(held)) => {
                for (what, all) in [("lost", &held.lost), ("damaged", &held.damaged)] {
                    for named in all {
                        eprintln!("evidence {} is {what}", named.object);
                    }
                }
                if !held.unnamed.is_empty() {
                    let files = held.unnamed.len();
                    eprintln!("files of evidence that no record names: {files}");
                }
            }
            None => {}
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

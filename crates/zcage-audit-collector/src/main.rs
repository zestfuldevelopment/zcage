//! The collector's program. systemd starts it with the two sockets:
//!
//! ```text
//! zcage-audit-collector <store folder> <evidence folder> <key folder>
//!                       <helper's socket> <launcher's socket>
//! zcage-audit-collector init <store folder> <evidence folder> <key folder>
//! zcage-audit-collector new-key <key folder>
//! zcage-audit-collector count <store folder> <evidence folder> <key folder>
//! zcage-audit-collector space <old store> <folder of the new one>
//! zcage-audit-collector next <old store> <new store> <new evidence> <usage>
//!                            [give-back] [broken]
//! zcage-audit-collector close <old store>
//! zcage-audit-collector about <store folder> <evidence folder>
//! ```
//!
//! The last four are the installer's, for a new store (`words`).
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
    use zcage_audit_collector::service::{Compared, Limits, start};
    use zcage_audit_collector::setting;
    use zcage_audit_collector::words::{self, Stop};
    use zcage_audit_store::{Held, Named, Store};
    use zcage_protocol::members::Caller;
    use zcage_protocol::message::Label;

    pub fn run(arguments: &[OsString]) -> Result<(), (u8, String)> {
        // What root writes here, the collector's user could no longer.
        if rustix::process::geteuid().is_root() {
            return Err((1, "the collector does not run as root".into()));
        }
        let word = arguments.first().and_then(|word| word.to_str());
        match word {
            Some("space" | "next" | "close" | "about") => {
                new_store(arguments).map_err(|stop| (stop.code(), stop.why().to_owned()))
            }
            _ => other(arguments).map_err(|why| (1, why)),
        }
    }

    /// The installer's words. Each answers with one line, but `close`.
    fn new_store(arguments: &[OsString]) -> Result<(), Stop> {
        // No step is ever ended here: a kill does that.
        let step: words::Step = &mut || Ok(());
        let path = |at: usize| Path::new(&arguments[at]);
        let word = arguments[0].to_str().unwrap_or_default();
        match (word, arguments.len()) {
            ("space", 3) => answer(&words::space(path(1), path(2))?),
            ("next", 5..=7) => {
                let how: Vec<&str> = arguments[5..].iter().filter_map(|w| w.to_str()).collect();
                let (give_back, broken) = match how[..] {
                    [] if arguments.len() == 5 => (false, false),
                    ["give-back"] => (true, false),
                    ["broken"] => (false, true),
                    ["give-back", "broken"] => (true, true),
                    _ => return Err(usage()),
                };
                let made =
                    words::next(path(1), path(2), path(3), path(4), give_back, broken, step)?;
                answer(&made.line)?;
                // The old store stays locked until the installer has put the
                // new one in its place, or is gone.
                let waited = io::copy(&mut io::stdin().lock(), &mut io::sink());
                drop(made);
                waited
                    .map(drop)
                    .map_err(|e| Stop::Failed(format!("the input: {e}")))
            }
            ("close", 2) => words::close(path(1), step),
            ("about", 3) => answer(&words::about(path(1), path(2))?),
            _ => Err(usage()),
        }
    }

    fn answer(line: &str) -> Result<(), Stop> {
        let mut out = io::stdout().lock();
        let said = writeln!(out, "{line}").and_then(|()| out.flush());
        said.map_err(|e| Stop::Failed(format!("the answer: {e}")))
    }

    fn usage() -> Stop {
        Stop::Failed(
            "arguments: space <old store> <folder>, or: next <old store> <new store> \
             <new evidence> <usage> [give-back] [broken], or: close <old store>, or: \
             about <store> <evidence>"
                .into(),
        )
    }

    fn other(arguments: &[OsString]) -> Result<(), String> {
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

    /// How many pieces of one kind the log names. The log of the computer
    /// drops lines that come too fast, so the sum goes first and the names are
    /// bounded.
    const NAMED: usize = 100;

    fn say(found: &Compared) {
        match found {
            Compared::Done(held) => lines(held).iter().for_each(|line| eprintln!("{line}")),
            Compared::Stopped => eprintln!(
                "the check of the evidence was not finished, because the collector was stopped"
            ),
            Compared::Failed(e) => eprintln!(
                "the check of the folder of evidence failed, so nothing is said about its files: {e}"
            ),
        }
    }

    /// What the log says of a check: the sum, and then the pieces that are not
    /// right, by name.
    fn lines(held: &Held) -> Vec<String> {
        let mut lines = vec![format!(
            "the evidence was checked: {} there and right, {} lost, {} damaged, \
             {} that cannot be read, {} expired, {} expired and still to be \
             deleted, and {} files that no record names",
            held.kept,
            held.lost.len(),
            held.damaged.len(),
            held.unread.len(),
            held.expired,
            held.unfinished.len(),
            held.unnamed.len()
        )];
        let named = |what: &'static str| {
            move |named: &Named| format!("evidence {} is {what}", named.object)
        };
        let mut kind = |count: usize, what: &str, all: &mut dyn Iterator<Item = String>| {
            lines.extend(all.take(NAMED));
            if let Some(more) = count.checked_sub(NAMED).filter(|&more| more > 0) {
                lines.push(format!("{more} more pieces of evidence {what}"));
            }
        };
        for (what, all) in [
            ("lost", &held.lost),
            ("damaged", &held.damaged),
            ("recorded as expired before its time", &held.early),
        ] {
            let more = format!("are {what}");
            kind(all.len(), &more, &mut all.iter().map(named(what)));
        }
        let unread = held.unread.iter();
        let mut unread = unread
            .map(|(named, error)| format!("evidence {} cannot be read: {error}", named.object));
        kind(held.unread.len(), "cannot be read", &mut unread);
        lines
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
        let warn = |why: &str| eprintln!("{why}");
        // Said at the start as well, and not only when the first launcher comes.
        let _ = launchers.lists(warn);
        let user_of = move |peer: &UnixStream| {
            let seen = rustix::net::sockopt::socket_peercred(peer)?;
            let (user, group) = (seen.uid.as_raw(), seen.gid.as_raw());
            launchers.user(Caller { user, group }, warn)
        };
        let limits = Limits::default();
        let running = start(store, evidence, sockets, host, Box::new(user_of), limits)
            .map_err(|e| format!("the store: {e}"))?;
        if running.found.is_none() {
            eprintln!("the store is missing or not understood: every message is refused");
        }
        // Connections are taken while the evidence is read. A line says that it
        // began, so that no line after it is not taken for "all there".
        let compared = running.compared.clone();
        if compared.is_some() {
            eprintln!("the evidence is being checked against the records");
        }
        let mut told = false;
        let mut tell = || {
            let found = compared.as_ref().and_then(|compared| compared.get());
            if let Some(found) = found.filter(|_| !told) {
                say(found);
                told = true;
            }
        };
        while !asked.load(Ordering::SeqCst) && !running.failed() {
            tell();
            thread::sleep(Duration::from_millis(100));
        }
        let failed = running.failed();
        let stopped = running.stop();
        // The stop has waited for the check to end.
        tell();
        // A later sync can succeed without the data being there, so the program
        // ends and only the boot or an administrator starts it again.
        if failed {
            return Err("the collector can write no more".into());
        }
        stopped.map_err(|e| format!("the end of the session: {e}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_sum_comes_first_and_the_names_are_bounded() {
            let piece = |n: usize| Named {
                sender: 0,
                event_id: n.to_string(),
                object: n.to_string(),
            };
            let held = Held {
                lost: (0..NAMED + 3).map(piece).collect(),
                damaged: (0..NAMED).map(piece).collect(),
                unread: vec![(piece(7), "made up".to_owned())],
                ..Held::default()
            };
            let lines = lines(&held);
            assert!(lines[0].starts_with("the evidence was checked: 0 there and right, 103 lost"));
            assert_eq!(lines.len(), 1 + (NAMED + 1) + NAMED + 1);
            assert_eq!(lines[1], "evidence 0 is lost");
            assert_eq!(lines[NAMED + 1], "3 more pieces of evidence are lost");
            assert_eq!(lines.last().unwrap(), "evidence 7 cannot be read: made up");
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod program {
    pub fn run(_: &[std::ffi::OsString]) -> Result<(), (u8, String)> {
        Err((1, "the collector runs on Linux only".into()))
    }
}

fn main() -> std::process::ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    match program::run(&arguments) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err((code, why)) => {
            eprintln!("zcage-audit-collector: {why}");
            std::process::ExitCode::from(code)
        }
    }
}

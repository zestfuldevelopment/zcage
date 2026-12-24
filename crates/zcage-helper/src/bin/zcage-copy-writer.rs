//! `zcage-copy-writer ENTRIES BYTES`: reads the names of the inputs and then the input
//! stream from its standard input, writes them into its working folder, and says how
//! that went by its exit status only.
//!
//! The helper starts it as a user of this task alone. It refuses to run as root
//! or with root's group.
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
    use rustix::fs::{Mode, OFlags};
    use std::io::ErrorKind;
    use std::process::ExitCode;
    use zcage_helper::copies::{self, NotCopied};
    use zcage_protocol::stream::Refused;

    /// The copies are whole.
    const DONE: u8 = 0;
    /// The stream was refused.
    const REFUSED: u8 = 1;
    /// The copies could not be made, or this was started wrongly.
    const FAILED: u8 = 2;
    /// The helper's names of the inputs did not come first.
    const NO_NAMES: u8 = 3;

    pub fn main() -> ExitCode {
        ExitCode::from(run().unwrap_or(FAILED))
    }

    /// Whether it has root's user or root's group, by any of its IDs.
    fn has_root() -> Option<bool> {
        use rustix::process::{getegid, geteuid, getgid, getgroups, getuid};
        let user = geteuid().is_root() || getuid().is_root();
        let group = getegid().is_root() || getgid().is_root();
        Some(user || group || getgroups().ok()?.iter().any(|g| g.is_root()))
    }

    fn run() -> Option<u8> {
        if has_root()? {
            return None;
        }
        rustix::thread::set_no_new_privs(true).ok()?;
        let numbers: Option<Vec<u64>> = std::env::args_os()
            .skip(1)
            .map(|a| a.to_str()?.parse().ok())
            .collect();
        let [entries, bytes] = numbers?[..] else {
            return None;
        };
        let folder = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let into = rustix::fs::open(".", folder, Mode::empty()).ok()?;
        copies::is_empty(rustix::fd::AsFd::as_fd(&into))
            .ok()?
            .then_some(())?;
        match copies::write(&mut std::io::stdin().lock(), into, entries, bytes) {
            Ok(()) => Some(DONE),
            // They come from the helper, so this is not the launcher's fault.
            Err(NotCopied::Names) => Some(NO_NAMES),
            Err(NotCopied::NotAsNamed) => Some(REFUSED),
            // The folder was empty and nobody else writes to it. So the stream
            // itself brought the name twice, or went on through a link.
            Err(NotCopied::Stream(Refused::Sink(e))) if e.kind() == ErrorKind::AlreadyExists => {
                Some(REFUSED)
            }
            Err(NotCopied::Stream(Refused::Sink(_))) => Some(FAILED),
            Err(NotCopied::Stream(_)) => Some(REFUSED),
        }
    }
}

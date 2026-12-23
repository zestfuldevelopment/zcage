//! `zcage-copy-writer ENTRIES BYTES`: writes the input stream from its standard
//! input into its working folder, and says how that went by its exit status only.
//!
//! The helper starts it as a user of this task alone. It refuses to run as root.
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
    use std::process::ExitCode;
    use zcage_helper::copies;
    use zcage_protocol::stream::Refused;

    /// The copies are whole.
    const DONE: u8 = 0;
    /// The stream was refused.
    const REFUSED: u8 = 1;
    /// The copies could not be made, or this was started wrongly.
    const FAILED: u8 = 2;

    pub fn main() -> ExitCode {
        ExitCode::from(run().unwrap_or(FAILED))
    }

    fn run() -> Option<u8> {
        let user = rustix::process::geteuid();
        if user.is_root() || rustix::process::getuid().is_root() {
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
            Err(Refused::Sink(_)) => Some(FAILED),
            Err(_) => Some(REFUSED),
        }
    }
}

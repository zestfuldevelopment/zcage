//! `zcage`, the program that a user runs. **Unfinished:** its only commands are
//! `settings`, `audit read` and `result`, which start nothing. No release has
//! it.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use zcage::{Around, Stream, Style};
use zcage_authorize::Store;

/// The collector, with time limits, as nobody else is waiting.
#[cfg(unix)]
fn collector() -> io::Result<Box<dyn Stream>> {
    let stream = std::os::unix::net::UnixStream::connect(zcage::SOCKET)?;
    let limit = Some(std::time::Duration::from_secs(20));
    stream.set_read_timeout(limit)?;
    stream.set_write_timeout(limit)?;
    Ok(Box::new(stream))
}

#[cfg(not(unix))]
fn collector() -> io::Result<Box<dyn Stream>> {
    Err(io::Error::other("zcage has none on this system"))
}

/// The terminal's width, or 80 where it says none.
fn columns() -> u16 {
    #[cfg(unix)]
    if let Ok(size) = rustix::termios::tcgetwinsize(io::stdout())
        && size.ws_col > 0
    {
        return size.ws_col;
    }
    80
}

/// Writes what a command says. **The library's own standard output takes a
/// descriptor that cannot be written to for written,** and then the program
/// would say 0 for an answer that nobody has.
#[cfg(unix)]
fn write_out(said: &[u8]) -> io::Result<()> {
    use std::os::fd::AsFd;
    let out = io::stdout().as_fd().try_clone_to_owned()?;
    std::fs::File::from(out).write_all(said)
}

#[cfg(not(unix))]
fn write_out(said: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(said).and_then(|()| out.flush())
}

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let terminal = io::stdout().is_terminal();
    let around = Around {
        connect: &collector,
        columns: columns(),
        style: match terminal {
            true => Style::ReversedLabel,
            false => Style::Plain,
        },
    };
    // The places of the stores and of the collector are fixed. No argument and no
    // variable changes them.
    let said = zcage::run(&arguments, &Store::load, &around);
    let whole = write_out(said.out.as_bytes());
    // There is nobody left to tell if this fails too.
    let _ = io::stderr().write_all(said.err.as_bytes());
    match whole {
        Ok(()) => ExitCode::from(said.code),
        Err(_) => ExitCode::FAILURE,
    }
}

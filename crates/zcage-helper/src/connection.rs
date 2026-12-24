//! The one connection that systemd hands to the helper (SEC-AUTH-002, SEC-ISO-005).
//!
//! With `StandardInput=socket` it is the standard input. systemd gives it no name
//! then, so the name is the address of the socket that it came in on.
//!
//! **Nothing is read here,** so whoever is refused has not been listened to.

use crate::sockets;
use rustix::fs::{CWD, Dir, Mode, OFlags, openat};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketType, sockopt};
use rustix::stdio::{dup2_stdin, stdin};
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

/// systemd sets these when it passes handles in another way than the standard input.
const PASSED: [&str; 4] = [
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
    "LISTEN_PID",
    "LISTEN_PIDFDID",
];

/// Why the helper has no connection that it may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// The environment speaks of more handles.
    PassedHandles,
    /// Something else than the standard three is open.
    OtherHandles,
    NotASocket,
    /// Not a Unix stream.
    OtherKind,
    /// It takes connections and is none itself.
    Listening,
    NotConnected,
    /// It came in on another socket than one of ours.
    OtherSocket,
    /// The system did not say.
    Failed,
}

impl Unusable {
    pub fn name(self) -> &'static str {
        match self {
            Unusable::PassedHandles => "passed_handles",
            Unusable::OtherHandles => "other_handles",
            Unusable::NotASocket => "not_a_socket",
            Unusable::OtherKind => "other_kind_of_socket",
            Unusable::Listening => "listening_socket",
            Unusable::NotConnected => "not_connected",
            Unusable::OtherSocket => "other_socket",
            Unusable::Failed => "not_readable",
        }
    }
}

/// The connection in the standard input, if it came in on a member's socket and is the
/// only thing that this process was given. `open` are the handles that it has open. The
/// number is the user that the socket is for, and **not who connected**.
///
/// **Afterwards the standard input is empty,** and what this returns is closed in every
/// program that is started. So no program can keep the connection open or read from it.
pub fn take(
    variable: impl Fn(&str) -> Option<OsString>,
    open: &[RawFd],
) -> Result<(UnixStream, u32), Unusable> {
    let taken = on_ours(stdin(), variable, open)?;
    empty_input()?;
    Ok(taken)
}

/// The same with another socket, which only a test may name.
#[cfg(feature = "test-only")]
pub fn take_from(
    socket: &Path,
    variable: impl Fn(&str) -> Option<OsString>,
    open: &[RawFd],
) -> Result<UnixStream, Unusable> {
    let stream = check_from(stdin(), socket, variable, open)?;
    empty_input()?;
    Ok(stream)
}

/// Puts `/dev/null` in the place of the standard input. Closing it would give its
/// number to the next file that is opened.
fn empty_input() -> Result<(), Unusable> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC;
    openat(CWD, "/dev/null", flags, Mode::empty())
        .and_then(dup2_stdin)
        .map_err(|_| Unusable::Failed)
}

fn on_ours(
    input: BorrowedFd,
    variable: impl Fn(&str) -> Option<OsString>,
    open: &[RawFd],
) -> Result<(UnixStream, u32), Unusable> {
    check(input, sockets::user_of, variable, open)
}

/// Only the check, of any handle and for any socket.
#[cfg(feature = "test-only")]
pub fn check_from(
    input: BorrowedFd,
    socket: &Path,
    variable: impl Fn(&str) -> Option<OsString>,
    open: &[RawFd],
) -> Result<UnixStream, Unusable> {
    let only = |at: &Path| (at == socket).then_some(());
    Ok(check(input, only, variable, open)?.0)
}

/// `ours` says what it knows about the socket at a path, if it is one of ours.
fn check<T>(
    input: BorrowedFd,
    ours: impl Fn(&Path) -> Option<T>,
    variable: impl Fn(&str) -> Option<OsString>,
    open: &[RawFd],
) -> Result<(UnixStream, T), Unusable> {
    if PASSED.iter().any(|name| variable(name).is_some()) {
        return Err(Unusable::PassedHandles);
    }
    if open != [0, 1, 2] {
        return Err(Unusable::OtherHandles);
    }
    let failed = |e| match e {
        Errno::NOTSOCK => Unusable::NotASocket,
        _ => Unusable::Failed,
    };
    let family = sockopt::socket_domain(input).map_err(failed)?;
    let kind = sockopt::socket_type(input).map_err(failed)?;
    if (family, kind) != (AddressFamily::UNIX, SocketType::STREAM) {
        return Err(Unusable::OtherKind);
    }
    if sockopt::socket_acceptconn(input).map_err(failed)? {
        return Err(Unusable::Listening);
    }
    // The copy is closed in every program that this one starts.
    let copy = input.try_clone_to_owned().map_err(|_| Unusable::Failed)?;
    let stream = UnixStream::from(copy);
    match stream.peer_addr() {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotConnected => return Err(Unusable::NotConnected),
        Err(_) => return Err(Unusable::Failed),
    }
    let address = stream.local_addr().map_err(|_| Unusable::Failed)?;
    let known = address.as_pathname().and_then(ours);
    Ok((stream, known.ok_or(Unusable::OtherSocket)?))
}

/// The numbers of all handles that this process has open, in order.
pub fn open_handles() -> io::Result<Vec<RawFd>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let list = openat(CWD, "/proc/self/fd", flags, Mode::empty())?;
    let own = list.as_raw_fd();
    let mut found = Vec::new();
    for entry in Dir::new(list)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy();
        if name == "." || name == ".." {
            continue;
        }
        let number = name.parse().map_err(io::Error::other)?;
        if number != own {
            found.push(number);
        }
    }
    found.sort_unstable();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixListener;

    #[test]
    fn a_connection_on_any_other_path_is_refused() {
        // The name is one of ours, and the folder is not.
        let folder = std::env::temp_dir().join(format!("zcage-other-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let path = folder.join("1000.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let _launcher = UnixStream::connect(&path).unwrap();
        let accepted = listener.accept().unwrap().0;
        std::fs::remove_dir_all(&folder).unwrap();
        // What the environment says about a path changes nothing.
        let variable = |name: &str| (!PASSED.contains(&name)).then(|| path.clone().into());
        let refused = on_ours(accepted.as_fd(), variable, &[0, 1, 2]).unwrap_err();
        assert_eq!(refused, Unusable::OtherSocket);
    }
}

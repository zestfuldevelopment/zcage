//! SEC-AUTH-002, SEC-ISO-005: the helper takes one connection that came in on its own
//! socket, and nothing else. Whoever is refused has not been read.
#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::PathBuf;
use zcage_helper::connection::{Unusable, check_from, open_handles};

const THREE: &[i32] = &[0, 1, 2];

fn nothing(_: &str) -> Option<OsString> {
    None
}

/// A listening socket at a new path.
fn listen(name: &str) -> (PathBuf, UnixListener) {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    (path, listener)
}

#[test]
fn the_connection_on_its_own_socket_is_taken() {
    let (path, listener) = listen("c-own");
    let mut launcher = UnixStream::connect(&path).unwrap();
    let accepted = listener.accept().unwrap().0;
    let mut taken = check_from(accepted.as_fd(), &path, nothing, THREE).unwrap();
    launcher.write_all(b"zcage:").unwrap();
    let mut read = [0; 6];
    taken.read_exact(&mut read).unwrap();
    assert_eq!(&read, b"zcage:");
    let flags = rustix::io::fcntl_getfd(&taken).unwrap();
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
}

#[test]
fn a_launcher_that_has_gone_is_still_a_connection() {
    let (path, listener) = listen("c-gone");
    drop(UnixStream::connect(&path).unwrap());
    let accepted = listener.accept().unwrap().0;
    assert!(check_from(accepted.as_fd(), &path, nothing, THREE).is_ok());
}

#[test]
fn everything_else_is_refused_by_its_name_and_not_read() {
    let (path, listener) = listen("c-ours");
    let (_, other) = listen("c-other");
    let mut launcher = UnixStream::connect(&path).unwrap();
    launcher.write_all(b"first").unwrap();
    let mut accepted = listener.accept().unwrap().0;
    let good = accepted.as_fd();

    // Said by the environment or by the list of handles.
    for name in [
        "LISTEN_FDS",
        "LISTEN_FDNAMES",
        "LISTEN_PID",
        "LISTEN_PIDFDID",
    ] {
        let set = |asked: &str| (asked == name).then(|| "1".into());
        let refused = check_from(good, &path, set, THREE).unwrap_err();
        assert_eq!(refused.name(), "passed_handles", "{name}");
    }
    for open in [&[0, 1, 2, 3][..], &[0, 1, 2, 9], &[0, 1], &[]] {
        let refused = check_from(good, &path, nothing, open).unwrap_err();
        assert_eq!(refused, Unusable::OtherHandles, "{open:?}");
        assert_eq!(refused.name(), "other_handles");
    }

    // Of another kind, or from elsewhere.
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let datagram = UnixDatagram::unbound().unwrap();
    let file = File::open("/dev/null").unwrap();
    let (pair, _peer) = UnixStream::pair().unwrap();
    let elsewhere = UnixStream::connect(other.local_addr().unwrap().as_pathname().unwrap());
    let elsewhere = (elsewhere.unwrap(), other.accept().unwrap().0);
    let unconnected = rustix::net::socket(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        None,
    )
    .unwrap();
    for (input, name) in [
        (file.as_fd(), "not_a_socket"),
        (tcp.as_fd(), "other_kind_of_socket"),
        (datagram.as_fd(), "other_kind_of_socket"),
        (listener.as_fd(), "listening_socket"),
        (unconnected.as_fd(), "not_connected"),
        (pair.as_fd(), "other_socket"),
        (elsewhere.1.as_fd(), "other_socket"),
        // The launcher's own end has no address of ours.
        (launcher.as_fd(), "other_socket"),
    ] {
        let refused = check_from(input, &path, nothing, THREE).unwrap_err();
        assert_eq!(refused.name(), name);
    }

    // After all of that, every byte is still there.
    let mut read = [0; 5];
    accepted.read_exact(&mut read).unwrap();
    assert_eq!(&read, b"first");
}

#[test]
fn the_list_of_handles_shows_a_new_one_and_not_itself() {
    // Other tests run beside this one, so only this file is compared.
    use std::os::fd::AsRawFd;
    let file = File::open("/dev/null").unwrap();
    let open = open_handles().unwrap();
    assert!(open.contains(&file.as_raw_fd()) && open.starts_with(THREE));
    assert!(open.is_sorted());
}

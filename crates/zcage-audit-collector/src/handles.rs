//! Takes the two listening sockets that systemd passes.
//!
//! They are told apart by the names that systemd gives along, never by their
//! numbers, and each must be a listening Unix socket at the path that it is
//! expected at. With anything missing, extra or swapped, nothing starts.

use rustix::net::SocketType;
use rustix::net::sockopt::{socket_acceptconn, socket_type};
use rustix::process::{PidfdFlags, PidfdGetfdFlags, getpid, pidfd_getfd, pidfd_open};
use std::env;
use std::os::unix::net::UnixListener;
use std::path::Path;
use zcage_audit_collector::service::Sockets;

/// The first handle that systemd passes.
const FIRST: i32 = 3;

pub fn take(helper: &Path, launcher: &Path) -> Result<Sockets, String> {
    let var = |name: &str| env::var(name).map_err(|_| format!("{name} is not set"));
    let pid = getpid();
    if var("LISTEN_PID")? != pid.as_raw_nonzero().to_string() {
        return Err("the sockets were passed to another process".into());
    }
    let count = var("LISTEN_FDS")?;
    let names = var("LISTEN_FDNAMES")?;
    let names: Vec<&str> = names.split(':').collect();
    if count != "2" || names.len() != 2 {
        return Err("two sockets are expected".into());
    }
    let own = pidfd_open(pid, PidfdFlags::empty()).map_err(|e| format!("pidfd_open: {e}"))?;
    let take = |number: i32, path: &Path| {
        let wrong = |what: &str| format!("the socket for {}: {what}", path.display());
        // Our own copy of the handle at `number`. Rust's other way to own one
        // that it did not open is unsafe code. Linux allows a process this on
        // itself.
        let handle = pidfd_getfd(&own, number, PidfdGetfdFlags::empty())
            .map_err(|e| wrong(&e.to_string()))?;
        let listening = socket_acceptconn(&handle).map_err(|e| wrong(&e.to_string()))?;
        let kind = socket_type(&handle).map_err(|e| wrong(&e.to_string()))?;
        if !listening || kind != SocketType::STREAM {
            return Err(wrong("not a listening stream socket"));
        }
        let listener = UnixListener::from(handle);
        // It fails for a socket of another family.
        let address = listener.local_addr().map_err(|e| wrong(&e.to_string()))?;
        match address.as_pathname() == Some(path) {
            true => Ok(listener),
            false => Err(wrong("it is at another address")),
        }
    };
    let at = |name: &str| names.iter().position(|n| *n == name);
    let (Some(for_helper), Some(for_launcher)) = (at("helper"), at("launcher")) else {
        return Err("the sockets are not named helper and launcher".into());
    };
    Ok(Sockets {
        helper: take(FIRST + for_helper as i32, helper)?,
        launcher: take(FIRST + for_launcher as i32, launcher)?,
    })
}

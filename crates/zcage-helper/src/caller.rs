//! Who asks the helper (SEC-AUTH-002). Whether they may is decided in
//! [`zcage_protocol::members`], as for the collector.

use rustix::net::sockopt::socket_peercred;
use std::io;
use std::os::unix::net::UnixStream;
pub use zcage_protocol::members::*;

/// Who connected, from the kernel.
pub fn of(connection: &UnixStream) -> io::Result<Caller> {
    let seen = socket_peercred(connection)?;
    Ok(Caller {
        user: seen.uid.as_raw(),
        group: seen.gid.as_raw(),
    })
}

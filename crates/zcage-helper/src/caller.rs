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

/// Whether `caller` may ask on the socket of `owner`, or the name of the reason.
pub fn may_ask_at(owner: u32, caller: Caller, accounts: &Accounts) -> Result<(), &'static str> {
    may_ask(caller, accounts).map_err(|why| why.name())?;
    // The kernel lets only root and the owner connect, so this is a second look.
    if caller.user != owner {
        return Err("socket_of_another_user");
    }
    Ok(())
}

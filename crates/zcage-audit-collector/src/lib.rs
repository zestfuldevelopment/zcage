//! zcage's audit collector (SEC-AUD-002).
//!
//! [`records`] builds records from messages. [`launchers`] says who may send any as a
//! launcher. [`service`] takes them from two
//! sockets and writes the store, and the program in `main.rs` runs it on the
//! sockets that systemd passes. **Unfinished:** nothing installs it.

#![forbid(unsafe_code)]

#[cfg(unix)]
#[cfg(unix)]
mod answers;
mod grants;
pub mod launchers;
pub mod records;
#[cfg(unix)]
pub mod service;

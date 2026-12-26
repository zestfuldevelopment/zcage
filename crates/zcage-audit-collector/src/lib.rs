//! zcage's audit collector (SEC-AUD-002).
//!
//! [`records`] builds records from messages. [`launchers`] says who may send any as a
//! launcher. [`service`] takes them from two
//! sockets and writes the store, and the program in `main.rs` runs it on the
//! sockets that systemd passes. **Unfinished:** nothing installs it.

#![forbid(unsafe_code)]

#[cfg(unix)]
mod allowance;
#[cfg(unix)]
mod answers;
#[cfg(unix)]
mod commands;
#[cfg(unix)]
pub mod evidence;
#[cfg(unix)]
pub mod expiry;
#[cfg(unix)]
mod grants;
#[cfg(unix)]
pub mod launchers;
#[cfg(unix)]
mod random;
pub mod records;
#[cfg(unix)]
pub mod service;
#[cfg(unix)]
pub mod setting;
#[cfg(unix)]
mod turns;
#[cfg(unix)]
pub mod usage;
#[cfg(unix)]
mod watched;
#[cfg(unix)]
pub mod words;

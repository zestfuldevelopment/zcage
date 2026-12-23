//! zcage's audit collector (SEC-AUD-002).
//!
//! [`records`] builds records from messages. [`service`] takes them from two
//! sockets and writes the store. **Unfinished:** there is no program yet.

#![forbid(unsafe_code)]

#[cfg(unix)]
mod grants;
pub mod records;
#[cfg(unix)]
pub mod service;

//! zcage's audit collector (SEC-AUD-002).
//!
//! **Unfinished.** It builds records from messages. There is no service yet: it
//! opens no socket and writes no store.

#![forbid(unsafe_code)]

pub mod records;

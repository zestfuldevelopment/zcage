//! zcage's audit store: append-only files that one user owns, and the check that
//! says what is missing from them (SEC-AUD-004, SEC-AUD-008, SEC-CFG-002).
//!
//! The format and its limits are in this crate's `README.md`. Nothing here is a
//! service. It takes records that its caller built, from the peer that its
//! caller names, and neither builds a record nor judges it against the schema.
//!
//! A store is [`check`]ed on any host, and [`check_evidence`] does the same for
//! it and the evidence that its intents name. It is written only on Unix, where its
//! folder can be synced.

#![forbid(unsafe_code)]

mod ages;
mod check;
mod evidence;
mod follows;
mod format;
mod record;
#[cfg(unix)]
mod replaced;
mod scan;
#[cfg(unix)]
mod space;
#[cfg(unix)]
mod store;

pub use ages::{Ages, Reading, STEP, ingested_at};
pub use check::{Conflict, Intent, Report, Session, check};
pub use evidence::{
    Expiries, Held, Named, Referred, check_evidence, compare, compare_listed, count, names, pieces,
    referred,
};
pub use follows::{BEGAN, Follows, Last, Previous, follows, previous, record_digest};
pub use format::{MAX_RECORD, RECORD_SCHEMA};
#[cfg(unix)]
pub use replaced::{Lock, give_back, goes_on, lock, spare};
pub use scan::{Interrupted, Short};
#[cfg(unix)]
pub use store::{Appended, Store};

/// Reads the store in `dir` without opening it for writing, hands each record to
/// `visit` with its sender, in the order of the log, and says what it holds.
pub fn read(dir: &std::path::Path, mut visit: impl FnMut(u32, &[u8])) -> Result<Report, Error> {
    Ok(check::report(&scan::scan_with(dir, &mut visit)?))
}

/// The ID of the store in `dir`, read without opening it.
pub fn identity(dir: &std::path::Path) -> Result<[u8; 16], Error> {
    scan::identity(dir)
}

use std::{fmt, io};

/// The ID of the store in `dir` and the last log position that it has given out,
/// 0 if it has given none. It is read without opening it, so nothing of it is
/// written and a collector that runs on it is not noticed.
pub fn position(dir: &std::path::Path) -> Result<([u8; 16], u64), Error> {
    let scanned = scan::scan(dir)?;
    Ok((scanned.store, scanned.next_position().saturating_sub(1)))
}

/// Why a store was not read or written.
#[derive(Debug)]
pub enum Error {
    /// Not a store, or one of another format or record version. Its bytes are
    /// left as they are (SEC-CFG-002).
    Unknown(String),
    /// It is of a known format and some of it cannot be read. Its bytes are left
    /// as they are.
    Unreadable(String),
    /// Another process has it open for writing.
    InUse,
    /// A sync failed earlier, so a later one could falsely succeed. Nothing more
    /// is written or acknowledged by this process.
    Stopped,
    /// The record is not one that this store takes. Nothing was written.
    Record(String),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Unknown(what) => write!(f, "unknown audit store: {what}"),
            Error::Unreadable(what) => write!(f, "unreadable audit store: {what}"),
            Error::InUse => f.write_str("the audit store is already open"),
            Error::Stopped => f.write_str("the audit store stopped after a failed sync"),
            Error::Record(what) => write!(f, "not a record for this store: {what}"),
            Error::Io(e) => write!(f, "the audit store: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

//! Why a request was refused.

use crate::{MAX_BYTES, MAX_NAME, MAX_RIGHTS};
use std::fmt;

/// The first fault found. It never holds text from the request, only places,
/// counts and fixed words. A place is a JSON Pointer made of defined member names
/// and list positions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    TooLarge {
        bytes: usize,
    },
    /// Not one JSON object, or a value of the wrong form.
    Malformed {
        at: String,
        problem: &'static str,
    },
    DuplicateMember,
    UnsupportedFormat,
    /// A member this version does not define. The host's facts are among them.
    UnknownMember,
    MissingMember {
        at: String,
    },
    /// The parent does not fit in 128 bits.
    ParentOutOfRange,
    /// The expiry does not fit in 64 bits.
    TimeOutOfRange,
    TooManyRights {
        at: String,
        names: usize,
    },
    RightNameTooLong {
        at: String,
        bytes: usize,
    },
}

impl Refusal {
    /// A stable name for the reason.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::TooLarge { .. } => "too_large",
            Refusal::Malformed { .. } => "malformed",
            Refusal::DuplicateMember => "duplicate_member",
            Refusal::UnsupportedFormat => "unsupported_format",
            Refusal::UnknownMember => "unknown_member",
            Refusal::MissingMember { .. } => "missing_member",
            Refusal::ParentOutOfRange => "parent_out_of_range",
            Refusal::TimeOutOfRange => "time_out_of_range",
            Refusal::TooManyRights { .. } => "too_many_rights",
            Refusal::RightNameTooLong { .. } => "right_name_too_long",
        }
    }

    /// Where the fault is, for the reasons that do not already say.
    pub fn at(&self) -> Option<&str> {
        match self {
            Refusal::Malformed { at, .. }
            | Refusal::MissingMember { at }
            | Refusal::TooManyRights { at, .. }
            | Refusal::RightNameTooLong { at, .. } => Some(at),
            _ => None,
        }
    }

    pub(crate) fn malformed(at: &str, problem: &'static str) -> Self {
        Refusal::Malformed {
            at: at.to_owned(),
            problem,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Refusal::TooLarge { bytes } => {
                write!(
                    f,
                    "the request is {bytes} bytes, and the limit is {MAX_BYTES}"
                )
            }
            Refusal::Malformed { at, problem } => {
                write!(f, "malformed request at {at:?}: {problem}")
            }
            Refusal::DuplicateMember => write!(f, "a member name is repeated"),
            Refusal::UnsupportedFormat => write!(f, "unsupported request format"),
            Refusal::UnknownMember => write!(f, "the request has an unknown member"),
            Refusal::MissingMember { at } => write!(f, "{at:?} is missing"),
            Refusal::ParentOutOfRange => write!(f, "the parent does not fit in 128 bits"),
            Refusal::TimeOutOfRange => write!(f, "the expiry does not fit in 64 bits"),
            Refusal::TooManyRights { at, names } => {
                write!(f, "{at:?} has {names} names, and the limit is {MAX_RIGHTS}")
            }
            Refusal::RightNameTooLong { at, bytes } => {
                write!(
                    f,
                    "the name at {at:?} is {bytes} bytes, and the limit is {MAX_NAME}"
                )
            }
        }
    }
}

impl std::error::Error for Refusal {}

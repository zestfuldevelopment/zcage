//! Why a document was refused.

use crate::{MAX_BYTES, MAX_RULES, Origin};
use std::fmt;

/// The first fault found, in the order of the checks. `at` is a JSON Pointer into
/// the document. Text copied from the document is shortened, and `Display`
/// escapes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// Only the owner may set policy. The document was not read.
    OriginNotOwner {
        origin: Origin,
    },
    TooLarge {
        bytes: usize,
    },
    /// Not JSON, a repeated member name, a missing member or a value of the wrong form.
    Malformed {
        at: String,
        problem: String,
    },
    UnsupportedFormat {
        format: String,
    },
    /// A member this version does not define. Ignoring it could drop a restriction.
    UnknownMember {
        at: String,
    },
    TooManyRules {
        rules: usize,
    },
    DuplicateRuleId {
        at: String,
    },
    /// The host has no subject with this name.
    UnknownSubject {
        at: String,
    },
    UnknownResourceKind {
        at: String,
        kind: String,
    },
    /// The host has no resource with this name and kind.
    UnknownResource {
        at: String,
    },
    /// The vocabulary does not define this right for this kind of resource.
    UnknownRight {
        at: String,
        right: String,
    },
}

impl Rejection {
    /// A stable name for the reason.
    pub fn code(&self) -> &'static str {
        match self {
            Rejection::OriginNotOwner { .. } => "origin_not_owner",
            Rejection::TooLarge { .. } => "too_large",
            Rejection::Malformed { .. } => "malformed",
            Rejection::UnsupportedFormat { .. } => "unsupported_format",
            Rejection::UnknownMember { .. } => "unknown_member",
            Rejection::TooManyRules { .. } => "too_many_rules",
            Rejection::DuplicateRuleId { .. } => "duplicate_rule_id",
            Rejection::UnknownSubject { .. } => "unknown_subject",
            Rejection::UnknownResourceKind { .. } => "unknown_resource_kind",
            Rejection::UnknownResource { .. } => "unknown_resource",
            Rejection::UnknownRight { .. } => "unknown_right",
        }
    }

    /// Where the fault is, for the reasons that concern one place.
    pub fn at(&self) -> Option<&str> {
        match self {
            Rejection::Malformed { at, .. }
            | Rejection::UnknownMember { at }
            | Rejection::DuplicateRuleId { at }
            | Rejection::UnknownSubject { at }
            | Rejection::UnknownResourceKind { at, .. }
            | Rejection::UnknownResource { at }
            | Rejection::UnknownRight { at, .. } => Some(at),
            Rejection::OriginNotOwner { .. }
            | Rejection::TooLarge { .. }
            | Rejection::UnsupportedFormat { .. }
            | Rejection::TooManyRules { .. } => None,
        }
    }

    pub(crate) fn malformed(at: &str, problem: impl Into<String>) -> Self {
        Rejection::Malformed {
            at: at.to_owned(),
            problem: problem.into(),
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Rejection::OriginNotOwner { origin } => {
                write!(
                    f,
                    "only the owner may set policy, and this came from {origin:?}"
                )
            }
            Rejection::TooLarge { bytes } => {
                write!(
                    f,
                    "the policy is {bytes} bytes, and the limit is {MAX_BYTES}"
                )
            }
            Rejection::Malformed { at, problem } => {
                write!(f, "malformed policy at {at:?}: {problem}")
            }
            Rejection::UnsupportedFormat { format } => {
                write!(f, "unsupported policy format {format:?}")
            }
            Rejection::UnknownMember { at } => write!(f, "unknown member at {at:?}"),
            Rejection::TooManyRules { rules } => {
                write!(
                    f,
                    "the policy has {rules} rules, and the limit is {MAX_RULES}"
                )
            }
            Rejection::DuplicateRuleId { at } => write!(f, "the rule ID at {at:?} is already used"),
            Rejection::UnknownSubject { at } => write!(f, "unknown subject at {at:?}"),
            Rejection::UnknownResourceKind { at, kind } => {
                write!(f, "unknown resource kind {kind:?} at {at:?}")
            }
            Rejection::UnknownResource { at } => write!(f, "unknown resource at {at:?}"),
            Rejection::UnknownRight { at, right } => write!(f, "unknown right {right:?} at {at:?}"),
        }
    }
}

impl std::error::Error for Rejection {}

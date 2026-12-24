//! What each decision was given and what it answered, for the audit record
//! (SEC-AUD-003). These are facts to read. Nothing can be built from them.

use crate::Unresolved;
use zcage_policy::{
    AuthorityId, Generation, Holder, PolicyRevision, Reason, ResourceId, RightSet, Timestamp,
};

/// One decision of the core. The audit writer adds the event ID.
#[non_exhaustive]
pub struct Decided {
    /// The name the input was asked for by.
    pub input: String,
    pub requester: Holder,
    /// The authority asked to delegate. No record has this ID when the resource
    /// is unresolved.
    pub parent: AuthorityId,
    pub recipient: Holder,
    pub grant_id: AuthorityId,
    /// `None` when the host could not identify the resource.
    pub resource: Option<ResourceId>,
    pub unresolved: Option<Unresolved>,
    /// Rights vocabulary 1.
    pub requested: RightSet,
    pub requested_delegable: RightSet,
    pub requested_expires_at: Timestamp,
    /// The time the core was given. `None` if there was no usable time.
    pub decided_at: Option<Timestamp>,
    pub generation: Generation,
    pub policy_revision: PolicyRevision,
    /// The owner's ID of every rule for this subject and resource.
    pub rules: Vec<String>,
    pub answer: Answer,
}

/// The core's answer.
pub enum Answer {
    /// Some or all of the rights asked for. An input with a right withheld is
    /// not in any order.
    Granted {
        held: RightSet,
        delegable: RightSet,
        withheld: RightSet,
        expires_at: Timestamp,
    },
    Denied(Reason),
}

impl Decided {
    /// Granted, with nothing withheld.
    pub fn in_full(&self) -> bool {
        matches!(&self.answer, Answer::Granted { withheld, .. } if *withheld == RightSet::none())
    }
}

impl std::fmt::Debug for Decided {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let answer = match &self.answer {
            Answer::Denied(reason) => format!("denied: {reason:?}"),
            Answer::Granted { .. } if self.in_full() => "granted".to_owned(),
            Answer::Granted { .. } => "granted in part".to_owned(),
        };
        f.debug_struct("Decided")
            .field("input", &self.input)
            .field("answer", &answer)
            .field("unresolved", &self.unresolved)
            .finish_non_exhaustive()
    }
}

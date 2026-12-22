//! The contract that `decide` is proved to meet. Every definition here is copied
//! from `docs/design/decision-contract.md`. Change both together.
#![allow(unused_imports)]
use crate::decision::*;
use crate::model::*;
use crate::rights::*;
use vstd::prelude::*;

verus! {

/// Position `i` has the only record with this ID.
pub open spec fn only_at(records: Seq<Authority>, id: AuthorityId, i: int) -> bool {
    &&& 0 <= i < records.len() && records[i].id == id
    &&& forall|j: int| 0 <= j < records.len() && (#[trigger] records[j]).id == id ==> j == i
}

/// The record with this ID, if there is exactly one.
pub open spec fn sole_record(records: Seq<Authority>, id: AuthorityId) -> Option<Authority> {
    if exists|i: int| only_at(records, id, i) {
        Some(records[choose|i: int| only_at(records, id, i)])
    } else {
        None
    }
}

pub open spec fn parent_of(s: State, q: Request) -> Option<Authority> {
    sole_record(s.authorities@, q.parent)
}

pub open spec fn in_use(s: State, id: AuthorityId) -> bool {
    exists|i: int| 0 <= i < s.authorities@.len() && (#[trigger] s.authorities@[i]).id == id
}

pub open spec fn live(a: Authority, now: Timestamp) -> bool {
    a.standing is Active && now.0 < a.expires_at.0
}

pub open spec fn well_formed(a: Authority) -> bool {
    &&& !has_unknown(a.held.0, a.resource.kind) && !has_unknown(a.delegable.0, a.resource.kind)
    &&& forall|right: Right| #[trigger] a.delegable.0.has(right) ==> a.held.0.has(right)
}

/// Every right in every rule is defined for that rule's resource.
pub open spec fn valid(policy: Policy) -> bool {
    forall|i: int| 0 <= i < policy.rules@.len() ==>
        !has_unknown((#[trigger] policy.rules@[i]).allow.0, policy.rules@[i].resource.kind)
}

/// Some rule for this subject and resource lists the right.
pub open spec fn allows(policy: Policy, subject: SubjectId, resource: ResourceId, right: Right) -> bool {
    exists|i: int| 0 <= i < policy.rules@.len()
        && (#[trigger] policy.rules@[i]).subject == subject
        && policy.rules@[i].resource == resource
        && policy.rules@[i].allow.0.has(right)
}

/// Requested, delegable by the parent and allowed by policy.
pub open spec fn in_common(s: State, q: Request, right: Right) -> bool {
    &&& q.rights.0.has(right)
    &&& parent_of(s, q) matches Some(parent) && parent.delegable.0.has(right)
    &&& s.policy matches Some(policy) && q.resource matches Some(resource)
        && allows(policy, q.recipient.subject, resource, right)
}

/// When a grant is due.
pub open spec fn grantable(s: State, q: Request) -> bool {
    &&& s.policy matches Some(policy) && valid(policy)
    &&& q.now matches Some(now) && q.resource matches Some(resource)
        && parent_of(s, q) matches Some(parent) && {
            &&& !has_unknown(q.rights.0, resource.kind) && !has_unknown(q.delegable.0, resource.kind)
            &&& parent.holder == q.requester && parent.resource == resource
            &&& well_formed(parent) && live(parent, now)
            &&& now.0 < q.expires_at.0
        }
    &&& !in_use(s, q.grant_id)
    &&& exists|right: Right| in_common(s, q, right)
}

pub open spec fn earlier(a: Timestamp, b: Timestamp) -> Timestamp {
    if a.0 <= b.0 { a } else { b }
}

/// What the grant contains.
pub open spec fn exact(s: State, q: Request, grant: Grant, withheld: WithheldRights) -> bool {
    let child = grant.authority();
    &&& forall|right: Right| #[trigger] child.held.0.has(right) <==> in_common(s, q, right)
    &&& forall|right: Right| #[trigger] child.delegable.0.has(right)
            <==> q.delegable.0.has(right) && child.held.0.has(right)
    &&& forall|right: Right| #[trigger] withheld.0.has(right)
            <==> q.rights.0.has(right) && !child.held.0.has(right)
    &&& !child.held.0.has_unrecognised() && !child.delegable.0.has_unrecognised()
    &&& !withheld.0.has_unrecognised()
    &&& child.id == q.grant_id && child.parent == Some(q.parent) && child.holder == q.recipient
    &&& Some(child.resource) == q.resource && child.standing is Active
    &&& parent_of(s, q) matches Some(parent)
        && child.expires_at == earlier(q.expires_at, parent.expires_at)
    &&& s.policy matches Some(policy) && grant.policy_revision() == policy.revision
    &&& grant.generation() == s.generation
}

pub open spec fn applies(reason: Reason, s: State, q: Request) -> bool {
    match reason {
        Reason::PolicyUnavailable => s.policy is None,
        Reason::PolicyInvalid => s.policy matches Some(policy) && !valid(policy),
        Reason::TimeUnavailable => q.now is None,
        Reason::GrantIdInUse => in_use(s, q.grant_id),
        Reason::ResourceUnresolved => q.resource is None,
        Reason::RightUnknown => q.resource matches Some(resource)
            && (has_unknown(q.rights.0, resource.kind) || has_unknown(q.delegable.0, resource.kind)),
        Reason::ParentUnknown => parent_of(s, q) is None,
        Reason::ParentNotHeld => parent_of(s, q) matches Some(parent) && parent.holder != q.requester,
        Reason::ParentResourceMismatch => parent_of(s, q) matches Some(parent)
            && q.resource matches Some(resource) && parent.resource != resource,
        Reason::ParentInvalid => parent_of(s, q) matches Some(parent) && !well_formed(parent),
        Reason::ParentTerminated => parent_of(s, q) matches Some(parent) && parent.standing is Terminated,
        Reason::ParentRevoked => parent_of(s, q) matches Some(parent) && parent.standing is Revoked,
        Reason::ParentExpired => parent_of(s, q) matches Some(parent)
            && q.now matches Some(now) && parent.expires_at.0 <= now.0,
        Reason::RequestExpired => q.now matches Some(now) && q.expires_at.0 <= now.0,
        Reason::NoCommonRights => forall|right: Right| !in_common(s, q, right),
    }
}

/// The reason applies, and none declared before it does.
pub open spec fn first_reason(reason: Reason, s: State, q: Request) -> bool {
    &&& applies(reason, s, q)
    &&& forall|other: Reason| #[trigger] applies(other, s, q) ==> reason as int <= other as int
}

pub open spec fn correct(s: State, q: Request, outcome: Outcome) -> bool {
    &&& outcome.next == s
    &&& match outcome.decision {
        Decision::Granted { grant, withheld } => grantable(s, q) && exact(s, q, grant, withheld),
        Decision::Denied(reason) => !grantable(s, q) && first_reason(reason, s, q),
    }
}

/// `new` allows nothing that `old` does not.
pub open spec fn as_tight(new: Policy, old: Policy) -> bool {
    forall|subject: SubjectId, resource: ResourceId, right: Right|
        #[trigger] allows(new, subject, resource, right) ==> allows(old, subject, resource, right)
}

} // verus!

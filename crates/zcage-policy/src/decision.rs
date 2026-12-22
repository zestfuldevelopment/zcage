//! The decision. Only this module can construct a `Grant`.
#[allow(unused_imports)]
use crate::contract::*;
use crate::model::*;
use crate::rights::*;
use vstd::prelude::*;

verus! {

/// Proof that `decide` allowed a delegation. It takes effect only once the host
/// commits it. No code outside this module can make or change one:
///
/// ```
/// use zcage_policy::*;
/// fn holder(grant: &Grant) -> Holder { grant.get_authority().holder }
/// ```
/// ```compile_fail,E0451
/// use zcage_policy::*;
/// fn build(authority: Authority, policy_revision: PolicyRevision, generation: Generation) -> Grant {
///     Grant { authority, policy_revision, generation }
/// }
/// ```
/// ```compile_fail,E0616
/// use zcage_policy::*;
/// fn change(grant: &mut Grant, authority: Authority) { grant.authority = authority; }
/// ```
/// ```compile_fail,E0507
/// use zcage_policy::*;
/// fn copy(grant: &Grant) -> Grant { *grant }
/// ```
/// ```compile_fail,E0277
/// fn is_clone<T: Clone>() {}
/// fn check() { is_clone::<zcage_policy::Grant>() }
/// ```
/// ```compile_fail,E0277
/// fn is_default<T: Default>() {}
/// fn check() { is_default::<zcage_policy::Grant>() }
/// ```
/// ```compile_fail,E0277
/// use zcage_policy::*;
/// fn convert(authority: Authority) -> Grant { authority.into() }
/// ```
pub struct Grant { authority: Authority, policy_revision: PolicyRevision, generation: Generation }

impl Grant {
    pub closed spec fn authority(self) -> Authority { self.authority }
    pub closed spec fn policy_revision(self) -> PolicyRevision { self.policy_revision }
    pub closed spec fn generation(self) -> Generation { self.generation }
}

pub enum Decision {
    Granted { grant: Grant, withheld: WithheldRights },
    Denied(Reason),
}

pub struct Outcome { pub decision: Decision, pub next: State }

/// Declared in order of precedence.
#[derive(Clone, Copy, PartialEq, Eq, Structural, Debug)]
pub enum Reason {
    PolicyUnavailable, PolicyInvalid, TimeUnavailable, GrantIdInUse,
    ResourceUnresolved, RightUnknown,
    ParentUnknown, ParentNotHeld, ParentResourceMismatch, ParentInvalid,
    ParentTerminated, ParentRevoked, ParentExpired,
    RequestExpired, NoCommonRights,
}

impl Grant {
    pub fn get_authority(&self) -> (authority: Authority)
        ensures authority == self.authority(),
    {
        self.authority
    }

    pub fn get_policy_revision(&self) -> (revision: PolicyRevision)
        ensures revision == self.policy_revision(),
    {
        self.policy_revision
    }

    pub fn get_generation(&self) -> (generation: Generation)
        ensures generation == self.generation(),
    {
        self.generation
    }
}

/// A grant holds nothing beyond what its three functions return.
pub(crate) proof fn same_contents_same_grant(a: Grant, b: Grant)
    requires
        a.authority() == b.authority(),
        a.policy_revision() == b.policy_revision(),
        a.generation() == b.generation(),
    ensures a == b,
{
}

/// Checks run in the order `Reason` declares, so the first failure is the one to
/// report.
fn judge(state: &State, request: &Request) -> (decision: Decision)
    ensures correct(*state, *request, Outcome { decision, next: *state }),
{
    let policy = match &state.policy {
        None => return Decision::Denied(Reason::PolicyUnavailable),
        Some(policy) => policy,
    };
    if !policy.is_valid() { return Decision::Denied(Reason::PolicyInvalid); }
    let now = match request.now {
        None => return Decision::Denied(Reason::TimeUnavailable),
        Some(now) => now,
    };
    if state.uses(request.grant_id) { return Decision::Denied(Reason::GrantIdInUse); }
    let resource = match request.resource {
        None => return Decision::Denied(Reason::ResourceUnresolved),
        Some(resource) => resource,
    };
    if request.rights.0.unknown_for(resource.kind) || request.delegable.0.unknown_for(resource.kind) {
        return Decision::Denied(Reason::RightUnknown);
    }
    let parent = match state.sole(request.parent) {
        None => return Decision::Denied(Reason::ParentUnknown),
        Some(parent) => parent,
    };
    if !(parent.holder == request.requester) { return Decision::Denied(Reason::ParentNotHeld); }
    if !(parent.resource == resource) { return Decision::Denied(Reason::ParentResourceMismatch); }
    if !parent.is_well_formed() { return Decision::Denied(Reason::ParentInvalid); }
    match parent.standing {
        Standing::Terminated => return Decision::Denied(Reason::ParentTerminated),
        Standing::Revoked => return Decision::Denied(Reason::ParentRevoked),
        Standing::Active => {},
    }
    if parent.expires_at.0 <= now.0 { return Decision::Denied(Reason::ParentExpired); }
    if request.expires_at.0 <= now.0 { return Decision::Denied(Reason::RequestExpired); }

    let allowed = policy.allowance(request.recipient.subject, resource);
    let held = request.rights.0.and(parent.delegable.0).and(allowed);
    if held.is_empty() {
        assert forall|right: Right| !in_common(*state, *request, right) by { assert(!held.has(right)); }
        return Decision::Denied(Reason::NoCommonRights);
    }
    assert(exists|right: Right| #[trigger] held.has(right) && in_common(*state, *request, right));
    let expires_at =
        if request.expires_at.0 <= parent.expires_at.0 { request.expires_at } else { parent.expires_at };
    let authority = Authority {
        id: request.grant_id,
        parent: Some(request.parent),
        holder: request.recipient,
        resource,
        held: HeldRights(held),
        delegable: DelegableRights(request.delegable.0.and(held)),
        expires_at,
        standing: Standing::Active,
    };
    Decision::Granted {
        grant: Grant { authority, policy_revision: policy.revision, generation: state.generation },
        withheld: WithheldRights(request.rights.0.except(held)),
    }
}

pub fn decide(state: State, request: &Request) -> (outcome: Outcome)
    ensures correct(state, *request, outcome),
{
    let decision = judge(&state, request);
    Outcome { decision, next: state }
}

} // verus!

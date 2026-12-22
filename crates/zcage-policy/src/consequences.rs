//! What follows from the contract alone, so it holds for any implementation that
//! meets it.
#![allow(unused_imports)]
use crate::contract::*;
use crate::decision::*;
use crate::model::*;
use crate::rights::*;
use vstd::prelude::*;

verus! {

/// The rule and the list of reasons describe the same inputs.
pub proof fn grant_or_reason(s: State, q: Request)
    ensures grantable(s, q) <==> forall|reason: Reason| !applies(reason, s, q),
{
    if forall|reason: Reason| !applies(reason, s, q) {
        assert(!applies(Reason::PolicyUnavailable, s, q) && !applies(Reason::PolicyInvalid, s, q));
        assert(!applies(Reason::TimeUnavailable, s, q) && !applies(Reason::GrantIdInUse, s, q));
        assert(!applies(Reason::ResourceUnresolved, s, q) && !applies(Reason::RightUnknown, s, q));
        assert(!applies(Reason::ParentUnknown, s, q) && !applies(Reason::ParentNotHeld, s, q));
        assert(!applies(Reason::ParentResourceMismatch, s, q) && !applies(Reason::ParentInvalid, s, q));
        assert(!applies(Reason::ParentTerminated, s, q) && !applies(Reason::ParentRevoked, s, q));
        assert(!applies(Reason::ParentExpired, s, q) && !applies(Reason::RequestExpired, s, q));
        assert(!applies(Reason::NoCommonRights, s, q));
    }
}

/// The contract allows exactly one outcome for each input.
pub proof fn one_outcome(s: State, q: Request, x: Outcome, y: Outcome)
    requires correct(s, q, x), correct(s, q, y),
    ensures x == y,
{
    match (x.decision, y.decision) {
        (Decision::Granted { grant: g, withheld: v }, Decision::Granted { grant: h, withheld: w }) => {
            same_rights_same_set(g.authority().held.0, h.authority().held.0);
            same_rights_same_set(g.authority().delegable.0, h.authority().delegable.0);
            same_rights_same_set(v.0, w.0);
            assert(g.authority() == h.authority());
            same_contents_same_grant(g, h);
        },
        (Decision::Denied(a), Decision::Denied(b)) => { assert(a as int == b as int); },
        _ => {},
    }
}

pub open spec fn grants_hold(outcome: Outcome, right: Right) -> bool {
    outcome.decision matches Decision::Granted { grant, .. } && grant.authority().held.0.has(right)
}

pub open spec fn grants_delegation(outcome: Outcome, right: Right) -> bool {
    outcome.decision matches Decision::Granted { grant, .. } && grant.authority().delegable.0.has(right)
}

/// SEC-POL-002: tightening a valid policy never adds a right.
pub proof fn tightening_adds_nothing(old: State, new: State, q: Request, before: Outcome, after: Outcome)
    requires
        correct(old, q, before),
        correct(new, q, after),
        new.authorities == old.authorities,
        old.policy matches Some(p) && valid(p) && (new.policy matches Some(n) ==> as_tight(n, p)),
    ensures
        forall|right: Right| #[trigger] grants_hold(after, right) ==> grants_hold(before, right),
        forall|right: Right| #[trigger] grants_delegation(after, right) ==> grants_delegation(before, right),
{
    if after.decision is Granted {
        assert forall|right: Right| in_common(new, q, right) implies in_common(old, q, right) by {}
        assert(grantable(old, q));
    }
}

/// Removing a rule, or a right from a rule, tightens a policy.
pub proof fn edits_that_tighten(new: Policy, old: Policy)
    requires
        forall|i: int| 0 <= i < new.rules@.len() ==> exists|j: int| 0 <= j < old.rules@.len() && {
            &&& (#[trigger] old.rules@[j]).subject == (#[trigger] new.rules@[i]).subject
            &&& old.rules@[j].resource == new.rules@[i].resource
            &&& forall|right: Right| #[trigger] new.rules@[i].allow.0.has(right)
                    ==> old.rules@[j].allow.0.has(right)
        },
    ensures as_tight(new, old),
{
}

pub open spec fn within(child: Authority, parent: Authority) -> bool {
    &&& child.resource == parent.resource
    &&& child.expires_at.0 <= parent.expires_at.0
    &&& forall|right: Right| #[trigger] child.held.0.has(right) ==> parent.delegable.0.has(right)
    &&& forall|right: Right| #[trigger] child.delegable.0.has(right) ==> child.held.0.has(right)
}

/// Every grant is contained in its parent and could itself be a parent.
pub proof fn child_within_parent(s: State, q: Request, outcome: Outcome)
    requires correct(s, q, outcome), outcome.decision is Granted,
    ensures
        parent_of(s, q) matches Some(parent) && within(outcome.decision->grant.authority(), parent),
        well_formed(outcome.decision->grant.authority()),
{
}

/// By induction, an authority any number of steps down stays inside the root.
pub proof fn chain_within_root(chain: Seq<Authority>, n: int)
    requires
        0 < n < chain.len(),
        forall|i: int| 0 < i < chain.len() ==> within(#[trigger] chain[i], chain[i - 1]),
    ensures
        chain[n].resource == chain[0].resource,
        chain[n].expires_at.0 <= chain[0].expires_at.0,
        forall|right: Right| #[trigger] chain[n].held.0.has(right) ==> chain[0].delegable.0.has(right),
    decreases n,
{
    assert(within(chain[n], chain[n - 1]));
    if n > 1 { chain_within_root(chain, n - 1); }
}

} // verus!

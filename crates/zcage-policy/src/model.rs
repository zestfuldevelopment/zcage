//! Identities, recorded state and the request.
#[allow(unused_imports)]
use crate::contract::*;
use crate::rights::*;
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct SubjectId(u128);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct SandboxId(u128);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct AuthorityId(u128);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct ResourceKey(u128);

#[derive(Clone, Copy, PartialEq, Eq, Structural)]
pub enum ResourceKind { FileTree, NetworkDestination, Credential, Artifact }

#[derive(Clone, Copy, PartialEq, Eq, Structural)]
pub struct ResourceId { pub kind: ResourceKind, pub key: ResourceKey }

/// The subject and the sandbox it runs in.
#[derive(Clone, Copy, PartialEq, Eq, Structural)]
pub struct Holder { pub subject: SubjectId, pub sandbox: SandboxId }

/// Milliseconds since the Unix epoch.
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct Timestamp(pub u64);

/// Identifies one snapshot of the state.
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct Generation(pub u64);

/// SHA-256 digest of the policy document.
#[derive(Clone, Copy)] pub struct PolicyRevision([u8; 32]);

#[derive(Clone, Copy, PartialEq, Eq, Structural)]
pub enum Standing { Active, Revoked, Terminated }

#[derive(Clone, Copy)]
pub struct Authority {
    pub id: AuthorityId,
    pub parent: Option<AuthorityId>,  // None for a root
    pub holder: Holder,
    pub resource: ResourceId,
    pub held: HeldRights,
    pub delegable: DelegableRights,
    pub expires_at: Timestamp,        // the first instant at which it is no longer live
    pub standing: Standing,
}

pub struct Rule { pub subject: SubjectId, pub resource: ResourceId, pub allow: AllowedRights }

pub struct Policy { pub revision: PolicyRevision, pub rules: Vec<Rule> }

pub struct State {
    pub generation: Generation,
    pub policy: Option<Policy>,       // None when no accepted policy is available
    pub authorities: Vec<Authority>,
}

pub struct Request {
    pub now: Option<Timestamp>,        // None when the host has no time it can trust
    pub requester: Holder,             // who is asking
    pub parent: AuthorityId,           // the authority to delegate from
    pub recipient: Holder,             // who would receive the grant
    pub grant_id: AuthorityId,         // a fresh ID for the grant
    pub resource: Option<ResourceId>,  // None when it could not be identified
    pub rights: RequestedRights,
    pub delegable: RequestedDelegable,
    pub expires_at: Timestamp,
}

impl SubjectId {
    pub closed spec fn raw(self) -> u128 { self.0 }

    /// Keeps every bit, so different numbers give different IDs.
    pub fn new(raw: u128) -> (id: SubjectId)
        ensures id.raw() == raw,
    {
        SubjectId(raw)
    }

    pub fn get(self) -> (raw: u128)
        ensures raw == self.raw(),
    {
        self.0
    }
}

impl SandboxId {
    pub closed spec fn raw(self) -> u128 { self.0 }

    /// Keeps every bit, so different numbers give different IDs.
    pub fn new(raw: u128) -> (id: SandboxId)
        ensures id.raw() == raw,
    {
        SandboxId(raw)
    }

    pub fn get(self) -> (raw: u128)
        ensures raw == self.raw(),
    {
        self.0
    }
}

impl AuthorityId {
    pub closed spec fn raw(self) -> u128 { self.0 }

    /// Keeps every bit, so different numbers give different IDs.
    pub fn new(raw: u128) -> (id: AuthorityId)
        ensures id.raw() == raw,
    {
        AuthorityId(raw)
    }

    pub fn get(self) -> (raw: u128)
        ensures raw == self.raw(),
    {
        self.0
    }
}

impl ResourceKey {
    pub closed spec fn raw(self) -> u128 { self.0 }

    /// Keeps every bit, so different numbers give different IDs.
    pub fn new(raw: u128) -> (id: ResourceKey)
        ensures id.raw() == raw,
    {
        ResourceKey(raw)
    }

    pub fn get(self) -> (raw: u128)
        ensures raw == self.raw(),
    {
        self.0
    }
}

impl PolicyRevision {
    pub closed spec fn raw(self) -> [u8; 32] { self.0 }

    pub fn new(sha256: [u8; 32]) -> (revision: PolicyRevision)
        ensures revision.raw() == sha256,
    {
        PolicyRevision(sha256)
    }

    pub fn get(self) -> (sha256: [u8; 32])
        ensures sha256 == self.raw(),
    {
        self.0
    }
}

impl Authority {
    /// The launcher's own authority over one resource for one session.
    pub fn root(
        id: AuthorityId, holder: Holder, resource: ResourceId, expires_at: Timestamp,
    ) -> (root: Authority)
        ensures
            root.id == id && root.holder == holder && root.resource == resource,
            root.expires_at == expires_at && root.parent is None && root.standing is Active,
            well_formed(root),
            forall|right: Right| #[trigger] root.delegable.0.has(right) <==> defined(resource.kind, right),
    {
        let all = match resource.kind {
            ResourceKind::FileTree => RightSet::none().with(Right::Read).with(Right::Write),
            _ => RightSet::none(),
        };
        Authority {
            id, parent: None, holder, resource, held: HeldRights(all), delegable: DelegableRights(all),
            expires_at, standing: Standing::Active,
        }
    }

    pub(crate) fn is_well_formed(&self) -> (b: bool)
        ensures b == well_formed(*self),
    {
        !self.held.0.unknown_for(self.resource.kind)
            && !self.delegable.0.unknown_for(self.resource.kind)
            && self.delegable.0.is_within(self.held.0)
    }
}

impl Policy {
    pub(crate) fn is_valid(&self) -> (b: bool)
        ensures b == valid(*self),
    {
        for rule in it: self.rules.iter()
            invariant forall|i: int| 0 <= i < it.index@ ==>
                !has_unknown((#[trigger] self.rules@[i]).allow.0, self.rules@[i].resource.kind),
        {
            if rule.allow.0.unknown_for(rule.resource.kind) { return false; }
        }
        true
    }

    pub(crate) fn allowance(&self, subject: SubjectId, resource: ResourceId) -> (set: RightSet)
        ensures
            !set.has_unrecognised(),
            forall|right: Right| #[trigger] set.has(right) <==> allows(*self, subject, resource, right),
    {
        let mut set = RightSet::none();
        for rule in it: self.rules.iter()
            invariant
                !set.has_unrecognised(),
                forall|right: Right| #[trigger] set.has(right) <==> exists|i: int| 0 <= i < it.index@
                    && (#[trigger] self.rules@[i]).subject == subject
                    && self.rules@[i].resource == resource
                    && self.rules@[i].allow.0.has(right),
        {
            if rule.subject == subject && rule.resource == resource { set = set.or(rule.allow.0); }
        }
        set
    }
}

impl State {
    pub(crate) fn uses(&self, id: AuthorityId) -> (b: bool)
        ensures b == in_use(*self, id),
    {
        for record in it: self.authorities.iter()
            invariant forall|i: int| 0 <= i < it.index@ ==> (#[trigger] self.authorities@[i]).id != id,
        {
            if record.id == id { return true; }
        }
        false
    }

    pub(crate) fn sole(&self, id: AuthorityId) -> (found: Option<Authority>)
        ensures found == sole_record(self.authorities@, id),
    {
        let mut found: Option<Authority> = None;
        let ghost mut at: int = -1;
        for record in it: self.authorities.iter()
            invariant
                found is None ==>
                    forall|i: int| 0 <= i < it.index@ ==> (#[trigger] self.authorities@[i]).id != id,
                found matches Some(p) ==> {
                    &&& 0 <= at < it.index@ && self.authorities@[at] == p && p.id == id
                    &&& forall|j: int| 0 <= j < it.index@ && (#[trigger] self.authorities@[j]).id == id
                            ==> j == at
                },
        {
            if record.id == id {
                if found.is_some() {
                    proof {
                        let k = it.index@ as int;
                        assert(self.authorities@[at].id == id && self.authorities@[k].id == id);
                        assert forall|i: int| !only_at(self.authorities@, id, i) by {}
                    }
                    return None;
                }
                found = Some(*record);
                proof { at = it.index@ as int; }
            }
        }
        proof {
            if found is Some { assert(only_at(self.authorities@, id, at)); }
            else { assert forall|i: int| !only_at(self.authorities@, id, i) by {} }
        }
        found
    }
}

} // verus!

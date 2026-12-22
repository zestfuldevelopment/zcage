# Authorization decision contract

**22 December 2026 · Proposed for ZB-M0 · Design only** · [Architecture](../architecture.md) · [Requirements](../requirements.md) · [Threat model](../threat-model.md) · [Verification matrix](../verification-matrix.md)

This document fixes the function that decides whether an authority may pass rights to a child. The policy core, policy loader, decision vectors and audit schema are built against it. It covers [SEC-AUTH-001](../requirements.md#sec-auth-001), [SEC-POL-002](../requirements.md#sec-pol-002) and [SEC-PLAT-001](../requirements.md#sec-plat-001).

**Pending.** The maintainer has not yet confirmed how to treat a policy that contains an unknown right. [Tightening a policy](#tightening-a-policy) gives the draft reading and what another choice would change.

## Summary

```rust
pub fn decide(state: State, request: &Request) -> Outcome
```

`State` holds the current policy and the recorded authorities. `Request` says who wants to pass which rights to whom. `Outcome` is a decision and the next state. At ZB-M0 the next state is always the state that was passed in. A grant counts only once it is [committed](#committing-a-grant).

The child receives the rights that are in all three sets:

```text
granted = requested ∩ delegable by the parent ∩ allowed by policy
```

- If only some of the requested rights are in the result, the request is granted and the outcome lists the rest as withheld.
- If the result is empty, the request is denied.
- The request is also denied if the parent is inactive, a right is unknown, an identity does not match or the host could not establish a fact. Every denial carries one reason from a closed list.

The function has no preconditions. Every input gets an answer, and the function always returns. A precondition would bind only the callers that Verus checks. An ordinary Rust caller could pass an inactive parent and still receive the rights.

The Rust definitions below are the text that Verus checked, and [Scratch proof](#scratch-proof) shows how to repeat the run. `Structural` tells Verus that `==` compares fields.

## Identities

```rust checked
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
```

The host issues every ID, and the core only compares them for equality. The one part it reads is a resource's `kind`, which selects the rights defined for it.

- A file tree is one resource. The core has no notion of a path, so a grant covers whatever the resolver exposed as that tree. A subtree is a different resource and needs its own [root authority](#root-authority).
- The host binds a subject to its project and session (SEC-AUTH-002). The core sees only the subject ID.

## Rights

Vocabulary version 1:

| Resource kind | Defined rights |
| --- | --- |
| `file_tree` | `read`: list entries, and read their contents and metadata. `write`: create, change, rename and delete entries |
| `network_destination`, `credential`, `artifact` | None yet. Every right on them is unknown, so it is denied |

- No right implies another. A backend that cannot enforce `write` without also allowing `read` must refuse the grant.
- A name never changes meaning. A new meaning gets a new name, and every addition raises the version.
- CPU time, money and other quantities are not rights. They belong to budgets (SEC-RES-003).

```rust checked
#[derive(Clone, Copy, PartialEq, Eq, Structural)]
pub enum Right { Read, Write }

#[derive(Clone, Copy, PartialEq, Eq, Structural)]
pub struct RightSet { read: bool, write: bool, unrecognised: bool }

impl RightSet {
    pub closed spec fn has(self, right: Right) -> bool {
        match right { Right::Read => self.read, Right::Write => self.write }
    }
    pub closed spec fn has_unrecognised(self) -> bool { self.unrecognised }
}

#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct RequestedRights(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct RequestedDelegable(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct HeldRights(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct DelegableRights(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct AllowedRights(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct WithheldRights(pub RightSet);

/// Vocabulary version 1.
pub open spec fn defined(kind: ResourceKind, right: Right) -> bool {
    match (kind, right) {
        (ResourceKind::FileTree, Right::Read) => true,
        (ResourceKind::FileTree, Right::Write) => true,
        _ => false,
    }
}

pub open spec fn has_unknown(set: RightSet, kind: ResourceKind) -> bool {
    set.has_unrecognised() || exists|right: Right| #[trigger] set.has(right) && !defined(kind, right)
}
```

Each set has its own type, so passing a parent's held rights where its delegable rights belong does not compile. `unrecognised` records that the source named a right outside the vocabulary. Code that decodes names must set it and never drop the name.

How the core stores a set is not part of the contract. The core must prove that adding one right adds no other, and that two sets with the same rights are equal.

## State

```rust checked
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
```

A rule lists what one subject may do with one resource. There are no deny rules and no precedence. Every rule that names the recipient and the resource counts, so order and duplicates make no difference.

Every committed change to the policy or the authorities raises `generation`. The core copies it into the grant, and [committing the grant](#committing-a-grant) depends on it.

### Root authority

A root is the launcher's own authority over one resource for one session. It has no parent. It holds, and may delegate, every right defined for that resource's kind. Only the launcher creates and holds roots, and no proof covers its choice of resource. A workload never holds one, so its rights always come from a decision that applied the current policy to that workload.

A root is not a copy of the policy. Copying it would evaluate policy a second time, outside the proof, and would keep an old revision alive. `Authority::root` in the [scratch proof](#scratch-proof) gives the exact definition.

## Request

```rust checked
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
```

A workload may influence `parent`, `rights`, `delegable` and `expires_at`. The host sets everything else. The request must hold exactly what was asked for, because the proof covers the request it is given and not the one that was meant.

A caller that lacks a time, resource or policy must pass `None`, which is denied. Passing zero for the time would make every authority look unexpired.

### Launch requests

For a launch, the launcher is the requester and its root is the parent.

- The session supervisor authenticates whoever asks for the launch, and binds them to the recipient's identity, project, session and parent (SEC-AUTH-002).
- The launcher takes the rights, delegable rights and expiry from the selected profile. The owner, or whoever asked, may narrow them and never widen them (SEC-POL-001).

The core sees neither the profile nor the narrower choice. The root holds every right, so if the launcher asks for too much, only policy limits the child. Only the owner chooses the profile ([SEC-POL-004](../requirements.md#sec-pol-004)).

## Outcome

```rust checked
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
```

Only the core can make a `Grant`. Its fields are private, and it has no default, copy or deserialization. The core provides functions that return its contents, and none that change them. Enforcement code must accept a `Grant` and nothing weaker. The type protects nothing outside the process that called the core, so a [privileged helper](#assumptions-and-unproved-callers) needs a rule of its own.

- The child expires at the requested time or with its parent, whichever is earlier.
- The child's delegable rights are those the request asked to make delegable, limited to the rights the child holds.
- `withheld` lists the requested rights that the child does not hold. A caller that needs all of them must refuse to continue when it is not empty.

### Committing a grant

A returned grant is an answer about one snapshot of the state. It becomes an authority only when the host commits it. Only a committed grant may be enforced or used as a parent.

1. In one atomic step, the committer checks that the stored generation is still the one in the grant. It then stores the state with the new authority added and the generation raised.
2. If the generation has changed, the committer discards the grant, and the request is decided again. A discarded grant is never enforced and never appears in a later state.

At ZB-M0 `next` is the state that was passed in, so the committer makes both changes itself. It must refuse if the generation is already at its maximum. From ZB-M3 `next` contains both changes, and the core denies at the maximum.

The `Grant` type does not show whether it was committed, so only the committer may pass one to enforcement.

A committed grant can expire while the generation stays the same, because time passes without a change to the state. Enforcement must check the expiry against a fresh time before each use. It must also end access that stays open, such as a mount, when the grant expires (SEC-AUTH-004). From ZB-M3 each use is a separate decision, so the core checks the expiry too.

## Denial reasons

If several reasons apply, the first in this order is reported.

| | Code | Applies when |
| --- | --- | --- |
| 1 | `policy_unavailable` | No accepted policy is available |
| 2 | `policy_invalid` | A rule lists a right that is unknown for its resource. Pending |
| 3 | `time_unavailable` | The host has no time it can trust |
| 4 | `grant_id_in_use` | The state already has an authority with the new grant's ID |
| 5 | `resource_unresolved` | The resource could not be identified |
| 6 | `right_unknown` | The request names a right that is unknown for the resource |
| 7 | `parent_unknown` | The state does not have exactly one authority with the parent's ID |
| 8 | `parent_not_held` | The requester is not the parent's holder |
| 9 | `parent_resource_mismatch` | The parent covers a different resource |
| 10 | `parent_invalid` | The parent's record has an unknown right, or a delegable right it does not hold |
| 11 | `parent_terminated` | The parent's sandbox was terminated |
| 12 | `parent_revoked` | The parent was revoked |
| 13 | `parent_expired` | The time is at or after the parent's expiry |
| 14 | `request_expired` | The time is at or after the requested expiry |
| 15 | `no_common_rights` | No right is in all three sets. An empty request and a policy with no matching rule end here |

The order runs from faults on the host's side (1 to 4), through the request (5 and 6) and the parent (7 to 13), to the result (14 and 15). Ownership comes before status, so a requester cannot learn whether someone else's authority was revoked. Codes are for the audit record. The broker decides what a workload sees.

A later milestone may insert reasons but must keep these in the same relative order.

```rust checked
/// Declared in order of precedence.
#[derive(Clone, Copy, PartialEq, Eq, Structural, Debug)]
pub enum Reason {
    PolicyUnavailable, PolicyInvalid, TimeUnavailable, GrantIdInUse,
    ResourceUnresolved, RightUnknown,
    ParentUnknown, ParentNotHeld, ParentResourceMismatch, ParentInvalid,
    ParentTerminated, ParentRevoked, ParentExpired,
    RequestExpired, NoCommonRights,
}
```

## Theorem

For every state and every request, the outcome satisfies `correct`:

```rust
pub fn decide(state: State, request: &Request) -> (outcome: Outcome)
    ensures correct(state, *request, outcome)
```

SEC-AUTH-001 speaks of a live authorized parent. A parent is **live** when it is active and strictly before its expiry. It is **authorized** when the requester holds it and it covers the requested resource.

The rule says when a grant is due and exactly what it contains. It speaks about named rights and recorded authorities, and says nothing about how the function looks them up.

```rust checked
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
```

Each reason has its own condition, stated on the inputs alone:

```rust checked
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
```

These consequences were proved from the contract alone, so they hold for any implementation that meets it:

| Consequence | Proof |
| --- | --- |
| Exactly one outcome is correct for each input. The contract leaves no room for a platform difference (SEC-PLAT-001) or for always denying | `one_outcome` |
| A grant is due exactly when no reason applies, so the rule and the list of reasons agree | `grant_or_reason` |
| A child has its parent's resource, only rights its parent may delegate, and no later expiry | `child_within_parent` |
| The same is true of any descendant and its root | `chain_within_root` |
| Tightening a valid policy never adds a right (SEC-POL-002) | `tightening_adds_nothing` |
| Removing a rule, or a right from a rule, is a tightening | `edits_that_tighten` |

The requirements map to the contract like this:

| Requirement | Covered by |
| --- | --- |
| SEC-AUTH-001, exactly the intersection | `exact` |
| SEC-AUTH-001, inactive parents | Reasons 7 and 11 to 13 |
| SEC-POL-002, unknown rights | Reasons 2, 6 and 10 |
| SEC-POL-002, unknown resources | Reasons 5, 9 and 15 |
| SEC-POL-002, failed evaluations | Reasons 1 and 3 |
| SEC-POL-002, tightening | `tightening_adds_nothing` |
| SEC-PLAT-001, resolved identities through an explicit interface | `Request::resource`, which has no path or platform type |
| SEC-PLAT-001, independence from OS and CPU | `one_outcome`, and the rule below |

Contract types use fixed-width integers. The core must not select code by platform, so one proof covers one source text on every host. The native vectors then check the compiled code.

## Tightening a policy

```rust checked
/// `new` allows nothing that `old` does not.
pub open spec fn as_tight(new: Policy, old: Policy) -> bool {
    forall|subject: SubjectId, resource: ResourceId, right: Right|
        #[trigger] allows(new, subject, resource, right) ==> allows(old, subject, resource, right)
}
```

If `old` is valid and `new` is as tight, no request gains a right to hold or delegate when `new` replaces `old` and the authorities stay the same. `new` need not be valid, because an invalid policy denies everything.

**Pending: a policy that contains an unknown right.** On the draft reading it is rejected whole. The loader refuses it (SEC-POL-001), and the core denies every request under it with `policy_invalid`.

The guarantee cannot cover an invalid `old`. Suppose a rule allows `read` and a right this version does not know, so every request is denied. Removing the unknown right tightens the policy, yet the next request for `read` is granted. The draft accepts this because the invalid policy was never in force.

The alternative is to ignore the unknown right and apply the rest. The guarantee would then cover every policy. However, a policy written for a newer version would be applied in part without anyone being told, and SEC-POL-001 says to reject it. That choice would remove `policy_invalid` and the `valid(policy)` condition. The signature and the rest of the contract would stay the same.

## Examples

A root over one file tree expires at 200. Policy lets the recipient `read` the tree. At time 100 the root's holder asks to pass on `read`, not delegable, until 150. Each row changes only what it says.

| Change | Outcome |
| --- | --- |
| None | Granted `read` until 150 |
| Ask for `write` | Denied, `no_common_rights` |
| Ask for `read` and `write`, both delegable | Granted `read`, delegable. `write` withheld |
| The parent is a child of the root that may delegate only `read`. Its holder asks for both, and policy allows both | Granted `read`. `write` withheld |
| Time 199, ask until 500 | Granted `read` until 200 |
| Time 200, ask until 500 | Denied, `parent_expired` |
| Ask for `read` and a right the vocabulary does not know | Denied, `right_unknown` |
| The recipient asks, naming the root as parent | Denied, `parent_not_held` |
| Ask for a different file tree | Denied, `parent_resource_mismatch` |
| One rule allows `read` and another `write`. Ask for both | Granted `read` and `write` |
| The policy has no rules | Denied, `no_common_rights` |
| Name a recipient that no rule mentions | Denied, `no_common_rights` |
| The root was revoked and has also expired | Denied, `parent_revoked` |

## Design choices

| Question | Choice | Reason |
| --- | --- | --- |
| Preconditions | None. Inactive parents, unknown rights and failed lookups are inputs that are denied | A precondition does not bind unverified callers |
| Missing facts | Time, resource and policy can each be `None` | Without a way to say "unknown", a caller has to invent a value, and an invented time can revive an expired authority |
| Shape | State goes in and the next state comes out, unchanged at ZB-M0. A denial never changes state at any milestone | Revocation, approvals and budgets need a state change that commits with the decision. Passing state by value leaves the caller one state to commit |
| Generation | Copied into the grant and not compared by the core | Only the caller can see whether the stored state has moved on |
| Bindings | Request, parent and rules each name the resource. The grant names holder, resource, rights, expiry, parent and policy revision | Otherwise a caller could pair one resource's authority with another's policy |
| Requester | Named in the request and checked against the parent's holder | Otherwise a workload could delegate from an authority it does not hold |
| Rule subject | Each rule names a subject as well as a resource | Otherwise a caller could pair one subject's policy with another's request |
| Grant ID | Each grant has its own ID, refused if already in use | Revocation, delegation chains and retries must be able to name one grant |
| Resource IDs | Opaque, tagged by kind and compared for equality | Path rules differ by platform and belong to the resolver |
| Parent status | Derived in the core from the record and the supplied time | The boundary instant is then inside the proof. A caller's `live` flag would not be |
| Delegation | Held and delegable rights are separate types, and a child's delegable rights stay within what it holds | One set would let every right be passed on without limit |
| Root | Holds every defined right, and is not derived from policy | Policy is then evaluated in one place, inside the proof |
| Vocabulary | Versioned, with only `read` and `write` on file trees | No requirement gives another right a meaning yet |
| Excess requests | Narrowed, with the difference reported | SEC-AUTH-001 asks for exactly the intersection |
| Policy evaluation | Inside the core, with allow rules only | Rule evaluation is where tightening can go wrong, so it has to be inside the proof |

## Assumptions and unproved callers

Nothing calls `decide` yet. The proof covers only its answer for a given input. A security claim also depends on each of these, and none of them is proved:

| Component | Assumption | If it is wrong |
| --- | --- | --- |
| Session supervisor (SEC-AUTH-002) | It authenticates whoever makes a request. `requester` and `recipient` are identities it issued, and no workload gets the launcher's | A workload can use an authority it does not hold |
| ID issuer | An ID names one thing for good. It is never reused, even after the record is removed | A revocation or an audit record can refer to the wrong thing |
| Resource resolver (SEC-PLAT-004) | An ID always means one resource, and it is the one that will be opened | A grant for one resource works on another |
| Clock ([GAP-14](../threat-model.md#gap-14)) | `now` is the current time, or `None` if the clock cannot be read or has gone backwards | A clock that is behind keeps expired authorities alive |
| Policy loader (SEC-POL-001) | The rules match the selected document, names are bound to the right IDs and unknown names are flagged | The proof holds for the wrong policy |
| Request decoder | The request holds exactly what was asked for: the chosen parent, each rights set separately, the resolved resource and the expiry. Nothing is added or extended, and unknown names are flagged | The proof holds for a request nobody made. If `read` is copied into both sets, the child may pass it on |
| State owner | The state is one complete, consistent snapshot, with only roots the launcher made and grants that were committed. Every change raises the generation | A forged record or a discarded grant can act as a parent. A missing record can hide a grant ID that is in use. A change that keeps the generation can let a grant commit after a revocation |
| Launcher | It creates roots only for resources the owner selected, and never gives one away. It asks for no more than the selected profile and any narrower choice | A child can reach another resource that policy also allows, or get more than was chosen |
| Committer | It follows [Committing a grant](#committing-a-grant), and acts only after the commit succeeds | A grant can take effect after a revocation that raced with it |
| Enforcement | It acts only on a committed `Grant`, for that holder, resource and rights. It checks the expiry against a fresh time and ends open access when the grant expires | The decision protects nothing, or access outlives the grant |
| Privileged helper ([backend decision](../decisions/0001-linux-backend.md), [GAP-05](../threat-model.md#gap-05)) | It runs in another process, so it cannot receive a `Grant`. It calls the core itself, or acts only on instructions the launcher built from a committed grant | Root gives access that no grant allows. The compiler cannot check this link |
| Every path that gives access ([GAP-10](../threat-model.md#gap-10)) | It calls `decide` | Access is given without a decision. ZB-M1 must show that launch rights come from this function |
| Audit writer (SEC-AUD-003) | It records every decision. The core does no I/O | Access is given without evidence |
| Build | The release is built from the verified source and configuration. Verus, its solver and the Rust compiler are correct. No unsafe code in the process forges a `Grant` | The proof does not describe the running code |

Known limits at ZB-M0:

- The core checks only the direct parent, so it does not see a revoked grandparent. Expiry is covered, because a child never outlives its parent. SEC-AUTH-004 closes this at ZB-M3.
- A tighter policy limits every new child, but it does not shrink the parent's recorded rights or a grant that was already committed. SEC-AUTH-003 rechecks authority at use from ZB-M3.
- A decision reads every rule and every authority, and the contract does not limit how many there are. The loader and the state owner must cap both. The request decoder must cap the number and length of right names, because records keep unknown names as received ([GAP-12](../threat-model.md#gap-12)).

## How ZB-M3 fits

Each feature adds fields and reasons. The signature of `decide` stays the same.

| Feature | What it adds | How the decision works |
| --- | --- | --- |
| Scoping at use (SEC-AUTH-003) | The request gains an action: `delegate`, as now, or `use` | A use asks for one operation under an authority the requester holds. The parent's held rights take the place of its delegable rights. The result is a `Grant` for that operation with nothing delegable |
| Revocation (SEC-AUTH-004) | A second function marks an authority revoked and raises the generation. `next` records each new child | `decide` follows `parent` links to a root and denies if any ancestor is missing or not live |
| Single-use approval (SEC-HITL-002) | State gains approvals. A use names one, with the digest of its payload | The core compares every bound field with the request and marks the approval used in `next`. If two uses race, one commits. The other finds a new generation, decides again and sees the approval used |
| Budgets (SEC-RES-003) | State gains limits and reserved amounts. A use states its maximum cost | A use with no maximum is denied. Otherwise the core checks `cost <= limit - reserved`. That cannot overflow, because every step keeps `reserved <= limit`. `next` records the reservation and the use's `grant_id`, so a retry with the same ID is denied and never charged twice |

At ZB-M3 `next` raises the generation itself, so the core must also deny when the generation is already at its maximum. A generation that did not change would let two racing uses both commit.

A policy must express "needs approval" as a second, weaker kind of permission. As a restriction, deleting the rule that demands approval would add a right and break SEC-POL-002.

## Vectors and audit records

The [audit schema](audit-schema.md#decisions) defines how a decision is recorded.

- `decision` is `granted` or `denied`. A reason is present only on a denial.
- Codes, kinds and rights use the snake_case names above. `held`, `delegable` and `withheld` are lists of right names.
- Record a right name that was not recognised exactly as it was received. The core reports only that there was one.
- The core does not report which rules matched. A record can list every rule for the recipient and the resource at that policy revision.
- Write 128-bit IDs and 64-bit values as strings in JSON, whose numbers cannot carry them exactly.
- Work out expected vector results from this document, never from the implementation.

### Rules for consumers

These apply to zcage's own components and to any other system that stores a decision.

- **A record carries no authority.** Nothing may be allowed because a record says `granted`. Access needs the `Grant` itself, returned for that request and committed. A record cannot be turned back into one.
- **A `granted` record does not show that access was given.** The grant may have been discarded, expired or been revoked. The [launch record](audit-schema.md#launch-requests) names the decision it acted on.
- **Refer to one decision by its audit record's `event_id`.** `request_id` links every decision made for one request, because a request can be decided again. `grant_id` names the authority, and several decisions can carry the same one. The core returns no decision ID, because it could only copy one that the host already has.
- **Treat a stored `event_id`, policy revision, generation and reason code as opaque.** Keep them as received, and decide nothing from them.

## Scratch proof

Run this from the repository root. It joins the `checked` blocks of this file, verifies them and runs the examples.

```sh
d=$(mktemp -d)
{ echo 'use vstd::prelude::*; verus! {'
  awk '/^```rust checked/{f=1;next} /^```/{f=0} f' docs/design/decision-contract.md
} > "$d/contract.rs"
(cd "$d" && verus --no-cheating --compile contract.rs && ./contract)
```

**Result on 22 December 2026:** `84 verified, 0 errors`, and all 25 examples matched. Together the examples reach every denial reason. The run used Verus 0.2026.12.20.7c69201 with its bundled Z3 4.16.0 and Rust 1.100.1, on Linux ARM64 only.

The scratch implementation was then broken in 26 ways, one at a time. Each one compiled, failed verification and changed the result of at least one example:

- Drop the requested, parent or policy term, or use the parent's held rights as its delegable rights.
- Skip the check on the holder, resource, standing, expiry, parent record, requested rights, policy or grant ID.
- Accept a parent at its expiry instant.
- Always deny, give an expired parent the wrong reason, or report expiry before revocation.
- Let the child delegate more than it holds, or outlive its parent.
- Omit the withheld rights, fix the generation or change the state.
- Allow everything when the policy has no rules, count only the first matching rule, or count rules for another subject.
- Use the first of two records with one ID, or store two rights in one place.

The changed examples are the direct evidence. The contract allows one outcome for each input, so code that gives a different one breaks it. Of the proof failures, 24 were on a stated postcondition. The other two stopped first at a proof step inside the scratch code: allowing everything when there are no rules, and counting rules for another subject.

A change to the contract's own meaning also fails. `decide` meets the contract and `one_outcome` allows one answer for each input, so a contract that means something else breaks one of the two. As a check, 48 single changes were made to it: dropping one condition, moving the expiry boundary, reading a missing time as zero, or making one reason never apply. All but one failed verification. The exception drops `!grantable` from `correct`, which `first_reason` implies. It stays because it states the rule directly.

Code outside the core was compiled against the same types. Code that uses a grant returned by `decide` compiles. Nine attempts to get one another way do not: building it, building it from another grant, taking a default, copying, cloning, changing its rights, changing its expiry, converting a stored `Authority` and parsing text.

This shows that the theorem can be proved and that it rejects these mistakes. It is not evidence for the production core, which does not exist yet, so the matrix rows stay Pending.

`--no-cheating` accepts two attributes that would hide a gap. `#[verifier::exec_allows_no_decreases_clause]` turns off the check that the function returns, and `#[verifier::external]` skips an item without a message. The scratch code uses neither, and the [proof gate](../../ci/README.md) rejects both. The contract and the scratch code up to the examples pass the gate's source rules, so the production core can use these definitions without an exception.

<details>
<summary>Scratch implementation, proofs and examples</summary>

```rust checked
// ---- Scratch implementation ----

impl RightSet {
    pub fn none() -> (set: RightSet)
        ensures !set.has_unrecognised(), forall|right: Right| !set.has(right),
    {
        RightSet { read: false, write: false, unrecognised: false }
    }

    /// Adds this right and no other. Fails to verify if two rights share storage.
    pub fn with(self, right: Right) -> (set: RightSet)
        ensures
            set.has_unrecognised() == self.has_unrecognised(),
            forall|other: Right| #[trigger] set.has(other) <==> self.has(other) || other == right,
    {
        match right {
            Right::Read => RightSet { read: true, ..self },
            Right::Write => RightSet { write: true, ..self },
        }
    }

    /// Records that the source named a right outside the vocabulary.
    pub fn with_unrecognised(self) -> (set: RightSet)
        ensures set.has_unrecognised(), forall|right: Right| #[trigger] set.has(right) <==> self.has(right),
    {
        RightSet { unrecognised: true, ..self }
    }

    fn unknown_for(self, kind: ResourceKind) -> (unknown: bool)
        ensures unknown == has_unknown(self, kind),
    {
        assert(self.has(Right::Read) == self.read && self.has(Right::Write) == self.write);
        match kind {
            ResourceKind::FileTree => self.unrecognised,
            _ => self.unrecognised || self.read || self.write,
        }
    }

    fn is_empty(self) -> (empty: bool)
        ensures empty <==> forall|right: Right| !self.has(right),
    {
        assert(self.has(Right::Read) == self.read && self.has(Right::Write) == self.write);
        !self.read && !self.write
    }

    fn and(self, other: RightSet) -> (set: RightSet)
        ensures
            !set.has_unrecognised(),
            forall|right: Right| #[trigger] set.has(right) <==> self.has(right) && other.has(right),
    {
        RightSet { read: self.read && other.read, write: self.write && other.write, unrecognised: false }
    }

    fn or(self, other: RightSet) -> (set: RightSet)
        ensures
            !set.has_unrecognised(),
            forall|right: Right| #[trigger] set.has(right) <==> self.has(right) || other.has(right),
    {
        RightSet { read: self.read || other.read, write: self.write || other.write, unrecognised: false }
    }

    fn is_within(self, other: RightSet) -> (b: bool)
        ensures b <==> forall|right: Right| #[trigger] self.has(right) ==> other.has(right),
    {
        assert(self.has(Right::Read) == self.read && self.has(Right::Write) == self.write);
        assert(other.has(Right::Read) == other.read && other.has(Right::Write) == other.write);
        (!self.read || other.read) && (!self.write || other.write)
    }

    fn except(self, other: RightSet) -> (set: RightSet)
        ensures
            !set.has_unrecognised(),
            forall|right: Right| #[trigger] set.has(right) <==> self.has(right) && !other.has(right),
    {
        RightSet { read: self.read && !other.read, write: self.write && !other.write, unrecognised: false }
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

    fn is_well_formed(&self) -> (b: bool)
        ensures b == well_formed(*self),
    {
        !self.held.0.unknown_for(self.resource.kind)
            && !self.delegable.0.unknown_for(self.resource.kind)
            && self.delegable.0.is_within(self.held.0)
    }
}

impl Policy {
    fn is_valid(&self) -> (b: bool)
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

    fn allowance(&self, subject: SubjectId, resource: ResourceId) -> (set: RightSet)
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
    fn uses(&self, id: AuthorityId) -> (b: bool)
        ensures b == in_use(*self, id),
    {
        for record in it: self.authorities.iter()
            invariant forall|i: int| 0 <= i < it.index@ ==> (#[trigger] self.authorities@[i]).id != id,
        {
            if record.id == id { return true; }
        }
        false
    }

    fn sole(&self, id: AuthorityId) -> (found: Option<Authority>)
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

// ---- Consequences ----

/// The rule and the list of reasons describe the same inputs.
proof fn grant_or_reason(s: State, q: Request)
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

/// Storage distinguishes every set of rights.
proof fn same_rights_same_set(a: RightSet, b: RightSet)
    requires
        a.has_unrecognised() == b.has_unrecognised(),
        forall|right: Right| #[trigger] a.has(right) <==> b.has(right),
    ensures a == b,
{
    assert(a.has(Right::Read) == b.has(Right::Read) && a.has(Right::Write) == b.has(Right::Write));
}

/// The contract allows exactly one outcome for each input.
proof fn one_outcome(s: State, q: Request, x: Outcome, y: Outcome)
    requires correct(s, q, x), correct(s, q, y),
    ensures x == y,
{
    match (x.decision, y.decision) {
        (Decision::Granted { grant: g, withheld: v }, Decision::Granted { grant: h, withheld: w }) => {
            same_rights_same_set(g.authority().held.0, h.authority().held.0);
            same_rights_same_set(g.authority().delegable.0, h.authority().delegable.0);
            same_rights_same_set(v.0, w.0);
            assert(g.authority() == h.authority());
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
proof fn tightening_adds_nothing(old: State, new: State, q: Request, before: Outcome, after: Outcome)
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
proof fn edits_that_tighten(new: Policy, old: Policy)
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
proof fn child_within_parent(s: State, q: Request, outcome: Outcome)
    requires correct(s, q, outcome), outcome.decision is Granted,
    ensures
        parent_of(s, q) matches Some(parent) && within(outcome.decision->grant.authority(), parent),
        well_formed(outcome.decision->grant.authority()),
{
}

/// By induction, an authority any number of steps down stays inside the root.
proof fn chain_within_root(chain: Seq<Authority>, n: int)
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

// ---- Examples. Expected results were written from the contract. ----

fn names(set: RightSet) -> String {
    let mut out = vec![];
    if set.read { out.push("read"); }
    if set.write { out.push("write"); }
    if out.is_empty() { "none".into() } else { out.join("+") }
}

fn show(o: &Outcome) -> String {
    match &o.decision {
        Decision::Denied(reason) => format!("{reason:?}"),
        Decision::Granted { grant: Grant { authority: a, generation, .. }, withheld } => format!(
            "hold {}, delegate {}, withheld {}, until {}, generation {}",
            names(a.held.0), names(a.delegable.0), names(withheld.0), a.expires_at.0, generation.0
        ),
    }
}

fn main() {
    let who = |n| Holder { subject: SubjectId(n), sandbox: SandboxId(n) };
    let tree = |n| ResourceId { kind: ResourceKind::FileTree, key: ResourceKey(n) };
    let credential = ResourceId { kind: ResourceKind::Credential, key: ResourceKey(7) };
    let none = RightSet::none();
    let (r, w) = (none.with(Right::Read), none.with(Right::Write));
    let (rw, odd) = (r.with(Right::Write), r.with_unrecognised());
    let root = Authority::root(AuthorityId(10), who(1), tree(7), Timestamp(200));
    let child = Authority {
        id: AuthorityId(12),
        parent: Some(root.id),
        holder: who(4),
        delegable: DelegableRights(r),
        ..root
    };
    let revoked = Authority { standing: Standing::Revoked, expires_at: Timestamp(50), ..root };
    // A record that neither the launcher nor the core would make.
    let malformed = Authority { held: HeldRights(r), ..root };
    let base = || Request {
        now: Some(Timestamp(100)),
        requester: who(1),
        parent: AuthorityId(10),
        recipient: who(2),
        grant_id: AuthorityId(11),
        resource: Some(tree(7)),
        rights: RequestedRights(r),
        delegable: RequestedDelegable(none),
        expires_at: Timestamp(150),
    };
    let both = || Request { rights: RequestedRights(rw), ..base() };
    // `rules` holds what each rule allows the recipient on the tree.
    let run = |authorities: Vec<Authority>, rules: Option<Vec<RightSet>>, q: Request| {
        let rule = |allow| Rule { subject: SubjectId(2), resource: tree(7), allow: AllowedRights(allow) };
        let policy = rules.map(|allow| Policy {
            revision: PolicyRevision([0; 32]),
            rules: allow.into_iter().map(rule).collect(),
        });
        let count = authorities.len();
        let o = decide(State { generation: Generation(5), policy, authorities }, &q);
        let same = o.next.generation == Generation(5) && o.next.authorities.len() == count;
        if same { show(&o) } else { "state changed".into() }
    };
    let ask = |q| run(vec![root], Some(vec![r]), q);
    let under = |parent| run(vec![parent], Some(vec![r]), base());
    let cases = [
        (ask(base()), "hold read, delegate none, withheld none, until 150, generation 5"),
        (ask(Request { rights: RequestedRights(w), ..base() }), "NoCommonRights"),
        (ask(Request { delegable: RequestedDelegable(rw), ..both() }),
            "hold read, delegate read, withheld write, until 150, generation 5"),
        (run(vec![root, child], Some(vec![rw]), Request { requester: who(4), parent: child.id, ..both() }),
            "hold read, delegate none, withheld write, until 150, generation 5"),
        (run(vec![root], Some(vec![r, w]), both()),
            "hold read+write, delegate none, withheld none, until 150, generation 5"),
        (run(vec![root], Some(vec![]), base()), "NoCommonRights"),
        (ask(Request { now: Some(Timestamp(199)), expires_at: Timestamp(500), ..base() }),
            "hold read, delegate none, withheld none, until 200, generation 5"),
        (ask(Request { now: Some(Timestamp(200)), expires_at: Timestamp(500), ..base() }), "ParentExpired"),
        (ask(Request { now: Some(Timestamp(150)), ..base() }), "RequestExpired"),
        (ask(Request { now: None, ..base() }), "TimeUnavailable"),
        (ask(Request { resource: None, ..base() }), "ResourceUnresolved"),
        (ask(Request { rights: RequestedRights(odd), ..base() }), "RightUnknown"),
        (ask(Request { delegable: RequestedDelegable(odd), ..base() }), "RightUnknown"),
        (ask(Request { resource: Some(credential), ..base() }), "RightUnknown"),
        (ask(Request { grant_id: AuthorityId(10), ..base() }), "GrantIdInUse"),
        (ask(Request { parent: AuthorityId(99), ..base() }), "ParentUnknown"),
        (run(vec![root, root], Some(vec![r]), base()), "ParentUnknown"),
        (ask(Request { requester: who(2), ..base() }), "ParentNotHeld"),
        (ask(Request { resource: Some(tree(8)), ..base() }), "ParentResourceMismatch"),
        (ask(Request { recipient: who(3), ..base() }), "NoCommonRights"),
        (under(malformed), "ParentInvalid"),
        (under(Authority { standing: Standing::Terminated, ..root }), "ParentTerminated"),
        (under(revoked), "ParentRevoked"),
        (run(vec![root], None, base()), "PolicyUnavailable"),
        (run(vec![root], Some(vec![odd]), base()), "PolicyInvalid"),
    ];
    for (i, (got, want)) in cases.iter().enumerate() {
        println!("{} {:2} {got}", if got == want { "ok  " } else { "FAIL" }, i + 1);
    }
    assert!(cases.iter().all(|(got, want)| got == want));
}
```

</details>

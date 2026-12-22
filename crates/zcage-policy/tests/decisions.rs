//! The compiled function on the examples in `docs/design/decision-contract.md`.
//! Expected results come from that document, not from the code. The proof covers
//! every input. These show that the ordinary build gives the same answers.

use zcage_policy::*;

const NONE: &[Right] = &[];
const READ: &[Right] = &[Right::Read];
const WRITE: &[Right] = &[Right::Write];
const BOTH: &[Right] = &[Right::Read, Right::Write];

fn set(rights: &[Right]) -> RightSet {
    rights
        .iter()
        .fold(RightSet::none(), |set, right| set.with(*right))
}

fn who(n: u128) -> Holder {
    Holder {
        subject: SubjectId::new(n),
        sandbox: SandboxId::new(n),
    }
}

fn tree(n: u128) -> ResourceId {
    ResourceId {
        kind: ResourceKind::FileTree,
        key: ResourceKey::new(n),
    }
}

/// The launcher's authority over the tree, until 200.
fn root() -> Authority {
    Authority::root(AuthorityId::new(10), who(1), tree(7), Timestamp(200))
}

/// At 100, the root's holder asks to pass on `read`, not delegable, until 150.
fn ask() -> Request {
    Request {
        now: Some(Timestamp(100)),
        requester: who(1),
        parent: AuthorityId::new(10),
        recipient: who(2),
        grant_id: AuthorityId::new(11),
        resource: Some(tree(7)),
        rights: RequestedRights(set(READ)),
        delegable: RequestedDelegable(RightSet::none()),
        expires_at: Timestamp(150),
    }
}

fn ask_for(rights: &[Right]) -> Request {
    Request {
        rights: RequestedRights(set(rights)),
        ..ask()
    }
}

/// One rule per entry, each for the recipient on the tree.
fn policy(rules: &[RightSet]) -> Option<Policy> {
    let rule = |allow: &RightSet| Rule {
        subject: SubjectId::new(2),
        resource: tree(7),
        allow: AllowedRights(*allow),
    };
    Some(Policy {
        revision: PolicyRevision::new([9; 32]),
        rules: rules.iter().map(rule).collect(),
    })
}

fn run(authorities: &[Authority], policy: Option<Policy>, request: &Request) -> Decision {
    let state = State {
        generation: Generation(5),
        policy,
        authorities: authorities.to_vec(),
    };
    let outcome = decide(state, request);
    assert!(outcome.next.generation == Generation(5));
    assert_eq!(outcome.next.authorities.len(), authorities.len());
    outcome.decision
}

#[track_caller]
fn denied(authorities: &[Authority], policy: Option<Policy>, request: &Request, want: Reason) {
    match run(authorities, policy, request) {
        Decision::Denied(reason) => assert_eq!(reason, want),
        Decision::Granted { .. } => panic!("granted, expected {want:?}"),
    }
}

/// Checks the whole grant, not only its rights.
#[track_caller]
fn granted(
    authorities: &[Authority],
    policy: Option<Policy>,
    request: &Request,
    (held, delegable, withheld): (&[Right], &[Right], &[Right]),
    expires_at: u64,
) {
    let (grant, left_out) = match run(authorities, policy, request) {
        Decision::Granted { grant, withheld } => (grant, withheld),
        Decision::Denied(reason) => panic!("denied with {reason:?}"),
    };
    let child = grant.get_authority();
    assert!(child.held.0 == set(held), "held");
    assert!(child.delegable.0 == set(delegable), "delegable");
    assert!(left_out.0 == set(withheld), "withheld");
    assert!(child.expires_at == Timestamp(expires_at), "expiry");
    assert!(child.id == request.grant_id && child.parent == Some(request.parent));
    assert!(child.holder == request.recipient && Some(child.resource) == request.resource);
    assert!(child.standing == Standing::Active);
    assert!(grant.get_generation() == Generation(5));
    assert_eq!(grant.get_policy_revision().get(), [9; 32]);
}

#[test]
fn sec_auth_001_allowed_read_is_granted() {
    granted(
        &[root()],
        policy(&[set(READ)]),
        &ask(),
        (READ, NONE, NONE),
        150,
    );
}

#[test]
fn sec_auth_001_write_outside_policy_is_denied() {
    denied(
        &[root()],
        policy(&[set(READ)]),
        &ask_for(WRITE),
        Reason::NoCommonRights,
    );
}

#[test]
fn sec_auth_001_inactive_parent_is_denied() {
    let read = || policy(&[set(READ)]);
    let revoked = Authority {
        standing: Standing::Revoked,
        ..root()
    };
    denied(&[revoked], read(), &ask(), Reason::ParentRevoked);
    let terminated = Authority {
        standing: Standing::Terminated,
        ..root()
    };
    denied(&[terminated], read(), &ask(), Reason::ParentTerminated);
    // Revocation is reported even when the parent has expired as well.
    let both = Authority {
        expires_at: Timestamp(50),
        ..revoked
    };
    denied(&[both], read(), &ask(), Reason::ParentRevoked);
}

#[test]
fn sec_auth_001_expiry_is_exact() {
    let at = |now| Request {
        now: Some(Timestamp(now)),
        expires_at: Timestamp(500),
        ..ask()
    };
    let read = || policy(&[set(READ)]);
    granted(&[root()], read(), &at(199), (READ, NONE, NONE), 200);
    denied(&[root()], read(), &at(200), Reason::ParentExpired);
    let own_expiry = Request {
        now: Some(Timestamp(150)),
        ..ask()
    };
    denied(&[root()], read(), &own_expiry, Reason::RequestExpired);
}

#[test]
fn sec_auth_001_excess_rights_are_withheld() {
    let delegable = Request {
        delegable: RequestedDelegable(set(BOTH)),
        ..ask_for(BOTH)
    };
    granted(
        &[root()],
        policy(&[set(READ)]),
        &delegable,
        (READ, READ, WRITE),
        150,
    );

    // The parent holds both rights but may pass on only `read`.
    let child = Authority {
        id: AuthorityId::new(12),
        parent: Some(root().id),
        holder: who(4),
        delegable: DelegableRights(set(READ)),
        ..root()
    };
    let from_child = Request {
        requester: who(4),
        parent: child.id,
        ..ask_for(BOTH)
    };
    granted(
        &[root(), child],
        policy(&[set(BOTH)]),
        &from_child,
        (READ, NONE, WRITE),
        150,
    );
}

#[test]
fn sec_auth_001_parent_must_match_the_request() {
    let read = || policy(&[set(READ)]);
    let other_holder = Request {
        requester: who(2),
        ..ask()
    };
    denied(&[root()], read(), &other_holder, Reason::ParentNotHeld);
    let other_tree = Request {
        resource: Some(tree(8)),
        ..ask()
    };
    denied(
        &[root()],
        read(),
        &other_tree,
        Reason::ParentResourceMismatch,
    );
    let missing = Request {
        parent: AuthorityId::new(99),
        ..ask()
    };
    denied(&[root()], read(), &missing, Reason::ParentUnknown);
    denied(&[root(), root()], read(), &ask(), Reason::ParentUnknown);
    let reused = Request {
        grant_id: AuthorityId::new(10),
        ..ask()
    };
    denied(&[root()], read(), &reused, Reason::GrantIdInUse);
    // Neither the launcher nor the core makes a record like this.
    let malformed = Authority {
        held: HeldRights(set(READ)),
        ..root()
    };
    denied(&[malformed], read(), &ask(), Reason::ParentInvalid);
}

#[test]
fn sec_pol_002_rules_combine_and_nothing_else_is_allowed() {
    let rules = policy(&[set(READ), set(WRITE)]);
    granted(&[root()], rules, &ask_for(BOTH), (BOTH, NONE, NONE), 150);
    denied(&[root()], policy(&[]), &ask(), Reason::NoCommonRights);
    let unnamed = Request {
        recipient: who(3),
        ..ask()
    };
    denied(
        &[root()],
        policy(&[set(READ)]),
        &unnamed,
        Reason::NoCommonRights,
    );
}

#[test]
fn sec_pol_002_unknown_rights_are_denied() {
    let read = || policy(&[set(READ)]);
    let odd = set(READ).with_unrecognised();
    let requested = Request {
        rights: RequestedRights(odd),
        ..ask()
    };
    denied(&[root()], read(), &requested, Reason::RightUnknown);
    let delegable = Request {
        delegable: RequestedDelegable(odd),
        ..ask()
    };
    denied(&[root()], read(), &delegable, Reason::RightUnknown);
    // No right is defined for a credential yet, so `read` is unknown there.
    let credential = ResourceId {
        kind: ResourceKind::Credential,
        key: ResourceKey::new(7),
    };
    let on_credential = Request {
        resource: Some(credential),
        ..ask()
    };
    denied(&[root()], read(), &on_credential, Reason::RightUnknown);
    // One unknown right refuses the whole policy, `read` included.
    denied(&[root()], policy(&[odd]), &ask(), Reason::PolicyInvalid);
}

#[test]
fn sec_pol_002_missing_facts_are_denied() {
    let read = || policy(&[set(READ)]);
    denied(&[root()], None, &ask(), Reason::PolicyUnavailable);
    denied(
        &[root()],
        read(),
        &Request { now: None, ..ask() },
        Reason::TimeUnavailable,
    );
    denied(
        &[root()],
        read(),
        &Request {
            resource: None,
            ..ask()
        },
        Reason::ResourceUnresolved,
    );
}

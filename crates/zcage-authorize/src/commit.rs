//! Changes to the state, and the commit step of the decision contract.

use zcage_policy::{Authority, Generation, Grant, Request, State};

/// Why a grant did not become an authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCommitted {
    /// The grant answers another request.
    OtherRequest,
    /// The state changed after the decision.
    StateChanged,
    /// The generation cannot be raised again.
    GenerationExhausted,
}

/// Every change to the state raises the generation.
pub(crate) fn add(state: &mut State, authority: Authority) -> Result<(), NotCommitted> {
    let next = state
        .generation
        .0
        .checked_add(1)
        .ok_or(NotCommitted::GenerationExhausted)?;
    state.authorities.push(authority);
    state.generation = Generation(next);
    Ok(())
}

/// Stores the grant's authority if it answers `request` and the state is still
/// the one it was decided on. The grant is used up either way.
pub(crate) fn commit(
    state: &mut State,
    request: &Request,
    grant: Grant,
) -> Result<Authority, NotCommitted> {
    let authority = grant.get_authority();
    let answers = authority.id == request.grant_id
        && authority.holder == request.recipient
        && authority.parent == Some(request.parent)
        && Some(authority.resource) == request.resource;
    if !answers {
        return Err(NotCommitted::OtherRequest);
    }
    if grant.get_generation() != state.generation {
        return Err(NotCommitted::StateChanged);
    }
    add(state, authority)?;
    Ok(authority)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcage_policy::{
        AllowedRights, AuthorityId, Decision, Holder, Policy, PolicyRevision, RequestedDelegable,
        RequestedRights, ResourceId, ResourceKey, ResourceKind, Right, RightSet, Rule, SandboxId,
        SubjectId, Timestamp, decide,
    };

    fn holder(n: u128) -> Holder {
        Holder {
            subject: SubjectId::new(n),
            sandbox: SandboxId::new(n),
        }
    }

    fn request(grant_id: u128) -> Request {
        Request {
            now: Some(Timestamp(1)),
            requester: holder(1),
            parent: AuthorityId::new(10),
            recipient: holder(2),
            grant_id: AuthorityId::new(grant_id),
            resource: Some(resource()),
            rights: RequestedRights(RightSet::none().with(Right::Read)),
            delegable: RequestedDelegable(RightSet::none()),
            expires_at: Timestamp(100),
        }
    }

    fn resource() -> ResourceId {
        ResourceId {
            kind: ResourceKind::FileTree,
            key: ResourceKey::new(7),
        }
    }

    fn state() -> State {
        let mut state = State {
            generation: Generation(0),
            policy: Some(Policy {
                revision: PolicyRevision::new([0; 32]),
                rules: vec![Rule {
                    subject: SubjectId::new(2),
                    resource: resource(),
                    allow: AllowedRights(RightSet::none().with(Right::Read)),
                }],
            }),
            authorities: Vec::new(),
        };
        let root = Authority::root(AuthorityId::new(10), holder(1), resource(), Timestamp(100));
        add(&mut state, root).unwrap();
        state
    }

    fn granted(state: State, request: &Request) -> (State, Grant) {
        let outcome = decide(state, request);
        match outcome.decision {
            Decision::Granted { grant, .. } => (outcome.next, grant),
            Decision::Denied(reason) => panic!("denied: {reason:?}"),
        }
    }

    fn unchanged(state: &State) -> bool {
        state.generation.0 == 1 && state.authorities.len() == 1
    }

    #[test]
    fn a_grant_is_stored_once_and_raises_the_generation() {
        let request = request(20);
        let (mut state, grant) = granted(state(), &request);
        assert!(unchanged(&state), "a decision alone stores nothing");
        let authority = commit(&mut state, &request, grant).unwrap();
        assert!(authority.id == request.grant_id);
        assert_eq!((state.generation.0, state.authorities.len()), (2, 2));
    }

    #[test]
    fn a_grant_for_an_earlier_request_is_refused() {
        let (state, earlier) = granted(state(), &request(20));
        let mut state = state;
        let refused = commit(&mut state, &request(21), earlier);
        assert_eq!(refused.err(), Some(NotCommitted::OtherRequest));
        assert!(unchanged(&state));
    }

    #[test]
    fn a_grant_decided_before_the_state_changed_is_refused() {
        let request = request(20);
        let (mut state, grant) = granted(state(), &request);
        state.generation = Generation(2);
        let refused = commit(&mut state, &request, grant);
        assert_eq!(refused.err(), Some(NotCommitted::StateChanged));
        assert_eq!(state.authorities.len(), 1);
    }

    #[test]
    fn a_generation_that_cannot_rise_stores_nothing() {
        let request = request(20);
        let mut start = state();
        start.generation = Generation(u64::MAX);
        let (mut state, grant) = granted(start, &request);
        let refused = commit(&mut state, &request, grant);
        assert_eq!(refused.err(), Some(NotCommitted::GenerationExhausted));
        assert_eq!(state.authorities.len(), 1);
    }
}

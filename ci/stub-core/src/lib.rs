//! Fixture for the proof gate. This is NOT the zcage authorization core and
//! proves nothing about zcage. It has just enough of a delegation rule for each
//! deliberate break under `ci/proofs/stub-core/mutants/` to remove something.
use vstd::prelude::*;

verus! {

pub const KNOWN: u8 = 0b11;

#[derive(Clone, Copy, PartialEq, Eq, Structural)]
pub enum Reason {
    Granted,
    ParentInactive,
    ResourceMismatch,
    UnknownRight,
    EmptyIntersection,
}

pub struct Request {
    pub resource: u64,
    pub rights: u8,
}

pub struct Parent {
    pub live: bool,
    pub resource: u64,
    pub held: u8,
    pub delegable: u8,
}

pub struct Policy {
    pub resource: u64,
    pub rights: u8,
}

pub struct Decision {
    pub rights: u8,
    pub reason: Reason,
}

pub open spec fn known(q: Request, p: Parent, a: Policy) -> bool {
    q.rights & !KNOWN == 0 && p.held & !KNOWN == 0 && p.delegable & !KNOWN == 0 && a.rights & !KNOWN == 0
}

pub open spec fn expected_reason(q: Request, p: Parent, a: Policy) -> Reason {
    if !p.live {
        Reason::ParentInactive
    } else if q.resource != p.resource || q.resource != a.resource {
        Reason::ResourceMismatch
    } else if !known(q, p, a) {
        Reason::UnknownRight
    } else if q.rights & p.delegable & a.rights == 0 {
        Reason::EmptyIntersection
    } else {
        Reason::Granted
    }
}

pub open spec fn expected_rights(q: Request, p: Parent, a: Policy) -> u8 {
    if expected_reason(q, p, a) == Reason::Granted {
        q.rights & p.delegable & a.rights
    } else {
        0u8
    }
}

pub fn decide(q: Request, p: Parent, a: Policy) -> (d: Decision)
    ensures
        d.rights == expected_rights(q, p, a),
        d.reason == expected_reason(q, p, a),
{
    if !p.live {
        return Decision { rights: 0, reason: Reason::ParentInactive };
    }
    if q.resource != p.resource || q.resource != a.resource {
        return Decision { rights: 0, reason: Reason::ResourceMismatch };
    }
    if q.rights & !KNOWN != 0 || p.held & !KNOWN != 0 || p.delegable & !KNOWN != 0 || a.rights & !KNOWN != 0 {
        return Decision { rights: 0, reason: Reason::UnknownRight };
    }
    let granted = q.rights & p.delegable & a.rights;
    if granted == 0 {
        Decision { rights: 0, reason: Reason::EmptyIntersection }
    } else {
        Decision { rights: granted, reason: Reason::Granted }
    }
}

} // verus!

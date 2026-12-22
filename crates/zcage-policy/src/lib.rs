//! Decides whether an authority may pass rights to a child (SEC-AUTH-001,
//! SEC-POL-002, SEC-PLAT-001).
//!
//! `decide` is the only way to obtain a `Grant`. It is proved to meet `correct`
//! in `contract`, which is `docs/design/decision-contract.md` in Verus. The
//! README beside this crate lists what the proof assumes.
//!
//! The crate does no I/O and reads no clock, path or environment. The host
//! supplies resolved identities and the time.
#![forbid(unsafe_code)]

pub mod consequences;
pub mod contract;
mod decision;
mod model;
mod rights;
mod seal;

pub use decision::{decide, Decision, Grant, Outcome, Reason};
pub use model::{
    Authority, AuthorityId, Generation, Holder, Policy, PolicyRevision, Request, ResourceId,
    ResourceKey, ResourceKind, Rule, SandboxId, Standing, State, SubjectId, Timestamp,
};
pub use rights::{
    AllowedRights, DelegableRights, HeldRights, RequestedDelegable, RequestedRights, Right,
    RightSet, WithheldRights,
};

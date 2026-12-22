//! Tests that only the core can make a `Grant` (SEC-AUTH-005). This module holds
//! documentation tests and no code.
//!
//! A `compile_fail` example passes on any error, a typo included. So each one has
//! a twin that compiles and differs only in the type. Stable rustdoc also ignores
//! the error codes. To check those, run this from the repository root:
//!
//! ```sh
//! RUSTC_BOOTSTRAP=1 cargo test --locked --doc -p zcage-policy
//! ```
//!
//! # A returned grant can be used
//!
//! ```
//! use zcage_policy::*;
//! fn holder(state: State, request: &Request) -> Option<Holder> {
//!     match decide(state, request).decision {
//!         Decision::Granted { grant, .. } => Some(grant.get_authority().holder),
//!         Decision::Denied(_) => None,
//!     }
//! }
//! ```
//!
//! # Its fields are out of reach
//!
//! Construct:
//! ```compile_fail,E0451
//! use zcage_policy::*;
//! fn construct(authority: Authority, policy_revision: PolicyRevision, generation: Generation) -> Grant {
//!     Grant { authority, policy_revision, generation }
//! }
//! ```
//! Widen:
//! ```compile_fail,E0616
//! use zcage_policy::*;
//! fn widen(grant: &mut Grant) { grant.authority.held = HeldRights(RightSet::none().with(Right::Write)); }
//! ```
//! Alter:
//! ```compile_fail,E0616
//! use zcage_policy::*;
//! fn alter(grant: &mut Grant, authority: Authority) { grant.authority = authority; }
//! ```
//! The twins use a type with the same fields, left open:
//! ```
//! use zcage_policy::*;
//! struct Open { authority: Authority, policy_revision: PolicyRevision, generation: Generation }
//! fn construct(authority: Authority, policy_revision: PolicyRevision, generation: Generation) -> Open {
//!     Open { authority, policy_revision, generation }
//! }
//! fn widen(grant: &mut Open) { grant.authority.held = HeldRights(RightSet::none().with(Right::Write)); }
//! fn alter(grant: &mut Open, authority: Authority) { grant.authority = authority; }
//! ```
//!
//! # No trait makes one
//!
//! Deserialize:
//! ```compile_fail,E0277
//! fn deserialize<T: serde::de::DeserializeOwned>() {}
//! fn check() { deserialize::<zcage_policy::Grant>() }
//! ```
//! Parse:
//! ```compile_fail,E0277
//! fn parse<T: std::str::FromStr>() {}
//! fn check() { parse::<zcage_policy::Grant>() }
//! ```
//! Default:
//! ```compile_fail,E0277
//! fn default<T: Default>() {}
//! fn check() { default::<zcage_policy::Grant>() }
//! ```
//! Clone:
//! ```compile_fail,E0277
//! fn clone<T: Clone>() {}
//! fn check() { clone::<zcage_policy::Grant>() }
//! ```
//! Copy out of a reference:
//! ```compile_fail,E0507
//! fn copy(grant: &zcage_policy::Grant) -> zcage_policy::Grant { *grant }
//! ```
//! Convert a stored authority:
//! ```compile_fail,E0277
//! fn convert(authority: zcage_policy::Authority) -> zcage_policy::Grant { authority.into() }
//! ```
//! The twins use types that allow each one:
//! ```
//! fn deserialize<T: serde::de::DeserializeOwned>() {}
//! fn parse<T: std::str::FromStr>() {}
//! fn default<T: Default>() {}
//! fn clone<T: Clone>() {}
//! fn check() { deserialize::<u64>(); parse::<u64>(); default::<u64>(); clone::<zcage_policy::Authority>() }
//! fn copy(grant: &zcage_policy::Authority) -> zcage_policy::Authority { *grant }
//! fn convert(authority: zcage_policy::Authority) -> zcage_policy::Authority { authority.into() }
//! ```

//! Tests that only this crate can make a `LaunchOrder` (SEC-AUTH-005). This
//! module holds documentation tests and no code.
//!
//! A `compile_fail` example passes on any error, a typo included. So each one has
//! a twin that compiles and differs only in the type. Stable rustdoc also ignores
//! the error codes. To check those, run this from the repository root:
//!
//! ```sh
//! RUSTC_BOOTSTRAP=1 cargo test --locked --doc -p zcage-authorize
//! ```
//!
//! # A returned order can be used
//!
//! ```
//! use zcage_authorize::*;
//! fn use_it(store: &Store) -> Result<(), Refusal> {
//!     let order = authorize(store, &["project"])?;
//!     let _ = (order.policy_revision(), order.profile(), order.expires_at());
//!     for input in order.inputs() {
//!         let _ = (input.name(), input.authority().holder);
//!     }
//!     for decided in order.left_out() {
//!         let _ = (&decided.input, decided.grant_id);
//!     }
//!     Ok(())
//! }
//! ```
//!
//! # Its fields are out of reach
//!
//! Construct an order:
//! ```compile_fail,E0451
//! use zcage_authorize::*;
//! use zcage_policy::{PolicyRevision, Timestamp};
//! fn construct(profile: String, policy_revision: PolicyRevision, expires_at: Timestamp) -> LaunchOrder {
//!     LaunchOrder { request_id: 1, profile, policy_revision, expires_at, limits: todo!(), inputs: Vec::new(), decisions: Vec::new() }
//! }
//! ```
//! Construct an input:
//! ```compile_fail,E0451
//! use zcage_authorize::Input;
//! use zcage_policy::Authority;
//! fn construct(name: String, authority: Authority) -> Input {
//!     Input { name, authority, directory: todo!(), #[cfg(target_os = "linux")] others: todo!() }
//! }
//! ```
//! Widen:
//! ```compile_fail,E0616
//! use zcage_policy::*;
//! fn widen(input: &mut zcage_authorize::Input) {
//!     input.authority.held = HeldRights(RightSet::none().with(Right::Write));
//! }
//! ```
//! Point it at another directory:
//! ```compile_fail,E0616
//! fn redirect(input: &mut zcage_authorize::Input, other: std::fs::File) {
//!     input.directory = other.into();
//! }
//! ```
//! Move an input from one order to another:
//! ```compile_fail,E0616
//! use zcage_authorize::LaunchOrder;
//! fn add(order: &mut LaunchOrder, mut other: LaunchOrder) {
//!     order.inputs.append(&mut other.inputs);
//! }
//! ```
//! Rebuild it with one part changed:
//! ```compile_fail,E0451
//! use zcage_authorize::*;
//! fn rebuild(order: LaunchOrder) -> LaunchOrder {
//!     LaunchOrder { profile: String::new(), ..order }
//! }
//! ```
//! The twins use types with the same fields, left open:
//! ```
//! use zcage_authorize::Decided;
//! use zcage_policy::*;
//! struct Order { request_id: u128, profile: String, policy_revision: PolicyRevision, expires_at: Timestamp, limits: (), inputs: Vec<Input>, decisions: Vec<Decided> }
//! struct Input { name: String, authority: Authority, directory: std::fs::File, others: () }
//! fn order(profile: String, policy_revision: PolicyRevision, expires_at: Timestamp) -> Order {
//!     Order { request_id: 1, profile, policy_revision, expires_at, limits: todo!(), inputs: Vec::new(), decisions: Vec::new() }
//! }
//! fn input(name: String, authority: Authority) -> Input {
//!     Input { name, authority, directory: todo!(), others: todo!() }
//! }
//! fn widen(input: &mut Input) { input.authority.held = HeldRights(RightSet::none().with(Right::Write)); }
//! fn redirect(input: &mut Input, other: std::fs::File) { input.directory = other.into(); }
//! fn add(order: &mut Order, mut other: Order) { order.inputs.append(&mut other.inputs); }
//! fn rebuild(order: Order) -> Order { Order { profile: String::new(), ..order } }
//! ```
//!
//! # A store cannot be written
//!
//! Construct:
//! ```compile_fail,E0451
//! use zcage_authorize::*;
//! fn construct(policy: Vec<u8>, profile: Profile) -> Store {
//!     let (others, resources) = (Vec::new(), Vec::new());
//!     let (settings, own) = (todo!(), todo!());
//!     Store { policy, profile, others, resources, settings, files: Vec::new(), #[cfg(target_os = "linux")] own }
//! }
//! ```
//! Change:
//! ```compile_fail,E0616
//! fn widen(store: &mut zcage_authorize::Store, policy: Vec<u8>) { store.policy = policy; }
//! ```
//! The twins:
//! ```
//! use zcage_authorize::{Profile, Resource};
//! struct Store {
//!     policy: Vec<u8>,
//!     profile: Profile,
//!     others: Vec<Profile>,
//!     resources: Vec<Resource>,
//!     settings: zcage_authorize::Settings,
//!     files: Vec<()>,
//!     own: (),
//! }
//! fn construct(policy: Vec<u8>, profile: Profile) -> Store {
//!     let (others, resources) = (Vec::new(), Vec::new());
//!     let (settings, own) = (todo!(), todo!());
//!     Store { policy, profile, others, resources, settings, files: Vec::new(), own }
//! }
//! fn widen(store: &mut Store, policy: Vec<u8>) { store.policy = policy; }
//! ```
//! Choose where a store is read from:
//! ```compile_fail,E0061
//! fn choose() { let _ = zcage_authorize::Store::load("/tmp"); }
//! ```
//! Its twin:
//! ```
//! fn choose() { let _ = zcage_authorize::Store::load(); }
//! ```
//! These tests build with the `fixtures` feature on. Without it, `Store::load` is the
//! only way to make a store.
//!
//! # No trait makes one
//!
//! Deserialize:
//! ```compile_fail,E0277
//! fn deserialize<T: serde::de::DeserializeOwned>() {}
//! fn check() { deserialize::<zcage_authorize::LaunchOrder>() }
//! ```
//! Parse:
//! ```compile_fail,E0277
//! fn parse<T: std::str::FromStr>() {}
//! fn check() { parse::<zcage_authorize::LaunchOrder>() }
//! ```
//! Default:
//! ```compile_fail,E0277
//! fn default<T: Default>() {}
//! fn check() { default::<zcage_authorize::LaunchOrder>() }
//! ```
//! Clone:
//! ```compile_fail,E0277
//! fn clone<T: Clone>() {}
//! fn check() { clone::<zcage_authorize::LaunchOrder>() }
//! ```
//! Copy out of a reference:
//! ```compile_fail,E0507
//! fn copy(order: &zcage_authorize::LaunchOrder) -> zcage_authorize::LaunchOrder { *order }
//! ```
//! Convert a grant that was never committed:
//! ```compile_fail,E0277
//! fn convert(grant: zcage_policy::Grant) -> zcage_authorize::LaunchOrder { grant.into() }
//! ```
//! Convert a stored authority:
//! ```compile_fail,E0277
//! fn convert(authority: zcage_policy::Authority) -> zcage_authorize::LaunchOrder { authority.into() }
//! ```
//! The twins use types that allow each one:
//! ```
//! fn deserialize<T: serde::de::DeserializeOwned>() {}
//! fn parse<T: std::str::FromStr>() {}
//! fn default<T: Default>() {}
//! fn clone<T: Clone>() {}
//! fn check() { deserialize::<u64>(); parse::<u64>(); default::<u64>(); clone::<zcage_policy::Authority>() }
//! fn copy(authority: &zcage_policy::Authority) -> zcage_policy::Authority { *authority }
//! fn grant(grant: zcage_policy::Grant) -> zcage_policy::Grant { grant.into() }
//! fn authority(authority: zcage_policy::Authority) -> zcage_policy::Authority { authority.into() }
//! ```
//!
//! # The commit step is private
//!
//! ```compile_fail,E0603
//! use zcage_authorize::commit::NotCommitted;
//! ```
//! The twin reaches the same type where it is public:
//! ```
//! use zcage_authorize::NotCommitted;
//! ```

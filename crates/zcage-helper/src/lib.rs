//! The parts of zcage that make one gVisor sandbox for one launch order
//! (SEC-ISO-001, SEC-ISO-005). Linux only: elsewhere this crate is empty.
//!
//! **Unfinished.** The part that runs as root is `task`. It is built only with
//! the feature `test-only` and runs only on a GitHub-hosted machine.
//!
//! The helper takes a launch order as it is. It holds no policy and cannot tell
//! whether the order was authorized.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-only", not(debug_assertions)))]
compile_error!("the unfinished helper must not be in a release build");

pub mod access;
pub mod answers;
#[cfg(feature = "test-only")]
pub mod asked;
pub mod audit;
pub mod caller;
pub mod calls;
#[cfg(feature = "test-only")]
pub mod channel;
pub mod connection;
pub mod copies;
pub mod delivery;
pub mod ender;
pub mod evaluated;
pub mod facts;
pub mod group;
pub mod guard;
pub mod identity;
pub mod launch_file;
pub mod launch_state;
pub mod machine;
pub mod mount;
pub mod order;
pub mod own_view;
pub mod places;
pub mod preflight;
#[cfg(feature = "test-only")]
pub mod program;
pub mod question;
pub mod release;
pub mod runsc;
pub mod settle;
pub mod sockets;
pub mod spec;
pub mod stops;
#[cfg(feature = "test-only")]
pub mod task;
pub mod unit_group;
pub mod units;
pub mod watchdog;

//! The parts of zcage that make one gVisor sandbox for one launch order
//! (SEC-ISO-001, SEC-ISO-005). Linux only: elsewhere this crate is empty.
//!
//! **Unfinished.** No program here runs as root yet, and nothing starts a
//! sandbox. These are the parts that can be tested without root.
//!
//! The helper takes a launch order as it is. It holds no policy and cannot tell
//! whether the order was authorized.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod copies;
pub mod guard;
pub mod order;
pub mod records;
pub mod release;
pub mod runsc;
pub mod spec;

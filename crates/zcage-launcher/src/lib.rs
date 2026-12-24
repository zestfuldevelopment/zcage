//! The launcher's side of one launch. Linux only: elsewhere this crate is empty.
//!
//! **Unfinished.** No program launches with it yet. It reads an input folder, sends it, and
//! follows the launch to its end. It can tell the audit collector what was
//! decided and why a launch did not go ahead, which nothing calls yet. It runs as
//! the caller and has no other rights.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod helper;
pub mod inputs;
pub mod order;
pub mod records;

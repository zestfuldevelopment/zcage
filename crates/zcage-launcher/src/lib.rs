//! The launcher's side of one launch. Linux only: elsewhere this crate is empty.
//!
//! **Unfinished.** It has no program yet. It reads an input folder, sends it, and
//! follows the launch to its end. It runs as the caller and has no other rights.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod helper;
pub mod inputs;
pub mod order;

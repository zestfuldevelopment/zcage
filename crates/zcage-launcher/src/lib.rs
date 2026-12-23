//! The launcher's side of one launch. Linux only: elsewhere this crate is empty.
//!
//! **Unfinished.** So far it reads an input folder and sends it to the writer of
//! the copies. It runs as the caller and has no other rights.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod inputs;

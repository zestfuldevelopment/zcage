//! What the sandbox tests need and can be tested without a sandbox: reading the
//! trace of opens, and comparing the cases that ran with the committed list.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod list;
pub mod running;
pub mod trace;

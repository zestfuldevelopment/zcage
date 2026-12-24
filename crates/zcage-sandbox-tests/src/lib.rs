//! What the sandbox tests need and can be tested without a sandbox: reading the
//! trace of opens, judging the answers of system calls, and comparing the cases that
//! ran with the committed list.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod calls;
pub mod list;
pub mod running;
#[cfg(feature = "test-only")]
pub mod sockets;
pub mod trace;

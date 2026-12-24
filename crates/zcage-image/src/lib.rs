//! Makes a root image that is on the reviewed list, from the listed downloads
//! (SEC-GOV-005, SEC-PLAT-003). Linux only: elsewhere this crate is empty.
//!
//! **It is no installer and refuses to run as root.** It writes to a new folder that it
//! is given. No script of a package runs, and nothing of the image does.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod build;
pub mod tar;

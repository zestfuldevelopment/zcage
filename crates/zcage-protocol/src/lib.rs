//! What the launcher and the root helper say to each other, defined once so that
//! both sides read it the same way: the [`message`]s, the [`stream`] of input files
//! and how long each side waits, which is in [`time`]. [`message::audit`] is what both
//! say to the audit collector.
//!
//! [`setting`] is how both read the settings of the computer, and [`ranges`] how they read
//! its lists of accounts and of the numbers that tasks run as. Nothing else here opens a
//! file, and the crate decides nothing. It is outside the proof.
#![forbid(unsafe_code)]

pub mod members;
pub mod message;
pub mod names;
pub mod ranges;
pub mod setting;
pub mod stream;
pub mod text;
pub mod time;

//! What the launcher and the root helper say to each other, defined once so that
//! both sides read it the same way: the [`message`]s, and the [`stream`] of input
//! files. [`message::audit`] is what both say to the audit collector.
//!
//! This crate opens nothing and decides nothing. It is outside the proof.
#![forbid(unsafe_code)]

pub mod message;
pub mod stream;

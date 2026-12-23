//! What the launcher and the root helper say to each other, defined once so that
//! both sides read it the same way.
//!
//! So far this is the [`stream`] of input files. This crate opens nothing and is
//! outside the proof.
#![forbid(unsafe_code)]

pub mod stream;

//! `zcage`, the program that a user runs. **Unfinished:** its only command is
//! `settings`, which starts nothing. No release has it.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;
use zcage_authorize::Store;

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    // The place of the stores is fixed. No argument and no variable changes it.
    let said = zcage::run(&arguments, &Store::load);
    let mut out = std::io::stdout().lock();
    let whole = out
        .write_all(said.out.as_bytes())
        .and_then(|()| out.flush());
    // There is nobody left to tell if this fails too.
    let _ = std::io::stderr().write_all(said.err.as_bytes());
    match whole {
        Ok(()) => ExitCode::from(said.code),
        Err(_) => ExitCode::FAILURE,
    }
}

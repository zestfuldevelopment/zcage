//! The commands of `zcage`, as functions that print nothing, so that tests can read
//! what they say.
#![forbid(unsafe_code)]

mod arguments;
mod audit;
pub mod documents;
mod result;
mod settings;
mod words;

#[cfg(unix)]
pub use audit::connect;
pub use audit::{Around, SOCKET, Stream};
pub use result::Time;
use std::ffi::OsString;
use std::time::Instant;
use zcage_authorize::{Store, Unusable};
pub use zcage_display::Style;

/// What a command says, and the exit status of the program: 0 if it did what it was
/// asked for, 1 if a launch like this would be refused, and 2 for wrong arguments.
/// Of `zcage result`, 0 only if the task ended with the code 0.
#[derive(Debug, PartialEq, Eq)]
pub struct Said {
    pub out: String,
    pub err: String,
    pub code: u8,
}

/// Runs the command that `arguments` name, without the program's own name. `load` gives
/// the owner's stores. Outside of tests that can only be [`Store::load`], because
/// nothing else makes a [`Store`]. `around` is what a question to the audit collector
/// takes.
pub fn run(
    arguments: &[OsString],
    load: &dyn Fn() -> Result<Store, Unusable>,
    around: &Around,
) -> Said {
    let time = Time {
        now: &Instant::now,
        pause: &std::thread::sleep,
    };
    run_at(arguments, load, around, &time)
}

/// As [`run`], with a clock and a sleep of the caller's, so that a test of
/// `--wait` waits for nothing.
pub fn run_at(
    arguments: &[OsString],
    load: &dyn Fn() -> Result<Store, Unusable>,
    around: &Around,
    time: &Time,
) -> Said {
    match arguments::read(arguments) {
        Ok(Some(arguments::Command::Settings(wanted))) => settings::run(&wanted, load),
        Ok(Some(arguments::Command::AuditRead(wanted))) => audit::run(&wanted, around),
        Ok(Some(arguments::Command::Result(wanted))) => result::run(&wanted, around, time),
        Ok(None) => Said {
            out: arguments::USAGE.to_owned(),
            err: String::new(),
            code: 0,
        },
        Err(why) => Said {
            out: String::new(),
            err: format!("zcage: {why}\n\n{}", arguments::USAGE),
            code: 2,
        },
    }
}

//! The commands of `zcage`, as functions that print nothing, so that tests can read
//! what they say.
#![forbid(unsafe_code)]

mod arguments;
mod settings;
mod words;

use std::ffi::OsString;
use zcage_authorize::{Store, Unusable};

/// What a command says, and the exit status of the program: 0 if it did what it was
/// asked for, 1 if a launch like this would be refused, and 2 for wrong arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct Said {
    pub out: String,
    pub err: String,
    pub code: u8,
}

/// Runs the command that `arguments` name, without the program's own name. `load` gives
/// the owner's stores. Outside of tests that can only be [`Store::load`], because
/// nothing else makes a [`Store`].
pub fn run(arguments: &[OsString], load: &dyn Fn() -> Result<Store, Unusable>) -> Said {
    match arguments::read(arguments) {
        Ok(Some(wanted)) => settings::run(&wanted, load),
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

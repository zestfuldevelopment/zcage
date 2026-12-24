//! `zcage-install list` prints everything that an installation adds.
//! `zcage-install downloads` prints what to fetch for this computer, for
//! `curl --config`. It fetches nothing itself. `zcage-install mirrors` prints the second
//! addresses, for when Ubuntu's server doesn't answer.
//!
//! **It can't install yet.**
#![forbid(unsafe_code)]

use std::process::ExitCode;
use zcage_artifacts::{Cpu, LIST};
use zcage_install::{downloads, toml};

fn main() -> ExitCode {
    let words: Vec<_> = std::env::args_os().skip(1).collect();
    let said = match words.iter().map(|w| w.to_str()).collect::<Vec<_>>()[..] {
        [Some("list")] => toml(&LIST),
        [Some("downloads")] => downloads(&LIST, Cpu::HERE, false),
        [Some("mirrors")] => downloads(&LIST, Cpu::HERE, true),
        _ => Err("it takes list, downloads or mirrors".to_owned()),
    };
    match said {
        Ok(said) => {
            print!("{said}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("zcage-install: {why}");
            ExitCode::FAILURE
        }
    }
}

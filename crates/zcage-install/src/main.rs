//! Installs zcage on a machine and takes it away again (SEC-GOV-005, SEC-PLAT-003).
//!
//! ```text
//! zcage-install list
//! zcage-install downloads
//! zcage-install mirrors
//! zcage-install install <build folder> <folder of the downloads> <SHA-256 of sums>
//! zcage-install uninstall [--remove-data] [--end-launches]
//! zcage-install check
//! ```
//!
//! The first three print what is on the list and need no rights. `downloads` is for
//! `curl --config`, and `mirrors` has the second addresses, for when Ubuntu's server
//! doesn't answer. Nothing here fetches anything.
//!
//! The others need root, and say so before they read or change anything. They ask no
//! question and need no terminal and no network.
//! **Nothing was installed with it yet, and until it is reviewed it runs only on a machine
//! of GitHub's that is deleted afterwards.** That is no protection against somebody who
//! wants to get around it.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;
use zcage_artifacts::{Cpu, LIST};
use zcage_install::{downloads, toml};

const USAGE: &str = "it takes one of these:
  list
  downloads
  mirrors
  install <build folder> <folder of the downloads> <SHA-256 of sums>
  uninstall [--remove-data] [--end-launches]
  check";

fn main() -> ExitCode {
    let words: Vec<_> = std::env::args_os().skip(1).collect();
    let said = match words.iter().map(|w| w.to_str()).collect::<Vec<_>>()[..] {
        [Some("list")] => toml(&LIST),
        [Some("downloads")] => downloads(&LIST, Cpu::HERE, false),
        [Some("mirrors")] => downloads(&LIST, Cpu::HERE, true),
        _ => machine::run(&words),
    };
    // **Whoever reads may have gone,** and the command ends as it did all the same.
    // `print!` would end the program with a status of its own.
    match said {
        Ok(said) => {
            let _ = write!(io::stdout(), "{said}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            let _ = writeln!(io::stderr(), "zcage-install: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
mod machine {
    use super::USAGE;
    use std::ffi::OsString;
    use std::path::Path;
    use zcage_artifacts::{Cpu, LIST};
    use zcage_helper::guard::{IMAGE_DATA, only_on_a_disposable_machine};
    use zcage_install::member_commands;
    use zcage_install::real::Real;
    use zcage_install::steps::{Installer, Left, Sources, Stop};

    enum What<'a> {
        Install(Sources<'a>),
        Uninstall { data: bool, launches: bool },
        Check,
    }

    fn what(words: &[OsString]) -> Option<What<'_>> {
        let (first, rest) = words.split_first()?;
        match (first.to_str()?, rest) {
            ("install", [build, downloads, sums]) => Some(What::Install(Sources {
                build: Path::new(build),
                downloads: Path::new(downloads),
                sums: sums.to_str()?,
            })),
            ("uninstall", options) => {
                let (mut data, mut launches) = (false, false);
                for option in options {
                    let set = match option.to_str()? {
                        "--remove-data" => &mut data,
                        "--end-launches" => &mut launches,
                        _ => return None,
                    };
                    // Twice is a mistake.
                    if std::mem::replace(set, true) {
                        return None;
                    }
                }
                Some(What::Uninstall { data, launches })
            }
            ("check", []) => Some(What::Check),
            _ => None,
        }
    }

    pub fn run(words: &[OsString]) -> Result<String, String> {
        let what = what(words).ok_or(USAGE)?;
        // Before anything is read.
        if !rustix::process::geteuid().is_root() {
            return Err("only root can do this, and nothing was changed".to_owned());
        }
        let variable = |name: &str| std::env::var_os(name);
        only_on_a_disposable_machine(variable, Path::new(IMAGE_DATA)).map_err(
            |_| "it isn't finished, so it runs only on a machine of GitHub's. Nothing was changed",
        )?;
        let system = Real::new();
        let installer = Installer {
            root: Path::new("/"),
            list: &LIST,
            cpu: Cpu::HERE,
            system: &system,
        };
        match what {
            What::Install(from) => {
                let done = installer.install(&from);
                done.map(|()| format!("{INSTALLED}{}", member_commands()))
            }
            What::Uninstall { data, launches } => {
                let left = installer.uninstall(data, launches);
                left.and_then(|left| match left.other[..] {
                    [] => Ok(format!(
                        "zcage is uninstalled.\n{}{}",
                        records(&left),
                        kept(&left)
                    )),
                    // It is an error for whoever has to look at it.
                    _ => Err(Stop::Failed("something is left".to_owned(), left)),
                })
            }
            What::Check => {
                return match installer.check()?[..] {
                    [] => Ok("Everything is there as it was installed.\n".to_owned()),
                    ref odd => Err(format!("this is not as it should be:\n{}", lines(odd))),
                };
            }
        }
        .map_err(|stop| why(&stop))
    }

    const INSTALLED: &str = "\
zcage is installed.
Nobody can use it yet. Whoever is in the group `zcage` can start sandboxes and read the
records of their own launches.
";

    fn lines(all: &[String]) -> String {
        all.iter().map(|line| format!("  {line}\n")).collect()
    }

    fn kept(left: &Left) -> String {
        match left.data[..] {
            [] => String::new(),
            ref data => format!(
                "This data was kept. `uninstall --remove-data` removes it:\n{}",
                lines(data)
            ),
        }
    }

    /// `kept` or `removed`, and how many.
    fn records(left: &Left) -> String {
        let what = match left.data[..] {
            [] => "removed",
            _ => "kept",
        };
        match &left.records {
            None => String::new(),
            Some(counted) => counted.said(what),
        }
    }

    fn why(stop: &Stop) -> String {
        match stop {
            Stop::Refused(why) => format!("refused, and nothing was changed:\n{}", lines(why)),
            Stop::Failed(why, left) => {
                let other = match left.other[..] {
                    [] => "Nothing of this run is left.\n".to_owned(),
                    ref other => format!("This is still there:\n{}", lines(other)),
                };
                format!("{why}\n{other}{}{}", records(left), kept(left))
            }
            Stop::Stuck(why) => format!(
                "it stopped half-way: {why}\nRun the same `uninstall` again, or `uninstall` after a failed `install`."
            ),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod machine {
    pub fn run(_: &[std::ffi::OsString]) -> Result<String, String> {
        Err(super::USAGE.to_owned())
    }
}

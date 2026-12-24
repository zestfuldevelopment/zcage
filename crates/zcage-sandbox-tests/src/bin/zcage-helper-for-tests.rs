//! `zcage-helper-for-tests WORD SOCKET`: the helper of `zcage_helper::alone`, with one
//! thing that the installed one must never do.
//!
//! | Word | Difference |
//! | --- | --- |
//! | `sockets` | The task may make IPv4 and IPv6 sockets (SEC-NET-001) |
//! | `marked` | A handle with a made-up marker is open, and its children get it (SEC-ISO-002) |
//!
//! It takes no other word and no change of `task::Trial`. The order, its check, the
//! rest of the specification and the clean-up are the helper's own code.
//!
//! **It runs as root and refuses to run anywhere but on a GitHub-hosted machine.**
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use rustix::io::{FdFlags, fcntl_setfd};
    use serde_json::Value;
    use std::ffi::OsString;
    use std::io::{self, PipeReader, Write};
    use std::os::fd::AsRawFd;
    use std::process::{Command, ExitCode};
    use zcage_helper::{alone, calls};
    use zcage_sandbox_tests::sockets::with_sockets;

    /// What the handle holds. The tests choose it.
    const HANDLE: &str = "ZCAGE_TEST_HANDLE";
    /// Only looked at, so that the evidence says that it was there.
    const VARIABLE: &str = "ZCAGE_TEST_VARIABLE";

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Word {
        Sockets,
        Marked,
    }

    pub fn main() -> ExitCode {
        let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
        let Some((word, socket)) = read(&arguments) else {
            eprintln!("helper for tests: these arguments mean nothing");
            return ExitCode::from(2);
        };
        let mut handle = None;
        // The guard has been asked by the time that this runs.
        let status = alone::main([socket.clone()].into_iter(), |trial| match word {
            Word::Sockets => trial.calls = Some(with_more),
            Word::Marked => handle = Some(marked()),
        });
        match handle {
            Some(Err(e)) => {
                eprintln!("helper for tests: no marked handle: {e}");
                ExitCode::FAILURE
            }
            _ => status,
        }
    }

    fn read(arguments: &[OsString]) -> Option<(Word, &OsString)> {
        let [word, socket] = arguments else {
            return None;
        };
        let word = match word.to_str()? {
            "sockets" => Word::Sockets,
            "marked" => Word::Marked,
            _ => return None,
        };
        Some((word, socket))
    }

    /// Without the one rule that it changes, a filter that lets no program start.
    fn with_more(profile: &str) -> Value {
        with_sockets(calls::filter(profile)).unwrap_or_else(|| calls::filter(""))
    }

    /// A pipe that every program inherits which this one starts. One of them says so.
    fn marked() -> io::Result<PipeReader> {
        let (handle, mut to) = io::pipe()?;
        let value = std::env::var(HANDLE).map_err(io::Error::other)?;
        to.write_all(value.as_bytes())?;
        fcntl_setfd(&handle, FdFlags::empty())?;
        let path = format!("/proc/self/fd/{}", handle.as_raw_fd());
        let child = Command::new("/usr/bin/readlink")
            .env_clear()
            .arg(path)
            .output()?;
        let seen = String::from_utf8_lossy(&child.stdout);
        eprintln!("helper for tests: a child has the handle {}", seen.trim());
        let variable = std::env::var(VARIABLE).map_err(io::Error::other)?;
        eprintln!("helper for tests: a variable is {variable}");
        Ok(handle)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn it_takes_one_of_two_words_and_a_socket_only() {
            let all = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
            let taken = |words: &[&str]| read(&all(words)).map(|(word, _)| word);
            assert_eq!(taken(&["sockets", "/run/x"]), Some(Word::Sockets));
            assert_eq!(taken(&["marked", "/run/x"]), Some(Word::Marked));
            for wrong in [
                &[][..],
                &["sockets"],
                &["/run/x"],
                &["old-way", "/run/x"],
                &["sockets", "/run/x", "old-way"],
                &["sockets", "marked", "/run/x"],
            ] {
                assert_eq!(taken(wrong), None, "{wrong:?}");
            }
        }
    }
}

//! `zcage-helper-for-tests WORD`: the helper of `zcage_helper::program`, with one thing
//! that the installed one does not do. A test's own change of the unit starts it.
//!
//! | Word | Difference |
//! | --- | --- |
//! | `more-calls` | The task may make IPv4 and IPv6 sockets (SEC-NET-001) |
//! | `marked` | A handle with a made-up marker is open, and its children get it (SEC-ISO-002) |
//! | `slow-record` | Its write of the record of the start takes 20 seconds longer, as on a slow disk (SEC-AUTH-004) |
//! | `slow-start` | It waits 5 seconds right before its last look, so that a stop can come there (SEC-RES-002) |
//!
//! It takes no other word. The order, its check, the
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
    use std::iter::empty;
    use std::os::fd::AsRawFd;
    use std::process::{Command, ExitCode};
    use std::time::Duration;
    use zcage_helper::{calls, program};
    use zcage_sandbox_tests::sockets::with_sockets;

    /// What the handle holds. The tests choose it.
    const HANDLE: &str = "ZCAGE_TEST_HANDLE";
    /// Less than the watchdog's time, so that only the task's limit is in question.
    const SLOW: Duration = Duration::from_secs(20);
    /// Less than the task's time limit, or it would be that which ends the launch.
    const BEFORE_START: Duration = Duration::from_secs(5);
    /// Only looked at, so that the evidence says that it was there.
    const VARIABLE: &str = "ZCAGE_TEST_VARIABLE";

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Word {
        MoreCalls,
        Marked,
        SlowRecord,
        SlowStart,
    }

    pub fn main() -> ExitCode {
        let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
        let Some(word) = read(&arguments) else {
            eprintln!("helper for tests: these arguments mean nothing");
            return ExitCode::from(2);
        };
        let mut handle = None;
        // The guard has been asked by the time that this runs.
        let status = program::main(empty(), |trial| match word {
            Word::MoreCalls => trial.calls = Some(with_more),
            Word::Marked => handle = Some(marked()),
            Word::SlowRecord => trial.slow_note = SLOW,
            Word::SlowStart => trial.slow_start = BEFORE_START,
        });
        match handle {
            Some(Err(e)) => {
                eprintln!("helper for tests: no marked handle: {e}");
                ExitCode::FAILURE
            }
            _ => status,
        }
    }

    fn read(arguments: &[OsString]) -> Option<Word> {
        let [word] = arguments else {
            return None;
        };
        match word.to_str()? {
            "more-calls" => Some(Word::MoreCalls),
            "marked" => Some(Word::Marked),
            "slow-record" => Some(Word::SlowRecord),
            "slow-start" => Some(Word::SlowStart),
            _ => None,
        }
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
        fn it_takes_one_of_four_words_only() {
            let all = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
            let taken = |words: &[&str]| read(&all(words));
            assert_eq!(taken(&["more-calls"]), Some(Word::MoreCalls));
            assert_eq!(taken(&["marked"]), Some(Word::Marked));
            assert_eq!(taken(&["slow-record"]), Some(Word::SlowRecord));
            assert_eq!(taken(&["slow-start"]), Some(Word::SlowStart));
            for wrong in [
                &[][..],
                // The installed helper's own.
                &["sockets"],
                &["members"],
                &["old-way"],
                &["more-calls", "old-way"],
                &["more-calls", "marked"],
            ] {
                assert_eq!(taken(wrong), None, "{wrong:?}");
            }
        }
    }
}

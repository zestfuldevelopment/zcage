//! `zcage-helper SOCKET [CHANGE...]`: waits for one launcher on SOCKET, serves it
//! and ends. The tests of the exit status give changes, as in `task::Trial`.
//!
//! **Test-only.** It is built only with the feature `test-only`, which no release
//! build can have, and it runs only on a GitHub-hosted machine.
//!
//! Exit status 0 means that nothing is left on the machine, whatever happened to
//! the task. 2 means that it refused to run at all.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    zcage_helper::alone::main(std::env::args_os().skip(1), |_| ())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(2);
}

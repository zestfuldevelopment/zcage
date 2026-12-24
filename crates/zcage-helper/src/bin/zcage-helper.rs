//! `zcage-helper [CHANGE...]`: serves the one launcher whose connection systemd gave it
//! as its standard input, and ends. The tests of the exit status give changes, as in
//! `task::Trial`.
//!
//! `zcage-helper sockets`: gives each member a socket, and takes it from everybody else.
//! `zcage-sockets.service` runs it.
//!
//! `zcage-helper settle`: ends the launch of the unit that is being stopped, if its helper
//! did not. It is the stop command of `zcage-helper@.service`.
//!
//! `zcage-helper recover`: makes the folders below `/run/zcage` and settles every launch
//! that was interrupted. `zcage-recover.service` runs it.
//!
//! `zcage-helper members`: names the members with a socket on the collector's. That one's
//! unit runs it. **It starts no unit,** because the helper's sockets wait for the
//! collector.
//!
//! **Test-only.** It is built only with the feature `test-only`, which no release
//! build can have, and it runs only on a GitHub-hosted machine.
//!
//! Exit status 0 means that nothing is left on the machine, whatever happened to
//! the task. 2 means that it refused to run at all.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    zcage_helper::program::main(std::env::args_os().skip(1), |_| ())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(2);
}

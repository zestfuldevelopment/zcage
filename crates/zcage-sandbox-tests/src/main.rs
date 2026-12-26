//! `zcage-sandbox-tests PLAIN CHECKER OUT`: runs every case of
//! `sandbox-cases.txt` and compares what ran with that list.
//!
//! PLAIN is a folder with a normal build of the helper, CHECKER is
//! `zcage-audit-check`, and OUT is a new folder for the evidence.
//!
//! `zcage-sandbox-tests short-tasks COUNT OUT` runs COUNT tasks that end at once and
//! counts the lost exit statuses.
//!
//! **It uses `sudo` and refuses to run anywhere but on a GitHub-hosted machine.**
//! It runs as the ordinary user there. What runs as root is written to OUT, one
//! command on each line.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod cases;
#[cfg(target_os = "linux")]
mod gone;
#[cfg(target_os = "linux")]
mod inputs;
#[cfg(target_os = "linux")]
mod machine;
#[cfg(target_os = "linux")]
mod network;
#[cfg(target_os = "linux")]
mod own;
#[cfg(target_os = "linux")]
mod peers;
#[cfg(target_os = "linux")]
mod settling;
#[cfg(target_os = "linux")]
mod several;
#[cfg(target_os = "linux")]
mod statuses;
#[cfg(target_os = "linux")]
mod stores;
#[cfg(target_os = "linux")]
mod system;
#[cfg(target_os = "linux")]
mod tools;
#[cfg(target_os = "linux")]
mod users;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match cases::run_all() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::FAILURE,
        Err(e) => {
            eprintln!("the cases could not be run: {e}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(2);
}

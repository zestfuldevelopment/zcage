//! The zcage proof gate. See `ci/README.md`.

mod check;
mod files;
mod finding;
mod lint;
mod selftest;
mod source;
mod verus;

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (run, repo): (fn(&std::path::Path) -> Vec<finding::Finding>, _) = match args[..] {
        ["check", repo] => (check::check_all, PathBuf::from(repo)),
        ["selftest", repo] => (selftest::selftest, PathBuf::from(repo)),
        _ => {
            eprintln!("usage: proof-gate check|selftest <repository root>");
            return ExitCode::from(2);
        }
    };
    let findings = run(&repo);
    for finding in &findings {
        println!("FAIL [{}] {}", finding.code, finding.detail.trim_end());
    }
    if findings.is_empty() {
        println!("{}: PASS", args[0]);
        ExitCode::SUCCESS
    } else {
        println!("{}: FAIL ({} findings)", args[0], findings.len());
        ExitCode::FAILURE
    }
}

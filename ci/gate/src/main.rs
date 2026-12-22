//! The zcage proof gate. See `ci/README.md`.

mod audit;
mod check;
mod files;
mod finding;
mod lint;
mod record;
mod selftest;
mod source;
mod verus;

use finding::Finding;
use record::Evidence;
use serde_json::json;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: proof-gate check|selftest <repository root>
       proof-gate run <repository root> <evidence directory> pass|fail
       proof-gate audit <repository root> <evidence directory>
`run` does both parts of the gate and records them. Its last argument is the
result of the gate's own unit tests.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let findings = match args[..] {
        ["check", repo] => check::check_all(Path::new(repo), None).findings,
        ["selftest", repo] => selftest::selftest(Path::new(repo)).0,
        ["run", repo, evidence, unit_tests @ ("pass" | "fail")] => {
            let repo = Path::new(repo);
            run(repo, &Evidence::new(repo, Path::new(evidence)), unit_tests)
        }
        ["audit", repo, evidence] => {
            let repo = Path::new(repo);
            audit::audit(repo, &Evidence::new(repo, Path::new(evidence)))
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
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

fn run(repo: &Path, evidence: &Evidence, unit_tests: &str) -> Vec<Finding> {
    let checked = check::check_all(repo, Some(evidence));
    let mut findings = checked.findings;
    if unit_tests != "pass" {
        findings.push(Finding::new(
            "gate.unit-tests",
            "the gate's own tests failed",
        ));
    }
    // The clean source must pass before any red result means anything.
    let selftests = if findings.is_empty() {
        let (failed, cases) = selftest::selftest(repo);
        findings.extend(failed);
        json!(cases)
    } else {
        println!("self-tests not run: the check must pass first");
        json!("not run")
    };
    let verus = verus::release().unwrap_or_else(|finding| {
        findings.push(finding);
        json!(null)
    });
    let body = json!({
        "gate_unit_tests": unit_tests,
        "tools": { "verus": verus },
        "targets": checked.targets,
        "selftests": selftests,
    });
    evidence.finish(repo, body, findings)
}

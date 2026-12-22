//! Run the audit schema checker (SEC-AUD-001) and keep what it reported.

use crate::finding::Finding;
use crate::record::Evidence;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

const CHECKER: &str = "schemas/audit/check/Cargo.toml";

pub fn audit(repo: &Path, evidence: &Evidence) -> Vec<Finding> {
    let run = Command::new("cargo")
        .current_dir(repo)
        .args(["run", "--locked", "--manifest-path", CHECKER])
        .output();
    let (checks, mut findings) = match run {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            print!("{stdout}");
            eprint!("{stderr}");
            let (checks, mut findings) = judge(output.status.success(), &stdout);
            findings.extend(evidence.save("checker.stdout.txt", &stdout).err());
            findings.extend(evidence.save("checker.stderr.txt", &stderr).err());
            (checks, findings)
        }
        Err(error) => (
            Vec::new(),
            vec![Finding::new("audit.not-run", error.to_string())],
        ),
    };
    if checks.is_empty() {
        findings.push(Finding::new("audit.no-checks", "the checker reported none"));
    }
    evidence.finish(repo, json!({ "checks": checks }), findings)
}

/// The checker prints `ok` or `FAIL` and a label for each check. The label says
/// what was expected and, on a failure, what came instead.
fn judge(exit_ok: bool, stdout: &str) -> (Vec<Value>, Vec<Finding>) {
    let mut checks = Vec::new();
    let mut findings = Vec::new();
    for line in stdout.lines() {
        if let Some(label) = line.strip_prefix("ok   ") {
            checks.push(json!({ "result": "pass", "check": label }));
        } else if let Some(label) = line.strip_prefix("FAIL ") {
            checks.push(json!({ "result": "fail", "check": label }));
            findings.push(Finding::new("audit.check", label));
        }
    }
    if !exit_ok {
        findings.push(Finding::new("audit.failed", "the checker failed"));
    }
    (checks, findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_check_or_exit_is_red() {
        let codes = |exit_ok, stdout| {
            let (checks, findings) = judge(exit_ok, stdout);
            let codes: Vec<_> = findings.iter().map(|f| f.code).collect();
            (checks.len(), codes)
        };
        assert_eq!(codes(true, "ok   a\nok   b\n0 failures\n"), (2, vec![]));
        assert_eq!(codes(true, "ok   a\nFAIL b\n"), (2, vec!["audit.check"]));
        assert_eq!(codes(false, "ok   a\n"), (1, vec!["audit.failed"]));
    }
}

//! Tamper with a copy of the stub and require the gate to go red for exactly
//! the stated reasons. A case under `ci/selftest/<name>/` has:
//!
//! - `expect`: the finding codes the gate must report, one per line, or `pass`
//!   for a change the gate must accept
//! - `source.patch` (optional): applied to the copied repository
//! - `mutants/` (optional): copied over the stub's deliberate breaks

use crate::finding::Finding;
use crate::{check, files, record};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;

const STUB: &[&str] = &["ci/stub-core", "ci/proofs/stub-core"];

/// The findings, and each case with what it expected and what it got.
pub fn selftest(repo: &Path) -> (Vec<Finding>, Vec<Value>) {
    let cases = match files::entries(&repo.join("ci/selftest")) {
        Ok(cases) if !cases.is_empty() => cases,
        Ok(_) => {
            let empty = Finding::new("selftest.none", "ci/selftest is empty");
            return (vec![empty], Vec::new());
        }
        Err(error) => return (vec![Finding::new("selftest.none", error)], Vec::new()),
    };
    let mut findings = Vec::new();
    let mut records = Vec::new();
    for case in cases {
        let name = files::name(&case);
        println!("==== self-test {name}");
        let mut record = json!({ "id": name });
        let failed = match run_case(repo, &case, &mut record) {
            Ok(()) => {
                println!("==== self-test {name}: as expected");
                None
            }
            Err(error) => Some(Finding::new("selftest.case", format!("{name}: {error}"))),
        };
        record["result"] = json!(record::result(failed.as_slice()));
        records.push(record);
        findings.extend(failed);
    }
    (findings, records)
}

fn run_case(repo: &Path, case: &Path, record: &mut Value) -> Result<(), String> {
    // A dangling link would read as an absent patch, and a `pass` case would
    // then pass without it.
    files::tree(case)?;
    let copy = files::TempDir::new(&files::name(case))?;
    for part in STUB {
        files::copy_tree(&repo.join(part), &copy.path().join(part))?;
    }
    let source = case.join("source.patch");
    if source.exists() {
        files::apply(copy.path(), &source)?;
    }
    let breaks = case.join("mutants");
    if breaks.exists() {
        files::copy_tree(&breaks, &copy.path().join("ci/proofs/stub-core/mutants"))?;
    }
    let expected = std::fs::read_to_string(case.join("expect")).map_err(|e| e.to_string())?;
    let mut expected: BTreeSet<&str> = expected.split_whitespace().collect();
    if expected.is_empty() {
        return Err("expect lists no codes".into());
    }
    if expected == BTreeSet::from(["pass"]) {
        expected.clear();
    }
    record["expected"] = json!(expected);
    let observed = check::check_all(copy.path(), None).findings;
    for finding in &observed {
        println!("red [{}] {}", finding.code, finding.detail.trim_end());
    }
    let codes: BTreeSet<&str> = observed.iter().map(|f| f.code).collect();
    record["observed"] = json!(codes);
    if codes == expected {
        Ok(())
    } else {
        Err(format!("expected {expected:?}, got {codes:?}"))
    }
}

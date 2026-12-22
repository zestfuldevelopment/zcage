//! The record of one CI job (SEC-PLAT-001), so that a past run can be checked
//! without its log. It holds only the fields named here: no path, account name or
//! environment dump.
//!
//! A job that succeeded must produce a complete record, or writing it fails. A
//! job that failed still gets a record, with `null` for what never ran.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const FORMAT: &str = "zcage.ci-record/v1";

/// The deliberate wrong answers native.yml gives the runner.
const CHECKS: [&str; 4] = ["wrong-reason", "wrong-grant", "wrong-row", "removed-case"];

/// What one run of the vectors did.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Report {
    pub vectors_sha256: String,
    pub cases: usize,
    pub rows: usize,
    pub total: usize,
    pub matched: usize,
    pub os: String,
    pub arch: String,
    pub profile: String,
}

/// Sums the `test result:` lines of a `cargo test` log.
fn tests(log: &str) -> Option<(u64, u64)> {
    let mut sum = None;
    for line in log.lines() {
        let Some((_, result)) = line.split_once("test result: ") else {
            continue;
        };
        let count = |label: &str| {
            let (before, _) = result.split_once(label)?;
            before.rsplit(' ').next()?.parse::<u64>().ok()
        };
        let (passed, failed) = (count(" passed;")?, count(" failed;")?);
        let (p, f) = sum.unwrap_or((0, 0));
        sum = Some((p + passed, f + failed));
    }
    sum
}

/// The lines of `checks.tsv`: a name, the exit status wanted and the one seen.
fn checks(text: &str) -> Result<Vec<(String, u8, u8)>, String> {
    text.lines()
        .map(|line| {
            let bad = || format!("cannot read the check line {line:?}");
            match line.split('\t').collect::<Vec<_>>()[..] {
                [name, want, seen] => Ok((
                    name.to_string(),
                    want.parse().map_err(|_| bad())?,
                    seen.parse().map_err(|_| bad())?,
                )),
                _ => Err(bad()),
            }
        })
        .collect()
}

/// Builds the record. `env` reads a variable and `input` reads a file that an
/// earlier step left, or nothing if that step never wrote it.
pub fn assemble(
    env: impl Fn(&str) -> Option<String>,
    input: impl Fn(&str) -> Option<String>,
) -> Result<Value, String> {
    let need = |name: &str| {
        env(name)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| format!("{name} is not set"))
    };
    let succeeded = need("RECORD_JOB_STATUS")? == "success";
    let rustc = need("RECORD_RUSTC")?;
    let rustc_field = |label: &str| {
        rustc
            .lines()
            .find_map(|line| line.strip_prefix(label))
            .map(str::trim)
            .ok_or_else(|| format!("RECORD_RUSTC has no {label} line"))
    };

    // Each reason why this record does not show a pass.
    let mut gaps = Vec::new();

    let mut reports = Vec::new();
    for profile in ["debug", "release"] {
        let report = match input(&format!("vectors-{profile}.json")) {
            Some(text) => Some(
                serde_json::from_str::<Report>(&text)
                    .map_err(|e| format!("the {profile} vector report: {e}"))?,
            ),
            None => None,
        };
        match &report {
            Some(r) if r.profile == profile && r.total > 0 && r.matched == r.total => {}
            Some(_) => gaps.push(format!("the {profile} vectors did not all match")),
            None => gaps.push(format!("no {profile} vector report")),
        }
        reports.push(report);
    }
    let found: Vec<&Report> = reports.iter().flatten().collect();
    if found
        .windows(2)
        .any(|pair| pair[0].vectors_sha256 != pair[1].vectors_sha256)
    {
        gaps.push("the two runs read different vector files".to_string());
    }

    let mut suites = Vec::new();
    for suite in ["workspace-tests", "runner-tests"] {
        let counts = input(&format!("{suite}.log")).and_then(|log| tests(&log));
        match counts {
            Some((passed, 0)) if passed > 0 => {}
            _ => gaps.push(format!("{suite} did not pass")),
        }
        suites.push(counts.map(|(passed, failed)| json!({"passed": passed, "failed": failed})));
    }

    let ran = match input("checks.tsv") {
        Some(text) => checks(&text)?,
        None => Vec::new(),
    };
    for name in CHECKS {
        if !ran.iter().any(|(n, want, seen)| n == name && want == seen) {
            gaps.push(format!("the {name} check did not pass"));
        }
    }

    if succeeded && !gaps.is_empty() {
        return Err(format!(
            "the job succeeded but the record is incomplete: {}",
            gaps.join("; ")
        ));
    }

    let first = found.first();
    Ok(json!({
        "format": FORMAT,
        "workflow": need("GITHUB_WORKFLOW")?,
        "job": need("GITHUB_JOB")?,
        "repository": need("GITHUB_REPOSITORY")?,
        "commit": need("RECORD_COMMIT")?,
        "head": need("RECORD_HEAD")?,
        "tree": need("RECORD_TREE")?,
        "run_id": need("GITHUB_RUN_ID")?,
        "run_attempt": need("GITHUB_RUN_ATTEMPT")?,
        "runner": {
            "os": need("RUNNER_OS")?,
            "arch": need("RUNNER_ARCH")?,
            "image": format!("{} {}", need("ImageOS")?, need("ImageVersion")?),
        },
        "tools": { "rustc": rustc_field("release:")?, "host": rustc_field("host:")? },
        "result": if succeeded { "pass" } else { "fail" },
        "workspace_tests": suites[0],
        "runner_tests": suites[1],
        "vectors": {
            "file": "fixtures/decision-vectors/vectors.json",
            "sha256": first.map(|r| &r.vectors_sha256),
            "cases": first.map(|r| r.cases),
            "rows": first.map(|r| r.rows),
            "runs": reports,
        },
        "wrong_answer_checks": ran
            .iter()
            .map(|(name, want, seen)| {
                json!({"name": name, "expected_exit": want, "observed_exit": seen})
            })
            .collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests_of_the_record {
    use super::*;
    use std::collections::BTreeMap;

    type Map = BTreeMap<String, String>;

    fn env() -> Map {
        [
            ("RECORD_JOB_STATUS", "success"),
            ("RECORD_RUSTC", "rustc 1.0.0\nhost: a-b-c\nrelease: 1.0.0\n"),
            ("RECORD_COMMIT", "c0"),
            ("RECORD_HEAD", "h0"),
            ("RECORD_TREE", "t0"),
            ("GITHUB_WORKFLOW", "native"),
            ("GITHUB_JOB", "decision-vectors"),
            ("GITHUB_REPOSITORY", "o/r"),
            ("GITHUB_RUN_ID", "1"),
            ("GITHUB_RUN_ATTEMPT", "1"),
            ("RUNNER_OS", "Linux"),
            ("RUNNER_ARCH", "X64"),
            ("ImageOS", "ubuntu24"),
            ("ImageVersion", "1"),
            // Present in CI, and none of it belongs in the record.
            ("HOME", "/home/someone"),
            ("GITHUB_ACTOR", "someone"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into()
    }

    fn inputs() -> Map {
        let report = |profile: &str| {
            format!(
                r#"{{"vectors_sha256":"d0","cases":1,"rows":2,"total":3,"matched":3,
                    "os":"linux","arch":"x86_64","profile":"{profile}"}}"#
            )
        };
        let log = "test result: ok. 2 passed; 0 failed; 0 ignored;\r\n\
                   test result: ok. 3 passed; 0 failed; 0 ignored;\r\n";
        let checks = "wrong-reason\t1\t1\nwrong-grant\t1\t1\nwrong-row\t1\t1\nremoved-case\t2\t2\n";
        [
            ("vectors-debug.json", report("debug")),
            ("vectors-release.json", report("release")),
            ("workspace-tests.log", log.to_string()),
            ("runner-tests.log", log.to_string()),
            ("checks.tsv", checks.to_string()),
        ]
        .map(|(k, v)| (k.to_string(), v))
        .into()
    }

    fn build(env: &Map, inputs: &Map) -> Result<Value, String> {
        assemble(|k| env.get(k).cloned(), |k| inputs.get(k).cloned())
    }

    #[test]
    fn a_complete_job_passes() {
        let record = build(&env(), &inputs()).unwrap();
        assert_eq!(record["result"], "pass");
        assert_eq!(record["workspace_tests"]["passed"], 5);
        assert_eq!(record["vectors"]["sha256"], "d0");
        assert_eq!(record["vectors"]["runs"][1]["profile"], "release");
        assert_eq!(record["wrong_answer_checks"][3]["observed_exit"], 2);
        assert!(!record.to_string().contains("someone"));
    }

    #[test]
    fn a_successful_job_with_anything_missing_has_no_record() {
        for name in inputs().keys() {
            let mut inputs = inputs();
            inputs.remove(name);
            assert!(build(&env(), &inputs).is_err(), "without {name}");
        }
        for name in env().keys() {
            if name == "HOME" || name == "GITHUB_ACTOR" {
                continue;
            }
            let mut env = env();
            env.remove(name);
            assert!(build(&env, &inputs()).is_err(), "without {name}");
        }
    }

    #[test]
    fn a_successful_job_with_anything_wrong_has_no_record() {
        for (file, from, to) in [
            ("vectors-debug.json", r#""matched":3"#, r#""matched":2"#),
            ("vectors-release.json", r#""d0""#, r#""d1""#),
            ("workspace-tests.log", "0 failed", "1 failed"),
            ("checks.tsv", "removed-case\t2\t2", "removed-case\t2\t0"),
            ("checks.tsv", "wrong-row\t1\t1\n", ""),
        ] {
            let mut inputs = inputs();
            let text = inputs[file].replacen(from, to, 1);
            assert_ne!(text, inputs[file]);
            inputs.insert(file.to_string(), text);
            assert!(build(&env(), &inputs).is_err(), "{file}: {to:?}");
        }
    }

    #[test]
    fn a_failed_job_still_has_a_record() {
        let mut env = env();
        env.insert("RECORD_JOB_STATUS".into(), "failure".into());
        let record = build(&env, &Map::new()).unwrap();
        assert_eq!(record["result"], "fail");
        assert!(record["workspace_tests"].is_null());
        assert!(record["vectors"]["sha256"].is_null());
    }
}

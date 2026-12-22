//! The evidence a run leaves behind: `record.json`, and the output of the tools
//! it ran. See "Evidence" in `ci/README.md`.

use crate::files;
use crate::finding::Finding;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

const SCHEMA: &str = "zcage-evidence/1";

/// The only environment variables a record holds. They name the run and the
/// runner, never a person.
const CI_VARIABLES: &[(&str, &str)] = &[
    ("repository", "GITHUB_REPOSITORY"),
    ("workflow", "GITHUB_WORKFLOW"),
    ("event", "GITHUB_EVENT_NAME"),
    ("run_id", "GITHUB_RUN_ID"),
    ("run_attempt", "GITHUB_RUN_ATTEMPT"),
    // A pull request run checks out a merge commit. This is the reviewed head.
    ("pull_request_head", "PULL_REQUEST_HEAD"),
    ("runner_os", "RUNNER_OS"),
    ("runner_arch", "RUNNER_ARCH"),
    ("runner_image", "ImageOS"),
    ("runner_image_version", "ImageVersion"),
];

pub struct Evidence {
    dir: PathBuf,
    /// Local paths and what stands in for them, longest first.
    hidden: Vec<(String, &'static str)>,
}

impl Evidence {
    pub fn new(repo: &Path, dir: &Path) -> Self {
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
        let places = [
            (Some(repo.to_path_buf()), "<repo>"),
            (Some(std::env::temp_dir()), "<tmp>"),
            (home.map(PathBuf::from), "<home>"),
        ];
        let mut hidden = Vec::new();
        for (path, name) in places {
            let Some(path) = path else { continue };
            // A relative path would name a word, not a place.
            let given = path.is_absolute().then(|| path.clone());
            for path in [path.canonicalize().ok(), given].into_iter().flatten() {
                let path = path.display().to_string();
                let path = plain(&path);
                // Too short to be anyone's directory: `/`, `.` or `C:`.
                if path.len() > 2 {
                    hidden.push((path.replace('\\', "\\\\"), name)); // as JSON writes it
                    hidden.push((path.to_string(), name));
                }
            }
        }
        hidden.sort_by_key(|(path, _)| std::cmp::Reverse(path.len()));
        Evidence {
            dir: dir.to_path_buf(),
            hidden,
        }
    }

    fn redact(&self, text: &str) -> String {
        self.hidden
            .iter()
            .fold(text.to_string(), |text, (path, name)| {
                text.replace(path.as_str(), name)
            })
    }

    /// Write one file. It appears whole or not at all.
    pub fn save(&self, name: &str, text: &str) -> Result<(), Finding> {
        let path = self.dir.join(name);
        let part = path.with_extension("part");
        path.parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&part, self.redact(text)))
            .and_then(|()| std::fs::rename(&part, &path))
            .map_err(|e| Finding::new("record.write", format!("{name}: {e}")))
    }

    /// Finish the record, whatever the result. A record that cannot be written is
    /// itself a finding, so the run fails.
    pub fn finish(&self, repo: &Path, mut body: Value, mut findings: Vec<Finding>) -> Vec<Finding> {
        body["schema"] = json!(SCHEMA);
        body["source"] = source(repo, &mut findings);
        body["ci"] = CI_VARIABLES
            .iter()
            .filter_map(|(name, variable)| {
                let value = std::env::var(variable).ok().filter(|v| !v.is_empty())?;
                Some((name.to_string(), json!(value)))
            })
            .collect::<serde_json::Map<_, _>>()
            .into();
        body["tools"]["rust"] = rust(repo, &mut findings);
        body["result"] = json!(result(&findings));
        body["findings"] = findings.iter().map(Finding::to_json).collect();
        findings.extend(self.save("record.json", &format!("{body:#}\n")).err());
        findings
    }
}

/// A path as tools print it. Windows resolves one to `\\?\D:\a`, and no tool
/// writes that prefix.
fn plain(path: &str) -> &str {
    path.strip_prefix(r"\\?\")
        .unwrap_or(path)
        .trim_end_matches(['/', '\\'])
}

pub fn result(findings: &[Finding]) -> &'static str {
    if findings.is_empty() {
        "pass"
    } else {
        "fail"
    }
}

fn output(repo: &Path, program: &str, args: &[&str]) -> Result<String, Finding> {
    let failed = |e: String| Finding::new("record.tool", format!("{program} {args:?}: {e}"));
    let output = Command::new(program)
        .current_dir(repo)
        .args(args)
        .output()
        .map_err(|e| failed(e.to_string()))?;
    if !output.status.success() {
        return Err(failed(String::from_utf8_lossy(&output.stderr).into_owned()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// `value`, or null and the reason among the findings.
fn or_null<T: Into<Value>>(value: Result<T, Finding>, findings: &mut Vec<Finding>) -> Value {
    value.map_or_else(
        |finding| {
            findings.push(finding);
            Value::Null
        },
        Into::into,
    )
}

fn source(repo: &Path, findings: &mut Vec<Finding>) -> Value {
    let mut git = |args: &[&str]| or_null(output(repo, "git", args), findings);
    json!({
        "commit": git(&["rev-parse", "HEAD"]),
        "tree": git(&["rev-parse", "HEAD^{tree}"]),
        // Empty when the run used exactly that tree.
        "uncommitted": git(&["status", "--porcelain"]),
    })
}

fn rust(repo: &Path, findings: &mut Vec<Finding>) -> Value {
    let sysroot = output(repo, "rustc", &["--print", "sysroot"]);
    let files = sysroot.and_then(|sysroot| {
        let mut files = Vec::new();
        for dir in ["bin", "lib"] {
            let entries = files::entries(&Path::new(&sysroot).join(dir))
                .map_err(|e| Finding::new("record.tool", e))?;
            files.extend(entries.into_iter().filter(|path| {
                let stem = files::stem(path);
                ["rustc", "cargo"].contains(&stem.as_str()) || stem.contains("rustc_driver")
            }));
        }
        digests(&files)
    });
    json!({
        "rustc": or_null(output(repo, "rustc", &["-vV"]), findings),
        "cargo": or_null(output(repo, "cargo", &["-V"]), findings),
        "sha256": or_null(files, findings),
    })
}

/// The SHA-256 digest of each regular file, by name.
pub fn digests(paths: &[PathBuf]) -> Result<Value, Finding> {
    let mut found = serde_json::Map::new();
    for path in paths.iter().filter(|p| p.is_file()) {
        let bytes = std::fs::read(path)
            .map_err(|e| Finding::new("record.tool", format!("{}: {e}", path.display())))?;
        let digest: String = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        found.insert(files::name(path), digest.into());
    }
    if found.is_empty() {
        return Err(Finding::new("record.tool", "no tool files to digest"));
    }
    Ok(found.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(dir: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(dir.join("record.json")).unwrap()).unwrap()
    }

    #[test]
    fn a_failed_run_leaves_a_record_without_local_paths() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = files::TempDir::new("record").unwrap();
        let place = repo.canonicalize().unwrap().join("src/lib.rs");
        let finding = Finding::new("lint.read", format!("{}: gone", place.display()));
        let evidence = Evidence::new(&repo, dir.path());
        let findings = evidence.finish(&repo, json!({}), vec![finding]);
        assert_eq!(findings.len(), 1);
        let record = read(dir.path());
        assert_eq!(record["result"], "fail");
        assert_eq!(record["findings"][0]["code"], "lint.read");
        assert_eq!(record["source"]["commit"].as_str().unwrap().len(), 40);
        let home = std::env::var("HOME").unwrap();
        assert!(!record.to_string().contains(&home), "{record:#}");
    }

    #[test]
    fn a_record_that_cannot_be_written_fails_the_run() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = files::TempDir::new("no-record").unwrap();
        let blocked = dir.path().join("file");
        std::fs::write(&blocked, "").unwrap();
        let findings = Evidence::new(repo, &blocked).finish(repo, json!({}), vec![]);
        let codes: Vec<_> = findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["record.write"]);
    }

    #[test]
    fn a_resolved_windows_path_loses_its_prefix() {
        assert_eq!(plain(r"\\?\D:\a\zcage"), r"D:\a\zcage");
        assert_eq!(plain("/tmp/"), "/tmp");
    }

    #[test]
    fn digests_are_sha256() {
        let dir = files::TempDir::new("digest").unwrap();
        let file = dir.path().join("abc");
        std::fs::write(&file, "abc").unwrap();
        assert_eq!(
            digests(&[file]).unwrap()["abc"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(digests(&[]).is_err());
    }
}

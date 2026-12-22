//! Check every proof target under `ci/proofs/`: lint, verify the clean source,
//! then require each deliberate break to fail for its stated reason.

use crate::finding::Finding;
use crate::verus::{self, Run};
use crate::{files, lint};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Once this crate exists, a green gate must include it.
const PRODUCTION_CORE: &str = "crates/zcage-policy";
/// The crates.io release matching the pinned Verus.
const PINNED_VSTD: &str = "=0.0.0-2026-12-20-0236";

/// Every target must carry at least these breaks.
const REQUIRED_BREAKS: &[&str] = &[
    "always-deny",
    "drop-liveness",
    "drop-parent",
    "drop-policy",
    "drop-request",
    "drop-resource-match",
    "drop-unknown-right",
    "held-for-delegable",
    "wrong-reason",
];

struct Library {
    /// Relative to the crate directory.
    root: PathBuf,
    name: String,
    edition: String,
}

struct Obligation {
    function: String,
    message: String,
    clause: String,
}

pub fn check_all(repo: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let proofs = repo.join("ci/proofs");
    let targets = match files::entries(&proofs) {
        Ok(targets) => targets,
        Err(error) => return vec![Finding::new("config.no-targets", error)],
    };
    if targets.is_empty() {
        findings.push(Finding::new("config.no-targets", "ci/proofs is empty"));
    }
    let mut covered = BTreeSet::new();
    for target in targets {
        match std::fs::read_to_string(target.join("core")) {
            Ok(core) => {
                let core = core.trim().to_string();
                println!("== target {} ({core})", files::name(&target));
                findings.extend(check_target(&repo.join(&core), &target));
                covered.insert(core);
            }
            Err(error) => findings.push(Finding::new(
                "config.core",
                format!("{}/core: {error}", target.display()),
            )),
        }
    }
    if repo.join(PRODUCTION_CORE).exists() && !covered.contains(PRODUCTION_CORE) {
        findings.push(Finding::new(
            "config.production-uncovered",
            format!("{PRODUCTION_CORE} exists but no ci/proofs target names it"),
        ));
    }
    findings
}

fn check_target(core: &Path, target: &Path) -> Vec<Finding> {
    let library = match library(core) {
        Ok(library) => library,
        Err(findings) => return findings,
    };
    let mut findings = lint_sources(core);
    findings.extend(verify_clean(core, &library, target));
    if findings.is_empty() {
        findings.extend(check_breaks(core, &library, target));
    } else {
        println!("breaks not run: the clean source must pass first");
    }
    findings
}

/// Ask cargo what it would build, so the gate proves that file and no other.
fn library(core: &Path) -> Result<Library, Vec<Finding>> {
    let fail = |code, detail: String| vec![Finding::new(code, detail)];
    let core = core
        .canonicalize()
        .map_err(|e| fail("manifest.read", format!("{}: {e}", core.display())))?;
    let manifest = core.join("Cargo.toml");
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .arg("--manifest-path")
        .arg(&manifest)
        .output()
        .map_err(|e| fail("manifest.read", format!("cargo metadata: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        return Err(fail("manifest.read", stderr));
    }
    let metadata: Value =
        serde_json::from_slice(&output.stdout).map_err(|e| fail("manifest.read", e.to_string()))?;
    let package = metadata["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["manifest_path"].as_str().map(Path::new) == Some(manifest.as_path()))
        .ok_or_else(|| fail("manifest.read", "package not found".into()))?;

    let mut findings = Vec::new();
    if package["features"]
        .as_object()
        .is_some_and(|f| !f.is_empty())
    {
        findings.push(Finding::new(
            "manifest.feature",
            "the core must have no features",
        ));
    }
    let mut library = None;
    for target in package["targets"].as_array().into_iter().flatten() {
        let kind = target["kind"][0].as_str().unwrap_or_default();
        match kind {
            "lib" | "rlib" => {
                let source = Path::new(target["src_path"].as_str().unwrap_or_default());
                match source.strip_prefix(&core) {
                    Ok(root) if root.starts_with("src") => {
                        library = Some(Library {
                            root: root.to_path_buf(),
                            name: target["name"]
                                .as_str()
                                .unwrap_or_default()
                                .replace('-', "_"),
                            edition: target["edition"].as_str().unwrap_or_default().into(),
                        });
                    }
                    _ => findings.push(Finding::new(
                        "manifest.target",
                        format!("library root {} is not under src/", source.display()),
                    )),
                }
            }
            "test" => {}
            "custom-build" => findings.push(Finding::new(
                "manifest.build-script",
                "the core must have no build script",
            )),
            other => findings.push(Finding::new(
                "manifest.target",
                format!("unproved target of kind `{other}`"),
            )),
        }
    }
    for dependency in package["dependencies"].as_array().into_iter().flatten() {
        if dependency["kind"] == "dev" {
            continue;
        }
        let pinned = dependency["kind"].is_null()
            && dependency["name"] == "vstd"
            && dependency["req"] == PINNED_VSTD
            && dependency["rename"].is_null()
            && dependency["target"].is_null()
            && dependency["source"]
                .as_str()
                .is_some_and(|s| s.starts_with("registry+"));
        if !pinned {
            findings.push(Finding::new(
                "manifest.dependency",
                format!(
                    "`{}` is not allowed: only crates.io vstd {PINNED_VSTD}",
                    dependency["name"].as_str().unwrap_or_default()
                ),
            ));
        }
    }
    match library {
        Some(library) if findings.is_empty() => Ok(library),
        Some(_) => Err(findings),
        None => {
            findings.push(Finding::new("manifest.target", "no library under src/"));
            Err(findings)
        }
    }
}

fn lint_sources(core: &Path) -> Vec<Finding> {
    let sources = match files::tree(&core.join("src")) {
        Ok(sources) => sources,
        Err(error) => return vec![Finding::new("lint.read", error)],
    };
    let mut findings = Vec::new();
    for path in sources {
        if path.extension().is_some_and(|e| e == "rs") {
            let shown = path
                .strip_prefix(core)
                .unwrap_or(&path)
                .display()
                .to_string();
            match std::fs::read_to_string(&path) {
                Ok(source) => findings.extend(lint::lint(&shown, &source)),
                Err(error) => findings.push(Finding::new("lint.read", format!("{shown}: {error}"))),
            }
        }
    }
    findings
}

fn required_functions(target: &Path) -> Result<Vec<(String, String)>, String> {
    let path = target.join("required-functions.txt");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut required = Vec::new();
    for line in data_lines(&text) {
        match line.split_once(' ') {
            Some((mode @ ("exec" | "proof"), name)) => {
                required.push((mode.to_string(), name.trim().to_string()));
            }
            _ => return Err(format!("expected `exec|proof <path>`, got `{line}`")),
        }
    }
    if !required.iter().any(|(mode, _)| mode == "exec") {
        return Err("no exec function is required".into());
    }
    Ok(required)
}

fn data_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

fn verify(crate_dir: &Path, library: &Library) -> Result<Run, String> {
    verus::run(crate_dir, &library.root, &library.name, &library.edition)
}

fn verify_clean(core: &Path, library: &Library, target: &Path) -> Vec<Finding> {
    let required = match required_functions(target) {
        Ok(required) => required,
        Err(error) => return vec![Finding::new("config.required-functions", error)],
    };
    let run = match verify(core, library) {
        Ok(run) => run,
        Err(error) => return vec![Finding::new("verify.not-run", error)],
    };
    if !run.verified_something {
        return vec![Finding::new("verify.not-run", run.diagnostics())];
    }
    let mut findings = Vec::new();
    if run.commit != verus::PINNED_COMMIT || !run.toolchain.starts_with(verus::PINNED_RUST) {
        findings.push(Finding::new(
            "verify.toolchain",
            format!("verus {} on {}", run.commit, run.toolchain),
        ));
    }
    if !run.exit_ok || !run.success || run.errors_count != 0 {
        findings.push(Finding::new("verify.failed", run.diagnostics()));
    }
    if !run.entire_crate {
        findings.push(Finding::new("verify.partial", "not the entire crate"));
    }
    for (mode, name) in required {
        match run.functions.get(&name) {
            Some(f) if f.success && f.mode == mode => println!("verified {mode} {name}"),
            Some(f) => findings.push(Finding::new(
                "verify.required-failed",
                format!("{name}: mode {}, success {}", f.mode, f.success),
            )),
            None => findings.push(Finding::new(
                "verify.required-missing",
                format!("{name} was not verified"),
            )),
        }
    }
    findings
}

fn check_breaks(core: &Path, library: &Library, target: &Path) -> Vec<Finding> {
    let patches: Vec<PathBuf> = match files::entries(&target.join("mutants")) {
        Ok(entries) => entries
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "patch"))
            .collect(),
        Err(error) => return vec![Finding::new("config.breaks", error)],
    };
    let present: BTreeSet<String> = patches.iter().map(|p| files::stem(p)).collect();
    let mut findings: Vec<Finding> = REQUIRED_BREAKS
        .iter()
        .filter(|id| !present.contains(**id))
        .map(|id| Finding::new("config.break-missing", format!("no {id}.patch")))
        .collect();
    for patch in patches {
        findings.extend(check_break(core, library, &patch));
    }
    findings
}

fn obligations(path: &Path) -> Result<Vec<Obligation>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let obligations = data_lines(&text)
        .map(|line| {
            let mut parts = line.splitn(3, " | ");
            match (parts.next(), parts.next(), parts.next()) {
                (Some(function), Some(message), Some(clause)) => Ok(Obligation {
                    function: function.trim().into(),
                    message: message.trim().into(),
                    clause: verus::normalize(clause),
                }),
                _ => Err(format!(
                    "expected `function | message | clause`, got `{line}`"
                )),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    if obligations.is_empty() {
        return Err(format!("{}: no expected obligation", path.display()));
    }
    Ok(obligations)
}

fn check_break(core: &Path, library: &Library, patch: &Path) -> Vec<Finding> {
    let id = files::stem(patch);
    let fail = |code, detail: String| vec![Finding::new(code, format!("{id}: {detail}"))];
    let expected = match obligations(&patch.with_extension("expect")) {
        Ok(expected) => expected,
        Err(error) => return fail("config.expect", error),
    };
    let copy = match files::TempDir::new(&id) {
        Ok(copy) => copy,
        Err(error) => return fail("mutant.apply", error),
    };
    if let Err(error) = files::patched_copy(core, copy.path(), patch) {
        return fail("mutant.apply", error);
    }
    let run = match verify(copy.path(), library) {
        Ok(run) => run,
        Err(error) => return fail("mutant.did-not-verify", error),
    };
    if run.exit_ok || run.success {
        return fail("mutant.passed", "the broken source verified".into());
    }
    let failed: BTreeSet<&str> = run
        .functions
        .iter()
        .filter(|(_, f)| !f.success)
        .map(|(name, _)| name.as_str())
        .collect();
    if !run.verified_something || failed.is_empty() {
        return fail("mutant.did-not-verify", run.diagnostics());
    }
    let wanted: BTreeSet<&str> = expected.iter().map(|o| o.function.as_str()).collect();
    if failed != wanted {
        return fail(
            "mutant.wrong-function",
            format!("failed {failed:?}, expected {wanted:?}"),
        );
    }
    let mut findings = Vec::new();
    for o in &expected {
        if !run
            .errors
            .iter()
            .any(|e| e.message == o.message && e.clause == o.clause)
        {
            findings.push(Finding::new(
                "mutant.missing-obligation",
                format!(
                    "{id}: no `{}` at `{}`\n{}",
                    o.message,
                    o.clause,
                    run.diagnostics()
                ),
            ));
        }
    }
    for e in &run.errors {
        if !expected.iter().any(|o| o.message == e.message) {
            findings.push(Finding::new(
                "mutant.unexpected-error",
                format!("{id}: {}", e.rendered),
            ));
        }
    }
    if findings.is_empty() {
        let observed: BTreeSet<String> = run
            .errors
            .iter()
            .map(|e| format!("{} at `{}`", e.message, e.clause))
            .collect();
        println!("break {id}: failed {failed:?}: {observed:?}");
    }
    findings
}

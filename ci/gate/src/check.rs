//! Check every proof target under `ci/proofs/`: lint, verify the clean source,
//! then require each deliberate break to fail for its stated reason.

use crate::finding::Finding;
use crate::record::{self, Evidence};
use crate::verus::{self, Run};
use crate::{files, lint, source};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Once this crate exists, a green gate must include it.
const PRODUCTION_CORE: &str = "crates/zcage-policy";
/// The crates.io release matching the pinned Verus.
const PINNED_VSTD: &str = "=0.0.0-2026-12-20-0236";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
/// The one core that may omit `vstd`, because cargo never builds it.
const FIXTURE_CORE: &str = "ci/stub-core";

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

/// Breaks the production core must carry as well. Nothing else would notice if
/// the lemmas about tightening a policy were weakened (SEC-POL-002).
const PRODUCTION_BREAKS: &[&str] = &["tightening-adds-a-right", "tightening-changes-nothing"];

struct Library {
    /// Relative to the crate directory.
    root: PathBuf,
    name: String,
    edition: String,
}

/// One failed obligation and the function it failed in.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Obligation {
    function: String,
    message: String,
    clause: String,
}

impl std::fmt::Display for Obligation {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let Obligation {
            function,
            message,
            clause,
        } = self;
        write!(f, "{function}: {message} at `{clause}`")
    }
}

impl Obligation {
    fn to_json(&self) -> Value {
        json!({ "function": self.function, "diagnostic": self.message, "clause": self.clause })
    }
}

#[derive(Default)]
pub struct Checked {
    pub findings: Vec<Finding>,
    /// One record for each target.
    pub targets: Vec<Value>,
}

/// One target under `ci/proofs/`.
struct Target<'a> {
    name: String,
    /// The path of the crate, as `core` in the target names it.
    core: String,
    dir: PathBuf,
    /// Where the verifier's own output goes, if it is kept.
    evidence: Option<&'a Evidence>,
}

impl Target<'_> {
    /// Keep what one run of the verifier printed, unchanged except for paths.
    fn keep(&self, run: &str, output: &Run) -> Vec<Finding> {
        let Some(evidence) = self.evidence else {
            return Vec::new();
        };
        let name = format!("verifier/{}/{run}", self.name);
        [
            ("stdout.json", &output.stdout),
            ("stderr.jsonl", &output.stderr),
        ]
        .into_iter()
        .filter_map(|(kind, text)| evidence.save(&format!("{name}.{kind}"), text).err())
        .collect()
    }
}

pub fn check_all(repo: &Path, evidence: Option<&Evidence>) -> Checked {
    let mut checked = Checked::default();
    let findings = &mut checked.findings;
    let proofs = repo.join("ci/proofs");
    let targets = match files::entries(&proofs) {
        Ok(targets) => targets,
        Err(error) => {
            findings.push(Finding::new("config.no-targets", error));
            return checked;
        }
    };
    if targets.is_empty() {
        findings.push(Finding::new("config.no-targets", "ci/proofs is empty"));
    }
    let mut covered = BTreeSet::new();
    for dir in targets {
        match std::fs::read_to_string(dir.join("core")) {
            Ok(core) => {
                let target = Target {
                    name: files::name(&dir),
                    core: core.trim().to_string(),
                    dir,
                    evidence,
                };
                println!("== target {} ({})", target.name, target.core);
                let mut record = json!({ "name": target.name, "core": target.core });
                let found = check_target(&repo.join(&target.core), &target, &mut record);
                record["result"] = json!(record::result(&found));
                checked.targets.push(record);
                findings.extend(found);
                covered.insert(target.core);
            }
            Err(error) => findings.push(Finding::new(
                "config.core",
                format!("{}/core: {error}", dir.display()),
            )),
        }
    }
    if repo.join(PRODUCTION_CORE).exists() && !covered.contains(PRODUCTION_CORE) {
        findings.push(Finding::new(
            "config.production-uncovered",
            format!("{PRODUCTION_CORE} exists but no ci/proofs target names it"),
        ));
    }
    checked
}

fn check_target(core: &Path, target: &Target, record: &mut Value) -> Vec<Finding> {
    record["assumptions"] = assumptions(core);
    record["breaks"] = json!("not run");
    let library = match library(core, target.core != FIXTURE_CORE) {
        Ok(library) => library,
        Err(findings) => return findings,
    };
    let mut findings = lint_sources(core);
    findings.extend(verify_clean(core, &library, target, Some(record)));
    if findings.is_empty() {
        let (found, breaks) = check_breaks(core, &library, target);
        findings.extend(found);
        record["breaks"] = json!(breaks);
    } else {
        println!("breaks not run: the clean source must pass first");
    }
    findings
}

/// What the source takes on trust. A passing core has none, so `searched_for`
/// says what an empty list means. The trusted library and the assumptions about
/// callers are not in the source: see the crate's README.
fn assumptions(core: &Path) -> Value {
    let found = sources(core).map(|sources| {
        let found = sources
            .iter()
            .flat_map(|(file, source)| lint::assumptions(file, source));
        found.collect::<Vec<_>>()
    });
    json!({
        "searched_for": lint::ASSUMPTIONS,
        // Null when the source could not be read, which is a finding too.
        "found_in_source": found.ok(),
        "trusted_library": format!("vstd {PINNED_VSTD}"),
    })
}

/// Ask cargo what it would build, so the gate proves that file and no other.
fn library(core: &Path, vstd_required: bool) -> Result<Library, Vec<Finding>> {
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
    findings.extend(check_dependencies(&package["dependencies"], vstd_required));
    match library {
        Some(library) if findings.is_empty() => Ok(library),
        Some(_) => Err(findings),
        None => {
            findings.push(Finding::new("manifest.target", "no library under src/"));
            Err(findings)
        }
    }
}

/// Only the pinned `vstd` from crates.io may ship with the core.
fn check_dependencies(dependencies: &Value, vstd_required: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut has_vstd = false;
    for dependency in dependencies.as_array().into_iter().flatten() {
        if dependency["kind"] == "dev" {
            continue;
        }
        let pinned = dependency["kind"].is_null()
            && dependency["name"] == "vstd"
            && dependency["req"] == PINNED_VSTD
            && dependency["rename"].is_null()
            && dependency["target"].is_null()
            && dependency["source"] == CRATES_IO;
        if pinned {
            has_vstd = true;
        } else {
            findings.push(Finding::new(
                "manifest.dependency",
                format!(
                    "`{}` is not allowed: only crates.io vstd {PINNED_VSTD}",
                    dependency["name"].as_str().unwrap_or_default()
                ),
            ));
        }
    }
    if vstd_required && !has_vstd {
        findings.push(Finding::new(
            "manifest.vstd-missing",
            format!("the core must depend on crates.io vstd {PINNED_VSTD}"),
        ));
    }
    findings
}

/// Each Rust file of the crate, by its path from the crate directory.
fn sources(core: &Path) -> Result<Vec<(String, String)>, String> {
    let mut sources = Vec::new();
    for path in files::tree(&core.join("src"))? {
        if path.extension().is_some_and(|e| e == "rs") {
            let shown = path.strip_prefix(core).unwrap_or(&path);
            let shown = shown.display().to_string();
            let source = std::fs::read_to_string(&path).map_err(|e| format!("{shown}: {e}"))?;
            sources.push((shown, source));
        }
    }
    Ok(sources)
}

fn lint_sources(core: &Path) -> Vec<Finding> {
    match sources(core) {
        Ok(sources) => lint::lint(&sources),
        Err(error) => vec![Finding::new("lint.read", error)],
    }
}

fn required_functions(dir: &Path) -> Result<Vec<(String, String)>, String> {
    let path = dir.join("required-functions.txt");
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

/// Require `core` to verify completely, with every required function checked.
/// `record` is for the clean source. A control has none.
fn verify_clean(
    core: &Path,
    library: &Library,
    target: &Target,
    record: Option<&mut Value>,
) -> Vec<Finding> {
    let required = match required_functions(&target.dir) {
        Ok(required) => required,
        Err(error) => return vec![Finding::new("config.required-functions", error)],
    };
    let run = match verify(core, library) {
        Ok(run) => run,
        Err(error) => return vec![Finding::new("verify.not-run", error)],
    };
    let mut findings = Vec::new();
    if let Some(record) = record {
        findings.extend(target.keep("clean", &run));
        record["verus"] = json!({
            "commit": run.commit,
            "toolchain": run.toolchain,
            "verified": run.verified_count,
            "errors": run.errors.iter().map(|e| e.rendered.as_str()).collect::<Vec<_>>(),
            "entire_crate": run.entire_crate,
        });
        let proofs = required.iter().map(|(mode, name)| {
            let result = match run.functions.get(name) {
                Some(f) if f.success && f.mode == *mode => "verified",
                Some(_) => "failed",
                None => "missing",
            };
            println!("{result} {mode} {name}");
            json!({ "mode": mode, "name": name, "result": result })
        });
        record["required_proofs"] = proofs.collect();
    }
    if !run.verified_something {
        findings.push(Finding::new("verify.not-run", run.diagnostics()));
        return findings;
    }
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
            Some(f) if f.success && f.mode == mode => {}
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

/// The findings, and each break with what it expected and what failed.
fn check_breaks(core: &Path, library: &Library, target: &Target) -> (Vec<Finding>, Vec<Value>) {
    let required = [
        REQUIRED_BREAKS,
        if target.core == PRODUCTION_CORE {
            PRODUCTION_BREAKS
        } else {
            &[]
        },
    ];
    let listed = list_breaks(&target.dir.join("mutants"), &required.concat());
    let (breaks, mut findings) = match listed {
        Ok(listed) => listed,
        Err(error) => return (vec![Finding::new("config.breaks", error)], Vec::new()),
    };
    let mut records = Vec::new();
    for case in breaks {
        let mut record = json!({ "id": files::stem(&case.patch) });
        let found = check_break(core, library, target, &case, &mut record);
        record["result"] = json!(record::result(&found));
        records.push(record);
        findings.extend(found);
    }
    (findings, records)
}

struct Break {
    patch: PathBuf,
    control: Option<PathBuf>,
}

/// The breaks in `dir`, and what is wrong with the directory itself. Each entry
/// must be a regular file that a break reads under its exact name: anything
/// else would be skipped in silence.
fn list_breaks(dir: &Path, required: &[&str]) -> Result<(Vec<Break>, Vec<Finding>), String> {
    let entries = files::entries(dir)?;
    let mut findings = Vec::new();
    for path in &entries {
        // Not followed: a dangling link would read as no file at all.
        if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
            findings.push(Finding::new(
                "config.not-a-file",
                format!("{} is not a regular file", files::name(path)),
            ));
        }
    }
    let breaks: Vec<Break> = entries
        .iter()
        .filter(|p| {
            let name = files::name(p);
            name.ends_with(".patch") && !name.ends_with(".control.patch")
        })
        .map(|patch| {
            let control = patch.with_extension("control.patch");
            Break {
                patch: patch.clone(),
                control: entries.contains(&control).then_some(control),
            }
        })
        .collect();
    let present: BTreeSet<String> = breaks.iter().map(|b| files::stem(&b.patch)).collect();
    findings.extend(
        required
            .iter()
            .filter(|id| !present.contains(**id))
            .map(|id| Finding::new("config.break-missing", format!("no {id}.patch"))),
    );
    let used: BTreeSet<PathBuf> = breaks
        .iter()
        .flat_map(|b| ["patch", "expect", "control.patch"].map(|kind| b.patch.with_extension(kind)))
        .collect();
    for path in entries.iter().filter(|path| !used.contains(*path)) {
        let name = files::name(path);
        let code = if name.ends_with(".control.patch") {
            "config.orphan-control"
        } else {
            "config.unknown-file"
        };
        findings.push(Finding::new(code, format!("{name} belongs to no break")));
    }
    Ok((breaks, findings))
}

/// A break that needs a proof edit keeps it in `<id>.control.patch`. That edit
/// must verify on its own, or the failure could come from the edit and not from
/// the break. The break then applies on top of it.
fn check_control(
    copy: &Path,
    library: &Library,
    target: &Target,
    control: &Path,
) -> Result<(), (&'static str, String)> {
    files::apply(copy, control).map_err(|e| ("mutant.apply", e))?;
    let mut problems = lint_sources(copy);
    problems.extend(verify_clean(copy, library, target, None));
    if problems.is_empty() {
        return Ok(());
    }
    let problems: Vec<String> = problems
        .iter()
        .map(|f| format!("[{}] {}", f.code, f.detail.trim_end()))
        .collect();
    Err(("mutant.control-failed", problems.join("\n")))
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

fn check_break(
    core: &Path,
    library: &Library,
    target: &Target,
    case: &Break,
    record: &mut Value,
) -> Vec<Finding> {
    let patch = &case.patch;
    let id = files::stem(patch);
    let fail = |code, detail: String| vec![Finding::new(code, format!("{id}: {detail}"))];
    let expected = match obligations(&patch.with_extension("expect")) {
        Ok(expected) => expected,
        Err(error) => return fail("config.expect", error),
    };
    record["expected"] = expected.iter().map(Obligation::to_json).collect();
    let copy = match files::TempDir::new(&id) {
        Ok(copy) => copy,
        Err(error) => return fail("mutant.apply", error),
    };
    if let Err(error) = files::copy_tree(core, copy.path()) {
        return fail("mutant.apply", error);
    }
    if let Some(control) = &case.control {
        if let Err((code, detail)) = check_control(copy.path(), library, target, control) {
            return fail(code, detail);
        }
        println!("break {id}: control verifies");
        record["control"] = json!("verified");
    }
    if let Err(error) = files::apply(copy.path(), patch) {
        return fail("mutant.apply", error);
    }
    let run = match verify(copy.path(), library) {
        Ok(run) => run,
        Err(error) => return fail("mutant.did-not-verify", error),
    };
    let unwritten = target.keep(&id, &run);
    if !unwritten.is_empty() {
        return unwritten;
    }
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
    record["failed_functions"] = json!(failed);
    let wanted: BTreeSet<&str> = expected.iter().map(|o| o.function.as_str()).collect();
    if failed != wanted {
        return fail(
            "mutant.wrong-function",
            format!("failed {failed:?}, expected {wanted:?}"),
        );
    }
    let functions = match source_functions(copy.path(), library) {
        Ok(functions) => functions,
        Err(error) => return fail("mutant.unattributed", error),
    };
    let mut observed = BTreeSet::new();
    for e in &run.errors {
        let owner =
            e.at.as_ref()
                .and_then(|(file, line, column)| source::owner(&functions, file, *line, *column));
        let Some(owner) = owner else {
            return fail("mutant.unattributed", e.rendered.clone());
        };
        if functions.iter().filter(|f| f.name == owner.name).count() > 1 {
            return fail(
                "mutant.ambiguous-function",
                format!("two functions are named {}", owner.name),
            );
        }
        observed.insert(Obligation {
            function: owner.name.clone(),
            message: e.message.clone(),
            clause: e.clause.clone(),
        });
    }
    record["observed"] = observed.iter().map(Obligation::to_json).collect();
    let expected: BTreeSet<Obligation> = expected.into_iter().collect();
    let findings: Vec<Finding> = expected
        .difference(&observed)
        .map(|o| {
            Finding::new(
                "mutant.missing-obligation",
                format!("{id}: did not fail: {o}"),
            )
        })
        .chain(
            observed
                .difference(&expected)
                .map(|o| Finding::new("mutant.unexpected-error", format!("{id}: not listed: {o}"))),
        )
        .collect();
    if findings.is_empty() {
        for o in &observed {
            println!("break {id}: {o}");
        }
    }
    findings
}

fn source_functions(core: &Path, library: &Library) -> Result<Vec<source::Function>, String> {
    let mut functions = Vec::new();
    for (file, text) in sources(core)? {
        let file = Path::new(&file);
        functions.extend(source::functions(
            &library.name,
            &library.root,
            file,
            &text,
        )?);
    }
    Ok(functions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn codes(dependencies: Value) -> Vec<&'static str> {
        check_dependencies(&dependencies, true)
            .iter()
            .map(|f| f.code)
            .collect()
    }

    fn vstd(source: &str) -> Value {
        json!({ "name": "vstd", "req": PINNED_VSTD, "source": source, "kind": null })
    }

    #[test]
    fn requires_the_pinned_vstd_from_crates_io() {
        assert_eq!(codes(json!([vstd(CRATES_IO)])), Vec::<&str>::new());
        assert_eq!(codes(json!([])), ["manifest.vstd-missing"]);
        assert_eq!(
            codes(json!([vstd("registry+https://example.invalid/index")])),
            ["manifest.dependency", "manifest.vstd-missing"]
        );
        let mut other = vstd(CRATES_IO);
        other["req"] = json!("^0.0.0");
        assert_eq!(
            codes(json!([other])),
            ["manifest.dependency", "manifest.vstd-missing"]
        );
        assert!(check_dependencies(&json!([]), false).is_empty());
    }

    /// The self-tests only have the stub, so they cannot show this.
    #[test]
    fn the_production_core_needs_its_own_breaks() {
        let dir = files::TempDir::new("production-breaks").unwrap();
        for id in REQUIRED_BREAKS {
            std::fs::write(dir.path().join(format!("{id}.patch")), "").unwrap();
        }
        let (_, findings) = list_breaks(dir.path(), PRODUCTION_BREAKS).unwrap();
        let codes: Vec<_> = findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["config.break-missing"; 2]);
    }

    /// A control that cannot be read must not pass for no control at all. The
    /// self-test copier refuses links, so this cannot be a self-test case.
    #[cfg(unix)]
    #[test]
    fn a_dangling_control_link_is_red() {
        let dir = files::TempDir::new("dangling-control").unwrap();
        for id in REQUIRED_BREAKS {
            std::fs::write(dir.path().join(format!("{id}.patch")), "").unwrap();
        }
        let control = dir.path().join("drop-policy.control.patch");
        std::os::unix::fs::symlink("no-such-fixture", &control).unwrap();

        let (breaks, findings) = list_breaks(dir.path(), REQUIRED_BREAKS).unwrap();
        let codes: Vec<_> = findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["config.not-a-file"]);
        let case = breaks
            .iter()
            .find(|b| files::stem(&b.patch) == "drop-policy")
            .unwrap();
        assert_eq!(case.control.as_deref(), Some(control.as_path()));
    }
}

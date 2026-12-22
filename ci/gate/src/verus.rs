//! Run the pinned Verus on one crate root and read its machine-readable output.

use crate::finding::Finding;
use crate::{files, record};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const PINNED_COMMIT: &str = "7c69201dc9760da87be2306d74fc2f281a4fbf50";
pub const PINNED_RUST: &str = "1.100.1";

pub struct Function {
    pub mode: String,
    pub success: bool,
}

pub struct Error {
    pub message: String,
    /// The source text of the primary span, such as the failed `ensures` clause.
    pub clause: String,
    /// rustc errors carry a code. Verification failures do not.
    pub has_code: bool,
    pub rendered: String,
    /// Where the primary span starts: file, line and column, counted from 1.
    pub at: Option<(String, usize, usize)>,
}

#[derive(Default)]
pub struct Run {
    pub exit_ok: bool,
    /// Verus reached verification and reported results for the crate.
    pub verified_something: bool,
    pub success: bool,
    pub verified_count: Option<u64>,
    pub errors_count: u64,
    pub entire_crate: bool,
    pub commit: String,
    pub toolchain: String,
    pub functions: BTreeMap<String, Function>,
    pub errors: Vec<Error>,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    pub fn diagnostics(&self) -> String {
        if self.errors.is_empty() {
            self.stderr.chars().take(2000).collect()
        } else {
            self.errors.iter().map(|e| e.rendered.as_str()).collect()
        }
    }
}

fn binary() -> OsString {
    std::env::var_os("VERUS").unwrap_or_else(|| "verus".into())
}

/// What the installed release says it is, and the digest of each of its files.
/// They include the solver and the library whose specifications are trusted.
pub fn release() -> Result<Value, Finding> {
    let failed = |e: String| Finding::new("record.tool", e);
    let binary = PathBuf::from(binary());
    let search = std::env::var_os("PATH").unwrap_or_default();
    // A name without a directory comes from PATH, as `Command` would find it.
    let path = if binary.components().count() > 1 {
        binary
    } else {
        std::env::split_paths(&search)
            .map(|dir| dir.join(&binary))
            .find(|path| path.is_file())
            .ok_or_else(|| failed("verus is not on PATH".into()))?
    };
    let path = path.canonicalize().map_err(|e| failed(e.to_string()))?;
    let dir = path.parent().unwrap_or(&path);
    let version = std::fs::read_to_string(dir.join("version.json"))
        .map_err(|e| failed(format!("version.json: {e}")))?;
    let version: Value = serde_json::from_str(&version).map_err(|e| failed(e.to_string()))?;
    Ok(json!({
        "version": version,
        "sha256": record::digests(&files::entries(dir).map_err(failed)?)?,
    }))
}

pub fn run(crate_dir: &Path, root: &Path, crate_name: &str, edition: &str) -> Result<Run, String> {
    let binary = binary();
    let output = Command::new(&binary)
        .current_dir(crate_dir)
        // Each of these would swap the solver behind the pinned verifier.
        .env_remove("VERUS_Z3_PATH")
        .env_remove("VERUS_CVC5_PATH")
        .env_remove("VERUS_SINGULAR_PATH")
        .arg("--crate-type=lib")
        .arg(format!("--crate-name={crate_name}"))
        .arg(format!("--edition={edition}"))
        .args(["--no-cheating", "--output-json", "--time-expanded"])
        .args(["--error-format=json", "--multiple-errors", "20"])
        .arg(root)
        .output()
        .map_err(|e| format!("cannot run {binary:?}: {e}"))?;
    Ok(parse(
        output.status.success(),
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    ))
}

fn parse(exit_ok: bool, stdout: &str, stderr: &str) -> Run {
    let mut run = Run {
        exit_ok,
        stdout: stdout.to_string(),
        stderr: stderr.to_string(),
        ..Run::default()
    };
    for line in stderr.lines().filter(|l| l.starts_with('{')) {
        let Ok(d) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let message = d["message"].as_str().unwrap_or_default();
        if d["level"] != "error" || message.starts_with("aborting due to") {
            continue;
        }
        run.errors.push(Error {
            message: message.to_string(),
            clause: primary_text(&d),
            at: primary_start(&d),
            has_code: !d["code"].is_null(),
            rendered: d["rendered"].as_str().unwrap_or(message).to_string(),
        });
    }
    let Ok(json) = serde_json::from_str::<Value>(stdout) else {
        return run;
    };
    run.commit = json["verus"]["commit"].as_str().unwrap_or_default().into();
    run.toolchain = json["verus"]["toolchain"]
        .as_str()
        .unwrap_or_default()
        .into();
    let results = &json["verification-results"];
    run.success = results["success"] == true;
    run.verified_count = results["verified"].as_u64();
    run.errors_count = results["errors"].as_u64().unwrap_or(u64::MAX);
    run.entire_crate = results["is-verifying-entire-crate"] == true;
    let modules = json["times-ms"]["smt"]["smt-run-module-times"].as_array();
    for function in modules
        .into_iter()
        .flatten()
        .filter_map(|m| m["function-breakdown"].as_array())
        .flatten()
    {
        let Some(name) = function["function"].as_str() else {
            continue;
        };
        let entry = run.functions.entry(name.to_string()).or_insert(Function {
            mode: function["mode:"].as_str().unwrap_or_default().into(),
            success: true,
        });
        entry.success &= function["success"] == true;
    }
    run.verified_something = results["encountered-vir-error"] == false
        && results["verified"].is_u64()
        && !run.functions.is_empty()
        && !run.errors.iter().any(|e| e.has_code);
    run
}

fn primary_text(diagnostic: &Value) -> String {
    let mut text = String::new();
    for span in diagnostic["spans"].as_array().into_iter().flatten() {
        if span["is_primary"] != true {
            continue;
        }
        for line in span["text"].as_array().into_iter().flatten() {
            let source = line["text"].as_str().unwrap_or_default();
            let start = line["highlight_start"].as_u64().unwrap_or(1) as usize;
            let end = line["highlight_end"].as_u64().unwrap_or(1) as usize;
            text.extend(
                source
                    .chars()
                    .skip(start.saturating_sub(1))
                    .take(end.saturating_sub(start)),
            );
            text.push(' ');
        }
    }
    normalize(&text)
}

fn primary_start(diagnostic: &Value) -> Option<(String, usize, usize)> {
    let span = diagnostic["spans"]
        .as_array()?
        .iter()
        .find(|s| s["is_primary"] == true)?;
    let file = span["file_name"].as_str()?;
    Some((
        file.trim_start_matches("./").to_string(),
        span["line_start"].as_u64()? as usize,
        span["column_start"].as_u64()? as usize,
    ))
}

pub fn normalize(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

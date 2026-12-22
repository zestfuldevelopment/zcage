//! Runs the shared decision vectors against the compiled core (SEC-PLAT-001,
//! SEC-AUTH-001, SEC-POL-002).
//!
//! `[FILE] [--report OUT]` runs the vectors, from `../vectors.json` unless a
//! file is named. It exits 0 if every vector matches, 1 if any differs and 2 if
//! the file cannot be read or does not cover what it claims to.
//!
//! `record DIR OUT` writes the record of a CI job from what its steps left in
//! `DIR`. See `record.rs`.

mod check;
mod file;
mod record;

use std::process::ExitCode;

use sha2::{Digest, Sha256};

const COMMITTED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors.json");

fn run(path: &str) -> Result<record::Report, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let file: file::File = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let vectors = check::vectors(&file)?;
    println!(
        "target: {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("expected results written from: {}", file.contract);
    println!(
        "vectors: {} cases and {} combination rows",
        file.cases.len(),
        file.combinations.rows.len()
    );

    let mut failed = 0;
    for vector in &vectors {
        let wrong = check::run(vector)?;
        if !wrong.is_empty() {
            failed += 1;
            println!("MISMATCH {}", vector.name);
            for line in wrong {
                println!("  {line}");
            }
        }
    }
    println!(
        "{} of {} vectors match",
        vectors.len() - failed,
        vectors.len()
    );
    let digest = Sha256::digest(text.as_bytes());
    Ok(record::Report {
        vectors_sha256: digest.iter().map(|byte| format!("{byte:02x}")).collect(),
        cases: file.cases.len(),
        rows: file.combinations.rows.len(),
        total: vectors.len(),
        matched: vectors.len() - failed,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        profile: if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
        .to_string(),
    })
}

fn write(path: &str, value: &impl serde::Serialize) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("{path}: {e}"))
}

fn vectors(path: &str, report: Option<&str>) -> Result<ExitCode, String> {
    let ran = run(path)?;
    if let Some(out) = report {
        write(out, &ran)?;
    }
    Ok(if ran.matched == ran.total {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn write_record(dir: &str, out: &str) -> Result<ExitCode, String> {
    let record = record::assemble(
        |name| std::env::var(name).ok(),
        |name| std::fs::read_to_string(std::path::Path::new(dir).join(name)).ok(),
    )?;
    write(out, &record)?;
    println!("{record:#}");
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["record", dir, out] => write_record(dir, out),
        [] => vectors(COMMITTED, None),
        ["--report", out] => vectors(COMMITTED, Some(out)),
        [path] => vectors(path, None),
        [path, "--report", out] => vectors(path, Some(out)),
        _ => Err("usage: [FILE] [--report OUT] | record DIR OUT".to_string()),
    };
    done.unwrap_or_else(|error| {
        eprintln!("error: {error}");
        ExitCode::from(2)
    })
}

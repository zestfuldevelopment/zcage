//! Runs the shared decision vectors against the compiled core (SEC-PLAT-001,
//! SEC-AUTH-001, SEC-POL-002).
//!
//! With no argument it reads `../vectors.json`. It exits 0 if every vector
//! matches, 1 if any differs and 2 if the file cannot be read or does not cover
//! what it claims to.

mod check;
mod file;

use std::process::ExitCode;

const COMMITTED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors.json");

fn run(path: &str) -> Result<usize, String> {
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
    Ok(failed)
}

fn main() -> ExitCode {
    let path = std::env::args().nth(1);
    match run(path.as_deref().unwrap_or(COMMITTED)) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(1),
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

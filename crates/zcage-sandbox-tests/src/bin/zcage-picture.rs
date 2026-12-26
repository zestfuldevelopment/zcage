//! `zcage-picture take <new file> <folder>...` writes what is on this machine, without these
//! folders and the one that the file is in. It says how many things and how long it took.
//! `zcage-picture changes <before> <after>` says what differs, whoever did it. That differs
//! is no failure.
//! `zcage-picture compare <before> <after> installed|kept|gone|same` says what is not as the
//! installation's list says, and fails if something isn't. `same` is for two pictures
//! between which nothing was to be changed.
//!
//! **A picture is never published,** because it names every file of the machine. So its folder
//! has to be one that only its owner can enter, and the others need the same user. What they
//! print has only the paths that differ, and [some names not at all](Names).
//!
//! [Names]: zcage_sandbox_tests::picture::Names
#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    let words: Vec<String> = std::env::args().skip(1).collect();
    match linux::run(&words) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("zcage-picture: {why}");
            ExitCode::from(2)
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::path::Path;
    use std::time::Instant;
    use zcage_artifacts::{Cpu, LIST};
    use zcage_sandbox_tests::picture::{
        BY_ITSELF, Picture, Stage, first, judged, not_whole, private, report, taken_line,
    };

    fn read(path: &str) -> Result<Picture, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        Picture::read(&text).map_err(|why| format!("{path}: {why}"))
    }

    pub fn run(words: &[String]) -> Result<bool, String> {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let (text, passed) = match words[..] {
            ["take", to, ref without @ ..] => {
                let started = Instant::now();
                let to = Path::new(to);
                let mut file = private(to).map_err(|e| format!("{to:?}: {e}"))?;
                let folder = to.parent().and_then(Path::to_str).ok_or("no folder")?;
                let without = without.iter().chain([&folder]);
                let without: Vec<String> = without.map(|w| (*w).to_owned()).collect();
                let picture = Picture::take(Path::new("/"), &without).map_err(|e| e.to_string())?;
                let done = file.write_all(picture.text().as_bytes());
                done.map_err(|e| format!("{to:?}: {e}"))?;
                let name = to.file_name().unwrap_or_default().to_string_lossy();
                let seconds = started.elapsed().as_secs_f64();
                let things = picture.things.len();
                // Only how many: the program takes another picture if there are any.
                let torn = not_whole(&[&picture], BY_ITSELF).len();
                let text = taken_line(&name, things, seconds, torn);
                (text, true)
            }
            ["changes", before, after] => (report(&read(before)?, &read(after)?)?, true),
            ["compare", before, after, stage] => {
                let stage = match stage {
                    "installed" => Stage::Installed,
                    "kept" => Stage::Kept,
                    "gone" => Stage::Gone,
                    "same" => Stage::Same,
                    _ => return Err(format!("no such stage: {stage}")),
                };
                let (before, after) = (read(before)?, read(after)?);
                let list = (&LIST, Cpu::HERE);
                let found = judged(&before, &after, stage, BY_ITSELF, list)?;
                let (old, new) = (before.things.len(), after.things.len());
                let top = format!("compared: {old} places before, {new} after\n");
                // Before the findings, so that no limit of lines cuts it off.
                let over: String = found.passed.iter().map(|l| format!("{l}\n")).collect();
                let unsure = found.unsure;
                // Always, also when there were none.
                let over = format!("went or changed during a picture: {unsure}\n{over}");
                (top + &over + &first(&found.odd), found.odd.is_empty())
            }
            _ => return Err("take, changes or compare".to_owned()),
        };
        let done = std::io::stdout().write_all(text.as_bytes());
        done.map_err(|e| e.to_string())?;
        Ok(passed)
    }
}

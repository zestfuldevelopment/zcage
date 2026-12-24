//! `zcage-image downloads CPU` prints what to fetch, for `curl --config`.
//! `zcage-image build CPU DOWNLOADS NEW` makes the image in the folder NEW.
//! `zcage-image check CPU FOLDER` says whether a folder is exactly the image.
//!
//! CPU is `arm64` or `x86_64`. It doesn't have to be the one of this computer, because
//! nothing of the image runs here.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    match linux::run() {
        Ok(said) => {
            print!("{said}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("zcage-image: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use zcage_artifacts::{Cpu, LIST};
    use zcage_image::build::{build, check, downloads};

    pub fn run() -> Result<String, String> {
        let user = std::fs::metadata("/proc/self").map_err(|e| format!("/proc/self: {e}"))?;
        if user.uid() == 0 {
            return Err("not as root".to_owned());
        }
        let arguments: Vec<_> = std::env::args_os().skip(1).collect();
        let words: Vec<_> = arguments.iter().map(|a| a.to_str()).collect();
        let cpu = match words.get(1) {
            Some(Some("arm64")) => Cpu::Arm64,
            Some(Some("x86_64")) => Cpu::X86_64,
            _ => return Err("the second argument is arm64 or x86_64".to_owned()),
        };
        let path = |n: usize| Path::new(&arguments[n]);
        let done = |text: &str| format!("{text}\n");
        match (words[0], arguments.len()) {
            (Some("downloads"), 2) => downloads(&LIST, cpu),
            (Some("build"), 4) => {
                build(&LIST, cpu, path(2), path(3)).map(|()| done("the image is made"))
            }
            (Some("check"), 3) => {
                check(&LIST, cpu, path(2)).map(|()| done("it is the listed image"))
            }
            _ => return Err("it takes downloads, build or check, as its source says".to_owned()),
        }
        .map_err(|why| why.to_string())
    }
}

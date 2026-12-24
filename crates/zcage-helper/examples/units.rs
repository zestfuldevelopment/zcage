//! `units FOLDER`: writes the helper's unit files into FOLDER. It installs nothing.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    let folder = std::env::args_os().nth(1);
    let folder = folder.ok_or_else(|| std::io::Error::other("it needs a folder"))?;
    for (name, text) in zcage_helper::units::all() {
        std::fs::write(std::path::Path::new(&folder).join(name), text)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(2);
}

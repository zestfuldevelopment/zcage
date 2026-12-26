//! `zcage-seal-test FOLDER`: shows that the copies cannot be sealed while a file
//! in them is open for writing (SEC-FS-001).
//!
//! It runs as root, because it mounts a filesystem in memory on FOLDER, which it
//! makes and removes. It mounts and seals with the helper's own code and starts
//! no other program than itself. **Root opens nothing in the mount.** A child
//! without root makes the one file there.
//!
//! **It refuses to run anywhere but on a GitHub-hosted machine.**
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitCode, Stdio};
    use zcage_helper::guard::{IMAGE_DATA, only_on_a_disposable_machine};
    use zcage_helper::mount::{self, Room};
    use zcage_helper::spec::Id;
    use zcage_protocol::message::Reason;

    /// The user and group of the child. Nobody else on the machine has them. They
    /// differ, so that a mix-up shows.
    const HOLDER: Id = Id {
        user: 65533,
        group: 65532,
    };
    const ROOM: Room = Room {
        bytes: 1 << 20,
        entries: 10,
    };

    pub fn main() -> ExitCode {
        let variable = |name: &str| std::env::var_os(name);
        if let Err(reason) = only_on_a_disposable_machine(variable, Path::new(IMAGE_DATA)) {
            eprintln!("refused: {}", reason.name());
            return ExitCode::from(2);
        }
        let arguments: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
        let done = match &arguments[..] {
            [word] if word.as_os_str() == "hold" => hold().map_err(|e| e.to_string()),
            [folder] if folder.is_absolute() => seal(folder),
            _ => Err("it takes one absolute path".to_owned()),
        };
        match done {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        }
    }

    /// The child. It answers each line it gets with one of its own.
    fn hold() -> io::Result<()> {
        if fs::metadata("/proc/self")?.uid() != HOLDER.user {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut next = io::stdin().lock().lines();
        let mut file = File::create_new("held")?;
        file.write_all(b"made up")?;
        println!("open");
        next.next().transpose()?;
        drop(file);
        println!("closed");
        next.next().transpose()?;
        let again = OpenOptions::new().append(true).open("held");
        let new = File::create_new("new");
        let number = |r: io::Result<File>| r.err().and_then(|e| e.raw_os_error());
        println!("write {:?}, new {:?}", number(again), number(new));
        Ok(())
    }

    /// Unmounts and removes the folder, however this ends.
    struct Folder<'a>(&'a Path);

    impl Drop for Folder<'_> {
        fn drop(&mut self) {
            if let Err(e) = mount::remove_all(self.0) {
                eprintln!("the mount stays: {e}");
            }
            if let Err(e) = fs::remove_dir(self.0) {
                eprintln!("the folder stays: {e}");
            }
        }
    }

    /// Ends the child, however this ends. Otherwise its open file could keep the
    /// mount there.
    struct Holder(Child);

    impl Drop for Holder {
        fn drop(&mut self) {
            // After a `wait` that worked, both do nothing.
            let ended = self.0.kill().and_then(|()| self.0.wait());
            if let Err(e) = ended {
                eprintln!("the child stays: {e}");
            }
        }
    }

    fn seal(at: &Path) -> Result<(), String> {
        let said = |e: io::Error| e.to_string();
        fs::create_dir(at).map_err(said)?;
        let _folder = Folder(at);
        mount::make(at, HOLDER, ROOM).map_err(|why| format!("not mounted: {why:?}"))?;

        // As in the helper: the child starts in the folder, and root opens nothing.
        let program = std::env::current_exe().map_err(said)?;
        std::env::set_current_dir(at).map_err(said)?;
        let child = Command::new(program)
            .arg("hold")
            .env_clear()
            .envs(["GITHUB_ACTIONS", "RUNNER_ENVIRONMENT"].map(|n| (n, variable(n))))
            // This also empties the groups, because this is root.
            .uid(HOLDER.user)
            .gid(HOLDER.group)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map(Holder);
        std::env::set_current_dir("/").map_err(said)?;
        let mut child = child.map_err(said)?;
        let (Some(mut to), Some(from)) = (child.0.stdin.take(), child.0.stdout.take()) else {
            return Err("the child has no pipes".to_owned());
        };
        let mut from = BufReader::new(from).lines();
        let mut hears = |wanted: &str| match from.next() {
            Some(Ok(line)) if line == wanted => Ok(()),
            other => Err(format!("the child said {other:?} and not {wanted:?}")),
        };

        hears("open")?;
        let early = mount::seal(at);
        if early != Err(Reason::CopiesNotSealed) || !shows(at, false)? {
            return Err(format!("sealed while a file was open: {early:?}"));
        }
        println!("open for writing: copies_not_sealed, and still rw");

        writeln!(to, "close").map_err(said)?;
        hears("closed")?;
        mount::seal(at).map_err(|why| format!("not sealed after it was closed: {why:?}"))?;
        if !shows(at, true)? {
            return Err("the kernel does not show it as sealed".to_owned());
        }
        println!("closed: sealed, and ro");

        // 30 is a read-only filesystem.
        writeln!(to, "try").map_err(said)?;
        hears("write Some(30), new Some(30)")?;
        println!("afterwards: no write and no new file, both with error 30");
        let status = child.0.wait().map_err(said)?;
        status.success().then_some(()).ok_or(status.to_string())
    }

    fn variable(name: &str) -> std::ffi::OsString {
        std::env::var_os(name).unwrap_or_default()
    }

    /// Whether the kernel shows exactly what the helper would want to see.
    fn shows(at: &Path, sealed: bool) -> Result<bool, String> {
        let text = fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
        Ok(mount::is_as_asked(&text, at, HOLDER, ROOM, sealed))
    }
}

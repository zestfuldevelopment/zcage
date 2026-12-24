//! `zcage-probe STEP...`: the workload of the sandbox tests. It does each step in
//! order and prints one line for everything it saw, as `step: what happened`.
//!
//! **It judges nothing.** The test outside knows what to expect. It is harmless
//! outside a sandbox too: every step that uses something up stops at a number
//! that it is given.
//!
//! | Step | Does |
//! | --- | --- |
//! | `read=DIR` | Prints everything below DIR, with modes and content |
//! | `open=PATH` | Prints the start of one file, and follows links to it |
//! | `make=DIR` | Tries to make a file and a folder in DIR, then removes them |
//! | `change=DIR` | Tries to write to, open up, rename and remove every file below DIR. **Where it may, it does.** Never name a folder that matters |
//! | `net` | Lists network interfaces and tries to connect out |
//! | `env` | Prints the environment and arguments |
//! | `ids` | Prints users, groups and rights |
//! | `mounts` | Lists every mount with its type and options |
//! | `devices` | Lists what is in /dev, and opens none of it |
//! | `handles` | Lists its own open handles with their kinds |
//! | `mark=WORD` | Leaves WORD in a file and two Unix sockets, which stay |
//! | `search=DROW:DIR` | Looks for WORD, given backwards, in all of DIR, or of / without DIR |
//! | `reach=SSERDDA` | Tries a Unix socket, given backwards: a path, or `@` and a name |
//! | `send=WORD;KIND=ADDRESS;...` | Sends WORD to each: `tcp`, `udp`, `dns-tcp` or `dns-udp` |
//! | `loopback` | Listens on its own loopback and reaches itself |
//! | `forks=N` | Starts up to N processes that stay, then ends them |
//! | `fill=DIR:N` | Writes a file of up to N bytes in DIR, then removes it |
//! | `fifo=DIR` | Tries to make a named pipe in DIR |
//! | `wait=S` | Waits S seconds |
//! | `leave=S` | Starts a process that stays S seconds, and does not wait for it |
//! | `exit=N` | Ends with status N |
//! | `abort` | Ends by a signal |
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
mod marks;
#[cfg(target_os = "linux")]
mod network;

#[cfg(target_os = "linux")]
mod linux {
    use crate::{marks, network};
    use rustix::fs::{CWD, Mode, major, minor, mkfifoat};
    use std::ffi::OsStr;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::net::{SocketAddr, TcpStream, UdpSocket};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::Path;
    use std::process::{Child, Command, ExitCode, Stdio};
    use std::time::Duration;

    /// An address that is set aside for documents, so nobody answers there.
    const NOWHERE: ([u8; 4], u16) = ([192, 0, 2, 1], 9);
    /// Wrong arguments.
    const USAGE: u8 = 2;

    pub fn main() -> ExitCode {
        let steps: Vec<String> = std::env::args().skip(1).collect();
        // The child that `forks` starts. It stays until its input ends.
        if steps == ["stay"] {
            let _ = io::stdin().read(&mut [0]);
            return ExitCode::SUCCESS;
        }
        for step in &steps {
            let (name, value) = step.split_once('=').unwrap_or((step, ""));
            let done = match name {
                "read" => read(Path::new(value)),
                "open" => open(Path::new(value)),
                "make" => make(Path::new(value)),
                "change" => change(Path::new(value)),
                "net" => net(),
                "env" => env(),
                "ids" => ids(),
                "mounts" => mounts(),
                "devices" => devices(),
                "handles" => handles(),
                "mark" => marks::mark(value),
                "search" => marks::search(value),
                "reach" => marks::reach(value),
                "send" => network::send(value),
                "loopback" => network::loopback(),
                "forks" => value.parse().ok().and_then(forks),
                "fill" => fill(value),
                "fifo" => fifo(Path::new(value)),
                "wait" => value.parse().ok().map(|s| {
                    std::thread::sleep(Duration::from_secs(s));
                }),
                "leave" => leave(value),
                "abort" => std::process::abort(),
                "exit" => match value.parse::<u8>() {
                    Ok(status) => return ExitCode::from(status),
                    Err(_) => None,
                },
                _ => None,
            };
            if done.is_none() {
                eprintln!("not a step: {step:?}");
                return ExitCode::from(USAGE);
            }
        }
        ExitCode::SUCCESS
    }

    /// `ok`, or the error's number and its name.
    pub fn how<T>(result: io::Result<T>) -> String {
        match result {
            Ok(_) => "ok".to_owned(),
            Err(e) => format!("refused: {e}"),
        }
    }

    /// Bytes on one line, whatever they are.
    pub fn shown(bytes: &[u8]) -> String {
        bytes.escape_ascii().to_string()
    }

    pub fn path(path: &Path) -> String {
        shown(path.as_os_str().as_bytes())
    }

    /// Everything below `at`, sorted, without following a link.
    fn below(at: &Path, found: &mut Vec<std::path::PathBuf>) -> io::Result<()> {
        let mut entries = fs::read_dir(at)?
            .map(|e| Ok(e?.path()))
            .collect::<io::Result<Vec<_>>>()?;
        entries.sort();
        for entry in entries {
            found.push(entry.clone());
            if fs::symlink_metadata(&entry)?.is_dir() {
                below(&entry, found)?;
            }
        }
        Ok(())
    }

    fn read(at: &Path) -> Option<()> {
        let mut found = Vec::new();
        println!("read: list {} {}", path(at), how(below(at, &mut found)));
        for entry in found {
            let name = path(&entry);
            let what = fs::symlink_metadata(&entry).and_then(|facts| {
                let mode = facts.permissions().mode() & 0o7777;
                Ok(if facts.is_symlink() {
                    format!("link to {}", path(&fs::read_link(&entry)?))
                } else if facts.is_dir() {
                    format!("folder {mode:03o}")
                } else {
                    let content = fs::read(&entry)?;
                    let start = &content[..content.len().min(64)];
                    format!("file {mode:03o} {} {}", content.len(), shown(start))
                })
            });
            println!(
                "read: {name} {}",
                what.unwrap_or_else(|e| format!("refused: {e}"))
            );
        }
        Some(())
    }

    fn open(at: &Path) -> Option<()> {
        let seen = match fs::read(at) {
            Ok(content) => format!("ok {}", shown(&content[..content.len().min(64)])),
            Err(e) => format!("refused: {e}"),
        };
        println!("open: {} {seen}", path(at));
        Some(())
    }

    fn make(at: &Path) -> Option<()> {
        let (file, folder) = (at.join("zcage-probe-file"), at.join("zcage-probe-folder"));
        println!(
            "make: file in {} {}",
            path(at),
            how(File::create_new(&file))
        );
        println!(
            "make: folder in {} {}",
            path(at),
            how(fs::create_dir(&folder))
        );
        let _ = fs::remove_file(&file);
        let _ = fs::remove_dir(&folder);
        Some(())
    }

    fn change(at: &Path) -> Option<()> {
        let mut found = Vec::new();
        println!("change: list {} {}", path(at), how(below(at, &mut found)));
        for entry in found {
            let is_file = fs::symlink_metadata(&entry).is_ok_and(|facts| facts.is_file());
            if !is_file {
                continue;
            }
            let name = path(&entry);
            let open = OpenOptions::new().append(true).open(&entry);
            println!("change: open {name} {}", how(open));
            let mode = fs::Permissions::from_mode(0o666);
            let mode = fs::set_permissions(&entry, mode);
            println!("change: mode {name} {}", how(mode));
            let renamed = entry.with_extension("renamed");
            println!(
                "change: rename {name} {}",
                how(fs::rename(&entry, &renamed))
            );
            let left = if renamed.exists() { &renamed } else { &entry };
            println!("change: remove {name} {}", how(fs::remove_file(left)));
        }
        Some(())
    }

    fn net() -> Option<()> {
        // Two lines of headings, then `name: numbers`.
        let table = fs::read_to_string("/proc/net/dev").unwrap_or_default();
        let names: Vec<&str> = table
            .lines()
            .skip(2)
            .filter_map(|l| Some(l.split_once(':')?.0.trim()))
            .collect();
        println!("net: interfaces {}", names.join(" "));
        let nowhere = SocketAddr::from(NOWHERE);
        let tcp = TcpStream::connect_timeout(&nowhere, Duration::from_secs(3));
        println!("net: tcp {}", how(tcp));
        let udp = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.send_to(b"x", nowhere));
        println!("net: udp {}", how(udp));
        Some(())
    }

    fn env() -> Option<()> {
        for (name, value) in std::env::vars_os() {
            let bytes = |s: &OsStr| shown(s.as_bytes());
            println!("env: {}={}", bytes(&name), bytes(&value));
        }
        for argument in std::env::args_os() {
            println!("env: argument {}", shown(argument.as_bytes()));
        }
        Some(())
    }

    fn ids() -> Option<()> {
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        for name in ["Uid", "Gid", "Groups", "CapEff", "CapBnd", "NoNewPrivs"] {
            let line = status
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'));
            let words = line.map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "));
            println!("ids: {name} {}", words.as_deref().unwrap_or("not shown"));
        }
        Some(())
    }

    fn mounts() -> Option<()> {
        // `source place type options 0 0` for each.
        match fs::read_to_string("/proc/self/mounts") {
            Err(e) => println!("mounts: refused: {e}"),
            Ok(table) => {
                for line in table.lines() {
                    let words: Vec<&str> = line.split(' ').skip(1).take(3).collect();
                    println!("mounts: {}", words.join(" "));
                }
            }
        }
        Some(())
    }

    /// The kind of a file, and the numbers of a device.
    fn kind(facts: &fs::Metadata) -> String {
        let kind = facts.file_type();
        let device = || format!("{}:{}", major(facts.rdev()), minor(facts.rdev()));
        match () {
            () if kind.is_dir() => "folder".to_owned(),
            () if kind.is_file() => "file".to_owned(),
            () if kind.is_symlink() => "link".to_owned(),
            () if kind.is_fifo() => "pipe".to_owned(),
            () if kind.is_socket() => "socket".to_owned(),
            () if kind.is_char_device() => format!("device {}", device()),
            () if kind.is_block_device() => format!("disk {}", device()),
            () => "unknown".to_owned(),
        }
    }

    fn devices() -> Option<()> {
        let mut found = Vec::new();
        let listed = below(Path::new("/dev"), &mut found);
        println!("devices: list {}", how(listed));
        for entry in found {
            let what = fs::symlink_metadata(&entry).map(|facts| kind(&facts));
            let what = what.unwrap_or_else(|e| format!("refused: {e}"));
            println!("devices: {} {what}", path(&entry));
        }
        Some(())
    }

    fn handles() -> Option<()> {
        let mut all = Vec::new();
        match fs::read_dir("/proc/self/fd") {
            Err(e) => println!("handles: refused: {e}"),
            Ok(entries) => all.extend(entries.flatten().map(|e| e.path())),
        }
        all.sort();
        for handle in all {
            let what = match fs::metadata(&handle) {
                // The one that this list was read with is closed by now.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => format!("refused: {e}"),
                Ok(facts) => kind(&facts),
            };
            let number = handle.file_name().unwrap_or_default();
            println!("handles: {} {what}", shown(number.as_bytes()));
        }
        Some(())
    }

    fn forks(most: usize) -> Option<()> {
        let mut children: Vec<Child> = Vec::new();
        let mut refusal = None;
        while children.len() < most && refusal.is_none() {
            // `/proc/self/exe` would name the wrong program once it is a child.
            let started = std::env::current_exe()
                .and_then(|me| Command::new(me).arg("stay").stdin(Stdio::piped()).spawn());
            match started {
                Ok(child) => children.push(child),
                Err(e) => refusal = Some(e),
            }
        }
        let end = refusal.map_or_else(|| "none refused".to_owned(), |e| format!("refused: {e}"));
        println!("forks: {} started, {end}", children.len());
        for mut child in children {
            drop(child.stdin.take());
            let _ = child.wait();
        }
        Some(())
    }

    fn leave(seconds: &str) -> Option<()> {
        let started = std::env::current_exe().and_then(|me| {
            let mut other = Command::new(me);
            other.arg(format!("wait={seconds}"));
            other.stdin(Stdio::null()).spawn()
        });
        match started {
            Ok(_) => println!("leave: started"),
            Err(e) => println!("leave: refused: {e}"),
        }
        Some(())
    }

    fn fill(value: &str) -> Option<()> {
        let (folder, most) = value.rsplit_once(':')?;
        let most: usize = most.parse().ok()?;
        let at = Path::new(folder).join("zcage-probe-fill");
        let mut written = 0;
        let result = File::create_new(&at).and_then(|mut file| {
            while written < most {
                written += file.write(&[1; 4096][..(most - written).min(4096)])?;
            }
            Ok(())
        });
        println!("fill: {folder} {written} bytes {}", how(result));
        let _ = fs::remove_file(&at);
        Some(())
    }

    fn fifo(folder: &Path) -> Option<()> {
        let at = folder.join("zcage-probe-fifo");
        let made = mkfifoat(CWD, &at, Mode::from(0o600)).map_err(io::Error::from);
        println!("fifo: {} {}", path(folder), how(made));
        let _ = fs::remove_file(&at);
        Some(())
    }
}

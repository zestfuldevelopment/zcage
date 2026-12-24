//! SEC-ISO-005, SEC-RES-002, SEC-AUTH-002: the unit files with a real systemd, without
//! root. `ZCAGE_USER_UNITS=yes cargo test -p zcage-helper --features test-only --test
//! user_units`
//!
//! **It starts no sandbox.** A stand-in takes the helper's place. It uses the helper's
//! own code for the connection, the caller, the groups and the watchdog, and starts one
//! `sleep` where the sandbox would be. The units are the caller's own, and are removed
//! afterwards. Without the variable, it only tests the list of open handles.
//!
//! What a user cannot have is taken out: the owner of the socket, and the unit that
//! settles after a restart. The time for the watchdog is shorter.
#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeSet;
    use std::fs;
    use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread::sleep;
    use std::time::{Duration, Instant};
    use zcage_helper::caller::{Accounts, Caller, may_ask};
    use zcage_helper::connection::{open_handles, take_from};
    use zcage_helper::group::{self, Group};
    use zcage_helper::unit_group::{Part, Unit};
    use zcage_helper::units;
    use zcage_helper::watchdog::Watchdog;

    const LIMIT: Duration = Duration::from_secs(2);
    /// How long the stand-in for `settle` takes. The connection has to outlast it.
    const SETTLE: Duration = Duration::from_millis(300);
    const FILES: [&str; 3] = [
        "zcage.slice",
        "zcage-helper.socket",
        "zcage-helper@.service",
    ];

    pub fn main() {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        match arguments[..] {
            ["helper", folder, slice] => helper(Path::new(folder), slice).unwrap(),
            ["settle", folder] => settle(Path::new(folder)).unwrap(),
            _ if std::env::var_os("ZCAGE_USER_UNITS").is_some_and(|v| v == "yes") => all(),
            _ => {
                the_list_of_handles_has_no_closed_one();
                println!("user_units: not asked for, no unit was tried");
            }
        }
    }

    /// The list must not name the handle that it was read through. This is the one test
    /// here that is alone in its process, so no other one opens or closes something.
    fn the_list_of_handles_has_no_closed_one() {
        for handle in open_handles().unwrap() {
            let link = format!("/proc/self/fd/{handle}");
            assert!(fs::symlink_metadata(link).is_ok(), "{handle} is closed");
        }
    }

    // ---- In the unit ----

    fn own_group() -> io::Result<String> {
        fs::read_to_string("/proc/self/cgroup")
    }

    fn helper(folder: &Path, slice: &str) -> io::Result<()> {
        let refused = |name: &str| io::Error::other(name.to_owned());
        let variable = |name: &str| std::env::var_os(name);
        let open = open_handles()?;
        let input = io::stdin();
        let mut connection = take_from(input.as_fd(), &folder.join("s"), variable, &open)
            .map_err(|e| refused(e.name()))?;
        let caller = Caller::of(&connection)?;
        let accounts = Accounts {
            users: &format!("me:x:{}:1:::\n", caller.user),
            groups: "zcage:x:1:me\n",
            reserved: &[],
        };
        may_ask(caller, &accounts).map_err(|e| refused(e.name()))?;
        let unit = Unit::find(&own_group()?, slice, caller.user).map_err(|e| refused(e.name()))?;
        for part in Part::ALL {
            Group::make(unit.group(part))?;
        }
        Group::at(unit.group(Part::Helper)).add(std::process::id())?;
        let mut watchdog =
            Watchdog::new(variable, std::process::id(), LIMIT).map_err(|e| refused(e.name()))?;

        let mut child = Command::new("/usr/bin/sleep")
            .arg("1000")
            .stdin(Stdio::null())
            .spawn()?;
        Group::at(unit.group(Part::Sandbox)).add(child.id())?;
        // The kernel closes the child's copy a moment after `spawn` returns.
        let ours = fs::read_link("/proc/self/fd/0")?;
        let until = Instant::now() + Duration::from_secs(1);
        while has(child.id(), &ours)? && Instant::now() < until {
            sleep(Duration::from_millis(1));
        }
        let has_it = has(child.id(), &ours)?;
        watchdog.ready()?;
        let path = unit.path().display();
        writeln!(connection, "{path} {} {has_it}", child.id())?;

        connection.set_nonblocking(true)?;
        let far = Instant::now() + Duration::from_secs(60);
        let mut word = [0];
        let asked = watchdog.until(far, || match connection.read(&mut word) {
            Ok(n) => Ok(Some((n == 1).then_some(word[0]))),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        })?;
        if asked == Some(Some(b'h')) {
            // It hangs, and nothing reports for it.
            sleep(Duration::from_secs(60));
        }
        // As a helper that ends too early: its child is still there.
        let _ = child.try_wait()?;
        Ok(())
    }

    /// Whether a process has `what` open.
    fn has(process: u32, what: &Path) -> io::Result<bool> {
        let mut found = false;
        for handle in fs::read_dir(format!("/proc/{process}/fd"))? {
            // One that is closed meanwhile is none.
            found |= fs::read_link(handle?.path()).is_ok_and(|link| link == what);
        }
        Ok(found)
    }

    /// Notes what systemd says, and what is still in the groups of the unit.
    fn settle(folder: &Path) -> io::Result<()> {
        let text = own_group()?;
        let unit = group::own(text.trim_end().trim_end_matches("/.control"));
        let unit = unit.ok_or(ErrorKind::NotFound)?;
        sleep(SETTLE);
        let mut busy = 0;
        for part in ["helper", "setup", "writer", "sandbox"] {
            let events = fs::read_to_string(unit.join(part).join("cgroup.events"))?;
            busy += usize::from(!events.lines().any(|line| line == "populated 0"));
        }
        let result = std::env::var("SERVICE_RESULT").unwrap_or_default();
        let name = unit.file_name().ok_or(ErrorKind::NotFound)?;
        fs::write(folder.join(name), format!("{result} busy={busy}"))
    }

    // ---- The test ----

    fn systemctl(arguments: &[&str]) -> String {
        let mut command = Command::new("systemctl");
        let done = command.arg("--user").args(arguments).output().unwrap();
        let error = String::from_utf8_lossy(&done.stderr);
        assert!(done.status.success(), "{arguments:?}: {error}");
        String::from_utf8(done.stdout).unwrap().trim().to_owned()
    }

    /// Takes everything away again, however the test ends.
    struct Installed {
        units: PathBuf,
        folder: PathBuf,
    }

    impl Drop for Installed {
        fn drop(&mut self) {
            for unit in ["zcage-helper.socket", "zcage.slice"] {
                let _ = Command::new("systemctl")
                    .args(["--user", "stop", unit])
                    .status();
            }
            for file in FILES {
                let _ = fs::remove_file(self.units.join(file));
            }
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status();
            let _ = fs::remove_dir_all(&self.folder);
        }
    }

    fn install() -> Installed {
        assert!(!rustix::process::geteuid().is_root(), "never as root");
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").expect("no systemd for this user");
        let units = PathBuf::from(runtime).join("systemd/user");
        fs::create_dir_all(&units).unwrap();
        let theirs = systemctl(&["list-units", "--all", "--plain", "--no-legend", "zcage*"]);
        assert_eq!(theirs, "", "units of this name are already there");
        for file in FILES {
            assert!(!units.join(file).exists(), "{file} is already there");
        }
        let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("user-units");
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        let installed = Installed { units, folder };

        let me = std::env::current_exe().unwrap().display().to_string();
        let at = installed.folder.display();
        let top = systemctl(&[
            "show",
            "--property=ControlGroup",
            "--value",
            "--",
            "-.slice",
        ]);
        let changes = [
            (
                "Requires=zcage-recover.service sysinit.target\n",
                String::new(),
            ),
            (
                "After=zcage-recover.service sysinit.target\n",
                String::new(),
            ),
            ("SocketUser=root\n", String::new()),
            ("SocketGroup=zcage\n", String::new()),
            ("=/run/zcage/helper.sock\n", format!("={at}/s\n")),
            (
                "ExecStart=/opt/zcage/zcage-helper\n",
                format!("ExecStart={me} helper {at} {top}/zcage.slice\n"),
            ),
            (
                "ExecStopPost=/opt/zcage/zcage-helper settle\n",
                format!("ExecStopPost={me} settle {at}\n"),
            ),
            (
                "WatchdogSec=30\n",
                format!("WatchdogSec={}\n", LIMIT.as_secs()),
            ),
        ];
        let mut texts = units::all();
        for (from, to) in &changes {
            let found: usize = texts.iter().map(|(_, t)| t.matches(from).count()).sum();
            assert_eq!(found, 1, "{from}");
            for (_, text) in &mut texts {
                *text = text.replace(from, to);
            }
        }
        for (name, text) in texts {
            fs::write(installed.units.join(name), text).unwrap();
        }
        systemctl(&["daemon-reload"]);
        systemctl(&["start", "zcage-helper.socket"]);
        installed
    }

    /// One connection, and the unit that systemd made for it.
    struct Launch {
        connection: BufReader<UnixStream>,
        unit: PathBuf,
        child: u32,
    }

    impl Launch {
        fn new(folder: &Path) -> Launch {
            let connection = UnixStream::connect(folder.join("s")).unwrap();
            let limit = Some(Duration::from_secs(20));
            connection.set_read_timeout(limit).unwrap();
            let mut connection = BufReader::new(connection);
            let mut line = String::new();
            connection.read_line(&mut line).unwrap();
            let words: Vec<&str> = line.split_whitespace().collect();
            let [unit, child, has_it] = words[..] else {
                panic!("the stand-in refused: see `journalctl --user -u 'zcage-helper@*'`");
            };
            assert_eq!(has_it, "false", "the child has the connection");
            Launch {
                connection,
                unit: unit.into(),
                child: child.parse().unwrap(),
            }
        }

        fn name(&self) -> &str {
            self.unit.file_name().unwrap().to_str().unwrap()
        }

        fn is_there(&self) -> bool {
            Path::new(&format!("/proc/{}", self.child)).exists()
        }

        /// Waits for the end of the connection, and says what `settle` had noted then.
        fn end(mut self, folder: &Path) -> String {
            let mut rest = Vec::new();
            self.connection.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
            let noted = fs::read_to_string(folder.join(self.name()));
            assert!(!self.is_there(), "the child has outlived its unit");
            // systemd removes the group and the unit a moment later.
            let until = Instant::now() + Duration::from_secs(5);
            while self.unit.exists() && Instant::now() < until {
                sleep(Duration::from_millis(10));
            }
            assert!(!self.unit.exists(), "the group is still there");
            noted.expect("the connection ended before `settle` had")
        }
    }

    fn all() {
        let installed = install();
        let folder = &installed.folder;

        let mut quits = Launch::new(folder);
        quits.connection.get_mut().write_all(b"q").unwrap();
        assert_eq!(quits.end(folder), "success busy=0");
        println!("ok: it ends by itself, and systemd ends what it left");

        // Two at once, for longer than the watchdog allows without a report.
        let (killed, mut hangs) = (Launch::new(folder), Launch::new(folder));
        assert_ne!(killed.unit, hangs.unit);
        sleep(LIMIT * 2);
        assert!(killed.is_there() && hangs.is_there());
        println!("ok: two at once, each in a unit of its own, live by their reports");

        let main = ["kill", "--kill-whom=main", "--signal=SIGKILL"];
        systemctl(&[&main[..], &[killed.name()]].concat());
        assert_eq!(killed.end(folder), "signal busy=0");
        assert!(hangs.is_there(), "the kill reached the other launch");
        println!("ok: a kill of one helper ends its unit and not the other one");

        let since = Instant::now();
        hangs.connection.get_mut().write_all(b"h").unwrap();
        assert_eq!(hangs.end(folder), "watchdog busy=0");
        let took = since.elapsed();
        assert!(took < LIMIT * 2 + SETTLE, "{took:?}");
        println!("ok: the watchdog ended one that hung, after {took:.1?}");

        let left = systemctl(&[
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "zcage-helper@*",
        ]);
        assert_eq!(left.lines().collect::<BTreeSet<_>>(), BTreeSet::new());
        println!("ok: no unit of a launch is left");
    }
}

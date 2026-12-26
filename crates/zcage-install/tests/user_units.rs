//! SEC-GOV-005, SEC-ISO-005: how the installer starts and stops units, with a real systemd
//! and without root. `ZCAGE_INSTALL_UNITS=yes cargo test -p zcage-install --test user_units`
//!
//! **It puts harmless units with our names into the login of whoever runs it,** and takes
//! them away again. So it runs only when the variable asks for it, and says loudly when it
//! doesn't. On GitHub's machines a run without the variable is an error.
#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
#[path = "made_up/mod.rs"]
mod made_up;

#[cfg(target_os = "linux")]
fn main() {
    let is = |name: &str, value: &str| std::env::var_os(name).is_some_and(|v| v == value);
    if is("ZCAGE_INSTALL_UNITS", "yes") {
        linux::units_are_started_and_stopped_by_systemd();
        println!("user_units: units were started and stopped");
        return;
    }
    eprintln!("user_units: SKIPPED. No unit was tried: ZCAGE_INSTALL_UNITS=yes asks for it");
    assert!(
        !is("GITHUB_ACTIONS", "true"),
        "on GitHub it always has to run"
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use crate::made_up::made_up;
    use rustix::fs::{FlockOperation, flock};
    use std::fs::{self, File};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::time::Duration;
    use zcage_install::entries::{ENTRIES, IDS};
    use zcage_install::system::System;

    /// Takes the units away again, also after a failure.
    struct Units(PathBuf, Vec<&'static str>);

    /// `systemctl` for this user, also where no login has set the variable.
    fn systemctl(runtime: &Path, arguments: &[&str]) -> std::io::Result<Output> {
        let mut tool = Command::new("systemctl");
        tool.env("XDG_RUNTIME_DIR", runtime).arg("--user");
        tool.args(arguments).output()
    }

    impl Drop for Units {
        fn drop(&mut self) {
            let user = |arguments: &[&str]| {
                let _ = systemctl(self.0.ancestors().nth(2).unwrap(), arguments);
            };
            user(&["stop", "zcage-helper@*.service", "zcage-helper@*.socket"]);
            for unit in &self.1 {
                user(&["stop", unit]);
            }
            for unit in &self.1 {
                let _ = fs::remove_file(self.0.join(unit));
            }
            user(&["daemon-reload"]);
            for unit in &self.1 {
                user(&["reset-failed", unit]);
            }
        }
    }

    /// Our own names with harmless content. They are in the folder that goes away at the end
    /// of the login, and that has none of these names before.
    pub fn units_are_started_and_stopped_by_systemd() {
        let user = fs::metadata("/proc/self").unwrap().uid();
        assert_ne!(user, 0, "not as root");
        let runtime = format!("/run/user/{user}");
        // One at a time, whoever starts it. The end of this process frees it.
        let alone = File::open(&runtime).unwrap();
        flock(&alone, FlockOperation::LockExclusive).unwrap();
        let folder = Path::new(&runtime).join("systemd/user");
        fs::create_dir_all(&folder).unwrap();
        let socket = Path::new(&runtime).join("zcage-install-test.sock");
        let socket = socket.to_str().unwrap();
        let names = ENTRIES
            .iter()
            .filter_map(|l| l.0.strip_prefix("/etc/systemd/system/"));
        let names: Vec<&str> = names.filter(|name| !name.contains('/')).collect();
        let sleep = "Slice=zcage.slice\nExecStart=/usr/bin/sleep 600\n";
        for name in &names {
            assert!(!folder.join(name).exists(), "{name} is there already");
        }
        let order = Path::new(env!("CARGO_TARGET_TMPDIR")).join("real-units.order");
        let ends = |who: &str, first: &str| {
            format!(
                "ExecStopPost=/bin/sh -c '{first}echo {who} >> {}'\n",
                order.display()
            )
        };
        let (helper, collector) = (ends("helper", "sleep 0.3; "), ends("collector", ""));
        let units = Units(folder.clone(), names.clone());
        for name in &names {
            let text = match *name {
                "zcage-audit.service" => {
                    // The order of the real one. Otherwise systemd refuses its sockets.
                    let sockets = "zcage-audit-helper.socket zcage-audit-launcher.socket";
                    format!(
                        "[Unit]\nRequires={sockets}\nAfter={sockets}\n[Service]\n{sleep}{collector}"
                    )
                }
                "zcage-helper@.service" => {
                    format!(
                        "[Unit]\nCollectMode=inactive-or-failed\n[Service]\n{sleep}{helper}StandardInput=socket\n"
                    )
                }
                // As the real ones: a service starts the sockets, and its stop is theirs.
                "zcage-helper@.socket" => {
                    format!(
                        "[Unit]\nPartOf=zcage-sockets.service\nDefaultDependencies=no\n[Socket]\nListenStream={socket}.%i\nSlice=zcage.slice\nAccept=yes\nRemoveOnStop=yes\n"
                    )
                }
                "zcage-sockets.service" => {
                    "[Unit]\nRequires=zcage-recover.service\nAfter=zcage-recover.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nSlice=zcage.slice\nExecStart=/usr/bin/systemctl --user start zcage-helper@1.socket zcage-helper@2.socket\n".to_owned()
                }
                "zcage-recover.service" => {
                    "[Unit]\nAfter=zcage-audit.service\n[Service]\nType=oneshot\nSlice=zcage.slice\nExecStart=/usr/bin/true\n".to_owned()
                }
                name if name.ends_with(".socket") => {
                    format!(
                        "[Socket]\nListenStream={socket}.{name}\nService=zcage-audit.service\nRemoveOnStop=yes\n"
                    )
                }
                _ => "[Unit]\nDescription=a test\n".to_owned(),
            };
            fs::write(folder.join(name), text).unwrap();
        }
        let mut machine = made_up("units", "");
        machine.manager = "--user";
        // Where the user's systemd has its own groups.
        let show = ["show", "--property=ControlGroup", "--value"];
        let place = systemctl(Path::new(&runtime), &show).unwrap();
        let place = String::from_utf8(place.stdout).unwrap();
        assert!(
            place.starts_with("/user.slice/"),
            "no systemd for this user: {place:?}"
        );
        machine.groups = PathBuf::from(format!("/sys/fs/cgroup{}", place.trim_end()));
        machine.environment = vec![("XDG_RUNTIME_DIR".to_owned(), runtime.clone())];
        let standing = names.iter().copied().filter(|name| !name.contains('@'));
        let standing: Vec<&str> = standing.collect();

        // None is known yet, and that is no error.
        machine.stop(&names).unwrap();
        assert!(!machine.close().unwrap());
        machine.reload().unwrap();
        assert!(machine.start(&["zcage-not-there.service"]).is_err());
        machine.start(&standing).unwrap();
        assert!(machine.launches().unwrap().is_empty());
        let group = machine.groups.join("zcage.slice");
        assert!(group.join("zcage-audit.service").is_dir(), "{group:?}");

        // A connection makes an instance, which has no slot yet.
        let sockets = ["1", "2"].map(|user| format!("{socket}.{user}"));
        let connect = |at: &String| std::os::unix::net::UnixStream::connect(at);
        let connection = connect(&sockets[0]).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let launches = machine.launches().unwrap();
        assert!(
            launches.len() == 1 && launches[0].starts_with("zcage-helper@"),
            "{launches:?}"
        );

        // Nobody can ask, and the one that runs goes on. Then everybody can again.
        assert!(machine.close().unwrap());
        assert!(sockets.iter().all(|at| !Path::new(at).exists()));
        assert!(!machine.close().unwrap());
        assert_eq!(machine.launches().unwrap(), launches);
        machine.open().unwrap();
        drop(connect(&sockets[1]).unwrap());
        // A member's socket can also be there without the service that starts them all.
        assert!(machine.close().unwrap());
        let one = ["start", "zcage-helper@2.socket"];
        assert!(
            systemctl(Path::new(&runtime), &one)
                .unwrap()
                .status
                .success()
        );
        drop(connect(&sockets[1]).unwrap());
        assert!(machine.close().unwrap());
        assert!(!Path::new(&sockets[1]).exists());
        machine.open().unwrap();

        // As `new-store` stops them: first nobody new comes, and what runs goes on. Then
        // it ends the launches, and only those.
        let running = connect(&sockets[0]).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let launches = machine.launches().unwrap();
        assert!(!launches.is_empty());
        let shut = ["zcage-sockets.service", "zcage-helper@.socket"];
        machine.stop(&shut).unwrap();
        assert!(sockets.iter().all(|at| !Path::new(at).exists()));
        assert!(!machine.launches().unwrap().is_empty());
        machine.stop(&["zcage-helper@.service"]).unwrap();
        assert!(machine.launches().unwrap().is_empty());
        assert!(group.join("zcage-audit.service").is_dir());
        drop(running);
        machine.open().unwrap();
        // One runs again, for the stop of everything.
        let again = connect(&sockets[0]).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(!machine.launches().unwrap().is_empty());

        // The launches still have records for the collector, so it ends after them.
        let _ = fs::remove_file(&order);
        machine.stop(&names).unwrap();
        assert!(!group.exists(), "{group:?}");
        assert!(sockets.iter().all(|at| !Path::new(at).exists()));
        let ended = fs::read_to_string(&order).unwrap();
        assert!(
            ended.starts_with("helper\n") && ended.ends_with("collector\n"),
            "{ended}"
        );

        // The file of a running service is gone, and it is stopped all the same.
        machine.start(&standing).unwrap();
        assert!(group.join("zcage-audit.service").is_dir());
        fs::remove_file(folder.join("zcage-audit.service")).unwrap();
        machine.reload().unwrap();
        machine.stop(&names).unwrap();
        assert!(!group.exists(), "{group:?}");
        assert!(machine.launches().unwrap().is_empty());
        machine.stop(&names).unwrap();
        drop((connection, again));
        // Something of ours that nobody could end. It is in a group below another one.
        machine.groups = machine.root.join("groups");
        let below = machine.groups.join("zcage.slice/a/b");
        fs::create_dir_all(&below).unwrap();
        for folder in [
            &below,
            below.parent().unwrap(),
            &machine.groups.join("zcage.slice"),
        ] {
            fs::write(folder.join("cgroup.procs"), "").unwrap();
        }
        machine.stop(&names).unwrap();
        let own = std::process::id();
        fs::write(below.join("cgroup.procs"), format!("{own}\n")).unwrap();
        let why = machine.stop(&names).unwrap_err().to_string();
        assert!(why.contains(&own.to_string()), "{why}");
        // But one of a task is named by `survivors`, and the steps go on.
        let user = fs::metadata("/proc/self").unwrap().uid();
        let range = format!("zcage-tasks:{user}:{IDS}\n");
        fs::write(machine.root.join("etc/subuid"), range).unwrap();
        machine.stop(&names).unwrap();
        drop(units);
        for name in names {
            assert!(!folder.join(name).exists());
        }
    }
}

//! `zcage-install-tests BUILD DOWNLOADS OUT` installs zcage on this machine and removes it
//! again, in every way that `install-cases.txt` lists (SEC-GOV-005, SEC-PLAT-003).
//!
//! BUILD has the installer, `zcage-picture`, our programs, `units` and `sums`. DOWNLOADS has
//! what `zcage-install downloads` names. OUT is a new folder for the evidence.
//!
//! **It uses `sudo` and refuses to run anywhere but on a GitHub-hosted machine.** It runs as
//! the ordinary user there. What runs through `sudo` is written to OUT first, one command on
//! each line.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match linux::run() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::FAILURE,
        Err(why) => {
            eprintln!("the cases could not be run: {why}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::fmt::Display;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread::sleep;
    use std::time::{Duration, Instant};
    use zcage_helper::guard::{IMAGE_DATA, only_on_a_disposable_machine};
    use zcage_helper::sockets;
    use zcage_install::Kind;
    use zcage_install::entries::{ACCOUNTS, ENTRIES, IDS, MEMBERS};
    use zcage_sandbox_tests::list::{Ran, faults, parse};
    use zcage_sandbox_tests::picture::{between_runs, says_whole, units_at_rest};

    const LIST: &str = include_str!("../../../zcage-install/install-cases.txt");
    const DATA: [&str; 2] = ["/etc/zcage", "/var/lib/zcage"];
    const BEGUN: &str = "/var/lib/zcage/begun";
    const INSTALLED: &str = "/var/lib/zcage/installed";
    /// Only root can enter it, `zcage-picture` makes it, and it goes with the machine.
    const PICTURES: &str = "/root/zcage-pictures";
    const INSTALLED_PROGRAM: &str = "/opt/zcage/zcage-install";
    const SHELL: &str = "/usr/sbin/nologin";
    /// Made-up users and accounts. None of our own names begins like this.
    const MEMBER: &str = "test-zcage-member";
    const OUTSIDER: &str = "test-zcage-outsider";
    /// One made-up account at a time.
    const STRANGER: &str = "test-zcage-stranger";
    /// A request that nobody made.
    const REQUEST: &str = "00000000-0000-4000-8000-000000000001";
    /// How often a command is killed, at moments spread over the time that it takes.
    const KILLS: u32 = 8;
    const STAT: &str = "%F %u %g %a %Y %i";

    type Outcome<T = String> = Result<T, String>;

    fn want(so: bool, what: impl Display) -> Outcome<()> {
        if so { Ok(()) } else { Err(what.to_string()) }
    }

    fn at<T, E: Display>(what: &str, result: Result<T, E>) -> Outcome<T> {
        result.map_err(|e| format!("{what}: {e}"))
    }

    /// What two looks at one case saw. Neither failure hides the other.
    fn both(one: Outcome, other: Outcome) -> Outcome {
        match (one, other) {
            (Ok(one), Ok(other)) => Ok(format!("{one}; {other}")),
            (Err(one), Err(other)) => Err(format!("{one}; {other}")),
            (Err(why), _) | (_, Err(why)) => Err(why),
        }
    }

    /// How a command ended.
    struct Done {
        code: Option<i32>,
        out: String,
        err: String,
    }

    impl Done {
        fn of(output: std::process::Output) -> Done {
            let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            Done {
                code: output.status.code(),
                out: text(&output.stdout),
                err: text(&output.stderr),
            }
        }

        fn all(&self) -> String {
            format!("{:?}: {} {}", self.code, self.out.trim(), self.err.trim())
        }

        fn well(&self) -> Outcome {
            want(self.code == Some(0), self.all())?;
            Ok(self.out.trim().replace('\n', " "))
        }

        /// The installer's own words for "nothing was changed".
        fn refused_for(&self, why: &str) -> Outcome {
            self.failed_with(&["refused, and nothing was changed", why])
        }

        /// It failed after it began, and took away what it had made.
        fn undone_for(&self, why: &str) -> Outcome {
            self.failed_with(&["Nothing of this run is left.", why])
        }

        fn failed_with(&self, words: &[&str]) -> Outcome {
            let said = self.err.trim();
            let right = self.code == Some(1) && words.iter().all(|word| said.contains(word));
            want(right, self.all())?;
            Ok(said.replace('\n', " "))
        }
    }

    struct All {
        build: PathBuf,
        downloads: PathBuf,
        out: PathBuf,
        sums: String,
        /// How many pictures there are.
        pictures: u32,
        begun: Instant,
        ran: Vec<Ran>,
    }

    /// What the test build of the helper and of the installer ask for.
    fn hosted() -> [String; 2] {
        ["RUNNER_ENVIRONMENT", "GITHUB_ACTIONS"]
            .map(|name| format!("{name}={}", std::env::var(name).unwrap_or_default()))
    }

    pub fn run() -> Outcome<bool> {
        let variable = |name: &str| std::env::var_os(name);
        if only_on_a_disposable_machine(variable, Path::new(IMAGE_DATA)).is_err() {
            return Err("this is no GitHub-hosted machine".to_owned());
        }
        let words: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
        let [build, downloads, out] = &words[..] else {
            return Err("it takes three folders".to_owned());
        };
        at("the evidence folder", fs::create_dir(out))?;
        let sums = plain("sha256sum", &[utf8(&build.join("sums"))?])?.well()?;
        let mut all = All {
            build: at("BUILD", build.canonicalize())?,
            downloads: at("DOWNLOADS", downloads.canonicalize())?,
            out: out.clone(),
            sums: sums.split(' ').next().unwrap_or_default().to_owned(),
            pictures: 0,
            begun: Instant::now(),
            ran: Vec::new(),
        };
        // The table is written whatever happens.
        let stopped = all.everything().err();
        let listed = parse(LIST)?;
        let faults = faults(&listed, &all.ran);
        let table = table(&listed, &all.ran, &faults, stopped.as_deref());
        print!("{table}");
        at("the evidence", fs::write(out.join("cases.txt"), table))?;
        let passed = faults.is_empty() && stopped.is_none();
        if !passed {
            all.journal()?;
        }
        Ok(passed)
    }

    /// Every case that ran, then every reason why the run as a whole fails.
    fn table(
        listed: &BTreeMap<&str, &str>,
        ran: &[Ran],
        faults: &[String],
        stopped: Option<&str>,
    ) -> String {
        let mut table = String::new();
        for case in ran {
            let wanted = listed.get(case.name).unwrap_or(&"not listed");
            let (verdict, seen) = match &case.observed {
                Ok(seen) => ("pass", seen),
                Err(seen) => ("FAIL", seen),
            };
            let seen = seen.escape_debug();
            let name = case.name;
            table += &format!("{verdict} {name}\n  expected: {wanted}\n  observed: {seen}\n");
        }
        for fault in faults {
            table += &format!("FAULT {fault}\n");
        }
        if let Some(why) = stopped {
            table += &format!("STOPPED: {}\n", why.escape_debug());
        }
        let (ran, wrong) = (ran.len(), faults.len());
        table + &format!("{} listed, {ran} ran, {wrong} faults\n", listed.len())
    }

    /// A program as the ordinary user.
    fn plain(program: &str, words: &[&str]) -> Outcome<Done> {
        let mut command = Command::new(program);
        command.args(words).stdin(Stdio::null());
        Ok(Done::of(at(program, command.output())?))
    }

    /// Nothing while the manual pages or the sessions of PHP are tidied up, and else when the
    /// timers of the two last fired. Their timers do that at times of their own.
    fn at_rest() -> Outcome<Option<String>> {
        let tidying = ["man-db", "phpsessionclean"];
        let show = |property: &str, kind: &str| {
            let units = tidying.map(|unit| format!("{unit}.{kind}"));
            let property = format!("--property={property}");
            let words = ["show", &property, "--value", &units[0], &units[1]];
            plain("systemctl", &words)?.well()
        };
        let states = show("ActiveState", "service")?;
        if !units_at_rest(&states, tidying.len()) {
            eprintln!("waiting: a unit that tidies up runs: {states}");
            return Ok(None);
        }
        show("LastTriggerUSec", "timer").map(Some)
    }

    fn utf8(path: &Path) -> Outcome<&str> {
        path.to_str().ok_or(format!("an odd path: {path:?}"))
    }

    fn read(path: &str) -> Outcome<String> {
        at(path, fs::read_to_string(path))
    }

    impl All {
        fn everything(&mut self) -> Outcome<()> {
            let left = self.nothing_left()?;
            want(
                left.is_empty(),
                format!("zcage was here: {}", left.join("; ")),
            )?;
            // The installed units start the helper too, and it asks for the same. systemd
            // keeps this in memory. A file for it would be one that is not on the list.
            let [one, two] = hosted();
            self.root(&["systemctl", "set-environment", &one, &two])?
                .well()?;
            self.refusals()?;
            // Without an installation nothing after this could show anything.
            if !self.machine()? {
                return self.not_run("not run, because install.works failed");
            }
            self.installation()?;
            self.member()?;
            self.obstacles()?;
            self.numbers()?;
            self.kills()
        }

        /// Each case that hasn't run, as one that failed for `why`.
        fn not_run(&mut self, why: &str) -> Outcome<()> {
            for name in parse(LIST)?.into_keys() {
                if !self.ran.iter().any(|case| case.name == name) {
                    self.case(name, Err(why.to_owned()));
                }
            }
            Ok(())
        }

        /// The table so far is in the evidence after each case, so that it is there also if
        /// the whole program is killed.
        fn case(&mut self, name: &'static str, observed: Outcome) {
            let after = self.begun.elapsed().as_secs();
            eprintln!("after {after} s: {name}: {observed:?}");
            self.ran.push(Ran { name, observed });
            let so_far = parse(LIST).map(|listed| {
                let stopped = Some("the run has not ended");
                table(&listed, &self.ran, &[], stopped)
            });
            if let Err(why) = so_far
                .and_then(|so_far| at("the table", fs::write(self.out.join("cases.txt"), so_far)))
            {
                eprintln!("{why}");
            }
        }

        /// A command through `sudo`, written down first. It has no terminal and nothing to
        /// read, so a question would be an error.
        fn sudo(&self, words: &[&str]) -> Outcome<Command> {
            let log = self.out.join("ran-through-sudo.txt");
            let log = OpenOptions::new().create(true).append(true).open(log);
            let line = format!("sudo -n {}\n", words.join(" "));
            at("the log", at("the log", log)?.write_all(line.as_bytes()))?;
            let mut sudo = Command::new("sudo");
            sudo.arg("-n").args(words).current_dir("/");
            sudo.stdin(Stdio::null());
            Ok(sudo)
        }

        fn root(&self, words: &[&str]) -> Outcome<Done> {
            Ok(Done::of(at("sudo", self.sudo(words)?.output())?))
        }

        /// The installer, which wants to know that this machine is thrown away. `before` goes
        /// in front of it.
        fn with(&self, before: &[&str], program: &str, words: &[&str]) -> Vec<String> {
            let hosted = hosted();
            let mut all = before.to_vec();
            all.extend(["env", "-i", &hosted[0], &hosted[1], program]);
            all.extend(words);
            all.into_iter().map(str::to_owned).collect()
        }

        fn run_words(&self, words: &[String]) -> Outcome<Done> {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            self.root(&words)
        }

        /// Ours from BUILD, which is there also when nothing is installed.
        fn installer(&self, before: &[&str], words: &[&str]) -> Outcome<Vec<String>> {
            let program = self.build.join("zcage-install");
            Ok(self.with(before, utf8(&program)?, words))
        }

        fn install_words(&self, before: &[&str], from: &Path, sums: &str) -> Outcome<Vec<String>> {
            let words = ["install", utf8(&self.build)?, utf8(from)?, sums];
            self.installer(before, &words)
        }

        fn install(&self) -> Outcome<Done> {
            self.install_from(&self.downloads, &self.sums)
        }

        fn install_from(&self, from: &Path, sums: &str) -> Outcome<Done> {
            self.run_words(&self.install_words(&[], from, sums)?)
        }

        /// The installed one goes with the programs, so an administrator needs this one to go
        /// on after a kill, and for data that was kept.
        fn uninstall(&self, words: &[&str]) -> Outcome<Done> {
            let words = [&["uninstall"], words].concat();
            self.run_words(&self.installer(&[], &words)?)
        }

        fn installed(&self, word: &str) -> Outcome<Done> {
            self.run_words(&self.with(&[], INSTALLED_PROGRAM, &[word]))
        }

        fn remove_all(&self) -> Outcome {
            self.uninstall(&["--remove-data"])?.well()?;
            let left = self.nothing_left()?;
            want(left.is_empty(), left.join("; "))?;
            Ok("nothing of zcage is left".to_owned())
        }

        /// Between cases. **Whoever goes on after this goes on with a machine without
        /// zcage.**
        fn clean(&self, after: &str) -> Outcome<()> {
            if !self.nothing_left()?.is_empty() {
                self.uninstall(&["--remove-data"])?.well()?;
            }
            let left = self.nothing_left()?;
            want(
                left.is_empty(),
                format!("after {after}: {}", left.join("; ")),
            )
        }

        /// The paths of the list that are there, whatever they are.
        fn there(&self) -> Outcome<Vec<String>> {
            let mut words = vec!["find"];
            words.extend(ENTRIES.iter().map(|line| line.0));
            words.extend(["-maxdepth", "0"]);
            // It ends with an error if one is missing.
            let found = self.root(&words)?;
            Ok(found.out.lines().map(str::to_owned).collect())
        }

        /// Everything of ours that is on the machine. It needs no picture.
        fn nothing_left(&self) -> Outcome<Vec<String>> {
            let mut left = self.there()?;
            left.extend(self.lines_of_ours()?);
            left.extend(units()?);
            if Path::new("/sys/fs/cgroup/zcage.slice").exists() {
                left.push("the control group zcage.slice".to_owned());
            }
            let mounts = read("/proc/self/mountinfo")?;
            let ours = mounts.lines().filter(|line| line.contains("zcage"));
            left.extend(ours.map(str::to_owned));
            Ok(left)
        }

        /// The names only, because two of the files have secrets.
        fn lines_of_ours(&self) -> Outcome<Vec<String>> {
            let files = ["passwd", "group", "shadow", "gshadow", "subuid", "subgid"];
            let files = files.map(|file| format!("/etc/{file}"));
            let mut words = vec!["grep", "--only-matching", "--with-filename", "^zcage[^:]*"];
            words.extend(files.iter().map(String::as_str));
            Ok(self.root(&words)?.out.lines().map(str::to_owned).collect())
        }

        /// Each file and folder of the data, with its owner, mode and a file's size. **Root
        /// opens none of them:** what is in a record, a key or a piece of evidence is not
        /// looked at, and no digest of it is taken. The settings can be read by everybody.
        fn data(&self) -> Outcome<BTreeMap<String, String>> {
            let mut words = vec!["find"];
            words.extend(DATA);
            let facts = "%p\\t%U:%G %m\\n";
            words.extend(["-type", "d", "-printf", facts, "-o", "-printf"]);
            words.push("%p\\t%U:%G %m %s\\n");
            let said = self.root(&words)?;
            said.well()?;
            let lines = said.out.lines().filter_map(|line| line.split_once('\t'));
            let mut all: BTreeMap<String, String> = lines
                .map(|(path, facts)| (path.to_owned(), facts.to_owned()))
                .collect();
            for (path, facts) in &mut all {
                if path.starts_with("/etc/zcage/") {
                    *facts += &read(path)?;
                }
            }
            Ok(all)
        }

        /// A whole picture from between the runs of the units that tidy up.
        fn take(&mut self) -> Outcome<String> {
            between_runs(
                at_rest,
                || self.take_now(),
                || sleep(Duration::from_secs(10)),
            )
        }

        /// Only what differs is kept as evidence. The pictures stay where root alone can look.
        fn take_now(&mut self) -> Outcome<(String, bool)> {
            self.pictures += 1;
            let file = format!("{PICTURES}/{}", self.pictures);
            let program = self.build.join("zcage-picture");
            // The runner's own folders, and with them the evidence and our programs.
            let own = at("HOME", std::env::var("HOME"))?;
            let taken = self.root(&[utf8(&program)?, "take", &file, &own])?.well()?;
            eprintln!("{taken}");
            let whole = says_whole(&taken);
            if !whole {
                eprintln!("a picture that isn't whole is taken again");
            }
            Ok((file, whole))
        }

        /// `zcage-picture compare` or `changes`, with what it said kept as `name.txt`.
        fn pictured(&self, name: &str, words: &[&str]) -> Outcome<Done> {
            let program = self.build.join("zcage-picture");
            let done = self.root(&[&[utf8(&program)?], words].concat())?;
            // 0 is no finding and 1 is some.
            let ran = matches!(done.code, Some(0 | 1)) && done.err.is_empty();
            want(ran, done.all())?;
            let file = self.out.join(format!("{name}.txt"));
            at("the evidence", fs::write(file, &done.out))?;
            Ok(done)
        }

        fn compare(&self, name: &str, before: &str, after: &str, stage: &str) -> Outcome {
            let done = self.pictured(name, &["compare", before, after, stage])?;
            // Also the count of what went or changed, and what each place passed over.
            let first: Vec<&str> = done.out.lines().take(24).collect();
            let first = first.join("; ");
            want(done.code == Some(0), format!("see {name}.txt: {first}"))?;
            Ok(format!("no finding, {first}"))
        }

        /// What `body` saw, and that the machine is as it was before it.
        fn unchanged(&mut self, name: &str, body: impl FnOnce(&mut Self) -> Outcome) -> Outcome {
            let before = self.take()?;
            let seen = body(self);
            let after = self.take()?;
            both(seen, self.compare(name, &before, &after, "same"))
        }

        /// Owner and mode of the two folders that GitHub's image opens, also in the evidence.
        fn folders(&self, when: &str) -> Outcome {
            let words = ["-c", "%U %a %n", "/opt", "/usr/local/bin"];
            let seen = plain("stat", &words)?.well()?;
            let file = self.out.join(format!("folders-{when}.txt"));
            at("the evidence", fs::write(file, &seen))?;
            Ok(seen)
        }

        fn none_of_ours(&self) -> Outcome {
            let left = self.nothing_left()?;
            want(left.is_empty(), left.join("; "))?;
            Ok("nothing of zcage is there".to_owned())
        }

        // ---- Refusals ----

        fn refusals(&mut self) -> Outcome<()> {
            let before = self.folders("before")?;
            let (opt, bin) = ("others can change /opt", "others can change /usr/local/bin");
            let refused = ["refused, and nothing was changed", opt, bin];
            let open = self.install()?.failed_with(&refused);
            let open = both(open, self.none_of_ours());
            // As the workflow of the sandbox does with /opt: no more than the right of
            // others to write is taken away. From here on each folder is as on other
            // systems, first one so that the other is seen to be enough.
            self.root(&["chmod", "go-w", "/opt"])?.well()?;
            let alone = self.install()?.refused_for(bin).and_then(|said| {
                want(!said.contains(opt), &said)?;
                Ok("alone, /usr/local/bin is enough".to_owned())
            });
            let alone = both(alone, self.none_of_ours());
            self.root(&["chmod", "go-w", "/usr/local/bin"])?.well()?;
            let after = self.folders("after")?;
            let seen = both(open, alone).map(|seen| format!("{seen}; {before}; then {after}"));
            self.case("refuse.open-folder", seen);
            self.clean("refuse.open-folder")?;

            let other = self.unchanged("refuse.other-digest", |all| {
                let refused = all.install_from(&all.downloads, &"0".repeat(64))?;
                both(refused.refused_for("another digest"), all.none_of_ours())
            });
            self.case("refuse.other-digest", other);
            self.clean("refuse.other-digest")?;

            let unfinished = self.unfinished_download();
            self.case("refuse.unfinished-download", unfinished);
            self.clean("refuse.unfinished-download")
        }

        /// A folder beside DOWNLOADS with a link to each download but the last, whose name
        /// and path there are returned too.
        fn but_one(&self, ending: &str) -> Outcome<(PathBuf, String, PathBuf)> {
            let folder = self.downloads.with_extension(ending);
            at("a folder", fs::create_dir(&folder))?;
            let mut all = Vec::new();
            for entry in at("DOWNLOADS", fs::read_dir(&self.downloads))? {
                all.push(at("DOWNLOADS", entry)?.path());
            }
            all.sort();
            let last = all.pop().ok_or("no downloads")?;
            for path in &all {
                let name = path.file_name().ok_or("a name")?;
                at("a link", fs::hard_link(path, folder.join(name)))?;
            }
            let name = last.file_name().and_then(|name| name.to_str());
            let name = name.ok_or("a name")?.to_owned();
            Ok((folder, name, last))
        }

        fn unfinished_download(&mut self) -> Outcome {
            let (few, missing, _) = self.but_one("few")?;
            self.unchanged("refuse.unfinished-download", |all| {
                let failed = all.install_from(&few, &all.sums)?;
                both(failed.undone_for(&missing), all.none_of_ours())
            })
        }

        // ---- The machine before and after ----

        /// Whether zcage could be installed.
        fn machine(&mut self) -> Outcome<bool> {
            // What the machine still owes a reload of systemd, such as the unit of a swap
            // file that was set up after the boot, is then there before the first picture
            // and is not taken for something of ours.
            self.root(&["systemctl", "daemon-reload"])?.well()?;
            let before = self.take()?;
            sleep(Duration::from_secs(60));
            let alone = self.take()?;
            let changes = self.pictured("machine-alone-changes", &["changes", &before, &alone]);
            let seen = changes
                .and_then(|_| self.compare("picture.machine-alone", &before, &alone, "same"));
            self.case("picture.machine-alone", seen);

            // From `before`, so that a slow change of the machine is in all of them.
            let installed = self.install()?.well();
            self.case("install.works", installed.clone());
            if installed.is_err() {
                return Ok(false);
            }
            for (name, stage) in [
                ("picture.installed", "installed"),
                ("picture.uninstalled", "kept"),
                ("picture.removed", "gone"),
            ] {
                let done = match stage {
                    "kept" => self.uninstall(&[])?.well(),
                    "gone" => self.remove_all(),
                    _ => installed.clone(),
                };
                let after = self.take()?;
                let same = self.compare(name, &before, &after, stage);
                self.case(name, both(done, same));
            }
            self.clean("the pictures")?;
            Ok(true)
        }

        // ---- Installing and removing ----

        fn installation(&mut self) -> Outcome<()> {
            // Whether it works was seen before. What it left is looked at here.
            self.install()?.well()?;
            let as_listed = self.is_as_listed();
            self.case("install.is-as-listed", as_listed);
            self.case("install.units-run", units_run());
            self.case("install.no-login", no_login());
            let ranges =
                read("/etc/subuid").and_then(|users| ranges(&users, &read("/etc/subgid")?));
            self.case("install.ranges", ranges);
            let twice = self.install()?.refused_for("installed already");
            let after = self.installed("check")?.well();
            self.case("install.not-twice", both(twice, after));

            // An administrator's setting.
            let days = "s/\"evidence_days\": 30/\"evidence_days\": 31/";
            self.root(&["sed", "--in-place", days, "/etc/zcage/audit.json"])?
                .well()?;
            let before = self.data()?;
            let kept = self.keeps_data(&before);
            self.case("uninstall.keeps-data", kept);
            let again = takes_kept(
                &before,
                || self.install()?.well(),
                || self.installed("check")?.well(),
                units_run,
                || self.data(),
            );
            self.case("install.takes-kept-data", again);
            let removed = self.remove_all();
            self.case("uninstall.removes-all", removed);
            self.clean("uninstall.removes-all")
        }

        fn keeps_data(&self, before: &BTreeMap<String, String>) -> Outcome {
            self.installed("uninstall")?.well()?;
            let after = self.data()?;
            same(before, &after)?;
            let lines = self.lines_of_ours()?;
            let tasks = lines.iter().any(|line| line.ends_with(ACCOUNTS[1]));
            want(!tasks, lines.join(", "))?;
            want(
                !Path::new("/opt/zcage").exists(),
                "/opt/zcage is still there",
            )?;
            Ok(format!(
                "{} files and folders, {}",
                after.len(),
                lines.join(", ")
            ))
        }

        /// `check`, and three looks that use nothing of the installer.
        fn is_as_listed(&self) -> Outcome {
            let check = self.installed("check")?.well()?;

            let sums = read("/opt/zcage/sums")?;
            let digest = plain("sha256sum", &["/opt/zcage/sums"])?.well()?;
            want(
                digest.starts_with(&format!("{} ", self.sums)),
                "/opt/zcage/sums is not the one that was given",
            )?;
            let list = self.out.join("installed.sums");
            at("a list", fs::write(&list, where_installed(&sums)?))?;
            let checked = ["--check", "--strict", "--quiet", utf8(&list)?];
            plain("sha256sum", &checked)?.well()?;

            let caps = plain("/usr/sbin/getcap", &["-r", "/opt/zcage"])?.well()?;
            want(caps.is_empty(), format!("with capabilities: {caps}"))?;
            let locks = locks();
            want(locks.is_empty(), locks.join(", "))?;
            let files = sums.lines().count();
            Ok(format!("{check} {files} files have their digests"))
        }

        // ---- With a member ----

        fn member(&mut self) -> Outcome<()> {
            let prepared = self.install()?.well().and_then(|_| {
                for name in [MEMBER, OUTSIDER] {
                    let new = ["useradd", "--no-create-home", "--shell", SHELL, name];
                    self.root(&new)?.well()?;
                }
                self.member_asks()
            });
            let gone = self.uninstall(&[])?.well();
            let socket = gone.clone().and_then(|_| {
                want(
                    !Path::new("/run/zcage").exists(),
                    "/run/zcage is still there",
                )?;
                let units = units()?;
                want(units.is_empty(), units.join("; "))?;
                Ok("after the uninstall no socket and no unit is left".to_owned())
            });
            self.case("uninstall.member-socket", both(prepared, socket));
            let counted = gone.and_then(|said| match records(&said) {
                Some(count) if count > 0 => Ok(format!("{count} records kept")),
                _ => Err(said),
            });
            self.case("count.records", counted);
            self.clean("uninstall.member-socket")?;
            self.drop_accounts(&[MEMBER, OUTSIDER])
        }

        /// A member of the group gets a socket and can ask the collector. Another user can't.
        fn member_asks(&self) -> Outcome {
            self.root(&["usermod", "--append", "--groups", MEMBERS, MEMBER])?
                .well()?;
            // What an administrator runs after a change of the group.
            self.root(&["systemctl", "reload", "zcage-sockets.service"])?
                .well()?;
            let number = plain("id", &["--user", MEMBER])?.well()?;
            let number: u32 = at("the number", number.parse())?;
            let socket = sockets::of(number);
            let socket = utf8(&socket)?;
            let there = self.root(&["stat", "--format=%F %u %a", socket])?.well()?;
            want(there == format!("socket {number} 600"), &there)?;
            let unit = sockets::unit(number);
            let active = plain("systemctl", &["is-active", &unit])?.well()?;
            want(active == "active", &active)?;

            let ask = |who| {
                let words = ["-u", who, "/usr/local/bin/zcage", "audit", "read", REQUEST];
                self.root(&words)
            };
            ask(OUTSIDER)?.failed_with(&["cannot be reached"])?;
            ask(MEMBER)?.failed_with(&["nothing of yours under this request ID"])?;
            // A member's socket is no finding for the installation.
            self.installed("check")?.well()?;
            Ok(format!(
                "{there}, the member was answered and the other user wasn't"
            ))
        }

        /// Those of them that there are.
        fn drop_accounts(&self, names: &[&str]) -> Outcome<()> {
            for name in names {
                let passwd = read("/etc/passwd")?;
                if passwd.lines().any(|l| l.split(':').next() == Some(name)) {
                    self.root(&["userdel", name])?.well()?;
                }
            }
            Ok(())
        }

        // ---- Obstacles ----

        fn obstacles(&mut self) -> Outcome<()> {
            for (name, folder) in [
                ("obstacle.program-folder", "/opt/zcage"),
                ("obstacle.settings", "/etc/zcage"),
            ] {
                self.root(&["mkdir", folder])?.well()?;
                let show = ["stat", "-c", STAT, folder];
                let before = self.root(&show)?.well()?;
                let refused = self.unchanged(name, |all| all.install()?.refused_for(folder));
                let stays = self.root(&show)?.well().and_then(|now| {
                    want(now == before, format!("{folder} was changed"))?;
                    Ok(format!("{folder} is as it was"))
                });
                // Its owner takes it away, and only then the next one is made.
                self.root(&["rmdir", folder])?.well()?;
                self.case(name, both(refused, stays));
                self.clean(name)?;
            }
            let changed = self.changed_download();
            self.case("obstacle.changed-download", changed);
            self.clean("obstacle.changed-download")
        }

        fn changed_download(&mut self) -> Outcome {
            let (folder, name, original) = self.but_one("changed")?;
            // A copy, so that the download itself stays whole.
            let copy = folder.join(&name);
            at("a copy", fs::copy(&original, &copy))?;
            self.unchanged("obstacle.changed-download", |all| {
                let failed = all.change_while_installing(&folder, &copy)?;
                both(
                    failed.undone_for("is not the listed one"),
                    all.none_of_ours(),
                )
            })
        }

        /// The record of an installation is written before anything else is made, and the
        /// downloads are read after the accounts and our programs. In between, one byte of
        /// `copy` changes.
        fn change_while_installing(&self, from: &Path, copy: &Path) -> Outcome<Done> {
            let mut bytes = at("the copy", fs::read(copy))?;
            let middle = bytes.len() / 2;
            *bytes.get_mut(middle).ok_or("an empty download")? ^= 1;
            let words = self.install_words(&[], from, &self.sums)?;
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            let mut command = self.sudo(&words)?;
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = at("sudo", command.spawn())?;
            // **Nothing leaves this loop but through `break`,** so that the installer, which
            // runs as root, has ended before anything cleans up beside it.
            let changed = loop {
                match Path::new(BEGUN).try_exists() {
                    Ok(true) => break at("the copy", fs::write(copy, &bytes)),
                    Ok(false) => {}
                    Err(e) => break Err(format!("{BEGUN}: {e}")),
                }
                match child.try_wait() {
                    Ok(None) => {}
                    Ok(Some(_)) => break Err("it ended before it could be changed".to_owned()),
                    Err(e) => break Err(format!("sudo: {e}")),
                }
                sleep(Duration::from_millis(2));
            };
            // It is waited for also if nothing was changed.
            let done = Done::of(at("sudo", child.wait_with_output())?);
            changed.map(|()| done)
        }

        // ---- Numbers that somebody else has ----

        fn numbers(&mut self) -> Outcome<()> {
            let before = self.taken_before();
            self.case("number.taken-before", before);
            self.clean("number.taken-before")?;
            self.drop_accounts(&[STRANGER])?;

            let since = self.taken_since();
            self.case("number.taken-since", since);
            self.clean("number.taken-since")?;
            self.drop_accounts(&[STRANGER])
        }

        /// A made-up account with this number, and a group of its own with the same one.
        fn stranger(&self, name: &str, number: u32) -> Outcome<()> {
            let number = number.to_string();
            let new = [
                "useradd",
                "--system",
                "--no-create-home",
                "--shell",
                SHELL,
                "--uid",
                &number,
                "--user-group",
                name,
            ];
            self.root(&new)?.well().map(drop)
        }

        /// The numbers that an installation takes a moment before are the ones that it would
        /// take again. First somebody has the first of the range, then the one of
        /// `zcage-audit`.
        fn taken_before(&self) -> Outcome {
            self.install()?.well()?;
            let (range, audit) = (first_of_ours()?, number_of(ACCOUNTS[0])?);
            self.remove_all()?;
            let next = self.installed_beside(range, || {
                let next = first_of_ours()?;
                let outside = range < next || range >= next.saturating_add(IDS);
                want(outside, format!("{range} is in our range from {next}"))?;
                Ok(next)
            })?;
            let other = self.installed_beside(audit, || {
                let other = number_of(ACCOUNTS[0])?;
                want(other != audit, format!("{audit} was given twice"))?;
                Ok(other)
            })?;
            Ok(format!(
                "with {range} taken the range was from {next}, \
                 and with {audit} taken {} had {other}",
                ACCOUNTS[0]
            ))
        }

        /// Installs and removes zcage while somebody else has `number`. `look` says what
        /// the installation took instead.
        fn installed_beside(
            &self,
            number: u32,
            look: impl FnOnce() -> Outcome<u32>,
        ) -> Outcome<u32> {
            self.stranger(STRANGER, number)?;
            let theirs = lines_of(STRANGER)?;
            self.install()?.well()?;
            let took = look()?;
            self.installed("check")?.well()?;
            self.remove_all()?;
            let same = lines_of(STRANGER)? == theirs;
            want(same, "somebody else's account was changed")?;
            self.drop_accounts(&[STRANGER])?;
            Ok(took)
        }

        fn taken_since(&mut self) -> Outcome {
            self.install()?.well()?;
            let audit = number_of(ACCOUNTS[0])?;
            self.uninstall(&[])?.well()?;
            self.root(&["userdel", ACCOUNTS[0]])?.well()?;
            self.stranger(STRANGER, audit)?;
            let theirs = lines_of(STRANGER)?;
            let refused = self.unchanged("number.taken-since", |all| {
                let why = format!("{} is missing beside kept data", ACCOUNTS[0]);
                all.install()?.refused_for(&why)
            })?;
            self.remove_all()?;
            want(
                lines_of(STRANGER)? == theirs,
                "somebody else's account was changed",
            )?;
            Ok(refused)
        }

        // ---- Killing our own installer ----

        fn kills(&mut self) -> Outcome<()> {
            let begin = Instant::now();
            self.install()?.well()?;
            let installing = begin.elapsed();
            let begin = Instant::now();
            self.remove_all()?;
            let removing = begin.elapsed();
            for (name, takes) in [("kill.install", installing), ("kill.uninstall", removing)] {
                let seen = self.killed(name == "kill.install", takes);
                self.case(name, seen);
                self.clean(name)?;
            }
            Ok(())
        }

        /// `timeout` ends only what it started itself.
        fn killed(&self, install: bool, takes: Duration) -> Outcome {
            let (mut half, mut seen) = (0, Vec::new());
            for moment in 1..=KILLS {
                let after = takes.mul_f64(f64::from(moment) / f64::from(KILLS + 1));
                let after = format!("{:.3}", after.as_secs_f64());
                let kill = ["timeout", "--signal=KILL", &after];
                let words = if install {
                    self.install_words(&kill, &self.downloads, &self.sums)?
                } else {
                    self.install()?.well()?;
                    self.installer(&kill, &["uninstall", "--remove-data"])?
                };
                let done = self.run_words(&words)?;
                // It says so itself, and ends in the same way.
                let ended = done.code != Some(0);
                let begun = at(BEGUN, Path::new(BEGUN).try_exists())?;
                half += u32::from(begun);
                if begun {
                    self.install()?.refused_for("did not finish")?;
                }
                seen.push(format!("{after} s: killed {ended}, half-way {begun}"));
                self.remove_all()
                    .map_err(|why| format!("after {after} s: {why}"))?;
                let locks = locks();
                want(locks.is_empty(), format!("after {after} s: {locks:?}"))?;
            }
            let seen = seen.join(", ");
            // Otherwise the moments were wrong, and nothing was tried.
            want(half >= KILLS / 2, format!("too few were half-way: {seen}"))?;
            Ok(seen)
        }

        /// What our units said, after a failure. **Only the messages:** no host name, time
        /// or process.
        fn journal(&self) -> Outcome<()> {
            let words = ["journalctl", "--no-pager", "--output=cat", "-u", "zcage*"];
            let said = self.root(&words)?;
            eprintln!("{}", said.out);
            let file = self.out.join("journal.txt");
            at("the evidence", fs::write(file, said.out))
        }
    }

    /// Our units that systemd knows.
    fn units() -> Outcome<Vec<String>> {
        let words = ["list-units", "--all", "--plain", "--no-legend", "zcage*"];
        let listed = plain("systemctl", &words)?;
        want(listed.code == Some(0), listed.all())?;
        Ok(listed.out.lines().map(str::to_owned).collect())
    }

    /// The lock files of the tools for accounts that are still there.
    fn locks() -> Vec<String> {
        let files = ["passwd", "group", "shadow", "gshadow", "subuid", "subgid"];
        let all = files.map(|file| format!("/etc/{file}.lock"));
        all.into_iter()
            .filter(|lock| Path::new(lock).symlink_metadata().is_ok())
            .collect()
    }

    /// `sums` with each file where the installation puts it, so that `sha256sum --check`
    /// can read it.
    fn where_installed(sums: &str) -> Outcome<String> {
        let mut all = String::new();
        for line in sums.lines() {
            let (digest, name) = line.split_once("  ").ok_or("sums has another form")?;
            let path = match name.strip_prefix("units/") {
                Some(unit) => format!("/etc/systemd/system/{unit}"),
                None => format!("/opt/zcage/{name}"),
            };
            want(
                ENTRIES.iter().any(|line| line.0 == path),
                format!("{path} is not on the list"),
            )?;
            all += &format!("{digest}  {path}\n");
        }
        want(!all.is_empty(), "sums is empty")?;
        Ok(all)
    }

    /// The line of each account has a shell that lets nobody in, and the group has nobody.
    fn no_login() -> Outcome {
        let mut seen = Vec::new();
        let passwd = read("/etc/passwd")?;
        for name in ACCOUNTS {
            let line = passwd
                .lines()
                .find(|line| line.starts_with(&format!("{name}:")));
            let shell = line
                .and_then(|line| line.rsplit(':').next())
                .unwrap_or_default();
            want(
                shell.ends_with("/nologin"),
                format!("{name} has the shell {shell:?}"),
            )?;
            seen.push(format!("{name} has {shell}"));
        }
        let groups = read("/etc/group")?;
        let line = groups
            .lines()
            .find(|line| line.starts_with(&format!("{MEMBERS}:")));
        let members = line.and_then(|line| line.rsplit(':').next());
        want(members == Some(""), format!("the group has {members:?}"))?;
        Ok(seen.join(", "))
    }

    /// The name, the first number and the one behind the last of each range.
    fn all_ranges(text: &str) -> Outcome<Vec<(&str, u64, u64)>> {
        let mut all = Vec::new();
        for line in text.lines().filter(|line| !line.is_empty()) {
            let fields: Vec<&str> = line.split(':').collect();
            // The line itself could name somebody, so it isn't said.
            let [name, first, count] = fields[..] else {
                return Err("a range has another form".to_owned());
            };
            let first: u64 = at("a range", first.parse())?;
            let count: u64 = at("a range", count.parse())?;
            all.push((name, first, first.saturating_add(count)));
        }
        Ok(all)
    }

    /// One range of the tasks in each file, of the right size, and nobody else in it. The
    /// installer's own reading is not used.
    fn ranges(users: &str, groups: &str) -> Outcome {
        let mut seen = Vec::new();
        for (file, text) in [("/etc/subuid", users), ("/etc/subgid", groups)] {
            let all = all_ranges(text)?;
            let ours: Vec<_> = all.iter().filter(|range| range.0 == ACCOUNTS[1]).collect();
            let [&(_, first, end)] = ours[..] else {
                return Err(format!("{file} has {} ranges of ours", ours.len()));
            };
            want(
                end - first == u64::from(IDS),
                format!("{file}: {first} to {end}"),
            )?;
            let meets = all
                .iter()
                .filter(|range| range.0 != ACCOUNTS[1])
                .any(|range| range.1 < end && first < range.2);
            want(!meets, format!("{file}: another range has some of them"))?;
            seen.push(format!("{file} from {first}"));
        }
        Ok(seen.join(", "))
    }

    /// Where the range of the tasks' user IDs begins.
    fn first_of_ours() -> Outcome<u32> {
        let text = read("/etc/subuid")?;
        let all = all_ranges(&text)?;
        let ours = all.iter().find(|range| range.0 == ACCOUNTS[1]);
        let (_, first, _) = *ours.ok_or("no range of ours")?;
        at("our range", u32::try_from(first))
    }

    fn number_of(name: &str) -> Outcome<u32> {
        let number = plain("id", &["--user", name])?.well()?;
        at(name, number.parse())
    }

    /// Each line that is about `name`, in the files that everybody can read.
    fn lines_of(name: &str) -> Outcome<Vec<String>> {
        let mut all = Vec::new();
        for file in ["/etc/passwd", "/etc/group", "/etc/subuid", "/etc/subgid"] {
            let text = read(file)?;
            let theirs = text.lines().filter(|l| l.split(':').next() == Some(name));
            all.extend(theirs.map(|line| format!("{file}: {line}")));
        }
        want(!all.is_empty(), format!("there is no {name}"))?;
        Ok(all)
    }

    /// How many records an uninstall says that it kept.
    fn records(said: &str) -> Option<u64> {
        let (_, after) = said.split_once("Records kept: ")?;
        let after = after.strip_prefix("at least ").unwrap_or(after);
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    }

    /// Whether an installation took up kept data. Data that nobody touched is as it was
    /// before also after an installer that did nothing and ended with 0. So `check` has to
    /// agree and the units have to run, with the settings that were there.
    fn takes_kept(
        before: &BTreeMap<String, String>,
        install: impl FnOnce() -> Outcome,
        check: impl FnOnce() -> Outcome,
        units: impl FnOnce() -> Outcome,
        data: impl FnOnce() -> Outcome<BTreeMap<String, String>>,
    ) -> Outcome {
        install()?;
        let check = check()?;
        units()?;
        let after = data()?;
        same(before, &after)?;
        Ok(format!("{check} {} files and folders", after.len()))
    }

    /// The settings are the same, and so are the names, owners, modes and sizes of the keys. A
    /// new key has another name. Every other file is still there with its owner and mode. The
    /// collector goes on writing its records, so their sizes may have changed.
    fn same(before: &BTreeMap<String, String>, after: &BTreeMap<String, String>) -> Outcome<()> {
        let fixed = |path: &str| {
            path.starts_with("/etc/zcage/") || path.starts_with("/var/lib/zcage/keys/")
        };
        let owner_and_mode = |facts: &str| {
            facts
                .split(' ')
                .take(2)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        // It says what was done last, and is written new.
        for (path, facts) in before.iter().filter(|line| line.0 != INSTALLED) {
            let now = after.get(path).ok_or(format!("{path} is gone"))?;
            let right = match fixed(path) {
                true => now == facts,
                false => owner_and_mode(now) == owner_and_mode(facts),
            };
            want(right, format!("{path} has changed: {facts:?}, {now:?}"))?;
        }
        let new = after
            .keys()
            .find(|path| fixed(path) && !before.contains_key(*path));
        want(new.is_none(), format!("{new:?} is new"))?;
        want(
            before.keys().any(|path| path.contains("/keys/")),
            "there was no key",
        )
    }

    /// The recovery has run, and ended well.
    fn settled() -> Outcome<()> {
        let show = [
            "show",
            "--property=Result,ExecMainExitTimestampMonotonic",
            "zcage-recover.service",
        ];
        let shown = plain("systemctl", &show)?.out;
        let has = |line: &str| shown.lines().any(|l| l == line);
        let well = has("Result=success") && !has("ExecMainExitTimestampMonotonic=0");
        want(well, format!("zcage-recover.service: {shown}"))
    }

    fn units_run() -> Outcome {
        let mut seen = Vec::new();
        for line in ENTRIES.iter() {
            let name = line.0.rsplit('/').next().unwrap_or_default();
            if line.1 != (Kind::Unit { standing: true }) {
                continue;
            }
            let state = plain("systemctl", &["is-active", name])?.out;
            let state = state.trim();
            // This one ends once everything is settled.
            let wanted = match name {
                "zcage-recover.service" => {
                    settled()?;
                    "inactive"
                }
                _ => "active",
            };
            want(state == wanted, format!("{name} is {state}"))?;
            seen.push(format!("{name} is {state}"));
        }
        for name in ["zcage-audit.service", "zcage-sockets.service"] {
            let state = plain("systemctl", &["is-enabled", name])?.well()?;
            want(state == "enabled", format!("{name} is {state}"))?;
        }
        Ok(seen.join(", "))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Each listed name is in this program, and each case here is listed.
        #[test]
        fn every_case_is_listed_and_written() {
            let text = include_str!("zcage-install-tests.rs");
            let listed = parse(LIST).unwrap();
            for name in listed.keys() {
                assert!(text.contains(&format!("\"{name}\"")), "{name}");
            }
            let first = [
                "refuse.",
                "install.",
                "uninstall.",
                "picture.",
                "obstacle.",
                "number.",
                "kill.",
                "count.",
            ];
            for word in text
                .split('"')
                .filter(|word| first.iter().any(|f| word.starts_with(f)))
            {
                assert!(word.ends_with('.') || listed.contains_key(word), "{word}");
            }
        }

        #[test]
        fn the_table_says_every_fault_and_why_it_stopped() {
            let listed = parse("a.b first\nc.d second\n").unwrap();
            let ran = [Ran {
                name: "a.b",
                observed: Err("two\nlines".to_owned()),
            }];
            let found = faults(&listed, &ran);
            let said = table(&listed, &ran, &found, Some("it\nbroke"));
            for line in [
                "FAIL a.b\n  expected: first\n  observed: two\\nlines\n",
                "FAULT a.b failed\n",
                "FAULT c.d is listed and did not run\n",
                "STOPPED: it\\nbroke\n",
                "2 listed, 1 ran, 2 faults\n",
            ] {
                assert!(said.contains(line), "{line:?} in {said:?}");
            }
        }

        #[test]
        fn kept_data_is_taken_up_only_by_an_installation_that_is_there() {
            let data = || {
                let lines = [
                    ("/etc/zcage/audit.json", "root:root 644 31"),
                    ("/var/lib/zcage/keys/1", "zcage-audit:zcage-audit 600 32"),
                ];
                lines.map(|(path, facts)| (path.to_owned(), facts.to_owned()))
            };
            let well = || Ok("well".to_owned());
            let not = || Err("not installed".to_owned());
            let taken = |install: Outcome, check: Outcome, units: Outcome| {
                takes_kept(
                    &data().into(),
                    || install,
                    || check,
                    || units,
                    || Ok(data().into()),
                )
            };
            assert_eq!(
                taken(well(), well(), well()),
                Ok("well 2 files and folders".to_owned())
            );
            // An installer that did nothing and ended with 0 leaves the data as it was.
            for (install, check, units) in [
                (well(), not(), well()),
                (well(), well(), not()),
                (not(), well(), well()),
            ] {
                assert_eq!(taken(install, check, units), not());
            }
        }

        #[test]
        fn neither_of_two_failures_is_lost() {
            let (one, two) = (|| Ok("one".to_owned()), || Err("two".to_owned()));
            assert_eq!(both(one(), one()), Ok("one; one".to_owned()));
            assert_eq!(both(one(), two()), Err("two".to_owned()));
            assert_eq!(both(two(), one()), Err("two".to_owned()));
            assert_eq!(both(two(), two()), Err("two; two".to_owned()));
        }

        #[test]
        fn a_command_counts_only_with_the_installers_own_words() {
            let done = |code, err: &str| Done {
                code: Some(code),
                out: String::new(),
                err: err.to_owned(),
            };
            let refused = "zcage-install: refused, and nothing was changed:\n  x is there\n";
            assert!(done(1, refused).refused_for("x is there").is_ok());
            assert!(done(0, refused).refused_for("x is there").is_err());
            assert!(done(1, refused).refused_for("y").is_err());
            assert!(done(1, refused).undone_for("x is there").is_err());
            let undone = "zcage-install: why\nNothing of this run is left.\n";
            assert!(done(1, undone).undone_for("why").is_ok());
            assert!(done(1, undone).refused_for("why").is_err());
            assert!(
                done(1, "why\nThis is still there:\n")
                    .undone_for("why")
                    .is_err()
            );
        }

        #[test]
        fn each_sum_is_looked_for_where_it_was_put() {
            let sums = "aa  zcage\nbb  units/zcage.slice\n";
            let expected = "aa  /opt/zcage/zcage\nbb  /etc/systemd/system/zcage.slice\n";
            assert_eq!(where_installed(sums).unwrap(), expected);
            for bad in ["", "aa zcage\n", "aa  other\n", "aa  units/other.service\n"] {
                assert!(where_installed(bad).is_err(), "{bad:?}");
            }
        }

        #[test]
        fn a_range_is_ours_alone() {
            let tasks = ACCOUNTS[1];
            let good = format!("runner:100000:65536\n{tasks}:165536:{IDS}\n");
            assert!(ranges(&good, &good).is_ok());
            let next = 165536 + IDS;
            let beside = format!("{good}other:{next}:1\n");
            assert!(ranges(&beside, &good).is_ok());
            for bad in [
                format!("runner:100000:65537\n{tasks}:165536:{IDS}\n"),
                format!("{good}other:{}:1\n", next - 1),
                format!("{tasks}:165536:{}\n", IDS - 1),
                format!("{good}{tasks}:900000:{IDS}\n"),
                "runner:100000:65536\n".to_owned(),
                format!("{good}odd line\n"),
            ] {
                assert!(ranges(&bad, &good).is_err(), "{bad:?}");
                assert!(ranges(&good, &bad).is_err(), "{bad:?}");
            }
        }

        #[test]
        fn records_are_read_out_of_what_an_uninstall_says() {
            let said = |count: &str| format!("zcage is uninstalled.\nRecords kept: {count}. P");
            assert_eq!(records(&said("12")), Some(12));
            assert_eq!(records(&said("at least 3")), Some(3));
            assert_eq!(records(&said("0")), Some(0));
            assert_eq!(records(&said("many")), None);
            assert_eq!(records("Records removed: 5."), None);
        }

        #[test]
        fn kept_data_has_its_keys_and_settings_unchanged() {
            let all = |lines: &[(&str, &str)]| {
                let line =
                    |(path, digest): &(&str, &str)| ((*path).to_owned(), (*digest).to_owned());
                lines.iter().map(line).collect::<BTreeMap<_, _>>()
            };
            let (key, setting) = ("/var/lib/zcage/keys/1", "/etc/zcage/audit.json");
            let store = "/var/lib/zcage/store/audit/segment-1";
            let (own, more) = ("981:981 600 32", "981:981 600 99");
            let before = all(&[
                (key, own),
                (setting, "0:0 644 9days"),
                (store, own),
                (INSTALLED, own),
            ]);
            let same = |after: &[(&str, &str)]| same(&before, &all(after));
            let right = (setting, "0:0 644 9days");
            same(&[
                (key, own),
                right,
                (store, more),
                (INSTALLED, more),
                ("/var/lib/zcage/store/audit/2", own),
            ])
            .unwrap();
            for wrong in [
                &[(key, more), right, (store, own)][..],
                &[(key, own), (setting, "0:0 644 9week"), (store, own)],
                &[(key, own), right],
                &[(key, own), right, (store, "0:0 600 32")],
                &[(key, own), right, (store, "981:981 644 32")],
                &[
                    (key, own),
                    right,
                    (store, own),
                    ("/var/lib/zcage/keys/2", own),
                ],
            ] {
                assert!(same(wrong).is_err(), "{wrong:?}");
            }
        }

        #[test]
        fn it_refuses_to_run_here() {
            if !Path::new(IMAGE_DATA).exists() {
                assert!(run().unwrap_err().contains("no GitHub-hosted machine"));
            }
        }
    }
}

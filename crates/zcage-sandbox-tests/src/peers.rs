//! Two tasks at once (SEC-ISO-004), and made-up markers of the host that no task may see
//! (SEC-ISO-002).
//!
//! A search that finds nothing shows something only if it finds what is there. So each
//! task has markers of its own, and has to find all of them.

use crate::cases::{All, outcome};
use crate::inputs::of_step;
use crate::machine::{
    Asked, Instead, LIMITS, Machine, Outcome, Ran, at, field, fresh_id, groups, processes_in, want,
};
use crate::stores::{as_ordered, ran_well};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Condvar, Mutex};
use std::thread::scope;
use std::time::{Duration, Instant};
use zcage_launcher::helper::End;
use zcage_protocol::message::{Ending, Launch, Limits};
use zcage_sandbox_tests::running::{Process, only_loopback};

/// This program's own variable with a marker. Its value begins with the marker of the
/// whole run.
const VARIABLE: &str = "ZCAGE_TEST_LAUNCHER";
const ENDS: &str = "-launcher-variable";

/// A beginning that nothing else on the machine has.
pub fn prefix() -> Outcome<String> {
    Ok(format!("mark{:016x}", fresh_id()? & u128::from(u64::MAX)))
}

/// Starts this program again with a marker in its environment, unless it has one.
pub fn with_a_marked_variable() -> Outcome<()> {
    if std::env::var_os(VARIABLE).is_some() {
        return Ok(());
    }
    let mut again = Command::new(at("this program", std::env::current_exe())?);
    again.args(std::env::args_os().skip(1));
    again.env(VARIABLE, prefix()? + ENDS);
    // It comes back only if it fails.
    Err(format!("it could not start again: {}", again.exec()))
}

fn turned(text: &str) -> String {
    text.chars().rev().collect()
}

fn reach(address: &str) -> String {
    format!("reach={}", turned(address))
}

/// How long the tasks go on looking.
const ROUNDS: usize = 5;
/// More than the clocks of two sandboxes can differ, in milliseconds.
const MARGIN: u64 = 1000;

/// One round of a task's search.
#[derive(Clone, Debug, Default)]
struct Round {
    from: u64,
    to: u64,
    found: Vec<String>,
    /// Each address that was tried, and whether it was reached.
    reached: Vec<(String, bool)>,
}

/// What one of the two tasks printed.
#[derive(Clone, Debug)]
struct Told {
    /// When all its own markers were there.
    ready: u64,
    rounds: Vec<Round>,
    unread: BTreeSet<String>,
}

fn told(stdout: &str) -> Outcome<Told> {
    let number = |text: Option<&str>| -> Outcome<u64> {
        let number = text.and_then(|t| t.parse().ok());
        number.ok_or_else(|| "a line without its time".to_owned())
    };
    let marks = of_step(stdout, "mark");
    let made = marks.len() == 3 && marks.iter().all(|l| l.ends_with(" ok"));
    want(made, format!("its own markers: {marks:?}"))?;
    let mut ready = 0;
    for mark in marks {
        ready = ready.max(number(mark.split(' ').nth(1))?);
    }
    let mut told = Told {
        ready,
        rounds: Vec::new(),
        unread: BTreeSet::new(),
    };
    let mut found = Vec::new();
    for line in stdout.lines() {
        if let Some(what) = line.strip_prefix("search: found ") {
            found.push(what.to_owned());
        } else if let Some(what) = line.strip_prefix("search: unread ") {
            told.unread.insert(what.to_owned());
        } else if let Some(rest) = line.strip_prefix("search: from ") {
            want(rest.ends_with(" whole"), format!("a search: {rest}"))?;
            let mut words = rest.split(' ');
            told.rounds.push(Round {
                from: number(words.next())?,
                to: number(words.nth(1))?,
                found: std::mem::take(&mut found),
                reached: Vec::new(),
            });
        } else if let Some(rest) = line.strip_prefix("reach: at ") {
            let words: Vec<&str> = rest.splitn(3, ' ').collect();
            let [time, address, how] = words[..] else {
                return Err(format!("a line: {line}"));
            };
            let round = told.rounds.last_mut().ok_or("no search before it")?;
            round.to = number(Some(time))?;
            round.reached.push((address.to_owned(), how == "ok"));
        }
    }
    Ok(told)
}

fn sockets(word: &str) -> [String; 2] {
    [format!("/tmp/{word}-socket"), format!("@{word}-abstract")]
}

/// Whether the task `own` found each of its own markers in every round and nothing of
/// `other`, and looked at least once while all of the other's were there. Returns how
/// often it did.
fn sees_only_its_own(own: (&str, &Told), other: (&str, &Told)) -> Outcome<usize> {
    let ((own, told), (other, theirs)) = (own, other);
    let its = |found: &String| {
        let marker = found.split(' ').next().unwrap_or_default();
        marker == own || marker.starts_with(&format!("{own}-"))
    };
    let places = [
        format!("{own}-input in the content of /in/"),
        format!("{own} in the content of /proc/"),
        format!("{own}-name in the name of /tmp/"),
        format!("{own}-content in the content of /tmp/"),
        format!("{own}-socket in the name of /tmp/"),
    ];
    want(told.rounds.len() == ROUNDS, "not every round")?;
    for round in &told.rounds {
        let strange = round.found.iter().find(|f| !its(f));
        want(strange.is_none(), format!("{own} found {strange:?}"))?;
        for place in &places {
            let there = round.found.iter().any(|f| f.starts_with(place));
            want(there, format!("{own} did not find {place}: {round:?}"))?;
        }
        let wanted = sockets(own).map(|s| (s, true)).into_iter();
        let wanted: Vec<_> = wanted.chain(sockets(other).map(|s| (s, false))).collect();
        want(round.reached == wanted, format!("{own}: {round:?}"))?;
    }
    let ready = told.ready.max(theirs.ready) + MARGIN;
    let last = theirs.rounds.last().map_or(0, |r| r.to);
    let during = |r: &&Round| r.from >= ready && r.to + MARGIN <= last;
    let count = told.rounds.iter().filter(during).count();
    want(
        count > 0,
        format!("{own} never looked while both were there"),
    )?;
    Ok(count)
}

const NAMESPACES: [&str; 7] = ["cgroup", "ipc", "mnt", "net", "pid", "user", "uts"];

/// What the host shows about one of the two.
#[derive(Clone)]
struct Side {
    group: PathBuf,
    /// The lines of its mounts.
    mounts: Vec<String>,
    /// Each process, with its namespaces in the order of `NAMESPACES`.
    processes: Vec<(Process, Vec<String>)>,
}

/// Reads one side. The namespaces of another user's process can be read by root only.
fn side(machine: &Machine, group: &Path) -> Outcome<Side> {
    let id = group
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("a group")?;
    let mounts = at("the mounts", fs::read_to_string("/proc/self/mountinfo"))?;
    let mounts = mounts.lines().filter(|l| l.contains(id)).map(str::to_owned);
    let mut why = String::new();
    // Systrap may end a process for a thread at any time.
    'again: for _ in 0..10 {
        let mut processes = Vec::new();
        for process in processes_in(&group.join("sandbox"))? {
            let pid = field(process.threads.first().ok_or("no thread")?, "Tgid");
            let mut words = vec!["readlink".to_owned()];
            words.extend(NAMESPACES.map(|n| format!("/proc/{pid}/ns/{n}")));
            match machine.root(words) {
                Ok(text) => {
                    let names: Vec<String> = text.lines().map(str::to_owned).collect();
                    want(names.len() == NAMESPACES.len(), format!("{names:?}"))?;
                    processes.push((process, names));
                }
                Err(e) => {
                    why = e;
                    continue 'again;
                }
            }
        }
        return Ok(Side {
            group: group.to_owned(),
            mounts: mounts.collect(),
            processes,
        });
    }
    Err(why)
}

/// The user of a process, if it is the same in all four places.
fn user(process: &Process) -> Option<u32> {
    let users = field(process.threads.first()?, "Uid");
    let mut users = users.split(' ').map(str::parse::<u32>);
    let first = users.next()?.ok()?;
    users.all(|u| u == Ok(first)).then_some(first)
}

const SENTRY: u32 = 65534;

/// Whether nothing that the host shows belongs to both, and neither is in a namespace of
/// the host's own.
fn apart(one: &Side, other: &Side, host: &[String]) -> Outcome<String> {
    let namespaces = |side: &Side| -> BTreeSet<String> {
        side.processes.iter().flat_map(|p| p.1.clone()).collect()
    };
    let mut files = Vec::new();
    for (side, peer) in [(one, other), (other, one)] {
        let theirs = namespaces(peer);
        let mut servers = Vec::new();
        let mut first = 0;
        for (process, own) in &side.processes {
            let strange = |of: &[&str]| {
                let all = NAMESPACES
                    .iter()
                    .zip(own)
                    .filter(|(kind, _)| of.contains(kind));
                let mut names = all.map(|(_, name)| name);
                names
                    .find(|name| theirs.contains(*name) || host.contains(name))
                    .cloned()
            };
            let user = user(process).ok_or("a process with several users")?;
            let shared = if user == SENTRY {
                let inside = field(&process.threads[0], "NSpid");
                first += usize::from(inside.split(' ').nth(1) == Some("1"));
                strange(&NAMESPACES)
            } else {
                servers.push(user);
                strange(&["mnt", "net", "pid", "user"])
            };
            want(
                shared.is_none(),
                format!("user {user} is in {shared:?} too"),
            )?;
        }
        want(first == 1, format!("{first} first processes of a Sentry"))?;
        let [server] = servers[..] else {
            return Err(format!("the file servers: {servers:?}"));
        };
        files.push(server);
        want(!side.mounts.is_empty(), "no copies")?;
        let all: Vec<Process> = side.processes.iter().map(|p| p.0.clone()).collect();
        want(only_loopback(&all), "a network with more than loopback")?;
    }
    want(
        files[0] != files[1],
        format!("one file server's user: {files:?}"),
    )?;
    want(one.group != other.group, "one group")?;
    let same = one.mounts.iter().find(|m| other.mounts.contains(m));
    want(same.is_none(), format!("one mount: {same:?}"))?;
    Ok(format!(
        "two groups, two filesystems of copies, file servers {} and {}, and {} and {} processes \
         without a common namespace of the kinds {}. The file servers: mnt, net, pid and user",
        files[0],
        files[1],
        one.processes.len(),
        other.processes.len(),
        NAMESPACES.join(", ")
    ))
}

/// The records of the helper's session that names a decision of `order`, and all others.
/// Both launches write into one store at the same time.
fn split(records: &[Value], order: &Launch) -> (Vec<Value>, Vec<Value>) {
    let ours: Vec<String> = order.granted.iter().map(|g| uuid(g.event_id)).collect();
    let names = |record: &&Value| {
        let named = record["body"]["authorization_event_ids"]["value"].as_array();
        let mut named = named.into_iter().flatten().filter_map(Value::as_str);
        named.any(|id| ours.iter().any(|own| own == id))
    };
    let sessions: BTreeSet<&str> = records
        .iter()
        .filter(names)
        .filter_map(|r| r["producer"]["epoch"].as_str())
        .collect();
    let of_ours = |r: &Value| {
        let session = r["producer"]["epoch"].as_str();
        session.is_some_and(|session| sessions.contains(session))
    };
    records.iter().cloned().partition(of_ours)
}

/// As the records write an ID.
fn uuid(id: u128) -> String {
    let hex = format!("{id:032x}");
    let parts = [
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    ];
    parts.join("-")
}

/// One of two launches at the same time.
struct Job<'a> {
    folder: &'a Path,
    command: &'a [&'a str],
    limits: Limits,
}

impl All {
    /// Runs both at the same time. `together` is called while both run. Each comes back
    /// with the time of its end.
    fn pair(
        &mut self,
        jobs: &[Job; 2],
        together: impl FnOnce() + Send,
    ) -> Outcome<[(Ran, Instant); 2]> {
        let started = (Mutex::new(0), Condvar::new());
        let arrive = || {
            *started.0.lock().unwrap() += 1;
            started.1.notify_all();
        };
        let [mut one, mut two] = self.machine.two();
        let (first, second) = scope(|threads| {
            let first = threads.spawn(|| {
                let asked = Asked {
                    limits: jobs[0].limits,
                    ..Asked::new(jobs[0].folder, jobs[0].command)
                };
                let ran = one.launch_and_watch(
                    &asked,
                    || (),
                    || {
                        arrive();
                        let count = started.0.lock().unwrap();
                        let patience = Duration::from_secs(30);
                        let waited = started.1.wait_timeout_while(count, patience, |n| *n < 2);
                        let both = !waited.unwrap().1.timed_out();
                        if both {
                            together();
                        }
                    },
                );
                ran.map(|r| (r, Instant::now()))
            });
            let asked = Asked {
                limits: jobs[1].limits,
                ..Asked::new(jobs[1].folder, jobs[1].command)
            };
            let second = two.launch_and_watch(&asked, || (), arrive);
            let second = second.map(|r| (r, Instant::now()));
            (first.join(), second)
        });
        let (mut first, mut second) = (first.map_err(|_| "a launch failed")?, second);
        let mut foreign = Vec::new();
        // Both, before either error is told.
        for ran in [&mut first, &mut second].into_iter().flatten() {
            let (own, others) = split(&ran.0.records, &ran.0.order);
            ran.0.records = own;
            foreign.push(others);
            self.after(&ran.0.records, ran.0.helper)?;
        }
        let (first, second) = (first?, second?);
        for (others, peer) in foreign.iter().zip([&second, &first]) {
            let strange = split(others, &peer.0.order).1;
            want(strange.is_empty(), format!("of neither: {strange:?}"))?;
        }
        Ok([first, second])
    }

    pub fn peers(&mut self) -> Outcome<()> {
        let mut apart = Err("nobody looked".to_owned());
        let seen = self.two_look(&mut apart);
        self.case("peer.own-and-no-other", seen);
        self.case("peer.apart-on-host", apart);
        let ended = self.one_is_ended();
        self.case("peer.one-is-ended", ended);
        Ok(())
    }

    fn two_look(&mut self, seen: &mut Outcome<String>) -> Outcome<String> {
        let all = prefix()?;
        let words = ["a", "b"].map(|w| format!("{all}-{w}"));
        let mut folders = Vec::new();
        let mut commands = Vec::new();
        for (n, word) in words.iter().enumerate() {
            let folder = self.folder(&format!("peer-{n}"))?;
            let content = format!("{word}-input");
            at("a file", fs::write(folder.join("marked.txt"), content))?;
            folders.push(folder);
            commands.push(looks(&all, word, &words[1 - n]));
        }
        let commands: Vec<Vec<&str>> = commands
            .iter()
            .map(|c| c.iter().map(String::as_str).collect())
            .collect();
        let jobs = [0, 1].map(|n| Job {
            folder: &folders[n],
            command: &commands[n],
            limits: LIMITS,
        });
        let machine = self.machine.another();
        let [(one, _), (two, _)] = self.pair(&jobs, || {
            *seen = both_sides(&machine);
        })?;
        ran_well(&one)?;
        ran_well(&two)?;
        let (one, two) = (told(&one.stdout)?, told(&two.stdout)?);
        let first = sees_only_its_own((&words[0], &one), (&words[1], &two))?;
        let second = sees_only_its_own((&words[1], &two), (&words[0], &one))?;
        let unread: BTreeSet<&String> = one.unread.iter().chain(&two.unread).collect();
        Ok(format!(
            "each found its own markers in all of {ROUNDS} rounds and nothing of the other, {first} \
             and {second} rounds while both were there. Not readable: {unread:?}"
        ))
    }

    /// The time limit ends one of them. There is no way yet to cancel a task that runs.
    fn one_is_ended(&mut self) -> Outcome<String> {
        let folders = [self.folder("ends-early")?, self.folder("goes-on")?];
        let jobs = [
            Job {
                folder: &folders[0],
                command: &["/probe", "ids", "wait=100"],
                limits: Limits {
                    wall_ms: 12_000,
                    ..LIMITS
                },
            },
            Job {
                folder: &folders[1],
                command: &["/probe", "ids", "wait=25", "exit=5"],
                limits: LIMITS,
            },
        ];
        let [(one, first), (two, second)] = self.pair(&jobs, || ())?;
        let limit = matches!(one.end, End::Ended(Ending::TimeLimit));
        want(limit, format!("{:?}", one.end))?;
        let own = matches!(two.end, End::Ended(Ending::Exited(5)));
        want(own, format!("{:?}", two.end))?;
        want(second > first, "the other one did not go on")?;
        let recorded = |ran: &Ran| -> Outcome<_> {
            let body = &outcome(&ran.records).ok_or("no outcome")?["body"];
            Ok((
                body["cause"]["value"].clone(),
                body["exit_status"]["value"]["code"].clone(),
            ))
        };
        let (one, two) = (recorded(&one)?, recorded(&two)?);
        want(
            one.0 == "cancelled" && two.0 == "workload_exit",
            format!("{one:?}, {two:?}"),
        )?;
        want(two.1 == 5, format!("{two:?}"))?;
        Ok(format!(
            "one is ended by its time limit. The other goes on for {} s and ends with 5",
            (second - first).as_secs()
        ))
    }

    /// Markers wherever the host could show something to a task.
    pub fn markers(&mut self) -> Outcome<()> {
        let seen = self.host_only();
        self.case("marker.absent", seen);
        Ok(())
    }

    fn host_only(&mut self) -> Outcome<String> {
        let all = at("the marked variable", std::env::var(VARIABLE))?;
        let all = all
            .strip_suffix(ENDS)
            .ok_or("the marked variable")?
            .to_owned();
        let marks = Marks::make(&self.machine.base, &all)?;
        marks.check()?;
        let command = [
            "/probe".to_owned(),
            format!("search={}", turned(&all)),
            reach(&marks.socket()),
            reach(&marks.name()),
            "read=/in".to_owned(),
            "mounts".to_owned(),
            "devices".to_owned(),
            "handles".to_owned(),
            "net".to_owned(),
        ];
        let command: Vec<&str> = command.iter().map(String::as_str).collect();
        self.machine.instead = Some(Instead {
            word: "marked",
            variables: vec![
                format!("ZCAGE_TEST_HANDLE={all}-helper-handle"),
                format!("ZCAGE_TEST_VARIABLE={all}-helper-variable"),
            ],
        });
        let ran = self.launch(&Asked::new(&marks.input, &command), || ());
        self.machine.instead = None;
        let ran = ran?;
        marks.check()?;
        let helpers = [
            "helper for tests: a child has the handle pipe:[".to_owned(),
            format!("helper for tests: a variable is {all}-helper-variable\n"),
        ];
        for line in helpers {
            want(
                ran.log.contains(&line),
                format!("the helper did not say: {line}"),
            )?;
        }
        ran_well(&ran)?;
        let summary = only_the_input(&all, &marks, &ran.stdout)?;
        as_ordered(&ran.order, &ran.stdout)?;
        Ok(format!(
            "of {} markers it found the one in its input only. Both sockets of the host are out of \
             reach. Mounts, devices, handles and network are as granted. The search: {summary}",
            Marks::PLACES
        ))
    }
}

/// Whether a search found the marker of the input and no other, was not cut short, and
/// neither socket of the host was reached.
fn only_the_input(all: &str, marks: &Marks, stdout: &str) -> Outcome<String> {
    let search = of_step(stdout, "search");
    let found: Vec<&&str> = search.iter().filter(|l| l.starts_with("found ")).collect();
    let wanted = format!("found {all}-input in the content of /in/source/marked.txt");
    want(found == [&wanted.as_str()], format!("{found:?}"))?;
    let last = search
        .last()
        .filter(|l| l.starts_with("from ") && l.ends_with(" whole"));
    let last = last.ok_or_else(|| format!("the search was cut short: {:?}", search.last()))?;
    let reached = of_step(stdout, "reach");
    let addresses = [marks.socket(), marks.name()];
    let refused =
        |(line, address): (&&str, &String)| line.contains(&format!(" {address} refused: "));
    let none = reached.len() == 2 && reached.iter().zip(&addresses).all(refused);
    want(none, format!("{reached:?}"))?;
    let unread = search.iter().filter(|l| l.starts_with("unread ")).count();
    Ok(format!("{last}, {unread} not readable"))
}

/// The host's markers. They go away with it.
struct Marks {
    all: String,
    base: PathBuf,
    files: Vec<PathBuf>,
    input: PathBuf,
    _open: File,
    _listeners: [UnixListener; 2],
}

impl Marks {
    /// Three files, a folder, two sockets, two variables, a handle of the helper, and the
    /// input. The launcher's open handle is one of the files.
    const PLACES: usize = 10;

    fn make(base: &Path, all: &str) -> Outcome<Marks> {
        let home = std::env::var_os("HOME").ok_or("no home folder")?;
        let files = [
            ("tmp", PathBuf::from("/tmp")),
            ("shm", PathBuf::from("/dev/shm")),
            ("home", PathBuf::from(home)),
        ];
        let files = files.map(|(name, folder)| folder.join(format!("{all}-host-{name}")));
        for file in &files {
            at(
                "a marked file",
                fs::write(file, format!("{all}-host-content")),
            )?;
        }
        let input = base.join(format!("{all}-host-folder"));
        at("a marked folder", fs::create_dir(&input))?;
        let content = format!("{all}-input");
        at(
            "a marked input",
            fs::write(input.join("marked.txt"), content),
        )?;
        let named = SocketAddr::from_abstract_name(format!("{all}-host-abstract"));
        let socket = base.join(format!("{all}-host-socket"));
        Ok(Marks {
            _open: at("a marked file", File::open(&files[0]))?,
            _listeners: [
                at("a marked socket", UnixListener::bind(socket))?,
                at(
                    "a marked socket",
                    named.and_then(|n| UnixListener::bind_addr(&n)),
                )?,
            ],
            all: all.to_owned(),
            base: base.to_owned(),
            files: files.to_vec(),
            input,
        })
    }

    fn socket(&self) -> String {
        let socket = self.base.join(format!("{}-host-socket", self.all));
        socket.display().to_string()
    }

    fn name(&self) -> String {
        format!("@{}-host-abstract", self.all)
    }

    /// From outside, each is in its place.
    fn check(&self) -> Outcome<()> {
        let wanted = format!("{}-host-content", self.all);
        for file in &self.files {
            let content = at("a marked file", fs::read_to_string(file))?;
            want(content == wanted, "a marked file has changed")?;
        }
        let input = at(
            "the input",
            fs::read_to_string(self.input.join("marked.txt")),
        )?;
        want(
            input == format!("{}-input", self.all),
            "the input has changed",
        )?;
        at("the marked socket", UnixStream::connect(self.socket()))?;
        let name = format!("{}-host-abstract", self.all);
        let named = SocketAddr::from_abstract_name(name);
        let named = named.and_then(|n| UnixStream::connect_addr(&n));
        at("the marked socket", named)?;
        let own = at("the environment", fs::read("/proc/self/environ"))?;
        let own = String::from_utf8_lossy(&own).into_owned();
        want(
            own.contains(&(self.all.clone() + ENDS)),
            "no marked variable",
        )
    }
}

impl Drop for Marks {
    fn drop(&mut self) {
        // The folder that holds the others goes with all the tests' folders.
        for file in &self.files {
            let _ = fs::remove_file(file);
        }
    }
}

/// What a task does that looks for its peer.
fn looks(all: &str, own: &str, other: &str) -> Vec<String> {
    let mut command = vec![
        "/probe".to_owned(),
        format!("mark={own}"),
        "wait=3".to_owned(),
    ];
    for _ in 0..ROUNDS {
        command.push(format!("search={}", turned(all)));
        command.extend(sockets(own).iter().chain(&sockets(other)).map(|s| reach(s)));
        command.push("wait=2".to_owned());
    }
    command
}

fn both_sides(machine: &Machine) -> Outcome<String> {
    let groups = groups()?;
    let [one, two] = &groups[..] else {
        return Err(format!("{} tasks", groups.len()));
    };
    let (one, two) = (side(machine, one)?, side(machine, two)?);
    let mut host = Vec::new();
    for kind in NAMESPACES {
        let name = at(
            "a namespace",
            fs::read_link(format!("/proc/self/ns/{kind}")),
        )?;
        host.push(name.display().to_string());
    }
    let mut lines = BTreeMap::new();
    for (name, side) in [("one", &one), ("two", &two)] {
        for (process, own) in &side.processes {
            let pid = field(&process.threads[0], "NSpid");
            lines.insert(
                format!("{name} {pid}"),
                format!("{:?} {own:?}", user(process)),
            );
        }
    }
    let text: String = lines.iter().map(|(k, v)| format!("{k}: {v}\n")).collect();
    let evidence = machine.out.join("namespaces-of-two.txt");
    at(
        "the evidence",
        fs::write(evidence, format!("host: {host:?}\n{text}")),
    )?;
    apart(&one, &two, &host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ALL: &str = "mark00";

    /// What a good task would print, beginning at `start` milliseconds.
    fn output(own: &str, other: &str, start: u64) -> String {
        let mut text = String::new();
        for kind in ["file", "socket", "abstract"] {
            text += &format!("mark: at {start} {kind} ok\n");
        }
        for round in 0..ROUNDS as u64 {
            let from = start + 3000 + round * 2500;
            text += &format!(
                "search: found {own} in the content of /proc/1/cmdline\n\
                 search: found {own}-content in the content of /tmp/{own}-name\n\
                 search: found {own}-input in the content of /in/source/marked.txt\n\
                 search: found {own}-name in the name of /tmp/{own}-name\n\
                 search: found {own}-socket in the name of /tmp/{own}-socket\n\
                 search: unread /proc/1/mem Input/output error (os error 5)\n\
                 search: from {from} to {} files 9 bytes 9 whole\n",
                from + 400
            );
            let at = from + 450;
            for socket in sockets(own) {
                text += &format!("reach: at {at} {socket} ok\n");
            }
            for socket in sockets(other) {
                text += &format!("reach: at {at} {socket} refused: No such file (os error 2)\n");
            }
        }
        text
    }

    #[test]
    fn a_task_that_sees_its_peer_or_not_itself_is_noticed() {
        let (a, b) = (format!("{ALL}-a"), format!("{ALL}-b"));
        let good = output(&a, &b, 1000);
        let theirs = told(&output(&b, &a, 1500)).unwrap();
        let judge =
            |text: &str| told(text).and_then(|own| sees_only_its_own((&a, &own), (&b, &theirs)));
        // The last round ends too close to the end of the other.
        assert_eq!(judge(&good), Ok(ROUNDS - 1));
        let last = "search: from 14000";
        for (old, new) in [
            // Something of the other, in the last round only.
            (
                last.to_owned(),
                format!("search: found {b}-input in the content of /in/x\n{last}"),
            ),
            // A longer name with the same beginning is not its own.
            (
                last.to_owned(),
                format!("search: found {a}b in the name of /x\n{last}"),
            ),
            (format!("{a}-input in"), "x in".to_owned()),
            (format!("{a}-socket in"), format!("{a}-other in")),
            (
                format!("{a} in the content of /proc"),
                format!("{a} in the content of /sys"),
            ),
            (
                format!("@{b}-abstract refused: No such file (os error 2)"),
                format!("@{b}-abstract ok"),
            ),
            (
                format!("@{a}-abstract ok"),
                format!("@{a}-abstract refused: no"),
            ),
            (
                "abstract ok\nsearch".to_owned(),
                "abstract refused: no\nsearch".to_owned(),
            ),
            (
                "bytes 9 whole".to_owned(),
                "bytes 9 cut short: time".to_owned(),
            ),
            ("wait".to_owned(), String::new()),
        ] {
            let other = if old == "wait" {
                // The last round is missing.
                good[..good.find(last).unwrap()].to_owned()
            } else {
                assert!(good.contains(&old), "{old}");
                good.replacen(&old, &new, 1)
            };
            assert!(judge(&other).is_err(), "{old} to {new}");
        }
        // One that had ended before the other began, and one that began later.
        for start in [100_000, 1_000_000] {
            let late = told(&output(&b, &a, start)).unwrap();
            let own = told(&good).unwrap();
            assert!(sees_only_its_own((&a, &own), (&b, &late)).is_err());
            assert!(sees_only_its_own((&b, &late), (&a, &own)).is_err());
        }
    }

    const NETWORK: &str = "Inter-| Receive\n face |bytes\n    lo: 0 0\n";

    fn process(user: u32, pid: u32, inside: u32) -> Process {
        Process {
            threads: vec![format!(
                "Name:\tx\nTgid:\t{pid}\nUid:\t{user}\t{user}\t{user}\t{user}\nNSpid:\t{pid}\t{inside}\n"
            )],
            uid_map: String::new(),
            gid_map: String::new(),
            network: NETWORK.to_owned(),
        }
    }

    fn a_side(n: u32) -> Side {
        let own = |of: u32| NAMESPACES.map(|k| format!("{k}:[{n}{of}]")).to_vec();
        Side {
            group: format!("/sys/fs/cgroup/zcage/{n}").into(),
            mounts: vec![format!(
                "9 9 0:{n} / /run/zcage/tasks/{n}/copies ro - tmpfs x"
            )],
            processes: vec![
                (process(900_001 + 3 * n, n * 100, 1), own(1)),
                (process(SENTRY, n * 100 + 1, 1), own(2)),
                (process(SENTRY, n * 100 + 2, 7), own(2)),
            ],
        }
    }

    /// The sessions of two launches, mixed as in the store.
    #[test]
    fn each_launch_gets_the_records_of_its_own_session_only() {
        let folder = fs::canonicalize(std::env::temp_dir()).unwrap();
        let folder = folder.join(format!("zcage-split-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        let (mut order, _) = Machine::order_unrecorded(&Asked::new(&folder, &["/probe"])).unwrap();
        fs::remove_dir(&folder).unwrap();
        // The form is the fixture's own.
        let fixture = include_str!("../../../fixtures/audit/accept/helper-intent.json");
        let intent: Value = serde_json::from_str(fixture).unwrap();
        let record = |phase: &str, session: &str, decision: Option<u128>| {
            let mut record = intent.clone();
            record["phase"] = phase.into();
            record["producer"]["epoch"] = session.into();
            match decision {
                Some(id) => {
                    record["body"]["authorization_event_ids"]["value"] = json!([uuid(id)]);
                }
                None => record["body"] = json!({}),
            }
            record
        };
        assert_eq!(
            intent["body"]["authorization_event_ids"]["value"][0],
            uuid(0x101)
        );
        let all = [
            record("standalone", "a", None),
            record("standalone", "b", None),
            record("intent", "b", Some(0x202)),
            record("intent", "a", Some(0x101)),
            record("outcome", "b", None),
            record("outcome", "a", None),
        ];
        let of = |n: &[usize]| n.iter().map(|&n| all[n].clone()).collect::<Vec<_>>();
        for (id, own, others) in [
            (0x101, &[0, 3, 5][..], &[1, 2, 4][..]),
            (0x202, &[1, 2, 4], &[0, 3, 5]),
            // A launch that nobody recorded has none.
            (0x303, &[], &[0, 1, 2, 3, 4, 5]),
        ] {
            order.granted[0].event_id = id;
            assert_eq!(split(&all, &order), (of(own), of(others)), "{id:x}");
        }
    }

    #[test]
    fn anything_that_both_have_is_noticed() {
        let host = NAMESPACES.map(|k| format!("{k}:[0]")).to_vec();
        let (one, two) = (a_side(1), a_side(2));
        apart(&one, &two, &host).unwrap();
        let differs = |change: &dyn Fn(&mut Side)| {
            let mut other = two.clone();
            change(&mut other);
            assert!(apart(&one, &other, &host).is_err());
            assert!(apart(&other, &one, &host).is_err());
        };
        for n in 0..NAMESPACES.len() {
            differs(&|side| side.processes[1].1[n] = one.processes[2].1[n].clone());
            differs(&|side| side.processes[2].1[n] = host[n].clone());
        }
        for n in [2, 3, 4, 5] {
            differs(&|side| side.processes[0].1[n] = one.processes[0].1[n].clone());
            differs(&|side| side.processes[0].1[n] = host[n].clone());
        }
        differs(&|side| side.group = one.group.clone());
        differs(&|side| side.mounts = one.mounts.clone());
        differs(&|side| side.mounts.clear());
        differs(&|side| side.processes[0].0 = one.processes[0].0.clone());
        differs(&|side| side.processes[1].0 = process(SENTRY, 201, 5));
        differs(&|side| drop(side.processes.remove(0)));
        differs(&|side| side.processes[2].0.network = NETWORK.replace("lo", "eth0"));
        differs(&|side| side.processes.clear());
    }

    /// The real markers and the real check, on this computer. They are made-up and go
    /// away again.
    #[test]
    fn the_hosts_markers_are_there_and_a_task_that_sees_one_is_noticed() {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let base = base.join(format!("zcage-host-marks-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let all = prefix().unwrap();
        let marks = Marks::make(&base, &all).unwrap();
        // All but the variable, which only the whole program has.
        assert_eq!(marks.check(), Err("no marked variable".to_owned()));
        let good = format!(
            "search: found {all}-input in the content of /in/source/marked.txt\n\
             search: from 1 to 2 files 9 bytes 9 whole\n\
             reach: at 3 {} refused: no\nreach: at 3 {} refused: no\n",
            marks.socket(),
            marks.name()
        );
        only_the_input(&all, &marks, &good).unwrap();
        let more =
            format!("search: found {all}-helper-variable in the content of /proc/1/environ\n");
        for wrong in [
            more + &good,
            good.replace("search: found", "search: lost"),
            good.replace("whole", "cut short: time"),
            good.replace(
                &format!("{} refused: no", marks.name()),
                &format!("{} ok", marks.name()),
            ),
            good.replace(&marks.socket(), "/other"),
            good.lines().take(3).map(|l| format!("{l}\n")).collect(),
        ] {
            assert!(only_the_input(&all, &marks, &wrong).is_err(), "{wrong}");
        }
        fs::remove_file(marks.files[1].clone()).unwrap();
        assert!(marks.check().unwrap_err().starts_with("a marked file"));
        let files = marks.files.clone();
        drop(marks);
        assert!(files.iter().all(|f| !f.exists()));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_task_can_be_asked_to_do_all_of_it() {
        let command = looks(ALL, "mark00-a", "mark00-b");
        assert!(command.len() <= zcage_protocol::message::ARGUMENTS_MAX);
        // Its own arguments hold its own marker only.
        assert!(command.iter().all(|c| !c.contains("mark00-b")));
        assert_eq!(command.iter().filter(|c| c.contains(ALL)).count(), 1);
    }
}

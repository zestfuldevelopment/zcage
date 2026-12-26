//! Launches through the real helper, and what the host shows meanwhile.
//!
//! What the helper says about itself is never the evidence for a host case. This
//! reads the control groups, processes and mounts itself, as the ordinary user.

use rustix::fs::{major, minor};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_authorize::{
    BACKEND, LaunchOrder, Others, Profile, Resource, Store, authorize, authorize_as,
};
use zcage_helper::own_view::WORK;
use zcage_helper::sockets;
use zcage_helper::unit_group::INSTANCE;
use zcage_launcher::helper::{End, Output, Told, WAITS, greet, launch, receive};
use zcage_launcher::order::message;
use zcage_launcher::records::{NotRecorded, Records};
use zcage_policy::{ResourceKey, Right, RightSet, SubjectId};
use zcage_protocol::message::{Ask, Launch, Left, Limits, Reply, write_ask};
use zcage_protocol::ranges::{Block, Lists};
use zcage_protocol::time::RECORD;
use zcage_sandbox_tests::running::{Process, is_zombie};
use zcage_sandbox_tests::trace::{Controls, Task, Trace};

pub type Outcome<T> = Result<T, String>;

pub const INSTALLED: &str = "/opt/zcage";
const HELPER: &str = zcage_helper::units::PROGRAM;
/// The helper with one change, in a folder of the tests' own.
pub const FOR_TESTS: &str = "/opt/zcage-tests/zcage-helper-for-tests";
/// Only root can change this folder. The workflow makes it, with `log` and `ended` for
/// the units in it.
pub const MEETING: &str = "/run/zcage-tests";
/// The slice of all launches. The collector is in it as well.
pub const GROUPS: &str = "/sys/fs/cgroup/zcage.slice";
/// The trace covers files in memory, so the originals are there as well.
const MEMORY: &str = "/dev/shm";
/// The collector's store, which only its own account can open.
pub const STORE: &str = "/var/lib/zcage/store/audit";
/// Every command to systemd about the collector names its units in full.
const COLLECTOR: &str = "zcage-audit.service";
pub const RECOVERY: &str = "zcage-recover.service";
const SOCKETS: [&str; 2] = ["zcage-audit-helper.socket", "zcage-audit-launcher.socket"];
/// The length of a segment's header, before its first record.
const SEGMENT_HEADER: u64 = 92;
const PATIENCE: Duration = Duration::from_secs(90);
/// As in `units/helper-tests.conf`.
const ENDED: &str = "/bin/sh -c 'echo \"$$EXIT_CODE $$EXIT_STATUS\" > /run/zcage-tests/ended/%i'";
static CONNECTS: Mutex<()> = Mutex::new(());
/// Goes up when a case stops the collector and when it starts it again, so it is odd while
/// the collector is away.
static STOPS: AtomicU64 = AtomicU64::new(0);
/// The launches with a record that didn't reach a healthy collector in time.
pub const LATE: &str = "late-records.txt";

pub const LIMITS: Limits = Limits {
    cpu_thousandths: 1000,
    memory_bytes: 256 << 20,
    processes: 32,
    scratch_bytes: 1 << 20,
    wall_ms: 120_000,
    input_bytes: 1 << 20,
    input_entries: 100,
};

/// The three users of a slot, by their place in the three numbers.
pub const WRITER: usize = 0;
pub const FILES: usize = 1;

/// The ranges that `zcage-tasks` has on this machine, for users and for groups, read
/// with the helper's own rule. **They have to start at different numbers:** only then
/// does a user taken for a group show.
pub fn task_ranges() -> Outcome<(Block, Block)> {
    let lists = at("the lists", Lists::read(Path::new("/etc"), 0))?;
    let range = |found: Result<Block, _>, of: &str| {
        found.map_err(|wrong| format!("the range of {of}: {wrong:?}"))
    };
    let users = range(lists.user_range(), "users")?;
    let groups = range(lists.group_range(), "groups")?;
    want(users.slot(0) != groups.slot(0), "both ranges start alike")?;
    Ok((users, groups))
}

/// The three users and the three groups of the slot in which `user` is at `place`.
pub fn slot_of(place: usize, user: u32) -> Outcome<([u32; 3], [u32; 3])> {
    let (users, groups) = task_ranges()?;
    let mut slots = (0..=u16::MAX).map_while(|n| Some((users.slot(n)?, groups.slot(n)?)));
    let found = slots.find(|(of_users, _)| of_users[place] == user);
    found.ok_or_else(|| format!("{user} is no task's user at place {place}"))
}

/// `Err` with `what` and more, unless `true`.
pub fn want(so: bool, what: impl Display) -> Outcome<()> {
    if so { Ok(()) } else { Err(what.to_string()) }
}

/// Puts what was being done in front of an error.
pub fn at<T, E: Display>(what: &str, result: Result<T, E>) -> Outcome<T> {
    result.map_err(|e| format!("{what}: {e}"))
}

pub struct Machine {
    /// Holds the callers' folders.
    pub base: PathBuf,
    pub out: PathBuf,
    /// Changes in how the helper asks for the status (`task::Trial`).
    pub trial: Vec<&'static str>,
    /// Starts the tests' own helper, and not the installed one.
    pub instead: Option<Instead>,
    count: u32,
    /// Leaves what a helper that dies has left, as if the stop command had died too.
    pub unsettled: bool,
    /// The change of the unit that is installed now. Empty: none.
    changed: String,
}

/// A place in the collector's store.
pub struct Mark {
    segment: String,
    length: u64,
}

impl Mark {
    /// Before the first record.
    pub fn beginning() -> Mark {
        Mark {
            segment: String::new(),
            length: SEGMENT_HEADER,
        }
    }
}

/// The records in `rest`. Each has its length twice and its sender in front of it,
/// and a sum behind it.
fn frames(mut rest: &[u8]) -> Outcome<Vec<Value>> {
    let mut records = Vec::new();
    while !rest.is_empty() {
        let length = rest.first_chunk().ok_or("a cut record")?;
        let end = 12 + u32::from_be_bytes(*length) as usize;
        let record = rest.get(12..end).ok_or("a cut record")?;
        records.push(at("a record", serde_json::from_slice(record))?);
        rest = rest.get(end + 32..).ok_or("a cut record")?;
    }
    Ok(records)
}

/// The launcher's records, which this program keeps as the launcher would.
pub fn launchers() -> Result<Records, NotRecorded> {
    Records::new(PathBuf::from(zcage_launcher::records::SOCKET), RECORD)
}

/// See `zcage-helper-for-tests`.
#[derive(Clone)]
pub struct Instead {
    pub word: &'static str,
    /// More variables for it, as `NAME=value`.
    pub variables: Vec<String>,
}

/// What one launch left behind.
pub struct Ran {
    /// What the helper was asked for.
    pub order: Launch,
    pub end: End,
    pub stdout: String,
    pub stderr: String,
    /// What the helper said.
    pub log: String,
    /// The helper's exit status. 0 says that nothing is left.
    pub helper: Option<i32>,
    pub records: Vec<Value>,
}

/// What the host showed while the sandbox existed and nothing in it had started.
#[derive(Clone, Debug, Default)]
pub struct Host {
    pub limits: BTreeMap<String, String>,
    /// `/proc/<pid>/status` of each process.
    pub processes: Vec<String>,
    /// The options of the copies' filesystem.
    pub mount: String,
    pub device: Option<(u32, u32)>,
}

impl Machine {
    pub fn new(out: PathBuf) -> Outcome<Machine> {
        at("the evidence folder", fs::create_dir(&out))?;
        let base = PathBuf::from(MEMORY).join(format!("zcage-tests-{}", std::process::id()));
        at("the callers' folder", fs::create_dir(&base))?;
        let machine = Machine {
            base,
            out,
            trial: Vec::new(),
            instead: None,
            count: 0,
            unsettled: false,
            changed: String::new(),
        };
        machine.root(["install", "-d", "-m", "0755", MEETING])?;
        Ok(machine)
    }

    /// The same machine, for commands as root while a launch runs.
    pub fn another(&self) -> Machine {
        Machine {
            base: self.base.clone(),
            out: self.out.clone(),
            trial: Vec::new(),
            instead: None,
            count: 0,
            unsettled: false,
            changed: String::new(),
        }
    }

    /// Two more for the same machine, for launches at the same time. Their files have
    /// numbers that no other launch has. The unit is the installed one again first, because
    /// neither of the two may change it for the other.
    pub fn two(&mut self) -> Outcome<[Machine; 2]> {
        self.count += 1;
        self.change_unit(String::new())?;
        Ok([1000, 2000].map(|from| Machine {
            count: self.count + from,
            ..self.another()
        }))
    }

    /// Adds a line to a file of the evidence.
    fn add(&self, name: &str, line: &str) -> Outcome<()> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.out.join(name));
        let written = file.and_then(|mut file| file.write_all(line.as_bytes()));
        at("the evidence", written)
    }

    /// A command that will run as root. It is written down first.
    fn as_root(&self, arguments: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Outcome<Command> {
        let mut command = Command::new("sudo");
        command.arg("-n").args(arguments);
        let words: Vec<_> = command.get_args().skip(1).collect();
        let line = words.join(OsStr::new(" "));
        let log = self.out.join("ran-as-root.txt");
        let mut log = at(
            "the log",
            OpenOptions::new().create(true).append(true).open(log),
        )?;
        // In one piece, because two launches may write at the same time.
        let line = line.display().to_string().replace('\n', "\\n") + "\n";
        at("the log", log.write_all(line.as_bytes()))?;
        Ok(command)
    }

    /// Runs one command as root and wants it to succeed.
    pub fn root(&self, arguments: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Outcome<String> {
        let said = self.root_bytes(arguments)?;
        Ok(String::from_utf8_lossy(&said).into_owned())
    }

    /// As `root`, with what it printed as it is.
    pub fn root_bytes(
        &self,
        arguments: impl IntoIterator<Item = impl AsRef<OsStr>>,
    ) -> Outcome<Vec<u8>> {
        let mut command = self.as_root(arguments)?;
        let done = at("sudo", command.stdin(Stdio::null()).output())?;
        let said = String::from_utf8_lossy(&done.stderr);
        want(done.status.success(), format!("{command:?}: {said}"))?;
        Ok(done.stdout)
    }

    /// The store's segments, the oldest first.
    pub fn segments(&self) -> Outcome<Vec<String>> {
        let found = self.root(["find", STORE, "-name", "segment-*"])?;
        let mut found: Vec<String> = found.lines().map(str::to_owned).collect();
        found.sort();
        Ok(found)
    }

    /// Where the store ends now.
    pub fn mark(&self) -> Outcome<Mark> {
        let segment = self.segments()?.pop().ok_or("the store has no segment")?;
        let length = self.root(["stat", "-c", "%s", &segment])?;
        let length = at("the store's length", length.trim().parse())?;
        Ok(Mark { segment, length })
    }

    /// The records that the store has taken since `mark`.
    pub fn since(&self, mark: &Mark) -> Outcome<Vec<Value>> {
        let mut records = Vec::new();
        for segment in self.segments()? {
            if segment < mark.segment {
                continue;
            }
            let same = segment == mark.segment;
            let from = if same { mark.length } else { SEGMENT_HEADER };
            // `tail` counts from 1.
            let from = format!("+{}", from + 1);
            records.extend(frames(&self.root_bytes(["tail", "-c", &from, &segment])?)?);
        }
        Ok(records)
    }

    /// `start` or `stop` of the collector. Starting it starts its sockets and the
    /// recovery. They are named, so that the sockets are gone, or the recovery has ended,
    /// when this returns.
    pub fn collector(&self, word: &str) -> Outcome<()> {
        let away = STOPS.load(Ordering::SeqCst) % 2 == 1;
        if (word == "stop") != away {
            STOPS.fetch_add(1, Ordering::SeqCst);
        }
        let mut words = vec!["systemctl", word, COLLECTOR];
        if word == "stop" {
            words.extend(SOCKETS);
        } else {
            words.push(RECOVERY);
        }
        self.root(words).map(drop)
    }

    /// Runs one command as root and gives its exit status and what it said.
    pub fn root_status(
        &self,
        folder: &Path,
        arguments: impl IntoIterator<Item = impl AsRef<OsStr>>,
    ) -> Outcome<(Option<i32>, String)> {
        let mut command = self.as_root(arguments)?;
        command.stdin(Stdio::null()).current_dir(folder);
        let done = at("sudo", command.output())?;
        let said = String::from_utf8_lossy(&done.stderr).into_owned();
        Ok((done.status.code(), said))
    }

    /// Changes the unit of every later launch. The unit itself comes from the workflow, and
    /// without it this does nothing.
    fn change_unit(&mut self, text: String) -> Outcome<()> {
        if text == self.changed {
            return Ok(());
        }
        let place = format!("/run/systemd/system/{INSTANCE}.service.d/trial.conf");
        if text.is_empty() {
            self.root(["rm", &place])?;
        } else {
            let file = self.out.join("trial.conf");
            at("a unit's change", fs::write(&file, &text))?;
            let words = ["install", "-D", "-m", "0644"].map(OsStr::new);
            self.root(words.into_iter().chain([file.as_ref(), place.as_ref()]))?;
        }
        self.root(["systemctl", "daemon-reload"])?;
        self.changed = text;
        Ok(())
    }

    /// Makes the unit what the next launch wants, and notes what there is before it.
    /// `before` goes in front of the helper's program.
    pub fn next(&mut self, before: &[&str]) -> Outcome<Next> {
        self.count += 1;
        let mut words = before.to_vec();
        let mut variables = &[][..];
        if let Some(instead) = &self.instead {
            words.extend([FOR_TESTS, instead.word]);
            variables = &instead.variables;
        } else {
            words.push(HELPER);
            words.extend(&self.trial);
        }
        let change = change(&words.join(" "), variables, self.unsettled)?;
        self.change_unit(change)?;
        // The helper has said nothing yet.
        let mark = self.mark()?;
        Ok(Next {
            known: unit_logs("")?,
            stops: STOPS.load(Ordering::SeqCst),
            count: self.count,
            store: self.another(),
            mark,
        })
    }

    /// Connects to the helper's socket, and systemd starts a helper for it. `before` goes
    /// in front of its program.
    pub fn helper(&mut self, before: &[&str]) -> Outcome<Helper> {
        let mut next = self.next(before)?;
        // Two launches of this process have names that end the same. So one connects and
        // finds its helper before the other connects.
        let _one = CONNECTS.lock().map_err(|_| "another launch failed")?;
        next.known = unit_logs("")?;
        let stream = connect()?;
        let unit = next.unit(std::process::id())?;
        Ok(Helper { stream, unit })
    }

    /// An order for `folder` from a policy that allows reading it, or for what
    /// `several` says, changed by `change` afterwards. The core decided everything that
    /// `change` leaves. With it come the folder of each input and the resources that
    /// must not lie in it.
    ///
    /// As the launcher does it, the decision is with the collector before the helper is
    /// asked for anything.
    pub fn order(asked: &Asked) -> Outcome<(Launch, Vec<(File, Others)>)> {
        // As the launcher does: nothing is decided for a launch that there is no
        // room to record.
        let room = launchers().and_then(|ours| ours.room());
        room.map_err(|why| format!("no room: {why:?}"))?;
        // As the launcher does: the decision is with the collector before the
        // helper is asked for anything.
        Machine::order_after(asked, |order| {
            let mut ours = launchers()?;
            let ids = ours.ordered(order)?;
            ours.close()?;
            Ok(ids)
        })
    }

    /// As `order`, for a test without a collector: the decisions' IDs are made up.
    #[cfg(test)]
    pub fn order_unrecorded(asked: &Asked) -> Outcome<(Launch, Vec<(File, Others)>)> {
        Machine::order_after(asked, |order| {
            Ok((1..).take(order.decisions().len()).collect())
        })
    }

    /// As `order`, with another way to record it, which gives the decisions' IDs.
    pub fn order_after(
        asked: &Asked,
        record: impl FnOnce(&LaunchOrder) -> Result<Vec<u128>, NotRecorded>,
    ) -> Outcome<(Launch, Vec<(File, Others)>)> {
        let order = match asked.several {
            Some((store, wanted)) => authorize_as(store, &wanted).0,
            None => authorize(&store(asked.folder, true, asked.limits)?, &["source"]),
        };
        let order = order.map_err(|refusal| format!("not authorized: {:?}", refusal.why()))?;
        let command = asked.command.iter().map(|a| (*a).to_owned()).collect();
        let command = zcage_protocol::message::Command::new(command).ok_or("the command")?;
        let ids = record(&order).map_err(|why| format!("not recorded: {why:?}"))?;
        let mut asks =
            message(&order, &ids, command).map_err(|why| format!("not asked: {why:?}"))?;
        (asked.change)(&mut asks);
        (asked.meanwhile)()?;
        // The handles that were checked, and never the paths again.
        let folders = order.inputs().iter().map(|input| {
            let folder = at("the folder", input.directory().try_clone_to_owned())?;
            Ok((folder.into(), input.others().clone()))
        });
        Ok((asks, folders.collect::<Outcome<_>>()?))
    }

    /// One whole launch. `look` is called while the sandbox exists and nothing in
    /// it has started.
    pub fn launch(&mut self, asked: &Asked, look: impl FnOnce()) -> Outcome<Ran> {
        self.launch_and_watch(asked, look, || ())
    }

    /// As `launch`. `running` is called when the task has written something, so
    /// its code runs by then.
    pub fn launch_and_watch(
        &mut self,
        asked: &Asked,
        look: impl FnOnce(),
        running: impl FnOnce() + Send,
    ) -> Outcome<Ran> {
        // First, because the helper waits only a short time for a greeting.
        let (order, folders) = Machine::order(asked)?;
        let folders: Vec<_> = folders.iter().map(|(f, o)| (f.as_fd(), o)).collect();
        let helper = self.helper(asked.before)?;
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let output = Output {
            stdout: Watched {
                bytes: &mut stdout,
                first: Some(running),
            },
            stderr: &mut stderr,
        };
        let stream = at("the socket", helper.stream.try_clone())?;
        let sent = order.clone();
        let Told {
            end,
            left,
            output_whole,
        } = launch(stream, WAITS, order, &folders, output, || {
            look();
            Ok(())
        });
        let (log, status, records) = helper.finish()?;
        want(output_whole, "the output was not read to its end")?;
        // `All::after` looks for itself.
        let expected = left == asked.left;
        want(
            expected,
            format!("{end:?}, and it was told {left:?} is left"),
        )?;
        let ran = Ran {
            order: sent,
            end,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            log,
            helper: status,
            records,
        };
        let output = format!("{:?}\n{}--\n{}", ran.end, ran.stdout, ran.stderr);
        let name = self.out.join(format!("workload-{}.txt", self.count));
        at("the evidence", fs::write(name, output))?;
        Ok(ran)
    }

    /// Starts tracing. Root opens a file of its own before anything else.
    pub fn trace(&self, name: &str) -> Outcome<Tracing> {
        // Long names, so that a shorter limit than expected would cut them off.
        let long = |part: &str| format!("control-{name}-{part}-{}", "x".repeat(60));
        let controls = Controls {
            before: long("before"),
            after: long("after"),
        };
        for control in [&controls.before, &controls.after] {
            at("a control file", fs::write(self.base.join(control), "x"))?;
        }
        let script = self.out.join("trace.bt");
        at("the trace", fs::write(&script, include_str!("trace.bt")))?;
        let output = self.out.join(format!("raw-trace-{name}.txt"));
        let errors = self.out.join(format!("trace-{name}-errors.txt"));
        let pid_file = format!("{MEETING}/tracer-{name}");
        // `sh` writes its own process ID, which the tracer then keeps.
        let start = "echo $$ > \"$0\"; exec bpftrace -B line \"$1\"";
        let mut command = self.as_root([
            "env".as_ref(),
            "BPFTRACE_MAX_STRLEN=100".as_ref(),
            "BPFTRACE_PERF_RB_PAGES=1024".as_ref(),
            "sh".as_ref(),
            "-c".as_ref(),
            start.as_ref(),
            pid_file.as_ref(),
            script.as_os_str(),
        ])?;
        command.stdin(Stdio::null());
        command.stdout(at("the trace", File::create(&output))?);
        command.stderr(at("the trace", File::create(&errors))?);
        let mut child = at("the tracer", command.spawn())?;
        let deadline = Instant::now() + Duration::from_secs(60);
        while !fs::read_to_string(&output).is_ok_and(|t| t.contains("BEGIN at=")) {
            let ended = at("the tracer", child.try_wait())?;
            if ended.is_some() || Instant::now() > deadline {
                let said = fs::read_to_string(&errors).unwrap_or_default();
                return Err(format!("the tracer did not start: {said}"));
            }
            sleep(Duration::from_millis(50));
        }
        // `BEGIN` runs before the probes are attached, and nothing says when they
        // are. So root opens its file until the tracer shows it. Only then does
        // anything happen that has to be seen.
        let before = self.base.join(&controls.before);
        let shown = || fs::read_to_string(&output).is_ok_and(|t| t.contains(&controls.before));
        while !shown() {
            want(Instant::now() < deadline, "the tracer shows no open")?;
            self.root([OsStr::new("cat"), before.as_os_str()])?;
            sleep(Duration::from_millis(500));
        }
        Ok(Tracing {
            child,
            controls,
            output,
            errors,
            pid_file,
        })
    }

    /// Ends the tracer. With `kill` it gets no chance to end by itself.
    pub fn end_trace(&self, mut tracing: Tracing, kill: bool) -> Outcome<(Trace, Controls)> {
        let after = self.base.join(&tracing.controls.after);
        self.root([OsStr::new("cat"), after.as_os_str()])?;
        sleep(Duration::from_secs(1));
        let pid = at("the tracer", fs::read_to_string(&tracing.pid_file))?;
        let signal = if kill { "-KILL" } else { "-INT" };
        self.root(["kill", signal, pid.trim()])?;
        let status = finish(&mut tracing.child)?;
        let read = |path: &Path| -> Outcome<String> {
            Ok(String::from_utf8_lossy(&at("the trace", fs::read(path))?).into_owned())
        };
        let trace = Trace {
            output: read(&tracing.output)?,
            errors: read(&tracing.errors)?,
            ended_well: status == Some(0),
        };
        Ok((trace, tracing.controls))
    }

    /// Everything of zcage that is still on the machine.
    pub fn left(&self) -> Outcome<Vec<String>> {
        let mut left = Vec::new();
        left.extend(units().iter().map(|u| format!("a unit: {}", u.display())));
        let mounts = at("the mounts", fs::read_to_string("/proc/self/mountinfo"))?;
        for line in mounts.lines().filter(|l| l.contains("/run/zcage/")) {
            left.push(format!("a mount: {line}"));
        }
        // The sockets belong to units that stay.
        let files = self.root([
            "find",
            "/run/zcage",
            "-mindepth",
            "2",
            "-not",
            "-path",
            "/run/zcage/audit/*",
            "-not",
            "-path",
            "/run/zcage/helper/*.sock",
        ])?;
        left.extend(files.lines().map(|f| format!("a file: {f}")));
        for entry in at("the processes", fs::read_dir("/proc"))?.flatten() {
            let name = fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
            let ours = ["runsc", "gvisor", "zcage-copy", "zcage-helper"];
            if ours.iter().any(|o| name.starts_with(o)) {
                left.push(format!("a process: {}", name.trim_end()));
            }
        }
        Ok(left)
    }
}

/// What to launch.
pub struct Asked<'a> {
    pub folder: &'a Path,
    pub command: &'a [&'a str],
    pub limits: Limits,
    /// Goes in front of the helper's own command.
    pub before: &'a [&'a str],
    /// What the launcher is to be told is left. `None`: nobody tells it.
    pub left: Option<Left>,
    /// Asks this store for this, and not for `folder`.
    pub several: Option<(&'a Store, zcage_authorize::Asked<'a>)>,
    pub change: fn(&mut Launch),
    /// Done after the folder was authorized and before anything in it is read.
    pub meanwhile: &'a dyn Fn() -> Outcome<()>,
}

impl<'a> Asked<'a> {
    pub fn new(folder: &'a Path, command: &'a [&'a str]) -> Asked<'a> {
        Asked {
            folder,
            command,
            limits: LIMITS,
            before: &[],
            left: Some(Left::NOTHING),
            several: None,
            change: |_| (),
            meanwhile: &|| Ok(()),
        }
    }
}

/// A store with the one resource `source`. Without `allowed` its policy has a rule
/// for another resource only.
pub fn store(folder: &Path, allowed: bool, limits: Limits) -> Outcome<Store> {
    let facts = at("the folder", fs::metadata(folder))?;
    let mut resources = vec![Resource {
        name: "source".to_owned(),
        key: ResourceKey::new(7),
        path: folder.to_owned(),
        device: facts.dev(),
        inode: facts.ino(),
        created: made(&facts)?,
    }];
    let named = if allowed { "source" } else { "other" };
    if !allowed {
        let parent = folder.parent().ok_or("the folder")?;
        let facts = at("the folder", fs::metadata(parent))?;
        resources.push(Resource {
            name: "other".to_owned(),
            key: ResourceKey::new(8),
            path: parent.to_owned(),
            device: facts.dev(),
            inode: facts.ino(),
            created: made(&facts)?,
        });
    }
    let policy = format!(
        r#"{{"format":"zcage.policy/v1alpha1","rules":[{{"id":"read-it","subject":"explorer","resource":{{"kind":"file_tree","name":"{named}"}},"allow":["read"]}}]}}"#
    );
    let profile = Profile {
        name: "explorer".to_owned(),
        subject: SubjectId::new(5),
        lifetime: Duration::from_secs(300),
        rights: RightSet::none().with(Right::Read),
        required: vec!["source".to_owned()],
        backend: BACKEND.to_owned(),
        limits,
    };
    Ok(Store::fixture(policy.into_bytes(), profile, resources))
}

/// When a folder was made, in seconds, or 0 if its filesystem does not say.
pub fn made(facts: &fs::Metadata) -> Outcome<u64> {
    let Ok(made) = facts.created() else {
        return Ok(0);
    };
    let since = at("a time", made.duration_since(std::time::UNIX_EPOCH))?;
    Ok(since.as_secs())
}

/// A helper that has one connection.
pub struct Helper {
    pub stream: UnixStream,
    unit: Unit,
}

/// What there was before a launch.
pub struct Next {
    known: BTreeSet<String>,
    stops: u64,
    count: u32,
    store: Machine,
    /// Where the store ended.
    mark: Mark,
}

impl Next {
    /// The unit of the helper that systemd starts for the connection of `process`.
    pub fn unit(self, process: u32) -> Outcome<Unit> {
        let ours = unit_of(process, rustix::process::getuid().as_raw());
        let deadline = Instant::now() + Duration::from_secs(20);
        // systemd makes its log before it runs it.
        let name = loop {
            if let Some(name) = unit_logs(&ours)?.difference(&self.known).next() {
                break name.clone();
            }
            want(Instant::now() < deadline, "no helper was started")?;
            sleep(Duration::from_millis(5));
        };
        Ok(Unit { name, before: self })
    }
}

/// The unit of one helper.
pub struct Unit {
    /// What systemd put into its name.
    name: String,
    before: Next,
}

/// The connection of this process to the helper's socket.
pub fn connect() -> Outcome<UnixStream> {
    let own = rustix::process::getuid().as_raw();
    at("the helper's socket", UnixStream::connect(sockets::of(own)))
}

impl Helper {
    pub fn say(&self, ask: &Ask) -> Outcome<()> {
        at("the socket", write_ask(&mut &self.stream, ask))
    }

    pub fn greet(&self) -> Outcome<()> {
        greet(&self.stream, Instant::now() + PATIENCE).map_err(|end| format!("{end:?}"))
    }

    pub fn hear(&self) -> Outcome<(Reply, Vec<OwnedFd>)> {
        at(
            "the reply",
            receive(&self.stream, Instant::now() + PATIENCE),
        )
    }

    /// Asks for `order` and returns where its input goes.
    pub fn ask(&self, order: Launch) -> Outcome<File> {
        self.greet()?;
        self.say(&Ask::Launch(Box::new(order)))?;
        let (reply, mut handles) = self.hear()?;
        want(reply == Reply::SendInput, format!("{reply:?}"))?;
        want(handles.len() == 1, "not one handle")?;
        Ok(File::from(handles.remove(0)))
    }

    /// Waits until systemd has ended the helper's unit: what the helper said, its status
    /// and its records.
    pub fn finish(self) -> Outcome<(String, Option<i32>, Vec<Value>)> {
        let since = Instant::now();
        drop(self.stream);
        self.unit.finish(since)
    }
}

impl Unit {
    /// As [`Helper::finish`]. Whatever was to end first has ended at `since`.
    pub fn finish(self, since: Instant) -> Outcome<(String, Option<i32>, Vec<Value>)> {
        let ended = unit_ended(&self.name);
        let took = since.elapsed();
        let Next {
            stops,
            count,
            store,
            mark,
            ..
        } = self.before;
        // Kept in any case, and most of all if it did not end.
        let kept = store.out.join(format!("helper-{count}.txt"));
        at("the evidence", fs::copy(log_of(&self.name), kept))?;
        let (log, how) = ended?;
        let line = format!("{count} {how} gone after {} ms\n", took.as_millis());
        store.add("unit-ends.txt", &line)?;
        // Only a collector that was there all the time can be too slow.
        let healthy = stops % 2 == 0 && stops == STOPS.load(Ordering::SeqCst);
        if healthy && log.contains("records wait") {
            store.add(LATE, &format!("helper-{count}.txt\n"))?;
        }
        let status = how.strip_prefix("exited ");
        let status = status.and_then(|status| status.parse().ok());
        // The helper's own, which root's socket makes a supervisor's.
        let mut records = store.since(&mark)?;
        records.retain(|r| r["producer"]["role"] == "supervisor");
        Ok((log, status, records))
    }
}

fn log_of(name: &str) -> PathBuf {
    Path::new(MEETING).join("log").join(name)
}

/// How systemd ends the name of a unit for this process and user.
fn unit_of(process: u32, user: u32) -> String {
    format!("-{process}-{user}")
}

/// The helpers so far whose name ends with `whose`, as systemd names them: a number, and
/// then the process and the user that connected.
pub fn unit_logs(whose: &str) -> Outcome<BTreeSet<String>> {
    let names = at("the helpers' logs", fs::read_dir(log_of("")))?.flatten();
    let names = names.filter_map(|entry| entry.file_name().into_string().ok());
    Ok(names.filter(|name| name.ends_with(whose)).collect())
}

/// Waits until systemd has ended the helper `name` and removed its groups: what it said,
/// and how it ended.
pub fn unit_ended(name: &str) -> Outcome<(String, String)> {
    let group = Path::new(GROUPS).join(format!("{INSTANCE}{name}.service"));
    let ended = Path::new(MEETING).join("ended").join(name);
    let deadline = Instant::now() + PATIENCE;
    loop {
        let how = fs::read_to_string(&ended).unwrap_or_default();
        if how.ends_with('\n') && !group.exists() {
            let log = at("the helper's log", fs::read_to_string(log_of(name)))?;
            return Ok((log, how.trim_end().to_owned()));
        }
        want(Instant::now() < deadline, "the helper's unit did not end")?;
        sleep(Duration::from_millis(5));
    }
}

/// The change of the unit that starts `words` with these variables more, and settles nothing
/// if `unsettled`. Empty for the unit as it is installed.
fn change(words: &str, variables: &[String], unsettled: bool) -> Outcome<String> {
    // Anything else could mean something to systemd.
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-=".contains(c);
    want(
        variables.iter().all(|v| v.chars().all(plain)),
        "a variable that is not plain",
    )?;
    let mut text = String::new();
    if words != HELPER {
        text += &format!("ExecStart=\nExecStart={words}\n");
    }
    text.extend(variables.iter().map(|v| format!("Environment={v}\n")));
    if unsettled {
        // The test's own line for how the helper ended stays.
        text += &format!("ExecStopPost=\nExecStopPost={ENDED}\n");
    }
    Ok(match text.is_empty() {
        true => text,
        false => format!("[Service]\n{text}"),
    })
}

/// Where the collector listens for launchers.
pub fn launchers_socket() -> &'static str {
    zcage_launcher::records::SOCKET
}

/// The groups of all launches that systemd has not removed.
pub fn units() -> Vec<PathBuf> {
    let all = fs::read_dir(GROUPS).into_iter().flatten().flatten();
    let is_one = |path: &PathBuf| {
        let name = path.file_name().and_then(OsStr::to_str);
        name.is_some_and(is_launch)
    };
    all.map(|entry| entry.path()).filter(is_one).collect()
}

/// Whether a group is a launch's. A member's socket has one too, and it stays.
fn is_launch(group: &str) -> bool {
    group.starts_with(INSTANCE) && group.ends_with(".service")
}

pub struct Tracing {
    child: Child,
    controls: Controls,
    output: PathBuf,
    errors: PathBuf,
    pid_file: String,
}

/// The exit status, or an error if it takes too long. `None` for a signal.
fn finish(child: &mut Child) -> Outcome<Option<i32>> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Some(status) = at("waiting", child.try_wait())? {
            return Ok(status.code());
        }
        want(Instant::now() < deadline, "a program did not end")?;
        sleep(Duration::from_millis(20));
    }
}

/// The control group `part` of the one launch that runs.
pub fn group(part: &str) -> Outcome<PathBuf> {
    let units = units();
    let [only] = &units[..] else {
        return Err(format!("{} launches", units.len()));
    };
    Ok(only.join(part))
}

/// What the host shows about the group `part`, and the helper's own mounts about the
/// copies. Nobody else sees those, so `root` reads them.
pub fn host(root: &Machine, part: &str) -> Outcome<Host> {
    let group = group(part)?;
    let mut host = Host::default();
    for file in ["cpu.max", "memory.max", "memory.swap.max", "pids.max"] {
        let value = at(file, fs::read_to_string(group.join(file)))?;
        host.limits
            .insert(file.to_owned(), value.trim_end().to_owned());
    }
    let processes = at(
        "the processes",
        fs::read_to_string(group.join("cgroup.procs")),
    )?;
    for process in processes.lines() {
        let status = fs::read_to_string(format!("/proc/{process}/status"));
        host.processes.push(at("a process", status)?);
    }
    let ours = copies_of(root, &self::group("")?)?;
    let [mount] = &ours[..] else {
        return Err(format!("{} mounts", ours.len()));
    };
    host.mount.clone_from(mount);
    let device = mount.split(' ').nth(2).and_then(|d| d.split_once(':'));
    let (high, low) = device.ok_or("the device")?;
    host.device = Some((at("a device", high.parse())?, at("a device", low.parse())?));
    Ok(host)
}

/// The mounts of the copies that the helper in the group `unit` has, one line for each.
/// Only the helper and its children have them, so `root` reads them.
pub fn copies_of(root: &Machine, unit: &Path) -> Outcome<Vec<String>> {
    let list = unit.join("helper/cgroup.procs");
    let helper = at("the helper", fs::read_to_string(list))?;
    let helper = helper.lines().next().ok_or("no helper")?;
    let mounts = root.root(["cat", &format!("/proc/{helper}/mountinfo")])?;
    let copies = format!(" {WORK}/task/copies ");
    let ours = |line: &&str| line.contains(&copies) && line.contains(" - tmpfs ");
    Ok(mounts.lines().filter(ours).map(str::to_owned).collect())
}

/// Keeps what is written, and calls `first` after the first bytes.
struct Watched<'a, F> {
    bytes: &'a mut Vec<u8>,
    first: Option<F>,
}

impl<F: FnOnce()> Write for Watched<'_, F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        if !bytes.is_empty()
            && let Some(first) = self.first.take()
        {
            first();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Every process in the group of the only sandbox.
pub fn processes() -> Outcome<Vec<Process>> {
    processes_in(&group("sandbox")?)
}

/// Every process in `group`, with every thread of it. The list has to be the same
/// before and after, or it is read again.
pub fn processes_in(group: &Path) -> Outcome<Vec<Process>> {
    let list = group.join("cgroup.procs");
    let mut why = String::new();
    for _ in 0..50 {
        let before = at("the processes", fs::read_to_string(&list))?;
        let all: io::Result<Vec<Process>> = before.lines().map(process).collect();
        let after = at("the processes", fs::read_to_string(&list))?;
        match all {
            Ok(all) if all.iter().any(|p| p.threads.iter().any(|t| is_zombie(t))) => {
                "one is a zombie".clone_into(&mut why);
            }
            Ok(all) if before == after => return Ok(all),
            Ok(_) => "the list changed".clone_into(&mut why),
            Err(e) => why = e.to_string(),
        }
        sleep(Duration::from_millis(10));
    }
    Err(format!("the processes do not hold still: {why}"))
}

fn process(id: &str) -> io::Result<Process> {
    let folder = Path::new("/proc").join(id);
    let mut threads = Vec::new();
    for thread in fs::read_dir(folder.join("task"))? {
        threads.push(fs::read_to_string(thread?.path().join("status"))?);
    }
    Ok(Process {
        threads,
        uid_map: fs::read_to_string(folder.join("uid_map"))?,
        gid_map: fs::read_to_string(folder.join("gid_map"))?,
        network: fs::read_to_string(folder.join("net/dev"))?,
    })
}

/// One field of a process's status, with single spaces.
pub fn field(status: &str, name: &str) -> String {
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'));
    let words: Vec<&str> = line.unwrap_or("missing").split_whitespace().collect();
    words.join(" ")
}

/// Everything below `folder` with it, as a line for each: name, mode, owner, size,
/// times and content. Nothing here follows a link.
pub fn snapshot(folder: &Path) -> Outcome<Vec<String>> {
    let facts = at("a file", fs::symlink_metadata(folder))?;
    let content = if facts.is_file() {
        fs::read(folder).unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut lines = vec![format!(
        "{} {:o} {}:{} {} {}.{} {}.{} {}",
        folder.display(),
        facts.permissions().mode(),
        facts.uid(),
        facts.gid(),
        facts.len(),
        facts.mtime(),
        facts.mtime_nsec(),
        facts.ctime(),
        facts.ctime_nsec(),
        content.escape_ascii()
    )];
    if facts.is_dir() {
        let mut entries: Vec<_> = at("a folder", fs::read_dir(folder))?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for entry in entries {
            lines.extend(snapshot(&entry)?);
        }
    }
    Ok(lines)
}

/// The task's own files, for the trace: `folder` and everything below it.
pub fn task(folder: &Path, copies: Option<(u32, u32)>) -> Outcome<Task> {
    let mut task = Task {
        copies,
        ..Task::default()
    };
    let mut open = vec![folder.to_owned()];
    while let Some(path) = open.pop() {
        let facts = at("a file", fs::symlink_metadata(&path))?;
        let device = (major(facts.dev()), minor(facts.dev()));
        task.originals.push((device, facts.ino()));
        if facts.is_dir() {
            let entries = at("a folder", fs::read_dir(&path))?;
            open.extend(entries.flatten().map(|e| e.path()));
        } else {
            // Every file of a traced launch has a name of its own.
            let name = path.file_name().unwrap_or_default();
            task.names.push(name.to_string_lossy().into_owned());
        }
    }
    Ok(task)
}

/// What says to a program that this is a GitHub-hosted machine, for `env -i`.
pub fn hosted() -> [String; 2] {
    ["RUNNER_ENVIRONMENT", "GITHUB_ACTIONS"].map(|name| {
        let value = std::env::var(name).unwrap_or_default();
        format!("{name}={value}")
    })
}

pub fn fresh_id() -> Outcome<u128> {
    let mut bytes = [0u8; 16];
    let read = |mut f: File| io::Read::read_exact(&mut f, &mut bytes);
    at("an ID", File::open("/dev/urandom").and_then(read))?;
    Ok(u128::from_ne_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcage_audit_store::Store;

    #[test]
    fn a_members_socket_is_no_launch() {
        assert!(is_launch("zcage-helper@1001-7-1001.service"));
        for other in ["zcage-helper@1001.socket", "zcage-audit.service", "sandbox"] {
            assert!(!is_launch(other), "{other}");
        }
    }

    #[test]
    fn frames_reads_what_the_store_writes() {
        let dir = std::env::temp_dir().join(format!("zc-frames-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Store::init(&dir).unwrap();
        let (mut store, _) = Store::open(&dir).unwrap();
        let fixture = include_str!("../../../fixtures/audit/accept/helper-intent.json");
        let mut record: Value = serde_json::from_str(fixture).unwrap();
        record["ingestion"]["log_position"] = store.next_position().into();
        store.append(0, &record).unwrap();

        let segment = fs::read(dir.join("segment-0000000000000001")).unwrap();
        let rest = &segment[SEGMENT_HEADER as usize..];
        assert_eq!(frames(rest).unwrap(), [record]);
        assert!(frames(&rest[..rest.len() - 1]).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_change_of_the_unit_has_only_what_differs() {
        assert_eq!(change(HELPER, &[], false).unwrap(), "");
        let variables = ["ZCAGE_TEST_X=a-1".to_owned()];
        assert_eq!(
            change("/x y", &variables, false).unwrap(),
            "[Service]\nExecStart=\nExecStart=/x y\nEnvironment=ZCAGE_TEST_X=a-1\n"
        );
        assert!(change(HELPER, &["X=a b".to_owned()], false).is_err());
        // Without the stop command, all of the tests' own file but its last line is there.
        let text = change(HELPER, &[], true).unwrap();
        let ours = include_str!("../units/helper-tests.conf");
        let (kept, last) = ours.trim_end().rsplit_once('\n').unwrap();
        assert_eq!(last, format!("ExecStopPost={HELPER} settle"));
        assert!(kept.ends_with(text.strip_prefix("[Service]\n").unwrap().trim_end()));
    }
}

//! The cases of `sandbox-cases.txt`. Each says what it saw, or fails.

use crate::machine::{
    Asked, FILES, Helper, Host, INSTALLED, Instead, LIMITS, Machine, Mark, Outcome,
    Ran as Launched, STORE, WRITER, at, field, group, host, launchers, processes, slot_of,
    snapshot, store, task, want,
};
use crate::settling::outcome_of;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_audit_store::check;
use zcage_authorize::{LaunchOrder, authorize};
use zcage_helper::audit::{LAUNCHES, SOCKET};
use zcage_helper::evaluated::SYSTEMS;
use zcage_helper::order::CAPS;
use zcage_helper::preflight::Facts;
use zcage_helper::spec::WORKLOAD;
use zcage_launcher::helper::End;
use zcage_launcher::inputs::{Source, Unsent, Why, send};
use zcage_protocol::message::{Ask, Ending, Launch, Left, Reason, Reply, VERSION, write_greeting};
use zcage_protocol::stream::{Caps, Name, Sender, Target};
use zcage_sandbox_tests::list::{Ran, faults, parse};
use zcage_sandbox_tests::running::{FileServer, facts, has_environment, judge as judge_running};
use zcage_sandbox_tests::trace::{Seen, judge};

/// What the helper has locked in memory, and how long it takes from now until the
/// sandbox has no process.
pub(crate) fn watched_until_gone() -> Outcome<(String, Duration)> {
    let since = Instant::now();
    let list = group("helper")?.join("cgroup.procs");
    let list = at("the processes", fs::read_to_string(list))?;
    let helper = list.lines().next().ok_or("no helper")?;
    let status = at(
        "the helper",
        fs::read_to_string(format!("/proc/{helper}/status")),
    )?;
    let locked = field(&status, "VmLck");
    let events = group("sandbox")?.join("cgroup.events");
    // One that is gone has no process either.
    while fs::read_to_string(&events).is_ok_and(|e| !e.contains("populated 0")) {
        want(
            since.elapsed() < Duration::from_secs(40),
            "the sandbox stays",
        )?;
        sleep(Duration::from_millis(10));
    }
    Ok((locked, since.elapsed()))
}

const LIST: &str = include_str!("../../zcage-helper/sandbox-cases.txt");

/// `runsc wait` can miss the status of a task that ends at once, so each one that
/// must report its status lasts a while. Nothing promises how soon `runsc wait`
/// asks, so this is far more than the 0.1 seconds that it took.
const LAST: &str = "wait=10";

pub struct All {
    pub machine: Machine,
    ran: Vec<Ran>,
    /// Every launch's records, for the audit check.
    pub records: Vec<Vec<Value>>,
    /// What was still there after some launch.
    pub left: Vec<String>,
}

/// Whether every listed case ran and passed, and no other one ran.
pub fn run_all() -> Outcome<bool> {
    let image = Path::new(zcage_helper::guard::IMAGE_DATA);
    let variable = |name: &str| std::env::var_os(name);
    if zcage_helper::guard::only_on_a_disposable_machine(variable, image).is_err() {
        return Err("this is no GitHub-hosted machine".to_owned());
    }
    let arguments: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let new = |out: &PathBuf| {
        Ok::<_, String>(All {
            machine: Machine::new(out.clone())?,
            ran: Vec::new(),
            records: Vec::new(),
            left: Vec::new(),
        })
    };
    let words: Vec<String> = arguments
        .iter()
        .filter_map(|a| a.to_str().map(str::to_owned))
        .collect();
    if let [
        word @ ("as-launcher" | "as-holder" | "as-sender" | "as-caller"),
        ..,
    ] = &words.iter().map(String::as_str).collect::<Vec<_>>()[..]
    {
        return crate::gone::stand_in(word, &words[1..]).map(|()| true);
    }
    let (plain, checker, out) = match &arguments[..] {
        [short, count, out] if short == "short-tasks" => {
            let count = count.to_str().and_then(|c| c.parse().ok());
            let count = count.filter(|c| (1..=2000).contains(c));
            return new(out)?.short_tasks(count.ok_or("not a count from 1 to 2000")?);
        }
        [plain, checker, out] => (plain, checker, out),
        _ => return Err("it takes three arguments".to_owned()),
    };
    crate::peers::with_a_marked_variable()?;
    let system = crate::system::lines(&Facts::of_system("explorer"), SYSTEMS);
    eprint!("{system}");
    let listed = parse(LIST)?;
    let mut all = new(out)?;
    all.statuses()?;
    all.workload()?;
    all.tools()?;
    all.inputs()?;
    all.several()?;
    all.stores()?;
    all.network()?;
    all.peers()?;
    all.markers()?;
    all.host_side()?;
    all.denied()?;
    all.changed_files()?;
    all.conversations()?;
    all.failures()?;
    all.traces()?;
    all.guards(plain)?;
    all.users()?;
    all.settling()?;
    all.gone()?;
    all.own()?;
    all.units();
    all.records_valid(checker);
    all.left.sort();
    all.left.dedup();
    let left = if all.left.is_empty() {
        Ok("nothing was left after any launch".to_owned())
    } else {
        Err(all.left.join("; "))
    };
    all.case("teardown.nothing-left", left);

    let mut table = system;
    for case in &all.ran {
        let wanted = listed.get(case.name).unwrap_or(&"not listed");
        let (verdict, seen) = match &case.observed {
            Ok(seen) => ("pass", seen),
            Err(seen) => ("FAIL", seen),
        };
        let seen = seen.escape_debug();
        table += &format!(
            "{verdict} {}\n  expected: {wanted}\n  observed: {seen}\n",
            case.name
        );
    }
    let faults = faults(&listed, &all.ran);
    for fault in &faults {
        table += &format!("FAULT {fault}\n");
    }
    table += &format!(
        "{} listed, {} ran, {} faults\n",
        listed.len(),
        all.ran.len(),
        faults.len()
    );
    print!("{table}");
    at("the evidence", fs::write(out.join("cases.txt"), table))?;
    Ok(faults.is_empty())
}

impl All {
    pub fn case(&mut self, name: &'static str, observed: Outcome<String>) {
        eprintln!("{name}: {observed:?}");
        self.ran.push(Ran { name, observed });
    }

    /// A new folder of the caller's with one file.
    pub fn folder(&self, name: &str) -> Outcome<PathBuf> {
        let folder = self.machine.base.join(name);
        at("a folder", fs::create_dir(&folder))?;
        at(
            "a file",
            fs::write(folder.join(format!("only-{name}.txt")), name),
        )?;
        Ok(folder)
    }

    /// Launches, keeps the records, and looks at what is left.
    pub fn launch(&mut self, asked: &Asked, look: impl FnOnce()) -> Outcome<Launched> {
        let ran = self.machine.launch(asked, look)?;
        self.after(&ran.records, ran.helper)?;
        Ok(ran)
    }

    pub fn after(&mut self, records: &[Value], helper: Option<i32>) -> Outcome<()> {
        self.records.push(records.to_vec());
        if helper != Some(0) {
            self.left.push(format!("the helper ended with {helper:?}"));
        }
        let left = self.machine.left()?;
        self.left.extend(left);
        Ok(())
    }

    fn workload(&mut self) -> Outcome<()> {
        let folder = self.folder("work")?;
        at("a folder", fs::create_dir(folder.join("sub")))?;
        at("a file", fs::write(folder.join("sub/tool"), "#!tool\n"))?;
        let tool = Permissions::from_mode(0o700);
        at("a mode", fs::set_permissions(folder.join("sub/tool"), tool))?;
        at("a link", symlink("sub/tool", folder.join("link")))?;
        let before = snapshot(&folder)?;
        let command = [
            "/probe",
            LAST,
            "read=/in",
            "change=/in",
            "make=/in",
            "make=/in/source",
            "make=/",
            "net",
            "env",
            "ids",
            "fill=/tmp:4194304",
            "fifo=/tmp",
            "forks=64",
            "exit=7",
        ];
        let ran = self.launch(&Asked::new(&folder, &command), || ())?;
        let lines = |step: &str| -> Vec<&str> {
            let step = format!("{step}: ");
            ran.stdout
                .lines()
                .filter_map(|l| l.strip_prefix(&step))
                .collect()
        };
        let exactly = |step: &str, wanted: &[&str]| {
            let seen = lines(step);
            want(seen == wanted, format!("{seen:?}")).map(|()| seen.join(", "))
        };
        let refused = |step: &str, count: usize, skip: &str| {
            let mut seen = lines(step);
            seen.retain(|l| !l.starts_with(skip));
            let all = seen.iter().all(|l| l.contains(" refused: "));
            want(all && seen.len() == count, format!("{seen:?}")).map(|()| seen.join(", "))
        };

        let copies = exactly(
            "read",
            &[
                "list /in ok",
                "/in/source folder 755",
                "/in/source/link link to sub/tool",
                "/in/source/only-work.txt file 444 4 work",
                "/in/source/sub folder 755",
                "/in/source/sub/tool file 555 7 #!tool\\n",
            ],
        );
        let written = refused("change", 8, "list ").and_then(|seen| {
            let made = lines("make").into_iter().filter(|l| l.contains(" in /in"));
            let made: Vec<&str> = made.collect();
            let all = made.iter().all(|l| l.contains(" refused: "));
            want(all && made.len() == 4, format!("{made:?}")).map(|()| seen)
        });
        let root: Vec<&str> = lines("make")
            .into_iter()
            .filter(|l| l.contains(" in / "))
            .collect();
        let root = want(
            root.len() == 2 && root.iter().all(|l| l.contains(" refused: ")),
            format!("{root:?}"),
        )
        .map(|()| root.join(", "));
        let network = want(
            lines("net").first() == Some(&"interfaces lo"),
            format!("{:?}", lines("net")),
        )
        // The call filter refuses both. In run 51487144024 without it, the empty network
        // did, with 101. `host.while-running` looks at the network from outside.
        .and_then(|()| {
            let refusals = &lines("net")[1..];
            let filtered = refusals.iter().all(|l| l.ends_with("(os error 97)"));
            want(filtered, format!("{refusals:?}"))
        })
        .and_then(|()| refused("net", 2, "interfaces "));
        let environment = lines("env");
        let exact = has_environment(&environment, &["PATH=/", "HOME=/"], &command);
        let environment = want(exact, format!("{environment:?}"))
            .map(|()| "PATH and HOME, and the order's arguments".to_owned());
        let number = |step: &str, word: usize| -> Option<u64> {
            lines(step).first()?.split(' ').nth(word)?.parse().ok()
        };
        let forks = want(
            number("forks", 0).is_some_and(|n| n > 0 && n < LIMITS.processes.into()),
            format!("{:?}", lines("forks")),
        )
        .and_then(|()| refused("forks", 1, "-"));
        // All of it can be used but for part of a page, and no more.
        let most = LIMITS.scratch_bytes;
        let size = want(
            number("fill", 1).is_some_and(|n| n <= most && most - n < 4096),
            format!("{:?}", lines("fill")),
        )
        .and_then(|()| refused("fill", 1, "-"));
        let pipe = refused("fifo", 1, "-");
        let status = match ran.end {
            End::Ended(Ending::Exited(7)) => Ok("exited with 7".to_owned()),
            ref other => Err(format!("{other:?}")),
        };
        let after = snapshot(&folder)?;
        let original = want(before == after, format!("{before:?} became {after:?}"))
            .map(|()| format!("{} entries unchanged", before.len()));
        let apart = want(ran.stderr.is_empty(), format!("{:?}", ran.stderr)).and_then(|()| {
            let known = [
                "read", "change", "make", "net", "env", "ids", "fill", "fifo", "forks",
            ];
            let other = ran.stdout.lines().find(|l| {
                let step = l.split_once(": ").map(|s| s.0);
                !step.is_some_and(|s| known.contains(&s))
            });
            want(other.is_none(), format!("{other:?}"))?;
            Ok("every line of the output is the probe's, and its error stream is empty".to_owned())
        });
        for (name, observed) in [
            ("run.reads-copies", copies),
            ("run.copy-write-refused", written),
            ("run.root-write-refused", root),
            ("run.no-network", network),
            ("run.fork-limit", forks),
            ("run.environment-exact", environment),
            ("run.tmp-size", size),
            ("run.system-call-refused", pipe),
            ("run.exit-status", status),
            ("run.original-unchanged", original),
            ("host.streams-apart", apart),
        ] {
            self.case(name, observed);
        }
        Ok(())
    }

    fn host_side(&mut self) -> Outcome<()> {
        let folder = self.folder("host")?;
        let seen = RefCell::new(Err("nobody looked".to_owned()));
        let command = ["/probe", LAST];
        let root = self.machine.another();
        self.launch(&Asked::new(&folder, &command), || {
            *seen.borrow_mut() = host(&root, "sandbox");
        })?;
        let seen: Outcome<Host> = seen.into_inner();
        let limits = seen.clone().and_then(|h| {
            let wanted = [
                ("cpu.max", "100000 100000".to_owned()),
                ("memory.max", LIMITS.memory_bytes.to_string()),
                ("memory.swap.max", "0".to_owned()),
            ];
            let same = wanted.iter().all(|(f, v)| h.limits.get(*f) == Some(v));
            let processes = h.limits.get("pids.max").is_some_and(|v| v != "max");
            want(same && processes, format!("{:?}", h.limits))?;
            Ok(format!("{:?}", h.limits))
        });
        let who = |status: &String| {
            let get = |name| field(status, name);
            format!(
                "{} uid {} rights {}",
                get("Name"),
                get("Uid"),
                get("CapEff")
            )
        };
        let identities = seen.clone().and_then(|h| {
            let all: Vec<String> = h.processes.iter().map(who).collect();
            let mut files = 0;
            let mut sentry = 0;
            for status in &h.processes {
                let (user, group) = (the_one(status, "Uid"), the_one(status, "Gid"));
                let locked = field(status, "NoNewPrivs") == "1";
                match user {
                    Some(65534) if group == user => sentry += 1,
                    // The file server has the second user of the task's slot, and
                    // the second group.
                    Some(u)
                        if locked
                            && slot_of(FILES, u).is_ok_and(|(_, g)| group == Some(g[FILES])) =>
                    {
                        files += 1;
                    }
                    _ => return Err(format!("not planned: {all:?}")),
                }
            }
            want(files > 0 && sentry > 0, format!("one is missing: {all:?}"))?;
            Ok(all.join(", "))
        });
        let groups = seen.and_then(|h| {
            let all: Vec<String> = h.processes.iter().map(|s| field(s, "Groups")).collect();
            let none = all.iter().all(String::is_empty);
            want(none && !all.is_empty(), format!("{all:?}"))?;
            Ok(format!("{} processes without a group", all.len()))
        });
        self.case("host.limits-read-back", limits);
        self.case("host.identities", identities);
        self.case("host.groups-empty", groups);
        let running = self.while_running();
        self.case("host.while-running", running);
        let bounded = self.copies_bounded();
        self.case("host.copies-bounded", bounded);
        let writer = self.writer_limits();
        self.case("host.writer-limits", writer);
        let closed = self.closed_to_owner();
        self.case("host.store-closed-to-owner", closed);
        Ok(())
    }

    /// Expected values: `running.rs`.
    fn while_running(&mut self) -> Outcome<String> {
        const WAIT: Duration = Duration::from_secs(20);
        let folder = self.folder("running")?;
        let seen = Mutex::new(None);
        let command = ["/probe", "ids", "wait=20"];
        let ran = self.machine.launch_and_watch(
            &Asked::new(&folder, &command),
            || (),
            || {
                let since = Instant::now();
                // The Sentry may still do something for the first output.
                sleep(Duration::from_secs(1));
                let all = processes();
                *seen.lock().unwrap() = Some((all, since.elapsed()));
            },
        )?;
        self.after(&ran.records, ran.helper)?;
        let seen = seen.into_inner().map_err(|e| e.to_string())?;
        let (all, took) = seen.ok_or("the task wrote nothing")?;
        let all = all?;
        let lines: Vec<String> = all.iter().map(facts).collect();
        let evidence = self.machine.out.join("processes-while-running.txt");
        at("the evidence", fs::write(evidence, lines.join("\n") + "\n"))?;
        // It was still waiting when the last file had been read.
        want(took < WAIT, format!("looking took {took:?}"))?;
        let ended = matches!(ran.end, End::Ended(Ending::Exited(0)));
        want(ended, format!("{:?}", ran.end))?;
        // The file server's user is the second of the task's three.
        let found = all.iter().find_map(|p| {
            let user = the_one(p.threads.first()?, "Uid")?;
            slot_of(FILES, user).ok()
        });
        let (users, groups) = found.ok_or_else(|| format!("no file server: {lines:?}"))?;
        let map = |ids: [u32; 3]| format!("0 {} 1 {WORKLOAD} {} 1", ids[FILES], ids[2]);
        let server = FileServer {
            user: users[FILES],
            group: groups[FILES],
            uid_map: &map(users),
            gid_map: &map(groups),
        };
        judge_running(&all, &server)
    }

    fn copies_bounded(&mut self) -> Outcome<String> {
        let folder = self.folder("many")?;
        // The folder and its first file are entries as well.
        let target = "t".repeat(4095);
        for n in 0..CAPS.input_entries - 2 {
            at("a link", symlink(&target, folder.join(n.to_string())))?;
        }
        let mount = RefCell::new(String::new());
        let command = ["/probe", LAST];
        let mut asked = Asked::new(&folder, &command);
        asked.limits.input_entries = CAPS.input_entries;
        let root = self.machine.another();
        let ran = self.launch(&asked, || {
            if let Ok(host) = host(&root, "sandbox") {
                *mount.borrow_mut() = host.mount;
            }
        })?;
        let mount = mount.into_inner();
        let ended = matches!(ran.end, End::Ended(Ending::Exited(0)));
        want(ended, format!("{:?}", ran.end))?;
        let options = mount.split(" - ").nth(1).unwrap_or_default();
        let bounded = ["size=", "nr_inodes=10001", "noswap", "ro,"]
            .iter()
            .all(|o| options.contains(o));
        want(bounded, format!("the mount: {mount}"))?;
        Ok(format!("{} entries, {options}", CAPS.input_entries))
    }

    fn writer_limits(&mut self) -> Outcome<String> {
        let folder = self.folder("writer")?;
        let (order, ..) = Machine::order(&Asked::new(&folder, &["/probe"]))?;
        let helper = self.machine.helper(&[])?;
        let input = helper.ask(order)?;
        // It has had no input yet.
        let seen = host(&self.machine, "writer");
        drop(input);
        let (_, status, records) = helper.finish()?;
        self.after(&records, status)?;
        let seen = seen?;
        let limited = seen
            .limits
            .values()
            .all(|v| v != "max" && !v.starts_with("max "));
        want(limited, format!("{:?}", seen.limits))?;
        want(seen.limits["memory.swap.max"] == "0", "it may swap")?;
        let [only] = &seen.processes[..] else {
            return Err(format!("{} processes", seen.processes.len()));
        };
        let ids = format!("uid {}, gid {}", field(only, "Uid"), field(only, "Gid"));
        let user = the_one(only, "Uid").ok_or_else(|| ids.clone())?;
        let (_, groups) = slot_of(WRITER, user)?;
        let group = the_one(only, "Gid");
        want(group == Some(groups[WRITER]), &ids)?;
        want(field(only, "Groups").is_empty(), "it has groups")?;
        Ok(format!("{:?}, {ids}", seen.limits))
    }

    /// Launches and wants exactly this refusal, with nothing started.
    fn refused(&mut self, asked: &Asked, reason: Reason) -> Outcome<String> {
        let ran = self.launch(asked, || ())?;
        // Of the machine's conditions it has to be the only one that fails.
        let same = match &ran.end {
            End::Refused(r) => *r == reason,
            End::NotReady(found) => found.failed().map(|(_, r)| r).eq([reason]),
            _ => false,
        };
        want(same, format!("{:?} and not {}", ran.end, reason.name()))?;
        nothing_started(&ran.log, &ran.records)?;
        Ok(reason.name().to_owned())
    }

    /// The user who starts the tasks can neither read nor change the collector's
    /// store, nor speak as the helper.
    fn closed_to_owner(&self) -> Outcome<String> {
        let store = Path::new(STORE);
        let format = store.join("format");
        let added = store.join("segment-9999999999999999");
        let write = OpenOptions::new().write(true).open(&format).map(drop);
        let tries = [
            ("list the store", fs::read_dir(store).map(drop)),
            ("write into it", write),
            ("add to it", File::create_new(added).map(drop)),
            ("remove from it", fs::remove_file(&format)),
            ("speak as the helper", UnixStream::connect(SOCKET).map(drop)),
            ("list the launches", fs::read_dir(LAUNCHES).map(drop)),
        ];
        let mut refused = Vec::new();
        for (what, tried) in tries {
            let denied = matches!(&tried, Err(e) if e.kind() == ErrorKind::PermissionDenied);
            want(denied, format!("to {what}: {tried:?}"))?;
            refused.push(what);
        }
        Ok(format!("refused to {}", refused.join(", ")))
    }

    fn denied(&mut self) -> Outcome<()> {
        let folder = self.folder("denied")?;
        let policy = match authorize(&store(&folder, false, LIMITS)?, &["source"]) {
            Err(refusal) => Ok(format!("no order: {:?}", refusal.why())),
            Ok(_) => Err("there is an order".to_owned()),
        };
        self.case("deny.policy", policy);

        let command = ["/probe", LAST];
        let mut asked = Asked::new(&folder, &command);
        // The collector takes an intent only for a decision that it has.
        asked.change = |order| order.granted[0].event_id ^= 1;
        let unknown = self.refused(&asked, Reason::AuditUnavailable);
        self.case("deny.intent-not-decided", unknown);

        let mut asked = Asked::new(&folder, &command);
        asked.change = |order| {
            let g = &mut order.granted[0];
            g.decided_at_ms -= 1_000_000;
            g.requested_expires_at_ms -= 1_000_000;
            g.expires_at_ms -= 1_000_000;
        };
        let expired = self.refused(&asked, Reason::Expired);
        self.case("deny.expired-order", expired);

        let mut asked = Asked::new(&folder, &command);
        asked.limits.memory_bytes = CAPS.memory_bytes + 1;
        let over = self.refused(&asked, Reason::OverCap);
        self.case("deny.over-cap", over);

        // The grant lasts five minutes and the task may take ten.
        let mut asked = Asked::new(&folder, &command);
        asked.limits.wall_ms = CAPS.wall_ms;
        let outlasts = self.refused(&asked, Reason::OutlastsGrant);
        self.case("deny.outlasts-grant", outlasts);

        let group0 = self.group0_file();
        self.case("deny.group0-file", group0);

        // Not the machine's first user namespace, but all of its users.
        let mut asked = Asked::new(&folder, &command);
        asked.before = &["/bin/sh", "/run/zcage-tests/in-user-namespace.sh"];
        let noswap = self.refused(&asked, Reason::Noswap);
        self.case("deny.noswap", noswap);

        let writer = self.writer_group0();
        self.case("deny.writer-group0", writer);
        Ok(())
    }

    fn group0_file(&mut self) -> Outcome<String> {
        let folder = self.folder("group0")?;
        let file = folder.join("root-group.txt");
        self.only_group0_reads(&file)?;
        let command = ["/probe", LAST];
        let ran = self.launch(&Asked::new(&folder, &command), || ())?;
        let End::InputNotSent(unsent) = &ran.end else {
            return Err(format!("{:?}", ran.end));
        };
        let named = unsent.why == Why::Unreadable && unsent.entry.ends_with(b"root-group.txt");
        want(named, format!("{unsent:?}"))?;
        nothing_started(&ran.log, &ran.records)?;
        Ok(format!("{:?}: {}", unsent.why, unsent.entry.escape_ascii()))
    }

    fn only_group0_reads(&self, file: &Path) -> Outcome<()> {
        at("a file", fs::write(file, "x"))?;
        self.machine
            .root(["chown".as_ref(), "0:0".as_ref(), file.as_os_str()])?;
        self.machine
            .root(["chmod".as_ref(), "0640".as_ref(), file.as_os_str()])?;
        Ok(())
    }

    /// It refuses with 2 before it reads anything. The same user without group 0
    /// gets as far as the helper's names, which are missing, and ends with 3.
    fn writer_group0(&mut self) -> Outcome<String> {
        let writer = format!("{INSTALLED}/own/zcage-copy-writer");
        let mut seen = Vec::new();
        for (what, groups, wanted) in [
            ("its own group", &["--regid", "0", "--clear-groups"][..], 2),
            ("an extra group", &["--regid", "65533", "--groups", "0"], 2),
            ("no group 0", &["--regid", "65533", "--clear-groups"], 3),
        ] {
            let folder = self.machine.base.join(format!("empty-{}", seen.len()));
            at("a folder", fs::create_dir(&folder))?;
            at(
                "a mode",
                fs::set_permissions(&folder, Permissions::from_mode(0o777)),
            )?;
            let mut words = vec!["setpriv", "--reuid", "65533"];
            words.extend(groups);
            words.extend([&writer, "10", "10"]);
            let (status, _) = self.machine.root_status(&folder, words)?;
            want(status == Some(wanted), format!("{what}: {status:?}"))?;
            seen.push(format!("{what}: {wanted}"));
        }
        Ok(seen.join(", "))
    }

    /// Changes one installed file, wants the refusal, and puts the file back.
    fn changed(&mut self, path: &str, reason: Reason) -> Outcome<String> {
        let folder = self.machine.base.join("denied");
        let path = format!("{INSTALLED}/{path}");
        let away = format!("{INSTALLED}-away");
        self.machine.root(["mv", "-T", &path, &away])?;
        let changed = if reason == Reason::ReleaseMissing {
            Ok(())
        } else {
            self.with_one_byte_changed(&away, &path)
        };
        let command = ["/probe", LAST];
        let result = changed.and_then(|()| self.refused(&Asked::new(&folder, &command), reason));
        // Without this, every later case would show nothing.
        self.machine.root(["mv", "-T", "-f", &away, &path])?;
        result.map(|seen| format!("{seen}: {path}"))
    }

    fn with_one_byte_changed(&self, from: &str, to: &str) -> Outcome<()> {
        let mut content = at("the file", fs::read(from))?;
        *content.last_mut().ok_or("the file is empty")? ^= 1;
        let temporary = self.machine.base.join("changed");
        at("the file", fs::write(&temporary, content))?;
        let temporary = temporary.as_os_str();
        let install = ["install", "-m", "0755", "-o", "0", "-g", "0"].map(AsRef::as_ref);
        let install = install.into_iter().chain([temporary, to.as_ref()]);
        self.machine.root(install).map(|_| ())
    }

    fn changed_files(&mut self) -> Outcome<()> {
        for (name, path, reason) in [
            ("deny.runsc-changed", "gvisor/runsc", Reason::ReleaseChanged),
            (
                "deny.companion-changed",
                "gvisor/gvisor-bin/gvisor_sentry",
                Reason::ReleaseChanged,
            ),
            (
                "deny.image-changed",
                "own/image/probe",
                Reason::ReleaseChanged,
            ),
            ("deny.runsc-missing", "gvisor/runsc", Reason::ReleaseMissing),
        ] {
            let seen = self.changed(path, reason);
            self.case(name, seen);
        }
        Ok(())
    }

    /// Sends `stream` as the input and wants it refused.
    fn stream_refused(&mut self, stream: &[u8], reason: Reason) -> Outcome<String> {
        let folder = self.machine.base.join("denied");
        let (order, ..) = Machine::order(&Asked::new(&folder, &["/probe"]))?;
        let helper = self.machine.helper(&[])?;
        let mut input = helper.ask(order)?;
        // The writer may refuse it before it has read all of it.
        let _ = input.write_all(stream);
        drop(input);
        let (reply, _) = helper.hear()?;
        let (log, status, records) = helper.finish()?;
        self.after(&records, status)?;
        want(
            reply == Reply::Refused(reason, Left::NOTHING),
            format!("{reply:?}"),
        )?;
        nothing_started(&log, &records)?;
        Ok(reason.name().to_owned())
    }

    fn conversations(&mut self) -> Outcome<()> {
        let stream = |inner: &[u8]| -> Outcome<Vec<u8>> {
            let mut to = Sender::new(Vec::new());
            let name = |n| Name::new(n).ok_or("a name");
            at("a stream", to.enter(name(b"source")?))?;
            at("a stream", to.enter(name(inner)?))?;
            at("a stream", to.leave())?;
            at("a stream", to.leave())?;
            at("a stream", to.end())
        };
        // No sender can send `..`, so another name of that length is changed.
        let mut parent = stream(b"zz")?;
        let place = parent
            .windows(2)
            .position(|w| w == b"zz")
            .ok_or("the name")?;
        parent[place..place + 2].copy_from_slice(b"..");
        let seen = self.stream_refused(&parent, Reason::InputRefused);
        self.case("deny.stream-parent-name", seen);
        parent[place..place + 2].copy_from_slice(b"/z");
        let seen = self.stream_refused(&parent, Reason::InputRefused);
        self.case("deny.stream-absolute-name", seen);
        let seen = self.stream_through_link();
        self.case("deny.stream-through-link", seen);
        // The helper named one input, `source`.
        let mut other = stream(b"zz")?;
        let place = other.windows(6).position(|w| w == b"source");
        let place = place.ok_or("the name")?;
        other[place..place + 6].copy_from_slice(b"SOURCE");
        let seen = self.stream_refused(&other, Reason::InputRefused);
        self.case("deny.stream-other-input", seen);
        let whole = stream(b"zz")?;
        let seen = self.stream_refused(&whole[..whole.len() - 1], Reason::InputRefused);
        self.case("deny.stream-cut-short", seen);

        let gone = self.launcher_gone(&whole);
        self.case("deny.launcher-gone", gone);

        let seen = self.sink_away();
        self.case("deny.sink-away", seen);
        let seen = self.sink_lost_before_intent(&whole);
        self.case("deny.sink-lost-before-intent", seen);

        let other = (VERSION + 1).to_be_bytes();
        let seen = self.not_greeted(
            &[&b"zcage:"[..], &other].concat(),
            "refused: version_unknown",
        );
        self.case("deny.version-unknown", seen);
        let seen = self.not_greeted(b"zcage:", "no greeting: Broken");
        self.case("deny.no-greeting", seen);
        Ok(())
    }

    /// Sends `greeting` and then waits. The helper has to end by itself, and `said`
    /// has to be in its log.
    fn not_greeted(&mut self, greeting: &[u8], said: &str) -> Outcome<String> {
        let helper = self.machine.helper(&[])?;
        at("the greeting", (&helper.stream).write_all(greeting))?;
        // Both ends stay open here, so only the helper can end this.
        let mut answer = Vec::new();
        let patience = Some(Duration::from_secs(30));
        at("the socket", helper.stream.set_read_timeout(patience))?;
        at("the answer", (&helper.stream).read_to_end(&mut answer))?;
        // It tells its own version to whoever speaks another one, and nothing more.
        let mut ours = Vec::new();
        if greeting.len() == 8 {
            at("a greeting", write_greeting(&mut ours))?;
        }
        want(answer == ours, format!("{:?}", answer.escape_ascii()))?;
        let (log, status, records) = helper.finish()?;
        self.after(&records, status)?;
        want(log.contains(said), &log)?;
        want(records.is_empty(), "there are records")?;
        Ok(said.to_owned())
    }

    /// A link to a folder that everybody may write to, and then a folder of the
    /// same name with a file in it.
    fn stream_through_link(&mut self) -> Outcome<String> {
        let open = self.machine.base.join("open-to-all");
        at("a folder", fs::create_dir(&open))?;
        let all = Permissions::from_mode(0o777);
        at("a mode", fs::set_permissions(&open, all))?;
        let mut to = Sender::new(Vec::new());
        let name = |n| Name::new(n).ok_or("a name");
        let target = open.as_os_str().as_encoded_bytes();
        let target = Target::new(target).ok_or("a target")?;
        at("a stream", to.enter(name(b"source")?))?;
        at("a stream", to.link(name(b"l")?, target))?;
        at("a stream", to.enter(name(b"l")?))?;
        let sent = to.file(name(b"x")?, false, 1, &mut &b"x"[..], || true);
        sent.map_err(|e| format!("a stream: {e:?}"))?;
        at("a stream", to.leave())?;
        at("a stream", to.leave())?;
        let stream = at("a stream", to.end())?;
        let seen = self.stream_refused(&stream, Reason::InputRefused)?;
        let inside = at("the folder", fs::read_dir(&open))?.count();
        want(inside == 0, "something was written through the link")?;
        Ok(format!("{seen}, and nothing behind the link"))
    }

    fn launcher_gone(&mut self, stream: &[u8]) -> Outcome<String> {
        let folder = self.machine.base.join("denied");
        let (order, ..) = Machine::order(&Asked::new(&folder, &["/probe"]))?;
        let helper = self.machine.helper(&[])?;
        let mut input = helper.ask(order)?;
        at("the input", input.write_all(stream))?;
        drop(input);
        let (reply, _) = helper.hear()?;
        want(reply == Reply::Ready, format!("{reply:?}"))?;
        let there = group("sandbox")?.is_dir();
        // This closes the socket without a word.
        let (log, status, records) = helper.finish()?;
        self.after(&records, status)?;
        want(there, "there was no sandbox to end")?;
        want(log.contains("result: Refused(LauncherGone, "), &log)?;
        nothing_started(&log, &records)?;
        Ok("launcher_gone".to_owned())
    }

    /// The collector is away: the launcher cannot record, and a helper that is
    /// asked all the same refuses before it makes anything.
    fn sink_away(&mut self) -> Outcome<String> {
        let folder = self.machine.base.join("denied");
        let (order, ..) = Machine::order(&Asked::new(&folder, &["/probe"]))?;
        let another = authorize(&store(&folder, true, LIMITS)?, &["source"])
            .map_err(|refusal| format!("not authorized: {:?}", refusal.why()))?;
        self.machine.collector("stop")?;
        let seen = self.without_collector(order, &another);
        // Started again whatever was seen, for the cases that follow.
        self.machine.collector("start")?;
        seen
    }

    fn without_collector(&mut self, order: Launch, another: &LaunchOrder) -> Outcome<String> {
        let recorded = launchers().and_then(|mut ours| ours.ordered(another));
        want(recorded.is_err(), "the launcher recorded it")?;
        let helper = self.machine.helper(&[])?;
        helper.greet()?;
        helper.say(&Ask::Launch(Box::new(order)))?;
        // The very first answer, so the input was not asked for and nothing copied.
        let (reply, _) = helper.hear()?;
        let (log, status, records) = helper.finish()?;
        self.after(&records, status)?;
        want(
            reply == Reply::Refused(Reason::AuditUnavailable, Left::NOTHING),
            format!("{reply:?}"),
        )?;
        want(records.is_empty(), "records arrived")?;
        nothing_started(&log, &records)?;
        Ok("audit_unavailable, and nothing is left".to_owned())
    }

    /// The collector goes away after the helper has looked for it and before the
    /// intent: the copies are removed again, and only records are left.
    fn sink_lost_before_intent(&mut self, stream: &[u8]) -> Outcome<String> {
        let folder = self.machine.base.join("denied");
        let (order, ..) = Machine::order(&Asked::new(&folder, &["/probe"]))?;
        let helper = self.machine.helper(&[])?;
        // The input is asked for. The collector has the session's start and no more.
        let input = helper.ask(order)?;
        let seen = self
            .machine
            .collector("stop")
            .and_then(|()| self.input_without_collector(helper, input, stream));
        self.machine.collector("start")?;
        seen
    }

    fn input_without_collector(
        &mut self,
        helper: Helper,
        mut input: File,
        stream: &[u8],
    ) -> Outcome<String> {
        at("the input", input.write_all(stream))?;
        drop(input);
        let (reply, _) = helper.hear()?;
        let (log, status, records) = helper.finish()?;
        let left = self.machine.left()?;
        self.left.extend(left);
        want(
            reply == Reply::Refused(Reason::AuditUnavailable, Left::RECORDS),
            format!("{reply:?}"),
        )?;
        want(status != Some(0), "the helper ended well")?;
        let arrived = kinds(&records);
        want(
            arrived == ["producer.epoch_started"],
            format!("{arrived:?}"),
        )?;
        nothing_started(&log, &records)?;
        Ok("audit_unavailable, and only records are left".to_owned())
    }

    /// The collector goes away while the task runs.
    fn sink_lost(&mut self, folder: &Path) -> Outcome<String> {
        let command = ["/probe", "ids", "wait=10", "exit=7"];
        let mut asked = Asked::new(folder, &command);
        asked.left = Some(Left::RECORDS);
        let other = self.machine.another();
        let stopped = Mutex::new(Err("the task wrote nothing".to_owned()));
        let ran = self.machine.launch_and_watch(
            &asked,
            || (),
            || {
                if let Ok(mut stopped) = stopped.lock() {
                    *stopped = other.collector("stop");
                }
            },
        );
        let mark = self.machine.mark();
        self.machine.collector("start")?;
        // The recovery has ended by now.
        let late = self.machine.since(&mark?)?;
        let left = self.machine.left()?;
        self.left.extend(left);
        let ran = ran?;
        stopped.into_inner().map_err(|e| e.to_string())??;
        let ended = matches!(ran.end, End::Ended(Ending::Exited(7)));
        want(ended, format!("{:?}", ran.end))?;
        want(ran.helper != Some(0), "the helper ended well")?;
        // The word of the start may have come too late as well.
        let seen = kinds(&ran.records);
        let begun = seen.starts_with(&["producer.epoch_started", "launch.intent"]);
        let ended = seen.contains(&"execution.outcome");
        want(begun && !ended, format!("{seen:?}"))?;
        let body = &outcome_of(&late, &ran.records)?["body"];
        let code = json!({ "kind": "exit_code", "code": 7 });
        want(body["exit_status"]["value"] == code, body)?;
        Ok("exit code 7, and the launcher is told that records are left. With the collector's next start the recovery delivers the outcome, with this code".to_owned())
    }

    fn failures(&mut self) -> Outcome<()> {
        let folder = self.folder("fails")?;
        let ran = self.launch(&Asked::new(&folder, &["/missing"]), || ())?;
        let missing = matches!(ran.end, End::Ended(Ending::Unknown));
        let missing = want(missing, format!("{:?}", ran.end)).map(|()| "unknown".to_owned());
        self.case("fail.after-copies", missing);

        let mut asked = Asked::new(&folder, &["/probe", "wait=60"]);
        // The start counts as well, and nothing promises how long that takes.
        asked.limits.wall_ms = 15_000;
        let ran = self.launch(&asked, || ())?;
        let limit = want(
            matches!(ran.end, End::Ended(Ending::TimeLimit)),
            format!("{:?}", ran.end),
        )
        .and_then(|()| {
            let last = outcome(&ran.records).ok_or("no outcome")?;
            let body = &last["body"];
            want(body["cause"]["value"] == "cancelled", body)?;
            let named = &body["cancellation_event_id"]["value"];
            let there = ran.records.iter().any(|r| r["event_id"] == *named);
            want(there, "the record of the time limit is missing")?;
            Ok(format!(
                "cancelled after {} us",
                body["elapsed_us"]["value"]
            ))
        });
        self.case("fail.time-limit", limit);

        let slow = self.slow_record(&folder);
        self.case("fail.time-limit-slow-record", slow);

        let lost = self.sink_lost(&folder);
        self.case("fail.sink-lost", lost);
        Ok(())
    }

    /// SEC-AUTH-004: the helper's write of the record of the start takes 20 seconds, as
    /// on a slow disk. The task is ended at its limit all the same. **Only the helper's
    /// own write is held up,** and no real disk hangs.
    fn slow_record(&mut self, folder: &Path) -> Outcome<String> {
        /// The limit, and what a busy machine may add.
        const GONE_BY: Duration = Duration::from_secs(7);
        let mut asked = Asked::new(folder, &["/probe", "env", "wait=60"]);
        asked.limits.wall_ms = 5_000;
        self.machine.instead = Some(Instead {
            word: "slow-record",
            variables: Vec::new(),
        });
        let seen = Mutex::new(Err("the task wrote nothing".to_owned()));
        let since = Instant::now();
        let ran = self.machine.launch_and_watch(
            &asked,
            || (),
            || {
                if let Ok(mut seen) = seen.lock() {
                    *seen = watched_until_gone();
                }
            },
        );
        let took = since.elapsed();
        self.machine.instead = None;
        let ran = ran?;
        self.after(&ran.records, ran.helper)?;
        let (locked, gone) = seen.into_inner().map_err(|e| e.to_string())??;
        want(
            matches!(ran.end, End::Ended(Ending::TimeLimit)),
            format!("{:?}", ran.end),
        )?;
        // From the first thing that the task said, so after its start.
        want(gone < GONE_BY, format!("the task was there for {gone:?}"))?;
        want(
            took > Duration::from_secs(20),
            format!("the helper was not held up: {took:?}"),
        )?;
        let kilobytes = locked.split(' ').next().and_then(|n| n.parse::<u64>().ok());
        want(kilobytes.is_some_and(|n| n > 0), format!("VmLck: {locked}"))?;
        let body = &outcome(&ran.records).ok_or("no outcome")?["body"];
        want(body["cause"]["value"] == "cancelled", body)?;
        let named = &body["cancellation_event_id"]["value"];
        let reason = ran.records.iter().find(|r| r["event_id"] == *named);
        let reason = reason.ok_or("the record of the time limit is missing")?;
        want(
            reason["body"]["trigger"]["value"] == "wall_time_limit",
            reason,
        )?;
        let elapsed = body["elapsed_us"]["value"].as_u64().ok_or("no time")?;
        let elapsed = Duration::from_micros(elapsed);
        want(elapsed < GONE_BY, format!("the record says {elapsed:?}"))?;
        Ok(format!(
            "gone {gone:?} after its first word, and the record says the time limit after \
             {elapsed:?}. The helper had locked {locked}, and was held up for {took:?} in all"
        ))
    }

    fn traces(&mut self) -> Outcome<()> {
        let success = self.trace_success();
        let refused = self.traced("refused", |all, folder, look| {
            let (order, ..) = Machine::order(&Asked::new(folder, &["/probe"]))?;
            let helper = all.machine.helper(&[])?;
            let mut input = helper.ask(order)?;
            look();
            // One good file, and then no end.
            let mut to = Sender::new(Vec::new());
            at("a stream", to.enter(Name::new(b"source").ok_or("a name")?))?;
            let file = Name::new(b"only-refused.txt").ok_or("a name")?;
            to.file(file, false, 1, &mut &b"x"[..], || true)
                .map_err(|e| format!("a stream: {e:?}"))?;
            let sent = at("a stream", to.leave().and_then(|()| to.end()))?;
            at("the input", input.write_all(&sent[..sent.len() - 1]))?;
            drop(input);
            let (reply, _) = helper.hear()?;
            let (log, status, records) = helper.finish()?;
            all.after(&records, status)?;
            want(
                reply == Reply::Refused(Reason::InputRefused, Left::NOTHING),
                format!("{reply:?}"),
            )?;
            nothing_started(&log, &records)
        });
        let failed = self.traced("fails-late", |all, folder, look| {
            let ran = all.launch(&Asked::new(folder, &["/missing"]), look)?;
            want(
                matches!(ran.end, End::Ended(Ending::Unknown)),
                format!("{:?}", ran.end),
            )
        });
        let traces = [
            ("trace.success", success),
            ("trace.refused", refused),
            ("trace.fail-after-copies", failed),
            ("trace.unreadable-file", self.trace_unreadable_file()),
            ("trace.folder-replaced", self.trace_folder_replaced()),
            ("trace.launcher-gone", self.trace_launcher_gone()),
            ("trace.time-limit", self.trace_time_limit()),
            ("trace.tool", self.trace_tool()),
            ("trace.several-inputs", self.trace_several()),
        ];
        // Every trace that can be used had both controls.
        let control = traces.iter().find_map(|(_, seen)| seen.as_ref().err());
        let control = match control {
            None => Ok(format!(
                "both opens by root were seen in {0} of {0} traces",
                traces.len()
            )),
            Some(why) => Err(why.clone()),
        };
        self.case("trace.control", control);
        for (name, seen) in traces {
            let verdict = seen.and_then(|seen| {
                want(
                    seen.as_root.is_empty(),
                    format!("BY ROOT: {:?}", seen.as_root),
                )?;
                // Nothing at all would mean that the trace looked elsewhere.
                want(
                    !seen.by_others.is_empty(),
                    "no open of a task file was seen",
                )?;
                let mut users: Vec<u32> = seen.by_others.iter().map(|o| o.uid).collect();
                users.sort_unstable();
                users.dedup();
                let count = seen.by_others.len();
                Ok(format!(
                    "{count} opens by the users {users:?}, none by root"
                ))
            });
            self.case(name, verdict);
        }

        let tracing = self.machine.trace("cut-short")?;
        let (trace, controls) = self.machine.end_trace(tracing, true)?;
        let cut = match judge(&trace, &controls, &Default::default()) {
            Err(why) => Ok(why),
            Ok(_) => Err("it was accepted".to_owned()),
        };
        self.case("trace.incomplete-fails", cut);
        Ok(())
    }

    /// The launch that succeeds, with every shape of entry that an input may have.
    fn trace_success(&mut self) -> Outcome<Seen> {
        let folder = self.folder("success")?;
        let inside = "only-success-sub/only-success-inside.txt";
        at("a folder", fs::create_dir(folder.join("only-success-sub")))?;
        at("a file", fs::write(folder.join(inside), "inside"))?;
        let link = folder.join("only-success-link");
        at("a link", symlink(inside, link))?;
        let again = folder.join("only-success-again.txt");
        at(
            "a second name",
            fs::hard_link(folder.join("only-success.txt"), again),
        )?;
        self.traced_in("success", &folder, &[], |all, folder, look| {
            let command = ["/probe", LAST, "read=/in"];
            let ran = all.launch(&Asked::new(folder, &command), look)?;
            want(
                matches!(ran.end, End::Ended(Ending::Exited(0))),
                format!("{:?}", ran.end),
            )?;
            read_back(
                &ran.stdout,
                &[
                    "/in/source/only-success-again.txt file 444 7 success",
                    "/in/source/only-success-link link to only-success-sub/only-success-inside.txt",
                    "/in/source/only-success-sub folder 755",
                    "/in/source/only-success-sub/only-success-inside.txt file 444 6 inside",
                    "/in/source/only-success.txt file 444 7 success",
                ],
            )
        })
    }

    /// The launcher stops at a file that the caller cannot read.
    fn trace_unreadable_file(&mut self) -> Outcome<Seen> {
        let folder = self.folder("unreadable")?;
        self.only_group0_reads(&folder.join("only-root-group.txt"))?;
        self.traced_in("unreadable", &folder, &[], |all, folder, look| {
            let (helper, sent) = all.sent_by_hand(folder, look)?;
            let (reply, _) = helper.hear()?;
            let (log, status, records) = helper.finish()?;
            all.after(&records, status)?;
            let named =
                |u: &Unsent| u.why == Why::Unreadable && u.entry.ends_with(b"only-root-group.txt");
            want(sent.as_ref().is_err_and(named), format!("{sent:?}"))?;
            want(
                reply == Reply::Refused(Reason::InputRefused, Left::NOTHING),
                format!("{reply:?}"),
            )?;
            nothing_started(&log, &records)
        })
    }

    /// Another folder takes the granted one's place after the decision.
    fn trace_folder_replaced(&mut self) -> Outcome<Seen> {
        let folder = self.folder("replaced")?;
        let away = self.machine.base.join("replaced-away");
        // Both folders are the task's: neither may be opened with root's authority.
        self.traced_in("replaced", &folder, &[&away], |all, folder, look| {
            let replace = || {
                at("a move", fs::rename(folder, &away))?;
                at("a folder", fs::create_dir(folder))?;
                let planted = folder.join("only-planted.txt");
                at("a file", fs::write(planted, "planted"))
            };
            let command = ["/probe", LAST, "read=/in"];
            let mut asked = Asked::new(folder, &command);
            asked.meanwhile = &replace;
            let ran = all.launch(&asked, look)?;
            want(
                matches!(ran.end, End::Ended(Ending::Exited(0))),
                format!("{:?}", ran.end),
            )?;
            want(!ran.stdout.contains("planted"), &ran.stdout)?;
            read_back(
                &ran.stdout,
                &["/in/source/only-replaced.txt file 444 8 replaced"],
            )
        })
    }

    /// The launcher goes away when the sandbox exists and nothing has started.
    fn trace_launcher_gone(&mut self) -> Outcome<Seen> {
        self.traced("gone", |all, folder, look| {
            let (helper, sent) = all.sent_by_hand(folder, look)?;
            want(sent.is_ok(), format!("{sent:?}"))?;
            let (reply, _) = helper.hear()?;
            want(reply == Reply::Ready, format!("{reply:?}"))?;
            // This closes the socket without a word.
            let (log, status, records) = helper.finish()?;
            all.after(&records, status)?;
            want(log.contains("result: Refused(LauncherGone, "), &log)?;
            nothing_started(&log, &records)
        })
    }

    fn trace_time_limit(&mut self) -> Outcome<Seen> {
        self.traced("time-limit", |all, folder, look| {
            let command = ["/probe", "read=/in", "wait=60"];
            let mut asked = Asked::new(folder, &command);
            // The start counts as well, as in `fail.time-limit`.
            asked.limits.wall_ms = 15_000;
            let ran = all.launch(&asked, look)?;
            want(
                matches!(ran.end, End::Ended(Ending::TimeLimit)),
                format!("{:?}", ran.end),
            )?;
            read_back(
                &ran.stdout,
                &["/in/source/only-time-limit.txt file 444 10 time-limit"],
            )
        })
    }

    /// Asks the helper for `folder` and sends it with the launcher's own code, for
    /// the launches in which `launch` never calls back. `look` is called while the
    /// writer waits for its input, so the copies' filesystem is there.
    fn sent_by_hand(
        &mut self,
        folder: &Path,
        look: &mut dyn FnMut(),
    ) -> Outcome<(Helper, Result<(), Unsent>)> {
        let (order, folders) = Machine::order(&Asked::new(folder, &["/probe"]))?;
        let names: Vec<_> = order.granted.iter().map(|g| g.input.clone()).collect();
        let helper = self.machine.helper(&[])?;
        let mut to = Sender::new(helper.ask(order)?);
        look();
        let sources = names.iter().zip(&folders);
        let sources = sources.map(|(name, (folder, others))| Source {
            name,
            folder: folder.as_fd(),
            others,
        });
        let sources: Vec<_> = sources.collect();
        let mut left = Caps {
            entries: LIMITS.input_entries.into(),
            depth: 8,
            bytes: LIMITS.input_bytes,
        };
        let sent = send(&sources, &mut left, &mut to);
        // A stream without its end is lost, and the writer refuses it.
        if sent.is_ok() {
            at("a stream", to.end())?;
        }
        Ok((helper, sent))
    }

    /// Traces a whole launch of a new folder.
    pub fn traced(
        &mut self,
        name: &str,
        launch: impl FnOnce(&mut All, &Path, &mut dyn FnMut()) -> Outcome<()>,
    ) -> Outcome<Seen> {
        let folder = self.folder(name)?;
        self.traced_in(name, &folder, &[], launch)
    }

    /// Traces a whole launch of `folder`. `launch` gets something to call while the
    /// copies are there. What is in `others` afterwards is the task's as well.
    pub fn traced_in(
        &mut self,
        name: &str,
        folder: &Path,
        others: &[&Path],
        launch: impl FnOnce(&mut All, &Path, &mut dyn FnMut()) -> Outcome<()>,
    ) -> Outcome<Seen> {
        let tracing = self.machine.trace(name)?;
        let device = RefCell::new(None);
        let root = self.machine.another();
        let mut look = || {
            // While the writer waits for its input, there is no sandbox yet.
            let seen = host(&root, "sandbox").or_else(|_| host(&root, "writer"));
            *device.borrow_mut() = seen.ok().and_then(|h| h.device);
        };
        let launched = launch(self, folder, &mut look);
        let (trace, controls) = self.machine.end_trace(tracing, false)?;
        launched?;
        let copies = device.into_inner().ok_or("the copies were not seen")?;
        let mut files = task(folder, Some(copies))?;
        for other in others {
            let more = task(other, None)?;
            files.originals.extend(more.originals);
            files.names.extend(more.names);
        }
        let seen = judge(&trace, &controls, &files)?;
        let kept = self.machine.out.join(format!("trace-{name}.txt"));
        at("the evidence", fs::write(kept, seen.evidence()))?;
        Ok(seen)
    }

    fn guards(&mut self, plain: &Path) -> Outcome<()> {
        let helper = format!("{INSTALLED}/zcage-helper");
        for (name, variables) in [
            (
                "guard.not-github",
                &["RUNNER_ENVIRONMENT=github-hosted"][..],
            ),
            (
                "guard.self-hosted",
                &["GITHUB_ACTIONS=true", "RUNNER_ENVIRONMENT=self-hosted"],
            ),
        ] {
            let mut words = vec!["env", "-i"];
            words.extend(variables);
            words.push(&helper);
            let seen = self.machine.root_status(Path::new("/"), words);
            let seen = seen.and_then(|(status, said)| {
                let named = said.trim_end() == "helper: refused: not_disposable";
                want(status == Some(2) && named, format!("{status:?}: {said}"))?;
                Ok("not_disposable, status 2".to_owned())
            });
            self.case(name, seen);
        }
        let there = |name: &str| plain.join(name).exists();
        let absent = want(there("zcage-copy-writer"), "there is no normal build")
            .and_then(|()| want(!there("zcage-helper"), "a normal build has the helper"))
            .map(|()| "a normal build has no zcage-helper".to_owned());
        self.case("guard.no-feature", absent);
        Ok(())
    }

    fn records_valid(&mut self, checker: &Path) {
        let seen = self.check_records(checker);
        self.case("host.records-valid", seen);
    }

    fn check_records(&self, checker: &Path) -> Outcome<String> {
        let mut endings = Vec::new();
        for (run, records) in self.records.iter().enumerate() {
            let kinds = kinds(records);
            for (n, record) in records.iter().enumerate() {
                let in_order = record["producer"]["sequence"] == n + 1;
                want(in_order, format!("launch {run} is out of order: {kinds:?}"))?;
            }
            if records.iter().any(|r| r["phase"] == "intent") {
                let last = outcome(records).ok_or(format!("launch {run} has no outcome"))?;
                let result = |name: &str| last["body"][name]["value"].as_str().unwrap_or("unknown");
                endings.push(format!("{} by {}", result("result"), result("cause")));
            }
        }
        endings.sort();
        endings.dedup();
        for wanted in [
            "not_started by setup_failed",
            "terminated by cancelled",
            "terminated by unknown",
            "terminated by workload_exit",
        ] {
            want(
                endings.iter().any(|e| e == wanted),
                format!("no {wanted}: {endings:?}"),
            )?;
        }
        // Every record in the store: the helper's, the launcher's and the
        // collector's own.
        let folder = self.machine.out.join("records");
        at("the records", fs::create_dir(&folder))?;
        let mut files = Vec::new();
        for (n, record) in self.machine.since(&Mark::beginning())?.iter().enumerate() {
            let path = folder.join(format!("{n}.json"));
            at("a record", fs::write(&path, record.to_string()))?;
            files.push(path);
        }
        let checked = at(
            "the audit check",
            Command::new(checker).args(&files).output(),
        )?;
        let said = String::from_utf8_lossy(&checked.stdout);
        want(checked.status.success(), format!("rejected: {said}"))?;
        let store = self.check_store()?;
        Ok(format!(
            "{} records accepted: {}. {store}",
            files.len(),
            endings.join(", ")
        ))
    }

    /// The store's own check of a copy: nothing is missing or in conflict, and every
    /// intent has its outcome. `fail.sink-lost` looks for its own. The collector is stopped
    /// for the copy, because records of a session without its end count as not
    /// covered.
    fn check_store(&self) -> Outcome<String> {
        let copy = self.machine.out.join("store");
        at("the copy", fs::create_dir(&copy))?;
        self.machine.collector("stop")?;
        let copied = self.copy_store(&copy);
        self.machine.collector("start")?;
        copied?;
        let report = check(&copy).map_err(|e| format!("the store: {e:?}"))?;
        let whole = report.conflicts.is_empty()
            && report.missing.is_empty()
            && report.misplaced.is_empty()
            && report.missing_segments.is_empty()
            && report.short_segments.is_empty()
            && report.uncovered.is_empty();
        want(
            whole && report.open_intents.is_empty(),
            format!("{report:?}"),
        )?;
        Ok("the store has no gap or conflict, and no open intent".to_owned())
    }

    fn copy_store(&self, to: &Path) -> Outcome<()> {
        let mut paths = self.machine.segments()?;
        paths.push(format!("{STORE}/format"));
        for path in paths {
            let bytes = self.machine.root_bytes(["cat", &path])?;
            let name = Path::new(&path).file_name().ok_or("a name")?;
            at("the copy", fs::write(to.join(name), bytes))?;
        }
        Ok(())
    }
}

fn kinds(records: &[Value]) -> Vec<&str> {
    let kinds = records.iter().filter_map(|r| r["event_type"].as_str());
    kinds.collect()
}

pub fn outcome(records: &[Value]) -> Option<&Value> {
    records.iter().find(|r| r["phase"] == "outcome")
}

/// Each of `wanted` is a line that the probe's `read` step printed.
fn read_back(stdout: &str, wanted: &[&str]) -> Outcome<()> {
    let missing = wanted.iter().find(|wanted| {
        let line = format!("read: {wanted}");
        !stdout.lines().any(|seen| seen == line)
    });
    want(missing.is_none(), format!("no {missing:?} in {stdout:?}"))
}

/// The helper never got to the start, and no record says that something ran.
pub fn nothing_started(log: &str, records: &[Value]) -> Outcome<()> {
    want(!log.contains("helper: start: "), "something was started")?;
    let ran = |r: &&Value| r["phase"] == "outcome" && r["body"]["result"]["value"] != "not_started";
    want(
        records.iter().find(ran).is_none(),
        "a record says that it ran",
    )
}

/// The one ID of all four in a `Uid` or `Gid` line of a status. `None` if they differ.
fn the_one(status: &str, name: &str) -> Option<u32> {
    let line = field(status, name);
    let mut ids = line.split_whitespace().map(|id| id.parse::<u32>().ok());
    let first = ids.next()??;
    ids.all(|id| id == Some(first)).then_some(first)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    /// One name twice stops the whole run, and only as root on GitHub's machines. What
    /// makes a folder of the caller's by a name that is written out is looked at here.
    #[test]
    fn no_two_folders_of_the_cases_have_the_same_name() {
        let makers = ["folder", "traced", "script", "nothing_arrives"];
        let mut names = BTreeSet::new();
        for file in fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
            let file = file.unwrap().path();
            if !file.is_file() {
                continue;
            }
            let mut source = fs::read_to_string(&file).unwrap().replace('\r', "");
            // An owner's folders are others, and `folder` only looks one up there.
            while let Some(start) = source.find("\nimpl Owner {") {
                let end = start + source[start..].find("\n}\n").unwrap();
                source.replace_range(start..end + 2, "");
            }
            for (on, maker) in ["self", "all"]
                .iter()
                .flat_map(|on| makers.map(|m| (on, m)))
            {
                for after in source.split(&format!("{on}.{maker}(\"")).skip(1) {
                    let name = after.split('"').next().unwrap().to_owned();
                    assert!(names.insert(name.clone()), "{name:?} again in {file:?}");
                }
            }
        }
        assert!(names.len() > 30, "{names:?}");
    }
}

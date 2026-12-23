//! How a task ended, also if it ends at once (SEC-PLAT-006, SEC-AUD-003).

use crate::cases::{All, outcome};
use crate::machine::{Asked, LIMITS, Outcome, Ran, at, field, group, want};
use serde_json::{Value, json};
use std::fs;
use std::hint::spin_loop;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{available_parallelism, scope, sleep};
use std::time::{Duration, Instant};
use zcage_launcher::helper::End;
use zcage_protocol::message::Ending;

/// 128 and 2 are also what `runsc` and a crashed Sentry end with, and 137 and 139
/// what a shell says for two signals.
const CODES: [u8; 8] = [0, 1, 2, 7, 128, 137, 139, 255];
/// SIGABRT, from `abort`. On Linux the first process of a namespace would survive
/// it. gVisor protects that process only with `--signal-unkillable-policy=linux`.
const ABORTED: u8 = 6;
const OLD_WAY: &[&str] = &["old-way", "late=1"];
const VERY_LATE: &[&str] = &["late=10"];
/// The Sentry waits for 15 seconds.
const TOO_LATE: &[&str] = &["late=20"];

/// What the helper said after `what`.
fn said<'a>(ran: &'a Ran, what: &str) -> &'a str {
    let line = ran.log.lines().find_map(|l| {
        let rest = l.strip_prefix("helper: ")?;
        rest.strip_prefix(what)?.strip_prefix(": ")
    });
    line.unwrap_or("nothing")
}

/// The record of the end says the same as the launcher was told.
fn recorded(ran: &Ran, status: &Value, cause: &Value) -> Outcome<()> {
    let body = &outcome(&ran.records).ok_or("no outcome")?["body"];
    let same = body["exit_status"]["value"] == *status && body["cause"]["value"] == *cause;
    want(same, format!("the record says {body}"))
}

fn exited(ran: &Ran, code: u8) -> Outcome<()> {
    let so = matches!(ran.end, End::Ended(Ending::Exited(c)) if c == code);
    want(so, format!("{:?} and not {code}", ran.end))?;
    let status = json!({ "kind": "exit_code", "code": code });
    recorded(ran, &status, &json!("workload_exit"))
}

fn unknown(ran: &Ran) -> Outcome<()> {
    want(
        matches!(ran.end, End::Ended(Ending::Unknown)),
        format!("{:?} and not unknown", ran.end),
    )?;
    recorded(ran, &Value::Null, &Value::Null)
}

/// The Sentry of the only sandbox: the Sentry's user, and the first process of its
/// namespace.
fn sentry() -> Outcome<String> {
    let list = group("sandbox")?.join("cgroup.procs");
    let list = at("the processes", fs::read_to_string(list))?;
    let user = zcage_helper::identity::SENTRY.to_string();
    let is_it = |id: &&str| {
        let status = fs::read_to_string(format!("/proc/{id}/status")).unwrap_or_default();
        let first = field(&status, "NSpid").split(' ').next_back() == Some("1");
        first && field(&status, "Uid").split(' ').next() == Some(&user)
    };
    let found: Vec<&str> = list.lines().filter(is_it).collect();
    let [only] = found[..] else {
        return Err(format!("{} Sentries", found.len()));
    };
    Ok(only.to_owned())
}

impl All {
    /// One launch with these changes in the helper.
    fn with(&mut self, changes: &[&'static str], folder: &Path, command: &[&str]) -> Outcome<Ran> {
        self.machine.trial = changes.to_vec();
        let ran = self.launch(&Asked::new(folder, command), || ());
        self.machine.trial.clear();
        ran
    }

    pub fn statuses(&mut self) -> Outcome<()> {
        let folder = self.folder("status")?;
        // `short_tasks` asks very late more often.
        for (name, changes, times, kept) in [
            ("status.old-way-loses-it", OLD_WAY, 5, false),
            ("status.kept-at-once", &[], 5, true),
            ("status.kept-after-1s", &["late=1"], 5, true),
            ("status.kept-after-10s", VERY_LATE, 1, true),
            ("status.too-late-is-unknown", TOO_LATE, 1, false),
        ] {
            let seen = self.asked_late(&folder, changes, times, kept)?;
            self.case(name, seen);
        }

        let mut wrong = Vec::new();
        for code in CODES {
            let ran = self.with(&[], &folder, &["/probe", &format!("exit={code}")])?;
            wrong.extend(exited(&ran, code).err());
        }
        let exact = want(wrong.is_empty(), wrong.join("; "));
        self.case("status.exact", exact.map(|()| format!("{CODES:?}")));

        let ran = self.with(&[], &folder, &["/probe", "abort"])?;
        let signal = want(
            matches!(ran.end, End::Ended(Ending::Signalled(ABORTED))),
            format!("{:?}", ran.end),
        )
        .and_then(|()| {
            let status = json!({ "kind": "signal", "signal": ABORTED, "core_dumped": false });
            recorded(&ran, &status, &json!("workload_exit"))
        });
        let signal = signal.map(|()| format!("signal {ABORTED}"));
        self.case("status.signal", signal);

        let ran = self.with(&["start-fails"], &folder, &["/probe", "exit=7"])?;
        let start = exited(&ran, 7)
            .and_then(|()| want(said(&ran, "start") == "failed", "the start did not fail"));
        self.case("status.start-fails", start.map(|()| "7".to_owned()));

        let since = Instant::now();
        let ran = self.with(&["keep-open"], &folder, &["/probe", "exit=7"])?;
        let took = since.elapsed();
        let open = exited(&ran, 7).and_then(|()| {
            let there = said(&ran, "the sandbox");
            want(there.starts_with("still there"), there)?;
            want(took < Duration::from_secs(13), format!("it took {took:?}"))?;
            Ok(format!("7, and the sandbox was ended after {took:?}"))
        });
        self.case("status.connection-left-open", open);

        let ran = self.with(&[], &folder, &["/probe", "leave=60", "exit=7"])?;
        let first = exited(&ran, 7).and_then(|()| {
            want(
                ran.stdout.contains("leave: started"),
                format!("{:?}", ran.stdout),
            )?;
            let there = said(&ran, "the sandbox");
            want(there.starts_with("gone"), there)?;
            Ok(format!("7, and the sandbox was {there}"))
        });
        self.case("status.others-still-run", first);

        self.machine.trial = vec!["late=8"];
        let mut asked = Asked::new(&folder, &["/probe", "exit=0"]);
        asked.limits.wall_ms = 5_000;
        let ran = self.launch(&asked, || ())?;
        self.machine.trial.clear();
        let limit = matches!(ran.end, End::Ended(Ending::TimeLimit));
        let limit = want(limit, format!("{:?}", ran.end))
            .and_then(|()| recorded(&ran, &Value::Null, &json!("cancelled")));
        self.case(
            "status.after-the-limit",
            limit.map(|()| "time limit".to_owned()),
        );

        let ended = self.sentry_killed(&folder, &["late=6"], &["/probe", "env", "exit=0"])?;
        self.case("status.sentry-killed-before", ended);
        let ended = self.sentry_killed(&folder, &[], &["/probe", "env", "wait=60"])?;
        self.case("status.sentry-killed-while-asked", ended);

        let many = self.many(&folder, 20, &[])?;
        let seen = want(many.lost.is_empty(), many.lost.join("; "));
        self.case("status.many", seen.map(|()| many.times()));
        Ok(())
    }

    /// A task that ends at once, and a helper that asks late on purpose.
    fn asked_late(
        &mut self,
        folder: &Path,
        changes: &[&'static str],
        times: usize,
        kept: bool,
    ) -> Outcome<Outcome<String>> {
        let mut seen = Vec::new();
        let mut wrong = false;
        for _ in 0..times {
            let ran = self.with(changes, folder, &["/probe", "exit=7"])?;
            let as_wanted = if kept { exited(&ran, 7) } else { unknown(&ran) };
            wrong |= as_wanted.is_err();
            let why = as_wanted.err().unwrap_or_default();
            seen.push(format!("{:?} ({}) {why}", ran.end, said(&ran, "answer")));
        }
        let seen = seen.join(", ");
        Ok(if wrong { Err(seen) } else { Ok(seen) })
    }

    /// Ends the Sentry two seconds after the task has written something. `Err` in
    /// the inner result is a failed case.
    fn sentry_killed(
        &mut self,
        folder: &Path,
        changes: &[&'static str],
        command: &[&str],
    ) -> Outcome<Outcome<String>> {
        let root = self.machine.another();
        let killed = Mutex::new(Err("the task wrote nothing".to_owned()));
        self.machine.trial = changes.to_vec();
        let ran = self.machine.launch_and_watch(
            &Asked::new(folder, command),
            || (),
            || {
                sleep(Duration::from_secs(2));
                let done = sentry().and_then(|id| root.root(["kill", "-KILL", &id]));
                *killed.lock().unwrap() = done;
            },
        )?;
        self.machine.trial.clear();
        self.after(&ran.records, ran.helper)?;
        let killed = killed.into_inner().map_err(|e| e.to_string())?;
        Ok(killed
            .and_then(|_| unknown(&ran))
            .map(|()| format!("unknown ({})", said(&ran, "answer"))))
    }

    /// `count` launches, each with another status than the one before. All the
    /// processors are busy during the second half.
    fn many(&mut self, folder: &Path, count: usize, changes: &[&'static str]) -> Outcome<Many> {
        let mut many = Many::default();
        let idle = AtomicBool::new(true);
        let done = AtomicBool::new(false);
        let processors = at("the processors", available_parallelism())?.get();
        scope(|s| {
            for _ in 0..processors {
                s.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        if idle.load(Ordering::Relaxed) {
                            sleep(Duration::from_millis(10));
                        } else {
                            spin_loop();
                        }
                    }
                });
            }
            let mut all = || {
                for n in 0..count {
                    idle.store(n < count / 2, Ordering::Relaxed);
                    let code = CODES[n % CODES.len()];
                    let since = Instant::now();
                    let ran = self.with(changes, folder, &["/probe", &format!("exit={code}")])?;
                    many.took.push(since.elapsed());
                    if let Err(why) = exited(&ran, code) {
                        let answer = said(&ran, "answer");
                        many.lost.push(format!("launch {n}: {why} ({answer})"));
                    }
                }
                Ok(())
            };
            let result = all();
            done.store(true, Ordering::Relaxed);
            result
        })
        .map(|()| many)
    }

    /// Only the count of short tasks, and those that are asked very late. Whether no
    /// status was lost or wrong, and nothing was left.
    pub fn short_tasks(&mut self, count: usize) -> Outcome<bool> {
        let folder = self.folder("short")?;
        let many = self.many(&folder, count, &[])?;
        // To compare, today's way without any delay. It may lose some.
        let old = self.many(&folder, count.min(50), &["old-way"])?;
        let very_late = self.asked_late(&folder, VERY_LATE, 5, true)?;
        let too_late = self.asked_late(&folder, TOO_LATE, 3, false)?;
        let left = std::mem::take(&mut self.left);
        let mut text = String::new();
        let late_as_wanted = very_late.is_ok() && too_late.is_ok();
        for (name, seen) in [("10", very_late), ("20", too_late)] {
            let (Ok(seen) | Err(seen)) = seen;
            text += &format!("asked {name} seconds late: {seen}\n");
        }
        for (name, many) in [("open connection", &many), ("runsc wait", &old)] {
            let (count, lost) = (many.took.len(), many.lost.len());
            text += &format!("{name}: {count} launches, {lost} without their status\n");
            text += &format!("  {}\n", many.times());
            for lost in &many.lost {
                text += &format!("  {lost}\n");
            }
        }
        text += &format!("left after a launch: {left:?}\n");
        text += &format!("limits: {LIMITS:?}\n");
        print!("{text}");
        at(
            "the evidence",
            fs::write(self.machine.out.join("short-tasks.txt"), text),
        )?;
        Ok(late_as_wanted && many.took.len() == count && many.lost.is_empty() && left.is_empty())
    }
}

#[derive(Default)]
struct Many {
    /// With the check of what is left.
    took: Vec<Duration>,
    lost: Vec<String>,
}

impl Many {
    fn times(&self) -> String {
        let mut took = self.took.clone();
        took.sort();
        let total: Duration = took.iter().sum();
        let at = |part: usize| {
            took.get(took.len() * part / 100)
                .copied()
                .unwrap_or_default()
        };
        format!(
            "{} launches in {total:.1?}: half within {:.2?}, 95% within {:.2?}, the longest {:.2?}",
            took.len(),
            at(50),
            at(95),
            took.last().copied().unwrap_or_default(),
        )
    }
}

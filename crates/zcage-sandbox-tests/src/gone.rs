//! A launcher that is gone while its launch goes on (SEC-RES-002, SEC-AUD-005), and how long
//! each kind of end takes.
//!
//! These cases need a launcher in a process of its own. So this program starts itself again
//! as one: `as-launcher` does what the launcher does and nothing else, as the same ordinary
//! user. **Each is ended by the number that the test got when it started it.** `as-caller`
//! stands for the program that starts zcage, until there is a command that launches.

use crate::cases::{All, nothing_started, outcome};
use crate::machine::{Asked, Machine, Outcome, Unit, at, connect, group, want};
use crate::settling::{kill_helper, outcome_of};
use crate::users::LONGEST_END;
use serde_json::{Value, json};
use std::fmt::Debug;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_launcher::helper::{End, Output, WAITS, greet, launch, receive};
use zcage_launcher::inputs::{Source, send};
use zcage_protocol::message::{Ask, Ending, Reply, write_ask};
use zcage_protocol::stream::{Caps, Sender};

/// Enough for all that a launcher waits for before its task starts.
const PATIENCE: Duration = Duration::from_secs(60);
/// How often each kind of end is timed.
const TIMES: usize = 5;
/// After the last word before the start, in milliseconds. The start takes about a tenth of a
/// second, so these are before, in and after it.
const AFTER_THE_WORD: [u64; 8] = [0, 5, 20, 50, 100, 150, 250, 400];
/// After the group of the sandbox is there, in milliseconds.
const AFTER_THE_GROUP: [u64; 5] = [0, 5, 20, 50, 100];
/// After the task's first line, in milliseconds. It ends by itself about one second later.
/// The first is clearly before that and the last clearly after, so that a slow machine
/// sees both kinds of end.
const ABOUT_THE_END: [u64; 10] = [600, 900, 970, 990, 1000, 1010, 1030, 1060, 1200, 2000];
/// A large input, and how much of it `as-sender` sends before it waits. A pipe holds far
/// less, so by then the copy of a part is made.
const LARGE: usize = 8 << 20;
const SENT: usize = 4 << 20;

/// The file whose being there lets the launcher of `as-holder` say go.
pub(crate) fn go_file(folder: &Path) -> PathBuf {
    folder.with_extension("go")
}

/// `as-launcher FOLDER COMMAND...`, `as-holder ...`, `as-sender ...` or `as-caller ...`.
pub fn stand_in(word: &str, arguments: &[String]) -> Outcome<()> {
    let [folder, command @ ..] = arguments else {
        return Err("no folder".to_owned());
    };
    let command: Vec<&str> = command.iter().map(String::as_str).collect();
    match word {
        "as-launcher" => as_launcher(Path::new(folder), &command, None),
        "as-holder" => {
            let folder = Path::new(folder);
            as_launcher(folder, &command, Some(go_file(folder)))
        }
        "as-sender" => as_sender(Path::new(folder), &command),
        _ => as_caller(folder, &command),
    }
}

/// Says one line. Whoever reads it may be gone, and that changes nothing.
fn say(line: &str) {
    let mut out = io::stdout().lock();
    let _ = out
        .write_all(format!("{line}\n").as_bytes())
        .and_then(|()| out.flush());
}

/// `hold`: it says go only once this file is there. The helper waits 10 seconds for that.
fn as_launcher(folder: &Path, command: &[&str], hold: Option<PathBuf>) -> Outcome<()> {
    let (order, folders) = Machine::order(&Asked::new(folder, command))?;
    let folders: Vec<_> = folders.iter().map(|(f, o)| (f.as_fd(), o)).collect();
    let stream = connect()?;
    say("connected");
    let output = Output {
        stdout: io::stdout(),
        stderr: io::stderr(),
    };
    let told = launch(stream, WAITS, order, &folders, output, || {
        say("ready");
        let since = Instant::now();
        while hold.as_ref().is_some_and(|go| !go.exists()) && since.elapsed() < PATIENCE {
            sleep(Duration::from_millis(10));
        }
        Ok(())
    });
    say(&format!("end {:?}", told.end));
    Ok(())
}

/// Passes on `left` bytes, says `part` and then takes nothing more.
struct Part<W> {
    to: W,
    left: usize,
}

impl<W: Write> Write for Part<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.left == 0 {
            say("part");
            // The test kills it here. It gives up by itself if none does.
            sleep(PATIENCE);
            return Err(io::ErrorKind::TimedOut.into());
        }
        let written = self.to.write(&bytes[..bytes.len().min(self.left)])?;
        self.left -= written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

/// What a launcher does until it has sent a part of its input. The rest never comes.
fn as_sender(folder: &Path, command: &[&str]) -> Outcome<()> {
    let mut asked = Asked::new(folder, command);
    asked.limits.input_bytes = 2 * LARGE as u64;
    let (order, folders) = Machine::order(&asked)?;
    let name = order.granted.first().ok_or("no input")?.input.clone();
    let (input, others) = folders.first().ok_or("no folder")?;
    let stream = connect()?;
    say("connected");
    greet(&stream, Instant::now() + PATIENCE).map_err(|end| format!("{end:?}"))?;
    let order = Ask::Launch(Box::new(order));
    at("the order", write_ask(&mut &stream, &order))?;
    let answer = receive(&stream, Instant::now() + PATIENCE);
    let (reply, handles) = at("the reply", answer)?;
    want(reply == Reply::SendInput, format!("{reply:?}"))?;
    let to = handles.into_iter().next().ok_or("no handle")?;
    let mut to = Sender::new(Part {
        to: File::from(to),
        left: SENT,
    });
    let source = Source {
        name: &name,
        folder: input.as_fd(),
        others,
    };
    let mut left = Caps {
        entries: asked.limits.input_entries.into(),
        depth: 8,
        bytes: asked.limits.input_bytes,
    };
    let sent = send(&[source], &mut left, &mut to);
    Err(format!("it was not killed: {sent:?}"))
}

/// Starts a launcher and holds the pipes that it writes to.
fn as_caller(folder: &str, command: &[&str]) -> Outcome<()> {
    let mut launcher = again("as-launcher", folder, command)?;
    say(&format!("launcher {}", launcher.id()));
    let lines = launcher.stdout.take().ok_or("no output")?;
    for line in BufReader::new(lines).lines() {
        say(&at("a line", line)?);
    }
    at("the launcher", launcher.wait()).map(drop)
}

/// This program again, as another part. Its output and its errors are pipes.
fn again(word: &str, folder: &str, command: &[&str]) -> Outcome<Child> {
    let program = at("this program", std::env::current_exe())?;
    let mut other = Command::new(program);
    other.args([word, folder]).args(command);
    other.stdin(Stdio::null()).stdout(Stdio::piped());
    at("a launcher", other.stderr(Stdio::piped()).spawn())
}

/// A program that this one started, and the unit of the helper that serves it.
pub(crate) struct Running {
    child: Child,
    /// The launcher's number. It is the child's, or that of the child's child.
    launcher: u32,
    lines: BufReader<ChildStdout>,
    unit: Unit,
}

/// What is left of a launch.
pub(crate) struct Ended {
    pub(crate) log: String,
    pub(crate) helper: Option<i32>,
    pub(crate) records: Vec<Value>,
    took: Duration,
}

impl Running {
    /// The next line. The launcher gives up by itself, so this ends too.
    fn line(&mut self) -> Outcome<String> {
        let mut line = String::new();
        at("a line", self.lines.read_line(&mut line))?;
        want(!line.is_empty(), "the launcher has ended")?;
        Ok(line.trim_end().to_owned())
    }

    pub(crate) fn until(&mut self, wanted: &str) -> Outcome<()> {
        while self.line()? != wanted {}
        Ok(())
    }

    /// The launcher's last word, once it says it.
    pub(crate) fn end_line(&mut self) -> Outcome<String> {
        loop {
            let line = self.line()?;
            if line.starts_with("end ") {
                return Ok(line);
            }
        }
    }

    /// Waits for a program that ends by itself, and for the unit of its helper.
    pub(crate) fn finished(mut self) -> Outcome<Ended> {
        let since = Instant::now();
        let status = at("the launcher", self.child.wait())?;
        want(status.success(), format!("the launcher: {status:?}"))?;
        self.gone(since)
    }

    /// Ends the program that this test started, and waits for the unit of its helper.
    pub(crate) fn kill(mut self) -> Outcome<Ended> {
        let since = Instant::now();
        at("the kill", self.child.kill())?;
        at("the kill", self.child.wait())?;
        self.gone(since)
    }

    fn gone(self, since: Instant) -> Outcome<Ended> {
        // What it said is not needed any more, and nobody holds the pipes for it.
        drop((self.lines, self.child));
        let (log, helper, records) = self.unit.finish(since)?;
        Ok(Ended {
            log,
            helper,
            records,
            took: since.elapsed(),
        })
    }
}

/// How a launch ended whose launcher was killed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum How {
    /// The helper gave it up before the task could run.
    NotStarted,
    /// The helper ended the task, and says why.
    LauncherGone,
    /// The task had ended by itself.
    Itself,
}

/// Its one end, from the records. The task ends with 7 if nobody ends it. A second reason,
/// or an end that doesn't name its reason, is an error.
fn how(records: &[Value]) -> Outcome<How> {
    let body = &outcome_of(records, records)?["body"];
    let asked: Vec<&Value> = records
        .iter()
        .filter(|r| r["event_type"] == "cancellation.request")
        .collect();
    let reasons = asked.iter().map(|r| &r["body"]["trigger"]["value"]);
    let reasons: Vec<&Value> = reasons.collect();
    let one = reasons.is_empty() || reasons == [&json!("launcher_gone")];
    want(one, format!("the reasons: {reasons:?}"))?;
    let result = body["result"]["value"].as_str();
    let detail = &body["detail"]["value"];
    match (result, body["cause"]["value"].as_str()) {
        (Some("not_started"), _) => {
            want(asked.is_empty() && *detail == "launcher_gone", body)?;
            Ok(How::NotStarted)
        }
        (Some("terminated"), Some("cancelled")) => {
            let named = &body["cancellation_event_id"]["value"];
            let there = asked.iter().any(|r| r["event_id"] == *named);
            want(there && *detail == "launcher_gone", body)?;
            Ok(How::LauncherGone)
        }
        (Some("terminated"), Some("workload_exit")) => {
            let code = json!({ "kind": "exit_code", "code": 7 });
            want(body["exit_status"]["value"] == code, body)?;
            Ok(How::Itself)
        }
        _ => Err(body.to_string()),
    }
}

fn in_time(took: Duration) -> Outcome<()> {
    want(took.as_millis() < LONGEST_END, format!("it took {took:?}"))
}

/// The shortest, the middle and the longest.
fn times(took: &[Duration]) -> String {
    let mut took: Vec<u128> = took.iter().map(Duration::as_millis).collect();
    took.sort_unstable();
    let at = |n: usize| took.get(n).copied().unwrap_or_default();
    format!(
        "{} to {} ms, {} in the middle, {} times",
        at(0),
        at(took.len().saturating_sub(1)),
        at(took.len() / 2),
        took.len()
    )
}

/// How often each was seen, in the order of the tries.
fn seen(all: &[impl Debug]) -> String {
    let all: Vec<String> = all.iter().map(|how| format!("{how:?}")).collect();
    all.join(", ")
}

impl All {
    pub fn gone(&mut self) -> Outcome<()> {
        let folder = self.folder("launcher-gone")?;
        let mut killed = Vec::new();
        let copying = self.gone_copying(&folder);
        let preparing = self.gone_preparing(&folder);
        let started = self.gone_after(&folder);
        let running = self.gone_running(&folder, &mut killed);
        let ends = self.gone_at_the_end(&folder);
        let stubborn = self.with_tools(|all| all.gone_stubborn(&folder));
        let away = self.gone_without_collector(&folder);
        let caller = self.caller_gone(&folder);
        let times = self.end_times(&folder, &killed);
        for (name, seen) in [
            ("gone.while-copying", copying),
            ("gone.while-preparing", preparing),
            ("gone.after-the-start", started),
            ("gone.while-running", running),
            ("gone.at-the-end", ends),
            ("gone.ignores-signals", stubborn),
            ("gone.collector-away", away),
            ("gone.caller-only", caller),
            ("gone.times", times),
        ] {
            self.case(name, seen);
        }
        Ok(())
    }

    /// Starts `word` for `command`, up to the helper's unit.
    pub(crate) fn begin(
        &mut self,
        word: &str,
        folder: &Path,
        command: &[&str],
    ) -> Outcome<Running> {
        let place = folder.to_str().ok_or("the folder's name")?;
        let next = self.machine.next(&[])?;
        let mut child = again(word, place, command)?;
        let mut lines = BufReader::new(child.stdout.take().ok_or("no output")?);
        let mut launcher = child.id();
        let mut line = String::new();
        while line != "connected\n" {
            if let Some(number) = line.strip_prefix("launcher ") {
                launcher = at("a number", number.trim_end().parse())?;
            }
            line.clear();
            at("a line", lines.read_line(&mut line))?;
            if line.is_empty() {
                let done = at("the launcher", child.wait_with_output())?;
                return Err(String::from_utf8_lossy(&done.stderr).into_owned());
            }
        }
        Ok(Running {
            child,
            launcher,
            lines,
            unit: next.unit(launcher)?,
        })
    }

    /// Looks at what is left, and that it was in time.
    pub(crate) fn over(&mut self, ended: &Ended) -> Outcome<How> {
        self.after(&ended.records, ended.helper)?;
        in_time(ended.took)?;
        how(&ended.records)
    }

    /// In the middle of the copies: a part of a large input has arrived, and the rest
    /// never will. `folder` is the one for the launch afterwards.
    fn gone_copying(&mut self, folder: &Path) -> Outcome<String> {
        let large = self.folder("gone-large")?;
        at("a file", fs::write(large.join("large.bin"), vec![0; LARGE]))?;
        let command = ["/probe", "exit=7"];
        let mut running = self.begin("as-sender", &large, &command)?;
        running.until("part")?;
        let ended = running.kill()?;
        self.after(&ended.records, ended.helper)?;
        in_time(ended.took)?;
        nothing_started(&ended.log, &ended.records)?;
        let intent = |r: &Value| r["event_type"] == "launch.intent";
        want(!ended.records.iter().any(intent), "there is an intent")?;
        let named = ended.log.contains("result: Refused(LauncherGone");
        want(named, "the log does not say that the launcher is gone")?;
        want(!ended.log.contains("InputRefused"), "the input was blamed")?;
        let took = ended.took;
        let next = self.launch(&Asked::new(folder, &command), || ())?;
        let worked = matches!(next.end, End::Ended(Ending::Exited(7)));
        want(worked, format!("the next launch: {:?}", next.end))?;
        Ok(format!(
            "nothing started and nothing was left after {took:?}, and the next launch worked"
        ))
    }

    /// From the middle of `runsc create` on: its group is there. The kill comes at several
    /// moments after that, so that `create` is cut off in different places.
    fn gone_preparing(&mut self, folder: &Path) -> Outcome<String> {
        let mut all = Vec::new();
        for wait in AFTER_THE_GROUP {
            let command = ["/probe", "wait=60", "exit=7"];
            let running = self.begin("as-launcher", folder, &command)?;
            let deadline = Instant::now() + PATIENCE;
            while !group("sandbox").is_ok_and(|sandbox| sandbox.exists()) {
                want(Instant::now() < deadline, "no sandbox was made")?;
                sleep(Duration::from_millis(1));
            }
            sleep(Duration::from_millis(wait));
            let ended = running.kill()?;
            let helper = ended.helper;
            want(
                helper == Some(0),
                format!("the helper ended with {helper:?}"),
            )?;
            let how = self.over(&ended)?;
            want(how != How::Itself, "it ended by itself")?;
            if how == How::NotStarted {
                nothing_started(&ended.log, &ended.records)?;
            }
            all.push(how);
        }
        want(all[0] == How::NotStarted, "the first had started")?;
        Ok(seen(&all))
    }

    fn gone_after(&mut self, folder: &Path) -> Outcome<String> {
        let mut all = Vec::new();
        for wait in AFTER_THE_WORD {
            let command = ["/probe", "wait=60", "exit=7"];
            let mut running = self.begin("as-launcher", folder, &command)?;
            running.until("ready")?;
            sleep(Duration::from_millis(wait));
            let how = self.over(&running.kill()?)?;
            want(how != How::Itself, "it ended by itself")?;
            all.push(how);
        }
        want(all.contains(&How::LauncherGone), "none had started")?;
        Ok(seen(&all))
    }

    /// Once the task has written something. A process that it started runs too.
    fn gone_running(&mut self, folder: &Path, took: &mut Vec<Duration>) -> Outcome<String> {
        for _ in 0..TIMES {
            let command = ["/probe", "leave=60", "wait=60", "exit=7"];
            let mut running = self.begin("as-launcher", folder, &command)?;
            running.until("leave: started")?;
            let ended = running.kill()?;
            let how = self.over(&ended)?;
            want(how == How::LauncherGone, format!("{how:?}"))?;
            took.push(ended.took);
        }
        Ok(format!(
            "cancelled for launcher_gone, with the record that says so: {}",
            times(took)
        ))
    }

    fn gone_at_the_end(&mut self, folder: &Path) -> Outcome<String> {
        let mut all = Vec::new();
        for wait in ABOUT_THE_END {
            let command = ["/probe", "leave=0", "wait=1", "exit=7"];
            let mut running = self.begin("as-launcher", folder, &command)?;
            running.until("leave: started")?;
            sleep(Duration::from_millis(wait));
            let how = self.over(&running.kill()?)?;
            want(how != How::NotStarted, "it was not started")?;
            all.push(how);
        }
        want(all.contains(&How::Itself), "none ended by itself")?;
        want(all.contains(&How::LauncherGone), "none was ended")?;
        Ok(seen(&all))
    }

    /// With the image that has a shell.
    fn gone_stubborn(&mut self, folder: &Path) -> Outcome<String> {
        // A task has `PATH=/`, so each program is named in full. It says `stays` only
        // once each of the three is the program that waits.
        let script = "trap '' HUP INT QUIT TERM; \
                      for n in 1 2 3; do /usr/bin/sleep 60 & all=\"$all $!\"; done; \
                      kill -TERM $$; \
                      for child in $all; do \
                          until [[ $(< /proc/$child/comm) == sleep ]]; do \
                              kill -0 $child || exit 3; \
                          done; \
                      done; \
                      echo stays; wait; exit 7";
        let command = ["/usr/bin/bash", "-c", script];
        let mut running = self.begin("as-launcher", folder, &command)?;
        running.until("stays")?;
        let ended = running.kill()?;
        let how = self.over(&ended)?;
        want(how == How::LauncherGone, format!("{how:?}"))?;
        let took = ended.took;
        Ok(format!("ended with its three children after {took:?}"))
    }

    fn gone_without_collector(&mut self, folder: &Path) -> Outcome<String> {
        let command = ["/probe", "leave=60", "wait=60", "exit=7"];
        let mut running = self.begin("as-launcher", folder, &command)?;
        running.until("leave: started")?;
        let ended = self.machine.collector("stop").and_then(|()| running.kill());
        let mark = self.machine.mark();
        self.machine.collector("start")?;
        // The recovery has ended by now.
        let late = self.machine.since(&mark?)?;
        let left = self.machine.left()?;
        self.left.extend(left);
        let ended = ended?;
        in_time(ended.took)?;
        want(ended.helper != Some(0), "the helper ended well")?;
        want(
            outcome(&ended.records).is_none(),
            "the outcome was not late",
        )?;
        // Its session began before, and what the recovery wrote belongs to it.
        let mut records = ended.records;
        let session = records.first().ok_or("no records")?["producer"]["epoch"].clone();
        let theirs = |r: &Value| r["producer"]["epoch"] == session;
        records.extend(late.into_iter().filter(theirs));
        let how = how(&records)?;
        want(how == How::LauncherGone, format!("{how:?}"))?;
        self.records.push(records);
        let took = ended.took;
        Ok(format!(
            "ended after {took:?}. The records waited, and came with the collector's next start"
        ))
    }

    /// **The program that started the launcher is gone, and the launcher isn't.** Its pipes
    /// are closed, so whatever the launcher writes from then on fails.
    fn caller_gone(&mut self, folder: &Path) -> Outcome<String> {
        let command = ["/probe", "leave=0", "wait=3", "ids", "env", "exit=7"];
        let mut running = self.begin("as-caller", folder, &command)?;
        running.until("leave: started")?;
        let launcher = Path::new("/proc").join(running.launcher.to_string());
        want(
            running.launcher != running.child.id(),
            "no launcher of its own",
        )?;
        let since = Instant::now();
        at("the kill", running.child.kill())?;
        at("the kill", running.child.wait())?;
        want(launcher.exists(), "the launcher went with it")?;
        // It gives up by itself, so this ends.
        while launcher.exists() {
            want(since.elapsed() < PATIENCE, "the launcher did not end")?;
            sleep(Duration::from_millis(5));
        }
        let lasted = since.elapsed();
        let ended = running.gone(Instant::now())?;
        in_time(ended.took)?;
        self.after(&ended.records, ended.helper)?;
        let how = how(&ended.records)?;
        want(how == How::Itself, format!("{how:?}"))?;
        want(
            lasted > Duration::from_secs(2),
            format!("only {lasted:?} after it"),
        )?;
        Ok(format!(
            "exit code 7 in the records, {lasted:?} after the caller was killed"
        ))
    }

    /// The other two kinds of end, beside those in `killed`. Each from the end of the program
    /// that is gone first, until its helper, stop command, unit and groups are gone.
    fn end_times(&mut self, folder: &Path, killed: &[Duration]) -> Outcome<String> {
        let (mut normal, mut helpers) = (Vec::new(), Vec::new());
        for _ in 0..TIMES {
            let mut running = self.begin("as-launcher", folder, &["/probe", "ids", "exit=7"])?;
            running.until("end Ended(Exited(7))")?;
            at("the launcher", running.child.wait())?;
            let ended = running.gone(Instant::now())?;
            let how = self.over(&ended)?;
            want(how == How::Itself, format!("{how:?}"))?;
            normal.push(ended.took);

            let command = ["/probe", "leave=60", "wait=60"];
            let mut running = self.begin("as-launcher", folder, &command)?;
            running.until("leave: started")?;
            let since = Instant::now();
            kill_helper(&self.machine)?;
            running.until("end Lost { started: true }")?;
            at("the launcher", running.child.wait())?;
            let ended = running.gone(since)?;
            want(ended.helper.is_none(), "the helper was not killed")?;
            self.records.push(ended.records);
            let left = self.machine.left()?;
            want(left.is_empty(), left.join("; "))?;
            in_time(ended.took)?;
            helpers.push(ended.took);
        }
        want(killed.len() == TIMES, "not every launcher was timed")?;
        Ok(format!(
            "normal end: {}. Launcher killed: {}. Helper killed: {}",
            times(&normal),
            times(killed),
            times(&helpers)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: &str, phase: &str, id: &str, body: Value) -> Value {
        json!({
            "event_type": kind, "phase": phase, "event_id": id, "body": body,
            "producer": { "epoch": "s" },
        })
    }

    fn intent() -> Value {
        record("launch.intent", "intent", "1", json!({}))
    }

    fn asked(trigger: &str) -> Value {
        let body = json!({ "trigger": { "value": trigger } });
        record("cancellation.request", "progress", "2", body)
    }

    fn ended(result: &str, cause: &str, detail: &str, of: &str) -> Value {
        let body = json!({
            "result": { "value": result }, "cause": { "value": cause },
            "detail": { "value": detail }, "cancellation_event_id": { "value": of },
            "exit_status": { "value": { "kind": "exit_code", "code": 7 } },
        });
        record("execution.outcome", "outcome", "3", body)
    }

    #[test]
    fn a_launch_has_one_end_and_one_reason_at_most() {
        let gone = "launcher_gone";
        let cancelled = || ended("terminated", "cancelled", gone, "2");
        let itself = || ended("terminated", "workload_exit", "-", "-");
        let never = || ended("not_started", "setup_failed", gone, "-");
        for (records, wanted) in [
            (vec![intent(), asked(gone), cancelled()], How::LauncherGone),
            (vec![intent(), itself()], How::Itself),
            // It was asked for, and the task was faster.
            (vec![intent(), asked(gone), itself()], How::Itself),
            (vec![intent(), never()], How::NotStarted),
        ] {
            assert_eq!(how(&records), Ok(wanted));
        }
        for wrong in [
            vec![intent()],
            vec![intent(), itself(), itself()],
            vec![intent(), cancelled()],
            vec![intent(), asked("wall_time_limit"), cancelled()],
            vec![intent(), asked("wall_time_limit"), itself()],
            vec![intent(), asked(gone), asked(gone), cancelled()],
            vec![intent(), asked(gone), asked("wall_time_limit"), cancelled()],
            vec![
                intent(),
                asked(gone),
                ended("terminated", "cancelled", gone, "9"),
            ],
            vec![
                intent(),
                asked(gone),
                ended("terminated", "cancelled", "wall_ms", "2"),
            ],
            vec![intent(), asked(gone), never()],
            vec![
                intent(),
                ended("not_started", "setup_failed", "expired", "-"),
            ],
            vec![intent(), ended("unresolved", "-", "-", "-")],
        ] {
            assert!(how(&wrong).is_err(), "{wrong:?}");
        }
    }
}

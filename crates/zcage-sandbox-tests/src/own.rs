//! A user's questions about their own launches and their stop of one, with a real one
//! (SEC-PLAT-007, SEC-AUTH-002, SEC-RES-002).

use crate::cases::{All, nothing_started, outcome, watched_until_gone};
use crate::gone::go_file;
use crate::machine::{Asked, Instead, Machine, Outcome, at, unit_ended, unit_logs, want};
use crate::peers::uuid;
use crate::users::{LONGEST_END, MEMBER, NO_GROUP, as_user, number_of, socket_of};
use serde_json::Value;
use std::fs;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::{Duration, Instant};
use zcage_launcher::helper::{End, Output, WAITS, ended, launch, list, stop};
use zcage_protocol::message::own::{Answer, Fate, Listed, Question, Stage};
use zcage_protocol::message::{Ending, Reason};
use zcage_protocol::time::TO_ANSWER;

impl All {
    pub fn own(&mut self) -> Outcome<()> {
        let folder = self.folder("own")?;
        let command = ["/probe", "leave=60", "wait=60", "exit=7"];
        let mut running = self.begin("as-launcher", &folder, &command)?;
        running.until("leave: started")?;

        let (seen, id) = match self.own_running(&folder) {
            Ok((seen, id)) => (Ok(seen), Some(id)),
            Err(e) => (Err(e), None),
        };
        self.case("own.running-launch", seen);
        let other = match id {
            Some(id) => self.own_of_another(id),
            None => Err("there is no ID to ask about".to_owned()),
        };
        self.case("own.launch-of-another", other);

        let gone = running.kill()?;
        self.over(&gone)?;
        let over = match id {
            Some(id) => self.own_over(&folder, id, &gone.records),
            None => Err("there is no ID to ask about".to_owned()),
        };
        self.case("own.launch-over", over);
        let preparing = self.stop_preparing();
        self.case("own.stop-while-preparing", preparing);
        let last = self.stop_at_the_last_look();
        self.case("own.stop-before-start", last);
        let stopped = self.stop_running();
        self.case("own.stop-while-running", stopped);
        let slow = self.stop_slow_record();
        self.case("own.stop-while-record-slow", slow);
        Ok(())
    }

    /// One question on a connection of its own, and the end of the helper that answered.
    fn question(&mut self, asked: Question) -> Outcome<Answer> {
        let helper = self.machine.helper(&[])?;
        let stream = at("the socket", helper.stream.try_clone())?;
        let answer = match asked {
            Question::List => list(stream, TO_ANSWER),
            Question::Ended(id) => ended(stream, id, TO_ANSWER),
            Question::Stop(id) => stop(stream, id, TO_ANSWER),
        };
        let (log, status, _) = helper.finish()?;
        want(status == Some(0), format!("{status:?}: {log}"))?;
        answer.map_err(|silent| format!("{silent:?}: {log}"))
    }

    /// The launches that are listed, if none is missing.
    fn listed(&mut self) -> Outcome<Vec<Listed>> {
        match self.question(Question::List)? {
            Answer::Listed {
                launches,
                whole: true,
            } => Ok(launches),
            other => Err(format!("{other:?}")),
        }
    }

    /// A second launch with an ID that was used. If the first one `still_runs`, what
    /// that has on the machine is not left behind by either.
    fn refused_as_used(&mut self, folder: &Path, id: u128, still_runs: bool) -> Outcome<()> {
        let (mut order, folders) = Machine::order(&Asked::new(folder, &["/probe", "exit=7"]))?;
        order.request_id = id;
        let folders: Vec<_> = folders.iter().map(|(f, o)| (f.as_fd(), o)).collect();
        let before = match still_runs {
            true => Some(self.machine.left()?),
            false => None,
        };
        let helper = self.machine.helper(&[])?;
        let stream = at("the socket", helper.stream.try_clone())?;
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let output = Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let told = launch(stream, WAITS, order, &folders, output, || Ok(()));
        let (log, status, records) = helper.finish()?;
        match before {
            None => self.after(&records, status)?,
            Some(before) => self.after_beside(before, &records, status)?,
        }
        let used = matches!(told.end, End::Refused(Reason::RequestIdUsed));
        want(used, format!("{:?}: {log}", told.end))?;
        nothing_started(&log, &records)
    }

    /// As [`All::after`], beside a launch that runs: what is new since `before` is left
    /// behind, and nothing of `before` may be gone.
    fn after_beside(
        &mut self,
        before: Vec<String>,
        records: &[serde_json::Value],
        helper: Option<i32>,
    ) -> Outcome<()> {
        self.records.push(records.to_vec());
        if helper != Some(0) {
            self.left.push(format!("the helper ended with {helper:?}"));
        }
        let (new, gone) = changed(before, self.machine.left()?);
        self.left.extend(new);
        want(
            gone.is_empty(),
            format!("gone from the running one: {gone:?}"),
        )
    }

    fn own_running(&mut self, folder: &Path) -> Outcome<(String, u128)> {
        let launches = self.listed()?;
        let [one] = &launches[..] else {
            return Err(format!("not one launch: {launches:?}"));
        };
        let running = one.stage == Stage::Running && one.started_ms.is_some();
        want(running, format!("{one:?}"))?;
        let answer = self.question(Question::Ended(one.request_id))?;
        let there = answer == Answer::There(Stage::Running);
        want(there, format!("{answer:?}"))?;
        self.refused_as_used(folder, one.request_id, true)?;
        let seen = "listed as running with its start, `ended` says running, its ID is refused";
        Ok((seen.to_owned(), one.request_id))
    }

    /// The other member, at their own socket.
    fn own_of_another(&mut self, id: u128) -> Outcome<String> {
        let member = number_of(MEMBER)?;
        let socket = socket_of(member);
        let [theirs, never] = [id, id ^ 1].map(|id| format!("{id:032x}"));
        let asked: [(&[&str], &str); 5] = [
            (&["list"], "Ok(Listed { launches: [], whole: true })\n"),
            (&["ended", &theirs], "Ok(Unknown)\n"),
            (&["ended", &never], "Ok(Unknown)\n"),
            (&["stop", &theirs], "Ok(Unknown)\n"),
            (&["stop", &never], "Ok(Unknown)\n"),
        ];
        for (words, expected) in asked {
            let before = unit_logs("")?;
            let words = [&["own", socket.as_str()], words].concat();
            let said = as_user(&self.machine, member, NO_GROUP, &words)?;
            let new = unit_logs("")?;
            let [name] = &new.difference(&before).collect::<Vec<_>>()[..] else {
                return Err(format!("not one unit: {said}"));
            };
            let (log, status) = unit_ended(name)?;
            want(status == "exited 0", format!("{status}: {log}"))?;
            want(said == expected, format!("{words:?}: {said}{log}"))?;
        }
        // Also after their stop of it.
        let answer = self.question(Question::Ended(id))?;
        let there = answer == Answer::There(Stage::Running);
        want(there, format!("the owner's: {answer:?}"))?;
        let seen = "an empty list, and `unknown` to `ended` and `stop` for the owner's ID and \
                    for one that never was";
        Ok(seen.to_owned())
    }

    fn own_over(
        &mut self,
        folder: &Path,
        id: u128,
        records: &[serde_json::Value],
    ) -> Outcome<String> {
        let intent = records.iter().find(|r| r["event_type"] == "launch.intent");
        let recorded = intent.is_some_and(|r| r["request_id"] == uuid(id));
        want(
            recorded,
            format!("another ID than {}: {records:?}", uuid(id)),
        )?;
        let launches = self.listed()?;
        want(launches.is_empty(), format!("{launches:?}"))?;
        let answer = self.question(Question::Ended(id))?;
        let gone = matches!(answer, Answer::Over(Fate::Ran(Ending::LauncherGone), _));
        want(gone, format!("{answer:?}"))?;
        self.refused_as_used(folder, id, false)?;
        Ok(format!(
            "not listed, {answer:?}, and the ID is still refused"
        ))
    }

    /// The one launch that is listed, at `stage`.
    fn only(&mut self, stage: Stage) -> Outcome<u128> {
        let launches = self.listed()?;
        match &launches[..] {
            [one] if one.stage == stage => Ok(one.request_id),
            _ => Err(format!("not one launch at {stage:?}: {launches:?}")),
        }
    }

    fn accepted(&mut self, id: u128) -> Outcome<()> {
        let answer = self.question(Question::Stop(id))?;
        want(answer == Answer::Accepted, format!("{answer:?}"))
    }

    /// SEC-RES-002: a stop before the launcher says go.
    fn stop_preparing(&mut self) -> Outcome<String> {
        let folder = self.folder("own-preparing")?;
        let mut held = self.begin("as-holder", &folder, &["/probe", "exit=7"])?;
        held.until("ready")?;
        let id = self.only(Stage::Preparing)?;
        self.accepted(id)?;
        at("the word to go", fs::write(go_file(&folder), ""))?;
        let end = held.end_line()?;
        let ran = held.finished()?;
        self.after(&ran.records, ran.helper)?;
        want(end == "end Refused(Stopped)", end)?;
        nothing_started(&ran.log, &ran.records)?;
        says_stopped(&ran.records, id, "not_started")?;
        let answer = self.question(Question::Ended(id))?;
        let over = matches!(answer, Answer::Over(Fate::NotStarted, _));
        want(over, format!("{answer:?}"))?;
        Ok(format!(
            "accepted while preparing, the launcher hears cancelled, nothing is started, \
             the records say why, and then {answer:?}"
        ))
    }

    /// SEC-RES-002: a stop after the launch's file says that the task starts, and before
    /// the last look. The helper waits there for 5 seconds.
    fn stop_at_the_last_look(&mut self) -> Outcome<String> {
        let folder = self.folder("own-last-look")?;
        self.machine.instead = Some(Instead {
            word: "slow-start",
            variables: Vec::new(),
        });
        let seen = self.stop_before_start(&folder);
        self.machine.instead = None;
        seen
    }

    fn stop_before_start(&mut self, folder: &Path) -> Outcome<String> {
        let mut running = self.begin("as-launcher", folder, &["/probe", "exit=7"])?;
        running.until("ready")?;
        let id = self.until_listed(Stage::Running)?;
        self.accepted(id)?;
        let end = running.end_line()?;
        let ran = running.finished()?;
        self.after(&ran.records, ran.helper)?;
        want(end == "end Refused(Stopped)", end)?;
        nothing_started(&ran.log, &ran.records)?;
        says_stopped(&ran.records, id, "not_started")?;
        Ok("accepted right before the start, and the task is never started".to_owned())
    }

    /// Asks until the one launch is at `stage`, for less than the helper waits.
    fn until_listed(&mut self, stage: Stage) -> Outcome<u128> {
        let since = Instant::now();
        loop {
            match self.only(stage) {
                Ok(id) => return Ok(id),
                Err(why) if since.elapsed() > Duration::from_secs(3) => return Err(why),
                Err(_) => {}
            }
        }
    }

    /// SEC-RES-002: a stop of a task that runs.
    fn stop_running(&mut self) -> Outcome<String> {
        let folder = self.folder("own-stopped")?;
        let command = ["/probe", "leave=60", "wait=60", "exit=7"];
        let mut running = self.begin("as-launcher", &folder, &command)?;
        running.until("leave: started")?;
        let id = self.only(Stage::Running)?;
        let since = Instant::now();
        self.accepted(id)?;
        let end = running.end_line()?;
        let took = since.elapsed();
        let ran = running.finished()?;
        self.after(&ran.records, ran.helper)?;
        want(end == "end Ended(Stopped)", end)?;
        let in_time = took.as_millis() < LONGEST_END;
        want(in_time, format!("it took {took:?}"))?;
        says_stopped(&ran.records, id, "terminated")?;
        let over = self.question(Question::Ended(id))?;
        let stopped = matches!(over, Answer::Over(Fate::Ran(Ending::Stopped), _));
        want(stopped, format!("{over:?}"))?;
        let again = self.question(Question::Stop(id))?;
        want(again == over, format!("a second stop: {again:?}"))?;
        let launches = self.listed()?;
        want(launches.is_empty(), format!("{launches:?}"))?;
        Ok(format!(
            "accepted while it runs, over after {took:?}, the records say why, and `ended` \
             and a second `stop` say {over:?}"
        ))
    }

    /// SEC-RES-002: the same while the helper's write of the record of the start takes
    /// 20 seconds, as on a slow disk. **Only the helper's own write is held up,** and no
    /// real disk hangs.
    fn stop_slow_record(&mut self) -> Outcome<String> {
        let folder = self.folder("own-slow")?;
        self.machine.instead = Some(Instead {
            word: "slow-record",
            variables: Vec::new(),
        });
        let seen = self.stop_held_up(&folder);
        self.machine.instead = None;
        seen
    }

    fn stop_held_up(&mut self, folder: &Path) -> Outcome<String> {
        /// A second until the helper looks, and what a busy machine may add.
        const GONE_BY: Duration = Duration::from_secs(5);
        let command = ["/probe", "leave=60", "wait=60", "exit=7"];
        let since = Instant::now();
        let mut running = self.begin("as-launcher", folder, &command)?;
        running.until("leave: started")?;
        let id = self.only(Stage::Running)?;
        self.accepted(id)?;
        let (_, gone) = watched_until_gone()?;
        let end = running.end_line()?;
        let took = since.elapsed();
        let ran = running.finished()?;
        self.after(&ran.records, ran.helper)?;
        want(end == "end Ended(Stopped)", end)?;
        want(gone < GONE_BY, format!("the task was there for {gone:?}"))?;
        want(
            took > Duration::from_secs(20),
            format!("the helper was not held up: {took:?}"),
        )?;
        says_stopped(&ran.records, id, "terminated")?;
        Ok(format!(
            "the task was gone {gone:?} after the stop, and the helper was held up for \
             {took:?} in all"
        ))
    }
}

/// One reason, that the launch's user asked for it, and one end that names it, for the
/// launch `id`.
fn says_stopped(records: &[Value], id: u128, result: &str) -> Outcome<()> {
    let asked: Vec<&Value> = records
        .iter()
        .filter(|r| r["event_type"] == "cancellation.request")
        .collect();
    let [reason] = asked[..] else {
        return Err(format!("not one reason: {asked:?}"));
    };
    let user = format!("uid-{}", rustix::process::getuid().as_raw());
    let theirs = reason["request_id"] == uuid(id)
        && reason["body"]["trigger"]["value"] == "explicit_request"
        && reason["body"]["requested_by"]["value"] == user.as_str();
    want(theirs, reason)?;
    let body = &outcome(records).ok_or("no outcome")?["body"];
    let names_it = body["result"]["value"] == result
        && body["cause"]["value"] == "cancelled"
        && body["cancellation_event_id"]["value"] == reason["event_id"];
    want(names_it, body)
}

/// What `now` has that `before` had not, and what it lacks of that. What is there twice
/// counts twice: a process is told without its number.
fn changed(before: Vec<String>, now: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut new = now;
    let mut gone = Vec::new();
    for was in before {
        match new.iter().position(|is| *is == was) {
            Some(at) => {
                new.remove(at);
            }
            None => gone.push(was),
        }
    }
    (new, gone)
}

#[cfg(test)]
mod tests {
    use super::{changed, says_stopped, uuid};
    use serde_json::{Value, json};

    #[test]
    fn a_stop_has_one_reason_of_its_user_and_one_end_that_names_it() {
        let user = format!("uid-{}", rustix::process::getuid().as_raw());
        let reason = |trigger: &str, by: &str| {
            json!({ "event_type": "cancellation.request", "event_id": "2", "phase": "progress",
                    "request_id": uuid(7), "body": { "trigger": { "value": trigger },
                    "requested_by": { "value": by } } })
        };
        let end = |of: &str| {
            json!({ "event_type": "execution.outcome", "phase": "outcome", "body": {
                    "result": { "value": "terminated" }, "cause": { "value": "cancelled" },
                    "cancellation_event_id": { "value": of } } })
        };
        let asked = || reason("explicit_request", &user);
        let says = |records: &[Value]| says_stopped(records, 7, "terminated").is_ok();
        assert!(says(&[asked(), end("2")]));
        for records in [
            vec![end("2")],
            vec![asked()],
            vec![asked(), asked(), end("2")],
            vec![reason("launcher_gone", &user), end("2")],
            vec![reason("explicit_request", "uid-0"), end("2")],
            vec![asked(), end("3")],
        ] {
            assert!(!says(&records), "{records:?}");
        }
        assert!(says_stopped(&[asked(), end("2")], 8, "terminated").is_err());
        assert!(says_stopped(&[asked(), end("2")], 7, "not_started").is_err());
    }

    #[test]
    fn what_is_new_and_what_is_gone_count_each_one() {
        let of = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let before = of(&["a unit", "a process", "a process"]);
        let same = of(&["a process", "a unit", "a process"]);
        assert_eq!(changed(before.clone(), same), (of(&[]), of(&[])));
        let more = of(&["a unit", "a process", "a process", "a process"]);
        assert_eq!(changed(before.clone(), more), (of(&["a process"]), of(&[])));
        let other = of(&["a unit", "a process", "a file"]);
        let changes = (of(&["a file"]), of(&["a process"]));
        assert_eq!(changed(before, other), changes);
    }
}

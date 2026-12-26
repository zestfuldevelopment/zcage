//! A helper that is killed while its task runs (SEC-RES-002, SEC-AUD-005).
//!
//! Only helpers that these cases started are ended, by the number in their own unit's group.

use crate::cases::{All, outcome};
use crate::machine::{Asked, Machine, Outcome, Ran, at, group, want};
use crate::peers::split;
use crate::stores::ran_well;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use zcage_helper::launch_file::Name;
use zcage_launcher::helper::End;

/// The slots, as `find` names them for root.
const SLOTS: &str = "/run/zcage/ids";

impl All {
    pub fn settling(&mut self) -> Outcome<()> {
        let seen = self.settled_by_the_stop();
        self.case("settle.helper-killed", seen);
        let seen = self.settled_by_the_next();
        // Whatever was seen, later launches have the installed unit again.
        self.machine.unsettled = false;
        self.case("settle.by-the-next-launch", seen);
        Ok(())
    }

    /// A launch whose helper is killed once the task runs.
    fn killed(&mut self, folder: &Path) -> Outcome<(Ran, Name)> {
        let mut asked = Asked::new(folder, &["/probe", "ids", "wait=60"]);
        asked.left = None;
        let other = self.machine.another();
        let killed = Mutex::new(Err("the task wrote nothing".to_owned()));
        let ran = self.machine.launch_and_watch(
            &asked,
            || (),
            || *killed.lock().unwrap() = kill_helper(&other),
        );
        let ran = ran?;
        killed.into_inner().map_err(|e| e.to_string())??;
        let lost = matches!(ran.end, End::Lost { started: true });
        want(lost, format!("{:?}", ran.end))?;
        want(ran.helper.is_none(), "the helper was not killed")?;
        let name = Name {
            user: rustix::process::getuid().as_raw(),
            request_id: ran.order.request_id,
        };
        Ok((ran, name))
    }

    fn settled_by_the_stop(&mut self) -> Outcome<String> {
        let folder = self.folder("helper-killed")?;
        let (ran, name) = self.killed(&folder)?;
        let left = self.machine.left()?;
        want(left.is_empty(), left.join("; "))?;
        let said = format!("helper: settle: {}: Over", name.text());
        want(ran.log.contains(&said), &ran.log)?;
        lost_outcome(&ran, &ran)?;
        self.records.push(ran.records);
        Ok("the launcher is told that it is lost. The stop command leaves nothing and writes how it ended as unknown".to_owned())
    }

    /// The same, and the stop command does nothing either.
    fn settled_by_the_next(&mut self) -> Outcome<String> {
        let folder = self.folder("next-settles")?;
        self.machine.unsettled = true;
        let killed = self.killed(&folder);
        self.machine.unsettled = false;
        let (ran, name) = killed?;
        want(outcome(&ran.records).is_none(), "it has an outcome already")?;
        // systemd has ended every process, and the slot is all that is there.
        let slots = self.machine.root(["find", SLOTS, "-mindepth", "1"])?;
        let left = self.machine.left()?;
        let one = slots.lines().count() == 1 && left == [format!("a file: {}", slots.trim_end())];
        want(one, format!("{slots:?}, {left:?}"))?;

        let mut next = self
            .machine
            .launch(&Asked::new(&folder, &["/probe", "ids"]), || ())?;
        let said = format!("helper: settled: {}: Over", name.text());
        want(next.log.contains(&said), &next.log)?;
        lost_outcome(&next, &ran)?;
        let (late, own) = split(&next.records, &ran.order);
        // Its session begins before the second launch, so what came late has no intent.
        want(late.is_empty(), "the intent came twice")?;
        next.records = split(&own, &next.order).0;
        ran_well(&next)?;
        self.after(&next.records, next.helper)?;
        Ok("only its slot is left. The next launch gives it back, writes how it ended as unknown, and then runs its own task".to_owned())
    }
}

/// The outcome of the launch `of` in `during` says that it ended, and that how is unknown.
fn lost_outcome(during: &Ran, of: &Ran) -> Outcome<()> {
    let body = &outcome_of(&during.records, &of.records)?["body"];
    want(is_lost(body), body)
}

/// It ended, neither its cause nor its exit status is known, and nobody asked for it. A
/// record leaves out what is not known and gives a reason. It never has the word as a value.
fn is_lost(body: &Value) -> bool {
    let absent = |reason: &str| json!({ "status": "absent", "reason": reason });
    body["result"]["value"] == "terminated"
        && body["cause"] == absent("unknown")
        && body["exit_status"] == absent("unknown")
        && body["cancellation_event_id"] == absent("not_applicable")
}

/// The one outcome among `records` that has the session of the intent in `launch`.
pub fn outcome_of<'a>(records: &'a [Value], launch: &[Value]) -> Outcome<&'a Value> {
    let intent = launch.iter().find(|r| r["phase"] == "intent");
    let session = &intent.ok_or("no intent")?["producer"]["epoch"];
    let is_theirs = |r: &&Value| r["phase"] == "outcome" && r["producer"]["epoch"] == *session;
    let mut theirs = records.iter().filter(is_theirs);
    match (theirs.next(), theirs.next()) {
        (Some(last), None) => Ok(last),
        (None, _) => Err("no outcome".to_owned()),
        _ => Err("two outcomes".to_owned()),
    }
}

pub fn kill_helper(root: &Machine) -> Outcome<()> {
    let list = group("helper")?.join("cgroup.procs");
    let helper = at("the helper", fs::read_to_string(list))?;
    let mut lines = helper.lines();
    let (Some(helper), None) = (lines.next(), lines.next()) else {
        return Err(format!("not one helper: {helper:?}"));
    };
    root.root(["kill", "-KILL", helper]).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use zcage_audit_collector::records::{self, Received, Socket};
    use zcage_protocol::message::Label;
    use zcage_protocol::message::audit::{self, Event, Launched, Said};

    /// The body of the record that the collector itself makes of an outcome.
    fn recorded(outcome: audit::Outcome) -> Value {
        let label = |text: &str| Label::new(text).unwrap();
        let launch = Launched {
            request_id: 1,
            caller: 1001,
            parent: Some(2),
            workload: 3,
            sandbox: 4,
            gvisor: label("release-20261222.0"),
            policy_revision: [5; 32],
            rules: vec![label("rule-read")],
        };
        let said = Said {
            event_id: 6,
            epoch: 7,
            sequence: 4,
            at: Duration::from_secs(1_800_000_009),
            event: Event::Outcome {
                launch,
                intent: 8,
                outcome,
            },
        };
        let from = Received {
            socket: Socket::Helper,
            sender: 0,
            at: said.at,
            log_position: 9,
            host: &label("host"),
            arch: "x86_64",
            member: None,
        };
        records::record(&said, &from).unwrap()["body"].clone()
    }

    #[test]
    fn only_an_end_that_nobody_saw_is_lost() {
        let started = Duration::from_secs(1_800_000_000);
        let ended = started + Duration::from_secs(5);
        let lost = recorded(audit::Outcome::Unknown { started, ended });
        assert!(is_lost(&lost), "{lost}");
        for other in [
            audit::Outcome::NotStarted(None),
            audit::Outcome::Exited {
                started,
                ended,
                code: 0,
            },
            audit::Outcome::Signalled {
                started,
                ended,
                signal: 9,
                core_dumped: false,
            },
            audit::Outcome::TimeLimit {
                started,
                ended,
                cancellation: None,
            },
            audit::Outcome::Unresolved {
                started,
                cancellation: None,
            },
        ] {
            let body = recorded(other);
            assert!(!is_lost(&body), "{body}");
        }
        // Each of the four is looked at.
        let parts = ["result", "cause", "exit_status", "cancellation_event_id"];
        for part in parts {
            let mut body = lost.clone();
            body[part] = json!({ "status": "present", "value": "unknown" });
            assert!(!is_lost(&body), "{part}");
        }
    }

    #[test]
    fn an_outcome_counts_only_for_the_launch_that_it_belongs_to() {
        let record = |phase: &str, session: &str| json!({ "phase": phase, "producer": { "epoch": session } });
        let launch = [record("none", "a"), record("intent", "a")];
        let (ours, other) = (record("outcome", "a"), record("outcome", "b"));
        let found = |records: &[Value]| outcome_of(records, &launch).cloned();
        assert_eq!(found(&[other.clone(), ours.clone()]).unwrap(), ours);
        assert_eq!(
            found(&[other, record("intent", "a")]).unwrap_err(),
            "no outcome"
        );
        assert_eq!(found(&[ours.clone(), ours]).unwrap_err(), "two outcomes");
        assert_eq!(outcome_of(&[], &[]).unwrap_err(), "no intent");
    }
}

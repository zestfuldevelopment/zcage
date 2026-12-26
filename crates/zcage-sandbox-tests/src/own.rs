//! A user's questions about their own launches, with a real one (SEC-PLAT-007,
//! SEC-AUTH-002).

use crate::cases::{All, nothing_started};
use crate::machine::{Asked, Machine, Outcome, at, unit_ended, unit_logs, want};
use crate::peers::uuid;
use crate::users::{MEMBER, NO_GROUP, as_user, number_of, socket_of};
use std::os::fd::AsFd;
use std::path::Path;
use zcage_launcher::helper::{End, Output, WAITS, ended, launch, list};
use zcage_protocol::message::own::{Answer, Fate, Listed, Stage};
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
        Ok(())
    }

    /// One question on a connection of its own, and the end of the helper that answered.
    fn question(&mut self, about: Option<u128>) -> Outcome<Answer> {
        let helper = self.machine.helper(&[])?;
        let stream = at("the socket", helper.stream.try_clone())?;
        let answer = match about {
            Some(id) => ended(stream, id, TO_ANSWER),
            None => list(stream, TO_ANSWER),
        };
        let (log, status, _) = helper.finish()?;
        want(status == Some(0), format!("{status:?}: {log}"))?;
        answer.map_err(|silent| format!("{silent:?}: {log}"))
    }

    /// The launches that are listed, if none is missing.
    fn listed(&mut self) -> Outcome<Vec<Listed>> {
        match self.question(None)? {
            Answer::Listed {
                launches,
                whole: true,
            } => Ok(launches),
            other => Err(format!("{other:?}")),
        }
    }

    /// A second launch with an ID that was used.
    fn refused_as_used(&mut self, folder: &Path, id: u128) -> Outcome<()> {
        let (mut order, folders) = Machine::order(&Asked::new(folder, &["/probe", "exit=7"]))?;
        order.request_id = id;
        let folders: Vec<_> = folders.iter().map(|(f, o)| (f.as_fd(), o)).collect();
        let helper = self.machine.helper(&[])?;
        let stream = at("the socket", helper.stream.try_clone())?;
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let output = Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let told = launch(stream, WAITS, order, &folders, output, || Ok(()));
        let (log, status, records) = helper.finish()?;
        self.after(&records, status)?;
        let used = matches!(told.end, End::Refused(Reason::RequestIdUsed));
        want(used, format!("{:?}: {log}", told.end))?;
        nothing_started(&log, &records)
    }

    fn own_running(&mut self, folder: &Path) -> Outcome<(String, u128)> {
        let launches = self.listed()?;
        let [one] = &launches[..] else {
            return Err(format!("not one launch: {launches:?}"));
        };
        let running = one.stage == Stage::Running && one.started_ms.is_some();
        want(running, format!("{one:?}"))?;
        let answer = self.question(Some(one.request_id))?;
        let there = answer == Answer::There(Stage::Running);
        want(there, format!("{answer:?}"))?;
        self.refused_as_used(folder, one.request_id)?;
        let seen = "listed as running with its start, `ended` says running, its ID is refused";
        Ok((seen.to_owned(), one.request_id))
    }

    /// The other member, at their own socket.
    fn own_of_another(&mut self, id: u128) -> Outcome<String> {
        let member = number_of(MEMBER)?;
        let socket = socket_of(member);
        let [theirs, never] = [id, id ^ 1].map(|id| format!("{id:032x}"));
        let asked: [(&[&str], &str); 3] = [
            (&["list"], "Ok(Listed { launches: [], whole: true })\n"),
            (&["ended", &theirs], "Ok(Unknown)\n"),
            (&["ended", &never], "Ok(Unknown)\n"),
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
        let answer = self.question(Some(id))?;
        let there = answer == Answer::There(Stage::Running);
        want(there, format!("the owner's: {answer:?}"))?;
        Ok("an empty list, and `unknown` for the owner's ID and for one that never was".to_owned())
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
        let answer = self.question(Some(id))?;
        let gone = matches!(answer, Answer::Over(Fate::Ran(Ending::LauncherGone), _));
        want(gone, format!("{answer:?}"))?;
        self.refused_as_used(folder, id)?;
        Ok(format!(
            "not listed, {answer:?}, and the ID is still refused"
        ))
    }
}

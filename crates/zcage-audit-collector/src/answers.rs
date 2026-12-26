//! What the collector can tell a user about that user's own records
//! (SEC-AUD-004): how far a request got, and which sessions are complete.
//!
//! It is built from records as they are stored, so it says the same after a
//! restart. A user's records are those that the user's own launcher sent, and
//! those that the helper says the user ordered. What another user sends never
//! shows, whatever IDs it names.
//!
//! A session is judged as the check of a copy judges it, and an intent without
//! an outcome or an event ID with two records counts against it too.
//!
//! An answer takes a bounded amount of work, however much is stored.

use serde_json::Value;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zcage_protocol::message::audit::{Checked, Found, LISTED_MAX, Listed, Standing, State};

/// The helper runs as root.
const HELPER: u32 = 0;

/// The most sessions that are looked at for one request. Two hold its records:
/// the launcher's and the helper's. With more than this, it is not whole.
const RUNS_OF_A_REQUEST: usize = 8;

/// The records of one run of a producer.
#[derive(Default)]
struct Run {
    epoch: u128,
    helpers: bool,
    /// The users whose records it holds.
    users: BTreeSet<u32>,
    /// The sequence numbers that records have, as ranges from start to end that
    /// do not touch.
    has: BTreeMap<u64, u64>,
    /// The lowest sequence number of a closing record.
    close: Option<u64>,
    /// Intents of this run that no outcome names.
    open: u64,
    /// Two records share a sequence number or an event ID.
    shared: bool,
}

impl Run {
    fn take(&mut self, sequence: u64) {
        let before = self.has.range(..=sequence).next_back();
        let mut range = (sequence, sequence);
        if let Some((&start, &end)) = before {
            if end >= sequence {
                self.shared = true;
                return;
            }
            if end + 1 == sequence {
                range.0 = start;
            }
        }
        if let Some(end) = self.has.remove(&sequence.saturating_add(1)) {
            range.1 = end;
        }
        self.has.insert(range.0, range.1);
    }

    fn state(&self) -> State {
        let whole = self.has.len() == 1 && self.has.contains_key(&1);
        let last = self.has.last_key_value().map_or(0, |(_, &end)| end);
        let after_close = self.close.is_some_and(|close| last > close);
        match self.close {
            _ if self.shared || !whole || after_close => State::Damaged,
            None => State::NoEnd,
            Some(_) if self.open > 0 => State::Open,
            Some(_) => State::Complete,
        }
    }
}

/// What is stored of one request of one user.
#[derive(Default)]
struct Known {
    decided: bool,
    refused: bool,
    /// The helper has an intent, or something that follows one.
    launched: bool,
    ended: Option<Standing>,
    /// Two records say that it ended in two ways.
    disputed: bool,
    runs: BTreeSet<usize>,
    /// More sessions hold its records than are looked at.
    more_runs: bool,
}

/// The runs of one user, in the order that they were first seen.
#[derive(Default)]
struct Theirs {
    all: BTreeSet<usize>,
    incomplete: BTreeSet<usize>,
}

enum Intent {
    /// No outcome names it. The run that it is in.
    Open(usize),
    Ended,
}

#[derive(Default)]
pub(crate) struct Answers {
    /// The store showed a loss when it was opened.
    pub(crate) lost: bool,
    runs: Vec<Run>,
    /// By sender, producer and epoch, which is how a copy tells runs apart.
    found: HashMap<(u32, String, u128), usize>,
    /// Where each event ID of a sender was seen first.
    events: HashMap<(u32, u128), usize>,
    /// By sender and the intent's event ID.
    intents: HashMap<(u32, u128), Intent>,
    requests: HashMap<(u32, u128), Known>,
    users: HashMap<u32, Theirs>,
}

impl Answers {
    /// `record`, from `sender`, is stored, and was not before.
    pub(crate) fn note(&mut self, sender: u32, record: &Value) {
        let producer = &record["producer"];
        // Nobody asks about the collector's own session.
        if producer["role"] == "collector" {
            return;
        }
        let (Some(name), Some(epoch), Some(sequence), Some(event_id)) = (
            producer["id"].as_str(),
            producer["epoch"].as_str().and_then(number),
            producer["sequence"].as_u64(),
            record["event_id"].as_str().and_then(number),
        ) else {
            return;
        };
        let helpers = producer["role"] != "launcher";
        let key = (sender, name.to_owned(), epoch);
        let at = *self.found.entry(key).or_insert_with(|| {
            self.runs.push(Run {
                epoch,
                helpers,
                ..Run::default()
            });
            self.runs.len() - 1
        });
        self.runs[at].take(sequence);
        let kind = record["event_type"].as_str().unwrap_or_default();
        if kind == "producer.epoch_closed" {
            let close = &mut self.runs[at].close;
            *close = Some(close.map_or(sequence, |c| c.min(sequence)));
        }
        let mut changed = BTreeSet::from([at]);
        match self.events.entry((sender, event_id)) {
            Entry::Vacant(new) => {
                new.insert(at);
            }
            // It was there, so two records have this ID.
            Entry::Occupied(first) => {
                let first = *first.get();
                self.runs[first].shared = true;
                self.runs[at].shared = true;
                changed.insert(first);
            }
        }
        match kind {
            "launch.intent" => self.intend(sender, event_id, at),
            "execution.outcome" => {
                let intent = record["intent_event_id"].as_str().and_then(number);
                if let Some(intent) = intent
                    && let Some(Intent::Open(of)) =
                        self.intents.insert((sender, intent), Intent::Ended)
                {
                    self.runs[of].open -= 1;
                    changed.insert(of);
                }
            }
            _ => {}
        }
        // A launcher's session is its user's from the start. The helper's holds
        // a user's records once one of them says whose order it was.
        let user = match sender {
            HELPER => record["who"]["caller"]["value"]["id"]
                .as_str()
                .and_then(|id| id.strip_prefix("uid-")?.parse().ok()),
            user => Some(user),
        };
        if let Some(user) = user {
            self.runs[at].users.insert(user);
            self.users.entry(user).or_default().all.insert(at);
            if let Some(request) = record["request_id"].as_str().and_then(number) {
                self.tell(user, request, at, sender, record);
            }
        }
        for run in changed {
            let complete = self.runs[run].state() == State::Complete;
            for user in &self.runs[run].users {
                let theirs = self.users.entry(*user).or_default();
                match complete {
                    true => theirs.incomplete.remove(&run),
                    false => theirs.incomplete.insert(run),
                };
            }
        }
    }

    fn intend(&mut self, sender: u32, intent: u128, at: usize) {
        // An outcome can arrive first, from a producer that sends again.
        self.intents.entry((sender, intent)).or_insert_with(|| {
            self.runs[at].open += 1;
            Intent::Open(at)
        });
    }

    fn tell(&mut self, user: u32, request: u128, at: usize, sender: u32, record: &Value) {
        let known = self.requests.entry((user, request)).or_default();
        if known.runs.len() < RUNS_OF_A_REQUEST {
            known.runs.insert(at);
        } else if !known.runs.contains(&at) {
            known.more_runs = true;
        }
        match (record["event_type"].as_str(), sender) {
            (Some("authorization.decision"), _) => known.decided = true,
            (Some("launch.refused"), _) => known.refused = true,
            (Some("execution.outcome"), HELPER) => {
                let ended = ending(&record["body"]);
                match known.ended {
                    // An end that is learned later may follow `unresolved`,
                    // and nothing else may follow another.
                    None | Some(Standing::Unresolved) => known.ended = Some(ended),
                    Some(before) => known.disputed |= before != ended,
                }
            }
            (Some(_), HELPER) => known.launched = true,
            _ => {}
        }
    }

    /// `None` if nothing of this user's is stored under the ID.
    pub(crate) fn result(&self, user: u32, request: u128) -> Option<Found> {
        let known = self.requests.get(&(user, request))?;
        // What the helper says outranks what a launcher says.
        let standing = match known {
            Known { disputed: true, .. } => Standing::Disputed,
            Known {
                ended: Some(ended), ..
            } => *ended,
            Known { launched: true, .. } => Standing::NoOutcome,
            Known { refused: true, .. } => Standing::Refused,
            Known { decided: true, .. } => Standing::Decided,
            _ => return None,
        };
        let states = known.runs.iter().map(|&run| self.runs[run].state());
        let session = match known.more_runs {
            true => State::Damaged,
            // It has a run, so there is a worst one.
            false => states.max().unwrap_or(State::Damaged),
        };
        Some(Found { standing, session })
    }

    /// The user's sessions: those that are not complete first, each kind with
    /// the newest first.
    pub(crate) fn check(&self, user: u32) -> Checked {
        let none = Theirs::default();
        let theirs = self.users.get(&user).unwrap_or(&none);
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let complete = theirs.all.iter().rev();
        let complete = complete.filter(|run| !theirs.incomplete.contains(run));
        let listed = theirs.incomplete.iter().rev().chain(complete);
        let listed = listed.take(LISTED_MAX).map(|&run| {
            let run = &self.runs[run];
            Listed {
                epoch: run.epoch,
                helpers: run.helpers,
                state: run.state(),
            }
        });
        Checked {
            lost: self.lost,
            sessions: count(theirs.all.len()),
            incomplete: count(theirs.incomplete.len()),
            listed: listed.collect(),
        }
    }
}

fn number(uuid: &str) -> Option<u128> {
    u128::from_str_radix(&uuid.replace('-', ""), 16).ok()
}

/// The end that an outcome's body tells of.
fn ending(body: &Value) -> Standing {
    let status = &body["exit_status"]["value"];
    let byte = |name: &str| status[name].as_u64().and_then(|n| u8::try_from(n).ok());
    match (body["result"]["value"].as_str(), status["kind"].as_str()) {
        (Some("not_started"), _) => Standing::NotStarted,
        (Some("unresolved"), _) => Standing::Unresolved,
        (_, Some("exit_code")) => byte("code").map_or(Standing::EndUnknown, Standing::Exited),
        (_, Some("signal")) => byte("signal").map_or(Standing::EndUnknown, Standing::Signalled),
        _ if body["cause"]["value"] == "cancelled" => match body["detail"]["value"].as_str() {
            Some("wall_ms") => Standing::TimeLimit,
            Some("launcher_gone") => Standing::LauncherGone,
            Some("cancelled") => Standing::Stopped,
            _ => Standing::EndUnknown,
        },
        _ => Standing::EndUnknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_check_looks_at_no_more_sessions_than_it_lists() {
        let mut answers = Answers::default();
        for n in 0..LISTED_MAX + 5 {
            let id = format!("{n:x}");
            let record = json!({
                "event_type": "producer.epoch_started",
                "event_id": id,
                "producer": { "id": "p", "role": "launcher", "epoch": id, "sequence": 1 },
            });
            answers.note(1001, &record);
        }
        assert_eq!(answers.check(1001).listed.len(), LISTED_MAX);
    }

    /// SEC-RES-002: a task that was cancelled for a reason that this program does
    /// not know is never reported as one that ran past its time.
    #[test]
    fn a_cancellation_is_a_time_limit_only_if_it_says_so() {
        let ended = |detail: Value| {
            ending(&json!({
                "result": { "value": "terminated" },
                "cause": { "value": "cancelled" },
                "detail": detail,
            }))
        };
        assert_eq!(ended(json!({ "value": "wall_ms" })), Standing::TimeLimit);
        let gone = json!({ "value": "launcher_gone" });
        assert_eq!(ended(gone), Standing::LauncherGone);
        let stopped = json!({ "value": "cancelled" });
        assert_eq!(ended(stopped), Standing::Stopped);
        // A word that no record is written with.
        assert_eq!(ended(json!({ "value": "stop" })), Standing::EndUnknown);
        assert_eq!(ended(json!({ "absent": "unknown" })), Standing::EndUnknown);
    }
}

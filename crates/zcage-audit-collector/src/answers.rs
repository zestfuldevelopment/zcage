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
//! An answer takes a bounded amount of work, however much is stored. What is kept
//! of a request has one size, whatever its records name: words are kept as their
//! places in zcage's lists.

use serde_json::Value;
use std::collections::hash_map::{DefaultHasher, Entry};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::LazyLock;
use zcage_protocol::message::audit::{
    Checked, DECISIONS_MAX, End, Found, LISTED_MAX, Listed, Ran, Standing, State, Status,
};
use zcage_protocol::names::{reason, unmet};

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
    runs: BTreeSet<usize>,
    /// More sessions hold its records than are looked at.
    more_runs: bool,
    /// The log position of the newest of its records.
    last: u64,
    correlation: Correlation,
    /// Few requests have one, so it is kept apart.
    refusal: Option<Box<Refusal>>,
    /// The helper has an intent, or something that follows one.
    launched: bool,
    /// The helper has the start of the workload.
    started: bool,
    /// The helper's end, if it is a true one.
    ended: Option<Ended>,
    /// The helper could not say whether the workload was gone. A true end may
    /// follow, or be stored first.
    unresolved: bool,
    /// Two records say that it ended in two ways.
    disputed: bool,
    /// The records of its stops: the event ID, and the trigger's place in
    /// [`TRIGGERS`].
    stops: Vec<(Id, u8)>,
    decided: bool,
    /// What was last decided about each input. Kept only until something says
    /// how far the launch got.
    inputs: Vec<Input>,
    /// More inputs than a launch may have, so one of them may be granted.
    more_inputs: bool,
}

/// A UUID as bytes, so that it sets no alignment of 16 for all that holds it.
type Id = [u8; 16];

/// The caller's own ID, from the launcher's records.
#[derive(Clone, Copy, Default)]
enum Correlation {
    #[default]
    NotGiven,
    One(Id),
    /// Two that differ, so neither is said.
    Two,
}

#[derive(Clone, Copy)]
struct Refusal {
    /// Of several, the first by session and number counts.
    order: (u128, u64),
    /// The reason's place in [`reason::ALL`].
    reason: Option<u8>,
    /// One bit for each of [`UNMET`] that it names. **The places are those of
    /// this release's list, so they are only kept in memory:** records and
    /// replies hold the names.
    unmet: u128,
    /// It names nothing but what is in [`UNMET`].
    whole: bool,
}

/// The body of an outcome that says how the launch ended.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Ended {
    result: Ran,
    /// The cause's place in [`CAUSES`].
    cause: Option<u8>,
    status: Option<Status>,
    reported: Option<Status>,
    /// The record of the stop.
    stop: Option<Id>,
}

#[derive(Clone, Copy)]
struct Input {
    /// The run and the sequence number of the decision.
    run: usize,
    sequence: u64,
    /// A digest of the input's name.
    name: u64,
    granted: bool,
}

/// Every name that zcage gives to what is unmet. A name that is not one of them,
/// as an older or a newer zcage may have written, is not repeated, and the
/// answer says that one is missing.
static UNMET: LazyLock<Vec<String>> = LazyLock::new(unmet::all);

/// The audit's `cause`.
const CAUSES: [&str; 5] = [
    "workload_exit",
    "cancelled",
    "resource_limit_kill",
    "host_failure",
    "setup_failed",
];

/// The audit's `trigger`.
const TRIGGERS: [&str; 10] = [
    "explicit_request",
    "wall_time_limit",
    "output_limit",
    "resource_limit",
    "revocation",
    "parent_terminated",
    "audit_failure",
    "audit_quota",
    "launcher_gone",
    "caller_gone",
];

impl Known {
    /// Something says more of how far the launch got than its decisions do.
    fn got_further(&self) -> bool {
        self.launched || self.refusal.is_some() || self.ended.is_some() || self.unresolved
    }

    fn correlate(&mut self, record: &Value) {
        let said = &record["caller_statements"]["correlation_id"]["value"];
        let Some(id) = said.as_str().and_then(number).map(u128::to_be_bytes) else {
            return;
        };
        self.correlation = match self.correlation {
            Correlation::NotGiven => Correlation::One(id),
            Correlation::One(before) if before == id => Correlation::One(id),
            Correlation::One(_) | Correlation::Two => Correlation::Two,
        };
    }

    /// Records can come in any order, so a session's numbers say which decision
    /// about an input is the last one.
    fn decide(&mut self, run: usize, sequence: u64, body: &Value) {
        self.decided = true;
        if self.got_further() {
            return;
        }
        let mut name = DefaultHasher::new();
        body["input"]["value"].as_str().hash(&mut name);
        let input = Input {
            run,
            sequence,
            name: name.finish(),
            // Only a clear no is one.
            granted: body["decision"]["value"] != "denied",
        };
        let same = |one: &&mut Input| one.run == run && one.name == input.name;
        if let Some(before) = self.inputs.iter_mut().find(same) {
            if before.sequence < sequence {
                *before = input;
            }
        } else if self.inputs.len() < DECISIONS_MAX {
            self.inputs.push(input);
        } else {
            self.more_inputs = true;
        }
    }

    /// The end that is told of: a true one, or that nobody could say.
    fn end(&self) -> Option<End> {
        let Some(ended) = self.ended else {
            return self.unresolved.then_some(End {
                result: Ran::Unresolved,
                cause: None,
                trigger: None,
                exit_status: None,
                reported_exit_status: None,
            });
        };
        let stop = self.stops.iter().find(|(id, _)| Some(*id) == ended.stop);
        let word = |list: &[&str], at: u8| list.get(usize::from(at)).map(|&w| w.to_owned());
        Some(End {
            result: ended.result,
            cause: ended.cause.and_then(|at| word(&CAUSES, at)),
            trigger: stop.and_then(|&(_, at)| word(&TRIGGERS, at)),
            exit_status: ended.status,
            reported_exit_status: ended.reported,
        })
    }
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
    /// The position in the log that an accepted `Recovered` took over, once it
    /// is on disk. No launch whose records are all before it can run.
    recovered: u64,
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

    /// An accepted `Recovered` took `position` over, and it is on disk.
    pub(crate) fn recovered(&mut self, position: u64) {
        self.recovered = self.recovered.max(position);
    }

    fn tell(&mut self, user: u32, request: u128, at: usize, sender: u32, record: &Value) {
        let known = self.requests.entry((user, request)).or_default();
        if known.runs.len() < RUNS_OF_A_REQUEST {
            known.runs.insert(at);
        } else if !known.runs.contains(&at) {
            known.more_runs = true;
        }
        let position = record["ingestion"]["log_position"].as_u64();
        known.last = known.last.max(position.unwrap_or(u64::MAX));
        let body = &record["body"];
        let sequence = record["producer"]["sequence"].as_u64().unwrap_or_default();
        match (record["event_type"].as_str(), sender) {
            (Some("authorization.decision"), HELPER) | (Some("launch.refused"), HELPER) => {}
            (Some("authorization.decision"), _) => {
                known.correlate(record);
                known.decide(at, sequence, body);
            }
            (Some("launch.refused"), _) => {
                known.correlate(record);
                let order = (self.runs[at].epoch, sequence);
                if known
                    .refusal
                    .as_ref()
                    .is_none_or(|first| order < first.order)
                {
                    known.refusal = Some(Box::new(refusal(order, body)));
                }
            }
            (Some("execution.outcome"), HELPER) => match ended(record) {
                Some(end) => {
                    // With two that differ, it says that they do.
                    known.disputed |= known.ended.is_some_and(|before| before != end);
                    known.ended = Some(end);
                }
                None => known.unresolved = true,
            },
            (Some(kind), HELPER) => {
                known.launched = true;
                known.started |= kind == "execution.started";
                let stop = record["event_id"].as_str().and_then(number);
                let stop = stop.map(u128::to_be_bytes);
                let trigger = place(&TRIGGERS, &body["trigger"]["value"]);
                if let (Some(stop), Some(trigger)) = (stop, trigger)
                    && kind == "cancellation.request"
                {
                    known.stops.push((stop, trigger));
                }
            }
            _ => {}
        }
        if known.got_further() {
            known.inputs = Vec::new();
        }
    }

    /// `None` if nothing of this user's is stored under the ID. **The first row
    /// that fits counts** (docs/design/zb-m1-formats.md).
    pub(crate) fn result(&self, user: u32, request: u128) -> Option<Found> {
        let known = self.requests.get(&(user, request))?;
        let standing = self.standing(known)?;
        let correlation_id = match known.correlation {
            Correlation::One(id) => Some(u128::from_be_bytes(id)),
            Correlation::NotGiven | Correlation::Two => None,
        };
        Some(Found {
            correlation_id,
            standing,
        })
    }

    fn standing(&self, known: &Known) -> Option<Standing> {
        let not_started = known.ended.map(|end| end.result == Ran::NotStarted);
        // What the helper says outranks what a launcher says.
        let ran = known.started || not_started == Some(false);
        if known.disputed || (known.refusal.is_some() && ran) {
            return Some(Standing::RecordsDisagree);
        }
        let silent = !known.launched && !known.unresolved && known.ended.is_none();
        if let Some(refusal) = &known.refusal
            && (silent || not_started == Some(true))
        {
            return Some(refused(**refusal));
        }
        let runs = || known.runs.iter().map(|&run| &self.runs[run]);
        let missing = known.more_runs || runs().any(|run| run.state() == State::Damaged);
        if let Some(end) = known.end() {
            return Some(match missing {
                true => Standing::InDoubt(end),
                false => Standing::Ended(end),
            });
        }
        // With nothing from the helper, these are the launcher's.
        let closed = !missing && runs().all(|run| run.close.is_some());
        let only_decisions = known.decided && known.refusal.is_none() && !known.launched;
        let granted = known.more_inputs || known.inputs.iter().any(|input| input.granted);
        if only_decisions && closed && !granted {
            return Some(Standing::Refused {
                reason: reason::NOT_AUTHORIZED.to_owned(),
                unmet: Vec::new(),
                whole: true,
            });
        }
        // It has no end, or it would not be here.
        Some(if known.last < self.recovered {
            Standing::EndLost
        } else if missing {
            Standing::RecordsMissing
        } else if known.launched {
            Standing::Open
        } else if only_decisions && closed {
            Standing::RecordsMissing
        } else if known.decided || known.refusal.is_some() {
            Standing::Open
        } else {
            return None;
        })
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

/// `value`'s place in `list`.
fn place(list: &[&str], value: &Value) -> Option<u8> {
    let at = list.iter().position(|&word| value == word)?;
    u8::try_from(at).ok()
}

fn refusal(order: (u128, u64), body: &Value) -> Refusal {
    let named = body["unmet"]["value"].as_array();
    let (mut unmet, mut whole) = (0, true);
    for name in named.into_iter().flatten() {
        let at = name
            .as_str()
            .and_then(|name| UNMET.iter().position(|known| known == name));
        match at.and_then(|at| 1u128.checked_shl(u32::try_from(at).ok()?)) {
            Some(bit) => unmet |= bit,
            None => whole = false,
        }
    }
    Refusal {
        order,
        reason: place(reason::ALL, &body["reason"]["value"]),
        unmet,
        whole,
    }
}

fn refused(refusal: Refusal) -> Standing {
    let reason = refusal.reason.map(usize::from);
    let reason = reason.and_then(|at| reason::ALL.get(at).copied());
    let names = UNMET.iter().take(128).enumerate();
    let named = names.filter(|&(at, _)| refusal.unmet & (1 << at) != 0);
    Standing::Refused {
        // Never a reason that it is not.
        reason: reason.unwrap_or(reason::NOT_KNOWN_HERE).to_owned(),
        unmet: named.map(|(_, name)| name.clone()).collect(),
        whole: refusal.whole,
    }
}

/// The true end that an outcome tells of. `None` if it could not be said.
fn ended(record: &Value) -> Option<Ended> {
    let body = &record["body"];
    let result = match body["result"]["value"].as_str() {
        Some("not_started") => Ran::NotStarted,
        Some("terminated") => Ran::Terminated,
        _ => return None,
    };
    let status = |holder: &Value| {
        let status = &holder["value"];
        let number = |name: &str| status[name].as_u64();
        match status["kind"].as_str()? {
            "exit_code" => u32::try_from(number("code")?).ok().map(Status::ExitCode),
            "signal" => u8::try_from(number("signal")?).ok().map(Status::Signal),
            _ => None,
        }
    };
    let stop = body["cancellation_event_id"]["value"].as_str();
    Some(Ended {
        result,
        cause: place(&CAUSES, &body["cause"]["value"]),
        status: status(&body["exit_status"]),
        reported: status(&record["workload_statements"]["reported_exit_status"]),
        stop: stop.and_then(number).map(u128::to_be_bytes),
    })
}

#[cfg(test)]
mod tests;

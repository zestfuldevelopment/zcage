//! SEC-AUD-004: the collector answers from what it noted of each record, and
//! does not read the store again. So it judges sessions by rules of its own.
//! Here they are held against the check of a copy, over many made-up stores,
//! and against themselves after a restart.

use super::*;
use std::collections::{BTreeMap, BTreeSet};

const STORES: u64 = 40;
const REQUESTS: [u128; 3] = [0x100, 0x101, 0x102];
const USERS: [u32; 2] = [USER, OTHER];
/// One record in this many leaves a gap, repeats a number or shares an ID.
const RARELY: u64 = 40;

/// Numbers that are the same on every run of the test (SplitMix64).
struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % limit
    }

    fn one_in(&mut self, limit: u64) -> bool {
        self.below(limit) == 0
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u64) as usize]
    }
}

/// What the collector stored of one record that was sent.
struct Stored {
    epoch: u128,
    event_id: u128,
    intent: bool,
    /// Whose order or request it is, and which request.
    user: Option<u32>,
    request: Option<u128>,
}

struct Run {
    sender: u32,
    producer: Producer,
    /// The next sequence number.
    next: u64,
    closed: bool,
}

struct Made<'a> {
    collector: &'a Collector,
    dice: &'a mut Dice,
    runs: Vec<Run>,
    stored: Vec<Stored>,
    /// Event IDs that each sender has used.
    used: BTreeMap<u32, Vec<u128>>,
    /// The intents that were kept, and whose they are.
    intents: Vec<(u128, u32, u128)>,
    /// IDs that an outcome has named before any intent had them.
    promised: Vec<u128>,
    /// The decision that each user has sent for each request.
    decisions: BTreeMap<(u32, u128), u128>,
    counter: u64,
}

impl Made<'_> {
    fn add_run(&mut self, sender: u32, run: u64) {
        let producer = Producer::new(self.collector, sender, run);
        self.runs.push(Run {
            sender,
            producer,
            next: 1,
            closed: false,
        });
        // Now and then the start never arrives.
        match self.dice.one_in(10) {
            true => self.runs.last_mut().unwrap().next = 2,
            false => {
                self.send(self.runs.len() - 1, Event::SessionStarted, None, None);
            }
        }
    }

    /// Sends `event` as the next record of run `at`, or as one that leaves a
    /// gap, repeats a number or shares an event ID. Returns its event ID if it
    /// was stored.
    fn send(
        &mut self,
        at: usize,
        event: Event,
        user: Option<u32>,
        request: Option<u128>,
    ) -> Option<u128> {
        let start = event == Event::SessionStarted;
        let close = event == Event::SessionClosed;
        let intent = matches!(event, Event::Intent { .. });
        let sender = self.runs[at].sender;
        let next = self.runs[at].next;
        let sequence = match () {
            () if start => 1,
            () if next > 2 && self.dice.one_in(RARELY) => 2 + self.dice.below(next - 2),
            () if self.dice.one_in(RARELY) => next.max(2) + 1,
            () => next.max(2),
        };
        let used = self.used.entry(sender).or_default();
        self.counter += 1;
        // No record may have an ID that it names itself.
        let may = |id: &u128| match &event {
            Event::Intent { decisions, .. } => !decisions.contains(id),
            Event::Outcome { intent, .. } => intent != id,
            _ => true,
        };
        let shared = !used.is_empty() && self.dice.one_in(RARELY);
        let late = intent && !self.promised.is_empty() && self.dice.one_in(2);
        let event_id = late
            .then(|| self.promised.pop())
            .flatten()
            .or_else(|| shared.then(|| self.dice.pick(used)))
            .filter(may)
            .unwrap_or_else(|| self.runs[at].producer.event_id(self.counter));
        match self.runs[at].producer.send_as(event_id, sequence, event) {
            // Nothing of it was stored, and its number is still free.
            Answer::Refused(Why::NotDecided) => return None,
            answer => assert!(matches!(answer, KEPT | Answer::Conflicting), "{answer:?}"),
        }
        used.push(event_id);
        let run = &mut self.runs[at];
        run.next = run.next.max(sequence + 1);
        run.closed |= close;
        self.stored.push(Stored {
            epoch: run.producer.epoch,
            event_id,
            intent,
            user,
            request,
        });
        Some(event_id)
    }

    /// The decision that an intent of `user`'s for `request` acts on, sent by a
    /// run of the user's that has not ended, if there is one.
    fn decision(&mut self, user: u32, request: u128) -> Option<u128> {
        if let Some(&sent) = self.decisions.get(&(user, request)) {
            return Some(sent);
        }
        let open = |r: &Run| r.sender == user && !r.closed;
        let at = self.runs.iter().position(open)?;
        let event = Event::Decision(Box::new(Decision {
            request_id: request,
            ..grant()
        }));
        let sent = self.send(at, event, Some(user), Some(request)).unwrap();
        self.decisions.insert((user, request), sent);
        Some(sent)
    }

    fn launcher_says(&mut self, at: usize) {
        let user = self.runs[at].sender;
        let request = self.dice.pick(&REQUESTS);
        let event = match self.dice.below(10) {
            0 => Event::SessionClosed,
            1 => Event::Refusal(Box::new(Refusal {
                request_id: request,
                reason: Refused::InvalidRequest,
                profile: None,
                correlation: Correlation::NotSupplied,
                parent: None,
                workload: None,
                sandbox: None,
                policy_revision: None,
                rules: Vec::new(),
                detail: None,
            })),
            _ => Event::Decision(Box::new(Decision {
                request_id: request,
                ..grant()
            })),
        };
        let request = (event != Event::SessionClosed).then_some(request);
        self.send(at, event, Some(user), request);
    }

    /// The helper's outcome of `intent`.
    fn ends(&mut self, at: usize, intent: u128, user: u32, request: u128) {
        let mut event = exited(user, intent, self.dice.below(2) as u8);
        if let Event::Outcome {
            launch, outcome, ..
        } = &mut event
        {
            launch.request_id = request;
            if self.dice.one_in(6) {
                *outcome = Outcome::NotStarted(None);
            }
        }
        self.send(at, event, Some(user), Some(request));
    }

    fn helper_says(&mut self, at: usize) {
        let user = self.dice.pick(&USERS);
        let request = self.dice.pick(&REQUESTS);
        match self.dice.below(10) {
            0 => {
                self.send(at, Event::SessionClosed, None, None);
            }
            1..=5 => {
                let Some(decision) = self.decision(user, request) else {
                    return;
                };
                let mut event = intended(user, decision);
                if let Event::Intent { launch, .. } = &mut event {
                    launch.request_id = request;
                }
                let sent = self.send(at, event, Some(user), Some(request));
                self.intents
                    .extend(sent.map(|intent| (intent, user, request)));
            }
            _ => {
                // Of an intent that was sent, or of one that has not arrived
                // and may never.
                let (intent, user, request) = match self.intents.is_empty() || self.dice.one_in(4) {
                    true => {
                        let intent = self.runs[at].producer.event_id(1 << 14 | self.counter);
                        self.promised.push(intent);
                        (intent, user, request)
                    }
                    false => self.dice.pick(&self.intents),
                };
                self.ends(at, intent, user, request);
            }
        }
    }
}

/// What the collector says to both users.
fn answers(collector: &Collector) -> Vec<(Checked, Vec<Result<Found, Why>>)> {
    let each = |user| {
        let results = REQUESTS.map(|request| collector.result(user, request));
        (collector.checked(user), results.to_vec())
    };
    USERS.map(each).to_vec()
}

fn number(uuid: &str) -> u128 {
    u128::from_str_radix(&uuid.replace('-', ""), 16).unwrap()
}

/// How whole each session is by the check's report, and whose records it holds.
fn judged(report: &Report, stored: &[Stored]) -> BTreeMap<u128, (State, bool, BTreeSet<u32>)> {
    let mut sessions = BTreeMap::new();
    for session in report.sessions.iter().filter(|s| s.role != "collector") {
        let epoch = number(&session.epoch);
        let here = || stored.iter().filter(move |s| s.epoch == epoch);
        // Whether this session has a record under this ID, of those asked for.
        let has = |sender, id: &str, only_intents: bool| {
            sender == session.sender
                && here().any(|s| s.event_id == number(id) && (s.intent || !only_intents))
        };
        let conflict = report
            .conflicts
            .iter()
            .any(|c| has(c.sender, &c.event_id, false));
        let open = report
            .open_intents
            .iter()
            .any(|i| has(i.sender, &i.event_id, true));
        let damaged = !session.missing.is_empty()
            || !session.repeated.is_empty()
            || session.after_close > 0
            || conflict;
        let state = match () {
            () if damaged => State::Damaged,
            () if !session.closed => State::NoEnd,
            () if open => State::Open,
            () => State::Complete,
        };
        let helpers = session.sender == ROOT;
        let users = match helpers {
            true => here().filter_map(|s| s.user).collect(),
            false => BTreeSet::from([session.sender]),
        };
        sessions.insert(epoch, (state, helpers, users));
    }
    sessions
}

fn kind(standing: &Standing) -> &'static str {
    match standing {
        Standing::Refused { .. } => "refused",
        Standing::Open => "open",
        Standing::Ended(_) => "ended",
        Standing::InDoubt(_) => "in_doubt",
        Standing::EndLost => "end_lost",
        Standing::RecordsMissing => "missing",
        Standing::RecordsDisagree => "disagree",
    }
}

#[test]
fn the_collector_judges_sessions_as_the_check_of_a_copy_does() {
    let mut dice = Dice(0x5a43_4147_0069);
    let limits = Limits {
        refused: Duration::ZERO,
        ..roomy()
    };
    // How often each state was expected, so that a change to the made-up
    // records cannot leave one of them out without a word.
    let mut seen = BTreeMap::new();
    let mut answered = BTreeMap::new();
    for store in 0..STORES {
        let folder = Folder::new();
        let collector = try_start(&folder, limits).unwrap();
        let mut made = Made {
            collector: &collector,
            dice: &mut dice,
            runs: Vec::new(),
            stored: Vec::new(),
            used: BTreeMap::new(),
            intents: Vec::new(),
            promised: Vec::new(),
            decisions: BTreeMap::new(),
            counter: 0,
        };
        for sender in [USER, OTHER, ROOT] {
            for run in 0..=made.dice.below(2) {
                made.add_run(sender, run);
            }
        }
        for _ in 0..10 + made.dice.below(30) {
            let at = made.dice.below(made.runs.len() as u64) as usize;
            // A run says little after its end.
            if made.runs[at].closed && !made.dice.one_in(12) {
                continue;
            }
            match made.runs[at].sender {
                ROOT => made.helper_says(at),
                _ => made.launcher_says(at),
            }
        }
        // Most runs that are not done yet now end, and now and then one that has
        // ended says so again.
        for at in 0..made.runs.len() {
            let ends = match made.runs[at].closed {
                true => made.dice.one_in(10),
                false => !made.dice.one_in(4),
            };
            if ends {
                made.send(at, Event::SessionClosed, None, None);
            }
        }
        // A later run of the helper's reports ends that the earlier ones did not.
        made.add_run(ROOT, 9);
        let later = made.runs.len() - 1;
        for _ in 0..made.dice.below(3) {
            if !made.intents.is_empty() {
                let (intent, user, request) = made.dice.pick(&made.intents);
                made.ends(later, intent, user, request);
            }
        }
        made.send(later, Event::SessionClosed, None, None);
        let stored = std::mem::take(&mut made.stored);
        drop(made);
        let before = answers(&collector);
        collector.stop();
        let expected = judged(&folder.report(), &stored);
        for (state, ..) in expected.values() {
            *seen.entry(*state).or_insert(0) += 1;
        }
        for (user, (checked, results)) in USERS.into_iter().zip(&before) {
            let theirs: BTreeMap<_, _> = expected
                .iter()
                .filter(|(_, (.., users))| users.contains(&user))
                .map(|(&epoch, &(state, helpers, _))| (epoch, (state, helpers)))
                .collect();
            let listed: BTreeMap<_, _> = checked
                .listed
                .iter()
                .map(|l| (l.epoch, (l.state, l.helpers)))
                .collect();
            assert_eq!(listed, theirs, "store {store}, user {user}");
            let incomplete = theirs.values().filter(|(s, _)| *s != State::Complete);
            assert_eq!(checked.sessions as usize, theirs.len(), "store {store}");
            assert_eq!(checked.incomplete as usize, incomplete.count());
            assert!(!checked.lost, "store {store}");
            // A result says that a record is missing where a session with a
            // record of it is damaged.
            for (request, result) in REQUESTS.into_iter().zip(results) {
                let worst = stored
                    .iter()
                    .filter(|s| s.user == Some(user) && s.request == Some(request))
                    .map(|s| expected[&s.epoch].0)
                    .max();
                let said = result.as_ref().ok().map(|found| &found.standing);
                let about = format!("store {store}, user {user}, {request:x}: {said:?}");
                assert_eq!(said.is_some(), worst.is_some(), "{about}");
                let damaged = worst == Some(State::Damaged);
                match said {
                    Some(Standing::InDoubt(_)) => assert!(damaged, "{about}"),
                    Some(Standing::Ended(_) | Standing::Open) => assert!(!damaged, "{about}"),
                    _ => {}
                }
                if let Some(said) = said {
                    *answered.entry(kind(said)).or_insert(0) += 1;
                }
            }
        }
        let collector = try_start(&folder, limits).unwrap();
        assert_eq!(
            answers(&collector),
            before,
            "store {store}, after a restart"
        );
        collector.stop();
    }
    let states = [State::Complete, State::Open, State::NoEnd, State::Damaged];
    for state in states {
        assert!(seen.get(&state) >= Some(&5), "{seen:?}");
    }
    let kinds = [
        "refused", "open", "ended", "in_doubt", "missing", "disagree",
    ];
    for kind in kinds {
        assert!(answered.get(kind) >= Some(&5), "{answered:?}");
    }
}

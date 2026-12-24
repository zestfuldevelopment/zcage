//! How much each member may still have recorded (SEC-RES-004), as
//! [the design](../../../docs/design/zb-m1-users.md#4-the-allowance) has it.
//!
//! It reads no clock and no file: the time is handed in, on a clock that nobody
//! can set, and what was recorded comes from [`Ledger::note`], whether it is
//! being written or was read from the store.

use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

/// Each record is charged with its length, and at least this.
const RECORD: u64 = 4 << 10;
/// What an ordinary launch is charged with: eight records, its evidence, the
/// record that the evidence expired and its file in the helper's folder. A
/// session starts only if there is this much room.
const LAUNCH: u64 = 11 * RECORD;
/// What an intent is charged with besides itself and its evidence: the record
/// that the evidence expired and the launch's file.
const LATER: u64 = 2 * RECORD;
/// The collector's own part of the store.
const OWN: u64 = 64 << 20;
const HELPER: u32 = 0;
/// An allowance is what comes back in this long.
const DAY: u128 = Duration::from_secs(86_400).as_nanos();

/// What a piece of this many bytes is charged with.
pub(crate) fn charge(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX).max(RECORD)
}

/// What an intent is charged with, its evidence included.
pub(crate) fn intent(record: usize, evidence: u64) -> u64 {
    charge(record)
        .saturating_add(evidence.max(RECORD))
        .saturating_add(LATER)
}

/// The size of each member's two allowances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sizes {
    pub launches: u64,
    pub questions: u64,
}

impl Sizes {
    /// From the size of the audit store and the number of members. A part is
    /// never less than one launch, and one question has a record.
    pub(crate) fn of(audit_bytes: u64, members: u32) -> Sizes {
        let part = audit_bytes.saturating_sub(OWN) / u64::from(members.max(1));
        Sizes {
            launches: (part / 8).clamp(LAUNCH, 128 << 20),
            questions: (part / 64).clamp(RECORD, 8 << 20),
        }
    }
}

/// What is left of one allowance. **It goes below zero** when records that are
/// always taken use more than is left.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Balance {
    /// In bytes times the nanoseconds of a day, so that no refill is lost.
    units: i128,
    /// Refilled up to then.
    at: Duration,
}

impl Balance {
    /// With `bytes` left at `at`.
    pub(crate) fn of(bytes: i64, at: Duration) -> Balance {
        let units = i128::from(bytes) * DAY.cast_signed();
        Balance { units, at }
    }

    /// Fills up to `now`, never above `size`.
    fn refill(&mut self, size: u64, now: Duration) {
        let passed = now.saturating_sub(self.at).as_nanos().min(DAY * 2);
        let full = i128::from(size) * DAY.cast_signed();
        let added = passed.cast_signed() * i128::from(size);
        self.units = self.units.saturating_add(added).min(full);
        self.at = self.at.max(now);
    }

    /// The whole bytes that are left, rounded down.
    pub(crate) fn left(&mut self, size: u64, now: Duration) -> i64 {
        self.refill(size, now);
        let bytes = self.units.div_euclid(DAY.cast_signed());
        i64::try_from(bytes).unwrap_or(i64::MIN)
    }

    fn take(&mut self, bytes: u64) {
        let units = i128::from(bytes) * DAY.cast_signed();
        self.units = self.units.saturating_sub(units);
    }

    /// The seconds until there are `bytes`. 0 if there are now.
    fn wait(&mut self, bytes: u64, size: u64, now: Duration) -> u32 {
        self.refill(size, now);
        let short = i128::from(bytes) * DAY.cast_signed() - self.units;
        let Ok(short) = u128::try_from(short) else {
            return 0;
        };
        let nanos = short.div_ceil(u128::from(size.max(1)));
        let seconds = nanos.div_ceil(1_000_000_000);
        u32::try_from(seconds).unwrap_or(u32::MAX)
    }
}

/// The requests that were refused and not recorded one by one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counted {
    pub launches: u64,
    pub results: u64,
    pub reads: u64,
}

impl Counted {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Counted::default()
    }
}

/// What a member asks to have recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Need {
    /// The start of a launcher's session, which pays for its end.
    Session,
    /// A record of a launch that has not started, of this charge.
    Launch(u64),
    /// The record of a refused `result`.
    Result,
    /// The record of a `read`.
    Read,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Member {
    pub launches: Balance,
    pub questions: Balance,
    pub counted: Counted,
    /// When the count began: on the clock of the allowances, and as a time of
    /// day in seconds since 1970 for its record.
    pub since: (Duration, u64),
    /// How long the computer had been on with this count before that reading
    /// of the clock, which starts again with the computer.
    pub waited: Duration,
}

pub(crate) struct Ledger {
    pub sizes: Sizes,
    pub members: BTreeMap<u32, Member>,
    /// What somebody who is not known yet has of both allowances, for launches
    /// first, if what had been used was lost. `None`: all of them. It fills up
    /// like a member's.
    pub unknown: Option<[Balance; 2]>,
    /// The launchers' sessions whose end is paid for, by user and epoch.
    paid: HashSet<(u32, u128)>,
    /// Whether the file of usage is behind.
    pub changed: bool,
}

impl Ledger {
    pub(crate) fn new(sizes: Sizes) -> Ledger {
        Ledger {
            sizes,
            members: BTreeMap::new(),
            unknown: None,
            paid: HashSet::new(),
            changed: false,
        }
    }

    /// A member who is not known yet has all of both allowances, unless what had
    /// been used was lost.
    pub(crate) fn member(&mut self, user: u32, now: Duration) -> &mut Member {
        let Ledger { sizes, unknown, .. } = *self;
        let full = |size: u64| i64::try_from(size).unwrap_or(i64::MAX);
        self.members.entry(user).or_insert_with(|| {
            let [launches, questions] = unknown.unwrap_or_else(|| {
                [sizes.launches, sizes.questions].map(|size| Balance::of(full(size), now))
            });
            let start = |mut balance: Balance, size| {
                // Filled first, so that nothing is taken off what a full one
                // could not take in.
                balance.left(size, now);
                balance
            };
            Member {
                launches: start(launches, sizes.launches),
                questions: start(questions, sizes.questions),
                counted: Counted::default(),
                since: (now, 0),
                waited: Duration::ZERO,
            }
        })
    }

    /// Whether `user` has room for `need`. If not, the request is counted, and
    /// the seconds until there is room for a launch or a question are given.
    /// `day` is the time of day.
    pub(crate) fn room(
        &mut self,
        user: u32,
        need: Need,
        now: Duration,
        day: u64,
    ) -> Result<(), u32> {
        let sizes = self.sizes;
        let member = self.member(user, now);
        let (balance, size, needed, next) = match need {
            Need::Session => (&mut member.launches, sizes.launches, LAUNCH, LAUNCH),
            Need::Launch(bytes) => (&mut member.launches, sizes.launches, bytes, LAUNCH),
            Need::Result | Need::Read => (&mut member.questions, sizes.questions, RECORD, RECORD),
        };
        // More than the whole allowance could never be had.
        let needed = needed.min(size);
        if balance.wait(needed, size, now) == 0 {
            return Ok(());
        }
        let wait = balance.wait(next.max(needed).min(size), size, now);
        if member.counted.is_empty() {
            member.since = (now, day);
            member.waited = Duration::ZERO;
        }
        let count = match need {
            Need::Session | Need::Launch(_) => &mut member.counted.launches,
            Need::Result => &mut member.counted.results,
            Need::Read => &mut member.counted.reads,
        };
        *count = count.saturating_add(1);
        self.changed = true;
        Err(wait)
    }

    /// `record` of `length` bytes, from `sender`, is stored. With `charged` it
    /// is new to the allowances; without, they hold it already and only the
    /// open sessions are kept.
    pub(crate) fn note(
        &mut self,
        sender: u32,
        record: &Value,
        length: usize,
        now: Duration,
        charged: bool,
    ) {
        let kind = record["event_type"].as_str().unwrap_or_default();
        let role = record["producer"]["role"].as_str().unwrap_or_default();
        let epoch = record["producer"]["epoch"].as_str().and_then(number);
        let user = |holder: &Value| holder["value"]["id"].as_str().and_then(uid);
        if role == "collector" {
            let Some(user) = user(&record["body"]["requester"]) else {
                return;
            };
            if !charged {
                return;
            }
            match kind {
                "audit.read" => self.member(user, now).questions.take(charge(length)),
                "requests.counted" => {
                    let numbers = &record["body"]["counts"]["value"];
                    let number = |name: &str| numbers[name].as_u64().unwrap_or(0);
                    let counted = &mut self.member(user, now).counted;
                    counted.launches = counted.launches.saturating_sub(number("launches"));
                    counted.results = counted.results.saturating_sub(number("results"));
                    counted.reads = counted.reads.saturating_sub(number("reads"));
                }
                _ => return,
            }
            self.changed = true;
            return;
        }
        let (user, cost) = if sender == HELPER {
            // The start and end of its session name nobody, and are the
            // collector's own.
            let Some(user) = user(&record["who"]["caller"]) else {
                return;
            };
            let cost = match kind {
                "launch.intent" => {
                    let evidence = &record["body"]["command"]["value"]["size_bytes"];
                    intent(length, evidence.as_u64().unwrap_or(0))
                }
                _ => charge(length),
            };
            (user, cost)
        } else {
            let session = epoch.map(|epoch| (sender, epoch));
            let cost = match (kind, session) {
                ("producer.epoch_started", Some(session)) => {
                    self.paid.insert(session);
                    charge(length).saturating_add(RECORD)
                }
                // Once: another end of the same session is a record like any.
                ("producer.epoch_closed", Some(session)) if self.paid.remove(&session) => 0,
                _ => charge(length),
            };
            (sender, cost)
        };
        if charged && cost > 0 {
            self.member(user, now).launches.take(cost);
            self.changed = true;
        }
    }

    /// Whether the end of this session of `sender`'s is paid for.
    pub(crate) fn is_paid(&self, sender: u32, epoch: u128) -> bool {
        self.paid.contains(&(sender, epoch))
    }
}

fn number(uuid: &str) -> Option<u128> {
    u128::from_str_radix(&uuid.replace('-', ""), 16).ok()
}

/// The user of a `uid-N`.
fn uid(id: &str) -> Option<u32> {
    id.strip_prefix("uid-")?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SIZE: u64 = 128 << 20;
    const SIZES: Sizes = Sizes {
        launches: SIZE,
        questions: 8 << 20,
    };

    fn at(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    #[test]
    fn the_sizes_are_those_of_the_design() {
        const GIB: u64 = 1 << 30;
        assert_eq!(Sizes::of(4 * GIB, 1), SIZES);
        // 504 MiB each.
        let of_eight = Sizes::of(4 * GIB, 8);
        assert_eq!(of_eight.launches, 63 << 20);
        assert_eq!(of_eight.questions, (504 << 20) / 64);
        // Never less than one launch and one question.
        let least = Sizes {
            launches: LAUNCH,
            questions: RECORD,
        };
        assert_eq!(Sizes::of(0, 0), least);
        assert_eq!(Sizes::of(128 << 20, u32::MAX), least);
        assert_eq!(LAUNCH, 44 << 10);
    }

    #[test]
    fn an_allowance_fills_in_a_day_and_no_further() {
        let mut balance = Balance::of(0, at(10));
        assert_eq!(balance.left(SIZE, at(10)), 0);
        let half = i64::try_from(SIZE / 2).unwrap();
        assert_eq!(balance.left(SIZE, at(10 + 43_200)), half);
        assert_eq!(balance.left(SIZE, at(10 + 1_000_000)), half * 2);
        // A clock that stood still or went back adds nothing.
        balance.take(SIZE);
        assert_eq!(balance.left(SIZE, at(0)), 0);
        assert_eq!(balance.left(SIZE, at(10 + 1_000_000)), 0);
    }

    /// Many short waits add up to one long one.
    #[test]
    fn no_refill_is_lost_between_requests() {
        let mut balance = Balance::of(0, Duration::ZERO);
        let tick = Duration::from_micros(10);
        for n in 1..=100_000 {
            balance.left(SIZE, tick * n);
        }
        assert_eq!(
            balance.left(SIZE, at(1)),
            i64::try_from(SIZE / 86_400).unwrap()
        );
    }

    #[test]
    fn a_debt_stays_a_debt() {
        let mut balance = Balance::of(0, Duration::ZERO);
        balance.take(SIZE);
        let owed = -i64::try_from(SIZE).unwrap();
        assert_eq!(balance.left(SIZE, Duration::ZERO), owed);
        assert_eq!(balance.left(SIZE, at(43_200)), owed / 2);
        assert_eq!(Balance::of(owed, Duration::ZERO).left(SIZE, at(86_400)), 0);
    }

    #[test]
    fn the_seconds_say_when_there_is_room() {
        let mut ledger = Ledger::new(SIZES);
        ledger.member(1001, at(0)).launches = Balance::of(0, at(0));
        // 128 MiB in a day: 44 KiB take a little over 29 seconds.
        assert_eq!(ledger.room(1001, Need::Session, at(0), 7), Err(30));
        assert_eq!(ledger.room(1001, Need::Session, at(29), 7), Err(1));
        assert_eq!(ledger.room(1001, Need::Session, at(30), 7), Ok(()));
        // One record needs less, and hears when a launch can start.
        ledger.member(1001, at(0)).launches = Balance::of(0, at(30));
        assert_eq!(ledger.room(1001, Need::Launch(RECORD), at(30), 7), Err(30));
        assert_eq!(ledger.room(1001, Need::Launch(RECORD), at(33), 7), Ok(()));
        // A question's record: 8 MiB in a day is one in 43 seconds.
        ledger.member(1001, at(0)).questions = Balance::of(0, at(33));
        assert_eq!(ledger.room(1001, Need::Result, at(33), 7), Err(43));
        assert_eq!(ledger.room(1001, Need::Read, at(33), 7), Err(43));
        let counted = Counted {
            launches: 3,
            results: 1,
            reads: 1,
        };
        assert_eq!(ledger.members[&1001].counted, counted);
        assert_eq!(ledger.members[&1001].since, (at(0), 7));
        // Another member is not held up.
        assert_eq!(ledger.room(1002, Need::Session, at(33), 7), Ok(()));
    }

    /// The date is only for the record of a count. A jump of it ends no limit.
    #[test]
    fn a_jump_of_the_date_ends_no_limit() {
        const YEAR: u64 = 366 * 86_400;
        let mut ledger = Ledger::new(SIZES);
        ledger.member(1001, at(0)).launches = Balance::of(0, at(0));
        for day in [2 * YEAR, 3 * YEAR, YEAR, 0] {
            assert_eq!(ledger.room(1001, Need::Session, at(0), day), Err(30));
        }
    }

    #[test]
    fn what_was_lost_is_taken_to_be_used_up() {
        let mut ledger = Ledger::new(SIZES);
        ledger.unknown = Some([Balance::of(0, at(100)); 2]);
        // Also one who asks for the first time much later has only what came
        // back since then.
        let member = ledger.member(1001, at(100 + 43_200));
        let left = member.launches.left(SIZE, at(100 + 43_200));
        assert_eq!(left, i64::try_from(SIZE / 2).unwrap());
        assert!(ledger.room(1002, Need::Session, at(100), 0).is_err());
    }

    /// What the collector writes for a member.
    fn launchers(kind: &str, epoch: u128) -> Value {
        json!({
            "event_type": kind,
            "producer": { "role": "launcher", "epoch": format!("{epoch:032x}") },
        })
    }

    fn used(ledger: &mut Ledger, user: u32) -> (u64, u64) {
        let sizes = ledger.sizes;
        let member = ledger.member(user, Duration::ZERO);
        let used = |balance: &mut Balance, size: u64| {
            let left = balance.left(size, Duration::ZERO);
            size.saturating_add_signed(-left)
        };
        (
            used(&mut member.launches, sizes.launches),
            used(&mut member.questions, sizes.questions),
        )
    }

    #[test]
    fn a_session_pays_for_its_end_once() {
        let mut ledger = Ledger::new(SIZES);
        let mut note = |kind, epoch, length| {
            ledger.note(1001, &launchers(kind, epoch), length, at(0), true);
            used(&mut ledger, 1001).0
        };
        assert_eq!(note("producer.epoch_started", 1, 100), 2 * RECORD);
        assert_eq!(note("authorization.decision", 1, 5000), 2 * RECORD + 5000);
        assert_eq!(note("producer.epoch_closed", 1, 100), 2 * RECORD + 5000);
        assert_eq!(note("producer.epoch_closed", 1, 100), 3 * RECORD + 5000);
        assert_eq!(note("producer.epoch_closed", 2, 100), 4 * RECORD + 5000);
    }

    /// Records that were charged before the file was written still say which
    /// sessions are open.
    #[test]
    fn an_open_session_is_known_without_being_charged_again() {
        let mut ledger = Ledger::new(SIZES);
        let started = launchers("producer.epoch_started", 1);
        ledger.note(1001, &started, 100, at(0), false);
        assert!(ledger.is_paid(1001, 1) && !ledger.is_paid(1002, 1));
        assert_eq!(used(&mut ledger, 1001), (0, 0));
    }

    #[test]
    fn each_record_is_charged_to_the_user_it_is_about() {
        let mut ledger = Ledger::new(SIZES);
        let caller = json!({ "value": { "id": "uid-1001" } });
        let intent = json!({
            "event_type": "launch.intent",
            "producer": { "role": "helper" },
            "who": { "caller": caller },
            "body": { "command": { "value": { "size_bytes": 9000 } } },
        });
        ledger.note(HELPER, &intent, 6000, at(0), true);
        assert_eq!(used(&mut ledger, 1001).0, 6000 + 9000 + LATER);
        let outcome = json!({
            "event_type": "execution.outcome",
            "producer": { "role": "helper" },
            "who": { "caller": caller },
        });
        ledger.note(HELPER, &outcome, 100, at(0), true);
        assert_eq!(used(&mut ledger, 1001).0, 6000 + 9000 + LATER + RECORD);
        // The helper's session names nobody.
        let session = json!({
            "event_type": "producer.epoch_started",
            "producer": { "role": "helper" },
        });
        ledger.note(HELPER, &session, 100, at(0), true);
        assert_eq!(ledger.members.len(), 1);
        let read = json!({
            "event_type": "audit.read",
            "producer": { "role": "collector" },
            "body": { "requester": caller },
        });
        ledger.note(1234, &read, 100, at(0), true);
        assert_eq!(used(&mut ledger, 1001).1, RECORD);
    }
}

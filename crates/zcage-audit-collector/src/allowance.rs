//! How much each member may still have recorded (SEC-RES-004), and how much of
//! the store is theirs, as [the design](../../../docs/design/zb-m1-users.md)
//! has it.
//!
//! It reads no clock and no file: the time is handed in, on a clock that nobody
//! can set, and what was recorded comes from [`Ledger::note`], whether it is
//! being written or was read from the store.

use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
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
/// What is set aside for the records of one launch, and the most that they may
/// come to.
const RECORDS: u64 = 96 << 10;
/// What is set aside in a member's part for one launch: its records, its file,
/// its evidence and the record that this expired.
pub(crate) const ROOM: u64 = 108 << 10;
/// What of a room is not for records: the file, the evidence and the later
/// record. The two are counted apart, so long evidence takes none of the
/// records' room.
const BESIDE: u64 = ROOM - RECORDS;
/// What of [`RECORDS`] is kept for what ends a launch: why it is ended (the time
/// limit or that its launcher is gone, never both), an unresolved and a final
/// outcome, each under 12 KiB with the longest names and 64 rules, and the end of
/// the session.
const ENDS: u64 = 3 * (12 << 10) + RECORD;
/// As many launches as have room at once: 6 MiB of a segment.
pub(crate) const ROOMS: usize = 64;
/// The collector's own part of the store.
const OWN: u64 = 64 << 20;
const HELPER: u32 = 0;
/// An allowance is what comes back in this long.
const DAY: u128 = Duration::from_secs(86_400).as_nanos();

/// What a piece of this many bytes is charged with.
pub(crate) fn charge(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX).max(RECORD)
}

/// What an intent of a launch without room asks for. `record` and `evidence`
/// are their lengths.
pub(crate) fn intent_need(record: usize, evidence: u64) -> Need {
    Need::Intent {
        cost: intent(record, evidence),
        beside: beside(evidence),
    }
}

/// What an intent is charged with, its evidence included.
fn intent(record: usize, evidence: u64) -> u64 {
    charge(record).saturating_add(beside(evidence))
}

fn beside(evidence: u64) -> u64 {
    evidence.max(RECORD).saturating_add(LATER)
}

/// The size of each member's two allowances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sizes {
    pub launches: u64,
    pub questions: u64,
    /// What one member may ever use of the store.
    pub part: u64,
    /// And all of them together.
    pub total: u64,
}

impl Sizes {
    /// From the size of the audit store and the number of members. A part is
    /// never less than one launch, and one question has a record.
    pub(crate) fn of(audit_bytes: u64, members: u32) -> Sizes {
        let total = audit_bytes.saturating_sub(OWN);
        let part = total / u64::from(members.max(1));
        Sizes {
            launches: (part / 8).clamp(LAUNCH, 128 << 20),
            questions: (part / 64).clamp(RECORD, 8 << 20),
            part: part.max(ROOM),
            total,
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
    /// Room for a launch, before there is a record of it.
    Room,
    /// An intent with no room, which gets its room with it: what it is charged
    /// with, and what of that is besides the record.
    Intent { cost: u64, beside: u64 },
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
    /// What the store holds that is charged to them.
    pub used: u64,
}

/// What is set aside for one launch, the helper's session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Room {
    pub user: u32,
    /// What its records have come to.
    records: u64,
    /// And what else was charged with its intent.
    rest: u64,
    /// What of `records` is the time limit and the outcomes.
    ends: u64,
    /// The connection that asked, until the session has started: the room ends
    /// with it.
    held: Option<u64>,
    /// Where its intent stands in the log, for a room made from the intent.
    /// `u64::MAX` for one that was asked for: that was in this start of the
    /// computer, so no recovery gives it back.
    at: u64,
    /// Given back, as nothing of it can run any more. It still says whose the
    /// session is.
    freed: bool,
}

/// Why there is no room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Short {
    /// There is in this many seconds.
    Wait(u32),
    /// The member's part of the store, or the total, has no more.
    Full,
    /// Only what is set aside for the launches that are open leaves no space.
    /// There is some again when one of them ends.
    Busy,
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
    /// What all members together have used of the store.
    used: u64,
    /// By the epoch of the helper's session.
    rooms: BTreeMap<u128, Room>,
    /// What the records of a helper's session without room came to so far, and
    /// how much of that no allowance has paid. They name nobody.
    unnamed: HashMap<u128, (u64, u64)>,
    /// The helper's sessions that have not ended and whose member the log says,
    /// by their start or their intent: whose, and what their records that name
    /// nobody have come to.
    named: HashMap<u128, (u32, u64)>,
    /// The log position at which this start of the computer began: what is
    /// before it cannot run any more. 0 if that is not known.
    pub booted: u64,
    /// Intents before this position have given their room back.
    pub freed: u64,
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
            used: 0,
            rooms: BTreeMap::new(),
            unnamed: HashMap::new(),
            named: HashMap::new(),
            booted: 0,
            freed: 0,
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
                used: 0,
            }
        })
    }

    /// Whether `user` has room for `need`: in their part of the store and in
    /// the total, and in the allowance for it. If not, the request is counted.
    /// `day` is the time of day.
    pub(crate) fn room(
        &mut self,
        user: u32,
        need: Need,
        now: Duration,
        day: u64,
    ) -> Result<(), Short> {
        let sizes = self.sizes;
        let stored = match need {
            Need::Session => LAUNCH,
            Need::Launch(bytes) => bytes,
            Need::Result | Need::Read => RECORD,
            Need::Room => ROOM,
            // The records' room, and besides it what this one needs.
            Need::Intent { beside, .. } => RECORDS.saturating_add(beside.max(BESIDE)),
        };
        let space = self.space(user, stored);
        let member = self.member(user, now);
        let (balance, size, needed, next) = match need {
            Need::Session | Need::Room => (&mut member.launches, sizes.launches, LAUNCH, LAUNCH),
            Need::Launch(bytes) | Need::Intent { cost: bytes, .. } => {
                (&mut member.launches, sizes.launches, bytes, LAUNCH)
            }
            Need::Result | Need::Read => (&mut member.questions, sizes.questions, RECORD, RECORD),
        };
        // More than the whole allowance could never be had.
        let needed = needed.min(size);
        let short = match (space, balance.wait(needed, size, now)) {
            // Nothing is counted: no limit refused it.
            (Some(Short::Busy), _) => return Err(Short::Busy),
            (Some(full), _) => full,
            (None, 0) => return Ok(()),
            (None, _) => Short::Wait(balance.wait(next.max(needed).min(size), size, now)),
        };
        if member.counted.is_empty() {
            member.since = (now, day);
            member.waited = Duration::ZERO;
        }
        let count = match need {
            Need::Result => &mut member.counted.results,
            Need::Read => &mut member.counted.reads,
            _ => &mut member.counted.launches,
        };
        *count = count.saturating_add(1);
        self.changed = true;
        Err(short)
    }

    /// Why `bytes` more do not fit into the member's part or into the total,
    /// with what is set aside counted as used. `None` if they fit. Waiting does
    /// not help where the records alone leave no space.
    fn space(&self, user: u32, bytes: u64) -> Option<Short> {
        let aside =
            |room: &Room| RECORDS.saturating_sub(room.records) + BESIDE.saturating_sub(room.rest);
        let used = self.members.get(&user).map_or(0, |member| member.used);
        let rooms = self.held_rooms();
        let mine = rooms.clone().filter(|room| room.user == user);
        let mine: u64 = mine.map(aside).sum();
        let all: u64 = rooms.map(aside).sum();
        let within = |used: u64, aside: u64, most: u64| {
            used.saturating_add(aside).saturating_add(bytes) <= most
        };
        let fits = |mine, all| {
            within(used, mine, self.sizes.part) && within(self.used, all, self.sizes.total)
        };
        match (fits(0, 0), fits(mine, all)) {
            (false, _) => Some(Short::Full),
            (true, false) => Some(Short::Busy),
            (true, true) => None,
        }
    }

    /// What the store has to keep free for the records of the launches that have
    /// room.
    pub(crate) fn aside(&self) -> u64 {
        let rest = |room: &Room| RECORDS.saturating_sub(room.records);
        self.held_rooms().map(rest).sum()
    }

    fn held_rooms(&self) -> impl Iterator<Item = &Room> + Clone {
        self.rooms.values().filter(|room| !room.freed)
    }

    /// The launch of the session `epoch`, if it has room.
    pub(crate) fn has_room(&self, epoch: u128) -> Option<&Room> {
        self.rooms.get(&epoch).filter(|room| !room.freed)
    }

    /// As many have room as can at once.
    pub(crate) fn no_more_rooms(&self) -> bool {
        self.held_rooms().count() >= ROOMS
    }

    /// Whose the session `epoch` is, if that is known.
    pub(crate) fn whose(&self, epoch: u128) -> Option<u32> {
        let room = self.rooms.get(&epoch).map(|room| room.user);
        room.or_else(|| self.named.get(&epoch).map(|&(user, _)| user))
    }

    /// Sets room aside for the session `epoch` of `user`'s launch. The room is
    /// the connection's until the session starts.
    pub(crate) fn set_room(&mut self, epoch: u128, user: u32, connection: u64) {
        // One whose start is in the store has started, before this run of the
        // collector, and has those records.
        let written = self.named.get(&epoch).map(|&(_, bytes)| bytes);
        let room = self.rooms.entry(epoch).or_insert(Room {
            user,
            records: written.unwrap_or(0),
            rest: 0,
            ends: 0,
            held: written.is_none().then_some(connection),
            at: u64::MAX,
            freed: false,
        });
        // Asked again on another connection, it is that one's.
        if room.held.is_some() {
            room.held = Some(connection);
        }
    }

    /// The helper has written what it can of the launches from before this
    /// start of the computer. None of them can run, so their room is free,
    /// whether or not their end is there.
    pub(crate) fn recovered(&mut self) {
        self.freed = self.booted;
        for room in self.rooms.values_mut() {
            room.freed |= room.at < self.freed;
        }
        self.changed = true;
    }

    /// The connection ended: what it had for sessions that never started is
    /// free.
    pub(crate) fn release(&mut self, connection: u64) {
        self.rooms.retain(|_, room| room.held != Some(connection));
    }

    /// Whether the launch of `epoch` had its room given back.
    pub(crate) fn given_back(&self, epoch: u128) -> bool {
        self.rooms.get(&epoch).is_some_and(|room| room.freed)
    }

    /// Whether a record of `length` bytes that ends nothing is more than the
    /// launch of `epoch` may have recorded. What its ends can still need is kept
    /// for them.
    pub(crate) fn over_quota(&self, epoch: u128, length: usize) -> bool {
        let over = |room: &Room| {
            let kept = ENDS.saturating_sub(room.ends);
            let with = room.records.saturating_add(charge(length));
            with.saturating_add(kept) > RECORDS
        };
        self.rooms.get(&epoch).is_some_and(over)
    }

    /// `record` of `length` bytes, from `sender`, is stored. With `charged` it
    /// is new to the allowances; without, they hold it already. What it takes of
    /// the store counts either way.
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
            match kind {
                // The asker's.
                "audit.read" => {
                    self.take(user, charge(length), now);
                    if !charged {
                        return;
                    }
                    self.member(user, now).questions.take(charge(length));
                }
                "requests.counted" if charged => {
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
            if kind == "producer.epoch_started"
                && let Some(room) = epoch.and_then(|epoch| self.rooms.get_mut(&epoch))
            {
                room.held = None;
            }
            let Some(user) = user(&record["who"]["caller"]) else {
                // The start and end of its session name nobody. They are the
                // member's whose launch it is, and take no allowance.
                if let Some(epoch) = epoch {
                    // Only a start says whose it is.
                    let whose = user(&record["ingestion"]["caller"]);
                    self.unnamed(epoch, kind, charge(length), whose, now, charged);
                }
                return;
            };
            let cost = match kind {
                "launch.intent" => {
                    let evidence = &record["body"]["command"]["value"]["size_bytes"];
                    intent(length, evidence.as_u64().unwrap_or(0))
                }
                _ => charge(length),
            };
            if kind == "launch.intent"
                && let Some(epoch) = epoch
            {
                let (before, unpaid) = self.unnamed.remove(&epoch).unwrap_or_default();
                self.take(user, before, now);
                self.pay(user, unpaid, now);
                let at = record["ingestion"]["log_position"].as_u64();
                let at = at.unwrap_or(u64::MAX);
                // An intent in the store has its room, also after a restart. It
                // no longer ends with a connection that asked for it.
                // A room that was there has these already.
                let written = self.named.get(&epoch).map_or(0, |&(_, bytes)| bytes);
                // Its end names nobody, and is this user's too.
                self.named.entry(epoch).or_insert((user, 0));
                let room = self.rooms.entry(epoch).or_insert(Room {
                    user,
                    records: written,
                    rest: 0,
                    ends: 0,
                    held: None,
                    at,
                    freed: false,
                });
                room.records = room.records.saturating_add(before);
                room.held = None;
                room.freed = at < self.freed;
            }
            if let Some(room) = epoch.and_then(|epoch| self.rooms.get_mut(&epoch)) {
                room.records = room.records.saturating_add(charge(length));
                room.rest = room.rest.saturating_add(cost - charge(length));
                if matches!(kind, "cancellation.request" | "execution.outcome") {
                    room.ends = room.ends.saturating_add(charge(length));
                }
            }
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
        self.take(user, cost, now);
        if charged {
            self.pay(user, cost, now);
        }
    }

    /// `bytes` come out of the allowance for `user`'s launches.
    fn pay(&mut self, user: u32, bytes: u64, now: Duration) {
        if bytes > 0 {
            self.member(user, now).launches.take(bytes);
            self.changed = true;
        }
    }

    /// `bytes` of the store are `user`'s.
    fn take(&mut self, user: u32, bytes: u64, now: Duration) {
        if bytes == 0 {
            return;
        }
        let member = self.member(user, now);
        member.used = member.used.saturating_add(bytes);
        self.used = self.used.saturating_add(bytes);
    }

    /// A record of the helper's that names nobody: the start or end of its
    /// session. They are the member's whom the start or an intent names.
    /// `whose` is who this record names.
    fn unnamed(
        &mut self,
        epoch: u128,
        kind: &str,
        bytes: u64,
        whose: Option<u32>,
        now: Duration,
        charged: bool,
    ) {
        let closed = kind == "producer.epoch_closed";
        // By the log alone, so that a restart finds the same.
        let whose = whose.or_else(|| self.named.get(&epoch).map(|&(user, _)| user));
        if let Some(user) = whose {
            self.take(user, bytes, now);
            if charged {
                self.pay(user, bytes, now);
            }
            if let Some(room) = self.rooms.get_mut(&epoch) {
                room.records = room.records.saturating_add(bytes);
            }
        } else if !closed {
            // Not yet a launch of anybody's. If no intent comes, they stay the
            // collector's own.
            let (so_far, unpaid) = self.unnamed.entry(epoch).or_default();
            *so_far = so_far.saturating_add(bytes);
            if charged {
                *unpaid = unpaid.saturating_add(bytes);
            }
        }
        if closed {
            // What was not used is free.
            self.rooms.remove(&epoch);
            self.named.remove(&epoch);
            self.unnamed.remove(&epoch);
        } else if let Some(user) = whose {
            let (_, so_far) = self.named.entry(epoch).or_insert((user, 0));
            *so_far = so_far.saturating_add(bytes);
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
    use crate::records::{self, Received, Socket};
    use serde_json::json;
    use std::collections::BTreeSet;
    use zcage_protocol::message::audit::{Event, Launched, Outcome, Redacted, Said};
    use zcage_protocol::message::{Command, Label, Limits};

    const SIZE: u64 = 128 << 20;
    const SIZES: Sizes = Sizes {
        launches: SIZE,
        questions: 8 << 20,
        part: 1 << 30,
        total: 4 << 30,
    };

    fn at(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// The intent has paid for the record that its evidence expired. So that
    /// record takes nothing from anybody, neither now nor after a restart.
    #[test]
    fn the_record_that_evidence_expired_was_paid_for_by_its_intent() {
        let mut ledger = Ledger::new(SIZES);
        let of = json!({ "value": { "id": "uid-1001" } });
        let intent = json!({
            "event_type": "launch.intent",
            "producer": { "role": "supervisor" },
            "who": { "caller": of },
            "body": { "command": { "value": { "size_bytes": 100 } } },
        });
        ledger.note(HELPER, &intent, 2000, at(0), true);
        // Itself, its evidence, the later record and the launch's file.
        assert_eq!(ledger.used, 4 * RECORD);
        let own = crate::records::Own {
            event_id: 1,
            epoch: 2,
            sequence: 3,
            at: at(5),
            log_position: 4,
        };
        let expired = own.expired(6, 7, 8, 30);
        let length = expired.to_string().len();
        assert!(charge(length) == RECORD, "it is longer than was paid for");
        let left = |ledger: &mut Ledger| {
            let used = ledger.members[&1001].used;
            let member = ledger.member(1001, at(0));
            let launches = member.launches.left(SIZES.launches, at(0));
            (
                used,
                launches,
                member.questions.left(SIZES.questions, at(0)),
            )
        };
        let before = left(&mut ledger);
        ledger.changed = false;
        for charged in [true, false] {
            ledger.note(995, &expired, length, at(0), charged);
            assert_eq!(left(&mut ledger), before);
            assert_eq!((ledger.used, ledger.changed), (4 * RECORD, false));
            assert_eq!(ledger.members.len(), 1);
        }
    }

    #[test]
    fn the_sizes_are_those_of_the_design() {
        const GIB: u64 = 1 << 30;
        let alone = Sizes::of(4 * GIB, 1);
        assert_eq!((alone.launches, alone.questions), (SIZE, 8 << 20));
        assert_eq!((alone.part, alone.total), (4032 << 20, 4032 << 20));
        // 504 MiB each.
        let of_eight = Sizes::of(4 * GIB, 8);
        assert_eq!(of_eight.launches, 63 << 20);
        assert_eq!(of_eight.questions, (504 << 20) / 64);
        // Never less than one launch and one question.
        let least = Sizes {
            launches: LAUNCH,
            questions: RECORD,
            part: ROOM,
            total: 0,
        };
        assert_eq!(Sizes::of(0, 0), least);
        let total = 64 << 20;
        assert_eq!(Sizes::of(128 << 20, u32::MAX), Sizes { total, ..least });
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
        assert_eq!(
            ledger.room(1001, Need::Session, at(0), 7),
            Err(Short::Wait(30))
        );
        assert_eq!(
            ledger.room(1001, Need::Session, at(29), 7),
            Err(Short::Wait(1))
        );
        assert_eq!(ledger.room(1001, Need::Session, at(30), 7), Ok(()));
        // One record needs less, and hears when a launch can start.
        ledger.member(1001, at(0)).launches = Balance::of(0, at(30));
        assert_eq!(
            ledger.room(1001, Need::Launch(RECORD), at(30), 7),
            Err(Short::Wait(30))
        );
        assert_eq!(ledger.room(1001, Need::Launch(RECORD), at(33), 7), Ok(()));
        // A question's record: 8 MiB in a day is one in 43 seconds.
        ledger.member(1001, at(0)).questions = Balance::of(0, at(33));
        assert_eq!(
            ledger.room(1001, Need::Result, at(33), 7),
            Err(Short::Wait(43))
        );
        assert_eq!(
            ledger.room(1001, Need::Read, at(33), 7),
            Err(Short::Wait(43))
        );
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
            assert_eq!(
                ledger.room(1001, Need::Session, at(0), day),
                Err(Short::Wait(30))
            );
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

    /// SEC-RES-004: the helper asked again, after a restart that forgot the
    /// room of a session that had started.
    #[test]
    fn an_intent_counts_what_came_before_its_room() {
        let mut ledger = Ledger::new(SIZES);
        let epoch = "00000000-0000-4000-8000-000000000009";
        let record = |kind: &str, who: serde_json::Value| {
            json!({
                "event_type": kind,
                "producer": { "role": "helper", "epoch": epoch },
                "who": who,
                "ingestion": { "log_position": 1 },
            })
        };
        let theirs = json!({ "caller": { "value": { "id": "uid-1001" } } });
        let started = record("producer.epoch_started", json!({}));
        let intended = record("launch.intent", theirs);
        ledger.note(HELPER, &started, RECORD as usize, at(0), true);
        ledger.set_room(number(epoch).unwrap(), 1001, 7);
        ledger.note(HELPER, &intended, RECORD as usize, at(0), true);
        ledger.release(7);
        let room = ledger.has_room(number(epoch).unwrap()).unwrap();
        assert_eq!(room.records, 2 * RECORD);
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

    fn record(role: &str, kind: &str, caller: Option<u32>) -> Value {
        let mut record = json!({
            "event_type": kind,
            "producer": { "role": role, "epoch": format!("{:032x}", 7) },
        });
        if let Some(caller) = caller {
            let id = json!({ "value": { "id": format!("uid-{caller}") } });
            record["who"] = json!({ "caller": id });
            record["body"] = json!({ "requester": id });
        }
        record
    }

    /// SEC-RES-004: the largest launch that can be recorded gets everything in,
    /// in any order, and each of its ends is as small as [`ENDS`] counts on.
    #[test]
    fn the_largest_launch_gets_everything_in_in_any_order() {
        let long = |n: u32| Label::new(&format!("{n:0>128}")).unwrap();
        let launch = || Launched {
            request_id: u128::MAX,
            caller: u32::MAX - 2,
            parent: Some(u128::MAX - 1),
            workload: u128::MAX - 3,
            sandbox: u128::MAX - 4,
            gvisor: long(1),
            policy_revision: [255; 32],
            rules: (0..64).map(long).collect(),
        };
        let host = long(2);
        let time = Duration::from_millis(4_000_000_000_999);
        let built = |sequence: u64, event: Event| {
            let from = Received {
                socket: Socket::Helper,
                sender: HELPER,
                at: time,
                log_position: 9_007_199_254_740_990,
                host: &host,
                arch: "aarch64",
                member: Some(u32::MAX - 2),
            };
            let said = Said {
                event_id: u128::MAX - 9,
                epoch: 7,
                sequence,
                at: time,
                event,
            };
            let record = records::record(&said, &from).unwrap();
            let length = record.to_string().len();
            (record, length)
        };
        let later = 9_007_199_254_740_990;
        let (intent, launched) = (9, launch);
        let command = Command::new(vec!["/probe".to_owned()]).unwrap();
        let command = Redacted::of(&command);
        let mut first = built(
            later,
            Event::Intent {
                launch: launched(),
                profile: long(3),
                decisions: (1..=64).map(|n| u128::MAX - 100 - n).collect(),
                command: command.clone(),
                limits: Limits {
                    cpu_thousandths: u32::MAX,
                    memory_bytes: later,
                    processes: u32::MAX,
                    scratch_bytes: later,
                    wall_ms: u32::MAX,
                    input_bytes: later,
                    input_entries: u32::MAX,
                },
            },
        );
        first.0["body"]["command"] =
            records::reference(u128::MAX, u128::MAX, &[255; 32], later, &command);
        first.1 = first.0.to_string().len();
        let started = built(
            later,
            Event::WorkloadStarted {
                launch: launched(),
                intent,
                started: time,
            },
        );
        let outcome = |outcome| {
            let event = Event::Outcome {
                launch: launched(),
                intent,
                outcome,
            };
            built(later, event)
        };
        let cancellation = Some(8);
        let ends = [
            built(
                later,
                Event::TimeLimit {
                    launch: launched(),
                    intent,
                },
            ),
            built(
                later,
                Event::LauncherGone {
                    launch: launched(),
                    intent,
                },
            ),
            built(
                later,
                Event::Stop {
                    launch: launched(),
                    intent,
                },
            ),
            outcome(Outcome::Unresolved {
                started: time,
                cancellation,
            }),
            outcome(Outcome::TimeLimit {
                started: time,
                ended: time,
                cancellation,
            }),
        ];
        for (_, length) in &ends {
            assert!(*length < 12 << 10, "{length}");
        }
        // One launch has one reason at most, and here it has all three.
        let rest = [&started, &ends[0], &ends[1], &ends[2], &ends[3], &ends[4]];
        let start = built(1, Event::SessionStarted);
        let closed = built(later, Event::SessionClosed);
        for n in 0..720 {
            // The order number `n` of the six.
            let (mut left, mut n) = (rest.to_vec(), n);
            let mut ledger = Ledger::new(SIZES);
            ledger.set_room(7, u32::MAX - 2, 1);
            for (record, length) in [&start, &first] {
                ledger.note(HELPER, record, *length, at(0), true);
            }
            while !left.is_empty() {
                let next = left.remove(n % left.len());
                n /= left.len() + 1;
                let (record, length) = next;
                let is_end = ends.iter().any(|end| std::ptr::eq(end, next));
                assert!(is_end || !ledger.over_quota(7, *length), "{length}");
                ledger.note(HELPER, record, *length, at(0), true);
            }
            ledger.note(HELPER, &closed.0, closed.1, at(0), true);
        }
    }

    /// SEC-RES-004: whatever launches with long evidence write of what they may,
    /// the part and the total hold it. Nothing here works out what is set aside.
    #[test]
    fn launches_with_room_cannot_pass_the_part_or_the_total() {
        // Not a whole number of launches, so that a sum that asks for too
        // little lets one more in.
        const MOST: u64 = 1_200_000;
        const EVIDENCE: u64 = 200_000;
        let said = |kind: &str, epoch: u128, caller: Option<u32>| {
            let mut record = record("helper", kind, caller);
            record["producer"]["epoch"] = json!(format!("{epoch:032x}"));
            record["body"]["command"]["value"]["size_bytes"] = json!(EVIDENCE);
            record
        };
        for (part, total) in [(MOST, u64::MAX), (u64::MAX, MOST)] {
            for with_room in [true, false] {
                let launches = 1 << 40;
                let mut ledger = Ledger::new(Sizes {
                    launches,
                    part,
                    total,
                    ..SIZES
                });
                let mut granted = 0;
                for epoch in 100.. {
                    let need = match with_room {
                        true => Need::Room,
                        false => intent_need(100, EVIDENCE),
                    };
                    if ledger.room(1001, need, at(0), 0).is_err() {
                        break;
                    }
                    if with_room {
                        ledger.set_room(epoch, 1001, 1);
                        let start = said("producer.epoch_started", epoch, None);
                        ledger.note(HELPER, &start, 100, at(0), true);
                        let over = Need::Launch(EVIDENCE - RECORD);
                        if ledger.room(1001, over, at(0), 0).is_err() {
                            break;
                        }
                    }
                    let intent = said("launch.intent", epoch, Some(1001));
                    ledger.note(HELPER, &intent, 100, at(0), true);
                    granted += 1;
                }
                // Something of their own, for as long as it is taken.
                let own = record("launcher", "authorization.decision", Some(1001));
                while ledger.room(1001, Need::Launch(RECORD), at(0), 0).is_ok() {
                    ledger.note(1001, &own, 100, at(0), true);
                }
                for epoch in 100..100 + granted {
                    let more = said("execution.started", epoch, Some(1001));
                    while !ledger.over_quota(epoch, 100) {
                        ledger.note(HELPER, &more, 100, at(0), true);
                    }
                    let end = said("execution.outcome", epoch, Some(1001));
                    for _ in 0..3 {
                        ledger.note(HELPER, &end, 12 << 10, at(0), true);
                    }
                    let closed = said("producer.epoch_closed", epoch, None);
                    ledger.note(HELPER, &closed, 100, at(0), true);
                }
                assert!(granted > 2, "{granted}");
                let used = ledger.members[&1001].used;
                assert!(used <= MOST && ledger.used <= MOST, "{used} {with_room}");
            }
        }
    }

    /// SEC-RES-004, SEC-RES-002: the record of why a launch is ended takes from what
    /// is kept for its ends, whichever the reason is. So it is not kept twice.
    #[test]
    fn either_reason_to_end_a_launch_uses_what_is_kept_for_its_ends() {
        for trigger in ["wall_time_limit", "launcher_gone"] {
            let mut ledger = Ledger::new(SIZES);
            ledger.set_room(7, 1001, 1);
            let mut reason = record("helper", "cancellation.request", Some(1001));
            reason["body"]["trigger"] = json!({ "value": trigger });
            ledger.note(HELPER, &reason, 12 << 10, at(0), true);
            // What is left beside the other ends, to the byte.
            let free = usize::try_from(RECORDS - ENDS).unwrap();
            assert!(!ledger.over_quota(7, free), "{trigger}");
            assert!(ledger.over_quota(7, free + 1), "{trigger}");
        }
    }

    /// SEC-RES-004: the helper's records that name nobody are the member's whose
    /// launch it is, also when they were read before the intent.
    #[test]
    fn a_launch_counts_the_same_to_the_part_before_and_after_a_restart() {
        let records = [
            record("helper", "producer.epoch_started", None),
            record("helper", "launch.intent", Some(1001)),
            record("helper", "execution.outcome", Some(1001)),
            record("helper", "producer.epoch_closed", None),
        ];
        // Four records of 400 KiB, and with the intent its evidence and what
        // comes later.
        let used = 4 * 100 * RECORD + RECORD + LATER;
        for (asked, named) in [(false, false), (true, false), (true, true)] {
            let mut records = records.clone();
            if named {
                records[0]["ingestion"]["caller"] = json!({ "value": { "id": "uid-1001" } });
            }
            let mut ledger = Ledger::new(SIZES);
            if asked {
                ledger.set_room(7, 1001, 1);
            }
            for record in &records {
                ledger.note(HELPER, record, 100 * RECORD as usize, at(0), true);
            }
            // SEC-RES-004: the member whose launch it is pays for all of them.
            assert_eq!(self::used(&mut ledger, 1001).0, used);
            assert_eq!(ledger.members[&1001].used, used, "{asked}");
            assert_eq!(ledger.used, used);
            assert!(ledger.rooms.is_empty() && ledger.unnamed.is_empty());
            assert!(ledger.named.is_empty());
        }
    }

    /// SEC-RES-004.
    #[test]
    fn a_full_part_takes_no_record_of_a_launch_and_says_so_before_any_wait() {
        let mut ledger = Ledger::new(SIZES);
        ledger.member(1001, at(0)).used = SIZES.part - 100;
        let need = Need::Launch(RECORD);
        assert_eq!(ledger.room(1001, need, at(0), 0), Err(Short::Full));
        // Waiting would not help, also with an allowance that has nothing left.
        ledger.member(1001, at(0)).launches = Balance::of(0, at(0));
        assert_eq!(ledger.room(1001, need, at(0), 0), Err(Short::Full));
        assert_eq!(ledger.room(1002, need, at(0), 0), Ok(()));
    }

    /// SEC-RES-004: a session whose start got no room stays nobody's, and one
    /// that ends leaves nothing behind.
    #[test]
    fn a_session_that_names_no_member_stays_nobodys() {
        let mut ledger = Ledger::new(SIZES);
        let started = record("helper", "producer.epoch_started", None);
        ledger.note(HELPER, &started, 100, at(0), true);
        // Room asked for after the start was written names nobody in the log.
        ledger.set_room(7, 1001, 1);
        let closed = record("helper", "producer.epoch_closed", None);
        ledger.note(HELPER, &closed, 100, at(0), true);
        assert!(ledger.rooms.is_empty() && ledger.named.is_empty());
        assert!(ledger.unnamed.is_empty());
        assert_eq!(ledger.used, 0);
    }

    #[test]
    fn a_started_sessions_room_ends_with_no_connection() {
        let mut ledger = Ledger::new(SIZES);
        ledger.set_room(7, 1001, 1);
        let started = record("helper", "producer.epoch_started", None);
        ledger.note(HELPER, &started, 100, at(0), true);
        // Asked again, by the helper that was started again.
        ledger.set_room(7, 1001, 2);
        ledger.release(2);
        ledger.release(1);
        assert!(ledger.has_room(7).is_some());
    }

    /// What one launch's session has in the log, counted again from the records.
    #[derive(Default)]
    struct Tally {
        records: u64,
        rest: u64,
        named: Option<u32>,
        intended: Option<(u32, u64)>,
        closed: bool,
    }

    /// The log, and what a collector knows besides it while it runs.
    #[derive(Default)]
    struct World {
        log: Vec<(u32, Value, usize)>,
        /// Rooms asked for in this run: whose, and the connection that holds it
        /// until the session starts.
        asked: BTreeMap<u128, (u32, Option<u64>)>,
        /// The sessions whose start names their member.
        named: BTreeSet<u128>,
        booted: u64,
        freed: u64,
    }

    /// What the store holds that is each member's, what is still to come out of
    /// their part, and what the store keeps free.
    fn owed(world: &World) -> (BTreeMap<u32, u64>, BTreeMap<u32, u64>, u64) {
        let mut sessions: BTreeMap<u128, Tally> = BTreeMap::new();
        let (mut used, mut extra, mut aside) = (BTreeMap::new(), BTreeMap::new(), 0);
        for (_, record, length) in &world.log {
            let caller = |holder: &Value| holder["value"]["id"].as_str().and_then(uid);
            if record["producer"]["role"] == "collector" {
                let user = caller(&record["body"]["requester"]).unwrap();
                *used.entry(user).or_default() += charge(*length);
                continue;
            }
            let epoch = number(record["producer"]["epoch"].as_str().unwrap()).unwrap();
            let session = sessions.entry(epoch).or_default();
            session.records += charge(*length);
            if record["event_type"] == "launch.intent" {
                let user = caller(&record["who"]["caller"]).unwrap();
                let size = record["body"]["command"]["value"]["size_bytes"].as_u64();
                session.rest = intent(*length, size.unwrap()) - charge(*length);
                let position = record["ingestion"]["log_position"].as_u64().unwrap();
                session.intended = Some((user, position));
            }
            session.named = session.named.or(caller(&record["ingestion"]["caller"]));
            session.closed |= record["event_type"] == "producer.epoch_closed";
        }
        for &epoch in world.asked.keys() {
            sessions.entry(epoch).or_default();
        }
        for (epoch, session) in sessions {
            let asked = world.asked.get(&epoch).map(|&(user, _)| user);
            let intended = session.intended.map(|(user, _)| user);
            // Without an intent, and with a start that names nobody, its
            // records are nobody's.
            if let Some(user) = intended.or(session.named) {
                *used.entry(user).or_default() += session.records + session.rest;
            }
            // A room is there while it was asked for in this run, or an intent
            // holds it.
            let before = session.intended.is_some_and(|(_, at)| at < world.freed);
            if let Some(user) = intended.or(asked)
                && !session.closed
                && !before
            {
                let records = RECORDS.saturating_sub(session.records);
                let beside = (ROOM - RECORDS).saturating_sub(session.rest);
                *extra.entry(user).or_default() += records + beside;
                aside += records;
            }
        }
        (used, extra, aside)
    }

    fn agrees(ledger: &mut Ledger, world: &World, step: usize) {
        let (used, extra, aside) = owed(world);
        assert_eq!(ledger.aside(), aside, "step {step}");
        let of = |map: &BTreeMap<u32, u64>, user| map.get(&user).copied().unwrap_or(0);
        let total = used.values().sum::<u64>() + extra.values().sum::<u64>();
        assert_eq!(ledger.used, used.values().sum::<u64>(), "step {step}");
        for user in [1001, 1002] {
            let member = ledger.members.get(&user).map_or(0, |member| member.used);
            assert_eq!(member, of(&used, user), "step {step}");
            // To the byte, for the part and for the total.
            let part = of(&used, user) + of(&extra, user);
            for (part, total) in [(part, u64::MAX), (u64::MAX, total)] {
                ledger.sizes.part = part;
                ledger.sizes.total = total;
                assert_eq!(ledger.space(user, 0), None, "step {step}");
                assert!(ledger.space(user, 1).is_some(), "step {step}");
            }
            ledger.sizes = SIZES;
        }
    }

    /// SEC-RES-004: what is set aside and what is taken are what a second count
    /// from the records says, after every step of a long mixed order.
    #[test]
    fn nothing_is_counted_twice_or_left_out_in_any_order() {
        // Xorshift: the same order every time.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut draw = move |most: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % most
        };
        let mut ledger = Ledger::new(SIZES);
        let mut world = World::default();
        // The sessions that can still be written to: whose, started, intended.
        let mut open: BTreeMap<u128, (u32, bool, bool)> = BTreeMap::new();
        let mut next = 0;
        let mut given_back = 0;
        let mut returned = 0;
        for step in 0..3000 {
            let pick = open
                .keys()
                .copied()
                .nth(draw(open.len().max(1) as u64) as usize);
            let session = pick.map(|epoch| (epoch, open[&epoch]));
            let length = 1 + draw(12_000) as usize;
            let position = world.log.len() as u64 + 1;
            let helper = |kind: &str, epoch: u128, caller: Option<u32>| {
                let mut record = record("helper", kind, caller);
                record["producer"]["epoch"] = json!(format!("{epoch:032x}"));
                record["ingestion"] = json!({ "log_position": position });
                record
            };
            let mut said = None;
            match (draw(40), session) {
                (0..=5, _) if open.len() < 12 => {
                    next += 1;
                    let user = 1001 + draw(2) as u32;
                    open.insert(next, (user, false, false));
                    // Not every helper asks first.
                    if draw(4) > 0 {
                        let connection = draw(3);
                        ledger.set_room(next, user, connection);
                        world.asked.insert(next, (user, Some(connection)));
                    }
                }
                // Also after a restart that forgot the room of a session whose
                // start names its member.
                (6..=8, Some((epoch, (user, started, intended))))
                    if world.asked.contains_key(&epoch) || world.named.contains(&epoch) =>
                {
                    let connection = draw(3);
                    ledger.set_room(epoch, user, connection);
                    let asked = world.asked.entry(epoch);
                    let held = &mut asked.or_insert((user, (!started).then_some(connection))).1;
                    returned += usize::from(!intended && started && held.is_none());
                    *held = held.map(|_| connection);
                }
                (9..=14, Some((epoch, (user, false, _)))) => {
                    let mut start = helper("producer.epoch_started", epoch, None);
                    // As the collector names whom it has room for.
                    if let Some(&(member, _)) = world.asked.get(&epoch) {
                        let id = json!({ "id": format!("uid-{member}") });
                        start["ingestion"]["caller"] = json!({ "value": id });
                        world.named.insert(epoch);
                    }
                    said = Some((HELPER, start));
                    open.insert(epoch, (user, true, false));
                    if let Some(asked) = world.asked.get_mut(&epoch) {
                        asked.1 = None;
                    }
                }
                (15..=17, Some((epoch, (_, true, false)))) => {
                    said = Some((HELPER, helper("authorization.decision", epoch, None)));
                }
                (18..=22, Some((epoch, (user, true, false)))) => {
                    let mut intent = helper("launch.intent", epoch, Some(user));
                    let most = if draw(8) == 0 { 200_000 } else { 6_000 };
                    let evidence = draw(most);
                    intent["body"]["command"] = json!({ "value": { "size_bytes": evidence } });
                    said = Some((HELPER, intent));
                    open.insert(epoch, (user, true, true));
                }
                (23..=28, Some((epoch, (user, true, true)))) => {
                    said = Some((HELPER, helper("execution.outcome", epoch, Some(user))));
                }
                (29..=31, Some((epoch, (_, true, _)))) => {
                    said = Some((HELPER, helper("producer.epoch_closed", epoch, None)));
                    open.remove(&epoch);
                }
                (32..=33, _) => {
                    let user = 1001 + draw(2) as u32;
                    said = Some((0, record("collector", "audit.read", Some(user))));
                }
                (34, _) => {
                    let connection = draw(3);
                    ledger.release(connection);
                    let lost = |held: &(u32, Option<u64>)| held.1 == Some(connection);
                    open.retain(|epoch, _| !world.asked.get(epoch).is_some_and(lost));
                    world.asked.retain(|_, held| !lost(held));
                }
                (35, _) => {
                    // The collector starts again, and now and then the computer.
                    if draw(2) == 0 {
                        world.booted = position;
                    }
                    let mut after = Ledger::new(SIZES);
                    after.booted = world.booted;
                    after.freed = world.freed;
                    // The allowances come from the file of usage.
                    for (&user, member) in &ledger.members {
                        let mut member = *member;
                        member.used = 0;
                        after.members.insert(user, member);
                    }
                    for (sender, record, length) in &world.log {
                        after.note(*sender, record, *length, at(0), false);
                    }
                    for user in [1001, 1002] {
                        assert_eq!(
                            used(&mut after, user),
                            used(&mut ledger, user),
                            "step {step}"
                        );
                    }
                    ledger = after;
                    // Rooms that no intent holds are gone with the run.
                    world.asked.clear();
                    open.retain(|_, session| session.1);
                }
                (36, _) => {
                    let before = ledger.aside();
                    ledger.recovered();
                    world.freed = world.booted;
                    given_back += usize::from(ledger.aside() < before);
                }
                _ => {}
            }
            if let Some((sender, record)) = said {
                ledger.note(sender, &record, length, at(0), true);
                world.log.push((sender, record, length));
            }
            agrees(&mut ledger, &world, step);
        }
        // The order got everywhere.
        assert!(
            next > 100 && given_back > 0 && returned > 0,
            "{next} {given_back} {returned}"
        );
    }

    #[test]
    fn a_read_takes_of_the_askers_part() {
        let mut ledger = Ledger::new(SIZES);
        let read = record("collector", "audit.read", Some(1001));
        ledger.note(0, &read, 100, at(0), false);
        assert_eq!((ledger.members[&1001].used, ledger.used), (RECORD, RECORD));
        // It was charged before the file of usage was written.
        assert_eq!(self::used(&mut ledger, 1001), (0, 0));
    }
}

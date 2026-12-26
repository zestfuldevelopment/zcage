//! From when each record counts for retention (SEC-AUD-006).
//!
//! An age is measured from when the collector got a record, by its clock, and
//! that clock can be wrong: a computer without a battery for it starts with an
//! old time until it is set. So the collector records both of its clocks and the
//! computer's boot ID in `clock.read`, at each of its starts and at each jump,
//! and the ages are corrected by these. **Where a correction is not certain, a
//! record waits or counts from a later time, so it is kept too long and not too
//! short.**
//!
//! A clock that was far ahead would keep what comes after it for years. So
//! there is a second measure that needs no time of day: **how long the
//! computer has been on since the record, for certain,** added up from the
//! readings of the clock that nobody sets, over all starts. While the log is
//! in doubt the collector reads once an hour for this.

use serde_json::Value;
use std::ops::Range;
use std::time::Duration;

/// How far the collector's clock may move against the one that nobody sets
/// before that is a jump.
pub const STEP: Duration = Duration::from_secs(3600);

/// The collector's two clocks at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    /// Which start of the computer it is.
    pub boot: u128,
    /// The time of day, since 1970.
    pub time: Duration,
    /// Since the computer started, on a clock that nobody sets and that also
    /// runs while it sleeps.
    pub since_boot: Duration,
}

impl Reading {
    /// Whether the time of day moved by more than [`STEP`] against the other
    /// clock between the two readings of one start, either way.
    pub fn jumped_from(&self, then: &Reading) -> bool {
        (self.time + then.since_boot).abs_diff(then.time + self.since_boot) > STEP
    }
}

/// What the records of a store say of its clock. They are noted in the order of
/// the log, and each has a place in it.
#[derive(Clone, Debug, Default)]
pub struct Ages {
    noted: usize,
    /// The latest time that the log had before the last start of the computer or
    /// the last jump. It is never forgotten.
    before: Duration,
    /// The latest time of what was recorded since.
    latest: Duration,
    /// The start that the records are from: the place of its first reading, and
    /// the reading that the next one is compared with.
    boot: Option<(usize, Reading)>,
    /// The records of these places count from this time. A later entry is over
    /// an earlier one.
    moved: Vec<(Range<usize>, Duration)>,
    /// Records that wait for a clock that can be used.
    waiting: Vec<Waiting>,
    /// The start of the computer of the last reading, and the furthest that
    /// its steady clock was read.
    steady: Option<(u128, Duration)>,
    /// How long the computer was on for certain, between all readings so far.
    on: Duration,
    /// The place of each reading, and `on` as it was then.
    readings: Vec<(usize, Duration)>,
}

/// The records from a reading on whose time was more than [`STEP`] before one
/// that the log already had: at a start of the computer, or after a jump.
#[derive(Clone, Debug)]
struct Waiting {
    from: usize,
    /// `None` while they reach into the start that the records are still from.
    to: Option<usize>,
    /// The time that a clock has to be at again.
    past: Duration,
}

impl Ages {
    /// Notes the next record of the log, and gives its place.
    pub fn note(&mut self, record: &Value) -> usize {
        let place = self.noted;
        self.noted += 1;
        if let Some(now) = reading(record) {
            self.clock(place, now);
        } else if let Some(at) = ingested_at(record) {
            self.latest = self.latest.max(at);
        }
        place
    }

    fn clock(&mut self, place: usize, now: Reading) {
        // Between two readings of one start the computer was on. What lies
        // between the last one and a shutdown is not counted.
        let furthest = match self.steady {
            Some((boot, furthest)) if boot == now.boot => {
                self.on += now.since_boot.saturating_sub(furthest);
                furthest.max(now.since_boot)
            }
            _ => now.since_boot,
        };
        self.steady = Some((now.boot, furthest));
        self.readings.push((place, self.on));
        match self.boot {
            Some((first, then)) if then.boot == now.boot => {
                if now.jumped_from(&then) {
                    // All since this start of the computer counts from now.
                    self.moved.push((first..place + 1, now.time));
                    self.boot = Some((first, now));
                    // A clock that jumped back may be the wrong one now.
                    self.wait_if_behind(first, now.time);
                } else {
                    self.latest = self.latest.max(now.time);
                }
            }
            _ => {
                for waiting in &mut self.waiting {
                    waiting.to.get_or_insert(place);
                }
                self.wait_if_behind(place, now.time);
                self.boot = Some((place, now));
            }
        }
        self.waiting.retain(|waiting| {
            let passed = now.time + STEP >= waiting.past;
            if passed {
                let to = waiting.to.unwrap_or(place + 1);
                self.moved.push((waiting.from..to, now.time));
            }
            !passed
        });
    }

    /// Takes a new time of day, at a start or a jump. If it is behind what the
    /// log had, what is recorded from `from` on waits: nothing says which of the
    /// two times was wrong.
    fn wait_if_behind(&mut self, from: usize, time: Duration) {
        self.before = self.before.max(self.latest);
        self.latest = time;
        if time + STEP < self.before {
            self.waiting.push(Waiting {
                from,
                to: None,
                past: self.before,
            });
        }
    }

    /// How long the computer has been on since the record at `place`, for
    /// certain, by the readings noted so far. It is never more than the time
    /// that has passed, whatever the time of day said.
    pub fn passed(&self, place: usize) -> Duration {
        let first = self.readings.partition_point(|&(at, _)| at <= place);
        match self.readings.get(first..) {
            Some([(_, from), .., (_, to)]) => to.saturating_sub(*from),
            _ => Duration::ZERO,
        }
    }

    /// The time on the steady clock at which the next reading of this start is
    /// due, for [`Ages::passed`]. `None` while no time of day is in doubt, so
    /// that no more readings are taken than at starts and jumps.
    pub fn next_reading(&self) -> Option<Duration> {
        let (_, furthest) = self.steady?;
        (!self.waiting.is_empty()).then_some(furthest + STEP)
    }

    /// The reading that the next one of the same start is compared with.
    pub fn reference(&self) -> Option<Reading> {
        self.boot.map(|(_, reading)| reading)
    }

    /// From when the record at `place`, which the collector got at `at`, counts.
    /// `None` if that is not known yet, so that it is kept.
    pub fn counts_from(&self, place: usize, at: Duration) -> Option<Duration> {
        let waits =
            |waiting: &Waiting| waiting.from <= place && waiting.to.is_none_or(|to| place < to);
        if self.waiting.iter().any(waits) {
            return None;
        }
        let mut moved = self.moved.iter().rev();
        let moved = moved.find(|(places, _)| places.contains(&place));
        Some(moved.map_or(at, |&(_, to)| to))
    }
}

/// When the collector got `record`, since 1970.
pub fn ingested_at(record: &Value) -> Option<Duration> {
    crate::evidence::moment(record["ingestion"]["ingested_at"].as_str()?)
}

/// The clocks in `record`, if it is the collector's record of them.
fn reading(record: &Value) -> Option<Reading> {
    if record["event_type"] != "clock.read" || record["producer"]["role"] != "collector" {
        return None;
    }
    let body = &record["body"];
    let boot = body["boot_id"]["value"].as_str()?.replace('-', "");
    Some(Reading {
        boot: u128::from_str_radix(&boot, 16).ok()?,
        time: ingested_at(record)?,
        since_boot: Duration::from_millis(body["since_boot_ms"]["value"].as_u64()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MINUTE: u64 = 60;
    const HOUR: u64 = 3600;
    const DAY: u64 = 86_400;
    /// 1 June 2026.
    const JUNE: u64 = 1_780_272_000;

    /// A log, made up record by record.
    #[derive(Default)]
    struct Log {
        ages: Ages,
        /// Of each record that is no reading: its place and its time.
        all: Vec<(usize, Duration)>,
    }

    fn stamp(seconds: u64) -> String {
        // Within the few years that a test needs, by hand.
        let days = seconds / DAY;
        let (mut year, mut left) = (1970, days);
        let length = |y: u64| if y.is_multiple_of(4) { 366 } else { 365 };
        while left >= length(year) {
            left -= length(year);
            year += 1;
        }
        let february = if year.is_multiple_of(4) { 29 } else { 28 };
        let months = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let mut month = 0;
        while left >= months[month] {
            left -= months[month];
            month += 1;
        }
        let (hour, minute, second) = (seconds % DAY / HOUR, seconds % HOUR / 60, seconds % 60);
        format!(
            "{year:04}-{:02}-{:02}T{hour:02}:{minute:02}:{second:02}Z",
            month + 1,
            left + 1
        )
    }

    impl Log {
        /// A reading of start `boot`, so long after it, when the clock says `time`.
        fn clock(&mut self, boot: u32, since: u64, time: u64) -> &mut Log {
            self.ages.note(&json!({
                "event_type": "clock.read",
                "producer": { "role": "collector" },
                "ingestion": { "ingested_at": stamp(time) },
                "body": {
                    "boot_id": { "value": format!("{boot:032x}") },
                    "since_boot_ms": { "value": since * 1000 },
                },
            }));
            self
        }

        /// A record that the collector got at `time`.
        fn record(&mut self, time: u64) -> &mut Log {
            let record = json!({ "ingestion": { "ingested_at": stamp(time) } });
            let place = self.ages.note(&record);
            self.all.push((place, Duration::from_secs(time)));
            self
        }

        /// From when each record counts, in the order of the log.
        fn counted(&self) -> Vec<Option<u64>> {
            let counts = |&(place, at)| self.ages.counts_from(place, at);
            let all = self.all.iter().map(counts);
            all.map(|at| at.map(|at| at.as_secs())).collect()
        }
    }

    #[test]
    fn without_a_reading_a_record_counts_from_its_own_time() {
        let mut log = Log::default();
        log.record(JUNE).record(JUNE - 100 * DAY);
        assert_eq!(log.counted(), [Some(JUNE), Some(JUNE - 100 * DAY)]);
    }

    /// The four steps of the finding: off for 40 days, started with the time at
    /// which it was switched off, a launch, and then the time is set.
    #[test]
    fn what_came_before_a_jump_counts_from_the_jump() {
        let old = JUNE - 40 * DAY;
        let mut log = Log::default();
        log.clock(1, 10, old - DAY).record(old - DAY);
        log.clock(2, 10, old).record(old + 5 * MINUTE);
        log.clock(2, HOUR, JUNE).record(JUNE + MINUTE);
        // The earlier start's record had a right time and keeps it.
        let wanted = [old - DAY, JUNE, JUNE + MINUTE].map(Some);
        assert_eq!(log.counted(), wanted);
        // Another start of the collector moves nothing.
        log.clock(2, 2 * HOUR, JUNE + HOUR);
        assert_eq!(log.counted(), wanted);
    }

    #[test]
    fn a_start_of_the_collector_before_the_jump_changes_nothing() {
        let old = JUNE - 40 * DAY;
        let mut log = Log::default();
        log.clock(1, 10, old).record(old + MINUTE);
        log.clock(1, 100, old + 90).record(old + 2 * MINUTE);
        log.clock(1, 200, JUNE);
        assert_eq!(log.counted(), [JUNE, JUNE].map(Some));
    }

    /// A jump back shows no more than a start behind the log does: the clock may
    /// have been set right, or wrong. What waits goes by the time on until a
    /// time past the log's latest is read.
    #[test]
    fn a_clock_that_was_ahead_and_is_set_back_leaves_what_came_since_its_start_waiting() {
        let ahead = JUNE + 20 * DAY;
        let mut log = Log::default();
        log.clock(1, 10, JUNE - DAY).record(JUNE - DAY);
        log.clock(2, 10, ahead).record(ahead + MINUTE);
        log.clock(2, HOUR, JUNE).record(JUNE);
        assert_eq!(log.counted(), [Some(JUNE - DAY), None, None]);
        log.clock(3, 10, JUNE + HOUR).record(JUNE + HOUR);
        assert_eq!(log.counted(), [Some(JUNE - DAY), None, None, None]);
        log.clock(3, DAY, ahead + DAY);
        let settled = Some(ahead + DAY);
        assert_eq!(log.counted(), [Some(JUNE - DAY), settled, settled, settled]);
    }

    #[test]
    fn an_hour_is_no_jump() {
        let mut log = Log::default();
        log.clock(1, 0, JUNE).record(JUNE);
        log.clock(1, DAY, JUNE + DAY + HOUR);
        log.clock(1, 2 * DAY, JUNE + 2 * DAY - HOUR);
        assert_eq!(log.counted(), [Some(JUNE)]);
        log.clock(1, 3 * DAY, JUNE + 3 * DAY + HOUR + 1);
        assert_eq!(log.counted(), [Some(JUNE + 3 * DAY + HOUR + 1)]);
    }

    /// Switched off before the time was ever right: nothing in that start of the
    /// computer shows the jump.
    #[test]
    fn a_start_that_is_behind_the_log_waits_for_a_clock_that_is_past_it() {
        let mut log = Log::default();
        log.clock(1, 10, JUNE).record(JUNE);
        log.clock(2, 10, 100).record(200);
        assert_eq!(log.counted(), [Some(JUNE), None]);
        // Another like it.
        log.clock(3, 10, 100).record(300);
        assert_eq!(log.counted(), [Some(JUNE), None, None]);
        // Not past the latest time yet, though it jumped.
        log.clock(3, 500, JUNE - 2 * HOUR).record(JUNE - 2 * HOUR);
        assert_eq!(log.counted(), [Some(JUNE), None, None, None]);
        let later = JUNE + 90 * DAY;
        log.clock(4, 10, later).record(later);
        let wanted = [JUNE, later, later, later, later].map(Some);
        assert_eq!(log.counted(), wanted);
    }

    /// The clock once said 2050, and was set right only after the computer was
    /// switched off. What came in 2050 waits for that time of day, and the time
    /// that passes is counted all the same.
    #[test]
    fn what_a_clock_far_ahead_left_behind_is_measured_by_the_time_on() {
        let far = JUNE + 8766 * DAY;
        let mut log = Log::default();
        log.clock(1, 10, far).record(far);
        assert_eq!(log.ages.next_reading(), None);
        log.clock(2, 10, JUNE).record(JUNE);
        assert_eq!(
            log.ages.next_reading(),
            Some(Duration::from_secs(10 + HOUR))
        );
        let passed = |log: &Log| {
            let all = log.all.iter();
            all.map(|&(place, _)| log.ages.passed(place).as_secs())
                .collect::<Vec<_>>()
        };
        // The first reading after a record is where its count begins.
        assert_eq!(passed(&log), [0, 0]);
        log.clock(2, 10 + HOUR, JUNE + HOUR);
        log.clock(2, 10 + 2 * HOUR, JUNE + 2 * HOUR);
        assert_eq!(passed(&log), [2 * HOUR, HOUR]);
        // Another start: the time that it was off counts for nothing.
        log.clock(3, 500, JUNE + DAY);
        assert_eq!(passed(&log), [2 * HOUR, HOUR]);
        log.clock(3, 500 + 3 * HOUR, JUNE + DAY + 3 * HOUR);
        assert_eq!(passed(&log), [5 * HOUR, 4 * HOUR]);
    }

    /// A steady clock that goes back, as after a snapshot, is not counted twice.
    #[test]
    fn a_steady_clock_that_goes_back_adds_nothing() {
        let mut log = Log::default();
        log.record(JUNE).clock(1, 0, JUNE).clock(1, 5 * HOUR, JUNE);
        log.clock(1, HOUR, JUNE).clock(1, 4 * HOUR, JUNE);
        let place = log.all[0].0;
        assert_eq!(log.ages.passed(place).as_secs(), 5 * HOUR);
    }

    #[test]
    fn a_start_in_1970_is_settled_by_its_own_jump() {
        let mut log = Log::default();
        log.clock(1, 10, JUNE - DAY).record(JUNE - DAY);
        log.clock(2, 10, 100).record(200);
        log.clock(2, HOUR, JUNE).record(JUNE);
        assert_eq!(log.counted(), [JUNE - DAY, JUNE, JUNE].map(Some));
    }

    /// Only the collector says what its clock does.
    #[test]
    fn a_reading_of_another_role_is_a_record_like_any_other() {
        let mut log = Log::default();
        log.clock(1, 10, JUNE).record(JUNE);
        log.ages.note(&json!({
            "event_type": "clock.read",
            "producer": { "role": "supervisor" },
            "ingestion": { "ingested_at": stamp(JUNE + DAY) },
            "body": {
                "boot_id": { "value": format!("{:032x}", 1) },
                "since_boot_ms": { "value": 20_000 },
            },
        }));
        assert_eq!(log.counted(), [Some(JUNE)]);
    }

    /// The finding of the review: a clock is set back a year, and the next start has
    /// the right time. A record of 2 days must not count as a year old.
    #[test]
    fn a_clock_that_was_set_back_makes_nothing_older() {
        let mut log = Log::default();
        log.clock(1, 0, JUNE).record(JUNE + DAY);
        log.clock(1, 2 * DAY, JUNE + 2 * DAY - 365 * DAY);
        assert_eq!(log.counted(), [None]);
        log.clock(2, 60, JUNE + 3 * DAY);
        assert_eq!(log.counted(), [Some(JUNE + 3 * DAY)]);
    }

    /// The next start's clock is wrong again, a little or a lot, and still behind
    /// what the log had.
    #[test]
    fn a_second_wrong_start_leaves_the_wait_open() {
        for behind in [365 * DAY, 100 * DAY] {
            let wrong = JUNE + 3 * DAY - behind;
            let mut log = Log::default();
            log.clock(1, 0, JUNE).record(JUNE + DAY);
            log.clock(1, 2 * DAY, JUNE + 2 * DAY - 365 * DAY);
            log.clock(2, 60, wrong).record(wrong + MINUTE);
            assert_eq!(log.counted(), [None, None], "{behind}");
            log.clock(3, 60, JUNE + 4 * DAY);
            assert_eq!(log.counted(), [Some(JUNE + 4 * DAY); 2], "{behind}");
        }
    }

    /// What is recorded after the step back waits as well, and a jump brings the
    /// right time as well as a start does.
    #[test]
    fn what_comes_after_a_step_back_waits_for_a_jump_too() {
        let back = JUNE + 2 * DAY - 365 * DAY;
        let mut log = Log::default();
        log.clock(1, 0, JUNE).record(JUNE + DAY);
        log.clock(1, 2 * DAY, back).record(back + MINUTE);
        assert_eq!(log.counted(), [None, None]);
        assert!(log.ages.next_reading().is_some());
        log.clock(1, 3 * DAY, JUNE + 3 * DAY);
        assert_eq!(log.counted(), [Some(JUNE + 3 * DAY); 2]);
        assert_eq!(log.ages.next_reading(), None);
    }

    /// Against the true time, through every short run of what a clock and a
    /// computer can do.
    #[test]
    fn a_clock_that_was_never_ahead_makes_nothing_young_old() {
        let mut world = World::new();
        let mut steps = Vec::new();
        walk(&mut world, 6, &mut steps);
    }

    /// How long records are kept in that test.
    const KEPT: u64 = 30 * DAY;

    #[derive(Clone, Copy, Debug)]
    enum Step {
        Record,
        Run(u64),
        /// The clock is set, to so long behind the true time.
        Set(u64),
        /// The computer is off for so long, and its clock starts so long behind.
        /// `None` is the time at which it was switched off.
        Start(u64, Option<u64>),
    }

    const STEPS: [Step; 9] = [
        Step::Record,
        Step::Run(DAY),
        Step::Run(40 * DAY),
        Step::Set(0),
        Step::Set(100 * DAY),
        Step::Set(400 * DAY),
        Step::Start(DAY, Some(0)),
        Step::Start(40 * DAY, None),
        Step::Start(DAY, Some(100 * DAY)),
    ];

    #[derive(Clone)]
    struct Made {
        place: usize,
        /// The time that the collector's clock said, and the true one.
        got: u64,
        at: u64,
        /// The latest time that the log showed, if the clock was behind it then.
        behind: Option<u64>,
        /// The published limit: a time that was behind the true one is taken for
        /// it, because nothing in the log says otherwise.
        excused: bool,
        boot: u32,
    }

    /// The true time and a clock that is never ahead of it.
    #[derive(Clone)]
    struct World {
        ages: Ages,
        now: u64,
        lag: u64,
        boot: u32,
        since: u64,
        /// The latest time that the log shows.
        latest: u64,
        made: Vec<Made>,
    }

    impl World {
        fn new() -> World {
            let mut world = World {
                ages: Ages::default(),
                now: JUNE,
                lag: 0,
                boot: 1,
                since: 0,
                latest: 0,
                made: Vec::new(),
            };
            world.read();
            world
        }

        fn clock(&self) -> u64 {
            self.now - self.lag
        }

        /// The collector reads its clocks.
        fn read(&mut self) {
            let time = self.clock();
            let mut log = Log {
                ages: std::mem::take(&mut self.ages),
                all: Vec::new(),
            };
            log.clock(self.boot, self.since, time);
            self.ages = log.ages;
            self.latest = self.latest.max(time);
            for made in &mut self.made {
                // A time past what the log showed ends the wait, and it can still
                // be behind.
                if made.behind.is_some_and(|latest| time + HOUR >= latest) {
                    made.excused |= time + HOUR < made.at;
                    made.behind = None;
                }
            }
        }

        fn take(&mut self, step: Step) {
            match step {
                Step::Record => {
                    let got = self.clock();
                    let behind = (got + HOUR < self.latest).then_some(self.latest);
                    let record = json!({ "ingestion": { "ingested_at": stamp(got) } });
                    self.made.push(Made {
                        place: self.ages.note(&record),
                        got,
                        at: self.now,
                        behind,
                        excused: behind.is_none() && self.lag > 0,
                        boot: self.boot,
                    });
                    self.latest = self.latest.max(got);
                }
                Step::Run(long) => {
                    self.now += long;
                    self.since += long;
                    // Once an hour while the log is in doubt. One stands for all.
                    let due = self.ages.next_reading();
                    if due.is_some_and(|due| due.as_secs() <= self.since) {
                        self.read();
                    }
                }
                Step::Set(lag) => {
                    if lag != self.lag {
                        self.lag = lag;
                        self.read();
                        // The log now shows the right time for all of this start.
                        if lag == 0 {
                            let boot = self.boot;
                            for made in &mut self.made {
                                if made.boot == boot {
                                    made.excused = false;
                                }
                            }
                        }
                    }
                }
                Step::Start(off, lag) => {
                    self.now += off;
                    self.lag = lag.unwrap_or(self.lag + off);
                    self.boot += 1;
                    self.since = 60;
                    self.read();
                }
            }
        }

        /// A record that would be deleted now and is not old.
        fn lost(&self) -> Option<(u64, u64)> {
            let young = |made: &&Made| !made.excused && self.now - made.at + HOUR < KEPT;
            self.made.iter().filter(young).find_map(|made| {
                let got = Duration::from_secs(made.got);
                let from = self.ages.counts_from(made.place, got);
                let by_date = from.is_some_and(|from| self.clock() > from.as_secs() + KEPT);
                let by_time_on = self.ages.passed(made.place).as_secs() >= KEPT;
                (by_date || by_time_on).then(|| (made.at, self.now - made.at))
            })
        }
    }

    fn walk(world: &mut World, left: usize, steps: &mut Vec<Step>) {
        if left == 0 {
            return;
        }
        for step in STEPS {
            let mut next = world.clone();
            next.take(step);
            steps.push(step);
            if let Some((_, age)) = next.lost() {
                panic!("a record of {} days is deleted: {steps:?}", age / DAY);
            }
            walk(&mut next, left - 1, steps);
            steps.pop();
        }
    }

    #[test]
    fn a_time_is_written_as_the_tests_read_it() {
        assert_eq!(stamp(JUNE), "2026-06-01T00:00:00Z");
        let record = json!({ "ingestion": { "ingested_at": stamp(JUNE + 3661) } });
        assert_eq!(ingested_at(&record), Some(Duration::from_secs(JUNE + 3661)));
    }
}

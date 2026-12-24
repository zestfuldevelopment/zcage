//! From when each record counts for retention (SEC-AUD-006).
//!
//! An age is measured from when the collector got a record, by its clock, and
//! that clock can be wrong: a computer without a battery for it starts with an
//! old time until it is set. So the collector records both of its clocks and the
//! computer's boot ID in `clock.read`, at each of its starts and at each jump,
//! and the ages are corrected by these. **Where a correction is not certain, a
//! record counts from a later time, so it is kept too long and not too short.**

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
    /// The latest time that a record of an earlier start of the computer counts
    /// from.
    before: Duration,
    /// The same of the records of this start.
    latest: Duration,
    /// The start that the records are from: the place of its first reading, and
    /// the reading that the next one is compared with.
    boot: Option<(usize, Reading)>,
    /// The records of these places count from this time. A later entry is over
    /// an earlier one.
    moved: Vec<(Range<usize>, Duration)>,
    /// Starts of the computer whose records wait for a clock that can be used.
    waiting: Vec<Waiting>,
}

/// The records of a start of the computer that began more than [`STEP`] before
/// a record of an earlier start.
#[derive(Clone, Debug)]
struct Waiting {
    from: usize,
    /// `None` while they are of the start that the records are still from.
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
        match self.boot {
            Some((first, then)) if then.boot == now.boot => {
                if now.jumped_from(&then) {
                    // All since this start of the computer counts from now.
                    self.moved.push((first..place + 1, now.time));
                    self.boot = Some((first, now));
                    self.latest = now.time;
                } else {
                    self.latest = self.latest.max(now.time);
                }
            }
            _ => {
                for waiting in &mut self.waiting {
                    waiting.to.get_or_insert(place);
                }
                self.before = self.before.max(self.latest);
                if now.time + STEP < self.before {
                    self.waiting.push(Waiting {
                        from: place,
                        to: None,
                        past: self.before,
                    });
                }
                self.boot = Some((place, now));
                self.latest = now.time;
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

    /// And the records between two jumps count from the later one.
    #[test]
    fn a_clock_that_was_ahead_and_is_set_back_moves_what_came_before() {
        let ahead = JUNE + 1000 * DAY;
        let mut log = Log::default();
        log.clock(1, 10, JUNE - DAY).record(JUNE - DAY);
        log.clock(2, 10, ahead).record(ahead + MINUTE);
        log.clock(2, HOUR, JUNE);
        assert_eq!(log.counted(), [JUNE - DAY, JUNE].map(Some));
        // The next start is not behind what was moved.
        log.clock(3, 10, JUNE + HOUR).record(JUNE + HOUR);
        let wanted = [JUNE - DAY, JUNE, JUNE + HOUR].map(Some);
        assert_eq!(log.counted(), wanted);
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

    #[test]
    fn a_time_is_written_as_the_tests_read_it() {
        assert_eq!(stamp(JUNE), "2026-06-01T00:00:00Z");
        let record = json!({ "ingestion": { "ingested_at": stamp(JUNE + 3661) } });
        assert_eq!(ingested_at(&record), Some(Duration::from_secs(JUNE + 3661)));
    }
}

//! What a store shows to be missing (SEC-AUD-004, SEC-AUD-008).
//!
//! It reads frames, sessions, sequences and IDs. A record that was changed by
//! somebody who can write the store, and a cut at the end of a collector's
//! session, are not seen. `README.md` lists the limits. A store without a
//! session of the collector's is never complete, because nothing in it would
//! show that records were cut from its end.

use crate::Error;
use crate::scan::{self, Interrupted, Scanned, Short};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

/// Reads the store in `dir`, or a copy of one, and changes nothing in it.
pub fn check(dir: &Path) -> Result<Report, Error> {
    Ok(report(&scan::scan(dir)?))
}

/// Log positions or sequence numbers from the first to the last.
pub type Range = (u64, u64);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub records: u64,
    /// In the order of their first records.
    pub sessions: Vec<Session>,
    /// Log positions that no record has.
    pub missing: Vec<Range>,
    /// Log positions that do not come after the one before them.
    pub misplaced: Vec<u64>,
    pub conflicts: Vec<Conflict>,
    /// Intents that no outcome of the same sender names.
    pub open_intents: Vec<Intent>,
    pub interrupted: Vec<Interrupted>,
    /// Segment numbers that no file has.
    pub missing_segments: Vec<Range>,
    pub short_segments: Vec<Short>,
    /// Segments that hold nothing but their header.
    pub empty_segments: Vec<u64>,
    /// Log positions of records that are not between the start and the end of a
    /// session of the collector's.
    pub uncovered: Vec<Range>,
}

/// The records of one run of a producer.
#[derive(Debug, PartialEq, Eq)]
pub struct Session {
    /// The user that sent them. A session belongs to one user only.
    pub sender: u32,
    pub producer: String,
    pub role: String,
    pub epoch: String,
    pub records: u64,
    /// The highest sequence number that a record has.
    pub last: u64,
    /// Sequence numbers that no record has.
    pub missing: Vec<Range>,
    /// Sequence numbers that more than one record has.
    pub repeated: Vec<u64>,
    pub closed: bool,
    /// Records with a sequence number past the closing record's.
    pub after_close: u64,
}

impl Session {
    pub fn complete(&self) -> bool {
        self.closed && self.missing.is_empty() && self.repeated.is_empty() && self.after_close == 0
    }
}

/// Records under one event ID from one sender.
#[derive(Debug, PartialEq, Eq)]
pub struct Conflict {
    pub sender: u32,
    pub event_id: String,
    pub positions: Vec<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Intent {
    pub sender: u32,
    pub event_id: String,
}

impl Report {
    /// Nothing is missing or in question, as far as a store can show.
    pub fn complete(&self) -> bool {
        self.has_collector()
            && self.missing.is_empty()
            && self.misplaced.is_empty()
            && self.conflicts.is_empty()
            && self.open_intents.is_empty()
            && self.interrupted.is_empty()
            && self.missing_segments.is_empty()
            && self.short_segments.is_empty()
            && self.empty_segments.is_empty()
            && self.uncovered.is_empty()
            && self.sessions.iter().all(Session::complete)
    }

    /// Whether any session is the collector's own.
    fn has_collector(&self) -> bool {
        self.sessions.iter().any(|s| s.role == "collector")
    }

    /// Something that was in the store may be gone. Unlike
    /// [`complete`](Report::complete), this does not count what a producer has
    /// yet to say, such as the end of a session.
    pub fn may_have_lost(&self) -> bool {
        let collector_open = self
            .sessions
            .iter()
            .any(|s| s.role == "collector" && !s.closed);
        collector_open
            || !(self.missing.is_empty()
                && self.misplaced.is_empty()
                && self.interrupted.is_empty()
                && self.missing_segments.is_empty()
                && self.short_segments.is_empty()
                && self.empty_segments.is_empty()
                && self.uncovered.is_empty())
    }

    /// The collector's latest session, if it has no end. Either the store is
    /// still being written, or its end is lost.
    pub fn collector_without_end(&self) -> Option<&Session> {
        let latest = self.sessions.iter().rev().find(|s| s.role == "collector");
        latest.filter(|s| !s.closed)
    }
}

pub(crate) fn report(scanned: &Scanned) -> Report {
    let mut report = Report {
        records: scanned.records.len() as u64,
        interrupted: scanned.interrupted.clone(),
        missing_segments: scanned.missing_segments.clone(),
        short_segments: scanned.short.clone(),
        empty_segments: scanned.empty.clone(),
        ..Report::default()
    };
    positions(scanned, &mut report);
    sessions(scanned, &mut report);
    events(scanned, &mut report);
    coverage(scanned, &mut report);
    report
}

fn positions(scanned: &Scanned, report: &mut Report) {
    let mut expected = 1;
    let mut starts = scanned.starts.iter().peekable();
    for at in 0..=scanned.records.len() {
        // A segment's header says where it starts, even if it holds nothing.
        while let Some(&(_, first)) = starts.next_if(|(before, _)| *before == at) {
            if first > expected {
                report.missing.push((expected, first - 1));
                expected = first;
            }
        }
        let Some((_, record)) = scanned.records.get(at) else {
            break;
        };
        if record.position < expected {
            report.misplaced.push(record.position);
            continue;
        }
        if record.position > expected {
            report.missing.push((expected, record.position - 1));
        }
        expected = record.position.saturating_add(1);
    }
}

fn sessions(scanned: &Scanned, report: &mut Report) {
    let mut found = HashMap::new();
    let mut runs: Vec<(Session, Vec<u64>, Option<u64>)> = Vec::new();
    for (sender, record) in &scanned.records {
        let key = (*sender, &record.producer, &record.epoch);
        let at = *found.entry(key).or_insert_with(|| {
            let session = Session {
                sender: *sender,
                producer: record.producer.clone(),
                role: record.role.clone(),
                epoch: record.epoch.clone(),
                records: 0,
                last: 0,
                missing: Vec::new(),
                repeated: Vec::new(),
                closed: false,
                after_close: 0,
            };
            runs.push((session, Vec::new(), None));
            runs.len() - 1
        });
        let (_, sequences, close) = &mut runs[at];
        sequences.push(record.sequence);
        if record.event_type == "producer.epoch_closed" {
            *close = Some(close.map_or(record.sequence, |c| c.min(record.sequence)));
        }
    }
    for (mut session, mut sequences, close) in runs {
        sequences.sort_unstable();
        session.records = sequences.len() as u64;
        session.last = sequences.last().copied().unwrap_or_default();
        session.closed = close.is_some();
        let past = |s: &&u64| close.is_some_and(|c| **s > c);
        session.after_close = sequences.iter().filter(past).count() as u64;
        let mut expected = 1;
        for &sequence in &sequences {
            if sequence < expected {
                if session.repeated.last() != Some(&sequence) {
                    session.repeated.push(sequence);
                }
                continue;
            }
            if sequence > expected {
                session.missing.push((expected, sequence - 1));
            }
            expected = sequence.saturating_add(1);
        }
        report.sessions.push(session);
    }
}

/// Records that no session of the collector's has around them. Nothing would
/// show that such records, or those after them, were cut from the end.
fn coverage(scanned: &Scanned, report: &mut Report) {
    // Where each of the collector's sessions starts and ends in the log.
    let mut runs: HashMap<_, (Option<usize>, Option<usize>)> = HashMap::new();
    for (at, (sender, record)) in scanned.records.iter().enumerate() {
        if record.role != "collector" {
            continue;
        }
        let run = runs.entry((*sender, &record.producer, &record.epoch));
        let (start, end) = run.or_default();
        match record.event_type.as_str() {
            "producer.epoch_started" if record.sequence == 1 => {
                start.get_or_insert(at);
            }
            "producer.epoch_closed" => {
                end.get_or_insert(at);
            }
            _ => {}
        }
    }
    let mut covered: Vec<_> = runs.into_values().filter_map(|(s, e)| s.zip(e)).collect();
    covered.sort_unstable();
    let mut covered = covered.into_iter().peekable();
    // The end of the sessions that have started, and whether the record before
    // was outside them all.
    let (mut until, mut outside) = (None, false);
    for (at, (_, record)) in scanned.records.iter().enumerate() {
        while let Some((_, end)) = covered.next_if(|(start, _)| *start <= at) {
            until = until.max(Some(end));
        }
        if until.is_some_and(|until| at <= until) {
            outside = false;
            continue;
        }
        match report.uncovered.last_mut() {
            Some(range) if outside => range.1 = record.position,
            _ => report.uncovered.push((record.position, record.position)),
        }
        outside = true;
    }
}

/// Conflicting event IDs, and intents without an outcome.
fn events(scanned: &Scanned, report: &mut Report) {
    let mut ids: HashMap<(u32, &str), Vec<u64>> = HashMap::new();
    let mut ended = HashSet::new();
    for (sender, record) in &scanned.records {
        let positions = ids.entry((*sender, &record.event_id)).or_default();
        positions.push(record.position);
        if record.event_type == "execution.outcome"
            && let Some(intent) = &record.intent
        {
            ended.insert((*sender, intent.as_str()));
        }
    }
    for (sender, record) in &scanned.records {
        let id = record.event_id.as_str();
        if record.event_type == "launch.intent" && !ended.contains(&(*sender, id)) {
            report.open_intents.push(Intent {
                sender: *sender,
                event_id: record.event_id.clone(),
            });
        }
        // Once for each ID, at its first record.
        if let Some(positions) = ids.remove(&(*sender, id))
            && positions.len() > 1
        {
            report.conflicts.push(Conflict {
                sender: *sender,
                event_id: record.event_id.clone(),
                positions,
            });
        }
    }
}

/// What a person reads. Text from records is escaped (SEC-OUT-002).
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let verdict = if self.complete() {
            "complete"
        } else {
            "not complete"
        };
        let (records, sessions) = (self.records, self.sessions.len());
        writeln!(f, "{verdict}. Records: {records}. Sessions: {sessions}.")?;
        for (from, to) in &self.missing {
            writeln!(f, "no record has log positions {from} to {to}")?;
        }
        for at in &self.misplaced {
            writeln!(f, "a record with log position {at} is out of place")?;
        }
        for c in &self.conflicts {
            let (id, user, at) = (&c.event_id, c.sender, &c.positions);
            writeln!(
                f,
                "user {user} has several records under event {id:?}: {at:?}"
            )?;
        }
        for i in &self.open_intents {
            let (id, user) = (&i.event_id, i.sender);
            writeln!(f, "intent {id:?} of user {user} has no outcome")?;
        }
        for cut in &self.interrupted {
            let (segment, offset, bytes) = (cut.segment, cut.offset, cut.bytes);
            writeln!(
                f,
                "segment {segment}, byte {offset}: {bytes} bytes are an interrupted write, \
                 or an acknowledged record that was cut or damaged later"
            )?;
        }
        for (from, to) in &self.missing_segments {
            writeln!(f, "no file is segment {from} to {to}")?;
        }
        for s in &self.short_segments {
            let (segment, bytes) = (s.segment, s.bytes);
            writeln!(f, "segment {segment} has lost {bytes} bytes from its end")?;
        }
        for segment in &self.empty_segments {
            writeln!(
                f,
                "segment {segment} holds no record: a write there was interrupted, \
                 or its records were cut away"
            )?;
        }
        for (from, to) in &self.uncovered {
            writeln!(
                f,
                "no session of the collector's covers log positions {from} to {to}: \
                 a cut after them would not show"
            )?;
        }
        for s in self.sessions.iter().filter(|s| !s.complete()) {
            let (producer, epoch, user) = (&s.producer, &s.epoch, s.sender);
            let session = format!("session {epoch:?} of {producer:?} (user {user})");
            if !s.closed {
                writeln!(f, "{session} has no end")?;
            }
            for (from, to) in &s.missing {
                writeln!(f, "{session} is missing sequence {from} to {to}")?;
            }
            for sequence in &s.repeated {
                writeln!(f, "{session} has several records at sequence {sequence}")?;
            }
            if s.after_close > 0 {
                writeln!(f, "{session} has {} records after its end", s.after_close)?;
            }
        }
        if !self.has_collector() {
            writeln!(
                f,
                "no session of the collector's: nothing here would show that records \
                 were cut from the end"
            )?;
        }
        if self.collector_without_end().is_some() {
            writeln!(
                f,
                "the collector's latest session has no end: the store is still running, \
                 or its end is lost"
            )?;
        }
        Ok(())
    }
}

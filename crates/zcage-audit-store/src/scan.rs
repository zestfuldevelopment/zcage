//! Reads a whole store and changes nothing in it.

use crate::Error;
use crate::format::{self, BadHeader, FORMAT_FILE, HEADER, Header, NEW_FILE, Next};
use crate::record::{self, Bad, Facts};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;

/// Bytes at the end of a segment that are no whole record with a right sum. They
/// are kept. A write that was cut off leaves them, and so can damage to a record
/// that was acknowledged: nothing tells the two apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupted {
    pub segment: u64,
    pub offset: u64,
    pub bytes: u64,
}

/// A segment that is shorter than it was when the next one was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Short {
    pub segment: u64,
    /// How many bytes are gone from its end.
    pub bytes: u64,
}

/// The last segment, where a writer goes on.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Last {
    pub number: u64,
    pub first: u64,
    /// Where its good data ends.
    pub end: u64,
    /// Nothing more may be written to it: it has bytes past `end`, or holds no
    /// record, and writing there would hide that.
    pub cut: bool,
}

pub(crate) type Visit<'a> = dyn FnMut(u32, &[u8]) + 'a;

pub(crate) struct Scanned {
    #[cfg_attr(not(unix), allow(dead_code))]
    pub store: [u8; 16],
    /// Each record with its sender, in the order of the log.
    pub records: Vec<(u32, Facts)>,
    /// Each segment's first position, with the number of records before it.
    pub starts: Vec<(usize, u64)>,
    pub interrupted: Vec<Interrupted>,
    pub short: Vec<Short>,
    /// Segments that are a header and nothing else. A segment is only made for a
    /// record, so a write was cut off there, or records were cut from it.
    pub empty: Vec<u64>,
    /// Segment numbers that no file has, though a later one is there.
    pub missing_segments: Vec<(u64, u64)>,
    /// The numbers of the segments that are there, in order.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub segments: Vec<u64>,
    pub last: Option<Last>,
}

impl Scanned {
    /// Where the next record of the log goes.
    pub(crate) fn next_position(&self) -> u64 {
        let after = self
            .records
            .iter()
            .map(|(_, r)| r.position.saturating_add(1));
        let first = self.last.as_ref().map(|l| l.first);
        after.chain(first).max().unwrap_or(1)
    }
}

/// The store ID of the folder `dir`, from its `format` file.
pub(crate) fn identity(dir: &Path) -> Result<[u8; 16], Error> {
    let path = dir.join(FORMAT_FILE);
    let unknown = |what: &str| Error::Unknown(format!("{}: {what}", path.display()));
    match fs::symlink_metadata(&path) {
        Ok(found) if found.is_file() => {}
        Ok(_) => return Err(unknown("not a file")),
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(unknown("no such file")),
        Err(e) => return Err(e.into()),
    }
    let text = read(&path, 256)?.ok_or_else(|| unknown("too long"))?;
    format::parse_format_file(&text).ok_or_else(|| unknown("not a format that is known"))
}

/// The whole of a file, or `None` if it is longer than `limit`.
fn read(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, Error> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    Ok((data.len() as u64 <= limit).then_some(data))
}

/// The segments' numbers, in order. Anything else in the folder is refused.
fn segments(dir: &Path) -> Result<Vec<u64>, Error> {
    let mut numbers = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().unwrap_or_default();
        let number = format::segment_number(name);
        let ours = number.is_some() || name == FORMAT_FILE || name == NEW_FILE;
        if !ours || !entry.file_type()?.is_file() {
            let at = entry.path();
            return Err(Error::Unknown(format!("{at:?} is not part of a store")));
        }
        numbers.extend(number);
    }
    numbers.sort_unstable();
    Ok(numbers)
}

pub(crate) fn scan(dir: &Path) -> Result<Scanned, Error> {
    scan_with(dir, &mut |_, _| {})
}

/// As [`scan`], and hands each record to `visit`, with its sender, in the order
/// of the log.
pub(crate) fn scan_with(dir: &Path, visit: &mut Visit) -> Result<Scanned, Error> {
    let store = identity(dir)?;
    let numbers = segments(dir)?;
    let mut scanned = Scanned {
        store,
        records: Vec::new(),
        starts: Vec::new(),
        interrupted: Vec::new(),
        short: Vec::new(),
        empty: Vec::new(),
        missing_segments: Vec::new(),
        segments: Vec::new(),
        last: None,
    };
    // Segments are numbered from 1 without a gap, and none is ever removed.
    let mut expected = 1;
    for &number in &numbers {
        if number > expected {
            scanned.missing_segments.push((expected, number - 1));
        }
        expected = number + 1;
    }
    // A header says how the segment before it ended.
    let mut read_ahead: Option<(Header, Vec<u8>)> = None;
    for (at, &number) in numbers.iter().enumerate() {
        let (header, data) = match read_ahead.take() {
            Some(read) => read,
            None => segment(dir, number, &store)?,
        };
        if let Some(&next) = numbers.get(at + 1) {
            read_ahead = Some(segment(dir, next, &store)?);
        }
        // Only the segment right before can be spoken for.
        let next = read_ahead
            .as_ref()
            .map(|(next, _)| next)
            .filter(|next| next.number == number + 1);
        scanned.records_of(&header, &data, next, visit)?;
    }
    scanned.segments = numbers;
    Ok(scanned)
}

fn segment(dir: &Path, number: u64, store: &[u8; 16]) -> Result<(Header, Vec<u8>), Error> {
    let name = format::segment_name(number);
    let unreadable = |what: &str| Error::Unreadable(format!("{name}: {what}"));
    let data = read(&dir.join(&name), format::SEGMENT_LIMIT)?
        .ok_or_else(|| unreadable("longer than a segment can be"))?;
    let header = format::parse_header(&data).map_err(|e| match e {
        BadHeader::Version => Error::Unknown(format!("{name}: another format version")),
        BadHeader::Damaged => unreadable("its header is damaged"),
    })?;
    if header.number != number || header.store != *store {
        return Err(unreadable("it is another segment, or of another store"));
    }
    Ok((header, data))
}

impl Scanned {
    /// Takes the records of one segment. `next` is the header of the segment
    /// after it, and the last segment has none.
    fn records_of(
        &mut self,
        h: &Header,
        data: &[u8],
        next: Option<&Header>,
        visit: &mut Visit,
    ) -> Result<(), Error> {
        let name = format::segment_name(h.number);
        let unreadable =
            |at: usize, what: &str| Error::Unreadable(format!("{name} at byte {at}: {what}"));
        let claimed = next.map(|next| next.previous_end);
        let end = claimed.map_or(data.len(), |end| {
            usize::try_from(end).map_or(data.len(), |end| end.min(data.len()))
        });
        let gone = next.and_then(|next| next.previous_length.checked_sub(data.len() as u64));
        if let Some(bytes) = gone.filter(|&bytes| bytes > 0) {
            self.short.push(Short {
                segment: h.number,
                bytes,
            });
        }
        self.starts.push((self.records.len(), h.first));
        if data.len() == HEADER {
            self.empty.push(h.number);
        }
        let mut at = HEADER;
        let tail = loop {
            match format::next(&data[at..end]) {
                Next::End => break false,
                Next::Record {
                    sender,
                    record,
                    size,
                } => {
                    let facts = record::facts(record).map_err(|e| match e {
                        Bad::Version => Error::Unknown(format!("{name}: another record version")),
                        Bad::Not(what) => unreadable(at, what),
                    })?;
                    visit(sender, record);
                    self.records.push((sender, facts));
                    at += size;
                }
                Next::Unfinished if claimed.is_none() => break true,
                _ => return Err(unreadable(at, "not a record")),
            }
        };
        let mut left = |to: usize| {
            self.interrupted.push(Interrupted {
                segment: h.number,
                offset: at as u64,
                bytes: (to - at) as u64,
            });
        };
        if tail {
            left(end);
        } else if end < data.len() {
            // A cut off write never leaves a whole record with a right sum.
            match format::next(&data[end..]) {
                Next::Unfinished => left(data.len()),
                _ => return Err(unreadable(end, "records that the next segment leaves out")),
            }
        }
        if claimed.is_none() {
            self.last = Some(Last {
                number: h.number,
                first: h.first,
                end: at as u64,
                cut: tail || at == HEADER,
            });
        }
        Ok(())
    }
}

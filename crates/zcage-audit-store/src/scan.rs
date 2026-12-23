//! Reads a whole store and changes nothing in it.

use crate::Error;
use crate::format::{self, BadHeader, FORMAT_FILE, HEADER, Header, NEW_FILE, Next};
use crate::record::{self, Bad, Facts};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;

/// Bytes at the end of a segment that are no record. They are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupted {
    pub segment: u64,
    pub offset: u64,
    pub bytes: u64,
    /// They are a whole record with a wrong sum. It may be a write that was cut
    /// off, or a record that was acknowledged and damaged later.
    pub or_damaged: bool,
}

/// The last segment, where a writer goes on.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Last {
    pub number: u64,
    pub first: u64,
    /// Where its good data ends.
    pub end: u64,
    /// It has bytes past `end`, so nothing more may be written to it.
    pub cut: bool,
}

pub(crate) struct Scanned {
    #[cfg_attr(not(unix), allow(dead_code))]
    pub store: [u8; 16],
    /// Each record with its sender, in the order of the log.
    pub records: Vec<(u32, Facts)>,
    /// Each segment's first position, with the number of records before it.
    pub starts: Vec<(usize, u64)>,
    pub interrupted: Vec<Interrupted>,
    pub last: Option<Last>,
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
    let store = identity(dir)?;
    let numbers = segments(dir)?;
    let mut scanned = Scanned {
        store,
        records: Vec::new(),
        starts: Vec::new(),
        interrupted: Vec::new(),
        last: None,
    };
    // A header says where the good data of the segment before it ends.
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
        let claimed = read_ahead
            .as_ref()
            .filter(|(next, _)| next.number == number + 1)
            .map(|(next, _)| next.previous_end);
        scanned.records_of(&header, &data, claimed)?;
    }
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
    /// Takes the records of one segment. `claimed` is where the next segment
    /// says the good data ends, and there is none for the last segment.
    fn records_of(&mut self, h: &Header, data: &[u8], claimed: Option<u64>) -> Result<(), Error> {
        let name = format::segment_name(h.number);
        let unreadable =
            |at: usize, what: &str| Error::Unreadable(format!("{name} at byte {at}: {what}"));
        let end = claimed.map_or(data.len(), |end| {
            usize::try_from(end).map_or(data.len(), |end| end.min(data.len()))
        });
        if end < HEADER {
            return Err(unreadable(end, "the next segment claims no header"));
        }
        self.starts.push((self.records.len(), h.first));
        let mut at = HEADER;
        let tail = loop {
            match format::next(&data[at..end]) {
                Next::End => break None,
                Next::Record {
                    sender,
                    record,
                    size,
                } => {
                    let facts = record::facts(record).map_err(|e| match e {
                        Bad::Version => Error::Unknown(format!("{name}: another record version")),
                        Bad::Not(what) => unreadable(at, what),
                    })?;
                    self.records.push((sender, facts));
                    at += size;
                }
                Next::Unfinished if claimed.is_none() => break Some(false),
                Next::UnfinishedOrDamaged if claimed.is_none() => break Some(true),
                _ => return Err(unreadable(at, "not a record")),
            }
        };
        let mut left = |to: usize, or_damaged: bool| {
            self.interrupted.push(Interrupted {
                segment: h.number,
                offset: at as u64,
                bytes: (to - at) as u64,
                or_damaged,
            });
        };
        if let Some(or_damaged) = tail {
            left(end, or_damaged);
        } else if end < data.len() {
            // A cut off write never leaves a whole record with a right sum.
            match format::next(&data[end..]) {
                Next::Unfinished => left(data.len(), false),
                Next::UnfinishedOrDamaged => left(data.len(), true),
                _ => return Err(unreadable(end, "records that the next segment leaves out")),
            }
        }
        if claimed.is_none() {
            self.last = Some(Last {
                number: h.number,
                first: h.first,
                end: at as u64,
                cut: tail.is_some(),
            });
        }
        Ok(())
    }
}

//! The bytes of store format 1. `README.md` gives the same in words.

use sha2::{Digest, Sha256};

/// The schema version of every record in a store of this format.
pub const RECORD_SCHEMA: &str = "zcage.audit/v1alpha1";
/// The longest record that a store takes, in bytes.
pub const MAX_RECORD: usize = 1 << 20;
/// The largest log position, sequence number and segment number: the audit
/// format takes no larger number.
pub(crate) const MAX_NUMBER: u64 = (1 << 53) - 1;

pub(crate) const FORMAT_FILE: &str = "format";
/// A file being made. It holds nothing that was acknowledged until it has its
/// own name.
pub(crate) const NEW_FILE: &str = "new-file";
const SEGMENT_PREFIX: &str = "segment-";

const MAGIC: &[u8; 8] = b"zcageseg";
const VERSION: u32 = 1;
const SUM: usize = 32;
/// Magic, version, store ID, number, first position, previous end, previous
/// length, sum.
pub(crate) const HEADER: usize = 8 + 4 + 16 + 8 + 8 + 8 + 8 + SUM;
/// Length, its complement, sender.
const BEFORE_RECORD: usize = 4 + 4 + 4;
/// No segment is longer. The writer starts the next one before that.
pub(crate) const SEGMENT_LIMIT: u64 = 64 << 20;

pub(crate) fn segment_name(number: u64) -> String {
    format!("{SEGMENT_PREFIX}{number:016}")
}

/// The number of a segment file's name, if it is one.
pub(crate) fn segment_number(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(SEGMENT_PREFIX)?;
    let number: u64 = digits.parse().ok()?;
    let ours = number > 0 && number <= MAX_NUMBER;
    (ours && name == segment_name(number)).then_some(number)
}

/// The whole of the `format` file for the store `id`.
pub(crate) fn format_file(id: &[u8; 16]) -> String {
    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    format!("zcage audit store {VERSION}\nrecords {RECORD_SCHEMA}\nstore {id}\n")
}

/// The store ID, if `text` is exactly a `format` file that we write.
pub(crate) fn parse_format_file(text: &[u8]) -> Option<[u8; 16]> {
    let text = std::str::from_utf8(text).ok()?;
    let hex = text.lines().nth(2)?.strip_prefix("store ")?;
    let mut id = [0; 16];
    for (at, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(at * 2..at * 2 + 2)?, 16).ok()?;
    }
    (text == format_file(&id)).then_some(id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub store: [u8; 16],
    pub number: u64,
    /// The log position of the first record that may be in this segment.
    pub first: u64,
    /// Where the good data of the segment before ends. 0 if there is none.
    pub previous_end: u64,
    /// How long the segment before was when this one was made. More than
    /// `previous_end` if a write to it was cut off.
    pub previous_length: u64,
}

impl Header {
    /// Whether a writer could have written it.
    fn is_ours(&self) -> bool {
        let numbered = |n| (1..=MAX_NUMBER).contains(&n);
        let before = match self.number {
            1 => self.first == 1 && self.previous_end == 0 && self.previous_length == 0,
            _ => {
                (HEADER as u64..=self.previous_length).contains(&self.previous_end)
                    && self.previous_length <= SEGMENT_LIMIT
            }
        };
        numbered(self.number) && numbered(self.first) && before
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn header(h: &Header) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&h.store);
    for n in [h.number, h.first, h.previous_end, h.previous_length] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    let sum = Sha256::digest(&out);
    out.extend_from_slice(&sum);
    out
}

/// Why a segment's header was not taken.
pub(crate) enum BadHeader {
    /// Of another format version.
    Version,
    Damaged,
}

pub(crate) fn parse_header(data: &[u8]) -> Result<Header, BadHeader> {
    let bytes = data.get(..HEADER).ok_or(BadHeader::Damaged)?;
    let (body, sum) = bytes.split_at(HEADER - SUM);
    if &body[..8] != MAGIC {
        return Err(BadHeader::Damaged);
    }
    // Before the sum: another version may sum other bytes.
    if body[8..12] != VERSION.to_be_bytes() {
        return Err(BadHeader::Version);
    }
    if Sha256::digest(body).as_slice() != sum {
        return Err(BadHeader::Damaged);
    }
    let number = |at: usize| u64::from_be_bytes(body[at..at + 8].try_into().unwrap_or_default());
    let header = Header {
        store: body[12..28].try_into().unwrap_or_default(),
        number: number(28),
        first: number(36),
        previous_end: number(44),
        previous_length: number(52),
    };
    header.is_ours().then_some(header).ok_or(BadHeader::Damaged)
}

/// One record as it is written. `record` is at most [`MAX_RECORD`] long.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn frame(sender: u32, record: &[u8]) -> Vec<u8> {
    let length = record.len() as u32;
    let mut out = Vec::with_capacity(BEFORE_RECORD + record.len() + SUM);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&(!length).to_be_bytes());
    out.extend_from_slice(&sender.to_be_bytes());
    out.extend_from_slice(record);
    let sum = sum(&out[..4], &out[8..]);
    out.extend_from_slice(&sum);
    out
}

fn sum(length: &[u8], sender_and_record: &[u8]) -> [u8; SUM] {
    let mut sum = Sha256::new();
    sum.update(length);
    sum.update(sender_and_record);
    sum.finalize().into()
}

/// What stands at the start of `rest`.
pub(crate) enum Next<'a> {
    /// Nothing.
    End,
    /// A whole record with a right sum. The frame is `size` bytes long.
    Record {
        sender: u32,
        record: &'a [u8],
        size: usize,
    },
    /// What a write that was cut off can leave. It runs to the end of `rest`.
    /// Damage to a record that was acknowledged can leave the same.
    Unfinished,
    /// Nothing that a cut off write leaves.
    Damaged,
}

pub(crate) fn next(rest: &[u8]) -> Next<'_> {
    if rest.is_empty() {
        return Next::End;
    }
    if rest.iter().all(|&b| b == 0) || rest.len() < 8 {
        return Next::Unfinished;
    }
    let word = |at: usize| u32::from_be_bytes(rest[at..at + 4].try_into().unwrap_or_default());
    let length = word(0);
    if word(4) != !length || length == 0 || length as usize > MAX_RECORD {
        return Next::Damaged;
    }
    let end = BEFORE_RECORD + length as usize;
    let size = end + SUM;
    if size > rest.len() {
        return Next::Unfinished;
    }
    if sum(&rest[..4], &rest[8..end]) != rest[end..size] {
        return match size == rest.len() {
            true => Next::Unfinished,
            false => Next::Damaged,
        };
    }
    Next::Record {
        sender: word(8),
        record: &rest[BEFORE_RECORD..end],
        size,
    }
}

//! Takes the listed files out of a `tar` stream, and nothing else.
//!
//! **It writes nothing to disk and follows no link.** A listed file has to be there
//! exactly once, as a plain file. Every other entry is only looked at: a path that leads
//! outside, or a kind that is not known here, refuses the whole archive.
//!
//! It reads the two forms of a header that Ubuntu's packages and gVisor's archive have,
//! without the additions for long names. An archive that needs them is refused.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, ErrorKind, Read};

const BLOCK: usize = 512;
/// More than any file of the image or of gVisor has.
const FILE_MAX: u64 = 64 << 20;

/// One file that was taken out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Taken {
    pub content: Vec<u8>,
    /// Whether its owner may run it.
    pub program: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Reading failed.
    Unread(ErrorKind),
    /// It ends inside an entry, or without its end mark.
    CutShort,
    /// Something in an entry's header is wrong.
    Damaged(&'static str),
    /// An entry's path is absolute, leads outside or is not plain text.
    Outside(String),
    /// An entry of a kind that no package has.
    Kind(u8, String),
    /// A listed file is a link or a folder.
    NotAFile(String),
    /// A listed file is there twice.
    Twice(String),
    /// A listed file runs with the rights of its owner or group.
    SetId(String),
    TooLarge(String),
    /// A listed file is not there.
    Missing(String),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Refused::Unread(why) => write!(f, "it can't be read: {why}"),
            Refused::CutShort => write!(f, "it is cut short"),
            Refused::Damaged(what) => write!(f, "{what} is wrong"),
            Refused::Outside(path) => write!(f, "the path {path:?} leads outside"),
            Refused::Kind(kind, path) => write!(f, "{path:?} is of the unknown kind {kind}"),
            Refused::NotAFile(path) => write!(f, "{path:?} is no plain file"),
            Refused::Twice(path) => write!(f, "{path:?} is there twice"),
            Refused::SetId(path) => write!(f, "{path:?} would run with its owner's rights"),
            Refused::TooLarge(path) => write!(f, "{path:?} is too large"),
            Refused::Missing(path) => write!(f, "{path:?} is missing"),
        }
    }
}

/// Reads `from` to its end and returns each file of `wanted` by its path.
pub fn take(from: &mut impl Read, wanted: &[&str]) -> Result<BTreeMap<String, Taken>, Refused> {
    let mut taken = BTreeMap::new();
    each(from, wanted, |path, program, from| {
        let mut content = Vec::new();
        let read = from.read_to_end(&mut content);
        read.map_err(|e| Refused::Unread(e.kind()))?;
        taken.insert(path.to_owned(), Taken { content, program });
        Ok(())
    })?;
    Ok(taken)
}

/// Reads `from` to its end and gives each file of `wanted` to `give` when it comes to it:
/// the path, whether its owner may run it, and the content, which `give` has to read to
/// its end. **Whether the whole archive is right is known only at the end,** so nothing
/// that `give` made may be used before.
pub fn each<E: From<Refused>>(
    from: &mut impl Read,
    wanted: &[&str],
    mut give: impl FnMut(&str, bool, &mut dyn Read) -> Result<(), E>,
) -> Result<(), E> {
    let mut taken = BTreeSet::new();
    let mut header = [0; BLOCK];
    loop {
        read(from, &mut header)?;
        if header == [0; BLOCK] {
            break;
        }
        let entry = Entry::of(&header)?;
        let listed = wanted.contains(&entry.path.as_str());
        if listed && entry.kind != b'0' {
            return Err(Refused::NotAFile(entry.path).into());
        }
        // What follows a header is as long as whole blocks.
        let padded = entry.size.next_multiple_of(BLOCK as u64);
        if !listed {
            // If it ends in here, there is no next header either.
            let skipped = io::copy(&mut from.by_ref().take(padded), &mut io::sink());
            skipped.map_err(|e| Refused::Unread(e.kind()))?;
            continue;
        }
        if entry.mode & 0o7000 != 0 {
            return Err(Refused::SetId(entry.path).into());
        }
        if entry.size > FILE_MAX {
            return Err(Refused::TooLarge(entry.path).into());
        }
        if !taken.insert(entry.path.clone()) {
            return Err(Refused::Twice(entry.path).into());
        }
        let mut content = from.by_ref().take(entry.size);
        give(&entry.path, entry.mode & 0o100 != 0, &mut content)?;
        // It ended before, or `give` left something.
        if content.limit() != 0 {
            return Err(Refused::CutShort.into());
        }
        // Less than a block.
        read(from, &mut header[..(padded - entry.size) as usize])?;
    }
    // The end mark is two empty blocks, and more of them may follow.
    read(from, &mut header)?;
    let mut rest = header.to_vec();
    from.read_to_end(&mut rest)
        .map_err(|e| Refused::Unread(e.kind()))?;
    if rest.iter().any(|&b| b != 0) {
        return Err(Refused::Damaged("what follows the end").into());
    }
    match wanted.iter().find(|path| !taken.contains(**path)) {
        Some(path) => Err(Refused::Missing((*path).to_owned()).into()),
        None => Ok(()),
    }
}

fn read(from: &mut impl Read, to: &mut [u8]) -> Result<(), Refused> {
    from.read_exact(to).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => Refused::CutShort,
        kind => Refused::Unread(kind),
    })
}

struct Entry {
    path: String,
    /// `0` is a plain file, `1` and `2` are links, `5` is a folder.
    kind: u8,
    mode: u64,
    size: u64,
}

impl Entry {
    fn of(header: &[u8; BLOCK]) -> Result<Entry, Refused> {
        // The sum counts its own eight bytes as spaces.
        let sum: u64 = header.iter().map(|&b| u64::from(b)).sum();
        let own: u64 = header[148..156].iter().map(|&b| u64::from(b)).sum();
        if number(&header[148..156]) != Some(sum - own + 8 * u64::from(b' ')) {
            return Err(Refused::Damaged("a header's sum"));
        }
        // In the second form, a long path has its beginning in another field.
        let whole = header[345..500].iter().all(|&b| b == 0);
        if header[257..265] != *b"ustar  \0" && !(header[257..265] == *b"ustar\x0000" && whole) {
            return Err(Refused::Damaged("a header's format"));
        }
        let path = path(&header[..100])?;
        let kind = header[156];
        if !matches!(kind, b'0' | b'1' | b'2' | b'5') {
            return Err(Refused::Kind(kind, path));
        }
        let mode = number(&header[100..108]).ok_or(Refused::Damaged("a file's mode"))?;
        let size = number(&header[124..136]).ok_or(Refused::Damaged("a file's size"))?;
        if kind != b'0' && size != 0 {
            return Err(Refused::Damaged("the size of a link or folder"));
        }
        Ok(Entry {
            path,
            kind,
            mode,
            size,
        })
    }
}

/// Digits to the base 8, up to a space or zero byte.
fn number(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_end_matches(['\0', ' ']);
    let digits = !text.is_empty() && text.bytes().all(|b| matches!(b, b'0'..=b'7'));
    u64::from_str_radix(text, 8).ok().filter(|_| digits)
}

/// The path without the `./` that a package puts before each. The top is "".
fn path(field: &[u8]) -> Result<String, Refused> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let text = String::from_utf8_lossy(&field[..end]).into_owned();
    let inner = text.strip_prefix("./").unwrap_or(&text);
    let inner = inner.strip_suffix('/').unwrap_or(inner);
    let plain = |part: &str| !matches!(part, "" | "." | "..");
    let top = text == "./";
    // A character that is not UTF-8 was replaced.
    if !top && (!inner.split('/').all(plain) || text.contains('\u{fffd}')) {
        return Err(Refused::Outside(text));
    }
    Ok(inner.to_owned())
}

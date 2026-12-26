//! How the installer reads the collector's one line of answer to `space`, `next`, `about`
//! and `count` (SEC-AUD-005, SEC-RES-004). The design is in
//! `docs/design/zb-m1-new-store.md`, and `count` in `docs/design/zb-m1-artifacts.md`.
//!
//! They are public so that the collector's tests can hold its real answers against them.

use crate::record::hex;
use crate::steps::Inside;

/// The new store's ID and what `next` found out.
#[derive(Debug, PartialEq, Eq)]
pub struct Made {
    pub id: String,
    pub read: bool,
    pub allowances_kept: bool,
}

/// `<free> <back> <needed>` in bytes.
pub fn space(line: &str) -> Option<[u64; 3]> {
    let numbers: Vec<u64> = line.split(' ').map_while(|n| n.parse().ok()).collect();
    let whole = numbers.iter().map(u64::to_string).collect::<Vec<_>>();
    let three = numbers.try_into().ok()?;
    (whole.join(" ") == line).then_some(three)
}

/// `<new ID> <read|unread> <kept|empty>`.
pub fn next(line: &str) -> Option<Made> {
    match line.split(' ').collect::<Vec<_>>()[..] {
        [id, read @ ("read" | "unread"), kept @ ("kept" | "empty")] if hex(id, 32) => Some(Made {
            id: id.to_owned(),
            read: read == "read",
            allowances_kept: kept == "kept",
        }),
        _ => None,
    }
}

/// `<records> <first day> <last day> <pieces of evidence>`, with `-` for no day.
pub fn about(line: &str) -> Option<Inside> {
    let [records, first, last, evidence] = line.split(' ').collect::<Vec<_>>().try_into().ok()?;
    let records = number(records)?;
    let days = match (records, first, last) {
        (0, "-", "-") => None,
        (1.., first, last) if day(first) && day(last) && first <= last => {
            Some((first.to_owned(), last.to_owned()))
        }
        _ => return None,
    };
    Some(Inside {
        records,
        days,
        evidence: number(evidence)?,
    })
}

/// `<records> <pieces of evidence>`.
pub fn count(line: &str) -> Option<(u64, u64)> {
    let (records, evidence) = line.split_once(' ')?;
    Some((number(records)?, number(evidence)?))
}

/// A number as the collector writes it: no sign and no zero in front.
fn number(text: &str) -> Option<u64> {
    let number: u64 = text.parse().ok()?;
    (number.to_string() == text).then_some(number)
}

fn day(text: &str) -> bool {
    let form = text.bytes().enumerate().all(|(at, b)| match at {
        4 | 7 => b == b'-',
        _ => b.is_ascii_digit(),
    });
    form && text.len() == 10
        && ("01"..="12").contains(&&text[5..7])
        && ("01"..="31").contains(&&text[8..])
}

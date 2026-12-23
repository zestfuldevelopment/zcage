//! What kind of character each code point is, from the generated tables.

use crate::tables::{HIDDEN, IDEOGRAPH, JOINING, MARKS, PICTOGRAPHIC, PREPEND, VARIANTS};
use std::cmp::Ordering;

fn place(c: char, first: u32, last: u32) -> Ordering {
    let c = u32::from(c);
    if last < c {
        Ordering::Less
    } else if first > c {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

fn within(table: &[(u32, u32)], c: char) -> bool {
    table
        .binary_search_by(|&(first, last)| place(c, first, last))
        .is_ok()
}

/// Shown as its code point unless a rule allows it.
pub(crate) fn hidden(c: char) -> bool {
    within(HIDDEN, c)
}

/// Drawn onto the character before it.
pub(crate) fn mark(c: char) -> bool {
    within(MARKS, c)
}

/// Joined to the character after it, such as an Arabic number sign.
pub(crate) fn prepends(c: char) -> bool {
    within(PREPEND, c)
}

/// A double quotation mark, or something that looks like one.
pub(crate) fn like_a_quotation_mark(c: char) -> bool {
    matches!(
        c,
        '"' | '\u{2ba}'
            | '\u{2ee}'
            | '\u{5f4}'
            | '\u{201c}'..='\u{201f}'
            | '\u{2033}'
            | '\u{2036}'
            | '\u{3003}'
            | '\u{301d}'..='\u{301f}'
            | '\u{ff02}'
    )
}

pub(crate) fn pictographic(c: char) -> bool {
    within(PICTOGRAPHIC, c)
}

pub(crate) fn variation_selector(c: char) -> bool {
    matches!(
        c,
        '\u{180b}'..='\u{180d}' | '\u{180f}' | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}'
    )
}

/// Whether `selector` directly after `base` is a sequence that Unicode lists, or
/// an ideograph with one of the selectors kept for ideographs.
pub(crate) fn variation(base: char, selector: char) -> bool {
    let pair = (u32::from(base), u32::from(selector));
    VARIANTS.binary_search(&pair).is_ok() || (selector >= '\u{e0100}' && within(IDEOGRAPH, base))
}

/// Which joining script a letter or mark belongs to, if any.
pub(crate) fn joining_script(c: char) -> Option<u8> {
    JOINING
        .binary_search_by(|&(first, last, _)| place(c, first, last))
        .ok()
        .map(|at| JOINING[at].2)
}

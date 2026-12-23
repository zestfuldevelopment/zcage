//! Writes `src/tables.rs` to standard output from the Unicode data files in the
//! folder given. The README says how to fetch and check them.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const VERSION: &str = "18.0.0";

/// Scripts whose letters a zero-width joiner or non-joiner changes.
const JOINING_SCRIPTS: [&str; 19] = [
    "Adlam",
    "Arabic",
    "Bengali",
    "Devanagari",
    "Gujarati",
    "Gurmukhi",
    "Hanifi_Rohingya",
    "Kannada",
    "Khmer",
    "Malayalam",
    "Mandaic",
    "Mongolian",
    "Myanmar",
    "Nko",
    "Oriya",
    "Sinhala",
    "Syriac",
    "Tamil",
    "Telugu",
];

fn main() {
    let dir: PathBuf = env::args_os().nth(1).expect("the data folder").into();

    let mut categories = Vec::new();
    for (code, fields) in data(&dir, "extracted/DerivedGeneralCategory.txt") {
        categories.push((range(&code), fields[0].clone()));
    }
    let category = |wanted: &dyn Fn(&str) -> bool| -> BTreeSet<u32> {
        let found = categories.iter().filter(|(_, c)| wanted(c));
        found.flat_map(|((a, b), _)| *a..=*b).collect()
    };
    let property = |file: &str, name: &str| -> BTreeSet<u32> {
        let found = data(&dir, file).into_iter().filter(|(_, f)| f[0] == name);
        found
            .flat_map(|(code, _)| {
                let (a, b) = range(&code);
                a..=b
            })
            .collect()
    };

    let mut hidden = category(&|c| matches!(c, "Cc" | "Cf" | "Cn" | "Co" | "Cs" | "Zl" | "Zp"));
    hidden.extend(property(
        "DerivedCoreProperties.txt",
        "Default_Ignorable_Code_Point",
    ));
    // Format characters that are drawn, such as the Arabic number signs.
    for drawn in property("PropList.txt", "Prepended_Concatenation_Mark") {
        hidden.remove(&drawn);
    }

    let mut marks = category(&|c| c.starts_with('M'));
    // Others that join the character before them into one: skin tones, some
    // vowel signs, and Korean vowels and final consonants.
    for kind in ["Extend", "SpacingMark", "V", "T"] {
        marks.extend(property("auxiliary/GraphemeBreakProperty.txt", kind));
    }

    let letters = category(&|c| c.starts_with('L') || c.starts_with('M'));
    let mut joining = Vec::new();
    for (number, script) in JOINING_SCRIPTS.iter().enumerate() {
        let of_script = property("Scripts.txt", script);
        assert!(!of_script.is_empty(), "no script {script}");
        for (a, b) in ranges(&of_script.intersection(&letters).copied().collect()) {
            joining.push((a, b, number));
        }
    }
    joining.sort();

    let mut variants = BTreeSet::new();
    for file in [
        "StandardizedVariants.txt",
        "emoji/emoji-variation-sequences.txt",
    ] {
        for (code, _) in data(&dir, file) {
            let (base, selector) = code.split_once(' ').expect("a pair");
            variants.insert((hex(base), hex(selector)));
        }
    }

    println!(
        "//! Made by `examples/generate_tables.rs` from Unicode {VERSION}. Do not edit.\n\
         //! Derived from data files © 2026 Unicode, Inc., under the licence in\n\
         //! `unicode/LICENSE`."
    );
    table(
        "Shown as their code point unless a rule allows them.",
        "HIDDEN",
        &ranges(&hidden),
    );
    table(
        "Drawn onto the character before them.",
        "MARKS",
        &ranges(&marks),
    );
    table(
        "Joined to the character after them.",
        "PREPEND",
        &ranges(&property("auxiliary/GraphemeBreakProperty.txt", "Prepend")),
    );
    table(
        "`Extended_Pictographic`.",
        "PICTOGRAPHIC",
        &ranges(&property("emoji/emoji-data.txt", "Extended_Pictographic")),
    );
    table(
        "`Unified_Ideograph`.",
        "IDEOGRAPH",
        &ranges(&property("PropList.txt", "Unified_Ideograph")),
    );
    println!("\n/// Letters and marks of the joining scripts: first, last, script.");
    list(
        "JOINING",
        "(u32, u32, u8)",
        joining
            .iter()
            .map(|(a, b, s)| format!("(0x{a:x}, 0x{b:x}, {s})")),
    );
    println!("\n/// Listed variation sequences: character, then selector.");
    list(
        "VARIANTS",
        "(u32, u32)",
        variants.iter().map(|(a, b)| format!("(0x{a:x}, 0x{b:x})")),
    );
}

/// Each line of data: the code points, then the fields after them.
fn data(dir: &Path, file: &str) -> Vec<(String, Vec<String>)> {
    let path = dir.join(file);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .filter_map(|line| {
            let line = line.split('#').next()?.trim();
            let mut fields = line.split(';').map(|f| f.trim().to_owned());
            let code = fields.next().filter(|c| !c.is_empty())?;
            Some((code, fields.collect()))
        })
        .collect()
}

fn hex(text: &str) -> u32 {
    u32::from_str_radix(text, 16).expect("a code point")
}

fn range(code: &str) -> (u32, u32) {
    match code.split_once("..") {
        Some((a, b)) => (hex(a), hex(b)),
        None => (hex(code), hex(code)),
    }
}

fn ranges(set: &BTreeSet<u32>) -> Vec<(u32, u32)> {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for &code in set {
        match ranges.last_mut() {
            Some((_, last)) if *last + 1 == code => *last = code,
            _ => ranges.push((code, code)),
        }
    }
    ranges
}

fn table(about: &str, name: &str, ranges: &[(u32, u32)]) {
    println!("\n/// {about}");
    list(
        name,
        "(u32, u32)",
        ranges.iter().map(|(a, b)| format!("(0x{a:x}, 0x{b:x})")),
    );
}

fn list(name: &str, kind: &str, entries: impl Iterator<Item = String>) {
    println!("#[rustfmt::skip]\npub(crate) const {name}: &[{kind}] = &[");
    let entries: Vec<String> = entries.collect();
    for line in entries.chunks(4) {
        println!("    {},", line.join(", "));
    }
    println!("];");
}

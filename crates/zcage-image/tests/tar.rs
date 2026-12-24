//! SEC-GOV-005: only listed plain files come out of an archive, and one with anything
//! odd in it is refused as a whole.
#![cfg(target_os = "linux")]

mod common;

use common::{entry, file, summed, tar};
use std::collections::BTreeMap;
use zcage_image::tar::{Refused, Taken, take};

fn taken(stream: &[u8], wanted: &[&str]) -> Result<BTreeMap<String, Taken>, Refused> {
    take(&mut &stream[..], wanted)
}

/// `odd` between two good entries.
fn beside(odd: Vec<u8>) -> Result<BTreeMap<String, Taken>, Refused> {
    let all = [file("./usr/a", "one"), odd, file("./usr/b", "two")];
    taken(&tar(&all), &["usr/a", "usr/b"])
}

#[test]
fn the_listed_files_come_out_and_nothing_else() {
    let long = "x".repeat(1025);
    let all = [
        entry(b"./", b'5', 0o755, b""),
        entry(b"./usr/", b'5', 0o755, b""),
        file("./usr/run", &long),
        entry(b"./usr/lib.so", b'0', 0o644, b"lib"),
        file("./usr/more", "more"),
        file("./usr/empty", ""),
        // Not listed, so nobody follows or makes them.
        entry(b"./usr/link", b'2', 0o777, b""),
        entry(b"./usr/hard", b'1', 0o755, b""),
        entry(b"./usr/sudo", b'0', 0o4755, b"s"),
    ];
    let all = taken(&tar(&all), &["usr/lib.so", "usr/run", "usr/empty"]).unwrap();
    let seen: Vec<_> = all
        .iter()
        .map(|(path, t)| (path.as_str(), t.content.as_slice(), t.program))
        .collect();
    let wanted: [(&str, &[u8], bool); 3] = [
        ("usr/empty", b"", true),
        ("usr/lib.so", b"lib", false),
        ("usr/run", long.as_bytes(), true),
    ];
    assert_eq!(seen, wanted);
}

#[test]
fn a_listed_file_has_to_be_a_plain_file() {
    for kind in *b"125" {
        let odd = entry(b"./usr/c", kind, 0o755, b"");
        let seen = taken(&tar(&[odd]), &["usr/c"]);
        assert_eq!(seen, Err(Refused::NotAFile("usr/c".into())), "{kind}");
    }
    // A link in its place, and then the file.
    let both = tar(&[entry(b"./c", b'2', 0o777, b""), file("./c", "x")]);
    assert_eq!(taken(&both, &["c"]), Err(Refused::NotAFile("c".into())));
}

#[test]
fn a_path_that_leads_outside_refuses_the_whole_archive() {
    for path in [
        "../c", "./../c", "/c", "/", "..", ".", "", "usr/../c", "./usr/..", "usr//c", "usr/./c",
        "././c", "//c", "./", // as a file
    ] {
        let seen = beside(file(path, "x"));
        if path == "./" {
            // The top has no name, so nobody can ask for it.
            assert!(seen.is_ok());
            continue;
        }
        assert_eq!(seen, Err(Refused::Outside(path.into())), "{path:?}");
        for kind in *b"125" {
            let seen = beside(entry(path.as_bytes(), kind, 0o755, b""));
            assert_eq!(seen, Err(Refused::Outside(path.into())), "{path:?}");
        }
    }
    let seen = beside(entry(b"usr/\xff", b'0', 0o644, b""));
    assert!(matches!(seen, Err(Refused::Outside(_))), "{seen:?}");
}

#[test]
fn what_is_unknown_or_dangerous_is_refused() {
    // Devices, a pipe, long names, further headers, sparse files and the oldest format.
    for kind in *b"3467LKxgS\0" {
        let seen = beside(entry(b"./usr/c", kind, 0o644, b""));
        assert_eq!(seen, Err(Refused::Kind(kind, "usr/c".into())));
    }
    for mode in [0o4755, 0o2755, 0o1755] {
        let odd = tar(&[entry(b"./c", b'0', mode, b"x")]);
        assert_eq!(taken(&odd, &["c"]), Err(Refused::SetId("c".into())));
    }
    let twice = tar(&[file("./c", "x"), file("c", "x")]);
    assert_eq!(taken(&twice, &["c"]), Err(Refused::Twice("c".into())));
    let gone = tar(&[file("./c", "x")]);
    assert_eq!(taken(&gone, &["c", "d"]), Err(Refused::Missing("d".into())));

    let mut large: [u8; 512] = file("./c", "")[..512].try_into().unwrap();
    large[124..136].copy_from_slice(b"77777777777\0");
    let large = summed(large);
    let seen = taken(&large, &["c"]);
    assert_eq!(seen, Err(Refused::TooLarge("c".into())));
    assert_eq!(taken(&large, &[]), Err(Refused::CutShort));
}

#[test]
fn a_damaged_archive_is_refused() {
    let good = tar(&[file("./a", "one"), file("./b", "two")]);
    assert!(taken(&good, &["a", "b"]).is_ok());
    // Wherever it ends too early, also if both files are out already.
    for length in 0..good.len() {
        let seen = taken(&good[..length], &["a", "b"]);
        assert_eq!(seen, Err(Refused::CutShort), "{length}");
    }
    // Any other byte in a header.
    for at in 0..512 {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert!(taken(&bad, &["a", "b"]).is_err(), "{at}");
    }
    let after = [&good[..], &[1]].concat();
    let wrong = Err(Refused::Damaged("what follows the end"));
    assert_eq!(taken(&after, &["a", "b"]), wrong);
    // More empty blocks are usual.
    assert!(taken(&[&good[..], &[0; 9216]].concat(), &["a", "b"]).is_ok());

    let header: [u8; 512] = good[..512].try_into().unwrap();
    for (at, text) in [
        (124, "0000000000x\0"),
        (124, "\0\0\0\0\0\0\0\0\0\0\0\0"),
        (124, "-0000000003\0"),
        (124, "+0000000003\0"),
        (100, "0000 55\0"),
        (257, "ustar\x0000"),
    ] {
        let mut bad = header;
        bad[at..at + text.len()].copy_from_slice(text.as_bytes());
        let bad = [&summed(bad)[..], &good[512..]].concat();
        let seen = taken(&bad, &["a", "b"]);
        assert!(
            matches!(seen, Err(Refused::Damaged(_))),
            "{text:?}: {seen:?}"
        );
    }
    // A link with content would shift everything after it.
    let seen = beside(entry(b"./l", b'2', 0o777, b"content"));
    assert!(matches!(seen, Err(Refused::Damaged(_))), "{seen:?}");
}

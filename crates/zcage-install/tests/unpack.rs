//! SEC-GOV-005, SEC-PLAT-003: only what the reviewed list names comes out of a download,
//! and nothing reads a download before its digest was found right.
//!
//! The archives and lists here are made up. With `ZCAGE_DOWNLOADS=<folder>` the last test
//! also takes the real downloads of this computer, as `zcage-install downloads` names
//! them. It runs none of the files.
#![cfg(target_os = "linux")]

#[path = "../../zcage-image/tests/common/mod.rs"]
mod common;

use common::{entry, file, tar};
use rustix::fs::{CWD, Mode, mkfifoat};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use zcage_artifacts::{Archive, Artifact, Cpu, LIST, List, State};
use zcage_image::tar::Refused;
use zcage_install::unpack::{BUNDLE, Most, PACKAGE, Wrong, artifact, data, decoded};
use zcage_install::{CPUS, file_name};

fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

fn hex(content: &[u8]) -> &'static str {
    let sum = Sha256::digest(content);
    leak(sum.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn packed(content: &[u8]) -> Vec<u8> {
    compress_to_vec(content, CompressionLevel::Fastest)
}

fn part(name: &str, content: &[u8]) -> Vec<u8> {
    let head = format!(
        "{name:<16}0           0     0     100644  {:<10}`\n",
        content.len()
    );
    let mut all = [head.as_bytes(), content].concat();
    all.resize(all.len().next_multiple_of(2), b'\n');
    all
}

fn package(files: &[u8]) -> Vec<u8> {
    let parts = [
        part("debian-binary", b"2.0\n"),
        // An odd length, so that a byte follows it.
        part("control.tar.zst", b"any"),
        part("data.tar.zst", files),
    ];
    [b"!<arch>\n".to_vec(), parts.concat()].concat()
}

/// Files of a list: the place, the content, and the name in the archive.
type Files<'a> = &'a [(&'static str, &'a str, &'static str)];

/// A list with one artifact of these downloads, which are written to `folder`.
fn listed(folder: &Path, downloads: &[(&str, Vec<u8>, Files)], empty: &'static [&str]) -> List {
    let archives = downloads.iter().map(|(name, content, files)| {
        fs::write(folder.join(name), content).unwrap();
        let files = files
            .iter()
            .map(|&(place, text, inside)| (place, hex(text.as_bytes()), inside));
        Archive {
            name: "made-up",
            version: "1",
            from: leak(format!("https://example.com/{name}")),
            sha256: hex(content),
            files: leak(files.collect::<Vec<_>>()),
        }
    });
    let one = Artifact {
        name: "thing",
        version: "1",
        cpu: Cpu::HERE,
        publisher: "somebody",
        state: State::Listed,
        archives: leak(archives.collect::<Vec<_>>()),
        folders: empty,
    };
    List {
        publishers: &[],
        minimum: &[("thing", "1")],
        artifacts: leak([one]),
    }
}

struct Place {
    downloads: PathBuf,
    work: PathBuf,
    to: PathBuf,
}

impl Place {
    fn new(name: &str) -> Place {
        let at = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("unpack-{name}"));
        let _ = fs::remove_dir_all(&at);
        let [downloads, work] = ["downloads", "work"].map(|name| at.join(name));
        fs::create_dir_all(&downloads).unwrap();
        fs::create_dir(&work).unwrap();
        let to = at.join("to");
        Place {
            downloads,
            work,
            to,
        }
    }

    fn make(&self, list: &List) -> Result<(), Wrong> {
        let made = artifact(
            list,
            "thing",
            Cpu::HERE,
            &self.downloads,
            &self.work,
            &self.to,
        );
        // The copies never stay, and neither does half of it.
        assert_eq!(fs::read_dir(&self.work).unwrap().count(), 0);
        assert_eq!(self.to.exists(), made.is_ok());
        made
    }

    /// The path, mode and content of everything that was made.
    fn seen(&self) -> Vec<(String, u32, String)> {
        let mut seen = Vec::new();
        let mut folders = vec![self.to.clone()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                let facts = fs::symlink_metadata(&path).unwrap();
                let content = match facts.is_dir() {
                    true => "a folder".to_owned(),
                    false => fs::read_to_string(&path).unwrap(),
                };
                let name = path.strip_prefix(&self.to).unwrap().to_str().unwrap();
                seen.push((
                    name.to_owned(),
                    facts.permissions().mode() & 0o7777,
                    content,
                ));
                if facts.is_dir() {
                    folders.push(path);
                }
            }
        }
        seen.sort();
        seen
    }
}

/// The files of a package as `tar`, with things that are not listed.
fn inside() -> Vec<u8> {
    tar(&[
        entry(b"./", b'5', 0o755, b""),
        file("./usr/bin/a", "program a"),
        entry(b"./usr/link", b'2', 0o777, b""),
        entry(b"./usr/lib/b", b'0', 0o644, b"library b"),
        file("./not/listed", "x"),
    ])
}

const FILES: Files = &[
    ("bin/a", "program a", "usr/bin/a"),
    // The same file in a second place.
    ("bin/again", "program a", "usr/bin/a"),
    ("lib/b", "library b", "usr/lib/b"),
];

#[test]
fn a_package_and_a_bundle_give_exactly_the_listed_files() {
    let place = Place::new("good");
    let more = tar(&[file("sub/c", "c")]);
    let downloads: [(&str, Vec<u8>, Files); 2] = [
        ("p_1.deb", package(&packed(&inside())), FILES),
        ("g.tar.zstd", packed(&more), &[("sub/c", "c", "sub/c")]),
    ];
    let list = listed(&place.downloads, &downloads, &["proc", "tmp/x"]);
    place.make(&list).unwrap();
    let wanted = [
        ("bin", 0o755, "a folder"),
        ("bin/a", 0o755, "program a"),
        ("bin/again", 0o755, "program a"),
        ("lib", 0o755, "a folder"),
        ("lib/b", 0o644, "library b"),
        ("proc", 0o755, "a folder"),
        ("sub", 0o755, "a folder"),
        ("sub/c", 0o755, "c"),
        ("tmp", 0o755, "a folder"),
        ("tmp/x", 0o755, "a folder"),
    ];
    let wanted = wanted.map(|(path, mode, text)| (path.to_owned(), mode, text.to_owned()));
    assert_eq!(place.seen(), wanted);
    let facts = fs::metadata(&place.to).unwrap();
    assert_eq!(facts.permissions().mode() & 0o7777, 0o755);
    // Whatever is there already stays as it is.
    fs::write(place.to.join("bin/a"), "mine").unwrap();
    let again = artifact(
        &list,
        "thing",
        Cpu::HERE,
        &place.downloads,
        &place.work,
        &place.to,
    );
    assert!(matches!(again, Err(Wrong::Write(at, e))
        if at == place.to && e.kind() == ErrorKind::AlreadyExists));
    assert_eq!(fs::read_to_string(place.to.join("bin/a")).unwrap(), "mine");
}

#[test]
fn a_download_with_another_digest_is_never_read() {
    let place = Place::new("changed");
    let good = package(&packed(&inside()));
    let list = listed(&place.downloads, &[("p_1.deb", good.clone(), FILES)], &[]);
    let path = place.downloads.join("p_1.deb");
    let mut one_byte = good.clone();
    *one_byte.last_mut().unwrap() ^= 1;
    // Reading what is in any of these would give another refusal.
    for bad in [
        one_byte,
        [&good[..], b"x"].concat(),
        good[1..].to_vec(),
        vec![],
    ] {
        fs::write(&path, bad).unwrap();
        let seen = place.make(&list).unwrap_err();
        assert!(
            matches!(&seen, Wrong::Changed(name) if name == "p_1.deb"),
            "{seen}"
        );
    }
    fs::write(&path, good).unwrap();
    place.make(&list).unwrap();
}

#[test]
fn a_download_has_to_be_a_plain_file() {
    let place = Place::new("kind");
    let good = package(&packed(&inside()));
    let list = listed(&place.downloads, &[("p_1.deb", good.clone(), FILES)], &[]);
    let path = place.downloads.join("p_1.deb");
    let refused = |about: &str| {
        let seen = place.make(&list).unwrap_err();
        assert!(
            matches!(&seen, Wrong::Missing(name, _) if name == "p_1.deb"),
            "{about}: {seen}"
        );
    };
    fs::remove_file(&path).unwrap();
    refused("nothing");
    // Also a link to the right content.
    let other = place.downloads.join("other");
    fs::write(&other, good).unwrap();
    symlink(&other, &path).unwrap();
    refused("a link");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    refused("a folder");
    fs::remove_dir(&path).unwrap();
    // It would wait for somebody who writes to it.
    mkfifoat(CWD, &path, Mode::from_raw_mode(0o600)).unwrap();
    refused("a pipe");
}

/// Somebody changes the download all the time. What is used is the copy whose digest was
/// checked.
#[test]
fn a_download_that_changes_is_the_listed_one_or_refused() {
    let place = Place::new("race");
    let good = package(&packed(&inside()));
    let list = listed(&place.downloads, &[("p_1.deb", good.clone(), FILES)], &[]);
    let path = place.downloads.join("p_1.deb");
    let mut bad = good.clone();
    let half = bad.len() / 2;
    bad[half..].fill(0);
    // The other thread has to end when a check here fails, too.
    struct End<'a>(&'a AtomicBool);
    impl Drop for End<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let end = AtomicBool::new(false);
    let (mut made, mut refused) = (0, 0);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !end.load(Ordering::Relaxed) {
                fs::write(&path, &bad).unwrap();
                fs::write(&path, &good).unwrap();
            }
        });
        let _end = End(&end);
        for _ in 0..300 {
            match place.make(&list) {
                Ok(()) => {
                    assert_eq!(place.seen().len(), 5);
                    fs::remove_dir_all(&place.to).unwrap();
                    made += 1;
                }
                Err(Wrong::Changed(_)) => refused += 1,
                Err(other) => panic!("{other}"),
            }
        }
    });
    println!("{made} made, {refused} refused");
}

#[test]
fn a_file_of_somebody_in_the_work_folder_is_left_alone() {
    let place = Place::new("work");
    let good = package(&packed(&inside()));
    let list = listed(&place.downloads, &[("p_1.deb", good, FILES)], &[]);
    let there = place.work.join("p_1.deb");
    fs::write(&there, "mine").unwrap();
    let made = artifact(
        &list,
        "thing",
        Cpu::HERE,
        &place.downloads,
        &place.work,
        &place.to,
    );
    assert!(matches!(made, Err(Wrong::Write(at, _)) if at == there));
    assert_eq!(fs::read_to_string(&there).unwrap(), "mine");
    assert!(!place.to.exists());
}

/// The digest of the download is right in each, so only the list is wrong or the archive.
#[test]
fn what_a_listed_download_holds_is_checked_too() {
    let place = Place::new("inside");
    let refused = |name: &'static str, content: Vec<u8>, files: Files| {
        let list = listed(&place.downloads, &[(name, content, files)], &[]);
        place.make(&list).unwrap_err()
    };
    let deb = |files: &[u8]| package(&packed(files));
    let other: Files = &[("bin/a", "another content", "usr/bin/a")];
    let seen = refused("p.deb", deb(&inside()), other);
    assert!(
        matches!(&seen, Wrong::File(path) if path == "bin/a"),
        "{seen}"
    );
    // Only the second place has another digest.
    let second: Files = &[("a", "program a", "usr/bin/a"), ("b", "x", "usr/bin/a")];
    let seen = refused("p.deb", deb(&inside()), second);
    assert!(matches!(&seen, Wrong::File(path) if path == "b"), "{seen}");
    let missing: Files = &[("d", "d", "usr/d")];
    let seen = refused("p.deb", deb(&inside()), missing);
    assert!(
        matches!(&seen, Wrong::Archive(name, Refused::Missing(_)) if name == "p.deb"),
        "{seen}"
    );
    let outside = tar(&[file("./usr/bin/a", "program a"), file("./../x", "x")]);
    let one: Files = &[("a", "program a", "usr/bin/a")];
    let seen = refused("p.deb", deb(&outside), one);
    assert!(
        matches!(&seen, Wrong::Archive(_, Refused::Outside(_))),
        "{seen}"
    );
    // One form in the place of the other.
    let seen = refused("p.tar.zstd", deb(&inside()), one);
    assert!(
        matches!(&seen, Wrong::Archive(_, Refused::Unread(_))),
        "{seen}"
    );
    let seen = refused("p.deb", packed(&inside()), one);
    assert!(
        matches!(&seen, Wrong::Archive(_, Refused::Unread(_))),
        "{seen}"
    );
}

#[test]
fn only_the_accepted_version_is_made() {
    let place = Place::new("version");
    let list = listed(&place.downloads, &[], &[]);
    let none = |name: &str, cpu| {
        let made = artifact(&list, name, cpu, &place.downloads, &place.work, &place.to);
        assert!(matches!(made, Err(Wrong::NotListed(_))));
        assert!(!place.to.exists());
    };
    none("other", Cpu::HERE);
    let other = match Cpu::HERE {
        Cpu::Arm64 => Cpu::X86_64,
        Cpu::X86_64 => Cpu::Arm64,
    };
    none("thing", other);
}

fn read(from: &[u8], most: Most) -> Result<Vec<u8>, ErrorKind> {
    let mut all = Vec::new();
    let mut from = decoded(from, most).map_err(|e| e.kind())?;
    from.read_to_end(&mut all).map_err(|e| e.kind())?;
    Ok(all)
}

const SMALL: Most = Most {
    window: 8 << 20,
    output: 1 << 20,
};

#[test]
fn a_small_file_that_holds_far_too_much_stops_at_our_limit() {
    let large = packed(&vec![0; 32 << 20]);
    assert!(large.len() < 1 << 16, "{}", large.len());
    let mut out = 0;
    let mut from = decoded(&large[..], SMALL).unwrap();
    let mut part = vec![0; 1 << 16];
    let why = loop {
        match from.read(&mut part) {
            Ok(0) => panic!("it looks like the end"),
            Ok(n) => out += n as u64,
            Err(why) => break why.kind(),
        }
    };
    assert_eq!(why, ErrorKind::FileTooLarge);
    assert!(out <= SMALL.output);
    // Just as much is no error, and one byte more is.
    let fits = vec![7; SMALL.output as usize];
    assert_eq!(read(&packed(&fits), SMALL).unwrap(), fits);
    let more = vec![7; SMALL.output as usize + 1];
    assert_eq!(read(&packed(&more), SMALL), Err(ErrorKind::FileTooLarge));
}

/// The first bytes of a frame say how much memory it needs.
#[test]
fn a_frame_that_needs_too_much_memory_is_refused_at_its_beginning() {
    // One block of no bytes, which is the last.
    let frame = |window: u8| [0x28, 0xb5, 0x2f, 0xfd, 0, window, 1, 0, 0];
    // Each step of 8 doubles it, from 1 KiB on.
    for (window, most, fits) in [
        (13 << 3, PACKAGE, true),
        (13 << 3 | 1, PACKAGE, false),
        (17 << 3, PACKAGE, false),
        (17 << 3, BUNDLE, true),
        (17 << 3 | 1, BUNDLE, false),
        (31 << 3, BUNDLE, false),
    ] {
        let seen = read(&frame(window), most);
        let wanted = if fits {
            Ok(vec![])
        } else {
            Err(ErrorKind::InvalidData)
        };
        assert_eq!(seen, wanted, "{window}");
    }
}

#[test]
fn a_frame_has_an_end_and_nothing_follows() {
    let good = packed(&inside());
    assert_eq!(read(&good, SMALL).unwrap(), inside());
    for length in 0..good.len() {
        assert!(read(&good[..length], SMALL).is_err(), "{length}");
    }
    for more in [&b"\0"[..], &good] {
        let both = [&good[..], more].concat();
        assert_eq!(read(&both, SMALL), Err(ErrorKind::InvalidData));
    }
}

/// Our digest comes before, so nobody can send such a file. It must be an error all the
/// same, and never a panic or more than the limit.
#[test]
fn damaged_input_is_an_error_or_other_bytes() {
    let text = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/unpack.rs")).unwrap();
    let good = packed(&text[..6000]);
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    let mut errors = 0;
    for _ in 0..2000 {
        let mut bad = good.clone();
        let at = next(bad.len());
        bad[at] ^= 1 << next(8);
        match read(&bad, SMALL) {
            Ok(all) => assert!(all.len() as u64 <= SMALL.output),
            Err(_) => errors += 1,
        }
    }
    assert!(errors > 500, "{errors}");
}

#[test]
fn a_package_has_three_known_parts() {
    let whole = |parts: &[Vec<u8>]| [b"!<arch>\n".to_vec(), parts.concat()].concat();
    let [version, control, files] = [
        part("debian-binary", b"2.0\n"),
        part("control.tar.zst", b"any"),
        part("data.tar.zst", b"files"),
    ];
    let read = |all: &[u8]| {
        let mut text = Vec::new();
        data(all)?.read_to_end(&mut text)?;
        std::io::Result::Ok(text)
    };
    let good = whole(&[version.clone(), control.clone(), files.clone()]);
    assert_eq!(read(&good).unwrap(), b"files");
    let mut start = good.clone();
    start[0] = b'?';
    let mut head = good.clone();
    head[8 + 58] = b'?';
    let mut size = good.clone();
    size[8 + 48] = b'-';
    let large = format!("{:<16}{:<32}{:<10}`\n", "data.tar.zst", "", (128 << 20) + 1);
    for bad in [
        vec![],
        start,
        head,
        size,
        good[..70].to_vec(),
        good[..130].to_vec(),
        whole(&[version.clone(), files.clone()]),
        whole(&[control.clone(), version.clone(), files.clone()]),
        whole(&[version.clone(), control.clone()]),
        whole(&[
            version.clone(),
            control.clone(),
            part("data.tar.xz", b"files"),
        ]),
        whole(&[part("debian-binary", b"3.0\n"), control.clone(), files]),
        whole(&[version, control, large.into_bytes()]),
    ] {
        assert!(read(&bad).is_err(), "{:?}", String::from_utf8_lossy(&bad));
    }
}

/// Its digest is the listed one each time, so this is what the reader itself sees.
#[test]
fn a_package_ends_with_its_third_part() {
    let place = Place::new("ends");
    // Something is behind a part of an odd length already.
    let even = packed(&inside());
    let odd = packed(&[inside(), vec![0; 512]].concat());
    let (even, odd) = match even.len() % 2 {
        0 => (even, odd),
        _ => (odd, even),
    };
    assert_eq!((even.len() % 2, odd.len() % 2), (0, 1));
    for files in [even, odd] {
        let make = |content: Vec<u8>| {
            let list = listed(&place.downloads, &[("p.deb", content, FILES)], &[]);
            place.make(&list)
        };
        let whole = package(&files);
        make(whole.clone()).unwrap();
        fs::remove_dir_all(&place.to).unwrap();

        let end = whole.len() - files.len().next_multiple_of(2) + files.len();
        let mut odd_end = whole.clone();
        odd_end.truncate(end);
        odd_end.resize(whole.len(), b'x');
        // The part says that it is longer than what is there, and its frame is whole.
        let mut longer = whole[..end].to_vec();
        let size = end - files.len() - 60 + 48;
        let says = format!("{:<10}", files.len() + 1);
        longer[size..size + 10].copy_from_slice(says.as_bytes());
        let mut wrong = vec![
            ("one byte more", [&whole[..], b"\n"].concat()),
            ("two bytes more", [&whole[..], b"\n\n"].concat()),
            (
                "a fourth part",
                [&whole[..], &part("more", b"any")[..]].concat(),
            ),
            ("cut short", whole[..end - 1].to_vec()),
            ("shorter than it says", longer),
        ];
        if files.len() % 2 == 1 {
            wrong.push(("another last byte", odd_end));
            wrong.push(("no last byte", whole[..end].to_vec()));
        }
        for (about, content) in wrong {
            let seen = make(content).unwrap_err();
            let right =
                matches!(&seen, Wrong::Archive(name, Refused::Unread(_)) if name == "p.deb");
            assert!(right, "{about}: {seen}");
            assert!(!place.to.exists(), "{about}");
        }
    }
}

/// SEC-GOV-005: `ruzstd` was approved for the installer only.
///
/// `Cargo.lock` has the packages for every system, also those that were never downloaded
/// here. `cargo tree` would need all of them.
#[test]
fn nothing_else_has_the_reader_for_zstandard() {
    let own = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lock = fs::read_to_string(own.join("../../Cargo.lock")).unwrap();
    let packages: Vec<Vec<&str>> = lock
        .split("[[package]]")
        .map(|package| package.lines().map(str::trim).collect())
        .collect();
    let has = |package: &[&str], line: &str| package.contains(&line);

    // One version, and it brings no other package.
    let its: Vec<_> = packages
        .iter()
        .filter(|p| has(p, "name = \"ruzstd\""))
        .collect();
    let [only] = its[..] else {
        panic!("{its:?}");
    };
    assert!(has(only, "version = \"0.9.1\""), "{only:?}");
    assert!(!has(only, "dependencies = ["), "{only:?}");

    // A second version would have its number behind the name here.
    let users: Vec<&str> = packages
        .iter()
        .filter(|p| p.iter().any(|line| line.starts_with("\"ruzstd")))
        .map(|p| p[1])
        .collect();
    assert_eq!(users, ["name = \"zcage-install\""]);

    // Nobody else asks for a part of it, so this is all that is switched on.
    let manifest = fs::read_to_string(own.join("Cargo.toml")).unwrap();
    let asked: Vec<&str> = manifest
        .lines()
        .filter(|line| line.starts_with("ruzstd"))
        .collect();
    let wanted =
        "ruzstd = { version = \"=0.9.1\", default-features = false, features = [\"std\"] }";
    assert_eq!(asked, [wanted]);
}

#[test]
fn the_real_downloads_give_the_listed_files() {
    let Some(downloads) = std::env::var_os("ZCAGE_DOWNLOADS") else {
        println!("NOT RUN: the real downloads, not asked for");
        return;
    };
    let downloads = Path::new(&downloads);
    let place = Place::new("real");
    // The other CPU's too if somebody fetched them. Nothing of either is run.
    for cpu in CPUS {
        for name in ["gvisor", "image"] {
            let mut archives = LIST.accepted(name, cpu).unwrap().archives.iter();
            if cpu != Cpu::HERE && !archives.all(|a| downloads.join(file_name(a)).exists()) {
                println!("NOT RUN: {name} for {cpu:?}, not all of it is here");
                continue;
            }
            let to = place.to.with_file_name(name);
            // It ends with the check of a launch, of every file and folder.
            artifact(&LIST, name, cpu, downloads, &place.work, &to).unwrap();
            assert_eq!(fs::read_dir(&place.work).unwrap().count(), 0);
            fs::remove_dir_all(to).unwrap();
            println!("ok: {name} for {cpu:?}");
        }
    }
}

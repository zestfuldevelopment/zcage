//! SEC-ISO-005 and SEC-FS-001: the program that makes the copies, run here as an
//! ordinary user in a folder of its own.
#![cfg(target_os = "linux")]

mod common;

use common::{folder, label};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use zcage_helper::copies::names;
use zcage_protocol::message::INPUTS_MAX;
use zcage_protocol::stream::{Name, Sender, Target};

const DONE: Option<i32> = Some(0);
const REFUSED: Option<i32> = Some(1);
const FAILED: Option<i32> = Some(2);
const NO_NAMES: Option<i32> = Some(3);

/// Runs the writer in `folder` for the input `source`.
fn write(folder: &Path, arguments: &[&str], stream: &[u8]) -> Option<i32> {
    run(folder, arguments, &[&named(&["source"]), stream].concat())
}

/// The names as the helper sends them.
fn named(inputs: &[&str]) -> Vec<u8> {
    let inputs: Vec<_> = inputs.iter().map(|name| label(name)).collect();
    names(inputs.iter()).unwrap()
}

/// Runs the writer in `folder` and returns its exit code. It must say nothing.
fn run(folder: &Path, arguments: &[&str], stream: &[u8]) -> Option<i32> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zcage-copy-writer"))
        .args(arguments)
        .current_dir(folder)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The writer may stop reading early.
    let _ = child.stdin.take().unwrap().write_all(stream);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.stdout, b"");
    assert_eq!(
        output.stderr,
        b"",
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.status.code()
}

fn name(text: &str) -> Name<'_> {
    Name::new(text.as_bytes()).unwrap()
}

fn stream(fill: impl FnOnce(&mut Sender<Vec<u8>>)) -> Vec<u8> {
    let mut sender = Sender::new(Vec::new());
    fill(&mut sender);
    sender.end().unwrap()
}

fn file(s: &mut Sender<Vec<u8>>, at: &str, executable: bool, content: &[u8]) {
    let size = content.len() as u64;
    s.file(name(at), executable, size, &mut &content[..], || true)
        .unwrap();
}

#[test]
fn a_tree_is_copied_and_open_to_the_file_server() {
    let into = folder("copies-tree");
    let content = vec![7; 100_000];
    let good = stream(|s| {
        s.enter(name("source")).unwrap();
        file(s, "a.txt", false, &content);
        file(s, "run", true, b"");
        s.link(name("out"), Target::new(b"/etc/passwd").unwrap())
            .unwrap();
        s.enter(name("empty")).unwrap();
        s.leave().unwrap();
        s.leave().unwrap();
    });
    assert_eq!(write(&into, &["10", "100000"], &good), DONE);
    let source = into.join("source");
    assert_eq!(fs::read(source.join("a.txt")).unwrap(), content);
    assert_eq!(
        fs::read_link(source.join("out")).unwrap(),
        Path::new("/etc/passwd")
    );
    let bits = |at: &str| fs::metadata(source.join(at)).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
        [bits(""), bits("a.txt"), bits("run"), bits("empty")],
        [0o755, 0o444, 0o555, 0o755]
    );
}

#[test]
fn a_refused_stream_and_a_failed_copy_have_their_own_status() {
    let one = inside(|s| file(s, "a", false, b"abc"));
    for (what, arguments, stream, want) in [
        ("cut", ["9", "9"], &one[..one.len() - 1], REFUSED),
        ("empty", ["9", "9"], &[][..], REFUSED),
        ("bytes", ["9", "2"], &one, REFUSED),
        ("entries", ["0", "9"], &one, REFUSED),
        ("arguments", ["9", "x"], &one, FAILED),
        ("negative", ["-1", "9"], &one, FAILED),
    ] {
        assert_eq!(
            write(&folder("copies-status"), &arguments, stream),
            want,
            "{what}"
        );
    }
    assert_eq!(write(&folder("copies-status"), &["9"], &one), FAILED);
}

#[test]
fn a_parent_name_reaches_nothing() {
    let outer = folder("copies-parent");
    let into = outer.join("into");
    fs::create_dir(&into).unwrap();
    // What a dishonest launcher could send: a file named `../x`, then `..`.
    for bad in [&b"../x"[..], b".."] {
        let mut hostile = b"\x01\x00\x06source".to_vec();
        hostile.extend([2, 0, bad.len() as u8]);
        hostile.extend(bad);
        hostile.extend([&[0][..], &1u64.to_be_bytes(), b"x\x01\x04\x05"].concat());
        assert_eq!(write(&into, &["9", "9"], &hostile), REFUSED);
        assert_eq!(fs::read_dir(&outer).unwrap().count(), 1);
        assert_eq!(fs::read_dir(into.join("source")).unwrap().count(), 0);
        fs::remove_dir(into.join("source")).unwrap();
    }
}

#[test]
fn nothing_is_written_through_a_link() {
    let outer = folder("copies-link");
    let (into, other) = (outer.join("into"), outer.join("other"));
    fs::create_dir(&into).unwrap();
    fs::create_dir(&other).unwrap();
    let through = inside(|s| {
        s.link(
            name("l"),
            Target::new(other.to_str().unwrap().as_bytes()).unwrap(),
        )
        .unwrap();
        s.enter(name("l")).unwrap();
        file(s, "x", false, b"x");
        s.leave().unwrap();
    });
    assert_eq!(write(&into, &["9", "9"], &through), REFUSED);
    let over = inside(|s| {
        s.link(name("m"), Target::new(b"../other/y").unwrap())
            .unwrap();
        file(s, "m", false, b"x");
    });
    fs::remove_file(into.join("source/l")).unwrap();
    fs::remove_dir(into.join("source")).unwrap();
    assert_eq!(write(&into, &["9", "9"], &over), REFUSED);
    assert_eq!(fs::read_dir(&other).unwrap().count(), 0);
}

#[test]
fn it_starts_in_an_empty_folder_only() {
    let into = folder("copies-used");
    symlink("/etc", into.join("before")).unwrap();
    assert_eq!(write(&into, &["9", "9"], &stream(|_| ())), FAILED);
}

#[test]
fn a_file_cut_short_leaves_no_more_than_it_sent() {
    let into = folder("copies-cut");
    // It claims 1000 bytes and sends 3.
    let start = b"\x01\x00\x06source\x02\x00\x01a\x00";
    let cut = [&start[..], &1000u64.to_be_bytes(), b"abc"].concat();
    assert_eq!(write(&into, &["9", "1000"], &cut), REFUSED);
    assert!(fs::metadata(into.join("source/a")).unwrap().size() <= 3);
}

/// A stream with one input `source`.
fn inside(fill: impl FnOnce(&mut Sender<Vec<u8>>)) -> Vec<u8> {
    stream(|s| {
        s.enter(name("source")).unwrap();
        fill(s);
        s.leave().unwrap();
    })
}

/// SEC-AUD-002: `/in` holds what the records name, and nothing else.
#[test]
fn only_the_inputs_that_the_helper_names_are_written() {
    type Fill = fn(&mut Sender<Vec<u8>>);
    fn empty(s: &mut Sender<Vec<u8>>, at: &str) {
        s.enter(name(at)).unwrap();
        s.leave().unwrap();
    }
    let cases: [(&str, Fill, Option<i32>); 10] = [
        (
            "as named",
            |s| ["a", "b"].iter().for_each(|n| empty(s, n)),
            DONE,
        ),
        ("one missing", |s| empty(s, "a"), REFUSED),
        ("none", |_| (), REFUSED),
        (
            "one more",
            |s| ["a", "b", "c"].iter().for_each(|n| empty(s, n)),
            REFUSED,
        ),
        (
            "another order",
            |s| ["b", "a"].iter().for_each(|n| empty(s, n)),
            REFUSED,
        ),
        (
            "twice",
            |s| ["a", "a"].iter().for_each(|n| empty(s, n)),
            REFUSED,
        ),
        (
            "a file at the top",
            |s| {
                empty(s, "a");
                file(s, "b", false, b"");
            },
            REFUSED,
        ),
        (
            "a link at the top",
            |s| {
                empty(s, "a");
                s.link(name("b"), Target::new(b"a").unwrap()).unwrap();
            },
            REFUSED,
        ),
        (
            "a link after all",
            |s| {
                ["a", "b"].iter().for_each(|n| empty(s, n));
                s.link(name("x"), Target::new(b"a").unwrap()).unwrap();
            },
            REFUSED,
        ),
        (
            "a file after all",
            |s| {
                ["a", "b"].iter().for_each(|n| empty(s, n));
                file(s, "x", false, b"");
            },
            REFUSED,
        ),
    ];
    for (what, fill, want) in cases {
        let into = folder("copies-named");
        let all = [named(&["a", "b"]), stream(fill)].concat();
        assert_eq!(run(&into, &["9", "9"], &all), want, "{what}");
        let there = fs::read_dir(&into).unwrap();
        let there = there.map(|e| e.unwrap().file_name().into_string().unwrap());
        assert!(there.into_iter().all(|n| n == "a" || n == "b"), "{what}");
    }
}

#[test]
fn an_input_below_the_top_may_have_any_name() {
    let into = folder("copies-below");
    let below = inside(|s| {
        for at in ["b", "source"] {
            s.enter(name(at)).unwrap();
            s.leave().unwrap();
        }
    });
    assert_eq!(write(&into, &["9", "9"], &below), DONE);
}

#[test]
fn limits_count_for_all_inputs_together() {
    let two = stream(|s| {
        for at in ["a", "b"] {
            s.enter(name(at)).unwrap();
            file(s, "x", false, b"12345");
            s.leave().unwrap();
        }
    });
    let all = [named(&["a", "b"]), two].concat();
    for (limits, want) in [
        (["4", "10"], DONE),
        (["3", "10"], REFUSED),
        (["4", "9"], REFUSED),
    ] {
        let into = folder("copies-together");
        assert_eq!(run(&into, &limits, &all), want, "{limits:?}");
    }
}

/// They come from the helper, so a fault in them is not the launcher's.
#[test]
fn names_that_the_helper_could_not_have_sent_are_a_failure() {
    let good = inside(|_| ());
    let most = [
        &[INPUTS_MAX as u8 + 1][..],
        &b"\x00\x01a".repeat(INPUTS_MAX + 1),
    ]
    .concat();
    for (what, names) in [
        ("nothing", &b""[..]),
        ("no name", b"\x00"),
        ("too many", &most),
        ("no length", b"\x01\x00"),
        ("cut short", b"\x01\x00\x06sour"),
        ("empty", b"\x01\x00\x00"),
        ("a path", b"\x01\x00\x03a/b"),
        ("the folder above", b"\x01\x00\x02.."),
        ("no text", b"\x01\x00\x01\xff"),
    ] {
        let into = folder("copies-names");
        let cut = what == "cut short" || what == "no length" || what == "nothing";
        let all = if cut {
            names.to_vec()
        } else {
            [names, &good].concat()
        };
        assert_eq!(run(&into, &["9", "9"], &all), NO_NAMES, "{what}");
        assert_eq!(fs::read_dir(&into).unwrap().count(), 0, "{what}");
    }
    // The longest that the helper sends fit into an empty pipe, whatever its size.
    let long: Vec<_> = (0..INPUTS_MAX)
        .map(|n| label(&format!("{n:0>128}")))
        .collect();
    assert_eq!(names(long.iter()).unwrap().len(), 2081);
    let more = vec![label("a"); INPUTS_MAX + 1];
    assert!(names(more.iter()).is_err());
}

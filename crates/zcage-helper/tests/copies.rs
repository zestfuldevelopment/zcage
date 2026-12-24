//! SEC-ISO-005 and SEC-FS-001: the program that makes the copies, run here as an
//! ordinary user in a folder of its own.
#![cfg(target_os = "linux")]

mod common;

use common::folder;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use zcage_protocol::stream::{Name, Sender, Target};

const DONE: Option<i32> = Some(0);
const REFUSED: Option<i32> = Some(1);
const FAILED: Option<i32> = Some(2);

/// Runs the writer in `folder` and returns its exit code. It must say nothing.
fn write(folder: &Path, arguments: &[&str], stream: &[u8]) -> Option<i32> {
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
    let one = stream(|s| file(s, "a", false, b"abc"));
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
        let mut hostile = vec![2, 0, bad.len() as u8];
        hostile.extend(bad);
        hostile.extend([&[0][..], &1u64.to_be_bytes(), b"x\x01\x05"].concat());
        assert_eq!(write(&into, &["9", "9"], &hostile), REFUSED);
    }
    assert_eq!(fs::read_dir(&outer).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&into).unwrap().count(), 0);
}

#[test]
fn nothing_is_written_through_a_link() {
    let outer = folder("copies-link");
    let (into, other) = (outer.join("into"), outer.join("other"));
    fs::create_dir(&into).unwrap();
    fs::create_dir(&other).unwrap();
    let through = stream(|s| {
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
    let over = stream(|s| {
        s.link(name("m"), Target::new(b"../other/y").unwrap())
            .unwrap();
        file(s, "m", false, b"x");
    });
    fs::remove_file(into.join("l")).unwrap();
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
    let cut = [&[2, 0, 1, b'a', 0][..], &1000u64.to_be_bytes(), b"abc"].concat();
    assert_eq!(write(&into, &["9", "1000"], &cut), REFUSED);
    assert!(fs::metadata(into.join("a")).unwrap().size() <= 3);
}

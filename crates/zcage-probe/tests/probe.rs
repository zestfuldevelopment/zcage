//! The probe itself, outside a sandbox. A sandbox test means something only if
//! the probe can tell a refusal from a success, so each step is seen to succeed
//! here where nothing stops it.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;

fn folder(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn probe(steps: &[String]) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_zcage-probe"))
        .args(steps)
        .env_clear()
        .env("ONLY", "this\n")
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

fn said(steps: &[String]) -> String {
    let (status, output) = probe(steps);
    assert_eq!(status, Some(0), "{output}");
    output
}

#[test]
fn it_reads_a_tree() {
    let at = folder("read");
    fs::create_dir(at.join("d")).unwrap();
    fs::write(at.join("d/a"), "text\n").unwrap();
    symlink("/nowhere", at.join("l")).unwrap();
    let mode = |p: &str, m| fs::set_permissions(at.join(p), fs::Permissions::from_mode(m)).unwrap();
    mode("d", 0o755);
    mode("d/a", 0o444);
    let a = at.display();
    let want = format!(
        "read: list {a} ok\nread: {a}/d folder 755\nread: {a}/d/a file 444 5 text\\n\nread: {a}/l link to /nowhere\n"
    );
    assert_eq!(said(&[format!("read={a}")]), want);
}

#[test]
fn it_follows_a_link_to_open_a_file() {
    let at = folder("open");
    fs::write(at.join("a"), "text").unwrap();
    symlink("a", at.join("l")).unwrap();
    symlink("/nowhere", at.join("n")).unwrap();
    let steps = ["l", "n"].map(|name| format!("open={}", at.join(name).display()));
    let at = at.display();
    let none = "refused: No such file or directory (os error 2)";
    assert_eq!(
        said(&steps),
        format!("open: {at}/l ok text\nopen: {at}/n {none}\n")
    );
}

#[test]
fn it_sees_when_a_change_succeeds() {
    let at = folder("change");
    fs::write(at.join("a"), "text").unwrap();
    let output = said(&[
        format!("make={}", at.display()),
        format!("change={}", at.display()),
    ]);
    assert_eq!(output.lines().count(), 7, "{output}");
    assert!(output.lines().all(|l| l.ends_with(" ok")), "{output}");
    assert_eq!(fs::read_dir(&at).unwrap().count(), 0);
}

#[test]
fn it_sees_when_a_change_is_refused() {
    // Only in a folder of this test's own, because root would not be refused.
    let at = folder("refused");
    let bits = |path: &std::path::Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    fs::write(at.join("a"), "text").unwrap();
    bits(&at.join("a"), 0o444);
    bits(&at, 0o555);
    let output = said(&[
        format!("make={}", at.display()),
        format!("change={}", at.display()),
    ]);
    bits(&at, 0o755);
    let refused = |l: &&str| l.contains(" refused: ") && l.contains("(os error 13)");
    // The owner may still list the folder and change the mode of a file.
    assert_eq!(output.lines().filter(refused).count(), 5, "{output}");
    assert_eq!(fs::read(at.join("a")).unwrap(), b"text");
}

#[test]
fn it_counts_processes_and_bytes_up_to_its_own_limit() {
    let at = folder("fill");
    let steps = ["forks=3".to_owned(), format!("fill={}:10000", at.display())];
    let want = format!(
        "forks: 3 started, none refused\nfill: {} 10000 bytes ok\n",
        at.display()
    );
    assert_eq!(said(&steps), want);
    assert_eq!(fs::read_dir(&at).unwrap().count(), 0);
}

#[test]
fn it_makes_a_pipe_where_it_may() {
    let at = folder("fifo");
    let output = said(&[format!("fifo={}", at.display())]);
    assert_eq!(output, format!("fifo: {} ok\n", at.display()));
}

#[test]
fn it_shows_its_environment_and_arguments_exactly() {
    let output = said(&["env".to_owned()]);
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(lines[0], "env: ONLY=this\\n");
    assert!(lines[1].starts_with("env: argument "));
    assert_eq!(lines[2..], ["env: argument env"]);
}

#[test]
fn it_shows_who_it_is() {
    let output = said(&["ids".to_owned()]);
    assert_eq!(output.lines().count(), 6, "{output}");
    assert!(!output.contains("not shown"), "{output}");
}

#[test]
fn it_ends_as_it_is_told() {
    assert_eq!(
        probe(&["exit=7".to_owned(), "env".to_owned()]),
        (Some(7), String::new())
    );
    assert_eq!(probe(&["wait=0".to_owned()]), (Some(0), String::new()));
    for wrong in ["", "nothing", "forks=x", "fill=/tmp", "exit=256", "wait=-1"] {
        assert_eq!(probe(&[wrong.to_owned()]).0, Some(2), "{wrong}");
    }
}

//! SEC-ISO-005: how `runsc` is started, seen from a program in its place.
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, pipe};
use std::path::Path;
use std::process::Command;
use zcage_helper::runsc::{Runsc, Streams};

const STAND_IN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/stand-in-runsc.sh");

fn runsc() -> Runsc {
    Runsc {
        program: STAND_IN.into(),
        states: "/run/state".into(),
    }
}

/// The lines after `kind: `.
fn said<'a>(output: &'a str, kind: &str) -> Vec<&'a str> {
    let start = format!("{kind}: ");
    output
        .lines()
        .filter_map(|l| l.strip_prefix(&start))
        .collect()
}

fn created() -> String {
    let (stdin, _keep) = pipe().unwrap();
    let (mut from, stdout) = pipe().unwrap();
    let stderr = stdout.try_clone().unwrap();
    let streams = Streams {
        stdin,
        stdout,
        stderr,
    };
    let mut command = runsc().create("task-1", Path::new("/bundle"), streams);
    let mut child = command.spawn().unwrap();
    // The command holds the write ends of the output, so it has to go.
    drop(command);
    let mut output = String::new();
    from.read_to_string(&mut output).unwrap();
    assert!(child.wait().unwrap().success());
    output
}

fn output(mut command: Command) -> String {
    String::from_utf8(command.output().unwrap().stdout).unwrap()
}

#[test]
fn gv17_the_workload_gets_only_pipes() {
    let output = created();
    for stream in ["stream 0", "stream 1", "stream 2"] {
        assert_eq!(said(&output, stream), ["pipe"], "{output}");
    }
}

#[test]
fn gv18_nothing_of_the_callers_environment_gets_in() {
    // Cargo gives this test many variables of its own.
    assert!(std::env::vars_os().count() > 5);
    let runsc = runsc();
    for output in [
        created(),
        output(runsc.start("task-1")),
        output(runsc.wait("task-1")),
        output(runsc.delete("task-1")),
    ] {
        assert_eq!(
            said(&output, "variable"),
            ["PATH=/usr/bin:/bin"],
            "{output}"
        );
        assert_eq!(said(&output, "folder"), ["/"]);
    }
}

#[test]
fn gv12_each_step_is_its_own_command() {
    let runsc = runsc();
    let ending = |output: String| {
        let arguments = said(&output, "arguments")[0].to_owned();
        let (_, step) = arguments.rsplit_once("ALWAYS ").unwrap();
        step.to_owned()
    };
    assert_eq!(ending(created()), "create --bundle /bundle task-1");
    assert_eq!(ending(output(runsc.start("task-1"))), "start task-1");
    assert_eq!(ending(output(runsc.wait("task-1"))), "wait task-1");
    assert_eq!(
        ending(output(runsc.delete("task-1"))),
        "delete --force task-1"
    );
}

#[test]
fn every_command_names_the_same_state_and_flags() {
    let runsc = runsc();
    let flags = |c: Command| -> Vec<_> { c.get_args().take(14).map(|a| a.to_owned()).collect() };
    let start = flags(runsc.start("t"));
    assert_eq!(start[..2], ["--root", "/run/state/t"]);
    assert!(
        start[2..]
            .iter()
            .all(|f| f.to_str().unwrap().starts_with("--"))
    );
    assert_eq!(start, flags(runsc.wait("t")));
    assert_eq!(start, flags(runsc.delete("t")));
}

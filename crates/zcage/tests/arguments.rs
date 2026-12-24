//! The arguments of the program, and that nothing in its surroundings chooses where
//! the stores are (SEC-POL-004, SEC-CFG-001).

use std::cell::Cell;
use std::ffi::OsString;
use std::process::Command;
use zcage_authorize::{Fault, Unusable};

fn no_collector() -> zcage::Around<'static> {
    zcage::Around {
        connect: &|| Err(std::io::Error::other("no collector in this test")),
        columns: 80,
        style: zcage::Style::Plain,
    }
}

fn run(arguments: &[&str]) -> (zcage::Said, bool) {
    let asked = Cell::new(false);
    let arguments: Vec<OsString> = arguments.iter().map(OsString::from).collect();
    let load = || {
        asked.set(true);
        Err(Unusable {
            path: "/made/up".into(),
            why: Fault::Missing,
        })
    };
    let said = zcage::run(&arguments, &load, &no_collector());
    (said, asked.get())
}

#[test]
fn wrong_arguments_are_refused_before_any_store_is_read() {
    for (arguments, why) in [
        (&[][..], "no command"),
        (&["launch"], r#"there is no command "launch""#),
        (&["settings", "source"], r#"there is no option "source""#),
        (
            &["settings", "--store", "/tmp"],
            r#"there is no option "--store""#,
        ),
        (&["settings", "--input"], "--input has no value"),
        (
            &["settings", "--profile", "a", "--profile", "a"],
            r#"--profile "a" is there twice"#,
        ),
        (
            &["settings", "--messages", "xml"],
            r#"--messages is neither text nor json: "xml""#,
        ),
        (
            &["settings", "--messages", "text", "--messages", "json"],
            r#"--messages "json" is there twice"#,
        ),
        (
            &["settings", "--limit", "wall_ms=1", "--limit", "wall_ms=2"],
            r#"--limit "wall_ms=2" is there twice"#,
        ),
        (
            &["settings", "--limit", "size=1"],
            r#"there is no limit "size""#,
        ),
    ] {
        let (said, asked) = run(arguments);
        assert_eq!((said.code, &*said.out, asked), (2, "", false));
        let line = said.err.lines().next().unwrap();
        assert_eq!(line, format!("zcage: {why}"));
    }
    for text in [
        "wall_ms",
        "wall_ms=",
        "wall_ms=-1",
        "wall_ms=+1",
        "wall_ms=1.5",
        "wall_ms= 1",
        "wall_ms=4294967296",
        "memory_bytes=18446744073709551616",
    ] {
        let (said, asked) = run(&["settings", "--limit", text]);
        assert_eq!((said.code, asked), (2, false), "{text}");
        assert!(said.err.contains("is not <name>=<number>"), "{text}");
    }
    // What a terminal would act on is shown and does nothing.
    let (said, _) = run(&["settings", "\u{1b}[2J"]);
    assert!(!said.err.contains('\u{1b}'), "{:?}", said.err);
}

#[test]
fn help_needs_no_store() {
    for arguments in [&["--help"][..], &["settings", "-h"]] {
        let (said, asked) = run(arguments);
        assert_eq!((said.code, &*said.err, asked), (0, "", false));
        assert!(said.out.starts_with("Usage: zcage settings"));
        assert!(said.out.contains("nothing is recorded"));
    }
}

#[test]
fn a_store_that_cannot_be_used_is_named() {
    let (said, asked) = run(&["settings"]);
    assert!(asked);
    assert_eq!((said.code, &*said.out), (1, ""));
    assert_eq!(said.err, "zcage: \"/made/up\": is missing\n");
    let (said, _) = run(&["settings", "--messages", "json"]);
    assert_eq!((said.code, &*said.err), (1, ""));
    let json: serde_json::Value = serde_json::from_str(&said.out).unwrap();
    assert_eq!(json["refused"]["reason"], "store_refused");
    assert_eq!(json["refused"]["message"], "\"/made/up\": is missing");
}

/// This reads the stores of whoever runs the test, if there are any, and shows nothing
/// of them.
#[test]
fn no_variable_changes_what_the_program_says() {
    let run = |variables: &[(&str, &str)]| {
        let mut program = Command::new(env!("CARGO_BIN_EXE_zcage"));
        program.arg("settings").env_clear();
        // Without this one Windows starts nothing.
        program.envs(std::env::var_os("SystemRoot").map(|root| ("SystemRoot", root)));
        program.envs(variables.iter().copied());
        let done = program.output().unwrap();
        (done.status.code(), done.stdout, done.stderr)
    };
    let without = run(&[]);
    assert!(matches!(without.0, Some(0 | 1)));
    let folder = std::env::temp_dir();
    let folder = folder.to_str().unwrap();
    for name in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_CONFIG_DIRS",
        "USER",
        "ZCAGE_CONFIG",
    ] {
        assert!(run(&[(name, folder)]) == without, "{name}");
    }
}

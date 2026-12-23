//! SEC-GOV-005: everything that is built into the program that root will run.
//! A new dependency has to be added to `dependencies.txt` by hand.
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::process::Command;

#[test]
fn the_helper_is_built_from_the_listed_crates_only() {
    let output = Command::new(env!("CARGO"))
        .args(["tree", "--offline", "--locked", "--edges", "normal,build"])
        .args(["--prefix", "none", "--format", "{p}"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).unwrap();
    let built: BTreeSet<&str> = tree.lines().filter_map(|l| l.split(' ').next()).collect();
    let listed = include_str!("dependencies.txt")
        .lines()
        .filter(|l| !l.starts_with('#'));
    let here = |line: &'static str| match line.split_once(' ') {
        Some((name, cpu)) => (cpu == std::env::consts::ARCH).then_some(name),
        None => Some(line),
    };
    assert_eq!(built, listed.filter_map(here).collect());
    // The helper takes orders. It must not be able to make one.
    for never in ["zcage-policy", "zcage-policy-loader", "zcage-authorize"] {
        assert!(!built.contains(never), "{never}");
    }
}

//! Which value of a setting applies and where it comes from, with real files
//! (SEC-CFG-001, SEC-POL-004).
#![cfg(target_os = "linux")]

use rustix::fs::{CWD, FileType, Mode, mknodat};
use rustix::process::getuid;
use sha2::{Digest, Sha256};
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::time::UNIX_EPOCH;
use zcage_authorize::*;

const STORE: &str = "home/ada/.config/zcage";
/// Text that no message and no report may show.
const MARKER: &str = "zq-marker-5519";
const NAMES: [&str; 7] = [
    "cpu_thousandths",
    "memory_bytes",
    "processes",
    "scratch_bytes",
    "wall_ms",
    "input_bytes",
    "input_entries",
];

/// A made-up machine. Its owner has the resources `source`, `notes` and `secret`, and
/// the policy grants the first two. `source` is required.
struct World(PathBuf);

impl World {
    fn new(test: &str) -> World {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let w = World(base.join(format!("zcage-settings-{}-{test}", std::process::id())));
        for folder in ["", "home", "home/ada", "home/ada/.config", STORE] {
            fs::create_dir(w.0.join(folder)).unwrap();
            fs::set_permissions(w.0.join(folder), Permissions::from_mode(0o755)).unwrap();
        }
        let mut resources = Vec::new();
        for name in ["source", "notes", "secret"] {
            let path = w.0.join("work").join(name);
            fs::create_dir_all(&path).unwrap();
            let facts = fs::metadata(&path).unwrap();
            let made = facts
                .created()
                .map_or(0, |at| at.duration_since(UNIX_EPOCH).unwrap().as_secs());
            resources.push(format!(
                r#"{{"name":"{name}","directory":{path:?},"device":{},"inode":{},"created":{made}}}"#,
                facts.dev(),
                facts.ino()
            ));
        }
        let rule = |name| {
            format!(
                r#"{{"id":"{name}","subject":"explorer","resource":{{"kind":"file_tree","name":"{name}"}},"allow":["read"]}}"#
            )
        };
        w.put(
            "policy.json",
            &format!(
                r#"{{"format":"zcage.policy/v1alpha1","rules":[{},{}]}}"#,
                rule("source"),
                rule("notes")
            ),
        );
        w.put(
            "resources.json",
            &format!(
                r#"{{"format":"zcage.resources/v1alpha1","resources":[{}]}}"#,
                resources.join(",")
            ),
        );
        w.put("profiles.json", &profiles(r#"["source"]"#));
        w
    }

    fn put(&self, name: &str, text: &str) {
        let path = self.0.join(STORE).join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    }

    fn settings(&self, members: &str) {
        self.put(
            "settings.json",
            &format!(r#"{{"format":"zcage.settings/v1alpha1"{members}}}"#),
        );
    }

    fn file(&self, input: &str) -> PathBuf {
        self.0.join("work").join(input).join(".zcage.json")
    }

    /// Writes the repository file of `input`.
    fn repository(&self, input: &str, members: &str) {
        let text = format!(r#"{{"format":"zcage.repository/v1alpha1"{members}}}"#);
        fs::write(self.file(input), text).unwrap();
    }

    fn store(&self) -> Store {
        let user = getuid().as_raw();
        let passwd = format!("ada:x:{user}:{user}::/home/ada:/bin/sh\n");
        Store::load_in(&self.0, user, &passwd).unwrap()
    }

    fn ask(&self, asked: &Asked) -> (Result<LaunchOrder, Refusal>, Report) {
        let (order, report) = authorize_as(&self.store(), asked);
        let said = format!("{order:?} {report:?}");
        assert!(!said.contains(MARKER), "{said}");
        (order, report)
    }

    fn why(&self, inputs: &[&str]) -> Why {
        let Err(refusal) = self.ask(&inputs_only(inputs)).0 else {
            panic!("there is an order")
        };
        let Why::Repository { input, why } = refusal.why() else {
            return match refusal.why() {
                Why::LeftOut(left_out) => Why::LeftOut(left_out.clone()),
                Why::Denied(name) => Why::Denied(name.clone()),
                other => panic!("{other:?}"),
            };
        };
        assert!(!why.to_string().contains(MARKER));
        // The input was granted before anybody looked at its file.
        let decided = refusal.decisions().iter().find(|d| d.input == *input);
        assert!(decided.unwrap().in_full());
        Why::Repository {
            input: input.clone(),
            why: match why {
                Fault::Wrong { at, what } => Fault::Wrong {
                    at: at.clone(),
                    what,
                },
                Fault::NotJson { line, column } => Fault::NotJson {
                    line: *line,
                    column: *column,
                },
                Fault::Link => Fault::Link,
                Fault::NotAFile => Fault::NotAFile,
                Fault::TooLarge => Fault::TooLarge,
                Fault::UnknownFormat => Fault::UnknownFormat,
                Fault::Unreadable(kind) => Fault::Unreadable(*kind),
                other => panic!("{other:?}"),
            },
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn profiles(required: &str) -> String {
    let limits = NAMES.map(|name| format!(r#""{name}":1000"#)).join(",");
    format!(
        r#"{{"format":"zcage.profiles/v1alpha1","use":"explorer","profiles":[
        {{"name":"explorer","rights":["read"],"required":{required},"grant_ms":60000,"limits":{{{limits}}}}},
        {{"name":"wide","rights":["read","write"],"required":[],"grant_ms":60000,"limits":{{{limits}}}}},
        {{"name":"twin","rights":["read"],"required":{required},"grant_ms":60000,"limits":{{{limits}}}}}]}}"#
    )
}

fn inputs_only<'a>(inputs: &'a [&'a str]) -> Asked<'a> {
    Asked {
        inputs,
        ..Asked::default()
    }
}

/// `limits` as a member of a file, with this value for each name.
fn limits(value: u64) -> String {
    let each = NAMES.map(|name| format!(r#""{name}":{value}"#)).join(",");
    format!(r#","limits":{{{each}}}"#)
}

fn all(value: u32) -> SomeLimits {
    SomeLimits {
        cpu_thousandths: Some(value),
        memory_bytes: Some(value.into()),
        processes: Some(value),
        scratch_bytes: Some(value.into()),
        wall_ms: Some(value),
        input_bytes: Some(value.into()),
        input_entries: Some(value),
    }
}

fn values(order: &LaunchOrder) -> [u64; 7] {
    let l = order.limits();
    [
        l.cpu_thousandths.into(),
        l.memory_bytes,
        l.processes.into(),
        l.scratch_bytes,
        l.wall_ms.into(),
        l.input_bytes,
        l.input_entries.into(),
    ]
}

fn names(order: &LaunchOrder) -> Vec<&str> {
    order.inputs().iter().map(Input::name).collect()
}

fn applied<T>(value: T, from: Source, others: Vec<(Source, T)>) -> Applied<T> {
    Applied {
        value,
        from,
        others,
    }
}

#[test]
fn the_first_source_that_has_an_ordinary_setting_decides() {
    use Messages::{Json, Text};
    let w = World::new("messages");
    w.settings(r#","messages":"json""#);
    let asked = |messages| Asked {
        messages,
        ..Asked::default()
    };
    let found = |asked: &Asked| report(&w.store(), asked).unwrap().messages;
    // Every source but the last has another value than the next one.
    let default = (Source::Default, Text);
    assert_eq!(
        found(&asked(Some(Text))),
        applied(
            Text,
            Source::Caller,
            vec![(Source::Settings, Json), default.clone()]
        )
    );
    assert_eq!(
        found(&asked(None)),
        applied(Json, Source::Settings, vec![default])
    );
    w.settings("");
    assert_eq!(found(&asked(None)), applied(Text, Source::Default, vec![]));
    fs::remove_file(w.0.join(STORE).join("settings.json")).unwrap();
    assert_eq!(found(&asked(None)), applied(Text, Source::Default, vec![]));
}

#[test]
fn the_smallest_of_each_limit_applies_and_the_others_are_reported() {
    let w = World::new("limits");
    let repository = |input: &str| Source::Repository(input.to_owned());
    let both = ["source", "notes"];
    // The owner's settings, two repository files, the caller, and what applies.
    for (settings, source, notes, caller, value, from) in [
        (1001, 1002, 1003, 1004, 1000, Source::Profile),
        (900, 901, 902, 903, 900, Source::Settings),
        (900, 800, 801, 802, 800, repository("source")),
        (900, 800, 700, 701, 700, repository("notes")),
        (900, 800, 700, 600, 600, Source::Caller),
        // The same value from two: the first in the design's order.
        (1000, 1000, 1000, 1000, 1000, Source::Profile),
        (900, 900, 900, 900, 900, Source::Settings),
        (950, 900, 900, 900, 900, repository("source")),
    ] {
        w.settings(&limits(settings));
        w.repository("source", &limits(source));
        w.repository("notes", &limits(notes));
        let asked = Asked {
            inputs: &both,
            limits: all(caller),
            ..Asked::default()
        };
        let (order, report) = w.ask(&asked);
        assert_eq!(values(&order.unwrap()), [value; 7], "{from:?}");
        let mut said = vec![
            (Source::Profile, 1000),
            (Source::Settings, settings),
            (repository("source"), source),
            (repository("notes"), notes),
            (Source::Caller, u64::from(caller)),
        ];
        said.retain(|(source, _)| *source != from);
        for ((name, limit), expected) in report.limits.into_iter().zip(NAMES) {
            assert_eq!(name, expected);
            assert_eq!((limit.value, &limit.from), (value, &from), "{name}");
            for one in &said {
                assert!(limit.others.contains(one), "{name}: {one:?}");
            }
            assert_eq!(limit.others.len(), said.len());
        }
    }
}

/// Each limit goes from each source to the order under its own name.
#[test]
fn one_limit_changes_only_itself() {
    let w = World::new("one");
    let asked = inputs_only(&["source"]);
    for (n, name) in NAMES.into_iter().enumerate() {
        let mut expected = [1000; 7];
        expected[n] = 7;
        let one = format!(r#","limits":{{"{name}":7}}"#);
        w.settings(&one);
        assert_eq!(values(&w.ask(&asked).0.unwrap()), expected, "{name}");
        w.settings("");
        w.repository("source", &one);
        assert_eq!(values(&w.ask(&asked).0.unwrap()), expected, "{name}");
        fs::remove_file(w.file("source")).unwrap();
    }
    // Without any other source, the profile's.
    let (order, report) = w.ask(&asked);
    assert_eq!(values(&order.unwrap()), [1000; 7]);
    let profile = applied(1000, Source::Profile, vec![]);
    assert!(report.limits.iter().all(|(_, limit)| *limit == profile));
}

#[test]
fn the_report_names_the_stores_and_the_policy() {
    let w = World::new("report");
    let digest = |w: &World| -> [u8; 32] {
        Sha256::digest(fs::read(w.0.join(STORE).join("policy.json")).unwrap()).into()
    };
    let of = |name: &str| PathBuf::from("/").join(STORE).join(name);
    let mut stores = vec![
        (of("policy.json"), Some("zcage.policy/v1alpha1")),
        (of("resources.json"), Some("zcage.resources/v1alpha1")),
        (of("profiles.json"), Some("zcage.profiles/v1alpha1")),
        (of("settings.json"), None),
    ];
    let without = report(&w.store(), &Asked::default()).unwrap();
    assert_eq!(without.stores, stores);
    assert_eq!(without.policy_revision, Some(digest(&w)));
    assert_eq!(without.profile, "explorer");
    assert!(!without.with_repositories);
    w.settings("");
    stores[3].1 = Some("zcage.settings/v1alpha1");
    let (order, with) = w.ask(&inputs_only(&["source"]));
    assert!(with.with_repositories);
    assert_eq!(with.stores, stores);
    assert_eq!(
        with.policy_revision,
        Some(order.unwrap().policy_revision().get())
    );

    w.put("policy.json", "{}");
    let refused = report(&w.store(), &Asked::default()).unwrap_err();
    assert!(matches!(refused, Why::Store(StoreError::Policy(_))));
    let (order, without) = w.ask(&inputs_only(&["source"]));
    assert!(order.is_err() && without.policy_revision.is_none());
    // Nobody found its version valid. The others were read.
    stores[0].1 = None;
    assert_eq!(without.stores, stores);
    assert!(!without.with_repositories);
}

#[test]
fn a_profile_that_the_owner_did_not_choose_is_refused() {
    let w = World::new("profile");
    let asked = |profile| Asked {
        inputs: &["source"],
        profile: Some(profile),
        ..Asked::default()
    };
    assert!(w.ask(&asked("explorer")).0.is_ok());
    // A wider one, one that allows nothing more, and one that is not there.
    for other in ["wide", "twin", "none", ""] {
        let refusal = w.ask(&asked(other)).0.unwrap_err();
        assert_eq!(refusal.why(), &Why::Profile, "{other}");
        assert!(refusal.decisions().is_empty());
        let without = report(&w.store(), &asked(other)).unwrap_err();
        assert_eq!(without, Why::Profile);
        w.repository("source", &format!(r#","profile":"{other}""#));
        let what = match other {
            "" => "is not a valid name",
            _ => "is not the profile that the owner chose",
        };
        let fault = Fault::Wrong {
            at: "/profile".into(),
            what,
        };
        assert_eq!(w.why(&["source"]), bad(fault));
        fs::remove_file(w.file("source")).unwrap();
    }
    w.repository("source", r#","profile":"explorer""#);
    assert!(w.ask(&asked("explorer")).0.is_ok());
}

/// The fault of the repository file in `source`.
fn bad(why: Fault) -> Why {
    Why::Repository {
        input: "source".into(),
        why,
    }
}

#[test]
fn a_caller_cannot_ask_for_a_limit_of_0() {
    let w = World::new("zero");
    for (n, name) in NAMES.into_iter().enumerate() {
        let mut limits = SomeLimits::default();
        match n {
            0 => limits.cpu_thousandths = Some(0),
            1 => limits.memory_bytes = Some(0),
            2 => limits.processes = Some(0),
            3 => limits.scratch_bytes = Some(0),
            4 => limits.wall_ms = Some(0),
            5 => limits.input_bytes = Some(0),
            _ => limits.input_entries = Some(0),
        }
        let asked = Asked {
            inputs: &["source"],
            limits,
            ..Asked::default()
        };
        let refusal = w.ask(&asked).0.unwrap_err();
        assert_eq!(refusal.why(), &Why::Zero(name));
        assert!(refusal.decisions().is_empty());
        assert_eq!(report(&w.store(), &asked).unwrap_err(), Why::Zero(name));
    }
}

#[test]
fn a_repository_file_can_leave_out_an_input_and_the_report_says_which() {
    let w = World::new("leave-out");
    let both = ["source", "notes"];
    let left_out = |input: &str, by: &str| LeftOut {
        input: input.into(),
        by: by.into(),
    };
    // One input's file leaves out another, and names something that is no input.
    w.repository(
        "source",
        &format!(r#","leave_out":["{MARKER}","notes","secret"]"#),
    );
    let (order, report) = w.ask(&inputs_only(&both));
    let order = order.unwrap();
    assert_eq!(names(&order), ["source"]);
    assert_eq!(report.left_out, [left_out("notes", "source")]);
    let no_input = [("source".to_owned(), 0), ("source".to_owned(), 2)];
    assert_eq!(report.no_input, no_input);
    // Its decision stays a grant.
    let kept: Vec<_> = order.left_out().map(|d| (&*d.input, d.in_full())).collect();
    assert_eq!(kept, [("notes", true)]);
    assert_eq!(order.decisions().len(), 2);

    // The file of an input that is left out still counts.
    w.repository("notes", r#","limits":{"wall_ms":5}"#);
    let (order, _) = w.ask(&inputs_only(&both));
    assert_eq!(order.unwrap().limits().wall_ms, 5);

    // By its own file.
    w.repository("source", "");
    w.repository("notes", r#","leave_out":["notes"]"#);
    let (order, report) = w.ask(&inputs_only(&both));
    assert_eq!(names(&order.unwrap()), ["source"]);
    assert_eq!(report.left_out, [left_out("notes", "notes")]);

    // A required one, whichever file it is.
    for by in ["source", "notes"] {
        w.repository("source", "");
        w.repository("notes", "");
        w.repository(by, r#","leave_out":["source"]"#);
        assert_eq!(w.why(&both), Why::LeftOut(left_out("source", by)));
    }

    // None is required, and none is left.
    w.put("profiles.json", &profiles("[]"));
    w.repository("source", r#","leave_out":["notes"]"#);
    w.repository("notes", r#","leave_out":["source"]"#);
    assert_eq!(w.why(&both), Why::LeftOut(left_out("source", "notes")));
    w.repository("notes", "");
    assert_eq!(names(&w.ask(&inputs_only(&both)).0.unwrap()), ["source"]);
}

/// Nobody knows what such a file wanted to narrow.
#[test]
fn a_repository_file_with_a_fault_refuses_the_launch() {
    let w = World::new("fault");
    let wrong = |at: &str, what| {
        bad(Fault::Wrong {
            at: at.into(),
            what,
        })
    };
    let extra = "has a member that this format does not have";
    let many = |n: usize| {
        let names: Vec<_> = (0..n).map(|n| format!(r#""n{n}""#)).collect();
        format!(r#","leave_out":[{}]"#, names.join(","))
    };
    let cases = [
        (format!(r#","{MARKER}":1"#), wrong("", extra)),
        (r#","messages":"json""#.into(), wrong("", extra)),
        (r#","rights":["write"]"#.into(), wrong("", extra)),
        (
            format!(r#","limits":{{"{MARKER}":1}}"#),
            wrong("/limits", extra),
        ),
        (
            r#","limits":{"wall_ms":0}"#.into(),
            wrong("/limits/wall_ms", "is 0"),
        ),
        (
            format!(r#","limits":{{"wall_ms":"{MARKER}"}}"#),
            wrong("/limits/wall_ms", "is not a whole number from 0 up"),
        ),
        (
            r#","limits":{"wall_ms":4294967296}"#.into(),
            wrong("/limits/wall_ms", "is too large"),
        ),
        (
            format!(r#","leave_out":"{MARKER}""#),
            wrong("/leave_out", "is not a list"),
        ),
        (
            r#","leave_out":["a","a"]"#.into(),
            wrong("/leave_out/1", "is there twice"),
        ),
        (
            format!(r#","leave_out":["a","{MARKER} b"]"#),
            wrong("/leave_out/1", "is not a valid name"),
        ),
        (many(65), wrong("/leave_out", "has too many entries")),
        (
            format!(r#","profile":"{MARKER}""#),
            wrong("/profile", "is not the profile that the owner chose"),
        ),
    ];
    for (members, why) in cases {
        w.repository("source", &members);
        assert_eq!(w.why(&["source"]), why, "{members}");
    }
    w.repository("source", &many(64));
    assert!(w.ask(&inputs_only(&["source"])).0.is_ok());

    let file = w.file("source");
    for text in [
        r#"{"format":"zcage.repository/v1"}"#,
        r#"{"format":"zcage.settings/v1alpha1"}"#,
        "{}",
    ] {
        fs::write(&file, text).unwrap();
        assert_eq!(w.why(&["source"]), bad(Fault::UnknownFormat), "{text}");
    }
    fs::write(&file, format!("{{\n{MARKER}")).unwrap();
    let Why::Repository { why, .. } = w.why(&["source"]) else {
        panic!("another reason")
    };
    assert!(matches!(why, Fault::NotJson { line: 2, .. }), "{why:?}");
}

#[test]
fn a_repository_file_is_a_small_regular_file_inside_the_input() {
    let w = World::new("kind");
    let file = w.file("source");
    let valid = r#"{"format":"zcage.repository/v1alpha1"}"#;
    fs::write(
        &file,
        format!("{valid}{}", " ".repeat(16 * 1024 - valid.len())),
    )
    .unwrap();
    assert!(w.ask(&inputs_only(&["source"])).0.is_ok());
    // Its owner and mode do not matter, because it can only narrow.
    fs::set_permissions(&file, Permissions::from_mode(0o666)).unwrap();
    assert!(w.ask(&inputs_only(&["source"])).0.is_ok());
    fs::write(
        &file,
        format!("{valid}{}", " ".repeat(16 * 1024 + 1 - valid.len())),
    )
    .unwrap();
    assert_eq!(w.why(&["source"]), bad(Fault::TooLarge));
    fs::remove_file(&file).unwrap();

    let target = w.0.join("work/target");
    fs::write(&target, format!("{valid}{MARKER}")).unwrap();
    symlink(&target, &file).unwrap();
    assert_eq!(w.why(&["source"]), bad(Fault::Link));
    fs::remove_file(&file).unwrap();
    // Also one that stays inside.
    fs::write(w.0.join("work/source/other"), valid).unwrap();
    symlink("other", &file).unwrap();
    assert_eq!(w.why(&["source"]), bad(Fault::Link));
    fs::remove_file(&file).unwrap();

    // Nobody writes into the pipe, and nothing waits for that.
    mknodat(CWD, &file, FileType::Fifo, Mode::RUSR, 0).unwrap();
    assert_eq!(w.why(&["source"]), bad(Fault::NotAFile));
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    assert_eq!(w.why(&["source"]), bad(Fault::NotAFile));
    fs::remove_dir(&file).unwrap();

    fs::write(&file, valid).unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o000)).unwrap();
    let kind = std::io::ErrorKind::PermissionDenied;
    assert_eq!(w.why(&["source"]), bad(Fault::Unreadable(kind)));
}

/// Its file would refuse the launch if anybody opened it.
#[test]
fn a_file_outside_the_grant_is_never_opened() {
    let w = World::new("outside");
    let broken = format!(r#","{MARKER}":"{MARKER}""#);
    w.repository("secret", &broken);
    // Above the input, beside it, and in a folder below it.
    for place in ["work", "work/notes", "work/source/deep"] {
        fs::create_dir_all(w.0.join(place)).unwrap();
        fs::write(w.0.join(place).join(".zcage.json"), &broken).unwrap();
    }
    // `secret` is denied and optional.
    let (order, report) = w.ask(&inputs_only(&["source", "secret"]));
    assert_eq!(names(&order.unwrap()), ["source"]);
    assert!(report.left_out.is_empty() && report.no_input.is_empty());
    // If a required one is denied, no file of the others is opened either.
    w.repository("source", &broken);
    w.put("profiles.json", &profiles(r#"["secret"]"#));
    assert_eq!(w.why(&["source", "secret"]), Why::Denied("secret".into()));
}

/// A grant to write is no permission to read, so the file has no effect.
#[test]
fn the_file_of_an_input_without_the_right_to_read_is_never_opened() {
    let w = World::new("write-only");
    w.repository("source", &format!(r#","{MARKER}":"{MARKER}""#));
    assert!(matches!(w.why(&["source"]), Why::Repository { .. }));
    for (name, rights) in [("policy.json", "allow"), ("profiles.json", "rights")] {
        let text = fs::read_to_string(w.0.join(STORE).join(name)).unwrap();
        let read = format!(r#""{rights}":["read"]"#);
        assert!(text.contains(&read));
        w.put(
            name,
            &text.replace(&read, &format!(r#""{rights}":["write"]"#)),
        );
    }
    let (order, report) = w.ask(&inputs_only(&["source"]));
    let order = order.unwrap();
    assert_eq!(names(&order), ["source"]);
    assert!(order.decisions()[0].in_full());
    assert_eq!(values(&order), [1000; 7]);
    assert!(!report.with_repositories);
}

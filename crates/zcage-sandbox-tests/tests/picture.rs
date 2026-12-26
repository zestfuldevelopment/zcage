//! SEC-GOV-005, SEC-PLAT-003: the comparison of a machine before and after an installation
//! notices each thing that shouldn't be there, and each that is missing. Nothing is
//! installed here: the pictures are made up, or of a small folder.
#![cfg(all(target_os = "linux", feature = "test-only"))]
#![forbid(unsafe_code)]

use rustix::fs::{CWD, Mode, XattrFlags, mkfifoat, setxattr};
use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use zcage_artifacts::{Cpu, LIST};
use zcage_install::entries::{ACCOUNTS, ENTRIES, IDS};
use zcage_install::{Kept, Kind, What, all};
use zcage_sandbox_tests::picture::{
    BY_ITSELF, Change, LINES, Line, Names, Picture, Place, Stage, Step, Thing, UPDATED,
    between_runs, changes, first, judged, not_whole, odd, private, report, says_whole, taken_line,
    units_at_rest,
};

const ANY: &[Change] = &[
    Change::Added,
    Change::Removed,
    Change::Content,
    Change::Facts,
];
const AUDITOR: u32 = 981;
const TASKS: u32 = 980;
const MEMBERS: u32 = 979;

fn thing(kind: char, user: u32, group: u32, mode: u32) -> Thing {
    let (stamp, digest, link) = ("1".to_owned(), None, None);
    Thing {
        kind,
        user,
        group,
        mode,
        stamp,
        digest,
        link,
        caps: None,
    }
}

fn line(name: &str, number: Option<u32>) -> Line {
    let (name, digest) = (name.to_owned(), format!("{name} {number:?}"));
    Line {
        name,
        number,
        digest,
    }
}

fn before() -> Picture {
    let mut before = Picture::default();
    for (path, kind, mode) in [
        ("/etc", 'd', 0o755),
        ("/etc/passwd", '-', 0o644),
        ("/etc/passwd-", '-', 0o644),
        ("/etc/shadow", '-', 0o640),
        ("/etc/hosts", '-', 0o644),
        ("/opt", 'd', 0o755),
        ("/var/log/auth.log", '-', 0o640),
        ("/var/log/lastlog", '-', 0o664),
        ("/var/log/journal/1/system.journal", '-', 0o640),
    ] {
        let mut thing = thing(kind, 0, 0, mode);
        thing.digest = path.starts_with("/etc/").then(|| "old".to_owned());
        before.things.insert(path.to_owned(), thing);
    }
    for file in ["passwd", "group", "shadow", "gshadow", "subuid", "subgid"] {
        let lines = vec![
            line("root", Some(0)),
            line("me", Some(1000)),
            line("", None),
        ];
        before.accounts.insert(format!("/etc/{file}"), lines);
    }
    before.mounts.insert("/".to_owned());
    before.taken = 1;
    before
}

fn number(name: &str) -> u32 {
    match name {
        "root" => 0,
        "zcage-audit" => AUDITOR,
        "zcage-tasks" => TASKS,
        _ => MEMBERS,
    }
}

/// What a right installation makes of it.
fn after(stage: Stage) -> Picture {
    let mut after = before();
    after.taken = 2;
    let stays = |kept| stage == Stage::Installed || stage == Stage::Kept && kept == Kept::Yes;
    for &(path, kind, owner, mode, _) in ENTRIES.iter().filter(|line| stays(line.4)) {
        let (user, group) = owner.split_once(':').unwrap();
        let letter = match kind {
            Kind::Folder | Kind::Data => 'd',
            Kind::Link(_) => 'l',
            Kind::Socket => 's',
            _ => '-',
        };
        let mut thing = thing(letter, number(user), number(group), mode);
        if let Kind::Link(to) = kind {
            thing.link = Some(to.to_owned());
        }
        after.things.insert(path.to_owned(), thing);
    }
    if stage == Stage::Installed {
        for (path, what) in all(ENTRIES, &LIST, Cpu::HERE).unwrap() {
            let thing = match what {
                What::Ours(_) => continue,
                What::FolderOfOthers => thing('d', 0, 0, 0o755),
                What::FileOfOthers(digest, _) => Thing {
                    digest: Some(digest.to_owned()),
                    ..thing('-', 0, 0, 0o755)
                },
            };
            after.things.insert(path, thing);
        }
        let wants = "/etc/systemd/system/multi-user.target.wants";
        after
            .things
            .insert(wants.to_owned(), thing('d', 0, 0, 0o755));
        after.things.insert(
            "/run/systemd/propagate/zcage-audit.service".to_owned(),
            thing('d', 0, 0, 0o755),
        );
        let groups = [
            "/zcage.slice/zcage-audit.service",
            "/system.slice/zcage-audit-helper.socket",
            "/system.slice/zcage-audit-launcher.socket",
        ];
        after.groups.extend(groups.map(str::to_owned));
    }
    let names: &[(&str, bool)] = match stage {
        Stage::Installed => &[
            ("zcage-audit", true),
            ("zcage-tasks", true),
            ("zcage", false),
        ],
        Stage::Kept => &[("zcage-audit", true), ("zcage", false)],
        Stage::Gone | Stage::Same => &[],
    };
    for (name, user) in names {
        for file in ["passwd", "shadow", "group", "gshadow"] {
            if *user || file.contains('g') {
                add(&mut after, file, line(name, Some(number(name))));
            }
        }
    }
    if stage == Stage::Installed {
        add(&mut after, "subuid", line(ACCOUNTS[1], Some(IDS)));
        add(&mut after, "subgid", line(ACCOUNTS[1], Some(IDS)));
    }
    // The tools and the log service.
    for path in ["/etc/passwd", "/etc/shadow"] {
        after.things.get_mut(path).unwrap().stamp = "2".to_owned();
        if stage != Stage::Gone {
            after.things.get_mut(path).unwrap().digest = Some("new".to_owned());
        }
    }
    for path in [
        "/etc/passwd-",
        "/var/log/auth.log",
        "/var/log/journal/1/system.journal",
    ] {
        let thing = after.things.get_mut(path).unwrap();
        (thing.stamp, thing.digest) = ("2".to_owned(), None);
    }
    after
        .things
        .insert("/etc/shadow-".to_owned(), thing('-', 0, 42, 0o640));
    after
        .things
        .insert("/etc/.pwd.lock".to_owned(), thing('-', 0, 0, 0o600));
    after
}

/// Before the empty rest at the end.
fn add(picture: &mut Picture, file: &str, line: Line) {
    let lines = picture.accounts.get_mut(&format!("/etc/{file}")).unwrap();
    lines.insert(lines.len() - 1, line);
}

fn found(after: &Picture, stage: Stage) -> Vec<String> {
    let by_itself: [Place; 1] = [("/var/cache/man", ANY)];
    odd(&before(), after, stage, &by_itself, (&LIST, Cpu::HERE)).unwrap()
}

const STAGES: [Stage; 3] = [Stage::Installed, Stage::Kept, Stage::Gone];

#[test]
fn the_right_changes_are_no_finding() {
    for stage in STAGES {
        assert_eq!(
            found(&after(stage), stage),
            Vec::<String>::new(),
            "{stage:?}"
        );
        // And each is wrong at another stage.
        for other in STAGES.into_iter().filter(|other| *other != stage) {
            assert!(
                !found(&after(stage), other).is_empty(),
                "{stage:?} {other:?}"
            );
        }
    }
}

/// Each path of the list, one at a time.
#[test]
fn each_missing_or_changed_thing_is_named() {
    let right = after(Stage::Installed);
    let list = all(ENTRIES, &LIST, Cpu::HERE).unwrap();
    assert!(list.len() > ENTRIES.len());
    for (path, what) in &list {
        let one = |change: &dyn Fn(&mut Thing)| {
            let mut after = right.clone();
            change(after.things.get_mut(path).unwrap());
            let found = found(&after, Stage::Installed);
            assert!(
                found.len() == 1 && found[0].starts_with(&format!("{path}: ")),
                "{found:?}"
            );
        };
        let mut without = right.clone();
        without.things.remove(path);
        assert_eq!(
            found(&without, Stage::Installed),
            [format!("{path}: missing")]
        );
        one(&|thing| thing.user = 1000);
        one(&|thing| thing.group = 1000);
        one(&|thing| thing.kind = 'p');
        one(&|thing| thing.caps = Some("01".to_owned()));
        match what {
            What::Ours(Kind::Link(_)) => one(&|thing| thing.link = Some("/elsewhere".to_owned())),
            _ => one(&|thing| thing.mode |= 0o4002),
        }
        if let What::FileOfOthers(..) = what {
            one(&|thing| thing.digest = Some("0".repeat(64)));
            one(&|thing| thing.digest = None);
        }
    }
}

#[test]
fn whatever_else_changed_is_named() {
    let new = |path: &str, thing: Thing| {
        let path = path.to_owned();
        move |picture: &mut Picture| drop(picture.things.insert(path.clone(), thing.clone()))
    };
    let touched = |path: &str, change: fn(&mut Thing)| {
        let path = path.to_owned();
        move |picture: &mut Picture| change(picture.things.get_mut(&path).unwrap())
    };
    let plain = || thing('-', 0, 0, 0o644);
    type Case = (&'static str, Box<dyn Fn(&mut Picture)>);
    let cases: Vec<Case> = vec![
        ("/opt/other: Added", Box::new(new("/opt/other", plain()))),
        (
            "/opt/zcage/more: Added",
            Box::new(new("/opt/zcage/more", plain())),
        ),
        ("/usr/bin/x: Added", Box::new(new("/usr/bin/x", plain()))),
        ("/opt: Facts", Box::new(touched("/opt", |t| t.mode = 0o777))),
        ("/opt: Facts", Box::new(touched("/opt", |t| t.user = 7))),
        (
            "/etc/hosts: Content",
            Box::new(touched("/etc/hosts", |t| {
                (t.stamp, t.digest) = ("2".to_owned(), Some("new".to_owned()));
            })),
        ),
        (
            "/etc/passwd: Facts",
            Box::new(touched("/etc/passwd", |t| t.mode = 0o666)),
        ),
        (
            "/var/log/lastlog: Content",
            Box::new(touched("/var/log/lastlog", |t| t.stamp = "2".to_owned())),
        ),
        (
            "/var/log/auth.log: Facts",
            Box::new(touched("/var/log/auth.log", |t| t.mode = 0o666)),
        ),
        (
            "/etc/shadow-: Added",
            Box::new(touched("/etc/shadow-", |t| t.mode = 0o644)),
        ),
        (
            "/etc/shadow-: Added",
            Box::new(touched("/etc/shadow-", |t| t.user = 1000)),
        ),
        (
            "/etc/hosts: Removed",
            Box::new(|p| drop(p.things.remove("/etc/hosts"))),
        ),
        // A place that changes by itself never hides our name.
        (
            "/var/cache/man/zcage.1: Added",
            Box::new(new("/var/cache/man/zcage.1", plain())),
        ),
        (
            "/run/zcage-left: Added",
            Box::new(new("/run/zcage-left", plain())),
        ),
        (
            "/run/zcage/x: a mount that is new or gone",
            Box::new(|p| p.mounts.extend(["/run/zcage/x".to_owned()])),
        ),
        (
            "/: a mount that is new or gone",
            Box::new(|p| p.mounts.clear()),
        ),
        (
            "/user.slice/zcage: a control group",
            Box::new(|p| p.groups.extend(["/user.slice/zcage".to_owned()])),
        ),
        (
            "/etc/passwd: a line of \"else\" that isn't ours",
            Box::new(|p| add(p, "passwd", line("else", Some(5)))),
        ),
        (
            "/etc/group: a line of \"zcage-audit\" that isn't ours",
            Box::new(|p| add(p, "group", line("zcage-audit", Some(5)))),
        ),
        (
            "/etc/subuid: a line of \"else\" that isn't ours",
            Box::new(|p| add(p, "subuid", line("else", Some(IDS)))),
        ),
    ];
    for stage in [Stage::Installed, Stage::Gone] {
        for (name, change) in &cases {
            let mut after = after(stage);
            change(&mut after);
            let found = found(&after, stage);
            assert!(
                found.len() == 1 && found[0] == *name,
                "{stage:?} {name}: {found:?}"
            );
        }
    }
    let mut quiet = after(Stage::Gone);
    new("/var/cache/man/index", plain())(&mut quiet);
    assert_eq!(found(&quiet, Stage::Gone), Vec::<String>::new());
}

/// Some things are right at one stage, in one place or with one owner only.
#[test]
fn what_is_excused_is_excused_only_there() {
    let with = |stage, path: &str, thing: Thing| {
        let mut after = after(stage);
        after.things.insert(path.to_owned(), thing);
        found(&after, stage)
    };
    let none = Vec::<String>::new();
    let added = |path: &str| vec![format!("{path}: Added")];

    // Data that zcage made while it ran.
    let record = "/var/lib/zcage/store/audit/segment-1";
    let own = || thing('-', AUDITOR, AUDITOR, 0o600);
    for stage in [Stage::Installed, Stage::Kept] {
        assert_eq!(with(stage, record, own()), none);
        assert_eq!(with(stage, record, thing('-', 0, 0, 0o600)), added(record));
        assert_eq!(
            with(stage, record, thing('-', AUDITOR, AUDITOR, 0o640)),
            added(record)
        );
    }
    assert_eq!(with(Stage::Gone, record, own()), added(record));
    for path in ["/var/lib/zcage/audit2", "/var/lib/zcage/begun"] {
        assert_eq!(with(Stage::Installed, path, own()), added(path));
    }
    // Root's own data has the same owner as the programs.
    let program = "/opt/zcage/more";
    assert_eq!(
        with(Stage::Installed, program, thing('-', 0, 0, 0o600)),
        added(program)
    );
    // The mode of a link means nothing.
    let slot = "/run/zcage/ids/7";
    assert_eq!(with(Stage::Installed, slot, thing('l', 0, 0, 0o777)), none);

    // systemd's note about a unit that runs, and the folder for what starts with it.
    let note = "/run/systemd/units/invocation:zcage-audit.service";
    assert_eq!(with(Stage::Installed, note, thing('l', 0, 0, 0o777)), none);
    assert_eq!(
        with(Stage::Gone, note, thing('l', 0, 0, 0o777)),
        added(note)
    );
    let wants = "/etc/systemd/system/multi-user.target.wants";
    assert_eq!(
        with(Stage::Installed, wants, thing('d', 0, 0, 0o777)),
        added(wants)
    );
    assert_eq!(
        with(Stage::Gone, wants, thing('d', 0, 0, 0o755)),
        added(wants)
    );

    // What the tools and the log service leave.
    let copy = "/etc/gshadow-";
    assert_eq!(with(Stage::Gone, copy, thing('-', 0, 42, 0o640)), none);
    assert_eq!(
        with(Stage::Gone, copy, thing('-', 0, 42, 0o660)),
        added(copy)
    );
    let log = "/var/log/journal/1/system@2.journal";
    assert_eq!(with(Stage::Gone, log, thing('-', 0, 0, 0o640)), none);
    for path in [
        "/var/log/other.log",
        "/var/log/auth.log.1",
        "/var/log/journal2",
    ] {
        assert_eq!(
            with(Stage::Gone, path, thing('-', 0, 0, 0o640)),
            added(path)
        );
    }

    // A group that stayed after the uninstall.
    let mut gone = after(Stage::Gone);
    gone.groups.insert("/zcage.slice".to_owned());
    assert_eq!(found(&gone, Stage::Gone), ["/zcage.slice: a control group"]);
    let mut other = after(Stage::Installed);
    other.groups.insert("/zcage.slice2".to_owned());
    assert_eq!(
        found(&other, Stage::Installed),
        ["/zcage.slice2: a control group"]
    );
}

#[test]
fn accounts_are_compared_line_by_line() {
    let lines = |picture: &mut Picture, file: &str, change: &dyn Fn(&mut Vec<Line>)| {
        change(picture.accounts.get_mut(file).unwrap());
    };
    for file in ["passwd", "group", "shadow", "gshadow", "subuid", "subgid"] {
        let file = format!("/etc/{file}");
        let mut gone = after(Stage::Gone);
        lines(&mut gone, &file, &|all| drop(all.remove(1)));
        let found_gone = found(&gone, Stage::Gone);
        assert!(
            found_gone[0].contains("\"me\" is changed or gone"),
            "{found_gone:?}"
        );
        let mut other = after(Stage::Installed);
        lines(&mut other, &file, &|all| all[1].digest = "other".to_owned());
        assert!(!found(&other, Stage::Installed).is_empty(), "{file}");
        let mut missing = after(Stage::Installed);
        lines(&mut missing, &file, &|all| {
            all.retain(|line| line.name != "zcage-tasks")
        });
        let found = found(&missing, Stage::Installed);
        assert!(
            found
                .iter()
                .any(|f| *f == format!("{file}: no line of zcage-tasks")),
            "{found:?}"
        );
    }
    let mut few = after(Stage::Installed);
    lines(&mut few, "/etc/subuid", &|all| {
        all[2].number = Some(IDS - 1)
    });
    assert_eq!(found(&few, Stage::Installed).len(), 2);
}

/// Otherwise something of an earlier installation would count as there before.
#[test]
fn a_machine_that_had_zcage_is_refused() {
    let list = (&LIST, Cpu::HERE);
    let mut old = before();
    old.things
        .insert("/etc/zcage".to_owned(), thing('d', 0, 0, 0o755));
    assert!(odd(&old, &after(Stage::Installed), Stage::Installed, &[], list).is_err());
    let mut old = before();
    old.groups.insert("/zcage.slice".to_owned());
    assert!(odd(&old, &after(Stage::Gone), Stage::Gone, &[], list).is_err());
}

fn folder(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("picture-{name}"));
    let _ = fs::remove_dir_all(&root);
    for below in [
        "etc",
        "usr/a",
        "proc/self",
        "proc/sys/kernel",
        "sys/fs/cgroup/zcage.slice/x",
        "dev",
        "mine",
    ] {
        fs::create_dir_all(root.join(below)).unwrap();
    }
    let secret = "root:$secret$:1\nme:x:2\n";
    for (file, text) in [
        ("etc/passwd", "root:x:0:0\nme:x:1000:1000\n"),
        ("etc/shadow", secret),
        ("etc/hosts", "a host"),
        ("usr/a/b", "b"),
        ("dev/null", ""),
        ("mine/own", "own"),
        ("proc/uptime", "100.00 1.00\n"),
        ("proc/sys/kernel/hostname", "made-up-host\n"),
        (
            "proc/self/mountinfo",
            "1 2 0:1 / / rw - a b\n3 1 0:2 / /run/x\\040y rw - a b\n",
        ),
    ] {
        fs::write(root.join(file), text).unwrap();
    }
    fs::write(root.join("usr/a/odd\tname\n"), "").unwrap();
    symlink("../b", root.join("usr/link")).unwrap();
    root
}

#[test]
fn a_picture_has_everything_but_content() {
    let root = folder("take");
    let without = ["/mine".to_owned()];
    let picture = Picture::take(&root, &without).unwrap();
    let names: Vec<&str> = picture.things.keys().map(String::as_str).collect();
    let expected = [
        "/etc",
        "/etc/hosts",
        "/etc/passwd",
        "/etc/shadow",
        "/usr",
        "/usr/a",
        "/usr/a/b",
        "/usr/a/odd\\tname\\n",
        "/usr/link",
    ];
    assert_eq!(names, expected);
    let own = fs::metadata(root.join("usr/a/b")).unwrap();
    let b = &picture.things["/usr/a/b"];
    assert_eq!(
        (b.kind, b.user, b.group, b.mode),
        ('-', own.uid(), own.gid(), own.mode() & 0o7777)
    );
    assert!(b.digest.is_none() && picture.things["/etc/hosts"].digest.is_some());
    assert_eq!(picture.things["/usr/link"].link.as_deref(), Some("../b"));
    assert_eq!(
        picture.mounts.iter().collect::<Vec<_>>(),
        ["/", "/run/x\\040y"]
    );
    assert_eq!(
        picture.groups.iter().collect::<Vec<_>>(),
        ["/zcage.slice", "/zcage.slice/x"]
    );
    let numbers = |file: &str| {
        picture.accounts[file]
            .iter()
            .map(|l| l.number)
            .collect::<Vec<_>>()
    };
    assert_eq!(numbers("/etc/passwd"), [Some(0), Some(1000), None]);
    assert_eq!(numbers("/etc/shadow"), [None; 3]);

    let text = picture.text();
    assert_eq!(Picture::read(&text).unwrap(), picture);
    assert!(!text.contains("$secret$") && !text.contains("a host"));
    // One that was cut off anywhere is refused.
    for end in 0..text.len() {
        assert!(Picture::read(&text[..end]).is_err(), "{end}");
    }

    // The same content again is no change, where content is read.
    later(&root);
    fs::write(root.join("etc/hosts"), "a host").unwrap();
    fs::write(root.join("usr/a/b"), "c").unwrap();
    fs::remove_file(root.join("usr/link")).unwrap();
    fs::write(root.join("usr/new"), "").unwrap();
    let changes = changes(&picture, &Picture::take(&root, &without).unwrap());
    let changes: Vec<_> = changes
        .iter()
        .map(|(path, change)| (path.as_str(), change))
        .collect();
    let expected = [
        ("/usr/a/b", &Change::Content),
        ("/usr/link", &Change::Removed),
        ("/usr/new", &Change::Added),
    ];
    assert_eq!(changes, expected);
}

/// It names every file of a machine.
#[test]
fn a_picture_is_only_written_where_nobody_else_can_read() {
    let root = folder("private");
    let mode = |mode| fs::set_permissions(root.join("mine"), Permissions::from_mode(mode)).unwrap();
    let file = root.join("mine/picture");
    for open in [0o755, 0o710, 0o701, 0o740] {
        mode(open);
        let why = private(&file).unwrap_err().to_string();
        assert!(why.contains("others can enter") && !file.exists(), "{why}");
    }
    mode(0o700);
    private(&file).unwrap();
    // A missing folder is made, for its owner alone.
    let made = root.join("made/picture");
    private(&made).unwrap();
    let folder = fs::metadata(root.join("made")).unwrap();
    assert_eq!(folder.mode() & 0o7777, 0o700);
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o7777, 0o600);
    // Nothing is written over.
    assert!(private(&file).is_err());
    symlink("mine", root.join("link")).unwrap();
    assert!(private(&root.join("link/other")).is_err());
    assert!(private(Path::new("picture")).is_err());
    if fs::metadata("/proc/self").unwrap().uid() != 0 {
        assert!(private(Path::new("/root/picture")).is_err());
    }
}

/// Otherwise what is in there could change unseen.
#[test]
fn what_cannot_be_read_is_an_error() {
    let root = folder("closed");
    if fs::metadata("/proc/self").unwrap().uid() == 0 {
        return;
    }
    for path in ["etc/hosts", "usr/a"] {
        let path = root.join(path);
        let mode = fs::metadata(&path).unwrap().permissions();
        fs::set_permissions(&path, Permissions::from_mode(0o000)).unwrap();
        let why = Picture::take(&root, &[]).unwrap_err().to_string();
        let name = format!("/{}: ", path.strip_prefix(&root).unwrap().display());
        assert!(why.starts_with(&name), "{why}");
        fs::set_permissions(&path, mode).unwrap();
    }
    Picture::take(&root, &[]).unwrap();
}

/// A later time on the made-up machine.
fn later(root: &Path) {
    fs::write(root.join("proc/uptime"), "200.00 2.00\n").unwrap();
}

/// A picture with `change` made once, just before that look at that name.
fn during(root: &Path, at: (Step, &str), change: &dyn Fn()) -> Picture {
    let mut done = false;
    let mut before = |step: Step, name: &str| {
        if (step, name) == at && !done {
            done = true;
            change();
        }
    };
    let picture = Picture::take_with(root, &[], "user.zcage-test", &mut before).unwrap();
    assert!(done, "{at:?} was never looked at");
    picture
}

/// Each way in which something is another thing, or nothing, by the second look.
#[test]
fn what_moves_during_a_picture_is_said_and_nothing_else() {
    type Case = (
        &'static str,
        Step,
        &'static str,
        fn(&Path),
        &'static [&'static str],
        &'static [&'static str],
    );
    let cases: [Case; 13] = [
        (
            "listed",
            Step::Look,
            "/etc/hosts",
            |r| fs::remove_file(r.join("etc/hosts")).unwrap(),
            &["/etc/hosts"],
            &[],
        ),
        (
            "read",
            Step::Open,
            "/etc/hosts",
            |r| fs::remove_file(r.join("etc/hosts")).unwrap(),
            &["/etc/hosts"],
            &[],
        ),
        (
            "attribute",
            Step::Open,
            "/usr/a/b",
            |r| fs::remove_file(r.join("usr/a/b")).unwrap(),
            &["/usr/a/b"],
            &[],
        ),
        (
            "link",
            Step::Open,
            "/etc/hosts",
            |r| {
                fs::remove_file(r.join("etc/hosts")).unwrap();
                symlink("passwd", r.join("etc/hosts")).unwrap();
            },
            &[],
            &["/etc/hosts"],
        ),
        // Following it would find the very file that was looked at.
        (
            "link to itself",
            Step::Open,
            "/etc/hosts",
            |r| {
                fs::rename(r.join("etc/hosts"), r.join("etc/moved")).unwrap();
                symlink("moved", r.join("etc/hosts")).unwrap();
            },
            &[],
            &["/etc/hosts"],
        ),
        (
            "folder is a link to itself",
            Step::Open,
            "/usr/a",
            |r| {
                fs::rename(r.join("usr/a"), r.join("mine/a")).unwrap();
                symlink("../mine/a", r.join("usr/a")).unwrap();
            },
            &[],
            &["/usr/a"],
        ),
        (
            "pipe",
            Step::Open,
            "/etc/hosts",
            |r| {
                fs::remove_file(r.join("etc/hosts")).unwrap();
                let mode = Mode::from_raw_mode(0o600);
                mkfifoat(CWD, r.join("etc/hosts"), mode).unwrap();
            },
            &[],
            &["/etc/hosts"],
        ),
        (
            "another",
            Step::Open,
            "/etc/hosts",
            |r| {
                // Written first, so that it can't get the same number.
                fs::write(r.join("etc/new"), "other").unwrap();
                fs::rename(r.join("etc/new"), r.join("etc/hosts")).unwrap();
            },
            &[],
            &["/etc/hosts"],
        ),
        (
            "no link",
            Step::Open,
            "/usr/link",
            |r| {
                fs::remove_file(r.join("usr/link")).unwrap();
                fs::write(r.join("usr/link"), "").unwrap();
            },
            &[],
            &["/usr/link"],
        ),
        (
            "folder gone",
            Step::Open,
            "/usr/a",
            |r| fs::remove_dir_all(r.join("usr/a")).unwrap(),
            &["/usr/a"],
            &[],
        ),
        (
            "folder is a link",
            Step::Open,
            "/usr/a",
            |r| {
                fs::remove_dir_all(r.join("usr/a")).unwrap();
                symlink("../etc", r.join("usr/a")).unwrap();
            },
            &[],
            &["/usr/a"],
        ),
        (
            "another folder",
            Step::Open,
            "/usr/a",
            |r| {
                fs::rename(r.join("usr/a"), r.join("mine/a")).unwrap();
                fs::create_dir(r.join("usr/a")).unwrap();
            },
            &[],
            &["/usr/a"],
        ),
        (
            "folder goes while listed",
            Step::Look,
            "/usr/a/b",
            |r| {
                fs::remove_dir_all(r.join("usr/a")).unwrap();
            },
            &["/usr/a", "/usr/a/b"],
            &[],
        ),
    ];
    for (name, step, at, change, went, changed) in cases {
        let root = folder("during");
        let calm = Picture::take_with(&root, &[], "user.zcage-test", &mut |_, _| {}).unwrap();
        later(&root);
        let other = during(&root, (step, at), &|| change(&root));
        let of = |set: &std::collections::BTreeSet<String>| {
            let all: Vec<&str> = set.iter().map(String::as_str).collect();
            // Which of the others in a removed folder were still to be looked at is chance.
            all.into_iter()
                .filter(|p| went.len() < 2 || went.contains(p))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(of(&other.went), went, "{name}");
        assert_eq!(of(&other.changed), changed, "{name}");
        // What wasn't seen has no facts and no digest of something else.
        for path in changed.iter().chain(went).filter(|p| **p != "/usr/a") {
            assert!(!other.things.contains_key(*path), "{name}");
        }
        assert!(!other.things.contains_key("/usr/a/passwd"), "{name}");
        assert_eq!(Picture::read(&other.text()).unwrap(), other, "{name}");

        // Neither in the one nor the other order is it added, removed or changed.
        let found = changes(&calm, &other);
        for path in went.iter().chain(changed) {
            assert!(
                !found
                    .keys()
                    .any(|p| p == path || p.starts_with(&format!("{path}/"))),
                "{name}: {found:?}"
            );
        }
        let text = report(&calm, &other).unwrap();
        for (path, how) in went
            .iter()
            .map(|p| (p, "Went"))
            .chain(changed.iter().map(|p| (p, "Changed")))
        {
            assert!(
                text.contains(&format!("{path}: {how} during a picture")),
                "{name}: {text}"
            );
        }
        let mut second = calm.clone();
        second.taken = other.taken + 1;
        let found = changes(&other, &second);
        for path in went.iter().chain(changed) {
            assert!(!found.contains_key(*path), "{name}: {found:?}");
        }
    }
}

/// SEC-GOV-005: a place that changes by itself excuses little.
#[test]
fn a_place_that_changes_by_itself_excuses_no_more_than_it_has_to() {
    let excused = |change: &dyn Fn(&mut Picture, &mut Picture)| {
        let (mut old, mut new) = (before(), after(Stage::Gone));
        change(&mut old, &mut new);
        let places: [Place; 2] = [("/var/log/a", ANY), ("/var/cache/man", ANY)];
        let found = odd(&old, &new, Stage::Gone, &places, (&LIST, Cpu::HERE)).unwrap();
        found.is_empty()
    };
    let file = |mode| thing('-', 0, 0, mode);
    let put = |picture: &mut Picture, path: &str, thing: Thing| {
        picture.things.insert(path.to_owned(), thing);
    };
    for path in ["/var/log/a", "/var/log/a/x", "/var/cache/man/x"] {
        assert!(excused(&|_, new| put(new, path, file(0o644))), "{path}");
    }
    for path in [
        "/var/log/ab",
        "/var/log",
        "/var/cache/manual",
        "/x/var/log/a",
    ] {
        assert!(!excused(&|_, new| put(new, path, file(0o644))), "{path}");
    }
    let path = "/var/log/a/x";
    assert!(excused(&|old, _| put(old, path, file(0o644))), "removed");
    // Other content in a file that gives away rights, or did before.
    let other = |mut thing: Thing| {
        thing.stamp = "2".to_owned();
        thing
    };
    let with_caps = || Thing {
        caps: Some("01".to_owned()),
        ..file(0o755)
    };
    for (name, gives) in [
        ("setuid", file(0o4755)),
        ("setgid", file(0o2755)),
        ("capabilities", with_caps()),
    ] {
        for (old_side, new_side) in [
            (gives.clone(), gives.clone()),
            (gives.clone(), file(0o755)),
            (file(0o755), gives.clone()),
        ] {
            assert!(
                !excused(&|old, new| {
                    put(old, path, old_side.clone());
                    put(new, path, other(new_side.clone()));
                }),
                "{name}: {old_side:?} {new_side:?}"
            );
        }
    }
    // Nor in one that others can write to.
    for (mode, expected) in [(0o755, true), (0o664, false), (0o646, false)] {
        let found = excused(&|old, new| {
            put(old, path, file(mode));
            put(new, path, other(file(mode)));
        });
        assert_eq!(found, expected, "content {mode:o}");
    }
    for mode in [0o4755, 0o2755, 0o646, 0o664, 0o1777] {
        assert!(!excused(&|_, new| put(new, path, file(mode))), "{mode:o}");
    }
    assert!(excused(&|_, new| put(new, path, file(0o1755))));
    // A link's mode means nothing.
    assert!(excused(&|_, new| put(new, path, thing('l', 0, 0, 0o777))));
    let caps = || Thing {
        caps: Some("01".to_owned()),
        ..file(0o755)
    };
    assert!(!excused(&|_, new| put(new, path, caps())), "capabilities");
    type Turn = fn(&mut Thing);
    let facts: [Turn; 6] = [
        |t| t.user = 7,
        |t| t.group = 7,
        |t| t.mode = 0o4755,
        |t| t.kind = 'd',
        |t| t.link = Some("/x".to_owned()),
        |t| t.caps = Some("01".to_owned()),
    ];
    for turn in facts {
        assert!(!excused(&|old, new| {
            put(old, path, file(0o644));
            let mut other = file(0o644);
            turn(&mut other);
            put(new, path, other);
        }));
    }
}

/// Capabilities need root to set. Another attribute shows the same without.
#[test]
fn a_picture_sees_the_attribute_with_capabilities() {
    let root = folder("caps");
    let file = root.join("usr/a/b");
    let take =
        |root: &Path| Picture::take_with(root, &[], "user.zcage-test", &mut |_, _| {}).unwrap();
    let plain = take(&root);
    assert_eq!(plain.things["/usr/a/b"].caps, None);
    later(&root);
    setxattr(&file, "user.zcage-test", &[1, 255], XattrFlags::empty()).unwrap();
    let with = take(&root);
    assert_eq!(with.things["/usr/a/b"].caps.as_deref(), Some("01ff"));
    assert_eq!(Picture::read(&with.text()).unwrap(), with);
    let differs = changes(&plain, &with);
    assert_eq!(differs.get("/usr/a/b"), Some(&Change::Facts), "{differs:?}");
    let text = report(&plain, &with).unwrap();
    assert!(text.contains("/usr/a/b: Facts, -"), "{text}");
    assert!(text.contains(", other capabilities\n"), "{text}");
    assert!(!text.contains("01ff"), "{text}");
    // The ordinary picture asks for the real one, which this file hasn't.
    assert_eq!(
        Picture::take(&root, &[]).unwrap().things["/usr/a/b"].caps,
        None
    );

    // Nor is it excused where a new thing is expected.
    for (stage, path, mode) in [
        (
            Stage::Installed,
            "/var/lib/zcage/store/audit/segment-1",
            0o600,
        ),
        (Stage::Gone, "/etc/gshadow-", 0o640),
        (Stage::Gone, "/var/log/journal/1/system@2.journal", 0o640),
    ] {
        let mut new = after(stage);
        let user = if mode == 0o600 { AUDITOR } else { 0 };
        let mut added = thing('-', user, user, mode);
        new.things.insert(path.to_owned(), added.clone());
        assert_eq!(found(&new, stage), Vec::<String>::new(), "{path}");
        added.caps = Some("01".to_owned());
        new.things.insert(path.to_owned(), added);
        assert_eq!(found(&new, stage), [format!("{path}: Added")]);
    }
}

/// Addresses, long numbers and the machine's name are never said.
#[test]
fn names_that_could_tell_the_machine_apart_are_hidden() {
    let names = Names::new(["Runner-VM7.internal.example"]);
    for (text, said) in [
        (
            "/var/log/journal/0123456789abcdef0123456789abcdef/system.journal",
            "/var/log/journal/*/system.journal",
        ),
        ("/etc/x-0123456789ABCDEF", "/etc/x-*"),
        ("/etc/x-0123456789ab", "/etc/x-*"),
        ("/etc/x-0123456789a", "/etc/x-0123456789a"),
        // A network card's address without separators.
        ("/run/net/000d3a1b2c3d.conf", "/run/net/*.conf"),
        (
            "/run/a/12345678-1234-abcd-ef01-123456789abc.ref",
            "/run/a/*.ref",
        ),
        (
            "/dev-disk-by\\\\x2duuid-12345678\\\\x2d1234\\\\x2d1234\\\\x2d1234\\\\x2d123456789abc.swap",
            "/dev-disk-by\\\\x2duuid-*.swap",
        ),
        ("/run/lease-10.1.0.4", "/run/lease-*"),
        ("/run/ip-10-1-0-4.pid", "/run/ip-*.pid"),
        ("/run/255.255.255.0/x", "/run/*/x"),
        ("/run/mac-00:0d:3a:1b:2c:3d", "/run/mac-*"),
        ("/run/nic-00-0D-3A-1B-2C-3D.x", "/run/nic-*.x"),
        // Also right after other letters and digits.
        ("/run/eth000:0d:3a:1b:2c:3d", "/run/eth0*"),
        ("/run/v110.1.0.4", "/run/v*"),
        ("/run/enx000d3a1b2c3d.network", "/run/enx*.network"),
        ("/run/fe80::20d:3aff:fe1b:2c3d%eth0", "/run/*%eth0"),
        ("/run/2001:db8:0:0:0:0:2:1", "/run/*"),
        (
            "/etc/RUNNER-vm7/runner-vm7.internal.example.conf",
            "/etc/*/*.conf",
        ),
        // These stay.
        (
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
        ),
        (
            "/usr/lib/modules/6.8.0-1014-azure",
            "/usr/lib/modules/6.8.0-1014-azure",
        ),
        ("/var/log/apt/term.log", "/var/log/apt/term.log"),
        ("/etc/passwd-", "/etc/passwd-"),
        ("/run/1.2.3", "/run/1.2.3"),
    ] {
        assert_eq!(names.say(text), said, "{text}");
    }
    // Below these, not even a masked name is said.
    for folder in [
        "/tmp",
        "/var/tmp",
        "/root",
        "/home",
        "/run/user",
        "/var/lib/waagent",
        "/var/lib/cloud",
        "/var/log/azure",
        "/var/lib/amazon",
        "/var/log/amazon",
        "/run/cloud-init",
        "/run/systemd/netif",
        "/run/sudo",
        "/var/lib/dhcp",
        "/var/spool/cron",
        "/opt/actions-runner",
        "/opt/runner",
        "/opt/runner-cache",
    ] {
        let below = format!("{folder}/secret/deeper");
        let said = match folder {
            "/run/cloud-init" => "a name held back that ends in something else",
            _ => "a name held back",
        };
        assert_eq!(names.say(&below), format!("{folder}/({said})"));
        assert_eq!(names.say(folder), folder);
        let beside = format!("{folder}2/x");
        assert_eq!(names.say(&beside), beside);
    }
}

/// One of each thing that could be printed, with a secret name in it.
fn busy() -> (Picture, Picture) {
    let (mut old, mut new) = (before(), before());
    (old.host, new.host) = ("secret-host".to_owned(), "secret-host".to_owned());
    new.taken = 2;
    let digest = || Some("d1ge5t".to_owned());
    for path in [
        "/etc/secret-host.conf",
        "/home/secret-name",
        "/tmp/secret-name/x",
    ] {
        let mut added = thing('-', 1001, 127, 0o644);
        added.digest = digest();
        new.things.insert(path.to_owned(), added);
    }
    let mut link = thing('l', 0, 0, 0o777);
    link.link = Some("/secret-target".to_owned());
    new.things.insert("/etc/link".to_owned(), link);
    old.things
        .insert("/tmp/secret-name/old".to_owned(), thing('-', 0, 0, 0o600));
    for mount in ["/run/user/1001/secret-name", "/mnt/secret-host"] {
        new.mounts.insert(mount.to_owned());
    }
    new.groups.insert("/secret-host/zcage".to_owned());
    add(&mut new, "passwd", line("secret-host", Some(7)));
    new.went.insert("/run/secret-host.sock".to_owned());
    new.changed.insert("/var/lib/cloud/secret-name".to_owned());
    (old, new)
}

#[test]
fn a_report_says_what_it_compared_and_only_what_it_may() {
    let (old, new) = busy();
    let text = report(&old, &new).unwrap();
    for secret in ["secret", "d1ge5t", "old)"] {
        assert!(!text.contains(secret), "{secret}: {text}");
    }
    let expected = "compared: 10 places before, 13 after
differences: 9
went or changed during a picture, and not compared: 2
differences by top folder: /etc 2, /home 1, /mnt 1, /run 1, /tmp 2
below /home, names held back: Added 1; owners 1001:127 1
below /run/user, names held back: Mount added 1
below /tmp, names held back: Added 1, Removed 1; owners 0:0 1, 1001:127 1
below /var/lib/cloud, names held back: Changed during a picture 1
6 lines:
/etc/passwd: a line of \"*\" added
/mnt/*: Mount added
/*/zcage: a control group added
/etc/link: Added, l777 0:0
/etc/*.conf: Added, -644 1001:127
/run/*.sock: Went during a picture
";
    assert_eq!(text, expected);

    // Nothing differing is not the same as nothing compared.
    let mut same = before();
    same.taken = 2;
    let text = report(&before(), &same).unwrap();
    assert_eq!(
        text,
        "compared: 9 places before, 9 after\ndifferences: 0\n\
         went or changed during a picture, and not compared: 0\n\
         differences by top folder: \n0 lines:\n"
    );
    // Nor are two pictures in the wrong order, or one picture twice.
    let list = (&LIST, Cpu::HERE);
    for (a, b) in [(&same, &before()), (&same, &same)] {
        assert!(report(a, b).unwrap_err().contains("isn't later"));
        assert!(
            odd(a, b, Stage::Gone, &[], list)
                .unwrap_err()
                .contains("isn't later")
        );
    }
}

/// The findings of an installation go through the same filter.
#[test]
fn findings_hide_the_same_names() {
    let (old, new) = busy();
    let found = odd(&old, &new, Stage::Gone, &[], (&LIST, Cpu::HERE)).unwrap();
    let text = found.join("\n");
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("/home/(a name held back): Added"), "{text}");
    assert!(text.contains("a line of \"*\" that isn't ours"), "{text}");
}

#[test]
fn only_the_first_300_lines_are_printed() {
    let lines: Vec<String> = (0..LINES + 1).map(|n| format!("line {n}")).collect();
    let text = first(&lines);
    assert!(
        text.starts_with("the first 300 of 301 lines:\nline 0\n"),
        "{text}"
    );
    assert!(text.ends_with("line 299\n"), "{text}");
    assert_eq!(first(&lines[..LINES]).lines().count(), LINES + 1);
    assert!(first(&lines[..LINES]).starts_with("300 lines:\n"));
    let (old, mut new) = (before(), before());
    new.taken = 2;
    for n in 0..400 {
        new.things
            .insert(format!("/usr/n{n:03}"), thing('-', 0, 0, 0o644));
    }
    let text = report(&old, &new).unwrap();
    assert!(text.contains("differences: 400\n"), "{text}");
    assert!(
        text.contains("differences by top folder: /usr 400\n"),
        "{text}"
    );
    assert!(
        text.contains("/usr/n299: Added") && !text.contains("/usr/n300"),
        "{text}"
    );
}

/// A path that ends like a picture does, and one that was cut off just there.
#[test]
fn a_picture_that_is_not_whole_is_refused() {
    let mut picture = before();
    picture
        .things
        .insert("/usr/lib/backend".to_owned(), thing('-', 0, 0, 0o644));
    picture.went.insert("/usr/send".to_owned());
    let text = picture.text();
    assert_eq!(Picture::read(&text).unwrap(), picture);
    for end in 0..text.len() {
        assert!(Picture::read(&text[..end]).is_err(), "{:?}", &text[..end]);
    }
    let empty = Picture {
        taken: 1,
        ..Picture::default()
    };
    assert!(
        Picture::read(&empty.text())
            .unwrap_err()
            .contains("nothing in it")
    );
    let timeless = text.replace("taken\t1\n", "");
    assert!(Picture::read(&timeless).unwrap_err().contains("when"));
    // A line that isn't understood is named by its number, never shown.
    let odd = text.replace("taken\t1\n", "taken\t1\nsecret-name\td1ge5t\tx\n");
    assert_eq!(Picture::read(&odd).unwrap_err(), "line 3 is not understood");

    // No picture of a machine that doesn't say how long it was up, or its name.
    for gone in [
        "proc/uptime",
        "proc/sys/kernel/hostname",
        "proc/self/mountinfo",
    ] {
        let root = folder("whole");
        fs::remove_file(root.join(gone)).unwrap();
        assert!(Picture::take(&root, &[]).is_err(), "{gone}");
    }
}

#[test]
fn a_name_with_a_new_line_and_one_that_is_no_utf_8_stay_one_line() {
    let root = folder("odd-names");
    let first = Picture::take(&root, &[]).unwrap();
    later(&root);
    fs::write(root.join("usr").join("two\nlines"), "").unwrap();
    fs::write(
        root.join("usr")
            .join(OsStr::from_bytes(b"not\xff\xfeutf-8")),
        "",
    )
    .unwrap();
    let second = Picture::take(&root, &[]).unwrap();
    let second_read = Picture::read(&second.text()).unwrap();
    assert_eq!(second_read, second);
    let text = report(&first, &second_read).unwrap();
    assert!(text.contains("\n2 lines:\n"), "{text}");
    assert!(
        text.contains("\n/usr/not\\xff\\xfeutf-8: Added, "),
        "{text}"
    );
    assert!(text.contains("\n/usr/two\\nlines: Added, "), "{text}");
}

#[test]
fn an_error_does_not_say_a_held_back_name() {
    if fs::metadata("/proc/self").unwrap().uid() == 0 {
        return;
    }
    for (path, said) in [
        ("tmp/secret-name", "/tmp/(a name held back): "),
        ("etc/made-up-host", "/etc/*: "),
    ] {
        let root = folder("secret");
        let path = root.join(path);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o000)).unwrap();
        let why = Picture::take(&root, &[]).unwrap_err().to_string();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        assert!(why.starts_with(said), "{why}");
        assert!(!why.contains("secret") && !why.contains("made-up"), "{why}");
    }
}

/// What differs is no failure. A picture that can't be used is one.
#[test]
fn the_program_fails_on_an_error_and_not_on_a_difference() {
    let root = folder("program");
    let (old, new) = busy();
    let file = |name: &str, text: &str| {
        let path = root.join("mine").join(name);
        fs::write(&path, text).unwrap();
        path
    };
    let cut = new.text();
    let cut = file("cut", &cut[..cut.len() - 5]);
    let (old, new) = (file("a", &old.text()), file("b", &new.text()));
    let run = |words: &[&OsStr]| {
        let program = env!("CARGO_BIN_EXE_zcage-picture");
        let done = Command::new(program).args(words).output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (done.status.code(), text(done.stdout), text(done.stderr))
    };
    let word = OsStr::new;
    let changes = word("changes");
    let (code, said, errors) = run(&[changes, old.as_os_str(), new.as_os_str()]);
    assert_eq!((code, errors.as_str()), (Some(0), ""));
    assert!(
        said.starts_with("compared: 10 places before, 13 after\n"),
        "{said}"
    );
    for (a, b) in [(&old, &cut), (&new, &old), (&old, &root.join("mine/none"))] {
        let (code, said, errors) = run(&[changes, a.as_os_str(), b.as_os_str()]);
        assert_eq!((code, said.as_str()), (Some(2), ""), "{errors}");
        assert!(!errors.contains("secret"), "{errors}");
    }
    // A finding is one, where the installation's list is asked.
    let compare = [
        word("compare"),
        old.as_os_str(),
        new.as_os_str(),
        word("gone"),
    ];
    let (code, said, _) = run(&compare);
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains(" lines:\n") && !said.contains("secret"),
        "{said}"
    );
    // The same, where nothing was to be changed.
    let compare = [
        word("compare"),
        old.as_os_str(),
        new.as_os_str(),
        word("same"),
    ];
    let (code, said, errors) = run(&compare);
    assert_eq!((code, errors.as_str()), (Some(1), ""), "{said}");
    // What a place passed over is said, and that is no failure.
    let (first, mut second) = (before(), before());
    second.taken = 2;
    second.things.insert(
        "/var/lib/waagent/secret-name".to_owned(),
        thing('-', 0, 0, 0o644),
    );
    let (first, second) = (file("c", &first.text()), file("d", &second.text()));
    let compare = [
        word("compare"),
        first.as_os_str(),
        second.as_os_str(),
        word("same"),
    ];
    let (code, said, errors) = run(&compare);
    assert_eq!((code, errors.as_str()), (Some(0), ""), "{said}");
    assert_eq!(
        said,
        "compared: 9 places before, 10 after\n\
         went or changed during a picture: 0\n\
         passed over in /var/lib/waagent: 1 added\n0 lines:\n"
    );
}

/// The list as it was decided. A change of it is a decision of its own.
#[test]
fn the_places_that_change_by_themselves_are_these() {
    let listed: Vec<(&str, usize)> = BY_ITSELF.iter().map(|p| (p.0, p.1.len())).collect();
    let expected = [
        ("/var/cache/man", 3),
        ("/var/lib/systemd/timers", 2),
        ("/var/log/sysstat", 2),
        ("/var/lib/snapd/state.json", 1),
        ("/var/lib/containers/storage/storage.lock", 1),
        ("/var/log/waagent.log", 1),
        ("/var/lib/waagent", 3),
        ("/run/systemd/transient/.", 1),
        ("/run/systemd/transient/collect-logs.scope/.", 2),
        ("/run/systemd/units/invocation:collect-logs.scope/.", 2),
        ("/run/cloud-init/cloud-init-generator.log/.", 1),
    ];
    assert_eq!(listed, expected);
    for (path, kinds) in BY_ITSELF {
        assert!(
            !kinds.contains(&Change::Facts) && !path.contains("zcage"),
            "{path}"
        );
    }
}

/// An entry excuses the kinds that it names and no other.
#[test]
fn a_place_excuses_only_the_kinds_that_it_names() {
    let path = "/var/lib/waagent/x";
    let file = || thing('-', 0, 0, 0o644);
    let other = || Thing {
        stamp: "2".to_owned(),
        ..file()
    };
    for (kind, old, new) in [
        (Change::Added, None, Some(file())),
        (Change::Removed, Some(file()), None),
        (Change::Content, Some(file()), Some(other())),
    ] {
        let (mut first, mut second) = (before(), after(Stage::Gone));
        first.things.extend(old.map(|t| (path.to_owned(), t)));
        second.things.extend(new.map(|t| (path.to_owned(), t)));
        for named in [Change::Added, Change::Removed, Change::Content] {
            let kinds: &'static [Change] = match named {
                Change::Added => &[Change::Added],
                Change::Removed => &[Change::Removed],
                _ => &[Change::Content],
            };
            let places: [Place; 1] = [("/var/lib/waagent", kinds)];
            let list = (&LIST, Cpu::HERE);
            let found = odd(&first, &second, Stage::Gone, &places, list).unwrap();
            assert_eq!(
                found.is_empty(),
                kind == named,
                "{kind:?} {named:?}: {found:?}"
            );
        }
    }
}

/// After a refusal nothing may differ, and what was there before may be ours.
#[test]
fn nothing_may_differ_where_nothing_was_to_change() {
    let list = (&LIST, Cpu::HERE);
    let mut first = before();
    first
        .things
        .insert("/opt/zcage".to_owned(), thing('d', 1000, 1000, 0o755));
    first.groups.insert("/zcage.slice".to_owned());
    for file in ["/etc/group", "/etc/gshadow"] {
        first
            .accounts
            .get_mut(file)
            .unwrap()
            .insert(0, line("zcage", Some(979)));
    }
    let mut second = first.clone();
    second.taken = 2;
    let same = |new: &Picture| odd(&first, new, Stage::Same, &[], list).unwrap();
    assert_eq!(same(&second), Vec::<String>::new());

    let mut turned = second.clone();
    turned.things.get_mut("/opt/zcage").unwrap().mode = 0o700;
    assert_eq!(same(&turned), ["/opt/zcage: Facts"]);
    let mut gone = second.clone();
    gone.things.remove("/opt/zcage");
    assert_eq!(same(&gone), ["/opt/zcage: Removed"]);
    let mut left = second.clone();
    left.things
        .insert("/opt/zcage/zcage".to_owned(), thing('-', 0, 0, 0o755));
    assert_eq!(same(&left), ["/opt/zcage/zcage: Added"]);
    let mut grouped = second.clone();
    grouped.groups.insert("/zcage.slice/x".to_owned());
    assert_eq!(same(&grouped), ["/zcage.slice/x: a control group"]);
    let mut account = second.clone();
    add(&mut account, "passwd", line("zcage-audit", Some(AUDITOR)));
    assert_eq!(
        same(&account),
        ["/etc/passwd: a line of \"zcage-audit\" that isn't ours"]
    );
}

/// It is said first, and every other finding is said too.
#[test]
fn an_update_of_packages_hides_no_finding() {
    let mut old = before();
    old.things
        .insert("/var/lib/dpkg/status".to_owned(), thing('-', 0, 0, 0o644));
    let mut new = after(Stage::Gone);
    let mut status = thing('-', 0, 0, 0o644);
    status.stamp = "2".to_owned();
    new.things.insert("/var/lib/dpkg/status".to_owned(), status);
    new.things
        .insert("/opt/zcage-left".to_owned(), thing('-', 0, 0, 0o644));
    let found = odd(&old, &new, Stage::Gone, &[], (&LIST, Cpu::HERE)).unwrap();
    assert_eq!(found[0], UPDATED);
    assert!(
        found.contains(&"/opt/zcage-left: Added".to_owned()),
        "{found:?}"
    );
    assert!(
        found.contains(&"/var/lib/dpkg/status: Content".to_owned()),
        "{found:?}"
    );
}

/// Two digests that differ are another content, also where size and times are the same.
#[test]
fn another_digest_is_another_content() {
    let path = "/etc/hosts";
    let with = |(stamp, digest): (&str, Option<&str>)| Thing {
        stamp: stamp.to_owned(),
        digest: digest.map(str::to_owned),
        ..thing('-', 0, 0, 0o644)
    };
    let pair = |old, new| {
        let (mut first, mut second) = (before(), after(Stage::Gone));
        first.things.insert(path.to_owned(), with(old));
        second.things.insert(path.to_owned(), with(new));
        (first, second)
    };
    for (old, new, differs) in [
        (("1", Some("a")), ("1", Some("b")), true),
        (("1", Some("a")), ("2", Some("b")), true),
        (("1", Some("a")), ("2", Some("a")), false),
        // Without a digest on both sides, size and times decide.
        (("1", None), ("2", None), true),
        (("1", None), ("2", Some("b")), true),
        (("1", Some("a")), ("2", None), true),
        (("1", None), ("1", Some("b")), false),
        (("1", Some("a")), ("1", None), false),
    ] {
        let (first, second) = pair(old, new);
        let found = changes(&first, &second);
        let expected = differs.then_some(Change::Content);
        assert_eq!(found.get(path), expected.as_ref(), "{old:?} {new:?}");
    }
    let (first, second) = pair(("1", Some("a")), ("1", Some("b")));
    let said = report(&first, &second).unwrap();
    assert!(said.contains("\n/etc/hosts: Content, -644 0:0\n"), "{said}");
    let found = odd(&first, &second, Stage::Gone, &[], (&LIST, Cpu::HERE)).unwrap();
    assert_eq!(found, ["/etc/hosts: Content"]);
}

#[test]
fn a_folder_that_is_named_alone_excuses_nothing_in_it() {
    let places: [Place; 1] = [("/run/systemd/transient/.", &[Change::Added])];
    let found = |path: &str, kind| {
        let mode = if kind == 'd' { 0o755 } else { 0o644 };
        let mut second = after(Stage::Gone);
        second
            .things
            .insert(path.to_owned(), thing(kind, 0, 0, mode));
        odd(&before(), &second, Stage::Gone, &places, (&LIST, Cpu::HERE)).unwrap()
    };
    assert_eq!(found("/run/systemd/transient", 'd'), Vec::<String>::new());
    for path in [
        "/run/systemd/transient/x.service",
        "/run/systemd/transient.x",
        "/run/systemd",
    ] {
        assert_eq!(found(path, '-'), [format!("{path}: Added")]);
    }
}

/// What the machine's agent does in its folder passes, and what would give rights there
/// is still a finding.
#[test]
fn the_agents_folder_hides_nothing_that_gives_rights() {
    let at = |name: &str| format!("/var/lib/waagent/{name}");
    let file = |mode| thing('-', 0, 0, mode);
    // Two pictures with nothing between them but what follows.
    let (mut old, mut new) = (before(), before());
    new.taken = 2;
    old.things.insert(at("gone"), file(0o644));
    for name in ["mode", "owner"] {
        old.things.insert(at(name), file(0o644));
    }
    new.things.insert(at("mode"), file(0o600));
    new.things.insert(at("owner"), thing('-', 7, 0, 0o644));
    new.things.insert(at("plain"), file(0o644));
    let mut caps = file(0o755);
    caps.caps = Some("01".to_owned());
    new.things.insert(at("caps"), caps);
    new.things.insert(at("setgid"), file(0o2755));
    new.things.insert(at("setuid"), file(0o4755));
    new.things.insert(at("writable"), file(0o664));
    new.things.insert(at("zcage"), file(0o644));
    let found = judged(&old, &new, Stage::Same, BY_ITSELF, (&LIST, Cpu::HERE)).unwrap();
    // The folder's name is held back, so a finding doesn't say which file it is.
    let kinds: Vec<&str> = found
        .odd
        .iter()
        .filter_map(|line| line.rsplit(": ").next())
        .collect();
    assert_eq!(found.odd.len(), 7, "{:?}", found.odd);
    assert_eq!(
        kinds.iter().filter(|kind| **kind == "Facts").count(),
        2,
        "{:?}",
        found.odd
    );
    assert_eq!(
        found.passed,
        ["passed over in /var/lib/waagent: 1 added, 1 removed"]
    );
}

/// Each place that passed something over says how much, and so does what the system's
/// tools leave. A finding is in no number.
#[test]
fn what_was_passed_over_is_counted_for_each_place() {
    let places: [Place; 2] = [
        ("/var/cache/man", ANY),
        ("/run/systemd/transient/.", &[Change::Added]),
    ];
    let file = |stamp: &str| {
        let mut file = thing('-', 0, 0, 0o644);
        file.stamp = stamp.to_owned();
        file
    };
    // Two pictures with nothing between them but what follows.
    let (mut old, mut new) = (before(), before());
    new.taken = 2;
    let mut put = |path: &str, first: Option<&str>, second: Option<&str>| {
        old.things.remove(path);
        new.things.remove(path);
        old.things.extend(first.map(|s| (path.to_owned(), file(s))));
        new.things
            .extend(second.map(|s| (path.to_owned(), file(s))));
    };
    put("/var/cache/man/a", None, Some("1"));
    put("/var/cache/man/b", None, Some("1"));
    put("/var/cache/man/c", Some("1"), None);
    put("/var/cache/man/d", Some("1"), Some("2"));
    put("/var/cache/man/zcage", None, Some("1"));
    put("/etc/passwd-", None, Some("1"));
    put("/etc/group-", Some("1"), Some("2"));
    put("/var/log/syslog", Some("1"), Some("2"));
    put("/var/log/journal/x/system.journal", None, Some("1"));
    // A copy of the passwords that others can read is a finding, and in no number.
    old.things.remove("/etc/shadow-");
    new.things
        .insert("/etc/shadow-".to_owned(), thing('-', 0, 42, 0o644));
    let folder = thing('d', 0, 0, 0o755);
    new.things
        .insert("/run/systemd/transient".to_owned(), folder);
    let found = judged(&old, &new, Stage::Same, &places, (&LIST, Cpu::HERE)).unwrap();
    assert_eq!(
        found.odd,
        ["/etc/shadow-: Added", "/var/cache/man/zcage: Added"]
    );
    assert_eq!(
        found.passed,
        [
            "passed over in /etc (the tools for accounts): 1 added, 1 content",
            "passed over in /run/systemd/transient: 1 added",
            "passed over in /var/cache/man: 2 added, 1 removed, 1 content",
            "passed over in /var/log (the log service): 1 added, 1 content",
        ]
    );
}

/// The agent's scope for its logs comes and goes under its two exact paths, and no other
/// name beside them does.
#[test]
fn the_agents_log_scope_is_named_by_its_two_exact_paths() {
    let scope = "/run/systemd/transient/collect-logs.scope";
    let link = "/run/systemd/units/invocation:collect-logs.scope";
    let others = [
        "/run/systemd/transient/collect-logs.scope.d",
        "/run/systemd/transient/other.scope",
        "/run/systemd/units/invocation:other.scope",
    ];
    let (mut without, mut with) = (before(), before());
    for path in [scope, link].iter().chain(&others) {
        with.things
            .insert((*path).to_owned(), thing('-', 0, 0, 0o644));
    }
    without.taken = 1;
    with.taken = 2;
    let found = judged(&without, &with, Stage::Same, BY_ITSELF, (&LIST, Cpu::HERE)).unwrap();
    assert_eq!(found.odd, others.map(|path| format!("{path}: Added")));
    (without.taken, with.taken) = (2, 1);
    let found = judged(&with, &without, Stage::Same, BY_ITSELF, (&LIST, Cpu::HERE)).unwrap();
    assert_eq!(found.odd, others.map(|path| format!("{path}: Removed")));
}

/// A picture counts only if no unit that tidies up ran while it was taken.
#[test]
fn a_picture_is_taken_between_the_runs_of_the_units() {
    // What each look sees, in order: a run, or when the timers last fired.
    let looks = |seen: &[Option<&str>]| {
        let owned = |look: &Option<&str>| look.map(str::to_owned);
        let mut seen = seen.iter().map(owned).collect::<Vec<_>>().into_iter();
        move || Ok(seen.next().unwrap())
    };
    let run = |seen: &[Option<&str>]| {
        let (mut taken, mut waits) = (0, 0);
        let take = || {
            taken += 1;
            Ok((taken, true))
        };
        let kept = between_runs(looks(seen), take, || waits += 1);
        (kept, waits)
    };
    let (one, two) = (Some("1"), Some("2"));
    assert_eq!(run(&[one, one]), (Ok(1), 0));
    // A unit runs at the start, so no picture is taken then.
    assert_eq!(run(&[None, None, one, one]), (Ok(1), 2));
    // It starts while the picture is taken, and still runs or has ended again.
    assert_eq!(run(&[one, None, one, one]), (Ok(2), 1));
    assert_eq!(run(&[one, two, two, two]), (Ok(2), 1));
    let (kept, waits) = run(&[None; 30]);
    assert!(kept.is_err(), "{kept:?}");
    assert_eq!(waits, 30);
}

/// What an installation's running units have in `/run` and as control groups passes for an
/// installation only, and as many streams into the journal as there are running services.
#[test]
fn what_our_running_units_have_passes_only_while_installed() {
    let streams = "/run/systemd/journal/streams";
    let propagate = "/run/systemd/propagate/zcage-audit.service";
    let sockets = [
        "/system.slice/zcage-audit-helper.socket",
        "/system.slice/zcage-audit-launcher.socket",
    ];
    let folder = thing('d', 0, 0, 0o755);
    let stream = thing('-', 0, 0, 0o600);
    let mut installed = after(Stage::Installed);
    installed
        .things
        .insert(format!("{streams}/10:2"), stream.clone());
    let judge =
        |after: &Picture, stage| judged(&before(), after, stage, &[], (&LIST, Cpu::HERE)).unwrap();
    let found = judge(&installed, Stage::Installed);
    assert_eq!(found.odd, [""; 0]);
    let said = "passed over in /run/systemd/journal/streams: 1 added";
    assert!(found.passed.iter().any(|l| l == said), "{:?}", found.passed);
    // One service runs, so a second stream is one too many.
    let mut two = installed.clone();
    two.things.insert(format!("{streams}/10:3"), stream.clone());
    assert_eq!(
        judge(&two, Stage::Installed).odd,
        [format!("{streams}/10:3: Added")]
    );
    two.groups
        .insert("/zcage.slice/zcage-helper@1.service".to_owned());
    assert_eq!(judge(&two, Stage::Installed).odd, [""; 0]);
    // Neither another name, nor other rights or another owner.
    for (name, thing) in [
        ("10:x", stream.clone()),
        ("10", stream.clone()),
        ("10:2/3", stream.clone()),
        ("10:2", thing('-', 0, 0, 0o644)),
        ("10:2", thing('-', 7, 0, 0o600)),
        ("10:2", thing('-', 0, 7, 0o600)),
        ("10:2", thing('l', 0, 0, 0o600)),
    ] {
        let mut odd = installed.clone();
        odd.things.remove(&format!("{streams}/10:2"));
        odd.things.insert(format!("{streams}/{name}"), thing);
        assert_eq!(
            judge(&odd, Stage::Installed).odd,
            [format!("{streams}/{name}: Added")]
        );
    }
    let mut open = installed.clone();
    open.things
        .insert(propagate.to_owned(), thing('d', 0, 0, 0o777));
    assert_eq!(
        judge(&open, Stage::Installed).odd,
        [format!("{propagate}: Added")]
    );
    // A service may have written nothing, but the folder and the groups have to be there.
    assert_eq!(
        judge(&after(Stage::Installed), Stage::Installed).odd,
        [""; 0]
    );
    let mut idle = installed.clone();
    idle.things.remove(propagate);
    idle.groups
        .retain(|group| !group.starts_with("/system.slice"));
    assert_eq!(
        judge(&idle, Stage::Installed).odd,
        [
            format!("{propagate}: missing"),
            format!("{}: no control group", sockets[0]),
            format!("{}: no control group", sockets[1]),
        ]
    );
    // After the uninstall each of these is a finding.
    for stage in [Stage::Kept, Stage::Gone] {
        let mut left = after(stage);
        left.things.insert(propagate.to_owned(), folder.clone());
        left.things
            .insert(format!("{streams}/10:2"), stream.clone());
        left.groups.extend(sockets.map(str::to_owned));
        let odd = judge(&left, stage).odd;
        let expected = [
            format!("{streams}/10:2: Added"),
            format!("{propagate}: Added"),
            format!("{}: a control group", sockets[0]),
            format!("{}: a control group", sockets[1]),
        ];
        assert_eq!(odd, expected, "{stage:?}");
    }
}

/// A reload of systemd writes the generators' files anew, so their content is compared.
/// Nothing is read in cloud-init's folder.
#[test]
fn content_is_read_where_a_reload_writes_anew() {
    let root = folder("reload");
    let read = [
        "run/systemd/generator/a.mount",
        "run/systemd/generator.early/a.service",
        "run/systemd/generator.late/a.service",
        "run/systemd/network/a.network",
        "run/systemd/system/a.service.d/10-a.conf",
        "run/systemd/systemd-units-load",
        "run/udev/rules.d/90-a.rules",
        "run/cloud-init/enabled",
    ];
    let not_read = [
        "run/cloud-init/disabled",
        "run/cloud-init/ds-identify.log",
        "run/systemd/generator.other/a",
        "run/udev/other",
        "run/other",
    ];
    for file in read.iter().chain(&not_read) {
        let file = root.join(file);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "the same").unwrap();
    }
    let first = Picture::take(&root, &[]).unwrap();
    later(&root);
    for file in read.iter().chain(&not_read) {
        fs::write(root.join(file), "the same").unwrap();
    }
    let changed = changes(&first, &Picture::take(&root, &[]).unwrap());
    let mut expected = not_read.map(|file| format!("/{file}"));
    expected.sort();
    assert_eq!(changed.keys().cloned().collect::<Vec<_>>(), expected);
    assert!(changed.values().all(|change| *change == Change::Content));
    // The marker of cloud-init is empty. One byte in it is another content.
    let marker = root.join("run/cloud-init/enabled");
    fs::write(&marker, "").unwrap();
    let empty = Picture::take(&root, &[]).unwrap();
    later(&root);
    fs::write(&marker, "").unwrap();
    let anew = Picture::take(&root, &[]).unwrap();
    assert_eq!(changes(&empty, &anew).keys().count(), 0);
    fs::write(&marker, "x").unwrap();
    let one = changes(&empty, &Picture::take(&root, &[]).unwrap());
    let expected = ("/run/cloud-init/enabled".to_owned(), Change::Content);
    assert_eq!(one.into_iter().collect::<Vec<_>>(), [expected]);
}

/// Of a name in cloud-init's folder its ending is said, and nothing else of it.
#[test]
fn a_name_in_cloud_inits_folder_says_only_how_it_ends() {
    let names = Names::new(["", ""]);
    for (name, ending) in [
        ("secret.log", ".log"),
        ("secret.json", ".json"),
        ("secret/deeper.txt", ".txt"),
        ("secret.key", "something else"),
        ("secret", "something else"),
    ] {
        assert_eq!(
            names.say(&format!("/run/cloud-init/{name}")),
            format!("/run/cloud-init/(a name held back that ends in {ending})")
        );
    }
    assert_eq!(
        names.say("/var/lib/waagent/a.log"),
        "/var/lib/waagent/(a name held back)"
    );
}

/// The program gets the states on one line, `systemctl` prints them with empty lines
/// between, and both say the same.
#[test]
fn units_are_at_rest_however_their_states_are_laid_out() {
    for states in [
        "inactive  inactive",
        "inactive\n\ninactive\n",
        "inactive  failed",
    ] {
        assert!(units_at_rest(states, 2), "{states:?}");
    }
    // As many states as units were asked for, or nothing is known.
    for states in ["", "  ", "inactive", "inactive  inactive  inactive"] {
        assert!(!units_at_rest(states, 2), "{states:?}");
    }
    for running in ["active", "activating", "deactivating", "reloading"] {
        for states in [
            format!("{running}  inactive"),
            format!("inactive\n\n{running}"),
        ] {
            assert!(!units_at_rest(&states, 2), "{states:?}");
        }
    }
}

/// What isn't seen can hide anything. So a path that went or changed during a picture is a
/// finding, and what was seen at and below it is judged like the rest.
#[test]
fn nothing_hides_behind_a_path_that_went_or_changed_during_a_picture() {
    let added = ["/etc/zcage-left", "/usr/bin/other"];
    let places: [Place; 1] = [("/var/cache/man", ANY)];
    for stage in STAGES {
        for (first, went) in [(true, true), (true, false), (false, true), (false, false)] {
            let (mut old, mut new) = (before(), after(stage));
            for path in added {
                new.things.insert(path.to_owned(), thing('-', 0, 0, 0o4755));
            }
            let picture = if first { &mut old } else { &mut new };
            let (set, how) = match went {
                true => (&mut picture.went, "went"),
                false => (&mut picture.changed, "changed"),
            };
            set.extend(["/etc".to_owned(), "/usr".to_owned()]);
            let found = judged(&old, &new, stage, &places, (&LIST, Cpu::HERE)).unwrap();
            assert_eq!(
                found.odd,
                [
                    "/etc/zcage-left: Added".to_owned(),
                    "/usr/bin/other: Added".to_owned(),
                    format!("/etc: {how} during a picture"),
                    format!("/usr: {how} during a picture"),
                ],
                "{stage:?} {first} {went}"
            );
            assert_eq!(found.unsure, 2);
        }
    }
}

/// Where a place lets things be removed, a path may go or change during a picture. It is
/// counted, and what was seen below it is judged.
#[test]
fn a_path_may_go_during_a_picture_where_it_may_be_removed_and_nothing_of_ours_is_in_it() {
    let judge = |old: &Picture, new: &Picture| {
        judged(old, new, Stage::Same, BY_ITSELF, (&LIST, Cpu::HERE)).unwrap()
    };
    let pictures = || {
        let (old, mut new) = (before(), before());
        new.taken = 2;
        (old, new)
    };
    for path in [
        "/var/lib/waagent/a",
        "/var/cache/man/a",
        "/run/systemd/transient/collect-logs.scope",
    ] {
        let (mut old, new) = pictures();
        old.went.insert(path.to_owned());
        let found = judge(&old, &new);
        assert_eq!(
            (found.odd.len(), found.unsure),
            (0, 1),
            "{path}: {:?}",
            found.odd
        );
    }
    // A new file with setuid below it is seen.
    let (mut old, mut new) = pictures();
    old.went.insert("/var/lib/waagent/dir".to_owned());
    new.things.insert(
        "/var/lib/waagent/dir/a".to_owned(),
        thing('-', 0, 0, 0o4755),
    );
    let found = judge(&old, &new);
    assert_eq!(found.odd, ["/var/lib/waagent/(a name held back): Added"]);
    // Our name, something of ours below it, a place whose things may not be removed, what
    // is below a path that a place names alone, and a path in no place.
    let (mut old, mut new) = pictures();
    new.things.insert(
        "/var/cache/man/dir/zcage-a".to_owned(),
        thing('-', 0, 0, 0o644),
    );
    let paths = [
        "/var/cache/man/dir",
        "/var/cache/man/zcage",
        "/var/lib/systemd/timers/a",
        "/run/systemd/transient/collect-logs.scope/a",
        "/var/lib/other",
    ];
    old.changed.extend(paths.map(str::to_owned));
    let torn = not_whole(&[&old, &new], BY_ITSELF);
    let mut expected = paths.map(|path| (path, "changed during"));
    expected.sort();
    assert_eq!(torn, expected);
    // Nor above a path of the list, whatever place it is in.
    let (mut old, _) = pictures();
    old.went.insert("/opt".to_owned());
    let places: [Place; 1] = [("/opt", ANY)];
    assert_eq!(not_whole(&[&old], &places), [("/opt", "went during")]);
}

/// The program takes a picture again that isn't whole, and gives up.
#[test]
fn a_picture_that_is_not_whole_is_taken_again_a_few_times() {
    let run = |whole_at: usize| {
        let (mut taken, mut waits) = (0, 0);
        let take = || {
            taken += 1;
            Ok((taken, taken == whole_at))
        };
        let kept = between_runs(|| Ok(Some("1".to_owned())), take, || waits += 1);
        (kept, taken, waits)
    };
    assert_eq!(run(1), (Ok(1), 1, 0));
    assert_eq!(run(4), (Ok(4), 4, 3));
    let (kept, taken, waits) = run(0);
    assert!(kept.is_err(), "{kept:?}");
    assert_eq!((taken, waits), (4, 3));
}

/// One program writes that line and another reads it.
#[test]
fn the_line_of_a_picture_says_whether_it_is_whole() {
    let line = |torn| taken_line("3", 10, 7.25, torn);
    assert_eq!(
        line(0),
        "picture 3: 10 things, walk 7.2 s, not whole at 0\n"
    );
    // As the program gets it, without the end of the line.
    assert!(says_whole(line(0).trim()) && says_whole(&line(0)));
    for torn in [1, 10, 100] {
        assert!(!says_whole(line(torn).trim()), "{torn}");
    }
    assert!(!says_whole("") && !says_whole("picture 3: 10 things, walk 7.2 s"));
}

/// One rule says what gives rights or can be written by others, for the places that change
/// by themselves and for what the system's tools leave.
#[test]
fn nothing_that_gives_rights_is_left_to_the_tools_or_to_a_place() {
    let places: [Place; 1] = [("/var/cache/man", ANY)];
    let capable = Thing {
        caps: Some("01".to_owned()),
        ..thing('-', 0, 0, 0o640)
    };
    let rights = [
        thing('-', 0, 0, 0o4640),
        thing('-', 0, 0, 0o2640),
        thing('-', 0, 0, 0o660),
        thing('-', 0, 0, 0o642),
        capable,
    ];
    let paths = [
        "/etc/passwd-",
        "/var/log/journal/1/system@2.journal",
        "/var/log/syslog",
        "/var/cache/man/a",
    ];
    for path in paths {
        for gives in &rights {
            // Added, and other content before or after.
            let added = (None, Some(gives.clone()));
            let with = |thing: &Thing, digest: &str| Thing {
                digest: Some(digest.to_owned()),
                ..thing.clone()
            };
            let content = (Some(with(gives, "1")), Some(with(gives, "2")));
            let cases = match path {
                // The log service adds no such file there.
                "/var/log/syslog" => vec![content],
                _ => vec![added, content],
            };
            for (first, second) in cases {
                let (mut old, mut new) = (before(), before());
                new.taken = 2;
                old.things.remove(path);
                new.things.remove(path);
                old.things
                    .extend(first.map(|thing| (path.to_owned(), thing)));
                new.things
                    .extend(second.map(|thing| (path.to_owned(), thing)));
                let found = judged(&old, &new, Stage::Same, &places, (&LIST, Cpu::HERE)).unwrap();
                assert_eq!(found.odd.len(), 1, "{path} {gives:?}: {:?}", found.odd);
                assert!(found.passed.is_empty(), "{path}: {:?}", found.passed);
            }
        }
    }
    // Nor a link where the tools make files.
    for path in ["/etc/passwd-", "/var/log/journal/1/system@2.journal"] {
        let (mut old, mut new) = (before(), before());
        new.taken = 2;
        old.things.remove(path);
        new.things.insert(path.to_owned(), thing('l', 0, 0, 0o777));
        let found = judged(&old, &new, Stage::Same, &places, (&LIST, Cpu::HERE)).unwrap();
        assert_eq!(found.odd, [format!("{path}: Added")]);
    }
}

/// systemd's note about a unit that runs is a link of root's, and only a unit that the
/// installation put there is excused.
#[test]
fn only_the_note_about_a_unit_of_the_installation_is_passed_over() {
    let note = |unit: &str, thing: Thing| {
        let path = format!("/run/systemd/units/invocation:{unit}");
        let mut new = after(Stage::Installed);
        new.things.insert(path, thing);
        found(&new, Stage::Installed).len()
    };
    let link = || thing('l', 0, 0, 0o777);
    for unit in [
        "zcage.slice",
        "zcage-audit.service",
        "zcage-audit-helper.socket",
    ] {
        assert_eq!(note(unit, link()), 0, "{unit}");
    }
    for other in ["zcage-other.service", "zcage-helper@1001.service", "zcage"] {
        assert_eq!(note(other, link()), 1, "{other}");
    }
    let capable = Thing {
        caps: Some("01".to_owned()),
        ..link()
    };
    for odd in [
        thing('-', 0, 0, 0o644),
        thing('-', 0, 0, 0o4755),
        thing('d', 0, 0, 0o755),
        thing('l', 1001, 0, 0o777),
        thing('l', 0, 1001, 0o777),
        capable,
    ] {
        assert_eq!(note("zcage-audit.service", odd.clone()), 1, "{odd:?}");
    }
}

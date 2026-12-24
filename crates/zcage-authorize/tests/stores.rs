//! The owner's stores, read from real files in a made-up machine (SEC-POL-004,
//! SEC-POL-001, SEC-CFG-002).
#![cfg(target_os = "linux")]

use rustix::fs::{CWD, FileType, Mode, mknodat};
use rustix::process::getuid;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, UNIX_EPOCH};
use zcage_authorize::*;
use zcage_policy::{Right, RightSet};

const FILES: [&str; 4] = [
    "policy.json",
    "resources.json",
    "profiles.json",
    "settings.json",
];
/// Text of a file that no message may show.
const MARKER: &str = "zq-marker-7731";

/// A folder that stands for `/`, with one user, their stores and two folders to
/// choose from.
struct World(PathBuf);

impl World {
    fn new(test: &str) -> World {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let w = World(base.join(format!("zcage-stores-{}-{test}", std::process::id())));
        for folder in ["", "home", "home/ada", "home/ada/.config", STORE] {
            fs::create_dir(w.0.join(folder)).unwrap();
            w.mode(folder, 0o755);
        }
        for folder in ["work", "work/source", "work/output"] {
            fs::create_dir(w.0.join(folder)).unwrap();
        }
        w.put("policy.json", &fixture("accept/read-source.json"));
        w.put("resources.json", w.resources(&[SOURCE, OUTPUT]).as_bytes());
        w.put("profiles.json", PROFILES.as_bytes());
        w.put("settings.json", SETTINGS.as_bytes());
        w
    }

    fn mode(&self, at: &str, mode: u32) {
        fs::set_permissions(self.0.join(at), Permissions::from_mode(mode)).unwrap();
    }

    fn store(&self, name: &str) -> PathBuf {
        self.0.join(STORE).join(name)
    }

    fn put(&self, name: &str, bytes: &[u8]) {
        fs::write(self.store(name), bytes).unwrap();
        self.mode(&format!("{STORE}/{name}"), 0o600);
    }

    /// A resource store that is right for what is there now.
    fn resources(&self, named: &[(&str, &str)]) -> String {
        let each = named.iter().map(|(name, folder)| {
            let path = self.0.join(folder);
            let facts = fs::metadata(&path).unwrap();
            let made = facts.created().map_or(0, |at| {
                at.duration_since(UNIX_EPOCH).unwrap().as_secs()
            });
            format!(
                r#"{{"name":"{name}","directory":{path:?},"device":{},"inode":{},"created":{made}}}"#,
                facts.dev(),
                facts.ino()
            )
        });
        let each = each.collect::<Vec<_>>().join(",");
        format!(r#"{{"format":"zcage.resources/v1alpha1","resources":[{each}]}}"#)
    }

    fn load(&self) -> Result<Store, Unusable> {
        let user = getuid().as_raw();
        self.load_for(user)
    }

    fn load_for(&self, user: u32) -> Result<Store, Unusable> {
        let passwd = format!("root:x:0:0::/root:/bin/sh\nada:x:{user}:{user}::/home/ada:/bin/sh\n");
        Store::load_in(&self.0, user, &passwd)
    }

    /// Why nothing loads, and the path at fault below this world's `/`.
    fn refused(&self) -> (String, Fault) {
        let Err(why) = self.load() else {
            panic!("it loads")
        };
        let said = format!("{why} {why:?}");
        assert!(!said.contains(MARKER), "{said}");
        (why.path.to_str().unwrap().to_owned(), why.why)
    }

    /// Every file and folder of the owner, with its bytes, mode and times.
    fn picture(&self) -> BTreeMap<PathBuf, (Vec<u8>, u32, i64, i64)> {
        let mut all = BTreeMap::new();
        for entry in fs::read_dir(self.0.join(STORE)).unwrap() {
            let path = entry.unwrap().path();
            let facts = fs::symlink_metadata(&path).unwrap();
            let bytes = fs::read(&path).unwrap_or_default();
            all.insert(
                path,
                (bytes, facts.mode(), facts.mtime_nsec(), facts.ctime_nsec()),
            );
        }
        all
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const STORE: &str = "home/ada/.config/zcage";
const SOURCE: (&str, &str) = ("source", "work/source");
const OUTPUT: (&str, &str) = ("output", "work/output");
const LIMITS: &str = r#"{"cpu_thousandths":1000,"memory_bytes":536870912,"processes":64,"scratch_bytes":67108864,"wall_ms":600000,"input_bytes":67108865,"input_entries":10000}"#;
const SETTINGS: &str =
    r#"{"format":"zcage.settings/v1alpha1","messages":"json","limits":{"wall_ms":300000}}"#;
/// The two subjects of the policy fixtures.
const PROFILES: &str = r#"{"format":"zcage.profiles/v1alpha1","use":"builder","profiles":[
  {"name":"reviewer","rights":["read"],"required":[],"grant_ms":1000,"limits":{"cpu_thousandths":1,"memory_bytes":2,"processes":3,"scratch_bytes":4,"wall_ms":5,"input_bytes":6,"input_entries":7}},
  {"name":"builder","rights":["read"],"required":["source"],"grant_ms":900000,"limits":{"cpu_thousandths":1000,"memory_bytes":536870912,"processes":64,"scratch_bytes":67108864,"wall_ms":600000,"input_bytes":67108865,"input_entries":10000}}]}"#;

fn fixture(name: &str) -> Vec<u8> {
    let all = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/policy");
    fs::read(all.join(name)).unwrap()
}

/// Where a file or folder of the store is, as a message gives it.
fn at(name: &str) -> String {
    format!("/{STORE}/{name}")
}

#[test]
fn the_owners_files_make_an_order() {
    let w = World::new("valid");
    let before = w.picture();
    let store = w.load().unwrap();
    assert_eq!(store.profile(), "builder");
    let limits = store.limits();
    assert_eq!(limits.cpu_thousandths, 1000);
    assert_eq!(limits.memory_bytes, 536_870_912);
    assert_eq!(limits.processes, 64);
    assert_eq!(limits.scratch_bytes, 67_108_864);
    assert_eq!(limits.wall_ms, 600_000);
    assert_eq!(limits.input_bytes, 67_108_865);
    assert_eq!(limits.input_entries, 10_000);
    let settings = store.settings();
    assert_eq!(settings.messages, Some(Messages::Json));
    let wall = SomeLimits {
        wall_ms: Some(300_000),
        ..SomeLimits::default()
    };
    assert_eq!(settings.limits, wall);

    let order = authorize(&store, &["source"]).unwrap();
    let digest: [u8; 32] = Sha256::digest(fs::read(w.store("policy.json")).unwrap()).into();
    assert_eq!(order.policy_revision().get(), digest);
    assert_eq!(order.profile(), "builder");
    let authority = order.inputs()[0].authority();
    assert!(authority.held.0 == RightSet::none().with(Right::Read));
    let decided = &order.decisions()[0];
    let lasts = decided.requested_expires_at.0 - decided.decided_at.unwrap().0;
    assert_eq!(lasts, 900_000);
    assert_eq!(w.picture(), before);

    // A later launch gives the same IDs to the same things.
    let again = authorize(&w.load().unwrap(), &["source"]).unwrap();
    let again = again.inputs()[0].authority();
    assert!(again.resource == authority.resource);
    assert!(again.holder.subject == authority.holder.subject);
}

#[test]
fn a_policy_that_the_loader_rejects_gives_no_order() {
    let w = World::new("fixtures");
    let all = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/policy/reject");
    let mut count = 0;
    for entry in fs::read_dir(all).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        w.put("policy.json", &fixture(&format!("reject/{name}")));
        let refusal = authorize(&w.load().unwrap(), &["source"]).unwrap_err();
        let refused = matches!(refusal.why(), Why::Store(StoreError::Policy(_)));
        assert!(refused, "{name}: {:?}", refusal.why());
        assert!(refusal.decisions().is_empty());
        count += 1;
    }
    assert_eq!(count, 25);
    w.put("policy.json", &vec![b' '; 256 * 1024 + 1]);
    assert_eq!(w.refused(), (at("policy.json"), Fault::TooLarge));
}

/// Each store in a newer version and as rubbish, with a good older copy beside it.
#[test]
fn an_unusable_store_is_refused_and_left_as_it_is() {
    for name in FILES {
        let w = World::new(&format!("versions-{name}"));
        let good = fs::read(w.store(name)).unwrap();
        for copy in ["old", "bak", "v1alpha1"] {
            w.put(&format!("{name}.{copy}"), &good);
        }
        let newer = String::from_utf8(good).unwrap();
        assert!(newer.contains("/v1alpha1"));
        w.put(name, newer.replace("/v1alpha1", "/v2").as_bytes());
        let before = w.picture();
        if name == "policy.json" {
            let refusal = authorize(&w.load().unwrap(), &["source"]).unwrap_err();
            let Why::Store(StoreError::Policy(why)) = refusal.why() else {
                panic!("{:?}", refusal.why())
            };
            assert_eq!(why.code(), "unsupported_format");
        } else {
            assert_eq!(w.refused(), (at(name), Fault::UnknownFormat));
        }
        assert_eq!(w.picture(), before);

        // Rubbish, and a file that the owner may not read.
        w.put(name, format!("{{ {MARKER}").as_bytes());
        if name != "policy.json" {
            let (path, why) = w.refused();
            assert_eq!(path, at(name));
            assert!(matches!(why, Fault::NotJson { line: 1, .. }), "{why:?}");
        }
        w.mode(&format!("{STORE}/{name}"), 0);
        let before = w.picture();
        let denied = Fault::Unreadable(ErrorKind::PermissionDenied);
        assert_eq!(w.refused(), (at(name), denied));
        assert_eq!(w.picture(), before);
    }
}

#[test]
fn only_the_settings_may_be_missing() {
    let w = World::new("missing");
    for name in FILES {
        let bytes = fs::read(w.store(name)).unwrap();
        fs::remove_file(w.store(name)).unwrap();
        if name == "settings.json" {
            assert_eq!(w.load().unwrap().settings(), &Settings::default());
        } else {
            assert_eq!(w.refused(), (at(name), Fault::Missing));
        }
        w.put(name, &bytes);
    }
    // A folder that is not there is not the same as settings that are not.
    fs::rename(w.0.join(STORE), w.0.join("away")).unwrap();
    assert_eq!(w.refused(), (format!("/{STORE}"), Fault::Missing));
}

#[test]
fn what_others_can_write_is_refused() {
    let w = World::new("writable");
    let folders = ["", "home", "home/ada", "home/ada/.config", STORE];
    let files = FILES.map(|name| format!("{STORE}/{name}"));
    let all = folders.into_iter().chain(files.iter().map(String::as_str));
    for place in all {
        let had = fs::metadata(w.0.join(place)).unwrap().mode() & 0o7777;
        for more in [0o020, 0o002] {
            w.mode(place, had | more);
            assert_eq!(w.refused(), (format!("/{place}"), Fault::OthersCanWrite));
        }
        w.mode(place, had);
    }
    // Reading is no harm.
    w.mode(&format!("{STORE}/policy.json"), 0o644);
    assert!(w.load().is_ok());
}

#[test]
fn a_store_of_another_user_is_refused() {
    let w = World::new("owner");
    let user = getuid().as_raw();
    let Err(why) = w.load_for(user + 1) else {
        panic!("it loads")
    };
    assert_eq!(why, unusable("/", Fault::OtherOwner(user)));
}

fn unusable(path: &str, why: Fault) -> Unusable {
    Unusable {
        path: path.into(),
        why,
    }
}

#[test]
fn no_link_is_followed_on_the_way_or_to_a_file() {
    let w = World::new("links");
    let files = FILES.map(|name| format!("{STORE}/{name}"));
    let folders = ["home", "home/ada", "home/ada/.config", STORE];
    for place in folders.into_iter().chain(files.iter().map(String::as_str)) {
        let (here, away) = (w.0.join(place), w.0.join("away"));
        fs::rename(&here, &away).unwrap();
        symlink(&away, &here).unwrap();
        assert_eq!(w.refused(), (format!("/{place}"), Fault::Link));
        fs::remove_file(&here).unwrap();
        fs::rename(&away, &here).unwrap();
        assert!(w.load().is_ok());
    }
    // A link to nothing is no missing file.
    fs::remove_file(w.store("settings.json")).unwrap();
    symlink("nowhere", w.store("settings.json")).unwrap();
    assert_eq!(w.refused(), (at("settings.json"), Fault::Link));
}

#[test]
fn a_store_is_a_regular_file_with_one_name() {
    let w = World::new("kinds");
    for name in FILES {
        let (here, second) = (w.store(name), w.0.join("work/second"));
        fs::hard_link(&here, &second).unwrap();
        assert_eq!(w.refused(), (at(name), Fault::SeveralNames));
        fs::remove_file(&second).unwrap();

        let bytes = fs::read(&here).unwrap();
        fs::remove_file(&here).unwrap();
        // Nobody writes to this pipe, so an open that waits would never end.
        mknodat(CWD, &here, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        assert_eq!(w.refused(), (at(name), Fault::NotAFile));
        fs::remove_file(&here).unwrap();
        fs::create_dir(&here).unwrap();
        assert_eq!(w.refused(), (at(name), Fault::NotAFile));
        fs::remove_dir(&here).unwrap();
        w.put(name, &bytes);
    }
    fs::remove_dir_all(w.0.join(STORE)).unwrap();
    fs::write(w.0.join(STORE), "").unwrap();
    assert_eq!(w.refused(), (format!("/{STORE}"), Fault::NotAFolder));
}

#[test]
fn a_store_with_a_fault_is_refused_whole() {
    let w = World::new("faults");
    let resources = fs::read_to_string(w.store("resources.json")).unwrap();
    let limits = format!(r#""limits":{LIMITS}"#);
    let extra = format!(r#""{MARKER}":1,"#);
    let long = format!("\"{MARKER}{}\"", "x".repeat(200));
    let many = format!("[{}]", vec!["\"a\""; 1025].join(","));
    let some = |file, from: &str, to: &str, at: &str, what| {
        (file, from.to_owned(), to.to_owned(), at.to_owned(), what)
    };
    let (r, p, s) = ("resources.json", "profiles.json", "settings.json");
    let no_member = "has a member that this format does not have";
    let number = "is not a whole number from 0 up";
    let no_path = "is not an absolute path without `.` and `..`";
    let cases = [
        some(
            r,
            r#""resources":["#,
            &format!(r#"{extra}"resources":["#),
            "",
            no_member,
        ),
        some(
            r,
            r#""name":"source","#,
            "",
            "/resources/0/name",
            "is missing",
        ),
        some(
            r,
            r#"{"name":"source","#,
            &format!(r#"{{{extra}"name":"source","#),
            "/resources/0",
            no_member,
        ),
        some(
            r,
            r#""source""#,
            &long,
            "/resources/0/name",
            "is not a valid name",
        ),
        some(r, r#""source""#, "7", "/resources/0/name", "is not a text"),
        some(
            r,
            r#""inode":"#,
            r#""inode":-"#,
            "/resources/0/inode",
            number,
        ),
        some(
            r,
            r#""device":"#,
            r#""device":0.5,"x":"#,
            "/resources/0",
            no_member,
        ),
        some(
            r,
            r#""created":"#,
            r#""created":0."#,
            "/resources/0/created",
            number,
        ),
        some(
            p,
            r#""use":"builder""#,
            &format!(r#""use":"{MARKER}""#),
            "/use",
            "names no profile of this file",
        ),
        some(
            p,
            r#""name":"reviewer""#,
            r#""name":"builder""#,
            "/profiles/1/name",
            "is the name of two profiles",
        ),
        some(
            p,
            r#"["source"]"#,
            r#"["source","source"]"#,
            "/profiles/1/required/1",
            "is there twice",
        ),
        some(
            p,
            r#"["source"]"#,
            &many,
            "/profiles/1/required",
            "has too many entries",
        ),
        some(
            p,
            r#"["source"]"#,
            r#""source""#,
            "/profiles/1/required",
            "is not a list",
        ),
        some(
            p,
            r#"["read"],"required":["source"]"#,
            &format!(r#"["read","{MARKER}"],"required":["source"]"#),
            "/profiles/1/rights/1",
            "is not a right that zcage knows",
        ),
        some(
            p,
            r#"["read"],"required":["source"]"#,
            r#"["read","read"],"required":["source"]"#,
            "/profiles/1/rights/1",
            "is there twice",
        ),
        some(
            p,
            r#"["read"],"required":["source"]"#,
            r#"[],"required":["source"]"#,
            "/profiles/1/rights",
            "is empty",
        ),
        some(p, "900000", "0", "/profiles/1/grant_ms", "is 0"),
        some(
            p,
            r#""processes":64"#,
            r#""processes":0"#,
            "/profiles/1/limits/processes",
            "is 0",
        ),
        some(
            p,
            r#""processes":64"#,
            r#""processes":4294967296"#,
            "/profiles/1/limits/processes",
            "is too large",
        ),
        some(
            p,
            r#""processes":64,"#,
            "",
            "/profiles/1/limits",
            "lacks a limit",
        ),
        some(
            p,
            &limits,
            r#""limits":7"#,
            "/profiles/1/limits",
            "is not an object",
        ),
        some(
            s,
            r#""json""#,
            &format!("\"{MARKER}\""),
            "/messages",
            "is neither `text` nor `json`",
        ),
        some(s, "300000", "0", "/limits/wall_ms", "is 0"),
        some(
            s,
            r#""wall_ms""#,
            &format!("\"{MARKER}\""),
            "/limits",
            no_member,
        ),
        some(
            r,
            r#""directory":"/"#,
            r#""directory":""#,
            "/resources/0/directory",
            no_path,
        ),
        some(
            r,
            r#""directory":"/"#,
            r#""directory":"/../"#,
            "/resources/0/directory",
            no_path,
        ),
        some(
            r,
            r#""directory":"/"#,
            r#""directory":"/./"#,
            "/resources/0/directory",
            no_path,
        ),
        some(
            r,
            r#""directory":"/"#,
            r#""directory":"/\u0000"#,
            "/resources/0/directory",
            no_path,
        ),
    ];
    for (file, from, to, place, what) in cases {
        let good = match file {
            "resources.json" => resources.as_str(),
            "profiles.json" => PROFILES,
            _ => SETTINGS,
        };
        assert!(good.contains(&from), "{from}");
        w.put(file, good.replacen(&from, &to, 1).as_bytes());
        let wanted = Fault::Wrong { at: place, what };
        assert_eq!(w.refused(), (at(file), wanted), "{from} -> {to}");
        w.put(file, good.as_bytes());
    }
    // A repeated member, a list in place of an object, and no format at all.
    w.put(
        s,
        br#"{"format":"zcage.settings/v1alpha1","limits":{},"limits":{}}"#,
    );
    assert!(matches!(w.refused(), (_, Fault::NotJson { .. })));
    w.put(s, br#"["zcage.settings/v1alpha1"]"#);
    let what = "is not an object";
    let at_top = String::new();
    assert_eq!(w.refused().1, Fault::Wrong { at: at_top, what });
    w.put(s, format!(r#"{{"{MARKER}":1}}"#).as_bytes());
    assert_eq!(w.refused().1, Fault::UnknownFormat);
    w.put(s, br#"{"format":"zcage.settings/v1alpha1"}"#);
    assert_eq!(w.load().unwrap().settings(), &Settings::default());
    // One byte more than each may have.
    for (name, most) in [(r, 256 * 1024), (p, 64 * 1024), (s, 64 * 1024)] {
        let mut bytes = fs::read(w.store(name)).unwrap();
        bytes.resize(most, b' ');
        w.put(name, &bytes);
        assert!(w.load().is_ok());
        bytes.push(b' ');
        w.put(name, &bytes);
        assert_eq!(w.refused(), (at(name), Fault::TooLarge));
        bytes.truncate(1000);
        w.put(name, &bytes);
    }
}

/// The reason why the one input asked for could not be used.
fn unresolved(store: &Store) -> Option<Unresolved> {
    match authorize(store, &["source"]) {
        Ok(_) => None,
        Err(refusal) => refusal.decisions()[0].unresolved,
    }
}

/// Why `source` gives no order, if it gives none. For a mistake in the store, the core
/// is not asked at all.
fn outcome(store: &Store) -> Option<String> {
    let refusal = authorize(store, &["source"]).err()?;
    Some(match refusal.why() {
        Why::Store(why) => {
            assert!(refusal.decisions().is_empty());
            format!("{why:?}")
        }
        _ => format!("{:?}", refusal.decisions()[0].unresolved.unwrap()),
    })
}

fn of_zcage() -> Option<String> {
    Some(r#"Forbidden([OfZcage("source")])"#.to_owned())
}

#[test]
fn a_resource_that_touches_a_folder_of_zcage_is_refused() {
    let w = World::new("touches");
    let installed = ["etc/zcage", "opt/zcage", "run/zcage", "var/lib/zcage"];
    for folder in installed {
        fs::create_dir_all(w.0.join(folder).join("inner")).unwrap();
    }
    let inner = format!("{STORE}/inner");
    fs::create_dir(w.0.join(&inner)).unwrap();
    let mut places = vec![
        "",
        "home",
        "home/ada",
        "home/ada/.config",
        STORE,
        &inner,
        "etc",
        "opt",
        "run",
        "var",
        "var/lib",
    ];
    let inside = installed.map(|folder| format!("{folder}/inner"));
    places.extend(installed);
    places.extend(inside.iter().map(String::as_str));
    for place in places {
        w.put(
            "resources.json",
            w.resources(&[("source", place)]).as_bytes(),
        );
        let why = outcome(&w.load().unwrap());
        assert_eq!(why, of_zcage(), "{place:?}");
    }
    // The user may not enter this one, and it still counts.
    w.mode("var/lib/zcage", 0);
    w.put(
        "resources.json",
        w.resources(&[("source", "var")]).as_bytes(),
    );
    assert_eq!(outcome(&w.load().unwrap()), of_zcage());
    w.mode("var/lib/zcage", 0o755);
    fs::create_dir(w.0.join("home/ada/project")).unwrap();
    for place in ["work/source", "work", "home/ada/project"] {
        w.put(
            "resources.json",
            w.resources(&[("source", place)]).as_bytes(),
        );
        assert_eq!(outcome(&w.load().unwrap()), None, "{place}");
    }
}

/// What counts is where the folder really is. The user may not be allowed into it.
#[test]
fn a_folder_that_holds_an_installed_one_behind_a_link_is_refused() {
    for mode in [0o755, 0] {
        let w = World::new(&format!("linked-{mode}"));
        for folder in ["opt", "srv/deep/zcage/bin", "srv/other", "var/moved/zcage"] {
            fs::create_dir_all(w.0.join(folder)).unwrap();
        }
        // One is a link itself, and one lies in a linked folder.
        symlink(w.0.join("srv/deep/zcage"), w.0.join("opt/zcage")).unwrap();
        symlink("moved", w.0.join("var/lib")).unwrap();
        let mut found = Vec::new();
        for place in [
            "srv",
            "srv/deep",
            "srv/deep/zcage",
            "srv/deep/zcage/bin",
            "opt",
        ] {
            w.put(
                "resources.json",
                w.resources(&[("source", place)]).as_bytes(),
            );
            w.mode("srv/deep/zcage", mode);
            found.push((place, outcome(&w.load().unwrap())));
            w.mode("srv/deep/zcage", 0o755);
        }
        // With mode 0 the user cannot get to `bin` either.
        let refused = |place| (place, of_zcage());
        let mut expected = [
            "srv",
            "srv/deep",
            "srv/deep/zcage",
            "srv/deep/zcage/bin",
            "opt",
        ]
        .map(refused);
        if mode == 0 {
            expected[2].1 = Some("Unavailable".into());
            expected[3].1 = Some("Unavailable".into());
        }
        assert_eq!(found, expected, "{mode:o}");
        for (place, why) in [
            ("var/moved", of_zcage()),
            ("var/moved/zcage", of_zcage()),
            ("srv/other", None),
        ] {
            w.put(
                "resources.json",
                w.resources(&[("source", place)]).as_bytes(),
            );
            assert_eq!(outcome(&w.load().unwrap()), why, "{place}");
        }
    }
    // Nobody can say where this one will be.
    let w = World::new("dangling");
    fs::create_dir(w.0.join("opt")).unwrap();
    symlink("/not/there", w.0.join("opt/zcage")).unwrap();
    assert_eq!(w.refused(), ("/opt/zcage".into(), Fault::Missing));
}

/// Otherwise an input would contain zcage as soon as somebody installs it.
#[test]
fn a_folder_that_zcage_will_be_installed_in_is_refused_before_that() {
    let w = World::new("later");
    for folder in ["etc", "opt/other", "var/log"] {
        fs::create_dir_all(w.0.join(folder)).unwrap();
    }
    let refused = of_zcage();
    // There is no `/var/lib` and no `/run` yet.
    for (place, why) in [
        ("etc", &refused),
        ("opt", &refused),
        ("var", &refused),
        ("opt/other", &None),
        ("var/log", &None),
    ] {
        w.put(
            "resources.json",
            w.resources(&[("source", place)]).as_bytes(),
        );
        assert_eq!(&outcome(&w.load().unwrap()), why, "{place}");
    }
}

/// What is denied under one name must not be readable under another.
#[test]
fn an_input_that_holds_another_resource_is_refused() {
    let w = World::new("holds");
    for folder in ["work/source/deep/secret", "work/source-2/deep"] {
        fs::create_dir_all(w.0.join(folder)).unwrap();
    }
    let holds =
        Some(r#"Forbidden([HoldsAnother { input: "source", other: "output" }])"#.to_owned());
    let put = |output| {
        let all = w.resources(&[SOURCE, ("output", output)]);
        w.put("resources.json", all.as_bytes());
        outcome(&w.load().unwrap())
    };
    for allowed in ["work/output", "work/source-2", "work/source-2/deep", "work"] {
        // In the last one, the input is the smaller of the two.
        assert_eq!(put(allowed), None, "{allowed}");
    }
    assert_eq!(put("work/source/deep/secret"), holds);
    assert_eq!(put("work/source/deep"), holds);

    // The inner one is made again, then not there at all.
    let inner = w.0.join("work/source/deep");
    fs::rename(&inner, w.0.join("work/moved")).unwrap();
    fs::create_dir(&inner).unwrap();
    assert_eq!(outcome(&w.load().unwrap()), holds);
    fs::remove_dir(&inner).unwrap();
    assert_eq!(outcome(&w.load().unwrap()), holds);
    fs::rename(w.0.join("work/moved"), &inner).unwrap();

    // By another path to it, which could not be an input itself.
    symlink(&inner, w.0.join("work/link")).unwrap();
    assert_eq!(put("work/link/secret"), holds);
}

/// It is a mistake in the store, so an input that a launch could do without refuses it
/// too. One that nobody asks for does not.
#[test]
fn a_forbidden_input_refuses_the_launch_also_if_it_is_optional() {
    let w = World::new("optional");
    fs::create_dir_all(w.0.join("work/notes/deep")).unwrap();
    fs::create_dir_all(w.0.join("opt/zcage")).unwrap();
    let of_zcage = |name: &str| Forbidden::OfZcage(name.into());
    let holds = |input: &str| Forbidden::HoldsAnother {
        input: input.into(),
        other: "output".into(),
    };
    let both = ["source", "notes"];
    for (source, notes, why) in [
        ("work/source", "opt/zcage", vec![of_zcage("notes")]),
        ("work/source", "work/notes", vec![holds("notes")]),
        // All mistakes at once.
        (
            "opt",
            "work/notes",
            vec![of_zcage("source"), holds("notes")],
        ),
    ] {
        let named = [
            ("source", source),
            ("output", "work/notes/deep"),
            ("notes", notes),
        ];
        w.put("resources.json", w.resources(&named).as_bytes());
        let store = w.load().unwrap();
        // Nothing is decided, also not about a good one that comes first.
        let refusal = authorize(&store, &both).unwrap_err();
        assert_eq!(refusal.why(), &Why::Store(StoreError::Forbidden(why)));
        assert!(refusal.decisions().is_empty());
        if source == "work/source" {
            assert!(authorize(&store, &["source"]).is_ok());
        }
    }
    let named = [("source", "opt"), ("output", "opt/zcage")];
    w.put("resources.json", w.resources(&named).as_bytes());
    let refusal = authorize(&w.load().unwrap(), &["source"]).unwrap_err();
    let two = vec![of_zcage("source"), holds("source")];
    assert_eq!(refusal.why(), &Why::Store(StoreError::Forbidden(two)));
}

/// SEC-PLAT-002: the refusal names all that is wrong with the inputs.
#[test]
fn too_many_rules_are_named_with_the_other_mistakes() {
    let w = World::new("rules");
    fs::create_dir_all(w.0.join("opt/zcage")).unwrap();
    let named = [
        ("source", "work/source"),
        ("output", "work/output"),
        ("notes", "opt/zcage"),
    ];
    w.put("resources.json", w.resources(&named).as_bytes());
    let rule = |n: usize| {
        format!(
            r#"{{"id":"r{n}","subject":"builder","resource":{{"kind":"file_tree","name":"source"}},"allow":["read"]}}"#
        )
    };
    let rules: Vec<_> = (0..=RULES_MAX).map(rule).collect();
    let rules = rules.join(",");
    let policy = format!(r#"{{"format":"zcage.policy/v1alpha1","rules":[{rules}]}}"#);
    w.put("policy.json", policy.as_bytes());
    let store = w.load().unwrap();
    let many = Forbidden::TooManyRules(RULES_MAX + 1);
    for (inputs, why) in [
        (&["source"][..], vec![many.clone()]),
        (
            &["source", "notes"],
            vec![Forbidden::OfZcage("notes".into()), many],
        ),
    ] {
        let refusal = authorize(&store, inputs).unwrap_err();
        assert_eq!(refusal.why(), &Why::Store(StoreError::Forbidden(why)));
        assert!(refusal.decisions().is_empty());
    }
    // It is refused before a folder is looked at, so its mistakes are not named.
    let more: Vec<_> = (0..INPUTS_MAX - 1).map(|n| format!("i{n}")).collect();
    let mut inputs = vec!["source", "notes"];
    inputs.extend(more.iter().map(String::as_str));
    let refusal = authorize(&store, &inputs).unwrap_err();
    assert_eq!(refusal.why(), &Why::TooManyInputs(INPUTS_MAX + 1));
    assert!(refusal.decisions().is_empty());
}

/// A policy may have rules for each profile of the file.
#[test]
fn a_rule_for_another_profile_loads_and_gives_this_one_nothing() {
    let w = World::new("reviewer");
    let policy = String::from_utf8(fixture("accept/read-source.json")).unwrap();
    let (builder, reviewer) = (r#""builder""#, r#""reviewer""#);
    assert!(policy.contains(builder));
    w.put("policy.json", policy.replace(builder, reviewer).as_bytes());
    let refusal = authorize(&w.load().unwrap(), &["source"]).unwrap_err();
    assert_eq!(refusal.why(), &Why::Denied("source".into()));
    // The owner chooses the other one.
    let other = PROFILES.replace(r#""use":"builder""#, r#""use":"reviewer""#);
    w.put("profiles.json", other.as_bytes());
    let store = w.load().unwrap();
    assert_eq!((store.profile(), store.limits().wall_ms), ("reviewer", 5));
    assert!(authorize(&store, &["source"]).is_ok());
}

/// SEC-ISO-001: nothing takes the place of a backend that is not there.
#[test]
fn a_profile_with_another_backend_gets_no_order() {
    let w = World::new("backend");
    let named = |json: &str| {
        let member = format!(r#""name":"builder","backend":{json},"#);
        let changed = PROFILES.replacen(r#""name":"builder","#, &member, 1);
        assert_ne!(changed, PROFILES);
        w.put("profiles.json", changed.as_bytes());
        w.load()
    };
    let store = named(r#""gvisor""#).unwrap();
    assert_eq!(store.other_backend(), None);
    assert!(authorize(&store, &["source"]).is_ok());
    for other in ["runc", "none", "auto", "gVisor", "gvisor.", "kata"] {
        let store = named(&format!("{other:?}")).unwrap();
        assert_eq!(store.other_backend(), Some(other));
        // It is the first thing that is said, also if no input could be granted.
        for input in ["source", "nowhere"] {
            let refusal = authorize(&store, &[input]).unwrap_err();
            assert_eq!(refusal.why(), &Why::Backend(other.into()));
            // The core was asked nothing.
            assert!(refusal.decisions().is_empty());
        }
    }
    for wrong in ["null", "1", "[]", r#""""#, r#""a b""#, r#"["gvisor"]"#] {
        assert!(named(wrong).is_err(), "{wrong}");
    }
}

/// ext4 gives a new folder the device and inode of the one that was just deleted.
#[test]
fn a_folder_that_was_made_again_is_not_the_chosen_one() {
    let w = World::new("again");
    let store = w.load().unwrap();
    let folder = w.0.join("work/source");
    let numbers = || {
        let facts = fs::metadata(&folder).unwrap();
        (facts.dev(), facts.ino())
    };
    let chosen = numbers();
    sleep(Duration::from_millis(1100));
    fs::remove_dir(&folder).unwrap();
    fs::create_dir(&folder).unwrap();
    println!("the same device and inode: {}", chosen == numbers());
    assert_eq!(unresolved(&store), Some(Unresolved::Replaced));
}

#[test]
fn each_of_the_three_numbers_counts() {
    let w = World::new("numbers");
    let good = fs::read_to_string(w.store("resources.json")).unwrap();
    for name in ["device", "inode", "created"] {
        let from = format!("\"{name}\":");
        w.put(
            "resources.json",
            good.replacen(&from, &format!("{from}1"), 1).as_bytes(),
        );
        assert_eq!(
            unresolved(&w.load().unwrap()),
            Some(Unresolved::Replaced),
            "{name}"
        );
    }
}

/// Runs this test's program again with variables that name a folder with good stores.
#[test]
fn no_variable_chooses_the_place() {
    let say = || match Store::load() {
        Ok(store) => format!("loaded {}", store.profile()),
        Err(why) => format!("{why:?}"),
    };
    if std::env::var_os("ZCAGE_TEST_SAYS").is_some() {
        println!("says {}", say());
        return;
    }
    let w = World::new("variables");
    let home = w.0.join("home/ada");
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "no_variable_chooses_the_place", "--nocapture"])
        .env("ZCAGE_TEST_SAYS", "1")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_CONFIG_DIRS", home.join(".config"))
        .env("ZCAGE_CONFIG", home.join(".config/zcage"))
        .env("USER", "ada")
        .output()
        .unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    assert!(out.contains(&format!("says {}", say())), "{out}");
    assert!(!out.contains("builder"), "{out}");
}

//! SEC-GOV-005, SEC-PLAT-003: `packaging/admin-install.toml` has everything that an
//! installation adds and nothing else. It is compared here with what it was made from:
//! the reviewed list of files, the units themselves and the programs that we build.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use zcage_artifacts::{Artifact, Cpu, LIST, List};
use zcage_install::entries::{ACCOUNTS, AFTER_JOIN, ENTRIES, FROM_OTHERS, MEMBER_SOCKET, MEMBERS};
use zcage_install::{
    CPUS, Kept, Kind, Line, What, all, downloads, member_commands, problems, toml,
};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn file() -> String {
    let text = fs::read_to_string(repository().join("packaging/admin-install.toml")).unwrap();
    text.replace("\r\n", "\n")
}

/// The kind of each table and what it says, read without the code that wrote it.
fn tables(text: &str) -> Vec<(String, BTreeMap<String, String>)> {
    let mut tables = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if let Some(kind) = line.strip_prefix("[[").and_then(|l| l.strip_suffix("]]")) {
            tables.push((kind.to_owned(), BTreeMap::new()));
            continue;
        }
        // The one comment that stands behind a value, on the path of what is data.
        let (line, data) = match line.strip_suffix("  # data") {
            Some(line) => (line, true),
            None => (line, false),
        };
        let (key, value) = line.split_once(" = ").unwrap();
        // It is not a key: whoever reads the file may refuse one that it doesn't know.
        assert!(key != "data" && (!data || key == "path"), "{line}");
        let value = value.trim_matches(['[', ']']);
        let bare = value.trim_matches('"');
        assert!(
            !bare.contains(['"', '\\']) && !bare.chars().any(char::is_control),
            "{line}"
        );
        let table = &mut tables.last_mut().unwrap().1;
        if data {
            table.insert("data".to_owned(), "true".to_owned());
        }
        assert!(
            table.insert(key.to_owned(), bare.to_owned()).is_none(),
            "{line}"
        );
    }
    tables
}

/// One value of each table of this kind.
fn each(kind: &str, key: &str) -> Vec<String> {
    let tables = tables(&file());
    let of_kind = tables.iter().filter(|(k, _)| k == kind);
    of_kind.map(|(_, table)| table[key].clone()).collect()
}

fn set<T: Ord>(items: impl IntoIterator<Item = T>) -> BTreeSet<T> {
    items.into_iter().collect()
}

#[test]
fn the_file_is_what_the_program_prints() {
    let same = file() == toml(&LIST).unwrap();
    assert!(same, "write it again, as its first lines say");
}

/// Whoever takes zcage away by hand has to see what stays.
#[test]
fn the_file_marks_the_data_and_names_what_else_is_made() {
    let marked = tables(&file()).into_iter();
    let marked = marked.filter(|(_, table)| table.get("data").is_some_and(|d| d == "true"));
    let marked = set(marked.map(|(_, table)| table["path"].clone()));
    let kept = ENTRIES.iter().filter(|line| line.4 == Kept::Yes);
    assert_eq!(marked, set(kept.map(|line| line.0.to_owned())));
    let text = file();
    let head: Vec<&str> = text.lines().take_while(|l| !l.starts_with('[')).collect();
    for made in [
        "begun",
        ".begun",
        ".zcage-<random>",
        "multi-user.target.wants",
    ] {
        assert!(head.iter().any(|line| line.contains(made)), "{made}");
    }
}

/// **The number grows when the list does.** A program goes on with a killed command only
/// if it has the number of the record, so two lists must not share one that was released.
/// If this fails: raise `NUMBER` in `entries.rs` and add its digest here. Only for a list
/// that was never released may the digest of the same number be replaced.
///
/// On Linux only, where the crate has `sha2`. The list is the same everywhere.
#[cfg(target_os = "linux")]
#[test]
fn the_number_of_the_list_goes_with_what_is_on_it() {
    use sha2::{Digest, Sha256};
    use zcage_install::entries::NUMBER;

    const LISTS: &[(u32, &str)] = &[(
        1,
        "ea4eb28fc6adf911c7f53bd77bb9185c91be2164b0c03e1753cefb96cf4e71b6",
    )];
    let body = toml(&LIST).unwrap();
    let body: Vec<&str> = body.lines().filter(|l| !l.starts_with('#')).collect();
    // The file has no owner or mode of a path.
    let text = format!("{ENTRIES:?}\n{}", body.join("\n"));
    let digest = Sha256::digest(text.as_bytes());
    let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(LISTS.last(), Some(&(NUMBER, digest.as_str())));
}

#[test]
fn the_list_keeps_its_own_rules() {
    assert_eq!(problems(ENTRIES), Vec::<String>::new());
    // Nothing is there twice, also not together with the files of others.
    for cpu in CPUS {
        all(ENTRIES, &LIST, cpu).unwrap();
    }
}

/// Both directions: every file of the reviewed list, with its digest and its download,
/// and no other.
#[test]
fn it_has_exactly_the_accepted_files_of_others() {
    let mut wanted = BTreeSet::new();
    let mut folders = BTreeSet::new();
    for (cpu, target) in [(Cpu::Arm64, "linux-arm64"), (Cpu::X86_64, "linux-x86_64")] {
        for (name, top) in [
            ("gvisor", "/opt/zcage/gvisor"),
            ("image", "/opt/zcage/image/preview-1"),
        ] {
            let artifact: &Artifact = LIST.accepted(name, cpu).unwrap();
            let below = artifact.all_folders();
            let below = below.iter().map(|f| format!("{top}/{f}"));
            let all = below.chain([top.to_owned()]);
            folders.extend(all.map(|path| (path, target)));
            for a in artifact.archives {
                let from = [target, a.from, a.sha256].map(str::to_owned);
                for (path, digest, _) in a.files {
                    wanted.insert((from.clone(), format!("{top}/{path}"), digest.to_string()));
                }
            }
        }
    }
    let mut found = BTreeSet::new();
    let mut from = None;
    let (mut names, mut mirrored) = (Vec::new(), 0);
    for (kind, table) in tables(&file()) {
        match kind.as_str() {
            "download" => {
                let name = table["name"].clone();
                assert!(table["url"].ends_with(&format!("/{name}")));
                // Only Ubuntu's packages have a second address, and it names the same file.
                let ubuntu = table["url"].starts_with("https://snapshot.ubuntu.com/");
                let files = "https://launchpad.net/ubuntu/+archive/primary/+files";
                let mirrors = ubuntu.then(|| format!("{files}/{name}"));
                assert_eq!(table.get("mirrors"), mirrors.as_ref());
                mirrored += usize::from(ubuntu);
                names.push(name);
                from = Some(["targets", "url", "sha256"].map(|key| table[key].clone()));
            }
            "download.file" => {
                let from = from.clone().unwrap();
                let new = found.insert((from, table["path"].clone(), table["sha256"].clone()));
                assert!(new, "{table:?}");
            }
            _ => {}
        }
    }
    assert_eq!(found, wanted);
    assert!(found.len() > 100);
    assert_eq!((names.len(), mirrored), (52, 50));
    assert_eq!(
        set(&names).len(),
        names.len(),
        "two downloads have one name"
    );

    let ours = ENTRIES.iter().filter(|line| line.1 == Kind::Folder);
    let both = ["linux-arm64", "linux-x86_64"];
    folders.extend(ours.flat_map(|line| both.map(|target| (line.0.to_owned(), target))));
    // One that a single CPU has must say so, or the other would miss it.
    let mut listed = Vec::new();
    for (_, table) in tables(&file()).iter().filter(|(kind, _)| kind == "folder") {
        let named = table.get("targets");
        let has = |target: &&str| named.is_none_or(|named| named == target);
        listed.extend(
            both.into_iter()
                .filter(has)
                .map(|t| (table["path"].clone(), t)),
        );
    }
    assert_eq!(set(listed.clone()), folders);
    assert_eq!(listed.len(), folders.len());
    let of_one = folders.iter().filter(|(path, target)| {
        let other = both.iter().find(|other| *other != target).unwrap();
        !folders.contains(&(path.clone(), *other))
    });
    let of_one: Vec<_> = of_one
        .map(|(path, _)| path.rsplit_once("/preview-1/").unwrap().1)
        .collect();
    let libraries = [
        "lib",
        "lib64",
        "usr/lib/aarch64-linux-gnu",
        "usr/lib/x86_64-linux-gnu",
    ];
    assert_eq!(of_one, libraries);
}

/// Each unit of `packaging/units` with its text.
fn units() -> BTreeMap<String, String> {
    let folder = repository().join("packaging/units");
    let mut units = BTreeMap::new();
    for entry in fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        let text = fs::read_to_string(entry.path()).unwrap();
        units.insert(entry.file_name().into_string().unwrap(), text);
    }
    units
}

/// The settings of a unit, without its sections.
fn settings(unit: &str) -> Vec<(&str, &str)> {
    unit.lines().filter_map(|l| l.split_once('=')).collect()
}

/// What the units name is on the list, and each unit is there.
#[test]
fn it_agrees_with_the_units() {
    let units = units();
    let names: BTreeSet<String> = units.keys().cloned().collect();
    // What the list has to say of units, from their files.
    let mut listed_units = BTreeSet::new();
    let (mut links, mut sockets) = (BTreeSet::new(), BTreeSet::new());
    let mut mentioned = BTreeSet::new();
    let programs = set(ENTRIES.iter().filter(|l| l.1 == Kind::Program).map(|l| l.0));
    let kind_of = |path: &str| ENTRIES.iter().find(|l| l.0 == path).map(|l| l.1);
    for (name, text) in &units {
        let place = format!("/etc/systemd/system/{name}");
        let settings = settings(text);
        let of = |key: &str| settings.iter().find(|s| s.0 == key).map(|s| s.1);
        // One that somebody else starts for each connection stands for no installation.
        let standing = !name.contains('@');
        assert_eq!(kind_of(&place), Some(Kind::Unit { standing }), "{name}");
        listed_units.insert((name.clone(), standing.to_string()));
        for (key, value) in &settings {
            let mut words = value.split(' ');
            match *key {
                "WantedBy" => {
                    links.insert((
                        format!("/etc/systemd/system/{value}.wants/{name}"),
                        place.clone(),
                    ));
                }
                // One for each member, in a folder whose content nobody can list before.
                "ListenStream" if value.contains('%') => {
                    let (folder, file) = value.rsplit_once('/').unwrap();
                    assert_eq!(file, "%i.sock", "{name}");
                    assert_eq!(kind_of(folder), Some(Kind::Data), "{name}");
                    assert_eq!((of("SocketUser"), standing), (Some("%i"), false), "{name}");
                    assert_eq!(of("SocketMode"), Some("0600"), "{name}");
                    // The same two of one member, whose number is `{uid}` there.
                    let member = |value: &str| value.replace("%i", "{uid}");
                    let who =
                        ["SocketUser", "SocketGroup", "SocketMode"].map(|k| member(of(k).unwrap()));
                    sockets.insert((member(value), who));
                    listed_units.insert((name.replace('@', "@{uid}"), true.to_string()));
                }
                "ListenStream" => {
                    let who = ["SocketUser", "SocketGroup", "SocketMode"]
                        .map(|k| of(k).unwrap().to_owned());
                    sockets.insert((value.to_string(), who));
                }
                "ExecStart" | "ExecStopPost" | "ExecStartPost" | "ExecReload" => {
                    assert!(programs.contains(words.next().unwrap()), "{name}: {value}");
                    for path in words.filter(|w| w.starts_with('/')) {
                        let known = matches!(kind_of(path), Some(Kind::Data | Kind::Socket));
                        assert!(known, "{name}: {path}");
                    }
                }
                "ReadWritePaths" => {
                    assert!(
                        words.all(|w| kind_of(w) == Some(Kind::Data)),
                        "{name}: {value}"
                    );
                }
                "User" | "Group" => assert!(ACCOUNTS.contains(value), "{name}: {value}"),
                "SocketUser" => assert!(*value == "root" || *value == "%i" && !standing),
                "SocketGroup" => assert!(["root", MEMBERS].contains(value), "{name}: {value}"),
                "Requires" | "Wants" | "After" | "BindsTo" | "Slice" | "Sockets" | "Service" => {
                    let ours = words.filter(|w| w.starts_with("zcage"));
                    mentioned.extend(ours.map(str::to_owned));
                }
                _ => {}
            }
        }
    }
    let links_of_units = links
        .iter()
        .map(|(path, target)| (path.clone(), target.clone()));
    let of_program = (
        "/usr/local/bin/zcage".to_owned(),
        "/opt/zcage/zcage".to_owned(),
    );
    let listed = each("link", "path").into_iter().zip(each("link", "target"));
    assert_eq!(set(listed), set(links_of_units.chain([of_program])));
    let found = tables(&file())
        .into_iter()
        .filter(|(kind, _)| kind == "socket");
    let found = found.map(|(_, t)| {
        (
            t["path"].clone(),
            ["owner", "group", "mode"].map(|k| t[k].clone()),
        )
    });
    assert_eq!(set(found), sockets);
    let found = each("unit", "name").into_iter();
    let found: Vec<_> = found.zip(each("unit", "standing")).collect();
    assert_eq!(found.len(), listed_units.len());
    assert_eq!(set(found), listed_units);
    let missing: Vec<&String> = mentioned.difference(&names).collect();
    assert_eq!(missing, Vec::<&String>::new());
}

/// SEC-GOV-005: whoever reads the file refuses all of it for a key that it doesn't know,
/// and a group has a name and nothing else. So the command after joining isn't a key.
#[test]
fn the_file_says_of_a_group_only_its_name() {
    let tables = tables(&file());
    let groups = tables.iter().filter(|(kind, _)| kind == "group");
    let keys: Vec<Vec<&String>> = groups.map(|(_, table)| table.keys().collect()).collect();
    assert_eq!(keys, vec![vec!["name"]; 3]);
    // One comment names it, for whoever wonders where `{uid}` comes from.
    let after = AFTER_JOIN.join(" ");
    let text = file();
    let named: Vec<&str> = text.lines().filter(|l| l.contains(&after)).collect();
    assert_eq!(named.len(), 1);
    assert!(named[0].starts_with("# `{uid}` "), "{}", named[0]);
}

/// SEC-GOV-005: what `install` is to print and what the design's page says are the same
/// commands, word for word.
#[test]
fn the_commands_for_a_member_are_those_of_the_design() {
    let printed = member_commands();
    let printed: Vec<&str> = printed
        .lines()
        .map(|line| line.split_once(": ").unwrap().1)
        .collect();
    let after = AFTER_JOIN.join(" ");
    let wanted = [
        "usermod --append --groups zcage <name>",
        "gpasswd --delete <name> zcage",
        &after,
    ];
    assert_eq!(printed, wanted);
    let page = repository().join("docs/design/zb-m1-artifacts.md");
    let page = fs::read_to_string(page).unwrap();
    let (_, part) = page
        .split_once("**The administrator adds the members.**")
        .unwrap();
    let (_, part) = part.split_once("```sh").unwrap();
    let (block, _) = part.split_once("```").unwrap();
    let written = block.lines().map(str::trim).filter(|l| !l.is_empty());
    assert_eq!(written.collect::<Vec<_>>(), printed);
}

/// The command after joining reloads the unit that makes the members' sockets, which ends
/// by itself well within the five minutes that whoever runs the command waits.
#[test]
fn the_command_after_joining_makes_the_members_sockets() {
    let [program, word, name] = AFTER_JOIN;
    assert_eq!([program, word], ["systemctl", "reload"]);
    let units = units();
    let unit = settings(&units[name]);
    let of = |key: &str| unit.iter().find(|s| s.0 == key).map(|s| s.1);
    assert_eq!(of("ExecReload"), Some("/opt/zcage/zcage-helper sockets"));
    assert_eq!(of("ExecReload"), of("ExecStart"));
    // systemd ends a reload after this long too.
    let seconds: u32 = of("TimeoutStartSec").unwrap().parse().unwrap();
    assert!(seconds < 5 * 60);
}

/// The two entries of a member are for whoever reads the file. The installer's steps go
/// by `ENTRIES`, where nothing has `{uid}`, and such a path would break a rule of it.
#[test]
fn nothing_that_the_installer_makes_has_a_members_number_to_fill_in() {
    for cpu in CPUS {
        let all = all(ENTRIES, &LIST, cpu).unwrap();
        assert!(all.keys().all(|path| !path.contains(['{', '}'])));
    }
    let line: Line = (MEMBER_SOCKET.0, Kind::Socket, "root:root", 0o600, Kept::No);
    let wanted = format!("{}: not a plain absolute path", MEMBER_SOCKET.0);
    assert!(problems(&[line]).contains(&wanted));
}

/// SEC-AUTH-002: each member owns their socket, so what is above it is root's and only
/// root can write to it. systemd makes those folders for a socket, and `zcage-helper
/// recover` makes the members' folder, with a mode that `zcage-helper`'s own tests hold.
#[test]
fn only_root_can_change_a_folder_above_a_members_socket() {
    let path = MEMBER_SOCKET.0;
    let above = path.match_indices('/').skip(1).map(|(at, _)| &path[..at]);
    let above: Vec<&str> = above.collect();
    assert_eq!(above, ["/run", "/run/zcage", "/run/zcage/helper"]);
    for folder in &above[1..] {
        let line = ENTRIES.iter().find(|line| line.0 == *folder).unwrap();
        assert_eq!((line.2, line.3 & 0o022), ("root:root", 0), "{folder}");
    }

    let units = units();
    let recover = "ExecStart=/opt/zcage/zcage-helper recover";
    assert!(units["zcage-recover.service"].lines().any(|l| l == recover));
    let mut makers = 0;
    for (name, text) in &units {
        let unit = settings(text);
        let listens = |s: &(&str, &str)| s.0 == "ListenStream" && s.1.starts_with("/run/zcage/");
        let socket = unit.iter().any(listens);
        if !socket && name != "zcage-recover.service" {
            continue;
        }
        makers += 1;
        for (key, value) in unit {
            match key {
                // It would make the folders somebody else's than root's.
                "User" | "Group" | "DynamicUser" => panic!("{name}: {key}={value}"),
                // systemd gives a folder above a socket 0755 unless the unit says more.
                "DirectoryMode" => {
                    let mode = u32::from_str_radix(value, 8).unwrap();
                    assert_eq!(mode & 0o022, 0, "{name}");
                }
                _ => {}
            }
        }
    }
    // The members' socket, the collector's two and the recovery.
    assert_eq!(makers, 4);
}

#[test]
fn each_program_is_one_that_we_build() {
    let mut built = BTreeSet::new();
    for entry in fs::read_dir(repository().join("crates")).unwrap() {
        let folder = entry.unwrap().path();
        let text = fs::read_to_string(folder.join("Cargo.toml")).unwrap();
        // The program of a crate has its name, and the others say theirs.
        if folder.join("src/main.rs").is_file() {
            built.insert(folder.file_name().unwrap().to_str().unwrap().to_owned());
        }
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if line == "[[bin]]" {
                let name = lines.next().unwrap().strip_prefix("name = ").unwrap();
                built.insert(name.trim_matches('"').to_owned());
            }
        }
        let more = fs::read_dir(folder.join("src/bin"))
            .into_iter()
            .flatten()
            .flatten();
        built.extend(more.map(|f| f.path().file_stem().unwrap().to_str().unwrap().to_owned()));
    }
    for line in ENTRIES.iter().filter(|line| line.1 == Kind::Program) {
        let name = line.0.strip_prefix("/opt/zcage/").unwrap();
        assert!(built.contains(name), "{name}: {built:?}");
        assert!(!name.contains("test") && !name.contains("probe"));
    }
}

/// The table of the design's page was written by hand, with each path, owner and mode.
#[test]
fn it_agrees_with_the_table_of_the_design() {
    let page = repository().join("docs/design/zb-m1-artifacts.md");
    let page = fs::read_to_string(page).unwrap();
    let (_, part) = page.split_once("\n## 6. ").unwrap();
    let rows = part.lines().skip_while(|l| !l.starts_with("| Path |"));
    let mut written = BTreeSet::new();
    for row in rows.skip(2).take_while(|l| l.starts_with('|')) {
        let cells: Vec<&str> = row.trim_matches('|').split('|').map(str::trim).collect();
        // A name without the folder is beside the first path.
        let names: Vec<&str> = cells[0].split('`').skip(1).step_by(2).collect();
        let beside = names[0].rsplit_once('/').unwrap().0;
        // Links have no owner there.
        let (owner, mode) = cells[2].split_once(", ").unwrap_or(("root", "0777"));
        let owner = owner.trim_matches('`');
        let owner = match owner.contains(':') {
            true => owner.to_owned(),
            false => format!("{owner}:{owner}"),
        };
        let mode = u32::from_str_radix(&mode[..4], 8).unwrap();
        for name in names {
            let path = match name.starts_with('/') {
                true => name.to_owned(),
                false => format!("{beside}/{name}"),
            };
            assert!(written.insert((path, owner.clone(), mode)), "{name}");
        }
    }
    // These two are from others.
    for path in ["/opt/zcage/gvisor", "/opt/zcage/image/preview-1"] {
        let there = (path.to_owned(), "root:root".to_owned(), 0o755);
        assert!(written.remove(&there), "{path}");
    }
    let listed = ENTRIES
        .iter()
        .map(|l| (l.0.to_owned(), l.2.to_owned(), l.3));
    assert_eq!(set(listed), written);
}

#[test]
fn nothing_of_ours_lies_on_a_file_of_others() {
    let line: Line = (
        "/opt/zcage/gvisor/runsc",
        Kind::Program,
        "root:root",
        0o755,
        Kept::No,
    );
    let both = all(&[line], &LIST, Cpu::Arm64).unwrap_err();
    assert_eq!(both, "/opt/zcage/gvisor/runsc is there twice");
}

#[test]
fn an_uninstall_keeps_the_data_and_nothing_that_runs() {
    let kept = ENTRIES.iter().filter(|line| line.4 == Kept::Yes);
    let kept = set(kept.map(|line| line.0));
    let data = [
        "installed",
        "launches",
        "store",
        "store/audit",
        "store/evidence",
        "keys",
        "usage",
        "old",
    ];
    let data = data.map(|name| format!("/var/lib/zcage/{name}"));
    let mut wanted = set(data.iter().map(String::as_str));
    wanted.extend(["/var/lib/zcage", "/etc/zcage"]);
    wanted.extend(["/etc/zcage/limits.json", "/etc/zcage/audit.json"]);
    assert_eq!(kept, wanted);
}

#[test]
fn a_folder_comes_before_what_is_in_it() {
    for cpu in CPUS {
        let all = all(ENTRIES, &LIST, cpu).unwrap();
        let paths: Vec<&String> = all.keys().collect();
        for (at, path) in paths.iter().enumerate() {
            let inside = format!("{path}/");
            assert!(
                !paths[..at].iter().any(|p| p.starts_with(&inside)),
                "{path}"
            );
        }
        let programs = all.values().filter(|w| matches!(w, What::FileOfOthers(..)));
        assert!(programs.count() > 50);
    }
}

/// Each rule, broken by one line.
#[test]
fn a_list_that_breaks_a_rule_is_found_out() {
    use Kept::{No, Yes};
    let folder: Line = ("/opt/a", Kind::Folder, "root:root", 0o755, No);
    let program: Line = ("/opt/a/b", Kind::Program, "root:root", 0o755, No);
    assert_eq!(problems(&[folder, program]), Vec::<String>::new());
    let data = Kind::Data;
    let unit = Kind::Unit { standing: true };
    let elsewhere = "no listed folder before it holds it";
    let writable = "others can write to it";
    let not_root = "only data may belong to somebody else than root";
    let not_kept = "kept in a folder that is not kept";
    let leads_away = "a link to something that is not on the list";
    let owner = "an owner that is not on the list";
    let unit_place = "a unit in another place, or no unit there";
    for (line, wrong) in [
        (
            ("/opt/a/../b", Kind::Program, "root:root", 0o755, No),
            "not a plain absolute path",
        ),
        (
            ("/opt/a/b\"", Kind::Program, "root:root", 0o755, No),
            "not a plain absolute path",
        ),
        (
            ("opt/a", Kind::Program, "root:root", 0o755, No),
            "not a plain absolute path",
        ),
        (
            ("/etc", Kind::Folder, "root:root", 0o755, No),
            "a folder of the system",
        ),
        (("/home/a", Kind::Folder, "root:root", 0o755, No), elsewhere),
        (
            ("/opt/c/b", Kind::Program, "root:root", 0o755, No),
            elsewhere,
        ),
        (
            ("/opt/a/d/b", Kind::Program, "root:root", 0o755, No),
            elsewhere,
        ),
        (
            ("/opt/a/e", Kind::Program, "root:root", 0o775, No),
            writable,
        ),
        (("/opt/a/e", Kind::Folder, "root:root", 0o757, No), writable),
        (
            ("/opt/a/e", Kind::Socket, "root:zcage", 0o666, No),
            writable,
        ),
        (
            ("/opt/a/e", Kind::Program, "zcage-audit:root", 0o755, No),
            not_root,
        ),
        (
            ("/opt/a/e", Kind::Folder, "zcage-audit:root", 0o755, No),
            not_root,
        ),
        (("/opt/a/e", data, "somebody:root", 0o700, No), owner),
        (("/opt/a/e", data, "root:docker", 0o700, No), owner),
        (("/opt/a/e", data, "root", 0o700, No), owner),
        (("/opt/a/e", data, "root:root", 0o700, Yes), not_kept),
        (
            ("/opt/a/e", Kind::Link("/opt/x"), "root:root", 0o777, No),
            leads_away,
        ),
        (
            ("/opt/a/e", Kind::Link("/opt/a/e"), "root:root", 0o777, No),
            leads_away,
        ),
        (("/opt/a/e", unit, "root:root", 0o644, No), unit_place),
        (
            ("/etc/systemd/system/e", Kind::Text, "root:root", 0o644, No),
            unit_place,
        ),
        (program, "twice"),
    ] {
        let found = problems(&[
            folder,
            ("/opt/a/d", data, "root:root", 0o700, No),
            program,
            line,
        ]);
        let wanted = format!("{}: {wrong}", line.0);
        assert!(found.contains(&wanted), "{line:?}: {found:?}");
    }
    // A folder has to come first.
    let found = problems(&[program, folder]);
    assert_eq!(found, [format!("/opt/a/b: {elsewhere}")]);
}

/// One for each download of this CPU, and only over https, also after a redirect.
#[test]
fn what_has_to_be_fetched_is_what_the_list_names() {
    for (cpu, mirrors) in CPUS.into_iter().flat_map(|cpu| [(cpu, false), (cpu, true)]) {
        let text = downloads(&LIST, cpu, mirrors).unwrap();
        let (head, rest) = text.split_once("\n\n").unwrap();
        let options = [
            "fail",
            "location",
            "proto = \"=https\"",
            "proto-redir = \"=https\"",
        ];
        assert_eq!(head.lines().collect::<Vec<_>>(), options);
        let mut wanted = BTreeSet::new();
        for (name, ..) in FROM_OTHERS {
            for a in LIST.accepted(name, cpu).unwrap().archives {
                let file = a.from.rsplit('/').next().unwrap();
                let about = format!("# {} {}, SHA-256 {}", a.name, a.version, a.sha256);
                let second = format!("https://launchpad.net/ubuntu/+archive/primary/+files/{file}");
                let (also, from) = match (mirrors, *name == "image") {
                    (false, true) => (format!("\n# Also at {second}"), a.from),
                    (false, false) => (String::new(), a.from),
                    (true, true) => (String::new(), &*second),
                    (true, false) => continue,
                };
                let output = format!("output = \"{file}\"");
                wanted.insert(format!("{about}{also}\nurl = \"{from}\"\n{output}"));
            }
        }
        assert_eq!(
            set(rest.trim_end().split("\n\n").map(str::to_owned)),
            wanted
        );
    }
    let empty = List {
        publishers: &[],
        minimum: &[],
        artifacts: &[],
    };
    assert!(downloads(&empty, Cpu::HERE, false).is_err() && toml(&empty).is_err());
}

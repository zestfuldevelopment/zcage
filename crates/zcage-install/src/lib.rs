//! What an installation of zcage puts on a machine, and what an uninstall takes away
//! again (SEC-GOV-005, SEC-PLAT-003). **Nothing was installed with it yet.**
//!
//! There is one list. [`all`] has every file, folder, link and socket of it for one CPU,
//! and [`toml`] writes it for people and for other programs. So what is done and what is
//! said cannot differ. [`steps`] installs and uninstalls, [`real`] is the machine that they
//! work on, and [`unpack`] checks what an administrator fetched. The design is in
//! `docs/design/zb-m1-artifacts.md`.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
pub mod answers;
pub mod entries;
#[cfg(target_os = "linux")]
pub mod real;
#[cfg(target_os = "linux")]
pub mod record;
#[cfg(target_os = "linux")]
pub mod steps;
#[cfg(target_os = "linux")]
pub mod system;
#[cfg(target_os = "linux")]
pub mod tree;
#[cfg(target_os = "linux")]
pub mod unpack;

use entries::{
    ACCOUNTS, AFTER_JOIN, ENTRIES, FROM_OTHERS, IDS, IMAGE, MEMBER_SOCKET, MEMBER_UNIT, MEMBERS,
    THERE_BEFORE,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use zcage_artifacts::{Archive, Artifact, Cpu, List};

pub const CPUS: [Cpu; 2] = [Cpu::Arm64, Cpu::X86_64];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// It holds listed things and nothing else.
    Folder,
    /// Whatever is in it was made while zcage ran. No program is ever there.
    Data,
    /// We built it.
    Program,
    Text,
    /// Where it leads is on the list too.
    Link(&'static str),
    Socket,
    /// A standing unit belongs to the installation. Any other belongs to one launch
    /// or to one member.
    Unit {
        standing: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    No,
    Yes,
}

pub type Line = (&'static str, Kind, &'static str, u32, Kept);

/// What is at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Ours(Kind),
    FolderOfOthers,
    /// Its SHA-256, and the download that it comes from.
    FileOfOthers(&'static str, &'static str),
}

/// Everything that lies somewhere, by its path. **So a folder comes before what is in it,**
/// and in the other direction after it.
pub fn all(ours: &[Line], list: &List, cpu: Cpu) -> Result<BTreeMap<String, What>, String> {
    let mut all = BTreeMap::new();
    let mut add = |path: String, what| match all.insert(path.clone(), what) {
        None => Ok(()),
        Some(_) => Err(format!("{path} is there twice")),
    };
    for &(path, kind, ..) in ours {
        add(path.to_owned(), What::Ours(kind))?;
    }
    for (top, artifact) in from_others(list, cpu)? {
        add(top.clone(), What::FolderOfOthers)?;
        for folder in artifact.all_folders() {
            add(format!("{top}/{folder}"), What::FolderOfOthers)?;
        }
        for archive in artifact.archives {
            for (path, digest, _) in archive.files {
                let what = What::FileOfOthers(digest, file_name(archive));
                add(format!("{top}/{path}"), what)?;
            }
        }
    }
    Ok(all)
}

/// Each artifact that is installed, and its folder.
fn from_others(list: &List, cpu: Cpu) -> Result<Vec<(String, &'static Artifact)>, String> {
    let one = |&(name, folder, versions): &(&str, &str, bool)| {
        let artifact = list.accepted(name, cpu);
        let artifact = artifact.ok_or(format!("the list has no {name} for this CPU"))?;
        let top = match versions {
            true => format!("{folder}/{}", artifact.version),
            false => folder.to_owned(),
        };
        Ok((top, artifact))
    };
    FROM_OTHERS.iter().map(one).collect()
}

/// What the publisher calls the download. It has the CPU in it, so no two are the same.
pub fn file_name(archive: &Archive) -> &'static str {
    archive.from.rsplit('/').next().unwrap_or_default()
}

/// A second address of the same file. Launchpad keeps every package of Ubuntu's archive
/// under its file name. Without a mirror an administrator is stuck when Ubuntu's snapshot
/// server doesn't answer. **It has to have the same digest,** and nothing here checks that
/// before it is fetched: who changes the list has to try each new one.
pub fn mirror(archive: &Archive) -> Option<String> {
    let ubuntu = archive.from.starts_with("https://snapshot.ubuntu.com/");
    ubuntu.then(|| {
        let name = file_name(archive);
        format!("https://launchpad.net/ubuntu/+archive/primary/+files/{name}")
    })
}

/// What an administrator has to fetch before, in the form that `curl --config` reads.
/// The digests are in it for people. The installer checks each file itself.
///
/// `curl` can't try a second address by itself. So `mirrors` gives the same form with
/// only the files that have one, from there.
pub fn downloads(list: &List, cpu: Cpu, mirrors: bool) -> Result<String, String> {
    let mut text = "fail\nlocation\nproto = \"=https\"\nproto-redir = \"=https\"\n".to_owned();
    for (_, artifact) in from_others(list, cpu)? {
        for a in artifact.archives {
            let name = file_name(a);
            let (from, other) = match (mirrors, mirror(a)) {
                (true, Some(mirror)) => (mirror, String::new()),
                (true, None) => continue,
                (false, Some(mirror)) => (a.from.to_owned(), format!("# Also at {mirror}\n")),
                (false, None) => (a.from.to_owned(), String::new()),
            };
            let _ = write!(
                text,
                "\n# {} {}, SHA-256 {}\n{other}url = \"{from}\"\noutput = \"{name}\"\n",
                a.name, a.version, a.sha256
            );
        }
    }
    Ok(text)
}

/// How an administrator adds and removes a member, for `install` to print.
pub fn member_commands() -> String {
    let after = AFTER_JOIN.join(" ");
    format!(
        "To add somebody: usermod --append --groups {MEMBERS} <name>\n\
         To remove somebody: gpasswd --delete <name> {MEMBERS}\n\
         After each change: {after}\n"
    )
}

/// The rules that `lines` breaks. There have to be none before anything is installed.
pub fn problems(lines: &[Line]) -> Vec<String> {
    let mut found = Vec::new();
    let mut kinds: BTreeMap<&str, Kind> = BTreeMap::new();
    for &(path, kind, owner, mode, kept) in lines {
        let mut wrong = |what: &str| found.push(format!("{path}: {what}"));
        let plain = |part: &str| {
            let fits = |c: char| c.is_ascii_alphanumeric() || "._-@".contains(c);
            !matches!(part, "" | "." | "..") && part.chars().all(fits)
        };
        if !path
            .strip_prefix('/')
            .is_some_and(|p| p.split('/').all(plain))
        {
            wrong("not a plain absolute path");
        }
        if THERE_BEFORE.contains(&path) {
            wrong("a folder of the system");
        }
        let above = path.rsplit_once('/').map_or("", |(above, _)| above);
        if !THERE_BEFORE.contains(&above) && kinds.get(above) != Some(&Kind::Folder) {
            wrong("no listed folder before it holds it");
        }
        // Otherwise the uninstall could not remove the folder.
        let above = lines.iter().find(|line| line.0 == above);
        if kept == Kept::Yes && above.is_some_and(|above| above.4 == Kept::No) {
            wrong("kept in a folder that is not kept");
        }
        if let Kind::Link(target) = kind {
            let there = |line: &Line| line.0 == target && !matches!(line.1, Kind::Link(_));
            if !lines.iter().any(there) {
                wrong("a link to something that is not on the list");
            }
        }
        let (user, group) = owner.split_once(':').unwrap_or_default();
        let known = |name| name == "root" || ACCOUNTS.contains(&name);
        if !known(user) || !(known(group) || group == MEMBERS) {
            wrong("an owner that is not on the list");
        }
        // Connecting needs the right to write. The mode of a link means nothing.
        if mode & 0o022 != 0 && !matches!(kind, Kind::Socket | Kind::Link(_))
            || mode & 0o002 != 0 && kind == Kind::Socket
        {
            wrong("others can write to it");
        }
        if user != "root" && kind != Kind::Data {
            wrong("only data may belong to somebody else than root");
        }
        if matches!(kind, Kind::Unit { .. })
            != (path.starts_with(UNITS) && !path[UNITS.len()..].contains('/'))
        {
            wrong("a unit in another place, or no unit there");
        }
        if kinds.insert(path, kind).is_some() {
            wrong("twice");
        }
    }
    found
}

/// Where units are.
const UNITS: &str = "/etc/systemd/system/";

/// The whole list for both CPUs.
pub fn toml(list: &List) -> Result<String, String> {
    let mut paths = String::new();
    let (mut links, mut sockets, mut units) = (String::new(), String::new(), String::new());
    // For each folder, the CPUs that have it.
    let mut folders: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut fetched = String::new();
    for &(path, kind, owner, mode, kept) in ENTRIES {
        let (user, group) = owner.split_once(':').ok_or("an owner without a group")?;
        let here = || marked(path, kept == Kept::Yes);
        let mut own_path = || paths += &table("path", &[("path", here())]);
        match kind {
            Kind::Program | Kind::Text => own_path(),
            Kind::Unit { standing } => {
                own_path();
                units += &unit(path.trim_start_matches(UNITS), standing);
            }
            Kind::Data => {
                let keys = [("path", here()), ("directory", true.to_string())];
                paths += &table("path", &keys);
            }
            Kind::Folder => {
                folders.insert(path.to_owned(), CPUS.map(target).to_vec());
            }
            Kind::Link(target) => {
                links += &table("link", &[("path", text(path)), ("target", text(target))]);
            }
            Kind::Socket => sockets += &socket(path, (user, group), mode),
        }
    }
    let (path, owner, mode) = MEMBER_SOCKET;
    let owner = owner.split_once(':').ok_or("an owner without a group")?;
    sockets += &socket(path, owner, mode);
    units += &unit(MEMBER_UNIT, true);
    let mut images = BTreeSet::new();
    for cpu in CPUS {
        for (&(name, ..), (top, artifact)) in FROM_OTHERS.iter().zip(from_others(list, cpu)?) {
            if name == IMAGE {
                images.insert(top.clone());
            }
            let below = artifact.all_folders();
            let below = below.iter().map(|folder| format!("{top}/{folder}"));
            for folder in below.chain([top.clone()]) {
                folders.entry(folder).or_default().push(target(cpu));
            }
            for a in artifact.archives {
                let mut keys = vec![
                    ("name", text(file_name(a))),
                    ("targets", format!("[{}]", text(target(cpu)))),
                    ("url", text(a.from)),
                ];
                if let Some(mirror) = mirror(a) {
                    keys.push(("mirrors", format!("[{}]", text(&mirror))));
                }
                keys.push(("sha256", text(a.sha256)));
                fetched += &table("download", &keys);
                for (path, digest, _) in a.files {
                    let path = text(&format!("{top}/{path}"));
                    let keys = [("path", path), ("sha256", text(digest))];
                    fetched += &table("download.file", &keys);
                }
            }
        }
    }
    let folders = folders.iter().map(|(path, targets)| {
        let kept = |line: &Line| line.0 == path.as_str() && line.4 == Kept::Yes;
        let mut keys = vec![("path", marked(path, ENTRIES.iter().any(kept)))];
        // One that every CPU has says nothing about it.
        if let [target] = targets[..] {
            keys.push(("targets", format!("[{}]", text(target))));
        }
        if images.contains(path.as_str()) {
            keys.push(("image", true.to_string()));
        }
        table("folder", &keys)
    });
    let named = |kind: &str, names: &[&str]| -> String {
        names
            .iter()
            .map(|name| table(kind, &[("name", text(name))]))
            .collect()
    };
    let groups = [&[MEMBERS], ACCOUNTS].concat();
    let after = AFTER_JOIN.join(" ");
    let member = format!(
        "# `{{uid}}` is a member's user number. The unit and the socket that have it are there only after `{after}`.\n"
    );
    Ok([
        HEAD.to_owned(),
        member,
        paths,
        folders.collect(),
        links,
        sockets,
        fetched,
        named("account", ACCOUNTS),
        named("group", &groups),
        table("id_range", &[("count", IDS.to_string())]),
        units,
    ]
    .concat())
}

fn socket(path: &str, (user, group): (&str, &str), mode: u32) -> String {
    let mode = text(&format!("{mode:04o}"));
    let owner = [("owner", text(user)), ("group", text(group))];
    let [user, group] = owner;
    let keys = [("path", text(path)), user, group, ("mode", mode)];
    table("socket", &keys)
}

fn unit(name: &str, standing: bool) -> String {
    let keys = [("name", text(name)), ("standing", standing.to_string())];
    table("unit", &keys)
}

fn target(cpu: Cpu) -> &'static str {
    match cpu {
        Cpu::Arm64 => "linux-arm64",
        Cpu::X86_64 => "linux-x86_64",
    }
}

const HEAD: &str = "\
# Everything that an installation of zcage adds to a machine, and nothing else.
# There is no installation yet.
#
# A proof file: every change needs the proof owner's approval (SEC-GOV-004).
#
# A path with the comment `# data` behind it is data. An uninstall leaves it there
# unless it is told to remove the data, so never remove it by hand.
#
# `image = true` is on the folder of the unpacked image. A file that is listed there
# has to have the listed bytes, and whoever reads this refuses one that differs.
#
# Besides what is listed here, the installer makes these:
#   /var/lib/zcage/begun and .begun, while a command works
#   .zcage-<random> beside a path, while that path is half made
#   /etc/systemd/system/multi-user.target.wants, if the machine does not have it
#
# Written by `cargo run -p zcage-install -- list`. Do not change it by hand: a test
# compares it with the lists that it is written from.
";

fn table(kind: &str, keys: &[(&str, String)]) -> String {
    let keys = keys.iter().map(|(key, value)| format!("{key} = {value}\n"));
    format!("\n[[{kind}]]\n{}", keys.collect::<String>())
}

/// A path, with a comment if it is data. A comment changes nothing for whoever reads
/// the file as TOML.
fn marked(path: &str, data: bool) -> String {
    match data {
        true => format!("{}  # data", text(path)),
        false => text(path),
    }
}

/// No name on the lists has a character that would have to be written differently.
/// `tests/list.rs` checks it.
fn text(value: &str) -> String {
    format!("\"{value}\"")
}

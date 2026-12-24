//! The formats of the resource, profile and settings stores (SEC-CFG-002). They are
//! described in `docs/design/zb-m1-stores.md`.
//!
//! The version is looked at first. Each file is accepted whole or not at all.

use crate::settings::LIMITS;
use crate::unusable::Fault;
use crate::{BACKEND, Profile, Resource};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::Duration;
use zcage_policy::{ResourceKey, Right, RightSet, SubjectId};
use zcage_policy_loader::json::{self, Node};
use zcage_protocol::message::{Label, Limits};

const RESOURCES: &str = "zcage.resources/v1alpha1";
const PROFILES: &str = "zcage.profiles/v1alpha1";
const SETTINGS: &str = "zcage.settings/v1alpha1";
const REPOSITORY: &str = "zcage.repository/v1alpha1";
/// The version of each store, in the order of `place::FILES`.
pub(crate) const VERSIONS: [&str; 4] = ["zcage.policy/v1alpha1", RESOURCES, PROFILES, SETTINGS];
/// The most inputs that a repository file can leave out.
const MOST_LEFT_OUT: usize = 64;
/// The most resources, and the most entries of every other list.
const MOST: usize = 1024;

/// How zcage writes its own messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Messages {
    Text,
    Json,
}

/// Limits of which each may be left out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SomeLimits {
    pub cpu_thousandths: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub processes: Option<u32>,
    pub scratch_bytes: Option<u64>,
    pub wall_ms: Option<u32>,
    pub input_bytes: Option<u64>,
    pub input_entries: Option<u32>,
}

/// The owner's own settings, as they are in the file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub messages: Option<Messages>,
    pub limits: SomeLimits,
}

pub(crate) fn resources(bytes: &[u8]) -> Result<Vec<Resource>, Fault> {
    let root = root(bytes, RESOURCES)?;
    let ([_, list], []) = members(&root, "", ["format", "resources"], [])?;
    let mut all = Vec::new();
    for (n, node) in items(list, "/resources")?.iter().enumerate() {
        let at = format!("/resources/{n}");
        let names = ["name", "directory", "device", "inode", "created"];
        let ([name, directory, device, inode, created], []) = members(node, &at, names, [])?;
        let at_directory = format!("{at}/directory");
        let directory = text(directory, &at_directory)?;
        // Two paths are compared part by part, so none may lead back up.
        // No path in Linux can have a NUL.
        let bad = |part: &str| part == "." || part == ".." || part.contains('\0');
        if !directory.starts_with('/') || directory.split('/').any(bad) {
            return Err(wrong(
                &at_directory,
                "is not an absolute path without `.` and `..`",
            ));
        }
        let device = number(device, &format!("{at}/device"))?;
        let inode = number(inode, &format!("{at}/inode"))?;
        let created = number(created, &format!("{at}/created"))?;
        all.push(Resource {
            name: label(name, &format!("{at}/name"))?,
            key: ResourceKey::new(key("resource", &[device, inode, created], "")),
            path: directory.into(),
            device,
            inode,
            created,
        });
    }
    Ok(all)
}

/// All profiles, and the place of the one that the owner uses.
pub(crate) fn profiles(bytes: &[u8], user: u32) -> Result<(Vec<Profile>, usize), Fault> {
    let root = root(bytes, PROFILES)?;
    let ([_, used, list], []) = members(&root, "", ["format", "use", "profiles"], [])?;
    let used = label(used, "/use")?;
    let mut all: Vec<Profile> = Vec::new();
    for (n, node) in items(list, "/profiles")?.iter().enumerate() {
        let at = format!("/profiles/{n}");
        let names = ["name", "rights", "required", "grant_ms", "limits"];
        let ([name, allowed, required, grant, limits], [backend]) =
            members(node, &at, names, ["backend"])?;
        let name = label(name, &format!("{at}/name"))?;
        if all.iter().any(|p| p.name == name) {
            return Err(wrong(&format!("{at}/name"), "is the name of two profiles"));
        }
        let at_required = format!("{at}/required");
        let mut needed = Vec::new();
        for (n, node) in items(required, &at_required)?.iter().enumerate() {
            let input = label(node, &format!("{at_required}/{n}"))?;
            if needed.contains(&input) {
                return Err(wrong(&format!("{at_required}/{n}"), "is there twice"));
            }
            needed.push(input);
        }
        let backend = match backend {
            Some(node) => label(node, &format!("{at}/backend"))?,
            None => BACKEND.to_owned(),
        };
        let grant = above_zero(grant, &format!("{at}/grant_ms"))?;
        let at_limits = format!("{at}/limits");
        let some = some_limits(limits, &at_limits)?;
        let limits = whole(&some).ok_or_else(|| wrong(&at_limits, "lacks a limit"))?;
        all.push(Profile {
            subject: SubjectId::new(key("subject", &[user.into()], &name)),
            name,
            lifetime: Duration::from_millis(grant),
            rights: rights(allowed, &format!("{at}/rights"))?,
            required: needed,
            backend,
            limits,
        });
    }
    let chosen = all.iter().position(|p| p.name == used);
    let chosen = chosen.ok_or_else(|| wrong("/use", "names no profile of this file"))?;
    Ok((all, chosen))
}

pub(crate) fn settings(bytes: &[u8]) -> Result<Settings, Fault> {
    let root = root(bytes, SETTINGS)?;
    let ([_], [messages, limits]) = members(&root, "", ["format"], ["messages", "limits"])?;
    let messages = match messages.map(|node| text(node, "/messages")).transpose()? {
        None => None,
        Some("text") => Some(Messages::Text),
        Some("json") => Some(Messages::Json),
        Some(_) => return Err(wrong("/messages", "is neither `text` nor `json`")),
    };
    let limits = match limits {
        Some(node) => some_limits(node, "/limits")?,
        None => SomeLimits::default(),
    };
    Ok(Settings { messages, limits })
}

/// What a repository file wants to narrow.
pub(crate) struct Repository {
    pub limits: SomeLimits,
    /// Names of inputs. They are the writer's text, so no message may show one that is
    /// no input.
    pub leave_out: Vec<String>,
}

/// A repository file for a launch with the profile `chosen`.
pub(crate) fn repository(bytes: &[u8], chosen: &str) -> Result<Repository, Fault> {
    let root = root(bytes, REPOSITORY)?;
    let may = ["profile", "limits", "leave_out"];
    let ([_], [profile, limits, list]) = members(&root, "", ["format"], may)?;
    if let Some(profile) = profile
        && label(profile, "/profile")? != chosen
    {
        return Err(wrong("/profile", "is not the profile that the owner chose"));
    }
    let limits = limits.map(|node| some_limits(node, "/limits"));
    let mut leave_out = Vec::new();
    let list = list.map(|node| items(node, "/leave_out")).transpose()?;
    let list = list.unwrap_or_default();
    if list.len() > MOST_LEFT_OUT {
        return Err(wrong("/leave_out", "has too many entries"));
    }
    for (n, node) in list.iter().enumerate() {
        let at = format!("/leave_out/{n}");
        let name = label(node, &at)?;
        if leave_out.contains(&name) {
            return Err(wrong(&at, "is there twice"));
        }
        leave_out.push(name);
    }
    Ok(Repository {
        limits: limits.transpose()?.unwrap_or_default(),
        leave_out,
    })
}

fn some_limits(node: &Node, at: &str) -> Result<SomeLimits, Fault> {
    let names = LIMITS;
    let ([], found) = members(node, at, [], names)?;
    let large = |n: usize| {
        let at = format!("{at}/{}", names[n]);
        found[n].map(|node| above_zero(node, &at)).transpose()
    };
    let small = |n: usize| {
        let too_large = || wrong(&format!("{at}/{}", names[n]), "is too large");
        let value = large(n)?.map(|v| u32::try_from(v).map_err(|_| too_large()));
        value.transpose()
    };
    Ok(SomeLimits {
        cpu_thousandths: small(0)?,
        memory_bytes: large(1)?,
        processes: small(2)?,
        scratch_bytes: large(3)?,
        wall_ms: small(4)?,
        input_bytes: large(5)?,
        input_entries: small(6)?,
    })
}

/// A profile has every limit.
fn whole(some: &SomeLimits) -> Option<Limits> {
    Some(Limits {
        cpu_thousandths: some.cpu_thousandths?,
        memory_bytes: some.memory_bytes?,
        processes: some.processes?,
        scratch_bytes: some.scratch_bytes?,
        wall_ms: some.wall_ms?,
        input_bytes: some.input_bytes?,
        input_entries: some.input_entries?,
    })
}

/// An unknown right refuses the whole store, as in a policy.
fn rights(node: &Node, at: &str) -> Result<RightSet, Fault> {
    let mut set = RightSet::none();
    for (n, node) in items(node, at)?.iter().enumerate() {
        let at = format!("{at}/{n}");
        let right = match text(node, &at)? {
            "read" => Right::Read,
            "write" => Right::Write,
            _ => return Err(wrong(&at, "is not a right that zcage knows")),
        };
        if set.contains(right) {
            return Err(wrong(&at, "is there twice"));
        }
        set = set.with(right);
    }
    match set == RightSet::none() {
        true => Err(wrong(at, "is empty")),
        false => Ok(set),
    }
}

/// zcage's ID for something that the owner named, so that records of two launches
/// can be compared. Every part has a fixed length but the last.
fn key(kind: &str, numbers: &[u64], name: &str) -> u128 {
    let mut hash = Sha256::new();
    hash.update(format!("zcage.{kind}/v1\0"));
    for number in numbers {
        hash.update(number.to_be_bytes());
    }
    hash.update(name);
    let hash: [u8; 32] = hash.finalize().into();
    hash[..16].iter().fold(0, |id, b| id << 8 | u128::from(*b))
}

/// The document, if it has this version.
fn root(bytes: &[u8], format: &str) -> Result<Node, Fault> {
    let root = json::node(bytes).map_err(|e| Fault::NotJson {
        line: e.line(),
        column: e.column(),
    })?;
    let Node::Object(all) = &root else {
        return Err(wrong("", "is not an object"));
    };
    match all.iter().find(|(name, _)| name == "format") {
        Some((_, Node::Text(found))) if found == format => Ok(root),
        _ => Err(Fault::UnknownFormat),
    }
}

/// The members that must be there, and those that may be. Any other is refused.
fn members<'a, const N: usize, const M: usize>(
    node: &'a Node,
    at: &str,
    must: [&str; N],
    may: [&str; M],
) -> Result<([&'a Node; N], [Option<&'a Node>; M]), Fault> {
    let Node::Object(all) = node else {
        return Err(wrong(at, "is not an object"));
    };
    let mut known: BTreeSet<&str> = must.into_iter().collect();
    known.extend(may);
    if all.iter().any(|(name, _)| !known.contains(name.as_str())) {
        return Err(wrong(at, "has a member that this format does not have"));
    }
    let find = |wanted: &str| all.iter().find(|(name, _)| name == wanted).map(|(_, n)| n);
    let mut there = [node; N];
    for (slot, name) in there.iter_mut().zip(must) {
        *slot = find(name).ok_or_else(|| wrong(&format!("{at}/{name}"), "is missing"))?;
    }
    Ok((there, may.map(find)))
}

fn items<'a>(node: &'a Node, at: &str) -> Result<&'a [Node], Fault> {
    match node {
        Node::Array(all) if all.len() <= MOST => Ok(all),
        Node::Array(_) => Err(wrong(at, "has too many entries")),
        _ => Err(wrong(at, "is not a list")),
    }
}

fn text<'a>(node: &'a Node, at: &str) -> Result<&'a str, Fault> {
    match node {
        Node::Text(text) => Ok(text),
        _ => Err(wrong(at, "is not a text")),
    }
}

/// A name as the policy and the records allow it.
fn label(node: &Node, at: &str) -> Result<String, Fault> {
    let name = text(node, at)?;
    match Label::new(name) {
        Some(_) => Ok(name.to_owned()),
        None => Err(wrong(at, "is not a valid name")),
    }
}

fn number(node: &Node, at: &str) -> Result<u64, Fault> {
    match node {
        Node::Number(number) => Ok(*number),
        _ => Err(wrong(at, "is not a whole number from 0 up")),
    }
}

fn above_zero(node: &Node, at: &str) -> Result<u64, Fault> {
    match number(node, at)? {
        0 => Err(wrong(at, "is 0")),
        number => Ok(number),
    }
}

fn wrong(at: &str, what: &'static str) -> Fault {
    Fault::Wrong {
        at: at.to_owned(),
        what,
    }
}

#[cfg(test)]
mod tests {
    use super::{key, profiles, resources};

    /// Records are compared by these, so they stay the same in every version.
    #[test]
    fn an_id_depends_on_every_part_and_on_nothing_else() {
        let all = [
            key("resource", &[1, 2, 3], ""),
            key("resource", &[1, 2, 4], ""),
            key("resource", &[1, 3, 3], ""),
            key("resource", &[2, 2, 3], ""),
            key("subject", &[1], "explorer"),
            key("subject", &[2], "explorer"),
            key("subject", &[1], "explorer2"),
            key("resource", &[1], "explorer"),
        ];
        for (n, id) in all.iter().enumerate() {
            assert!(!all[..n].contains(id), "{n}");
        }
        // printf 'zcage.subject/v1\0\0\0\0\0\0\0\0\001explorer' | sha256sum
        assert_eq!(all[4], 0xfc1f04c4_0356fa6c_9763f8ce_e6c4fcd7);
    }

    #[test]
    fn a_resource_and_a_subject_get_their_ids_from_the_file_and_the_user() {
        let resource = |device, inode, created| {
            let text = format!(
                r#"{{"format":"zcage.resources/v1alpha1","resources":[{{"name":"a","directory":"/a","device":{device},"inode":{inode},"created":{created}}}]}}"#
            );
            resources(text.as_bytes()).unwrap()[0].key.get()
        };
        assert_eq!(resource(1, 2, 3), key("resource", &[1, 2, 3], ""));
        let text = r#"{"format":"zcage.profiles/v1alpha1","use":"a","profiles":[{"name":"a","rights":["read"],"required":[],"grant_ms":1,"limits":{"cpu_thousandths":1,"memory_bytes":1,"processes":1,"scratch_bytes":1,"wall_ms":1,"input_bytes":1,"input_entries":1}}]}"#;
        let (all, chosen) = profiles(text.as_bytes(), 1000).unwrap();
        assert!(all[chosen].subject.get() == key("subject", &[1000], "a"));
    }
}

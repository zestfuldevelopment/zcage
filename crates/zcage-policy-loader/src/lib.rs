//! Turns the owner's policy document into rules for the policy core, or rejects
//! the whole document with a typed reason (SEC-POL-001). The format is described
//! in `docs/design/policy-format.md`.
//!
//! This crate parses untrusted text, so it is outside the proof. The proof of
//! `zcage_policy::decide` holds for whatever rules it is given. That they are the
//! rules the owner wrote rests on this code and its tests.
//!
//! The crate does no I/O. The host reads the document and says where it came from.
#![forbid(unsafe_code)]

mod bindings;
mod json;
mod rejection;

pub use bindings::{Bindings, DuplicateName};
pub use rejection::Rejection;

use json::{Node, excerpt};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use zcage_policy::{
    AllowedRights, Policy, PolicyRevision, ResourceId, ResourceKind, Right, RightSet, Rule,
    SubjectId,
};

/// The largest document the loader will parse, in bytes.
pub const MAX_BYTES: usize = 256 * 1024;
/// The most rules a policy may hold. Every decision reads all of them.
pub const MAX_RULES: usize = 1024;
/// The longest rule ID, subject name or resource name, in bytes.
pub const MAX_NAME: usize = 128;

/// Where the host got a document. The loader cannot check this, so the host must
/// set it from the channel it read and never from anything the document says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The owner's own policy store.
    Owner,
    /// Whoever asked for the launch.
    Caller,
    /// The project checkout or any other part of a workspace.
    Repository,
    /// Code running in a sandbox.
    Workload,
}

/// The version of the document format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    V1Alpha1,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::V1Alpha1 => "zcage.policy/v1alpha1",
        }
    }

    fn from_name(name: &str) -> Option<Format> {
        [Format::V1Alpha1].into_iter().find(|f| f.name() == name)
    }
}

/// A policy that passed every check. Only [`load`] makes one.
pub struct LoadedPolicy {
    format: Format,
    policy: Policy,
    rule_ids: Vec<String>,
}

impl LoadedPolicy {
    pub fn format(&self) -> Format {
        self.format
    }

    /// The rules in document order. `revision` is the SHA-256 digest of the
    /// document's exact bytes.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The owner's ID for each rule, in the same order as the rules. The audit
    /// record names rules by these.
    pub fn rule_ids(&self) -> &[String] {
        &self.rule_ids
    }

    pub fn into_policy(self) -> Policy {
        self.policy
    }
}

/// Accepts the whole document or none of it.
///
/// `bindings` holds the ID the host issued for each name. A name it lacks is
/// unknown.
pub fn load(
    origin: Origin,
    document: &[u8],
    bindings: &Bindings,
) -> Result<LoadedPolicy, Rejection> {
    if origin != Origin::Owner {
        return Err(Rejection::OriginNotOwner { origin });
    }
    if document.len() > MAX_BYTES {
        return Err(Rejection::TooLarge {
            bytes: document.len(),
        });
    }
    let root = json::parse(document)?;

    // The version comes first, because another version may have another shape.
    let name = root.member("", "format")?.text("/format")?;
    let format = Format::from_name(name).ok_or_else(|| Rejection::UnsupportedFormat {
        format: excerpt(name),
    })?;
    let [_, rules] = root.members("", ["format", "rules"])?;
    let rules = rules.items("/rules")?;
    if rules.len() > MAX_RULES {
        return Err(Rejection::TooManyRules { rules: rules.len() });
    }

    let mut seen = BTreeSet::new();
    let mut policy = Policy {
        revision: PolicyRevision::new(Sha256::digest(document).into()),
        rules: Vec::with_capacity(rules.len()),
    };
    let mut rule_ids = Vec::with_capacity(rules.len());
    for (i, node) in rules.iter().enumerate() {
        let at = format!("/rules/{i}");
        let [id, subject, resource, allow] =
            node.members(&at, ["id", "subject", "resource", "allow"])?;
        let id = name_at(id, &format!("{at}/id"))?;
        if !seen.insert(id) {
            return Err(Rejection::DuplicateRuleId {
                at: format!("{at}/id"),
            });
        }
        let subject = subject_at(subject, &format!("{at}/subject"), bindings)?;
        let resource = resource_at(resource, &format!("{at}/resource"), bindings)?;
        let allow = rights_at(allow, &format!("{at}/allow"), resource.kind)?;
        policy.rules.push(Rule {
            subject,
            resource,
            allow: AllowedRights(allow),
        });
        rule_ids.push(id.to_owned());
    }
    Ok(LoadedPolicy {
        format,
        policy,
        rule_ids,
    })
}

/// The same characters as an audit record's IDs, so a name can be recorded as it is.
fn name_at<'a>(node: &'a Node, at: &str) -> Result<&'a str, Rejection> {
    let name = node.text(at)?;
    let ok = name.len() <= MAX_NAME
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
    if ok {
        Ok(name)
    } else {
        Err(Rejection::malformed(at, "not a valid name"))
    }
}

fn subject_at(node: &Node, at: &str, bindings: &Bindings) -> Result<SubjectId, Rejection> {
    let name = name_at(node, at)?;
    bindings
        .subject(name)
        .ok_or_else(|| Rejection::UnknownSubject { at: at.to_owned() })
}

fn resource_at(node: &Node, at: &str, bindings: &Bindings) -> Result<ResourceId, Rejection> {
    let [kind, name] = node.members(at, ["kind", "name"])?;
    let kind_name = kind.text(&format!("{at}/kind"))?;
    let kind = kind_from_name(kind_name).ok_or_else(|| Rejection::UnknownResourceKind {
        at: format!("{at}/kind"),
        kind: excerpt(kind_name),
    })?;
    let name = name_at(name, &format!("{at}/name"))?;
    // A name bound to another kind of resource is not the resource the rule means.
    bindings
        .resource(name)
        .filter(|resource| resource.kind == kind)
        .ok_or_else(|| Rejection::UnknownResource { at: at.to_owned() })
}

/// The one place that decides what an unknown right does to a policy. It rejects
/// the whole policy. The maintainer has not yet confirmed that choice.
fn rights_at(node: &Node, at: &str, kind: ResourceKind) -> Result<RightSet, Rejection> {
    let mut set = RightSet::none();
    for (i, node) in node.items(at)?.iter().enumerate() {
        let at = format!("{at}/{i}");
        let name = node.text(&at)?;
        let known = right_from_name(name).filter(|r| !RightSet::none().with(*r).unknown_for(kind));
        match known {
            Some(right) => set = set.with(right),
            None => {
                return Err(Rejection::UnknownRight {
                    at,
                    right: excerpt(name),
                });
            }
        }
    }
    Ok(set)
}

fn right_from_name(name: &str) -> Option<Right> {
    match name {
        "read" => Some(Right::Read),
        "write" => Some(Right::Write),
        _ => None,
    }
}

fn kind_from_name(name: &str) -> Option<ResourceKind> {
    match name {
        "file_tree" => Some(ResourceKind::FileTree),
        "network_destination" => Some(ResourceKind::NetworkDestination),
        "credential" => Some(ResourceKind::Credential),
        "artifact" => Some(ResourceKind::Artifact),
        _ => None,
    }
}

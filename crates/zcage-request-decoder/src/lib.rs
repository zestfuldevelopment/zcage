//! Turns untrusted request text into the policy core's [`Request`], or refuses it
//! with a typed reason (SEC-POL-002). The format is described in
//! `docs/design/request-format.md`.
//!
//! This crate parses untrusted text, so it is outside the proof. The proof of
//! `zcage_policy::decide` holds for whatever request it is given. That it is the
//! request that was made rests on this code and its tests.
//!
//! The text chooses the parent, the rights, the delegable rights and the expiry.
//! Everything else comes from the host as [`HostFacts`]. The crate does no I/O,
//! reads no clock and resolves no resource.
#![forbid(unsafe_code)]

mod json;
mod refusal;

pub use refusal::Refusal;

use serde_json::Value;
use zcage_policy::{
    AuthorityId, Holder, Request, RequestedDelegable, RequestedRights, ResourceId, Right, RightSet,
    Timestamp,
};

/// The only version of the request format.
pub const FORMAT: &str = "zcage.request/v1alpha1";
/// The largest request the decoder will parse, in bytes.
pub const MAX_BYTES: usize = 32 * 1024;
/// The most names in each list of rights, counting repeats.
pub const MAX_RIGHTS: usize = 32;
/// The longest right name, in bytes of UTF-8 after JSON escapes are undone.
pub const MAX_NAME: usize = 64;

/// What the host established for this one request. The decoder copies it unchanged
/// and cannot check it.
#[derive(Clone, Copy)]
pub struct HostFacts {
    /// `None` when the host has no time it can trust.
    pub now: Option<Timestamp>,
    /// Who the host authenticated as the sender.
    pub requester: Holder,
    pub recipient: Holder,
    /// A fresh ID.
    pub grant_id: AuthorityId,
    /// What the resource resolver found for this same request, or `None` when it
    /// could not identify the resource.
    pub resource: Option<ResourceId>,
}

/// A request that can be put to the core. Only [`decode`] makes one.
pub struct DecodedRequest {
    request: Request,
    requested: Vec<String>,
    requested_delegable: Vec<String>,
}

impl DecodedRequest {
    pub fn request(&self) -> &Request {
        &self.request
    }

    /// The names in `rights` as received, with unknown and repeated ones. They are
    /// the requester's text, so escape them when showing them.
    pub fn requested(&self) -> &[String] {
        &self.requested
    }

    /// The names in `delegable` as received, on the same terms.
    pub fn requested_delegable(&self) -> &[String] {
        &self.requested_delegable
    }
}

/// Accepts the whole request or none of it. An unknown right is not a refusal. It
/// is flagged in the set that named it, and the core denies the request.
pub fn decode(document: &[u8], host: HostFacts) -> Result<DecodedRequest, Refusal> {
    if document.len() > MAX_BYTES {
        return Err(Refusal::TooLarge {
            bytes: document.len(),
        });
    }
    let object = json::parse(document)?;

    // The version comes first, because another version may have other members.
    if text_at(object.member("format")?, "/format")? != FORMAT {
        return Err(Refusal::UnsupportedFormat);
    }
    object.only(&[
        "format",
        "parent",
        "rights",
        "delegable",
        "expires_at_unix_ms",
    ])?;
    let parent = object.member("parent")?;
    let rights = object.member("rights")?;
    let delegable = object.member("delegable")?;
    let expires_at = object.member("expires_at_unix_ms")?;

    let parent = decimal_at(parent, "/parent")?
        .parse()
        .map_err(|_| Refusal::ParentOutOfRange)?;
    let requested = names_at(rights, "/rights")?;
    let requested_delegable = names_at(delegable, "/delegable")?;
    let expires_at = decimal_at(expires_at, "/expires_at_unix_ms")?
        .parse()
        .map_err(|_| Refusal::TimeOutOfRange)?;

    let HostFacts {
        now,
        requester,
        recipient,
        grant_id,
        resource,
    } = host;
    Ok(DecodedRequest {
        request: Request {
            now,
            requester,
            parent: AuthorityId::new(parent),
            recipient,
            grant_id,
            resource,
            rights: RequestedRights(set_of(&requested)),
            delegable: RequestedDelegable(set_of(&requested_delegable)),
            expires_at: Timestamp(expires_at),
        },
        requested,
        requested_delegable,
    })
}

fn text_at<'a>(value: &'a Value, at: &str) -> Result<&'a str, Refusal> {
    value
        .as_str()
        .ok_or_else(|| Refusal::malformed(at, "expected a string"))
}

/// Digits only, with no leading zero, so each number has one spelling and parsing
/// it can fail only because it is too large.
fn decimal_at<'a>(value: &'a Value, at: &str) -> Result<&'a str, Refusal> {
    let text = text_at(value, at)?;
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if digits && (text == "0" || !text.starts_with('0')) {
        Ok(text)
    } else {
        Err(Refusal::malformed(at, "expected a plain decimal number"))
    }
}

fn names_at(value: &Value, at: &str) -> Result<Vec<String>, Refusal> {
    let items = value
        .as_array()
        .ok_or_else(|| Refusal::malformed(at, "expected an array"))?;
    if items.len() > MAX_RIGHTS {
        return Err(Refusal::TooManyRights {
            at: at.to_owned(),
            names: items.len(),
        });
    }
    let mut names = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = format!("{at}/{i}");
        let name = text_at(item, &at)?;
        if name.len() > MAX_NAME {
            return Err(Refusal::RightNameTooLong {
                at,
                bytes: name.len(),
            });
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

/// Every name counts. The core checks whether a known right is defined for the
/// resource's kind.
fn set_of(names: &[String]) -> RightSet {
    names
        .iter()
        .fold(RightSet::none(), |set, name| match name.as_str() {
            "read" => set.with(Right::Read),
            "write" => set.with(Right::Write),
            _ => set.with_unrecognised(),
        })
}

//! The vector file. Reading is strict: an unknown or repeated field is an error,
//! so a misspelt override cannot silently leave the base value in place.

use serde::de::{Deserialize, Deserializer, Error as _};

/// A number written as a string of digits, because JSON readers round large ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digits<T>(pub T);

impl<'de, T: std::str::FromStr> Deserialize<'de> for Digits<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        match text.parse() {
            Ok(number) if digits => Ok(Digits(number)),
            _ => Err(D::Error::custom(format!("not a number in range: {text:?}"))),
        }
    }
}

/// A field that may be left out but not set to `null`.
fn given<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Tells a field that was set to `null` from one that was left out.
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub format: String,
    pub contract: String,
    pub rights_vocabulary: u32,
    pub base: Base,
    pub cases: Vec<Case>,
    pub combinations: Combinations,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Base {
    pub state: State,
    pub request: Request,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub generation: Digits<u64>,
    pub policy: Option<Policy>,
    pub authorities: Vec<Authority>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub revision: String,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub subject: Digits<u128>,
    pub resource: Resource,
    pub allow: Vec<String>,
}

#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    FileTree,
    NetworkDestination,
    Credential,
    Artifact,
}

#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub kind: Kind,
    pub key: Digits<u128>,
}

#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holder {
    pub subject: Digits<u128>,
    pub sandbox: Digits<u128>,
}

#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    Active,
    Revoked,
    Terminated,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub id: Digits<u128>,
    pub parent: Option<Digits<u128>>,
    pub holder: Holder,
    pub resource: Resource,
    pub held: Vec<String>,
    pub delegable: Vec<String>,
    pub expires_at: Digits<u64>,
    pub standing: Standing,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub now: Option<Digits<u64>>,
    pub requester: Holder,
    pub parent: Digits<u128>,
    pub recipient: Holder,
    pub grant_id: Digits<u128>,
    pub resource: Option<Resource>,
    pub rights: Vec<String>,
    pub delegable: Vec<String>,
    pub expires_at: Digits<u64>,
}

/// What a case changes. Each entry of `authorities` and `policy_rules` starts
/// from the one in the base and replaces the fields it names.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    #[serde(default, deserialize_with = "given")]
    pub generation: Option<Digits<u64>>,
    /// Replaces the whole policy. `null` takes it away.
    #[serde(default, deserialize_with = "present")]
    pub policy: Option<Option<Policy>>,
    #[serde(default, deserialize_with = "given")]
    pub policy_rules: Option<Vec<RulePatch>>,
    #[serde(default, deserialize_with = "given")]
    pub authorities: Option<Vec<AuthorityPatch>>,
    #[serde(default)]
    pub request: RequestPatch,
    pub expect: Expect,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePatch {
    #[serde(default, deserialize_with = "given")]
    pub subject: Option<Digits<u128>>,
    #[serde(default, deserialize_with = "given")]
    pub resource: Option<Resource>,
    #[serde(default, deserialize_with = "given")]
    pub allow: Option<Vec<String>>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityPatch {
    #[serde(default, deserialize_with = "given")]
    pub id: Option<Digits<u128>>,
    #[serde(default, deserialize_with = "present")]
    pub parent: Option<Option<Digits<u128>>>,
    #[serde(default, deserialize_with = "given")]
    pub holder: Option<Holder>,
    #[serde(default, deserialize_with = "given")]
    pub resource: Option<Resource>,
    #[serde(default, deserialize_with = "given")]
    pub held: Option<Vec<String>>,
    #[serde(default, deserialize_with = "given")]
    pub delegable: Option<Vec<String>>,
    #[serde(default, deserialize_with = "given")]
    pub expires_at: Option<Digits<u64>>,
    #[serde(default, deserialize_with = "given")]
    pub standing: Option<Standing>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestPatch {
    #[serde(default, deserialize_with = "present")]
    pub now: Option<Option<Digits<u64>>>,
    #[serde(default, deserialize_with = "given")]
    pub requester: Option<Holder>,
    #[serde(default, deserialize_with = "given")]
    pub parent: Option<Digits<u128>>,
    #[serde(default, deserialize_with = "given")]
    pub recipient: Option<Holder>,
    #[serde(default, deserialize_with = "given")]
    pub grant_id: Option<Digits<u128>>,
    #[serde(default, deserialize_with = "present")]
    pub resource: Option<Option<Resource>>,
    #[serde(default, deserialize_with = "given")]
    pub rights: Option<Vec<String>>,
    #[serde(default, deserialize_with = "given")]
    pub delegable: Option<Vec<String>>,
    #[serde(default, deserialize_with = "given")]
    pub expires_at: Option<Digits<u64>>,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum Expect {
    Granted {
        held: Vec<String>,
        delegable: Vec<String>,
        withheld: Vec<String>,
        expires_at: Digits<u64>,
    },
    Denied {
        reason: String,
    },
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Combinations {
    /// The parent every row delegates from, as a change to the base root. Its
    /// holder is the requester.
    pub parent: AuthorityPatch,
    /// The expiry of every grant in the rows.
    pub expires_at: Digits<u64>,
    pub columns: Vec<String>,
    /// Requested, parent held, parent delegable, policy allows, requested
    /// delegable, and the expected result.
    pub rows: Vec<[String; 6]>,
}

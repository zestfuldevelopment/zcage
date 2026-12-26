//! What the launcher says: the core's answer for one input of a launch, and a
//! launch that will not go ahead (SEC-AUD-003).
//!
//! The types hold some rules of the audit schema's checker by themselves, and
//! the `is_sound` methods refuse the rest.

use super::super::{Fields, Holder, Label, Out, RULES_MAX, Reason, Rights};
use crate::names::reason;
use std::io;

/// The most items that the unmet list of a refusal holds.
pub(super) const UNMET_MAX: usize = 64;

/// The caller's own ID for the attempt. It is a claim and never an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Correlation {
    NotSupplied,
    /// What was supplied was not an ID, so it is not repeated.
    Redacted,
    Given(u128),
}

/// The core's answer for one input. The collector adds who asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub request_id: u128,
    /// The input's name in the profile.
    pub input: Label,
    pub requester: Holder,
    pub recipient: Holder,
    /// The authority asked to delegate.
    pub parent: u128,
    pub grant_id: u128,
    /// `None` if the host could not identify it.
    pub resource: Option<u128>,
    pub requested: Rights,
    pub requested_delegable: Rights,
    pub requested_expires_at_ms: u64,
    /// The time the core was given. `None` if there was no usable time.
    pub decided_at_ms: Option<u64>,
    pub generation: u64,
    /// SHA-256 of the policy document, or `None` if there was no policy.
    pub policy_revision: Option<[u8; 32]>,
    /// The owner's ID of every rule that matches.
    pub rules: Vec<Label>,
    pub correlation: Correlation,
    pub verdict: Verdict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `held` of the rights asked for. The rest is withheld, and what may be
    /// passed on is what was asked for that way and is held. So neither has a
    /// place here.
    Granted {
        held: Rights,
        expires_at_ms: u64,
        /// The host added the authority to its state.
        committed: bool,
    },
    Denied(Denial),
}

macro_rules! denials {
    ($($name:ident = $code:literal $text:literal,)*) => {
        /// Why the core said no, in its order. `right_unknown` has no case:
        /// these requests hold only `read` and `write`, of a file tree.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Denial {
            $($name,)*
        }

        impl Denial {
            pub const ALL: &[Denial] = &[$(Denial::$name),*];

            /// The name that an audit record holds.
            pub fn name(self) -> &'static str {
                match self { $(Denial::$name => $text),* }
            }

            fn code(self) -> u8 {
                match self { $(Denial::$name => $code),* }
            }

            fn from_code(code: u8) -> Option<Denial> {
                match code { $($code => Some(Denial::$name),)* _ => None }
            }
        }
    };
}

denials! {
    PolicyUnavailable = 1 "policy_unavailable",
    PolicyInvalid = 2 "policy_invalid",
    TimeUnavailable = 3 "time_unavailable",
    GrantIdInUse = 4 "grant_id_in_use",
    ResourceUnresolved = 5 "resource_unresolved",
    ParentUnknown = 6 "parent_unknown",
    ParentNotHeld = 7 "parent_not_held",
    ParentResourceMismatch = 8 "parent_resource_mismatch",
    ParentInvalid = 9 "parent_invalid",
    ParentTerminated = 10 "parent_terminated",
    ParentRevoked = 11 "parent_revoked",
    ParentExpired = 12 "parent_expired",
    RequestExpired = 13 "request_expired",
    NoCommonRights = 14 "no_common_rights",
}

impl Decision {
    pub(super) fn is_sound(&self) -> bool {
        let now = self.decided_at_ms;
        let expiry = self.requested_expires_at_ms;
        let verdict = match self.verdict {
            Verdict::Granted {
                held,
                expires_at_ms,
                ..
            } => {
                let asked = self.requested;
                (held.read || held.write)
                    && (asked.read || !held.read)
                    && (asked.write || !held.write)
                    && self.resource.is_some()
                    // There are none without a policy, so a grant has one.
                    && !self.rules.is_empty()
                    && self.grant_id != self.parent
                    && now.is_some_and(|now| now < expires_at_ms && expires_at_ms <= expiry)
            }
            Verdict::Denied(why) => {
                use Denial::*;
                let time = match why {
                    PolicyUnavailable | PolicyInvalid => true,
                    TimeUnavailable => now.is_none(),
                    _ => now.is_some(),
                };
                let resource = match why {
                    PolicyUnavailable | PolicyInvalid | TimeUnavailable | GrantIdInUse => true,
                    ResourceUnresolved => self.resource.is_none(),
                    _ => self.resource.is_some(),
                };
                // These reasons say that the parent exists, so its ID is in use.
                let parent_exists = matches!(
                    why,
                    ParentNotHeld
                        | ParentResourceMismatch
                        | ParentInvalid
                        | ParentTerminated
                        | ParentRevoked
                        | ParentExpired
                        | RequestExpired
                        | NoCommonRights
                );
                let expired = match (why, now) {
                    (RequestExpired, Some(now)) => expiry <= now,
                    (NoCommonRights, Some(now)) => now < expiry,
                    _ => true,
                };
                (why == PolicyUnavailable) == self.policy_revision.is_none()
                    && time
                    && resource
                    && (!parent_exists || self.grant_id != self.parent)
                    && expired
            }
        };
        verdict
            && are_rules(&self.rules)
            && (self.policy_revision.is_some() || self.rules.is_empty())
    }
}

/// A launch that will not go ahead. The collector adds who asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub request_id: u128,
    pub reason: Refused,
    pub profile: Option<Label>,
    pub correlation: Correlation,
    /// The authority that the grant was asked from, if one was.
    pub parent: Option<u128>,
    /// The workload and sandbox that the host had chosen, if it had.
    pub workload: Option<u128>,
    pub sandbox: Option<u128>,
    /// The policy that was loaded, if one was, and the rules of it that match.
    pub policy_revision: Option<[u8; 32]>,
    pub rules: Vec<Label>,
    /// The reason that the helper gave, if it was the helper that refused.
    pub detail: Option<Reason>,
}

/// Why a launch was refused. Each case holds only what may go with it: `after`
/// is the decision that came first.
///
/// An unauthenticated caller has no case. The collector knows the sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    InvalidRequest,
    PlatformUnsupported {
        unmet: Vec<String>,
    },
    ProfileUnsupported {
        unmet: Vec<String>,
    },
    PrerequisiteUnmet {
        unmet: Vec<String>,
        after: Option<u128>,
    },
    AuditUnavailable {
        after: Option<u128>,
    },
    InputNotGranted {
        after: u128,
    },
    InputRefused {
        after: u128,
    },
    OrderRefused {
        after: u128,
    },
}

impl Refused {
    /// The name that an audit record holds.
    pub fn name(&self) -> &'static str {
        match self {
            Refused::InvalidRequest => reason::INVALID_REQUEST,
            Refused::PlatformUnsupported { .. } => reason::PLATFORM_UNSUPPORTED,
            Refused::ProfileUnsupported { .. } => reason::PROFILE_UNSUPPORTED,
            Refused::PrerequisiteUnmet { .. } => reason::PREREQUISITE_UNMET,
            Refused::AuditUnavailable { .. } => reason::AUDIT_UNAVAILABLE,
            Refused::InputNotGranted { .. } => reason::INPUT_NOT_GRANTED,
            Refused::InputRefused { .. } => reason::INPUT_REFUSED,
            Refused::OrderRefused { .. } => reason::ORDER_REFUSED,
        }
    }

    pub fn after(&self) -> Option<u128> {
        match *self {
            Refused::InvalidRequest
            | Refused::PlatformUnsupported { .. }
            | Refused::ProfileUnsupported { .. } => None,
            Refused::PrerequisiteUnmet { after, .. } | Refused::AuditUnavailable { after } => after,
            Refused::InputNotGranted { after }
            | Refused::InputRefused { after }
            | Refused::OrderRefused { after } => Some(after),
        }
    }

    pub fn unmet(&self) -> Option<&[String]> {
        match self {
            Refused::PlatformUnsupported { unmet }
            | Refused::ProfileUnsupported { unmet }
            | Refused::PrerequisiteUnmet { unmet, .. } => Some(unmet),
            _ => None,
        }
    }
}

impl Refusal {
    pub(super) fn is_sound(&self) -> bool {
        // What is unmet, each once, and the profile that needs it.
        let unmet = self.reason.unmet().is_none_or(|unmet| {
            let once = |(i, name)| !unmet[..i].contains(name);
            !unmet.is_empty()
                && unmet.len() <= UNMET_MAX
                && unmet.iter().all(|name| is_token(name))
                && unmet.iter().enumerate().all(once)
                && self.profile.is_some()
        });
        // No helper was asked about these.
        let asked = !matches!(
            self.reason,
            Refused::InvalidRequest | Refused::InputNotGranted { .. }
        );
        unmet
            && (asked || self.detail.is_none())
            && are_rules(&self.rules)
            && (self.policy_revision.is_some() || self.rules.is_empty())
    }
}

/// A record names at most [`RULES_MAX`] rules, and each only once.
pub(super) fn are_rules(rules: &[Label]) -> bool {
    let once = |(i, rule)| !rules[..i].contains(rule);
    rules.len() <= RULES_MAX && rules.iter().enumerate().all(once)
}

/// The audit schema's `token`.
pub(super) fn is_token(text: &str) -> bool {
    let lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
    text.len() <= 64
        && text.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && text.bytes().all(lower)
}

impl Out {
    pub(super) fn decision(&mut self, d: &Decision) -> io::Result<()> {
        self.id(d.request_id);
        self.text(d.input.as_str())?;
        for holder in [d.requester, d.recipient] {
            self.id(holder.subject);
            self.id(holder.sandbox);
        }
        self.id(d.parent);
        self.id(d.grant_id);
        self.maybe(d.resource);
        self.rights(d.requested);
        self.rights(d.requested_delegable);
        self.u64(d.requested_expires_at_ms);
        self.maybe_u64(d.decided_at_ms);
        self.u64(d.generation);
        self.policy(d.policy_revision, &d.rules)?;
        self.correlation(d.correlation);
        match d.verdict {
            Verdict::Granted {
                held,
                expires_at_ms,
                committed,
            } => {
                self.0.push(0);
                self.rights(held);
                self.u64(expires_at_ms);
                self.0.push(u8::from(committed));
            }
            Verdict::Denied(why) => self.0.push(why.code()),
        }
        Ok(())
    }

    pub(super) fn refusal(&mut self, r: &Refusal) -> io::Result<()> {
        self.id(r.request_id);
        self.0.push(match r.reason {
            Refused::InvalidRequest => 1,
            Refused::PlatformUnsupported { .. } => 2,
            Refused::ProfileUnsupported { .. } => 3,
            Refused::PrerequisiteUnmet { .. } => 4,
            Refused::AuditUnavailable { .. } => 5,
            Refused::InputNotGranted { .. } => 6,
            Refused::InputRefused { .. } => 7,
            Refused::OrderRefused { .. } => 8,
        });
        if let Some(unmet) = r.reason.unmet() {
            self.length(unmet.len())?;
            for name in unmet {
                self.text(name)?;
            }
        }
        match r.reason {
            Refused::PrerequisiteUnmet { after, .. } | Refused::AuditUnavailable { after } => {
                self.maybe(after);
            }
            Refused::InputNotGranted { after }
            | Refused::InputRefused { after }
            | Refused::OrderRefused { after } => self.id(after),
            _ => {}
        }
        self.0.push(u8::from(r.profile.is_some()));
        if let Some(profile) = &r.profile {
            self.text(profile.as_str())?;
        }
        self.correlation(r.correlation);
        for id in [r.parent, r.workload, r.sandbox] {
            self.maybe(id);
        }
        self.policy(r.policy_revision, &r.rules)?;
        self.reason(r.detail);
        Ok(())
    }

    fn rights(&mut self, r: Rights) {
        self.0.push(u8::from(r.read) | u8::from(r.write) << 1);
    }

    fn maybe_u64(&mut self, number: Option<u64>) {
        self.0.push(u8::from(number.is_some()));
        if let Some(number) = number {
            self.u64(number);
        }
    }

    fn policy(&mut self, revision: Option<[u8; 32]>, rules: &[Label]) -> io::Result<()> {
        self.0.push(u8::from(revision.is_some()));
        if let Some(revision) = revision {
            self.0.extend(revision);
        }
        self.length(rules.len())?;
        for rule in rules {
            self.text(rule.as_str())?;
        }
        Ok(())
    }

    fn correlation(&mut self, correlation: Correlation) {
        match correlation {
            Correlation::NotSupplied => self.0.push(0),
            Correlation::Redacted => self.0.push(1),
            Correlation::Given(id) => {
                self.0.push(2);
                self.id(id);
            }
        }
    }
}

impl Fields<'_> {
    pub(super) fn decision(&mut self) -> Option<Decision> {
        let request_id = self.id()?;
        let input = self.label()?;
        let requester = self.holder()?;
        let recipient = self.holder()?;
        let parent = self.id()?;
        let grant_id = self.id()?;
        let resource = self.maybe()?;
        let requested = self.rights()?;
        let requested_delegable = self.rights()?;
        let requested_expires_at_ms = self.u64()?;
        let decided_at_ms = match self.byte()? {
            0 => None,
            1 => Some(self.u64()?),
            _ => return None,
        };
        let generation = self.u64()?;
        let (policy_revision, rules) = self.policy()?;
        let correlation = self.correlation()?;
        let verdict = match self.byte()? {
            0 => Verdict::Granted {
                held: self.rights()?,
                expires_at_ms: self.u64()?,
                committed: match self.byte()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
            },
            why => Verdict::Denied(Denial::from_code(why)?),
        };
        Some(Decision {
            request_id,
            input,
            requester,
            recipient,
            parent,
            grant_id,
            resource,
            requested,
            requested_delegable,
            requested_expires_at_ms,
            decided_at_ms,
            generation,
            policy_revision,
            rules,
            correlation,
            verdict,
        })
    }

    pub(super) fn refusal(&mut self) -> Option<Refusal> {
        let request_id = self.id()?;
        let unmet = |f: &mut Self| f.list(UNMET_MAX, Fields::text);
        let reason = match self.byte()? {
            1 => Refused::InvalidRequest,
            2 => Refused::PlatformUnsupported {
                unmet: unmet(self)?,
            },
            3 => Refused::ProfileUnsupported {
                unmet: unmet(self)?,
            },
            4 => Refused::PrerequisiteUnmet {
                unmet: unmet(self)?,
                after: self.maybe()?,
            },
            5 => Refused::AuditUnavailable {
                after: self.maybe()?,
            },
            6 => Refused::InputNotGranted { after: self.id()? },
            7 => Refused::InputRefused { after: self.id()? },
            8 => Refused::OrderRefused { after: self.id()? },
            _ => return None,
        };
        let profile = match self.byte()? {
            0 => None,
            1 => Some(self.label()?),
            _ => return None,
        };
        let correlation = self.correlation()?;
        let parent = self.maybe()?;
        let workload = self.maybe()?;
        let sandbox = self.maybe()?;
        let (policy_revision, rules) = self.policy()?;
        let detail = self.reason()?;
        Some(Refusal {
            request_id,
            reason,
            profile,
            correlation,
            parent,
            workload,
            sandbox,
            policy_revision,
            rules,
            detail,
        })
    }

    fn policy(&mut self) -> Option<(Option<[u8; 32]>, Vec<Label>)> {
        let revision = match self.byte()? {
            0 => None,
            1 => Some(self.array()?),
            _ => return None,
        };
        Some((revision, self.list(RULES_MAX, Fields::label)?))
    }

    fn correlation(&mut self) -> Option<Correlation> {
        Some(match self.byte()? {
            0 => Correlation::NotSupplied,
            1 => Correlation::Redacted,
            2 => Correlation::Given(self.id()?),
            _ => return None,
        })
    }
}

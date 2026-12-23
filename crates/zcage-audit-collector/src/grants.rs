//! The committed grants that the collector has kept since it started. An intent
//! may act on these and on nothing else (SEC-AUD-002, SEC-AUD-005).
//!
//! They are held in memory only. So after a restart an intent for an earlier
//! decision is refused, and nothing starts.

use std::collections::HashMap;
use zcage_protocol::message::audit::{Event, Said, Verdict};

struct Grant {
    request_id: u128,
    policy_revision: [u8; 32],
    expires_at_ms: u64,
}

/// By the user that sent the decision and its event ID. `None` for an ID that
/// two records of that user have, so neither says what was granted.
#[derive(Default)]
pub(crate) struct Grants(HashMap<(u32, u128), Option<Grant>>);

impl Grants {
    /// Whether `event` may be kept. Only an intent has anything to show: a grant
    /// for each decision it names, from the ordering user, for this request,
    /// under this policy, that has not expired.
    pub(crate) fn allow(&self, event: &Event, now_ms: u64) -> bool {
        let Event::Intent {
            launch, decisions, ..
        } = event
        else {
            return true;
        };
        decisions.iter().all(|&decision| {
            let held = self.0.get(&(launch.caller, decision));
            held.and_then(Option::as_ref).is_some_and(|grant| {
                grant.request_id == launch.request_id
                    && grant.policy_revision == launch.policy_revision
                    && now_ms < grant.expires_at_ms
            })
        })
    }

    /// `said` is durable.
    pub(crate) fn kept(&mut self, sender: u32, said: &Said, now_ms: u64) {
        let Event::Decision(decision) = &said.event else {
            return;
        };
        let Verdict::Granted {
            expires_at_ms,
            committed: true,
            ..
        } = decision.verdict
        else {
            return;
        };
        let Some(policy_revision) = decision.policy_revision else {
            return;
        };
        self.0.retain(|_, held| {
            held.as_ref()
                .is_none_or(|grant| now_ms < grant.expires_at_ms)
        });
        let grant = Grant {
            request_id: decision.request_id,
            policy_revision,
            expires_at_ms,
        };
        self.0.entry((sender, said.event_id)).or_insert(Some(grant));
    }

    /// Another record of this user has this ID.
    pub(crate) fn disputed(&mut self, sender: u32, event_id: u128) {
        self.0.insert((sender, event_id), None);
    }
}

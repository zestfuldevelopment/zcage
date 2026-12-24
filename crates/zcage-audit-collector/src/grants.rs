//! The committed grants that the collector has kept since it started. An intent
//! may act on these and on nothing else (SEC-AUD-002, SEC-AUD-005).
//!
//! They are held in memory only. So after a restart an intent for an earlier
//! decision is refused, and nothing starts. How many are held is bounded, and
//! each user has a share of their own.

use std::collections::{HashMap, VecDeque};
use zcage_protocol::message::audit::{Event, Said, Verdict};

/// The most grants that one user has here. One intent names at most 64.
const PER_USER: usize = 1024;
/// The most grants here in all.
const TOTAL: usize = 16384;

struct Grant {
    event_id: u128,
    request_id: u128,
    policy_revision: [u8; 32],
    expires_at_ms: u64,
}

pub(crate) struct Grants {
    /// By the user that sent the decisions, the oldest first.
    users: HashMap<u32, VecDeque<Grant>>,
    held: usize,
    per_user: usize,
    total: usize,
}

impl Default for Grants {
    fn default() -> Grants {
        Grants::of(PER_USER, TOTAL)
    }
}

impl Grants {
    fn of(per_user: usize, total: usize) -> Grants {
        Grants {
            users: HashMap::new(),
            held: 0,
            per_user,
            total,
        }
    }

    /// Whether `event` may be kept. Only an intent has anything to show: a grant
    /// for each decision it names, from the ordering user, for this request,
    /// under this policy, that has not expired. `disputed` says whether the
    /// store has two records of a user under one ID, so that neither says what
    /// was granted.
    pub(crate) fn allow(
        &self,
        event: &Event,
        now_ms: u64,
        disputed: impl Fn(u32, u128) -> bool,
    ) -> bool {
        let Event::Intent {
            launch, decisions, ..
        } = event
        else {
            return true;
        };
        let mine = self.users.get(&launch.caller);
        decisions.iter().all(|&decision| {
            let held = mine.and_then(|all| all.iter().find(|g| g.event_id == decision));
            held.is_some_and(|grant| {
                grant.request_id == launch.request_id
                    && grant.policy_revision == launch.policy_revision
                    && now_ms < grant.expires_at_ms
            }) && !disputed(launch.caller, decision)
        })
    }

    /// `said` is durable. If there is no room for its grant, the expired ones go
    /// first. Then the oldest goes: of the sender's own if their share is full,
    /// and else of whoever holds the most.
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
        let mine = self.users.get(&sender);
        if mine.is_some_and(|all| all.iter().any(|g| g.event_id == said.event_id)) {
            return;
        }
        if self.held >= self.total || self.count(sender) >= self.per_user {
            self.drop_expired(now_ms);
        }
        if self.count(sender) >= self.per_user {
            self.drop_oldest(sender);
        } else if self.held >= self.total {
            let most = self.users.iter().max_by_key(|(_, all)| all.len());
            if let Some((&user, _)) = most {
                self.drop_oldest(user);
            }
        }
        self.users.entry(sender).or_default().push_back(Grant {
            event_id: said.event_id,
            request_id: decision.request_id,
            policy_revision,
            expires_at_ms,
        });
        self.held += 1;
    }

    fn count(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, VecDeque::len)
    }

    fn drop_expired(&mut self, now_ms: u64) {
        self.users.retain(|_, all| {
            all.retain(|grant| now_ms < grant.expires_at_ms);
            !all.is_empty()
        });
        self.held = self.users.values().map(VecDeque::len).sum();
    }

    fn drop_oldest(&mut self, user: u32) {
        let Some(all) = self.users.get_mut(&user) else {
            return;
        };
        if all.pop_front().is_some() {
            self.held -= 1;
        }
        if all.is_empty() {
            self.users.remove(&user);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use zcage_protocol::message::audit::{Correlation, Decision, Launched};
    use zcage_protocol::message::{Command, Holder, Label, Rights};

    fn said(event_id: u128, expires_at_ms: u64) -> Said {
        let read = Rights {
            read: true,
            write: false,
        };
        let holder = Holder {
            subject: 1,
            sandbox: 2,
        };
        let decision = Decision {
            request_id: 9,
            input: Label::new("source").unwrap(),
            requester: holder,
            recipient: holder,
            parent: 3,
            grant_id: 4,
            resource: Some(5),
            requested: read,
            requested_delegable: Rights::default(),
            requested_expires_at_ms: u64::MAX,
            decided_at_ms: Some(1),
            generation: 1,
            policy_revision: Some([1; 32]),
            rules: vec![Label::new("rule").unwrap()],
            correlation: Correlation::NotSupplied,
            verdict: Verdict::Granted {
                held: read,
                expires_at_ms,
                committed: true,
            },
        };
        Said {
            event_id,
            epoch: 1,
            sequence: 1,
            at: Duration::from_secs(1),
            event: Event::Decision(Box::new(decision)),
        }
    }

    fn allows(grants: &Grants, caller: u32, decision: u128) -> bool {
        let intent = Event::Intent {
            launch: Launched {
                request_id: 9,
                caller,
                parent: 3,
                workload: 1,
                sandbox: 2,
                gvisor: Label::new("release").unwrap(),
                policy_revision: [1; 32],
                rules: Vec::new(),
            },
            profile: Label::new("explorer").unwrap(),
            decisions: vec![decision],
            command: Command::new(vec!["/probe".to_owned()]).unwrap(),
        };
        grants.allow(&intent, 100, |_, _| false)
    }

    fn held(grants: &Grants, user: u32) -> Vec<u128> {
        let all = grants.users.get(&user).into_iter().flatten();
        all.map(|g| g.event_id).collect()
    }

    /// SEC-AUD-002: a user who fills their share loses their own oldest grant
    /// and nobody else's.
    #[test]
    fn a_full_share_drops_its_own_oldest() {
        let mut grants = Grants::of(2, 10);
        grants.kept(7, &said(1, 1000), 100);
        for id in 1..=3 {
            grants.kept(8, &said(id, 1000), 100);
        }
        assert_eq!(held(&grants, 7), [1]);
        assert_eq!(held(&grants, 8), [2, 3]);
        assert_eq!(grants.held, 3);
        assert!(!allows(&grants, 8, 1));
        assert!(allows(&grants, 8, 3));
        // Sent again, it is remembered again.
        grants.kept(8, &said(1, 1000), 100);
        assert_eq!(held(&grants, 8), [3, 1]);
        // One that is held is not held twice.
        grants.kept(8, &said(1, 1000), 100);
        assert_eq!(held(&grants, 8), [3, 1]);
        assert_eq!(grants.held, 3);
    }

    /// SEC-AUD-002: when the whole is full, the user with the most loses one.
    #[test]
    fn a_full_whole_drops_from_the_largest_share() {
        let mut grants = Grants::of(3, 4);
        for id in 1..=3 {
            grants.kept(7, &said(id, 1000), 100);
        }
        grants.kept(8, &said(1, 1000), 100);
        grants.kept(9, &said(1, 1000), 100);
        assert_eq!(held(&grants, 7), [2, 3]);
        assert_eq!(held(&grants, 8), [1]);
        assert_eq!(held(&grants, 9), [1]);
        assert_eq!(grants.held, 4);
    }

    #[test]
    fn expired_grants_make_room_first() {
        let mut grants = Grants::of(2, 3);
        grants.kept(7, &said(1, 1000), 100);
        grants.kept(7, &said(2, 101), 100);
        grants.kept(8, &said(1, 101), 100);
        // The share of 7 is full, and so is the whole.
        grants.kept(7, &said(3, 1000), 101);
        assert_eq!(held(&grants, 7), [1, 3]);
        assert!(held(&grants, 8).is_empty());
        assert!(!grants.users.contains_key(&8));
        assert_eq!(grants.held, 2);
    }
}

//! The committed grants that the collector has kept since it started. An intent
//! may act on these and on nothing else (SEC-AUD-002, SEC-AUD-005).
//!
//! They are held in memory only. So after a restart an intent for an earlier
//! decision is refused, and nothing starts. How many are held is bounded, and
//! each user has a share of their own.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use zcage_protocol::message::audit::{Event, Said, Verdict};
use zcage_protocol::message::{Holder, Label};

/// The most grants that one user has here. One intent names at most 64.
const PER_USER: usize = 1024;
/// The most grants here in all.
const TOTAL: usize = 16384;

struct Grant {
    event_id: u128,
    request_id: u128,
    input: Label,
    recipient: Holder,
    parent: u128,
    policy_revision: [u8; 32],
    expires_at_ms: u64,
    /// When the collector got it, and how long it then had, both on a clock
    /// that nobody sets. So setting the host's clock back does not make a kept
    /// grant last longer.
    since: Duration,
    left: Duration,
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

    /// Whether `event` may be stored. Only an intent has anything to show: a
    /// grant for each decision it names, from the ordering user, for this
    /// request, to its workload and sandbox, under this policy, that has not
    /// expired, and no two for one input. It names the parent that all of them
    /// share, or none if they differ. `disputed` says whether the store has two
    /// records of a user under one ID, so that neither says what was granted.
    /// `now_ms` is `None` if the host's clock gives no time.
    pub(crate) fn allow(
        &self,
        event: &Event,
        now_ms: Option<u64>,
        at: Duration,
        disputed: impl Fn(u32, u128) -> bool,
    ) -> bool {
        let Event::Intent {
            launch, decisions, ..
        } = event
        else {
            return true;
        };
        let Some(now_ms) = now_ms else {
            return false;
        };
        let recipient = Holder {
            subject: launch.workload,
            sandbox: launch.sandbox,
        };
        let mine = self.users.get(&launch.caller);
        let mut inputs = Vec::new();
        let mut parents = Vec::new();
        let granted = decisions.iter().all(|&decision| {
            let held = mine.and_then(|all| all.iter().find(|g| g.event_id == decision));
            held.is_some_and(|grant| {
                let once = !inputs.contains(&&grant.input);
                inputs.push(&grant.input);
                parents.push(grant.parent);
                once && grant.request_id == launch.request_id
                    && grant.recipient == recipient
                    && grant.policy_revision == launch.policy_revision
                    && now_ms < grant.expires_at_ms
                    && at.saturating_sub(grant.since) < grant.left
            }) && !disputed(launch.caller, decision)
        });
        parents.dedup();
        let shared = match parents[..] {
            [one] => Some(one),
            _ => None,
        };
        granted && launch.parent == shared
    }

    /// `said` is durable. If there is no room for its grant, the oldest one
    /// goes: of the sender's own if their share is full, and else of whoever
    /// holds the most.
    pub(crate) fn kept(&mut self, sender: u32, said: &Said, now_ms: Option<u64>, at: Duration) {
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
        let (Some(policy_revision), Some(now_ms)) = (decision.policy_revision, now_ms) else {
            return;
        };
        // Never longer than from the decision to the expiry, also if the clock
        // is behind the one that the decision was made by.
        let from = now_ms.max(decision.decided_at_ms.unwrap_or(0));
        let mine = self.users.get(&sender);
        if mine.is_some_and(|all| all.iter().any(|g| g.event_id == said.event_id)) {
            return;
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
            input: decision.input.clone(),
            recipient: decision.recipient,
            parent: decision.parent,
            policy_revision,
            expires_at_ms,
            since: at,
            left: Duration::from_millis(expires_at_ms.saturating_sub(from)),
        });
        self.held += 1;
    }

    fn count(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, VecDeque::len)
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
    use zcage_protocol::message::audit::{Correlation, Decision, Launched, Redacted};
    use zcage_protocol::message::{Command, Limits, Rights};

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
        allows_at(grants, caller, decision, Some(100), start())
    }

    /// Some time on the collector's own clock.
    fn start() -> Duration {
        Duration::from_secs(1000)
    }

    fn keep(grants: &mut Grants, sender: u32, said: &Said) {
        grants.kept(sender, said, Some(100), start());
    }

    fn allows_at(
        grants: &Grants,
        caller: u32,
        decision: u128,
        now_ms: Option<u64>,
        at: Duration,
    ) -> bool {
        let intent = Event::Intent {
            launch: Launched {
                request_id: 9,
                caller,
                parent: Some(3),
                workload: 1,
                sandbox: 2,
                gvisor: Label::new("release").unwrap(),
                policy_revision: [1; 32],
                rules: Vec::new(),
            },
            profile: Label::new("explorer").unwrap(),
            decisions: vec![decision],
            command: Redacted::of(&Command::new(vec!["/probe".to_owned()]).unwrap()),
            limits: Limits {
                cpu_thousandths: 1_000,
                memory_bytes: 1 << 28,
                processes: 64,
                scratch_bytes: 1 << 26,
                wall_ms: 60_000,
                input_bytes: 1 << 20,
                input_entries: 100,
            },
        };
        grants.allow(&intent, now_ms, at, |_, _| false)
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
        keep(&mut grants, 7, &said(1, 1000));
        for id in 1..=3 {
            keep(&mut grants, 8, &said(id, 1000));
        }
        assert_eq!(held(&grants, 7), [1]);
        assert_eq!(held(&grants, 8), [2, 3]);
        assert_eq!(grants.held, 3);
        assert!(!allows(&grants, 8, 1));
        assert!(allows(&grants, 8, 3));
        // Sent again, it is remembered again.
        keep(&mut grants, 8, &said(1, 1000));
        assert_eq!(held(&grants, 8), [3, 1]);
        // One that is held is not held twice.
        keep(&mut grants, 8, &said(1, 1000));
        assert_eq!(held(&grants, 8), [3, 1]);
        assert_eq!(grants.held, 3);
    }

    /// SEC-AUD-002: when the whole is full, the user with the most loses one.
    #[test]
    fn a_full_whole_drops_from_the_largest_share() {
        let mut grants = Grants::of(3, 4);
        for id in 1..=3 {
            keep(&mut grants, 7, &said(id, 1000));
        }
        keep(&mut grants, 8, &said(1, 1000));
        keep(&mut grants, 9, &said(1, 1000));
        assert_eq!(held(&grants, 7), [2, 3]);
        assert_eq!(held(&grants, 8), [1]);
        assert_eq!(held(&grants, 9), [1]);
        assert_eq!(grants.held, 4);
    }

    /// SEC-AUTH-004: a clock that is set back does not make a kept grant last
    /// longer, and one that gives no time allows none.
    #[test]
    fn a_grant_ends_however_the_clock_is_set() {
        let after = |ms| start() + Duration::from_millis(ms);
        let mut grants = Grants::default();
        keep(&mut grants, 7, &said(1, 1000));
        assert!(allows_at(&grants, 7, 1, Some(100), after(899)));
        // Its time has passed, though the clock does not show it.
        assert!(!allows_at(&grants, 7, 1, Some(100), after(900)));
        // Sending it again gives it no new time.
        grants.kept(7, &said(1, 1000), Some(100), after(500));
        assert!(!allows_at(&grants, 7, 1, Some(100), after(900)));
        // Set back to before the decision, it has only the time that is left.
        assert!(allows_at(&grants, 7, 1, Some(0), after(899)));
        assert!(!allows_at(&grants, 7, 1, Some(0), after(900)));
        assert!(!allows_at(&grants, 7, 1, Some(1000), after(0)));
        assert!(!allows_at(&grants, 7, 1, None, after(0)));

        // Got while the clock was behind the decision's: no longer than from
        // the decision, at 1, to the expiry.
        grants.kept(8, &said(1, 1000), Some(0), start());
        assert!(allows_at(&grants, 8, 1, Some(0), after(998)));
        assert!(!allows_at(&grants, 8, 1, Some(0), after(999)));

        // With no time, nothing is remembered.
        grants.kept(9, &said(1, 1000), None, start());
        assert!(held(&grants, 9).is_empty());
    }
}

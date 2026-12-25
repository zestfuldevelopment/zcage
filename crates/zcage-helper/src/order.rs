//! What the helper checks in an order before it touches anything (SEC-RES-001,
//! SEC-AUTH-005).

use crate::calls;
use std::collections::BTreeSet;
use zcage_protocol::message::{
    Granted, INPUTS_MAX, Label, Launch, Limits, RULES_MAX, Reason, Rights,
};

/// The most that any order may ask for. A larger value is refused, never lowered.
pub const CAPS: Limits = Limits {
    cpu_thousandths: 2_000,
    memory_bytes: 1 << 30,
    processes: 256,
    scratch_bytes: 64 << 20,
    wall_ms: 600_000,
    input_bytes: 64 << 20,
    input_entries: 10_000,
};
/// The kernel takes no CPU quota under a hundredth of a CPU.
const LEAST_CPU: u32 = 10;

/// Checks everything the helper can judge. Call it again just before the start,
/// because time has passed by then. A task whose time is counted from this check
/// is over by its time limit before its grant is (SEC-AUTH-004). **What the helper
/// writes while the task runs can make its end late, and so can a computer that
/// sleeps:** published limits, under "Time limits" in `docs/design/zb-m1-helper.md`.
pub fn check(order: &Launch, now_ms: u64) -> Result<(), Reason> {
    let l = &order.limits;
    let sizes = [
        (l.cpu_thousandths.into(), CAPS.cpu_thousandths.into()),
        (l.memory_bytes, CAPS.memory_bytes),
        (l.processes.into(), CAPS.processes.into()),
        (l.scratch_bytes, CAPS.scratch_bytes),
        (l.wall_ms.into(), CAPS.wall_ms.into()),
        (l.input_bytes, CAPS.input_bytes),
        (l.input_entries.into(), CAPS.input_entries.into()),
    ];
    // Zero would mean "no limit" to some of the files it is written to.
    if sizes.iter().any(|&(asked, _): &(u64, u64)| asked == 0) || l.cpu_thousandths < LEAST_CPU {
        return Err(Reason::InvalidOrder);
    }
    if sizes.iter().any(|&(asked, cap)| asked > cap) {
        return Err(Reason::OverCap);
    }

    let all = &order.granted;
    let within = |a: Rights, b: Rights| (!a.read || b.read) && (!a.write || b.write);
    let both = |a: Rights, b: Rights| Rights {
        read: a.read && b.read,
        write: a.write && b.write,
    };
    // The decision contract. The audit schema refuses a record that breaks it.
    let consistent = |g: &Granted| {
        within(g.held, g.requested)
            // The core gives exactly these on, never fewer.
            && g.delegable == both(g.requested_delegable, g.held)
            // A right comes from a rule.
            && !g.rules.is_empty()
            && g.decided_at_ms < g.expires_at_ms
            && g.expires_at_ms <= g.requested_expires_at_ms
    };
    // An owner's rule IDs are unique, and a rule names one resource. So none is there
    // twice, also not for two inputs.
    let rules: Vec<&str> = all
        .iter()
        .flat_map(|g| g.rules.iter().map(Label::as_str))
        .collect();
    let sound = (1..=INPUTS_MAX).contains(&all.len())
        && all.iter().all(consistent)
        && differ(all.iter().map(|g| g.input.as_str()))
        && differ(all.iter().map(|g| g.event_id))
        && differ(all.iter().map(|g| g.resource))
        && differ(all.iter().map(|g| g.grant_id))
        // No grant comes from itself or from another one of this launch.
        && !all.iter().any(|g| all.iter().any(|other| other.parent == g.grant_id))
        && rules.len() <= RULES_MAX
        && differ(rules);
    // Without an input there is none, and that is not sound.
    let Some(first_end) = all.iter().map(|g| g.expires_at_ms).min().filter(|_| sound) else {
        return Err(Reason::InvalidOrder);
    };
    if now_ms >= first_end {
        return Err(Reason::Expired);
    }
    if now_ms.saturating_add(l.wall_ms.into()) > first_end {
        return Err(Reason::OutlastsGrant);
    }
    // The sandbox gets copies, so a right to write could not be honoured.
    if all.iter().any(|g| !g.held.read || g.held.write) {
        return Err(Reason::RightNotEnforced);
    }
    // Each profile that can be enforced has a list of system calls (SEC-ISO-003).
    if calls::of(order.profile.as_str()).is_none() {
        return Err(Reason::RightNotEnforced);
    }
    Ok(())
}

/// Whether no two of them are the same.
fn differ<T: Ord>(all: impl IntoIterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    all.into_iter().all(|one| seen.insert(one))
}

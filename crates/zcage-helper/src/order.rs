//! What the helper checks in an order before it touches anything (SEC-RES-001,
//! SEC-AUTH-005).

use crate::calls;
use zcage_protocol::message::{Launch, Limits, Reason, Rights};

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
/// because time has passed by then. A task that starts right after it ends by
/// its time limit before its grant does (SEC-AUTH-004).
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

    let g = &order.granted;
    let within = |a: Rights, b: Rights| (!a.read || b.read) && (!a.write || b.write);
    let both = |a: Rights, b: Rights| Rights {
        read: a.read && b.read,
        write: a.write && b.write,
    };
    // The decision contract. The audit schema refuses a record that breaks it.
    let consistent = within(g.held, g.requested)
        // The core gives exactly these on, never fewer.
        && g.delegable == both(g.requested_delegable, g.held)
        // A right comes from a rule, and an owner's rule IDs are unique.
        && !g.rules.is_empty()
        && (1..g.rules.len()).all(|n| !g.rules[..n].contains(&g.rules[n]))
        && g.grant_id != g.parent
        && g.decided_at_ms < g.expires_at_ms
        && g.expires_at_ms <= g.requested_expires_at_ms;
    if !consistent {
        return Err(Reason::InvalidOrder);
    }
    if now_ms >= g.expires_at_ms {
        return Err(Reason::Expired);
    }
    if now_ms.saturating_add(l.wall_ms.into()) > g.expires_at_ms {
        return Err(Reason::OutlastsGrant);
    }
    // The sandbox gets copies, so a right to write could not be honoured.
    if !g.held.read || g.held.write {
        return Err(Reason::RightNotEnforced);
    }
    // Each profile that can be enforced has a list of system calls (SEC-ISO-003).
    if calls::of(order.profile.as_str()).is_none() {
        return Err(Reason::RightNotEnforced);
    }
    Ok(())
}

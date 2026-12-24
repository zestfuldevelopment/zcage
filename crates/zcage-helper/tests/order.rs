//! SEC-RES-001 and SEC-AUTH-005: which orders the helper refuses by itself, and
//! where it refuses to run at all.
#![cfg(target_os = "linux")]

mod common;

use common::{BOTH, READ, WRITE, folder, label, order};
use std::ffi::OsString;
use std::path::Path;
use zcage_helper::guard::only_on_a_disposable_machine;
use zcage_helper::order::{CAPS, check};
use zcage_protocol::message::{Granted, INPUTS_MAX, Launch, Limits, RULES_MAX, Reason, Rights};

const NOW: u64 = 1_767_225_600_500;

fn limits(change: impl FnOnce(&mut Limits)) -> Result<(), Reason> {
    let mut order = order();
    change(&mut order.limits);
    check(&order, NOW)
}

fn granted(change: impl FnOnce(&mut Granted)) -> Result<(), Reason> {
    let mut order = order();
    change(&mut order.granted[0]);
    check(&order, NOW)
}

/// The usual order with `count` inputs that have nothing in common.
fn several(count: usize) -> Launch {
    let mut order = order();
    let one = order.granted[0].clone();
    let other = |n: usize| Granted {
        event_id: 0x1000 + n as u128,
        input: label(&format!("input-{n}")),
        parent: 0x2000 + n as u128,
        grant_id: 0x3000 + n as u128,
        resource: 0x4000 + n as u128,
        rules: vec![label(&format!("rule-{n}"))],
        ..one.clone()
    };
    order.granted = (0..count).map(other).collect();
    order
}

#[test]
fn a_good_order_passes_up_to_every_cap() {
    assert_eq!(check(&order(), NOW), Ok(()));
    let mut most = order();
    most.limits = CAPS;
    let end = NOW + u64::from(CAPS.wall_ms);
    (
        most.granted[0].expires_at_ms,
        most.granted[0].requested_expires_at_ms,
    ) = (end, end);
    assert_eq!(check(&most, NOW), Ok(()));
}

#[test]
fn no_limit_may_be_zero_or_over_its_cap() {
    type Change = fn(&mut Limits);
    let fields: [(Change, Change); 7] = [
        (
            |l| l.cpu_thousandths = 0,
            |l| l.cpu_thousandths = CAPS.cpu_thousandths + 1,
        ),
        (
            |l| l.memory_bytes = 0,
            |l| l.memory_bytes = CAPS.memory_bytes + 1,
        ),
        (|l| l.processes = 0, |l| l.processes = CAPS.processes + 1),
        (
            |l| l.scratch_bytes = 0,
            |l| l.scratch_bytes = CAPS.scratch_bytes + 1,
        ),
        (|l| l.wall_ms = 0, |l| l.wall_ms = CAPS.wall_ms + 1),
        (
            |l| l.input_bytes = 0,
            |l| l.input_bytes = CAPS.input_bytes + 1,
        ),
        (
            |l| l.input_entries = 0,
            |l| l.input_entries = CAPS.input_entries + 1,
        ),
    ];
    for (zero, over) in fields {
        assert_eq!(limits(zero), Err(Reason::InvalidOrder));
        assert_eq!(limits(over), Err(Reason::OverCap));
    }
    assert_eq!(limits(|l| l.cpu_thousandths = 9), Err(Reason::InvalidOrder));
}

#[test]
fn an_expired_grant_is_refused() {
    let end = order().granted[0].expires_at_ms;
    let at = |now| check(&order(), now);
    assert_eq!(at(end - 1), Err(Reason::OutlastsGrant));
    assert_eq!(at(end), Err(Reason::Expired));
    assert_eq!(at(u64::MAX), Err(Reason::Expired));
}

#[test]
fn a_task_that_could_outlast_its_grant_is_refused() {
    // SEC-AUTH-004: nothing would end its access when the grant expires.
    let last = order().granted[0].expires_at_ms - u64::from(order().limits.wall_ms);
    assert_eq!(check(&order(), last), Ok(()));
    assert_eq!(check(&order(), last + 1), Err(Reason::OutlastsGrant));
}

#[test]
fn only_reading_can_be_enforced() {
    for held in [Rights::default(), WRITE, BOTH] {
        assert_eq!(granted(|g| g.held = held), Err(Reason::RightNotEnforced));
    }
}

/// SEC-ISO-003: the system calls of a task come from its profile's list.
#[test]
fn a_profile_without_a_list_of_calls_is_refused() {
    for name in ["builder", "Explorer", "explorer2"] {
        let mut order = order();
        order.profile = label(name);
        assert_eq!(check(&order, NOW), Err(Reason::RightNotEnforced), "{name}");
    }
}

#[test]
fn a_grant_that_contradicts_itself_is_refused() {
    let changes: [fn(&mut Granted); 10] = [
        |g| g.requested = WRITE,
        |g| g.delegable = READ,
        |g| (g.requested_delegable, g.delegable) = (BOTH, WRITE),
        // Fewer than the core would pass on.
        |g| g.requested_delegable = READ,
        |g| g.rules.clear(),
        |g| g.rules = vec![label("a"), label("b"), label("a")],
        |g| g.grant_id = g.parent,
        |g| g.decided_at_ms = g.expires_at_ms,
        |g| g.requested_expires_at_ms = g.expires_at_ms - 1,
        |g| g.expires_at_ms = 0,
    ];
    for change in changes {
        assert_eq!(granted(change), Err(Reason::InvalidOrder));
    }
}

#[test]
fn what_the_core_could_have_granted_passes() {
    let change = |g: &mut Granted| {
        (g.requested_delegable, g.delegable) = (BOTH, READ);
        g.rules = vec![label("a"), label("b")];
    };
    assert_eq!(granted(change), Ok(()));
}

#[test]
fn a_launch_takes_one_input_to_the_most() {
    for count in [1, 2, INPUTS_MAX] {
        assert_eq!(check(&several(count), NOW), Ok(()), "{count}");
    }
    for count in [0, INPUTS_MAX + 1] {
        let refused = check(&several(count), NOW);
        assert_eq!(refused, Err(Reason::InvalidOrder), "{count}");
    }
}

#[test]
fn inputs_that_contradict_each_other_are_refused() {
    type Change = fn(&mut [Granted]);
    let changes: [(&str, Change); 7] = [
        ("name", |g| g[2].input = g[0].input.clone()),
        ("resource", |g| g[2].resource = g[0].resource),
        ("grant", |g| g[2].grant_id = g[0].grant_id),
        ("decision", |g| g[2].event_id = g[0].event_id),
        ("rule", |g| g[2].rules = g[0].rules.clone()),
        ("a later one's grant as parent", |g| {
            g[0].parent = g[2].grant_id
        }),
        ("an earlier one's grant as parent", |g| {
            g[2].parent = g[0].grant_id
        }),
    ];
    for (what, change) in changes {
        let mut order = several(3);
        change(&mut order.granted);
        assert_eq!(check(&order, NOW), Err(Reason::InvalidOrder), "{what}");
    }
    // One authority may be behind several.
    let mut order = several(3);
    order.granted[2].parent = order.granted[0].parent;
    assert_eq!(check(&order, NOW), Ok(()));
}

/// SEC-AUD-002: one record names the rules of all inputs.
#[test]
fn the_rules_of_all_inputs_count_together() {
    let with = |counts: [usize; 2]| {
        let mut order = several(2);
        for (n, count) in counts.into_iter().enumerate() {
            let rules = (0..count).map(|rule| label(&format!("r{n}-{rule}")));
            order.granted[n].rules = rules.collect();
        }
        check(&order, NOW)
    };
    assert_eq!(with([RULES_MAX - 1, 1]), Ok(()));
    for counts in [[RULES_MAX, 1], [40, 40]] {
        assert_eq!(with(counts), Err(Reason::InvalidOrder), "{counts:?}");
    }
}

#[test]
fn every_input_is_checked_and_the_first_expiry_counts() {
    for n in 0..3 {
        let changed = |change: fn(&mut Granted), now| {
            let mut order = several(3);
            change(&mut order.granted[n]);
            check(&order, now)
        };
        let bad = changed(|g| g.delegable = READ, NOW);
        assert_eq!(bad, Err(Reason::InvalidOrder), "{n}");
        let unread = changed(|g| g.held = Rights::default(), NOW);
        assert_eq!(unread, Err(Reason::RightNotEnforced), "{n}");
        let sooner: fn(&mut Granted) = |g| g.expires_at_ms = NOW + 30_000;
        let last = NOW + 30_000 - u64::from(order().limits.wall_ms);
        assert_eq!(changed(sooner, last), Ok(()), "{n}");
        assert_eq!(changed(sooner, last + 1), Err(Reason::OutlastsGrant), "{n}");
        assert_eq!(changed(sooner, NOW + 30_000), Err(Reason::Expired), "{n}");
    }
}

#[test]
fn a_contradiction_is_named_before_an_expiry() {
    let mut bad: Launch = order();
    bad.limits.memory_bytes = 0;
    assert_eq!(check(&bad, u64::MAX), Err(Reason::InvalidOrder));
}

#[test]
fn it_runs_on_a_disposable_machine_only() {
    let here = folder("guard");
    let image = here.join("imagedata.json");
    std::fs::write(&image, "[]").unwrap();
    let ask = |actions: Option<&str>, runner: Option<&str>, image: &Path| {
        let variable = |name: &str| match name {
            "GITHUB_ACTIONS" => actions.map(OsString::from),
            "RUNNER_ENVIRONMENT" => runner.map(OsString::from),
            other => panic!("asked for {other}"),
        };
        only_on_a_disposable_machine(variable, image)
    };
    let (yes, hosted) = (Some("true"), Some("github-hosted"));
    assert_eq!(ask(yes, hosted, &image), Ok(()));
    let no = Err(Reason::NotDisposable);
    assert_eq!(ask(None, hosted, &image), no);
    assert_eq!(ask(Some("false"), hosted, &image), no);
    assert_eq!(ask(yes, None, &image), no);
    assert_eq!(ask(yes, Some("self-hosted"), &image), no);
    assert_eq!(ask(yes, hosted, &here.join("missing")), no);
    assert_eq!(ask(yes, hosted, &here), no);
}

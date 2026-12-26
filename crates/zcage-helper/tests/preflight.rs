//! SEC-PLAT-002, SEC-ISO-001: everything that is missing is named, and what nobody
//! looked at never counts as fine. All machines here are made up, except in the last
//! two tests.
#![cfg(target_os = "linux")]

mod common;

use zcage_artifacts::{Cpu, LIST};
use zcage_helper::evaluated::{REVIEWED, SYSTEMS, System};
use zcage_helper::preflight::{Facts, Groups, IDS, NAMESPACES, judge, may_go_on};
use zcage_protocol::message::Reason;
use zcage_protocol::message::needs::{Answer, Condition as C, State};
use zcage_protocol::ranges::{Block, Lists, Wrong};

const TESTED: &[System] = &[
    System {
        series: "7.0",
        cpu: Cpu::Arm64,
        page_size: 4096,
        gvisor: "release-1",
        profile: "explorer",
    },
    System {
        series: "7.1",
        cpu: Cpu::X86_64,
        page_size: 4096,
        gvisor: "release-1",
        profile: "explorer",
    },
];

/// A range that passed. Only the rule can make one.
fn block() -> Block {
    let lists = Lists {
        subuid: format!("zcage-tasks:100000:{IDS}\n"),
        ..Lists::default()
    };
    lists.user_range().unwrap()
}

fn good() -> Facts {
    let kinds = NAMESPACES.iter().map(|&kind| (kind.to_owned(), 1));
    Facts {
        gvisor: Some(Ok(())),
        own_files: Some(Ok(())),
        kernel: Some("7.0.0-1020-azure".into()),
        cpu: Some(Cpu::Arm64),
        page_size: Some(4096),
        gvisor_version: Some("release-1".into()),
        profile: Some("explorer".into()),
        slot: Some(Ok(())),
        user_ids: Some(Ok(block())),
        group_ids: Some(Ok(block())),
        collector: Some(true),
        groups: Some(Groups {
            only_version_2: true,
            kill: true,
            swap_limit: true,
            limited: ["cpu", "memory", "pids"].map(str::to_owned).to_vec(),
        }),
        noswap: Some(true),
        namespaces: Some(kinds.collect()),
        call_filter: Some(true),
    }
}

type Change = fn(&mut Facts);

fn changed(change: Change) -> Facts {
    let mut facts = good();
    change(&mut facts);
    facts
}

fn groups(facts: &mut Facts) -> &mut Groups {
    facts.groups.as_mut().unwrap()
}

/// Each way in which one condition alone does not hold.
const LACKS: &[(C, Reason, Change)] = &[
    (C::Gvisor, Reason::ReleaseTooOld, |f| {
        f.gvisor = Some(Err(Reason::ReleaseTooOld))
    }),
    (C::OwnFiles, Reason::ReleaseChanged, |f| {
        f.own_files = Some(Err(Reason::ReleaseChanged))
    }),
    (C::TestedSystem, Reason::NotEvaluated, |f| {
        f.kernel = Some("7.2.0".into())
    }),
    // Each part is on the list, but not together.
    (C::TestedSystem, Reason::NotEvaluated, |f| {
        f.cpu = Some(Cpu::X86_64)
    }),
    (C::TestedSystem, Reason::NotEvaluated, |f| {
        f.page_size = Some(65536)
    }),
    (C::TestedSystem, Reason::NotEvaluated, |f| {
        f.gvisor_version = Some("release-2".into())
    }),
    (C::TestedSystem, Reason::NotEvaluated, |f| {
        f.profile = Some("builder".into())
    }),
    (C::Slot, Reason::NoIdentity, |f| {
        f.slot = Some(Err(Reason::NoIdentity))
    }),
    (C::Slot, Reason::TooManyLaunches, |f| {
        f.slot = Some(Err(Reason::TooManyLaunches))
    }),
    (C::Slot, Reason::NoMemoryLeft, |f| {
        f.slot = Some(Err(Reason::NoMemoryLeft))
    }),
    (C::Slot, Reason::Busy, |f| f.slot = Some(Err(Reason::Busy))),
    (C::UserIds, Reason::NoIdentity, |f| {
        f.user_ids = Some(Err(Wrong::Missing))
    }),
    (C::UserIds, Reason::NoIdentity, |f| {
        f.user_ids = Some(Err(Wrong::WrongSize))
    }),
    (C::UserIds, Reason::NoIdentity, |f| {
        f.user_ids = Some(Err(Wrong::Doubled))
    }),
    (C::UserIds, Reason::NoIdentity, |f| {
        f.user_ids = Some(Err(Wrong::Unclear))
    }),
    (C::GroupIds, Reason::NoIdentity, |f| {
        f.group_ids = Some(Err(Wrong::Overlapping))
    }),
    (C::Collector, Reason::AuditUnavailable, |f| {
        f.collector = Some(false)
    }),
    (C::ControlGroups, Reason::ControlGroups, |f| {
        groups(f).kill = false
    }),
    (C::ControlGroups, Reason::ControlGroups, |f| {
        groups(f).swap_limit = false
    }),
    (C::CpuController, Reason::ControlGroups, |f| {
        groups(f).limited.retain(|name| name != "cpu")
    }),
    (C::MemoryController, Reason::ControlGroups, |f| {
        groups(f).limited.retain(|name| name != "memory")
    }),
    (C::PidsController, Reason::ControlGroups, |f| {
        groups(f).limited.retain(|name| name != "pids")
    }),
    (C::Noswap, Reason::Noswap, |f| f.noswap = Some(false)),
    (C::CallFilter, Reason::CallFilter, |f| {
        f.call_filter = Some(false)
    }),
];

/// Each fact that nobody has, and the conditions that are open then.
const OPEN: &[(&[C], Change)] = &[
    (&[C::Gvisor], |f| f.gvisor = None),
    (&[C::OwnFiles], |f| f.own_files = None),
    (&[C::TestedSystem], |f| f.kernel = None),
    (&[C::TestedSystem], |f| f.cpu = None),
    (&[C::TestedSystem], |f| f.page_size = None),
    (&[C::TestedSystem], |f| f.gvisor_version = None),
    (&[C::TestedSystem], |f| f.profile = None),
    (&[C::Slot], |f| f.slot = None),
    // The folder with the slots could not be read.
    (&[C::Slot], |f| f.slot = Some(Err(Reason::HostFailure))),
    (&[C::UserIds], |f| f.user_ids = None),
    (&[C::GroupIds], |f| f.group_ids = None),
    (&[C::Collector], |f| f.collector = None),
    (
        &[
            C::ControlGroups,
            C::CpuController,
            C::MemoryController,
            C::PidsController,
        ],
        |f| f.groups = None,
    ),
    (&[C::Noswap], |f| f.noswap = None),
    (&[C::Namespaces], |f| f.namespaces = None),
    (&[C::CallFilter], |f| f.call_filter = None),
];

#[test]
fn a_machine_with_everything_is_available() {
    assert_eq!(judge(&good(), TESTED).answer(), Answer::Available);
}

#[test]
fn each_condition_that_does_not_hold_is_named_alone() {
    for (n, &(condition, why, change)) in LACKS.iter().enumerate() {
        let found = judge(&changed(change), TESTED);
        assert_eq!(found.answer(), Answer::Refused, "{n}");
        let failed: Vec<_> = found.failed().collect();
        assert_eq!(failed, [(condition, why)], "{n}");
        assert_eq!(found.not_checked().count(), 0, "{n}");
    }
    for kind in 0..NAMESPACES.len() {
        for gone in [true, false] {
            let mut facts = good();
            let all = facts.namespaces.as_mut().unwrap();
            match gone {
                true => drop(all.remove(kind)),
                false => all[kind].1 = 0,
            }
            let found = judge(&facts, TESTED);
            let only = (C::Namespaces, Reason::Namespaces);
            assert!(found.failed().eq([only]), "{}", NAMESPACES[kind]);
        }
    }
    // Every condition was taken away at least once.
    for &condition in C::ALL {
        let there = LACKS.iter().any(|(c, ..)| *c == condition);
        assert!(there || condition == C::Namespaces, "{}", condition.name());
    }
}

/// Any two that fail at once are both named, in the fixed order.
#[test]
fn two_conditions_that_fail_are_both_named() {
    for (first, _, one) in LACKS {
        for (second, _, two) in LACKS {
            let mut facts = changed(*one);
            two(&mut facts);
            let found = judge(&facts, TESTED);
            let mut wanted: Vec<C> = C::ALL.to_vec();
            wanted.retain(|c| c == first || c == second);
            let failed: Vec<C> = found.failed().map(|(c, _)| c).collect();
            // Two changes of one fact can undo each other only within one condition.
            if first != second {
                assert_eq!(failed, wanted);
            }
        }
    }
}

#[test]
fn what_nobody_looked_at_is_unknown_and_named() {
    for (n, &(conditions, change)) in OPEN.iter().enumerate() {
        let found = judge(&changed(change), TESTED);
        assert_eq!(found.answer(), Answer::Unknown, "{n}");
        assert!(found.not_checked().eq(conditions.iter().copied()), "{n}");
    }
    // What fails is a refusal all the same, and what is open is still named.
    let mut facts = changed(|f| f.collector = None);
    facts.noswap = Some(false);
    let found = judge(&facts, TESTED);
    assert_eq!(found.answer(), Answer::Refused);
    assert!(found.failed().eq([(C::Noswap, Reason::Noswap)]));
    assert!(found.not_checked().eq([C::Collector]));
}

/// Version 1 has controllers of the same names.
#[test]
fn controllers_beside_version_1_say_nothing() {
    let found = judge(&changed(|f| groups(f).only_version_2 = false), TESTED);
    let only = (C::ControlGroups, Reason::ControlGroups);
    assert!(found.failed().eq([only]));
    let open = [C::CpuController, C::MemoryController, C::PidsController];
    assert!(found.not_checked().eq(open));
}

/// SEC-ISO-001: `check.not-evaluated`.
#[test]
fn a_kernel_of_another_series_was_not_tested() {
    let state = |kernel: &str| {
        let mut facts = good();
        facts.kernel = Some(kernel.to_owned());
        judge(&facts, TESTED).state(C::TestedSystem)
    };
    for same in ["7.0", "7.0.0", "7.0.0-1020-azure", "7.0.31-custom"] {
        assert_eq!(state(same), State::Holds, "{same}");
    }
    for other in [
        "7.1.0", "7.00.1", "7.01", "70.0", "17.0", "7", "7.", ".0", "", "7.0-rc1", "7.0rc1.1",
        "v7.0.0", " 7.0.0", "7,0.0", "٧.0.0",
    ] {
        let fails = State::Fails(Reason::NotEvaluated);
        assert_eq!(state(other), fails, "{other:?}");
    }
}

/// SEC-ISO-001: without a tested system nothing starts, also if nothing else is known.
#[test]
fn an_empty_list_refuses_everywhere() {
    for facts in [good(), Facts::default()] {
        let found = judge(&facts, &[]);
        assert_eq!(found.answer(), Answer::Refused);
        assert!(found.failed().eq([(C::TestedSystem, Reason::NotEvaluated)]));
    }
}

/// SEC-PLAT-002: CI runs this in a normal build and in the one for the sandbox tests.
#[test]
fn only_the_test_build_goes_on_when_something_was_not_checked() {
    assert!(may_go_on(Answer::Available));
    assert!(!may_go_on(Answer::Refused));
    assert_eq!(may_go_on(Answer::Unknown), cfg!(feature = "test-only"));
}

/// The reviewed list has no entry before P13, and a normal build uses that one.
#[test]
fn a_normal_build_has_no_tested_system() {
    assert_eq!(REVIEWED, []);
    #[cfg(not(feature = "test-only"))]
    assert_eq!(SYSTEMS, REVIEWED);
    // The entries for the tests are for the gVisor that is on the list of files.
    #[cfg(feature = "test-only")]
    for cpu in [Cpu::Arm64, Cpu::X86_64] {
        let gvisor = LIST.accepted("gvisor", cpu).unwrap().version;
        let mut all = SYSTEMS.iter();
        assert!(all.any(|s| s.cpu == cpu && s.gvisor == gvisor), "{cpu:?}");
    }
}

/// On the machine that runs this test, with an empty folder in place of the installation.
#[test]
fn the_facts_of_this_machine_are_never_enough_for_available() {
    let folder = common::folder("nothing-installed");
    let facts = Facts::of_files_and_system(&folder, "explorer");
    let version = LIST.accepted("gvisor", Cpu::HERE).unwrap().version;
    assert_eq!(facts.gvisor_version.as_deref(), Some(version));
    assert!(facts.kernel.as_ref().is_some_and(|k| !k.contains('\n')));
    let failed = |c| judge(&facts, SYSTEMS).state(c);
    assert_eq!(failed(C::Gvisor), State::Fails(Reason::BackendMissing));
    assert!(matches!(failed(C::OwnFiles), State::Fails(_)));

    // Also if all that it looks at were fine.
    let mut fine = facts;
    (fine.gvisor, fine.own_files) = (Some(Ok(())), Some(Ok(())));
    let kernel = fine.kernel.as_deref().unwrap();
    let series: Vec<&str> = kernel.split('.').take(2).collect();
    let here = System {
        series: Box::leak(series.join(".").into_boxed_str()),
        cpu: Cpu::HERE,
        page_size: fine.page_size.unwrap(),
        gvisor: version,
        profile: "explorer",
    };
    let found = judge(&fine, &[here]);
    assert_eq!(found.state(C::TestedSystem), State::Holds);
    assert_ne!(found.answer(), Answer::Available);
    assert_eq!(found.state(C::CallFilter), State::Holds);
    // A machine may allow no namespaces of some kind. Then it says so.
    assert_ne!(found.state(C::Namespaces), State::NotChecked);
    assert_eq!(found.not_checked().count(), C::ALL.len() - 5);
}

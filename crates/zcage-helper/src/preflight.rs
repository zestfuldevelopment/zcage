//! Whether this machine has everything that a launch needs (SEC-PLAT-002,
//! SEC-ISO-001).
//!
//! [`judge`] holds every rule and touches nothing, so a launch and a question about the
//! machine cannot get different answers. What it is given are [`Facts`]. **A fact that
//! nobody has is "not checked" and never counts as fine.**

use crate::evaluated::System;
use crate::facts;
use crate::release;
use std::fs;
use std::io;
use std::path::Path;
use zcage_artifacts::{Cpu, LIST};
use zcage_protocol::message::Reason;
use zcage_protocol::message::needs::{Answer, Condition, Found, State};
use zcage_protocol::ranges::{Block, Wrong};

pub use zcage_protocol::ranges::IDS;

/// The kinds of namespaces that a sandbox gets.
pub const NAMESPACES: [&str; 7] = ["cgroup", "ipc", "mnt", "net", "pid", "user", "uts"];

/// What was seen of the machine. `None` means that nobody could look, or did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub gvisor: Option<Result<(), Reason>>,
    pub own_files: Option<Result<(), Reason>>,
    /// As the kernel says it, such as `7.0.0-1020-azure`.
    pub kernel: Option<String>,
    pub cpu: Option<Cpu>,
    pub page_size: Option<usize>,
    /// The version whose files [`Facts::gvisor`] is about.
    pub gvisor_version: Option<String>,
    /// The profile that is asked for.
    pub profile: Option<String>,
    /// What [`Places::find`](crate::places::Places::find) says. If it could not look, it is
    /// not known.
    pub slot: Option<Result<(), Reason>>,
    /// The ranges of the tasks' account, or what is wrong with them
    /// ([`ranges`](zcage_protocol::ranges)). A launch takes its numbers from these.
    pub user_ids: Option<Result<Block, Wrong>>,
    pub group_ids: Option<Result<Block, Wrong>>,
    /// Whether the collector took a connection.
    pub collector: Option<bool>,
    pub groups: Option<Groups>,
    /// Whether a filesystem in memory could be mounted with `noswap`.
    pub noswap: Option<bool>,
    /// Each kind that the kernel has, and how many it allows.
    pub namespaces: Option<Vec<(String, u64)>>,
    pub call_filter: Option<bool>,
}

/// What was seen of the control groups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Groups {
    /// Version 2, and nothing of version 1.
    pub only_version_2: bool,
    /// `cgroup.kill` and `memory.swap.max` are there.
    pub kill: bool,
    pub swap_limit: bool,
    /// Each controller whose limit was set and read back.
    pub limited: Vec<String>,
}

/// Looks at every condition and stops at none.
pub fn judge(facts: &Facts, tested: &[System]) -> Found {
    use Condition as C;
    let check = |fact: Option<bool>, why| match fact {
        None => State::NotChecked,
        Some(true) => State::Holds,
        Some(false) => State::Fails(why),
    };
    let said = |fact| match fact {
        None => State::NotChecked,
        Some(Ok(())) => State::Holds,
        Some(Err(why)) => State::Fails(why),
    };
    let range = |ids: Option<Result<Block, Wrong>>| {
        check(ids.map(|range| range.is_ok()), Reason::NoIdentity)
    };
    let groups = facts.groups.as_ref();
    let version = groups.map(|g| g.only_version_2 && g.kill && g.swap_limit);
    // Version 1 has controllers of the same names, and they say nothing here.
    let limited = |name: &str| {
        let groups = groups.filter(|g| g.only_version_2);
        let there = groups.map(|g| g.limited.iter().any(|l| l == name));
        check(there, Reason::ControlGroups)
    };
    let allowed = |all: &Vec<(String, u64)>| {
        let has = |kind: &str| all.iter().any(|(name, most)| name == kind && *most > 0);
        NAMESPACES.into_iter().all(has)
    };
    Found::NOTHING_CHECKED
        .with(C::Gvisor, said(facts.gvisor))
        .with(C::OwnFiles, said(facts.own_files))
        .with(C::TestedSystem, tested_system(facts, tested))
        .with(C::Slot, said(facts.slot))
        .with(C::UserIds, range(facts.user_ids))
        .with(C::GroupIds, range(facts.group_ids))
        .with(
            C::Collector,
            check(facts.collector, Reason::AuditUnavailable),
        )
        .with(C::ControlGroups, check(version, Reason::ControlGroups))
        .with(C::CpuController, limited("cpu"))
        .with(C::MemoryController, limited("memory"))
        .with(C::PidsController, limited("pids"))
        .with(C::Noswap, check(facts.noswap, Reason::Noswap))
        .with(
            C::Namespaces,
            check(facts.namespaces.as_ref().map(allowed), Reason::Namespaces),
        )
        .with(C::CallFilter, check(facts.call_filter, Reason::CallFilter))
}

/// Whether a launch may go on with this answer. **Only [`Answer::Available`] lets it, in
/// every build that a person can use.** The tests may also go on when something was not
/// checked, because nobody asks the real machine for all facts yet (ZCAG-78). There,
/// each of those conditions has its own check later in the launch.
pub fn may_go_on(answer: Answer) -> bool {
    match answer {
        Answer::Available => true,
        Answer::Unknown => cfg!(feature = "test-only"),
        Answer::Refused => false,
    }
}

/// Fails if no entry can be this system, also if something about it is not known. So
/// an empty list always fails.
fn tested_system(facts: &Facts, tested: &[System]) -> State {
    fn same<T: PartialEq + ?Sized>(seen: Option<&T>, wanted: &T) -> bool {
        seen.is_none_or(|seen| seen == wanted)
    }
    let series = facts.kernel.as_ref().map(|k| series(k).unwrap_or(""));
    let fits = |s: &&System| {
        same(series, s.series)
            && same(facts.cpu.as_ref(), &s.cpu)
            && same(facts.page_size.as_ref(), &s.page_size)
            && same(facts.gvisor_version.as_deref(), s.gvisor)
            && same(facts.profile.as_deref(), s.profile)
    };
    let all_known = facts.kernel.is_some()
        && facts.cpu.is_some()
        && facts.page_size.is_some()
        && facts.gvisor_version.is_some()
        && facts.profile.is_some();
    match tested.iter().find(fits) {
        None => State::Fails(Reason::NotEvaluated),
        Some(_) if all_known => State::Holds,
        Some(_) => State::NotChecked,
    }
}

/// The first two numbers of a kernel's version: `7.0` of `7.0.0-1020-azure`. A version
/// that is written in another way has none.
fn series(kernel: &str) -> Option<&str> {
    let (first, rest) = kernel.split_once('.')?;
    let second = rest.split('.').next()?;
    let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let end = first.len() + 1 + second.len();
    (number(first) && number(second)).then(|| &kernel[..end])
}

impl Facts {
    /// What can be seen without a control group, a mount or the collector. Everything
    /// else stays `None`, so with these alone the answer is never `available`.
    pub fn of_files_and_system(installed: &Path, profile: &str) -> Facts {
        Facts {
            gvisor: Some(gvisor_files(&installed.join("gvisor"))),
            own_files: Some(own_files(installed)),
            namespaces: facts::namespaces(Path::new("/proc")),
            call_filter: facts::call_filter(Path::new("/proc")),
            ..Facts::of_system(profile)
        }
    }

    /// Only what [`Condition::TestedSystem`] is about.
    pub fn of_system(profile: &str) -> Facts {
        let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").ok();
        let gvisor = LIST.accepted("gvisor", Cpu::HERE);
        Facts {
            kernel: kernel.map(|text| text.trim_end().to_owned()),
            cpu: Some(Cpu::HERE),
            page_size: Some(rustix::param::page_size()),
            gvisor_version: gvisor.map(|a| a.version.to_owned()),
            profile: Some(profile.to_owned()),
            ..Facts::default()
        }
    }
}

fn gvisor_files(folder: &Path) -> Result<(), Reason> {
    let there = fs::symlink_metadata(folder);
    if there.is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Err(Reason::BackendMissing);
    }
    release::only_root_can_replace(folder)?;
    release::check_artifact(folder, 0, &LIST, "gvisor")
}

/// zcage's own files are listed beside them, and only root can have put the list there.
fn own_files(installed: &Path) -> Result<(), Reason> {
    let list = installed.join("own.sums");
    release::only_root_can_replace(&list)?;
    let text = fs::read_to_string(&list).map_err(|_| Reason::ReleaseMissing)?;
    let own: Option<Vec<(&str, &str)>> = text
        .lines()
        .map(|line| line.split_once("  ").map(|(digest, path)| (path, digest)))
        .collect();
    release::check(
        &installed.join("own"),
        0,
        own.ok_or(Reason::ReleaseChanged)?,
    )
}

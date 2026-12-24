//! Which value of a setting applies, and where it comes from (SEC-CFG-001,
//! SEC-POL-004). `docs/design/zb-m1-stores.md` has the order.

use crate::formats::{Repository, SomeLimits};
use crate::{Messages, Store};
use std::path::PathBuf;
use zcage_protocol::message::Limits;

/// The limits, by the names that the files use.
pub(crate) const LIMITS: [&str; 7] = [
    "cpu_thousandths",
    "memory_bytes",
    "processes",
    "scratch_bytes",
    "wall_ms",
    "input_bytes",
    "input_entries",
];

/// What a caller wants of a launch. It can only narrow what the owner allows.
#[derive(Clone, Copy, Debug, Default)]
pub struct Asked<'a> {
    pub inputs: &'a [&'a str],
    /// Refused unless it is the one that the owner chose.
    pub profile: Option<&'a str>,
    pub limits: SomeLimits,
    pub messages: Option<Messages>,
}

/// Who gave a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The profile that the owner chose.
    Profile,
    /// The owner's `settings.json`.
    Settings,
    /// The repository file of this input.
    Repository(String),
    Caller,
    /// Built into zcage.
    Default,
}

/// The value that applies, and every other one that was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied<T> {
    pub value: T,
    pub from: Source,
    /// These have no effect.
    pub others: Vec<(Source, T)>,
}

/// An input that a repository file leaves out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOut {
    pub input: String,
    /// The input whose repository file it is.
    pub by: String,
}

/// Every setting with its source. **It holds no text from a repository file.**
#[derive(Clone, Debug)]
pub struct Report {
    /// Each store with the version of its format. `None` for the settings if they are not
    /// there, and for the policy, which is the first, if it was not found valid.
    pub stores: Vec<(PathBuf, Option<&'static str>)>,
    /// The digest of the policy, or `None` if there is no valid one.
    pub policy_revision: Option<[u8; 32]>,
    pub profile: String,
    pub messages: Applied<Messages>,
    /// Each limit by its name.
    pub limits: [(&'static str, Applied<u64>); 7],
    /// Whether the repository files of the inputs are counted. If not, a launch may get
    /// less than this says. Also `false` if an input was granted without `read`, because
    /// then nobody opened its file.
    pub with_repositories: bool,
    pub left_out: Vec<LeftOut>,
    /// Entries of a `leave_out` that are no input of the launch: the input whose file
    /// it is, and the place in the list. The names may be secret, so they are not here.
    pub no_input: Vec<(String, usize)>,
}

impl Report {
    /// What applies without any repository file.
    pub(crate) fn new(store: &Store, asked: &Asked) -> Report {
        let settings = &store.settings;
        let mut said = Vec::new();
        said.extend(asked.messages.map(|m| (Source::Caller, m)));
        said.extend(settings.messages.map(|m| (Source::Settings, m)));
        said.push((Source::Default, Messages::Text));
        let (from, value) = said.remove(0);
        let mut stores = store.files.clone();
        if let Some((_, version)) = stores.first_mut() {
            *version = None;
        }
        Report {
            stores,
            policy_revision: None,
            profile: store.profile.name.clone(),
            messages: Applied {
                value,
                from,
                others: said,
            },
            limits: limits(store, asked, &[]),
            with_repositories: false,
            left_out: Vec::new(),
            no_input: Vec::new(),
        }
    }

    /// The loader found the policy valid. Only then its version is known.
    pub(crate) fn valid_policy(&mut self, digest: [u8; 32]) {
        self.policy_revision = Some(digest);
        if let Some((_, version)) = self.stores.first_mut() {
            *version = Some(crate::formats::VERSIONS[0]);
        }
    }

    /// Adds the repository files, each with the name of its input.
    pub(crate) fn narrow(&mut self, store: &Store, asked: &Asked, files: &[(String, Repository)]) {
        self.limits = limits(store, asked, files);
        for (by, file) in files {
            for (place, name) in file.leave_out.iter().enumerate() {
                match asked.inputs.contains(&name.as_str()) {
                    true => self.left_out.push(LeftOut {
                        input: name.clone(),
                        by: by.clone(),
                    }),
                    false => self.no_input.push((by.clone(), place)),
                }
            }
        }
    }

    /// The file that leaves out this input, if one does.
    pub(crate) fn leaves_out(&self, input: &str) -> Option<&LeftOut> {
        self.left_out.iter().find(|l| l.input == input)
    }

    /// The limits that apply. None is above that of the profile.
    pub(crate) fn applied(&self, most: Limits) -> Limits {
        let at = |n: usize| self.limits[n].1.value;
        let small = |n: usize, most: u32| u32::try_from(at(n)).map_or(most, |v| v.min(most));
        Limits {
            cpu_thousandths: small(0, most.cpu_thousandths),
            memory_bytes: at(1).min(most.memory_bytes),
            processes: small(2, most.processes),
            scratch_bytes: at(3).min(most.scratch_bytes),
            wall_ms: small(4, most.wall_ms),
            input_bytes: at(5).min(most.input_bytes),
            input_entries: small(6, most.input_entries),
        }
    }
}

/// The smallest of each limit. If two are the same, the first of the design's order.
fn limits(
    store: &Store,
    asked: &Asked,
    files: &[(String, Repository)],
) -> [(&'static str, Applied<u64>); 7] {
    let mut said = vec![(Source::Settings, store.settings.limits.each())];
    for (input, file) in files {
        said.push((Source::Repository(input.clone()), file.limits.each()));
    }
    said.push((Source::Caller, asked.limits.each()));
    let ceiling = SomeLimits::from(store.profile.limits).each();
    std::array::from_fn(|n| {
        let mut applied = Applied {
            // The profile has every limit.
            value: ceiling[n].unwrap_or(0),
            from: Source::Profile,
            others: Vec::new(),
        };
        for (source, limits) in &said {
            let Some(value) = limits[n] else { continue };
            let mut other = (source.clone(), value);
            if value < applied.value {
                std::mem::swap(&mut applied.from, &mut other.0);
                std::mem::swap(&mut applied.value, &mut other.1);
            }
            applied.others.push(other);
        }
        (LIMITS[n], applied)
    })
}

impl SomeLimits {
    /// Each one in the order of [`LIMITS`].
    pub(crate) fn each(&self) -> [Option<u64>; 7] {
        [
            self.cpu_thousandths.map(u64::from),
            self.memory_bytes,
            self.processes.map(u64::from),
            self.scratch_bytes,
            self.wall_ms.map(u64::from),
            self.input_bytes,
            self.input_entries.map(u64::from),
        ]
    }
}

impl From<Limits> for SomeLimits {
    fn from(all: Limits) -> SomeLimits {
        SomeLimits {
            cpu_thousandths: Some(all.cpu_thousandths),
            memory_bytes: Some(all.memory_bytes),
            processes: Some(all.processes),
            scratch_bytes: Some(all.scratch_bytes),
            wall_ms: Some(all.wall_ms),
            input_bytes: Some(all.input_bytes),
            input_entries: Some(all.input_entries),
        }
    }
}

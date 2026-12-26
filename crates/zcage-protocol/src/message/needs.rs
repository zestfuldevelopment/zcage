//! What a launch needs of the machine, and what was found of it (SEC-PLAT-002).
//!
//! Every condition has its place in the message, so none can be left out: one that
//! nobody looked at says so.

use super::Reason;

macro_rules! conditions {
    ($($(#[$doc:meta])* $name:ident $text:literal [$($reason:ident)+],)*) => {
        /// In the order in which a launch refuses.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Condition { $($(#[$doc])* $name,)* }

        impl Condition {
            pub const ALL: &[Condition] = &[$(Condition::$name),*];

            /// The name that a person and a program see.
            pub fn name(self) -> &'static str {
                match self { $(Condition::$name => $text),* }
            }

            /// Why it can fail. No message gives another reason for it.
            pub fn reasons(self) -> &'static [Reason] {
                match self { $(Condition::$name => &[$(Reason::$reason),+]),* }
            }
        }
    };
}

conditions! {
    Gvisor "gvisor" [BackendMissing ReleaseMissing ReleaseChanged ReleaseWithdrawn ReleaseTooOld ReleaseWrongCpu],
    /// zcage's own files, with the image.
    OwnFiles "own_files" [ReleaseMissing ReleaseChanged],
    /// The kernel series, CPU, page size, gVisor and profile were tested together.
    TestedSystem "tested_system" [NotEvaluated],
    /// User IDs that no other task has, and room for one more launch.
    Slot "slot" [NoIdentity TooManyLaunches NoMemoryLeft Busy SettingsUnusable],
    UserIds "user_ids" [NoIdentity],
    GroupIds "group_ids" [NoIdentity],
    Collector "collector" [AuditUnavailable],
    /// Version 2 alone, with `cgroup.kill` and `memory.swap.max`.
    ControlGroups "control_groups" [ControlGroups],
    CpuController "cpu_controller" [ControlGroups],
    MemoryController "memory_controller" [ControlGroups],
    PidsController "pids_controller" [ControlGroups],
    Noswap "noswap" [Noswap],
    Namespaces "namespaces" [Namespaces],
    CallFilter "call_filter" [CallFilter],
}

impl Condition {
    /// The word for this condition when nobody checked it.
    pub fn not_checked(self) -> String {
        format!("{}_not_checked", self.name())
    }

    /// The one word for this condition failing for `why`, where only one word fits, such
    /// as in an audit record. No two failures share one: the reason alone if nothing else
    /// has it, such as `not_evaluated`. Otherwise it is the condition, such as
    /// `cpu_controller`, with the reason if there are several, such as
    /// `gvisor_release_changed`.
    pub fn lacks(self, why: Reason) -> String {
        let has = |c: &&Condition| c.reasons().contains(&why);
        if Condition::ALL.iter().filter(has).count() == 1 {
            why.name().to_owned()
        } else if let [_] = self.reasons() {
            self.name().to_owned()
        } else {
            format!("{}_{}", self.name(), why.name())
        }
    }
}

/// What is known of one condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Holds,
    /// Nobody could look, or nobody did. **It never counts as fine.**
    NotChecked,
    Fails(Reason),
}

/// All conditions together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Each one was looked at and holds.
    Available,
    /// At least one does not hold.
    Refused,
    /// None is known to fail, and at least one was not checked.
    Unknown,
}

const COUNT: usize = Condition::ALL.len();
/// How many bytes it has in a message.
pub(super) const LENGTH: usize = COUNT;
const HOLDS: u8 = 0;
/// No reason has this number.
const NOT_CHECKED: u8 = 255;

/// The state of every condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found([State; COUNT]);

impl Found {
    pub const NOTHING_CHECKED: Found = Found([State::NotChecked; COUNT]);

    /// A reason that the condition does not have makes it "not checked", because then
    /// nobody knows what was seen.
    pub fn with(mut self, condition: Condition, state: State) -> Found {
        self.0[condition as usize] = match state {
            State::Fails(why) if !condition.reasons().contains(&why) => State::NotChecked,
            state => state,
        };
        self
    }

    pub fn state(&self, condition: Condition) -> State {
        self.0[condition as usize]
    }

    pub fn answer(&self) -> Answer {
        if self.failed().next().is_some() {
            Answer::Refused
        } else if self.not_checked().next().is_some() {
            Answer::Unknown
        } else {
            Answer::Available
        }
    }

    /// Everything that does not hold. A launch is refused with the first reason.
    pub fn failed(&self) -> impl Iterator<Item = (Condition, Reason)> {
        self.each().filter_map(|(condition, state)| match state {
            State::Fails(why) => Some((condition, why)),
            _ => None,
        })
    }

    pub fn not_checked(&self) -> impl Iterator<Item = Condition> {
        let open = self.each().filter(|(_, s)| *s == State::NotChecked);
        open.map(|(condition, _)| condition)
    }

    /// One word for everything that keeps a launch from starting: first what fails, as in
    /// [`Condition::lacks`], and then what was not checked, such as `noswap_not_checked`.
    pub fn unmet(&self) -> Vec<String> {
        let failed = self.failed().map(|(condition, why)| condition.lacks(why));
        let open = self.not_checked().map(Condition::not_checked);
        failed.chain(open).collect()
    }

    fn each(&self) -> impl Iterator<Item = (Condition, State)> {
        Condition::ALL.iter().copied().zip(self.0)
    }

    pub(super) fn to_bytes(self) -> [u8; LENGTH] {
        self.0.map(|state| match state {
            State::Holds => HOLDS,
            State::NotChecked => NOT_CHECKED,
            State::Fails(why) => why.code(),
        })
    }

    /// `None` if a byte has no meaning, or not for its condition.
    pub(super) fn from_bytes(bytes: [u8; LENGTH]) -> Option<Found> {
        let mut found = Found::NOTHING_CHECKED;
        for (&condition, byte) in Condition::ALL.iter().zip(bytes) {
            let state = match byte {
                HOLDS => State::Holds,
                NOT_CHECKED => State::NotChecked,
                code => State::Fails(Reason::from_code(code)?),
            };
            found = found.with(condition, state);
            if found.state(condition) != state {
                return None;
            }
        }
        Some(found)
    }
}

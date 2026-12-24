//! The systems that zcage was tested on and may run on (SEC-ISO-001).
//!
//! **An entry in [`REVIEWED`] lets zcage run somewhere.** It needs reviewed results of
//! the whole list of cases, so this is a proof file. Until ZB-M1's review (P13) there
//! are none, and a normal build refuses everywhere.

use zcage_artifacts::Cpu;

/// What was tested together. Each part has to be the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct System {
    /// The first two numbers of the kernel's version. **Distributions change their
    /// kernels,** so another one of this series can behave differently.
    pub series: &'static str,
    pub cpu: Cpu,
    pub page_size: usize,
    /// Written out here, so that a new gVisor is not taken for a tested one.
    pub gvisor: &'static str,
    pub profile: &'static str,
}

pub const REVIEWED: &[System] = &[];

/// GitHub's machines, where the cases run. No release build has them.
#[cfg(feature = "test-only")]
pub const FOR_TESTS: &[System] = &[on_github(Cpu::Arm64), on_github(Cpu::X86_64)];

#[cfg(feature = "test-only")]
const fn on_github(cpu: Cpu) -> System {
    System {
        series: "7.0",
        cpu,
        page_size: 4096,
        gvisor: "release-20261222.0",
        profile: "explorer",
    }
}

/// The list of this build.
#[cfg(feature = "test-only")]
pub const SYSTEMS: &[System] = FOR_TESTS;
#[cfg(not(feature = "test-only"))]
pub const SYSTEMS: &[System] = REVIEWED;

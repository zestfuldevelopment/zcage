//! A made-up list without a contradiction, for the tests. No program uses it.

use crate::{Archive, Artifact, Cpu, List, Publisher, State};

pub const A: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
pub const B: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub const C: &str = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";

pub const FROM: Publisher = Publisher {
    name: "nobody",
    from: "https://example.org/",
};
pub const ONE: Archive = Archive {
    name: "thing",
    version: "2.10",
    from: "https://example.org/thing",
    sha256: A,
    files: &[("run", A, "run"), ("bin/more", B, "x/more")],
};
pub const OLD: Archive = Archive {
    files: &[("run", C, "run")],
    ..ONE
};
pub const ARM64: Artifact = Artifact {
    name: "thing",
    version: "v2.10",
    cpu: Cpu::Arm64,
    publisher: "nobody",
    state: State::Listed,
    archives: &[ONE],
    folders: &["empty"],
};
pub const X86_64: Artifact = Artifact {
    cpu: Cpu::X86_64,
    ..ARM64
};
pub const GONE: Artifact = Artifact {
    version: "v3",
    state: State::Withdrawn { why: "made up" },
    archives: &[OLD],
    ..ARM64
};
/// Versions are compared as numbers, so 2.10 is newer than 2.9.
pub const SOUND: List = List {
    publishers: &[FROM],
    minimum: &[("thing", "v2.9")],
    artifacts: &[ARM64, X86_64, GONE],
};

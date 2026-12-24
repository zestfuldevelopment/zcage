//! **A proof file:** every change needs the proof owner's approval (SEC-GOV-004).
//!
//! It has data only. The rules are in the crate's other file. How an entry gets here,
//! and what "publisher" can mean, is in `docs/design/zb-m1-artifacts.md`.

use crate::image::{PREVIEW_1_ARM64, PREVIEW_1_FOLDERS, PREVIEW_1_X86_64};
use crate::{Archive, Artifact, Cpu, List, Publisher, State};

/// The gVisor release that every setting was checked against.
pub const GVISOR: &str = "release-20261222.0";

pub const LIST: List = List {
    // gVisor's release has no signature. The reviewer took the digests from the
    // files at this address.
    publishers: &[
        Publisher {
            name: "gvisor",
            from: "https://github.com/gvisor/gvisor/releases/download/",
        },
        // Ubuntu signs its lists of packages. The reviewer compared each digest with them.
        Publisher {
            name: "ubuntu",
            from: "https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/pool/",
        },
    ],
    minimum: &[("gvisor", GVISOR), ("image", "preview-1")],
    artifacts: &[
        Artifact {
            name: "gvisor",
            version: GVISOR,
            cpu: Cpu::Arm64,
            publisher: "gvisor",
            state: State::Listed,
            archives: &[Archive {
                name: "gvisor",
                version: GVISOR,
                from: "https://github.com/gvisor/gvisor/releases/download/release-20261222.0/gvisor-aarch64.tar.zstd",
                sha256: "10e4a3cc4433f6b9877cb3753d9ef696929f0a6dc4060ee04d3fb8dbf1471b09",
                files: &[
                    (
                        "runsc",
                        "ad08517b5b4e2f02ea1a2f9edfbaed9bd35606349606385bc539199f14bfa765",
                        "runsc",
                    ),
                    (
                        "containerd-shim-runsc-v1",
                        "c1b90623c8f1e1f3745701a00c8ac03353f0c1bf0ea0744c1dfec45d93d627ad",
                        "containerd-shim-runsc-v1",
                    ),
                    (
                        "gvisor-bin/checkpointgofer",
                        "1aec444b46748c327f1af6c202f04ce657c2d63aea75e41084f5f72064145fba",
                        "gvisor-bin/checkpointgofer",
                    ),
                    (
                        "gvisor-bin/runsc-metric-server",
                        "bbad6237de62457e927d51e0557d0d049ab4f06e025b92a924ca22ad44e85cf6",
                        "gvisor-bin/runsc-metric-server",
                    ),
                    (
                        "gvisor-bin/runsc-netgofer",
                        "065c8edf31b2ee71f72d4bd61b7c039ab1a3b976ee6f468351a974e8efb42f20",
                        "gvisor-bin/runsc-netgofer",
                    ),
                    (
                        "gvisor-bin/runsc-fd-parking",
                        "ffdcac4bc1ccee8254e06e3c45bb807b2052d766837f5c52a21049f9795d3f5b",
                        "gvisor-bin/runsc-fd-parking",
                    ),
                    (
                        "gvisor-bin/gvisor-sentry-prewarmer",
                        "a6ce2cb44c06071543c1236ee13dbab56905ae2db29c4ebb3ea04bdc14e4335e",
                        "gvisor-bin/gvisor-sentry-prewarmer",
                    ),
                    (
                        "gvisor-bin/gvisor-proc-umounter",
                        "c58adb3e05f2d8116a28b4588a17bdb07975b00bdc5a617d14ce08037ab5da36",
                        "gvisor-bin/gvisor-proc-umounter",
                    ),
                    (
                        "gvisor-bin/gvisor_sentry",
                        "7e5b5ec77f86a7f54a0c02ac760997ed95327f2998dc7e575062eea769bcb40a",
                        "gvisor-bin/gvisor_sentry",
                    ),
                ],
            }],
            folders: &[],
        },
        Artifact {
            name: "gvisor",
            version: GVISOR,
            cpu: Cpu::X86_64,
            publisher: "gvisor",
            state: State::Listed,
            archives: &[Archive {
                name: "gvisor",
                version: GVISOR,
                from: "https://github.com/gvisor/gvisor/releases/download/release-20261222.0/gvisor-x86_64.tar.zstd",
                sha256: "e4423520273a343a3ad51b3147036999553facaec9a06fdf1039282d868b6496",
                files: &[
                    (
                        "runsc",
                        "8673cdabf4d07dbbef61799ee1c75d6320f048edfcaee8188e83bb865af54f48",
                        "runsc",
                    ),
                    (
                        "containerd-shim-runsc-v1",
                        "06712d1461561cf9076684210a36ea1281158d25ab10dc4f10195fc91da7750a",
                        "containerd-shim-runsc-v1",
                    ),
                    (
                        "gvisor-bin/checkpointgofer",
                        "110ede7ccc9320ec26f9381f67b05fa9f6ec073ad60b7834b0cbd7ee736f4594",
                        "gvisor-bin/checkpointgofer",
                    ),
                    (
                        "gvisor-bin/runsc-metric-server",
                        "d31d28800aababac39215704eaf483b1867c429a0c207291a0ff71d76cac3abb",
                        "gvisor-bin/runsc-metric-server",
                    ),
                    (
                        "gvisor-bin/runsc-netgofer",
                        "7a15ef2f9ac47f0f1f142badb06b7f1bbb93785114aebb29fb830aef134ed530",
                        "gvisor-bin/runsc-netgofer",
                    ),
                    (
                        "gvisor-bin/runsc-fd-parking",
                        "731dec557c22cada6664ad617ad22c597627d1b69511aab52c4ee249552cb56a",
                        "gvisor-bin/runsc-fd-parking",
                    ),
                    (
                        "gvisor-bin/gvisor-sentry-prewarmer",
                        "e93a0d2c15c1a9803d0b30ecc9445aca549a9fb4f01343f81031ccdee2cf9f18",
                        "gvisor-bin/gvisor-sentry-prewarmer",
                    ),
                    (
                        "gvisor-bin/gvisor-proc-umounter",
                        "62e0e37cdcebba6e991218e262fa08c0681ac71e4b479c45796769305c52f8aa",
                        "gvisor-bin/gvisor-proc-umounter",
                    ),
                    (
                        "gvisor-bin/gvisor_sentry",
                        "0893d9a6693738b7d29e498cc6ff0945308533c4a7b7c962411ff51a83f649c5",
                        "gvisor-bin/gvisor_sentry",
                    ),
                ],
            }],
            folders: &[],
        },
        Artifact {
            name: "image",
            version: "preview-1",
            cpu: Cpu::Arm64,
            publisher: "ubuntu",
            state: State::Listed,
            archives: PREVIEW_1_ARM64,
            folders: PREVIEW_1_FOLDERS,
        },
        Artifact {
            name: "image",
            version: "preview-1",
            cpu: Cpu::X86_64,
            publisher: "ubuntu",
            state: State::Listed,
            archives: PREVIEW_1_X86_64,
            folders: PREVIEW_1_FOLDERS,
        },
    ],
};

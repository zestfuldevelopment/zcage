//! SEC-GOV-005, SEC-PLAT-003: the reviewed list, and what makes one unusable.

use zcage_artifacts::example::*;
use zcage_artifacts::list::GVISOR;
use zcage_artifacts::{Artifact, Cpu, LIST, List, Other, Publisher};

fn list(artifacts: Vec<Artifact>) -> List {
    List {
        artifacts: artifacts.leak(),
        ..SOUND
    }
}

#[test]
fn the_real_list_has_gvisor_for_both_cpus() {
    assert_eq!(LIST.contradiction(), None);
    for cpu in [Cpu::Arm64, Cpu::X86_64] {
        let gvisor = LIST.accepted("gvisor", cpu).unwrap();
        assert_eq!((gvisor.version, gvisor.files.len()), (GVISOR, 9));
        for name in ["runsc", "gvisor-bin/gvisor_sentry"] {
            assert!(gvisor.files.iter().any(|f| f.0 == name), "{name}");
        }
        assert!(gvisor.archive.0.contains(&format!("/{GVISOR}/")));
    }
    // No file is the same for both.
    let [arm64, x86_64] = [Cpu::Arm64, Cpu::X86_64].map(|c| LIST.accepted("gvisor", c).unwrap());
    for (path, digest) in arm64.files {
        assert!(x86_64.files.iter().any(|f| f.0 == *path), "{path}");
        assert!(x86_64.files.iter().all(|f| f.1 != *digest), "{path}");
    }
}

/// The workflow downloads gVisor by itself. It has to be the listed one.
#[test]
fn the_sandbox_workflow_uses_the_listed_archives() {
    let workflow = include_str!("../../../.github/workflows/sandbox.yml");
    for (cpu, name) in [(Cpu::Arm64, "aarch64"), (Cpu::X86_64, "x86_64")] {
        let (address, digest) = LIST.accepted("gvisor", cpu).unwrap().archive;
        let lines: Vec<&str> = workflow.lines().map(str::trim).collect();
        let at = lines.iter().position(|l| *l == format!("cpu: {name}"));
        assert_eq!(lines[at.unwrap() + 1], format!("archive: {digest}"));
        let (folder, file) = address.rsplit_once('/').unwrap();
        assert_eq!(file, format!("gvisor-{name}.tar.zstd"));
        assert!(lines.contains(&format!("GVISOR: {folder}").as_str()));
    }
}

/// The same lists as in `src/contradictions.rs`, each with the rule that it breaks.
#[test]
fn each_contradiction_has_its_name() {
    assert_eq!(SOUND.contradiction(), None);
    let cases = [
        (
            List {
                publishers: &[Publisher {
                    from: "http://example.org/",
                    ..FROM
                }],
                ..SOUND
            },
            "a publisher without an https address",
        ),
        (
            List {
                publishers: &[FROM, FROM],
                ..SOUND
            },
            "a publisher is there twice",
        ),
        (
            List {
                minimum: &[("thing", "v1"), ("thing", "v2")],
                ..SOUND
            },
            "a name has two minimums",
        ),
        (
            List {
                artifacts: &[ARM64],
                ..SOUND
            },
            "a name without an accepted version",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        version: "v4",
                        ..ARM64
                    },
                ],
                ..SOUND
            },
            "two accepted versions of one name for one CPU",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    Artifact {
                        version: "v2.11",
                        ..X86_64
                    },
                ],
                ..SOUND
            },
            "the two CPUs accept different versions",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        name: "other",
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "an artifact without a minimum",
        ),
        (
            List {
                artifacts: &[
                    Artifact {
                        version: "w2.10",
                        ..ARM64
                    },
                    Artifact {
                        version: "w2.10",
                        ..X86_64
                    },
                ],
                ..SOUND
            },
            "a version that can't be compared with its minimum",
        ),
        (
            List {
                artifacts: &[
                    Artifact {
                        publisher: "somebody",
                        ..ARM64
                    },
                    Artifact {
                        publisher: "somebody",
                        ..X86_64
                    },
                ],
                ..SOUND
            },
            "a publisher that is not on the list",
        ),
        (
            List {
                artifacts: &[
                    Artifact {
                        archive: ("https://example.com/thing", A),
                        ..ARM64
                    },
                    Artifact {
                        archive: ("https://example.com/thing", A),
                        ..X86_64
                    },
                ],
                ..SOUND
            },
            "an archive from another place than its publisher's",
        ),
        (
            List {
                artifacts: &[
                    Artifact {
                        archive: ("https://example.org/thing", "abc"),
                        ..ARM64
                    },
                    Artifact {
                        archive: ("https://example.org/thing", "abc"),
                        ..X86_64
                    },
                ],
                ..SOUND
            },
            "an archive without a SHA-256",
        ),
        (
            List {
                artifacts: &[ARM64, X86_64, Artifact { files: &[], ..GONE }],
                ..SOUND
            },
            "an artifact without files",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        files: &[("../run", C)],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "a path that leaves the artifact's folder",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        files: &[("run", "abc")],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "a file without a SHA-256",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        files: &[("run", C), ("run", C)],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "a path is there twice",
        ),
        (
            List {
                artifacts: &[ARM64, X86_64, GONE, GONE],
                ..SOUND
            },
            "a version is there twice for one CPU",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        files: &[("run", B)],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "an accepted file that was withdrawn",
        ),
    ];
    let examples = include_str!("../src/contradictions.rs");
    assert_eq!(examples.matches("compile_fail,E0080").count(), cases.len());
    for (list, wanted) in cases {
        assert_eq!(list.contradiction(), Some(wanted));
    }
}

#[test]
fn a_rule_is_not_only_for_its_example() {
    let none = "a name without an accepted version";
    let with = |changed: Artifact| list(vec![ARM64, X86_64, changed]).contradiction();
    let both = |change: fn(&mut Artifact)| {
        let (mut a, mut b) = (ARM64, X86_64);
        change(&mut a);
        change(&mut b);
        list(vec![a, b]).contradiction()
    };
    assert_eq!(list(vec![]).contradiction(), Some(none));
    assert_eq!(both(|a| a.version = "v2.8"), Some(none));
    assert_eq!(both(|a| a.state = GONE.state), Some(none));
    // An old one may stay as it is.
    assert_eq!(
        with(Artifact {
            version: "v2.8",
            ..ARM64
        }),
        None
    );
    // The one that was withdrawn has another name, CPU and path.
    let elsewhere = Artifact {
        cpu: Cpu::X86_64,
        files: &[("x", A)],
        ..GONE
    };
    assert_eq!(with(elsewhere), Some("an accepted file that was withdrawn"));
    let upper = "BA7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    for (path, digest, wanted) in [
        ("", C, "a path that leaves the artifact's folder"),
        ("/run", C, "a path that leaves the artifact's folder"),
        ("bin/../run", C, "a path that leaves the artifact's folder"),
        ("bin//run", C, "a path that leaves the artifact's folder"),
        ("bin/", C, "a path that leaves the artifact's folder"),
        (".", C, "a path that leaves the artifact's folder"),
        ("bin/.", C, "a path that leaves the artifact's folder"),
        ("run", upper, "a file without a SHA-256"),
    ] {
        let files = vec![(path, digest)].leak();
        assert_eq!(with(Artifact { files, ..GONE }), Some(wanted), "{path:?}");
    }
    // Plain names that only look like the refused ones.
    let files = &[("..run", C), ("bin/.more", C)];
    assert_eq!(with(Artifact { files, ..GONE }), None);
}

#[test]
fn a_file_gets_the_worst_name_that_the_list_has_for_it() {
    const OLD: Artifact = Artifact {
        version: "v1",
        files: &[("run", B)],
        ..ARM64
    };
    const NEW: Artifact = Artifact {
        files: &[("run", A)],
        ..ARM64
    };
    const THERE: Artifact = Artifact {
        cpu: Cpu::X86_64,
        files: &[("run", B)],
        ..ARM64
    };
    const BAD: Artifact = Artifact {
        files: &[("run", B)],
        ..GONE
    };
    let named = |artifacts, digest| list(artifacts).other("thing", Cpu::Arm64, digest);
    assert_eq!(named(vec![NEW, THERE], B), Other::WrongCpu);
    for artifacts in [vec![NEW, THERE, OLD], vec![OLD, THERE, NEW]] {
        assert_eq!(named(artifacts, B), Other::TooOld);
    }
    assert_eq!(named(vec![OLD, THERE, NEW, BAD], B), Other::Withdrawn);
    assert_eq!(named(vec![OLD, THERE, NEW, BAD], A), Other::Unlisted);
    // Withdrawn under another name counts too. Anything else doesn't.
    let renamed = |a: Artifact| Artifact { name: "x", ..a };
    assert_eq!(named(vec![NEW, renamed(BAD)], B), Other::Withdrawn);
    assert_eq!(named(vec![NEW, renamed(OLD)], B), Other::Unlisted);
    let l = list(vec![NEW, THERE, OLD, BAD]);
    assert_eq!(l.accepted("thing", Cpu::Arm64).unwrap().version, "v2.10");
    assert!(l.accepted("other", Cpu::Arm64).is_none());
}

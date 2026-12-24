//! SEC-GOV-005, SEC-PLAT-003: the reviewed list, and what makes one unusable.

use zcage_artifacts::example::*;
use zcage_artifacts::list::GVISOR;
use zcage_artifacts::{Archive, Artifact, Cpu, File, LIST, List, Other, Publisher};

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
        assert_eq!((gvisor.version, gvisor.files().count()), (GVISOR, 9));
        for name in ["runsc", "gvisor-bin/gvisor_sentry"] {
            assert!(gvisor.files().any(|f| f.0 == name), "{name}");
        }
        assert!(gvisor.archives[0].from.contains(&format!("/{GVISOR}/")));
    }
    // No file is the same for both.
    let [arm64, x86_64] = [Cpu::Arm64, Cpu::X86_64].map(|c| LIST.accepted("gvisor", c).unwrap());
    for (path, digest) in arm64.files() {
        assert!(x86_64.files().any(|f| f.0 == path), "{path}");
        assert!(x86_64.files().all(|f| f.1 != digest), "{path}");
    }
}

/// The workflow downloads gVisor by itself. It has to be the listed one.
#[test]
fn the_sandbox_workflow_uses_the_listed_archives() {
    let workflow = include_str!("../../../.github/workflows/sandbox.yml");
    for (cpu, name) in [(Cpu::Arm64, "aarch64"), (Cpu::X86_64, "x86_64")] {
        let [archive] = LIST.accepted("gvisor", cpu).unwrap().archives else {
            panic!("one archive");
        };
        let (address, digest) = (archive.from, archive.sha256);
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
                    ARM64,
                    X86_64,
                    Artifact {
                        archives: &[Archive {
                            from: "https://example.com/thing",
                            ..OLD
                        }],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "an archive from another place than its publisher's",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        archives: &[Archive {
                            sha256: "abc",
                            ..OLD
                        }],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "an archive without a SHA-256",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        archives: &[Archive { files: &[], ..OLD }],
                        ..GONE
                    },
                ],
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
                        archives: &[Archive {
                            files: &[("../run", C, "run")],
                            ..OLD
                        }],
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
                        archives: &[Archive {
                            files: &[("run", "abc", "run")],
                            ..OLD
                        }],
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
                        archives: &[Archive {
                            files: &[("run", C, "run"), ("run", C, "run")],
                            ..OLD
                        }],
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
                        archives: &[Archive {
                            files: &[("run", B, "run")],
                            ..OLD
                        }],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "an accepted file that was withdrawn",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        archives: &[Archive {
                            files: &[("run", C, "../run")],
                            ..OLD
                        }],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "a path that leaves the archive",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        archives: &[Archive {
                            name: "a/thing",
                            ..OLD
                        }],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "an archive whose name is no file name",
        ),
        (
            List {
                artifacts: &[
                    ARM64,
                    X86_64,
                    Artifact {
                        archives: &[
                            OLD,
                            Archive {
                                files: &[("more", C, "run")],
                                ..OLD
                            },
                        ],
                        ..GONE
                    },
                ],
                ..SOUND
            },
            "an archive is there twice",
        ),
    ];
    let examples = include_str!("../src/contradictions.rs");
    assert_eq!(examples.matches("compile_fail,E0080").count(), cases.len());
    for (list, wanted) in cases {
        assert_eq!(list.contradiction(), Some(wanted));
    }
}

/// A withdrawn one with these files.
fn only(files: &'static [File]) -> Artifact {
    Artifact {
        archives: vec![Archive { files, ..OLD }].leak(),
        ..GONE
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
        archives: &[Archive {
            files: &[("x", A, "x")],
            ..OLD
        }],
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
        let files = vec![(path, digest, "run")].leak();
        assert_eq!(with(only(files)), Some(wanted), "{path:?}");
    }
    // Plain names that only look like the refused ones.
    let files = &[("..run", C, "..."), ("bin/.more", C, ".x")];
    assert_eq!(with(only(files)), None);
    for inside in ["", "/run", "a/../run", "./run", "a//b", "a/"] {
        let files = vec![("run", C, inside)].leak();
        let wanted = Some("a path that leaves the archive");
        assert_eq!(with(only(files)), wanted, "{inside:?}");
    }
    for name in ["", ".", "..", "a/b", "/a"] {
        let archives = vec![Archive { name, ..OLD }].leak();
        let wanted = Some("an archive whose name is no file name");
        assert_eq!(with(Artifact { archives, ..GONE }), wanted, "{name:?}");
    }
}

/// Also across the archives of one image, and with its empty folders.
#[test]
fn one_path_cannot_be_two_things() {
    let twice = Some("a path is there twice");
    let with = |files: [&'static str; 2], folders: &'static [&'static str]| {
        let [a, b] = files.map(|path| &*vec![(path, C, "run")].leak());
        let two = [("a", a), ("b", b)].map(|(name, files)| Archive { name, files, ..OLD });
        let archives = two.to_vec().leak();
        let changed = Artifact {
            archives,
            folders,
            ..GONE
        };
        list(vec![ARM64, X86_64, changed]).contradiction()
    };
    assert_eq!(with(["bin/a", "bin/b"], &["dev", "bin/c"]), None);
    assert_eq!(with(["bin/a", "bin/ab"], &["bi"]), None);
    assert_eq!(with(["bin/a", "bin/a"], &[]), twice);
    // A file where another one needs a folder.
    assert_eq!(with(["bin", "bin/a"], &[]), twice);
    assert_eq!(with(["bin/a", "bin"], &[]), twice);
    assert_eq!(with(["bin/a", "b"], &["bin/a"]), twice);
    assert_eq!(with(["bin/a", "b"], &["b/c"]), twice);
    // It isn't empty.
    assert_eq!(with(["bin/a", "b"], &["bin"]), twice);
    // Nor may the empty folders take each other's place.
    assert_eq!(with(["bin/a", "b"], &["dev", "devices"]), None);
    assert_eq!(with(["bin/a", "b"], &["dev", "dev"]), twice);
    assert_eq!(with(["bin/a", "b"], &["dev", "dev/sub"]), twice);
    assert_eq!(with(["bin/a", "b"], &["dev/sub", "dev"]), twice);
    assert_eq!(
        with(["bin/a", "b"], &["../dev"]),
        Some("a path that leaves the artifact's folder")
    );
}

/// The list of calls was measured with these packages, so the image has the same ones.
#[test]
fn the_image_is_made_of_the_measured_packages() {
    let measured = include_str!("../../zcage-sandbox-tests/tools/packages.txt");
    let mut paths = Vec::new();
    for (cpu, name) in [(Cpu::Arm64, "arm64"), (Cpu::X86_64, "amd64")] {
        let image = LIST.accepted("image", cpu).unwrap();
        assert_eq!((image.version, image.archives.len()), ("preview-1", 25));
        for a in image.archives {
            let found = measured.lines().find(|line| {
                let line: Vec<&str> = line.split(' ').collect();
                line.len() == 7
                    && line[..4] == [name, a.name, a.version, a.sha256]
                    && line[6] == a.from
            });
            assert!(found.is_some(), "{name} {}", a.name);
        }
        assert_eq!(image.files().count(), 95);
        for tool in [
            "bin/sh",
            "usr/bin/sh",
            "usr/bin/bash",
            "usr/bin/awk",
            "usr/bin/rg",
        ] {
            assert!(image.files().any(|f| f.0 == tool), "{tool}");
        }
        // SEC-CRED-001: no settings, no users and no keys of anybody.
        assert!(image.all_folders().iter().all(|f| !f.starts_with("etc")));
        // Everything but the place of the libraries is the same for both.
        let same = |path: &str| {
            path.replace("aarch64", "x86_64")
                .replace("x86-64", "x86_64")
        };
        let mut all: Vec<String> = image.files().map(|f| same(f.0)).collect();
        all.sort();
        paths.push(all);
    }
    let [arm64, x86_64] = &paths[..] else {
        panic!()
    };
    let differ = arm64.iter().filter(|p| !x86_64.contains(p));
    let differ: Vec<&String> = differ.collect();
    assert!(
        differ.iter().all(|p| p.contains("/ld-linux-")),
        "{differ:?}"
    );
}

#[test]
fn a_file_gets_the_worst_name_that_the_list_has_for_it() {
    const TOO_OLD: Artifact = Artifact {
        version: "v1",
        archives: &[Archive {
            files: &[("run", B, "run")],
            ..ONE
        }],
        ..ARM64
    };
    const NEW: Artifact = Artifact {
        archives: &[Archive {
            files: &[("run", A, "run")],
            ..ONE
        }],
        ..ARM64
    };
    const THERE: Artifact = Artifact {
        cpu: Cpu::X86_64,
        archives: &[Archive {
            files: &[("run", B, "run")],
            ..ONE
        }],
        ..ARM64
    };
    const BAD: Artifact = Artifact {
        archives: &[Archive {
            files: &[("run", B, "run")],
            ..ONE
        }],
        ..GONE
    };
    let named = |artifacts, digest| list(artifacts).other("thing", Cpu::Arm64, digest);
    assert_eq!(named(vec![NEW, THERE], B), Other::WrongCpu);
    for artifacts in [vec![NEW, THERE, TOO_OLD], vec![TOO_OLD, THERE, NEW]] {
        assert_eq!(named(artifacts, B), Other::TooOld);
    }
    assert_eq!(named(vec![TOO_OLD, THERE, NEW, BAD], B), Other::Withdrawn);
    assert_eq!(named(vec![TOO_OLD, THERE, NEW, BAD], A), Other::Unlisted);
    // Withdrawn under another name counts too. Anything else doesn't.
    let renamed = |a: Artifact| Artifact { name: "x", ..a };
    assert_eq!(named(vec![NEW, renamed(BAD)], B), Other::Withdrawn);
    assert_eq!(named(vec![NEW, renamed(TOO_OLD)], B), Other::Unlisted);
    let l = list(vec![NEW, THERE, TOO_OLD, BAD]);
    assert_eq!(l.accepted("thing", Cpu::Arm64).unwrap().version, "v2.10");
    assert!(l.accepted("other", Cpu::Arm64).is_none());
    // A script is the same for both CPUs. One of ours in a wrong place is nobody else's.
    const SAME: Artifact = Artifact {
        cpu: Cpu::X86_64,
        ..NEW
    };
    assert_eq!(named(vec![NEW, SAME], A), Other::Unlisted);
}

//! SEC-GOV-005, GV18: nothing runs unless every file of the release is the
//! listed one.
#![cfg(target_os = "linux")]

mod common;

use common::folder;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use zcage_artifacts::{Archive, Artifact, Cpu, File, List, Publisher, State};
use zcage_helper::release::{check, check_artifact, only_root_can_replace};
use zcage_protocol::message::Reason;

/// `sha256sum` of "abc" and of nothing.
const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const NOTHING: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const FILES: [(&str, &str); 2] = [("runsc", ABC), ("gvisor-bin/sentry", NOTHING)];

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn release(name: &str) -> PathBuf {
    let folder = folder(name);
    fs::create_dir(folder.join("gvisor-bin")).unwrap();
    fs::write(folder.join("runsc"), "abc").unwrap();
    fs::write(folder.join("gvisor-bin/sentry"), "").unwrap();
    for (file, bits) in [
        ("", 0o755),
        ("gvisor-bin", 0o755),
        ("runsc", 0o755),
        ("gvisor-bin/sentry", 0o644),
    ] {
        mode(&folder.join(file), bits);
    }
    folder
}

fn checked(folder: &Path) -> Result<(), Reason> {
    check(folder, fs::metadata(folder).unwrap().uid(), FILES)
}

#[test]
fn a_complete_release_passes() {
    assert_eq!(checked(&release("complete")), Ok(()));
}

#[test]
fn each_change_is_refused() {
    type Change = fn(&Path);
    let changes: [(&str, Change); 10] = [
        ("byte", |f| fs::write(f.join("runsc"), "abd").unwrap()),
        ("longer", |f| {
            fs::write(f.join("gvisor-bin/sentry"), "x").unwrap()
        }),
        ("extra", |f| {
            fs::write(f.join("gvisor-bin/new"), "").unwrap()
        }),
        ("file-open-to-group", |f| mode(&f.join("runsc"), 0o775)),
        ("file-open-to-all", |f| {
            mode(&f.join("gvisor-bin/sentry"), 0o646)
        }),
        ("folder-open-to-all", |f| mode(&f.join("gvisor-bin"), 0o757)),
        ("top-open-to-all", |f| mode(f, 0o777)),
        // It reads as empty, like the file that belongs there.
        ("pipe", |f| {
            fs::remove_file(f.join("gvisor-bin/sentry")).unwrap();
            let bits = rustix::fs::Mode::from(0o644);
            let at = f.join("gvisor-bin/sentry");
            rustix::fs::mkfifoat(rustix::fs::CWD, &at, bits).unwrap();
        }),
        // The same content, but in a place that is not checked.
        ("link", |f| {
            fs::rename(f.join("runsc"), f.with_extension("elsewhere")).unwrap();
            symlink(f.with_extension("elsewhere"), f.join("runsc")).unwrap();
        }),
        ("folder-instead", |f| {
            fs::remove_file(f.join("runsc")).unwrap();
            fs::rename(f.join("gvisor-bin"), f.join("runsc")).unwrap();
        }),
    ];
    for (name, change) in changes {
        let folder = release(name);
        change(&folder);
        assert_eq!(checked(&folder), Err(Reason::ReleaseChanged), "{name}");
    }
}

#[test]
fn a_missing_file_is_named_as_missing() {
    for gone in ["runsc", "gvisor-bin/sentry"] {
        let folder = release("missing");
        fs::remove_file(folder.join(gone)).unwrap();
        assert_eq!(checked(&folder), Err(Reason::ReleaseMissing), "{gone}");
    }
    let none = folder("missing").join("nothing");
    assert_eq!(check(&none, 0, FILES), Err(Reason::ReleaseMissing));
}

#[test]
fn another_owner_is_refused() {
    let folder = release("owner");
    let other = fs::metadata(&folder).unwrap().uid() + 1;
    assert_eq!(check(&folder, other, FILES), Err(Reason::ReleaseChanged));
}

#[test]
fn only_a_place_that_is_roots_all_the_way_up_counts() {
    assert_eq!(only_root_can_replace(Path::new("/usr/bin")), Ok(()));
    let changed = Err(Reason::ReleaseChanged);
    // Anybody can make names in `/tmp`.
    assert_eq!(only_root_can_replace(Path::new("/tmp")), changed);
    assert_eq!(only_root_can_replace(Path::new("usr/bin")), changed);
    assert_eq!(only_root_can_replace(Path::new("/proc/self")), changed);
    let missing = Err(Reason::ReleaseMissing);
    assert_eq!(
        only_root_can_replace(Path::new("/usr/no-such-folder")),
        missing
    );
}

const X: &str = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
const Y: &str = "a1fce4363854ff888cff4b8e7875d600c2682390412a8cf79b37d0b11148b0fa";
const Z: &str = "594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06";
const OTHER_CPU: Cpu = match Cpu::HERE {
    Cpu::Arm64 => Cpu::X86_64,
    Cpu::X86_64 => Cpu::Arm64,
};

const fn made_up(
    version: &'static str,
    cpu: Cpu,
    state: State,
    archives: &'static [Archive],
) -> Artifact {
    Artifact {
        name: "gvisor",
        version,
        cpu,
        publisher: "nobody",
        state,
        archives,
        folders: &["empty"],
    }
}

const fn of(files: &'static [File]) -> Archive {
    Archive {
        name: "archive",
        version: "1",
        from: "https://example.org/archive",
        sha256: ABC,
        files,
    }
}

/// `sha256sum` of "x" is withdrawn, of "y" too old and of "z" the other CPU's.
/// The other file is the same in all but the withdrawn one.
const MADE_UP: List = List {
    publishers: &[Publisher {
        name: "nobody",
        from: "https://example.org/",
    }],
    minimum: &[("gvisor", "release-3")],
    artifacts: &[
        made_up(
            "release-1",
            Cpu::HERE,
            State::Listed,
            &[of(&[
                ("runsc", Y, "x"),
                ("gvisor-bin/sentry", NOTHING, "x"),
            ])],
        ),
        made_up(
            "release-3",
            Cpu::HERE,
            State::Listed,
            &[of(&[
                ("runsc", ABC, "x"),
                ("gvisor-bin/sentry", NOTHING, "x"),
            ])],
        ),
        made_up(
            "release-3",
            OTHER_CPU,
            State::Listed,
            &[of(&[
                ("runsc", Z, "x"),
                ("gvisor-bin/sentry", NOTHING, "x"),
            ])],
        ),
        made_up(
            "release-4",
            Cpu::HERE,
            State::Withdrawn { why: "made up" },
            &[of(&[("runsc", X, "x")])],
        ),
    ],
};

#[test]
fn a_file_of_another_listed_version_is_refused_by_that_name() {
    assert_eq!(MADE_UP.contradiction(), None);
    let release = |name: &str| {
        let folder = release(name);
        fs::create_dir(folder.join("empty")).unwrap();
        mode(&folder.join("empty"), 0o755);
        folder
    };
    let checked = |folder: &Path| {
        let owner = fs::metadata(folder).unwrap().uid();
        check_artifact(folder, owner, &MADE_UP, "gvisor")
    };
    assert_eq!(checked(&release("listed")), Ok(()));
    for (content, reason) in [
        ("x", Reason::ReleaseWithdrawn),
        ("y", Reason::ReleaseTooOld),
        ("z", Reason::ReleaseWrongCpu),
        ("w", Reason::ReleaseChanged),
    ] {
        let folder = release("listed-other");
        fs::write(folder.join("runsc"), content).unwrap();
        assert_eq!(checked(&folder), Err(reason), "{content}");
        // The same as a file that the accepted version does not have.
        let folder = release("listed-more");
        fs::write(folder.join("gvisor-bin/more"), content).unwrap();
        mode(&folder.join("gvisor-bin/more"), 0o755);
        assert_eq!(checked(&folder), Err(reason), "{content}, one more");
        // Who can write a file comes first, whatever it is.
        mode(&folder.join("gvisor-bin/more"), 0o757);
        assert_eq!(checked(&folder), Err(Reason::ReleaseChanged), "{content}");
    }
    // A listed file in the place of another.
    let folder = release("listed-swapped");
    fs::write(folder.join("gvisor-bin/sentry"), "abc").unwrap();
    assert_eq!(checked(&folder), Err(Reason::ReleaseChanged));
    // Folders count too, also the empty ones.
    let folder = release("listed-folder");
    fs::remove_dir(folder.join("empty")).unwrap();
    assert_eq!(checked(&folder), Err(Reason::ReleaseMissing));
    let folder = release("listed-more-folders");
    fs::create_dir(folder.join("gvisor-bin/more")).unwrap();
    mode(&folder.join("gvisor-bin/more"), 0o755);
    assert_eq!(checked(&folder), Err(Reason::ReleaseChanged));
    let folder = release("listed-unknown-name");
    let owner = fs::metadata(&folder).unwrap().uid();
    assert_eq!(
        check_artifact(&folder, owner, &MADE_UP, "something"),
        Err(Reason::ReleaseMissing)
    );
}

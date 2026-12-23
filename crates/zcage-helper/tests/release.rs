//! SEC-GOV-005, GV18: nothing runs unless every file of the release is the
//! listed one.
#![cfg(target_os = "linux")]

mod common;

use common::folder;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use zcage_helper::release::{GVISOR_FILES, check, only_root_can_replace};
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

#[test]
fn the_pinned_list_names_runsc_and_its_companions() {
    assert_eq!(GVISOR_FILES.len(), 9);
    for name in ["runsc", "gvisor-bin/gvisor_sentry"] {
        assert!(GVISOR_FILES.iter().any(|f| f.0 == name), "{name}");
    }
    let hex = |d: &str| d.len() == 64 && d.bytes().all(|b| b"0123456789abcdef".contains(&b));
    assert!(GVISOR_FILES.iter().all(|f| hex(f.1)));
}

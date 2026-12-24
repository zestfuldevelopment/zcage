//! SEC-GOV-005, SEC-PLAT-003: from made-up packages to a made-up image. Nothing of it is
//! ever run.
#![cfg(target_os = "linux")]

mod common;

use common::{entry, file, tar};
use sha2::{Digest, Sha256};
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use zcage_artifacts::example::{ARM64, FROM, ONE};
use zcage_artifacts::{Archive, Artifact, Cpu, File, List, State};
use zcage_image::build::{IMAGE, Wrong, build, check, downloads, may_use};
use zcage_image::tar::Refused;
use zcage_protocol::message::Reason;

const CPU: Cpu = Cpu::Arm64;

fn digest(content: &[u8]) -> &'static str {
    let digest = Sha256::digest(content);
    let text: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    text.leak()
}

/// A package with these entries, and with a script that must not run.
fn package(entries: &[Vec<u8>], marker: &Path) -> Vec<u8> {
    let script = format!("#!/bin/sh\ntouch '{}'\n", marker.display());
    let control = tar(&[
        file(
            "./control",
            "Package: made-up\nVersion: 1\nArchitecture: all\n",
        ),
        file("./preinst", &script),
        file("./postinst", &script),
    ]);
    let mut all = b"!<arch>\n".to_vec();
    let version = b"2.0\n".to_vec();
    for (name, content) in [
        ("debian-binary", version),
        ("control.tar", control),
        ("data.tar", tar(entries)),
    ] {
        let length = content.len();
        let head = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{length:<10}`\n",
            0, 0, 0, 100644
        );
        all.extend(head.as_bytes());
        all.extend(content);
        all.resize(all.len().next_multiple_of(2), b'\n');
    }
    all
}

/// A folder of this test's own, with the downloads and the list for them.
struct World {
    base: PathBuf,
    list: List,
}

impl World {
    /// `change` gets the entries of the first package.
    fn new(name: &str, change: impl FnOnce(&mut Vec<Vec<u8>>)) -> World {
        let base = std::env::temp_dir().join(format!("zcage-image-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("downloads")).unwrap();
        let mut first = vec![
            entry(b"./", b'5', 0o755, b""),
            file("./usr/bin/dash", "a shell"),
            entry(b"./usr/bin/sh", b'2', 0o777, b""),
            file("./usr/share/doc/dash", "not in the image"),
        ];
        change(&mut first);
        let lib = entry(b"./usr/lib/libx.so.1.2", b'0', 0o644, b"a library");
        let shell = digest(b"a shell");
        let files: [&'static [File]; 2] = [
            vec![
                ("bin/sh", shell, "usr/bin/dash"),
                ("usr/bin/dash", shell, "usr/bin/dash"),
                ("usr/bin/sh", shell, "usr/bin/dash"),
            ]
            .leak(),
            vec![(
                "usr/lib/libx.so.1",
                digest(b"a library"),
                "usr/lib/libx.so.1.2",
            )]
            .leak(),
        ];
        let packages = [("dash", first), ("libx", vec![lib])];
        let archives = packages.into_iter().zip(files);
        let archives = archives.map(|((name, entries), files)| {
            let content = package(&entries, &base.join("a script ran"));
            fs::write(base.join("downloads").join(name), &content).unwrap();
            Archive {
                name,
                // A version that nothing here compares.
                version: "1:2~beta",
                sha256: digest(&content),
                files,
                ..ONE
            }
        });
        let image = Artifact {
            name: IMAGE,
            version: "preview-2",
            archives: archives.collect::<Vec<_>>().leak(),
            folders: &["dev", "tmp"],
            ..ARM64
        };
        let other = |version, cpu, state, content: &str| Artifact {
            version,
            cpu,
            state,
            archives: vec![Archive {
                files: vec![("usr/bin/dash", digest(content.as_bytes()), "x")].leak(),
                ..ONE
            }]
            .leak(),
            ..image
        };
        let gone = State::Withdrawn { why: "made up" };
        let list = List {
            publishers: &[FROM],
            minimum: &[(IMAGE, "preview-2")],
            artifacts: vec![
                image,
                other("preview-2", Cpu::X86_64, State::Listed, "z"),
                other("preview-1", CPU, State::Listed, "y"),
                other("preview-3", CPU, gone, "x"),
            ]
            .leak(),
        };
        assert_eq!(list.contradiction(), None);
        World { base, list }
    }

    fn good(name: &str) -> World {
        World::new(name, |_| {})
    }

    fn build(&self, to: &str) -> Result<PathBuf, Wrong> {
        let to = self.base.join(to);
        let result = build(&self.list, CPU, &self.base.join("downloads"), &to);
        assert!(!self.base.join("a script ran").exists());
        result.map(|()| to)
    }

    /// Nothing is left of an image that was refused.
    fn refused(&self) -> Wrong {
        let why = self.build("refused").unwrap_err();
        assert!(!self.base.join("refused").exists(), "{why}");
        why
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

/// Each path with its kind and mode, and what a file holds.
fn tree(folder: &Path) -> Vec<(String, u32, Vec<u8>)> {
    let mut all = Vec::new();
    let mut folders = vec![folder.to_owned()];
    while let Some(next) = folders.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            let facts = fs::symlink_metadata(&path).unwrap();
            let content = match facts.is_file() {
                true => fs::read(&path).unwrap(),
                false => Vec::new(),
            };
            let name = path.strip_prefix(folder).unwrap().display().to_string();
            all.push((name, facts.permissions().mode(), content));
            if facts.is_dir() {
                folders.push(path);
            }
        }
    }
    all.sort();
    all
}

#[test]
fn the_image_has_every_listed_file_and_nothing_else() {
    let w = World::good("whole");
    let seen = tree(&w.build("image").unwrap());
    let (folder, program, plain) = (0o040755, 0o100755, 0o100644);
    let wanted = [
        ("bin", folder, ""),
        ("bin/sh", program, "a shell"),
        ("dev", folder, ""),
        ("tmp", folder, ""),
        ("usr", folder, ""),
        ("usr/bin", folder, ""),
        ("usr/bin/dash", program, "a shell"),
        ("usr/bin/sh", program, "a shell"),
        ("usr/lib", folder, ""),
        ("usr/lib/libx.so.1", plain, "a library"),
    ];
    let wanted = wanted.map(|(path, mode, text)| (path.to_owned(), mode, text.into()));
    assert_eq!(seen, wanted);
    // Another folder, the same tree.
    fs::create_dir(w.base.join("deeper")).unwrap();
    assert_eq!(tree(&w.build("deeper/image").unwrap()), wanted);
}

#[test]
fn only_the_listed_downloads_are_opened() {
    let w = World::good("downloads");
    let path = w.base.join("downloads/dash");
    let good = fs::read(&path).unwrap();
    for at in [0, good.len() / 2, good.len() - 1] {
        let mut changed = good.clone();
        changed[at] ^= 1;
        fs::write(&path, changed).unwrap();
        assert!(matches!(w.refused(), Wrong::Changed(name) if name == "dash"));
    }
    for other in [&good[..good.len() - 1], &[&good[..], b"\n"].concat(), b""] {
        fs::write(&path, other).unwrap();
        assert!(matches!(w.refused(), Wrong::Changed(name) if name == "dash"));
    }
    fs::remove_file(&path).unwrap();
    assert!(matches!(w.refused(), Wrong::Missing(name) if name == "dash"));
    // A link, even to the right file.
    fs::write(w.base.join("elsewhere"), &good).unwrap();
    symlink(w.base.join("elsewhere"), &path).unwrap();
    assert!(matches!(w.refused(), Wrong::Missing(name) if name == "dash"));
    fs::remove_file(&path).unwrap();
    // Another file beside them is never looked at.
    fs::write(&path, &good).unwrap();
    fs::write(w.base.join("downloads/more"), "x").unwrap();
    assert!(w.build("image").is_ok());
}

/// Here the list has the digest of the package, so whoever made the list was wrong.
#[test]
fn what_a_listed_package_holds_is_checked_too() {
    let shell = |entry: Vec<u8>| move |all: &mut Vec<Vec<u8>>| all[1] = entry;
    let w = World::new("content", shell(file("./usr/bin/dash", "another shell")));
    assert!(matches!(w.refused(), Wrong::File(path) if path == "bin/sh"));
    let inside = |name: &str, entry| {
        let w = World::new(name, shell(entry));
        match w.refused() {
            Wrong::Archive(package, why) if package == "dash" => why,
            other => panic!("{name}: {other}"),
        }
    };
    let dash = || "usr/bin/dash".to_owned();
    for (name, kind) in [("symbolic", b'2'), ("hard", b'1')] {
        let link = entry(b"./usr/bin/dash", kind, 0o777, b"");
        assert_eq!(inside(name, link), Refused::NotAFile(dash()));
    }
    let set = entry(b"./usr/bin/dash", b'0', 0o4755, b"a shell");
    assert_eq!(inside("set-id", set), Refused::SetId(dash()));
    let gone = file("./usr/bin/dash2", "a shell");
    assert_eq!(inside("gone", gone), Refused::Missing(dash()));

    let w = World::new("outside", |all| all.push(file("./../../outside", "x")));
    let outside = Refused::Outside("./../../outside".to_owned());
    assert!(matches!(w.refused(), Wrong::Archive(_, why) if why == outside));
    assert!(!w.base.join("outside").exists());
}

#[test]
fn a_download_that_is_no_package_is_refused() {
    let w = World::good("no-package");
    let text = b"not a package";
    fs::write(w.base.join("downloads/dash"), text).unwrap();
    let image = w.list.artifacts[0];
    let mut archives = image.archives.to_vec();
    archives[0].sha256 = digest(text);
    let archives = archives.leak();
    let artifacts = vec![Artifact { archives, ..image }].leak();
    let list = List {
        artifacts,
        ..w.list
    };
    let to = w.base.join("refused");
    let why = build(&list, CPU, &w.base.join("downloads"), &to).unwrap_err();
    assert!(
        matches!(why, Wrong::Archive(..) | Wrong::Unpack(..)),
        "{why}"
    );
    assert!(!to.exists());
}

/// The list is sound here, but no file can have this name.
#[test]
fn nothing_is_left_when_writing_fails() {
    let w = World::good("too-long");
    let image = w.list.artifacts[0];
    let mut archives = image.archives.to_vec();
    let (_, digest, inside) = archives[0].files[0];
    let long = String::from("usr/bin/") + &"x".repeat(300);
    let long: &str = long.leak();
    archives[0].files = vec![(long, digest, inside)].leak();
    let archives = archives.leak();
    let list = List {
        artifacts: vec![Artifact { archives, ..image }, w.list.artifacts[1]].leak(),
        ..w.list
    };
    assert_eq!(list.contradiction(), None);
    let to = w.base.join("refused");
    let why = build(&list, CPU, &w.base.join("downloads"), &to).unwrap_err();
    assert!(matches!(why, Wrong::Write(..)), "{why}");
    assert!(!to.exists());
}

#[test]
fn a_folder_that_is_there_is_left_alone() {
    let w = World::good("there");
    let to = w.base.join("image");
    fs::create_dir(&to).unwrap();
    fs::write(to.join("mine"), "x").unwrap();
    assert!(matches!(w.build("image"), Err(Wrong::Write(..))));
    assert_eq!(fs::read(to.join("mine")).unwrap(), b"x");
    // Nor is a link followed.
    symlink("nowhere", w.base.join("link")).unwrap();
    assert!(matches!(w.build("link"), Err(Wrong::Write(..))));
    assert!(!w.base.join("nowhere").exists());
}

/// The names of the refusals for a file of the image, with the check of a launch.
#[test]
fn each_change_of_the_image_has_its_name() {
    let w = World::good("changed");
    let mut n = 0;
    let mut after = |change: &dyn Fn(&Path)| {
        n += 1;
        let image = w.build(&format!("image-{n}")).unwrap();
        change(&image);
        match check(&w.list, CPU, &image) {
            Ok(()) => None,
            Err(Wrong::Refused(why)) => Some(why),
            Err(other) => panic!("{other}"),
        }
    };
    assert_eq!(after(&|_| {}), None);
    let text = |path: &'static str, text: &'static str| {
        move |image: &Path| {
            fs::write(image.join(path), text).unwrap();
            fs::set_permissions(image.join(path), Permissions::from_mode(0o755)).unwrap();
        }
    };
    for (content, why) in [
        ("x", Reason::ReleaseWithdrawn),
        ("y", Reason::ReleaseTooOld),
        ("z", Reason::ReleaseWrongCpu),
        ("w", Reason::ReleaseChanged),
    ] {
        for path in ["usr/bin/dash", "usr/bin/more", "tmp/more"] {
            assert_eq!(after(&text(path, content)), Some(why), "{path} {content}");
        }
    }
    let changed = Some(Reason::ReleaseChanged);
    let missing = Some(Reason::ReleaseMissing);
    // A listed file in another place.
    assert_eq!(after(&text("usr/bin/more", "a shell")), changed);
    assert_eq!(
        after(&|i| fs::remove_file(i.join("bin/sh")).unwrap()),
        missing
    );
    assert_eq!(after(&|i| fs::remove_dir(i.join("dev")).unwrap()), missing);
    assert_eq!(after(&|i| fs::create_dir(i.join("etc")).unwrap()), changed);
    assert_eq!(after(&|i| symlink("x", i.join("tmp/x")).unwrap()), changed);
    let link = |i: &Path| {
        fs::remove_file(i.join("bin/sh")).unwrap();
        symlink("../usr/bin/dash", i.join("bin/sh")).unwrap();
    };
    assert_eq!(after(&link), changed);
}

#[test]
fn root_is_refused() {
    assert!(matches!(may_use(0), Err(Wrong::Root)));
    for user in [1, 1000, 65534] {
        assert!(may_use(user).is_ok(), "{user}");
    }
}

#[test]
fn the_downloads_are_named_with_their_digests() {
    let w = World::good("addresses");
    let said = downloads(&w.list, CPU).unwrap();
    for a in w.list.artifacts[0].archives {
        for part in [
            format!("url = \"{}\"\n", a.from),
            format!("output = \"{}\"\n", a.name),
            format!("SHA-256 {}\n", a.sha256),
        ] {
            assert!(said.contains(&part), "{part}");
        }
    }
    let none = List {
        artifacts: &[],
        ..w.list
    };
    assert!(matches!(downloads(&none, CPU), Err(Wrong::NotListed)));
}

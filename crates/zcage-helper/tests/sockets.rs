//! SEC-AUTH-002, SEC-RES-002: each member has a socket, and the collector's list names
//! nobody else. That systemd makes them is in `user_units.rs`, and that the kernel keeps
//! others out needs other users, so the sandbox tests show it.
#![cfg(target_os = "linux")]

use rustix::fs::lgetxattr;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use zcage_helper::sockets::{self, Followed, follow, have_one, name_on, user_of};

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A folder for the members' sockets, and the path of the collector's.
fn places(name: &str) -> (PathBuf, PathBuf) {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("h")).unwrap();
    (base.join("h"), base.join("c"))
}

/// Its file stays when the listener is gone.
fn listen(at: &Path, mode: u32) {
    drop(UnixListener::bind(at).unwrap());
    fs::set_permissions(at, Permissions::from_mode(mode)).unwrap();
}

fn at(folder: &Path, user: u32) -> PathBuf {
    folder.join(format!("{user}.sock"))
}

/// The users that the collector's access list names. `None` is no list at all.
fn named(collector: &Path) -> Option<Vec<u32>> {
    let mut bytes = vec![0; 1 << 12];
    let length = lgetxattr(collector, "system.posix_acl_access", &mut bytes[..]).ok()?;
    let users = bytes[4..length].chunks(8).filter(|e| e[..2] == [2, 0]);
    Some(
        users
            .map(|e| u32::from_le_bytes(e[4..].try_into().unwrap()))
            .collect(),
    )
}

#[test]
fn a_path_is_one_members_only_in_the_exact_form() {
    assert_eq!(sockets::of(1000), Path::new("/run/zcage/helper/1000.sock"));
    for user in [0, 1000, u32::MAX] {
        assert_eq!(user_of(&sockets::of(user)), Some(user));
        assert_eq!(sockets::unit(user), format!("zcage-helper@{user}.socket"));
    }
    for other in [
        "/run/zcage/helper.sock",
        "/run/zcage/helper",
        "/run/zcage/helper/.sock",
        "/run/zcage/helper/1000",
        "/run/zcage/helper/01000.sock",
        "/run/zcage/helper/+1000.sock",
        "/run/zcage/helper/-1.sock",
        "/run/zcage/helper/4294967296.sock",
        "/run/zcage/helper/1000.sock.sock",
        "/run/zcage/helper/ann.sock",
        "/run/zcage/helper/1000.sock/",
        "/run/zcage/helper/./1000.sock",
        "/run/zcage/helper//1000.sock",
        "/run/zcage/helper/a/1000.sock",
        "/run/zcage/audit/1000.sock",
        "run/zcage/helper/1000.sock",
        "1000.sock",
    ] {
        assert_eq!(user_of(Path::new(other)), None, "{other}");
    }
}

#[test]
fn only_a_socket_that_is_theirs_alone_counts() {
    let (folder, _) = places("s-theirs");
    let socket = at(&folder, me());
    let has = || have_one(&folder, &[me(), me() + 1]);
    assert!(has().is_empty());
    for (mode, wanted) in [(0o600, vec![me()]), (0o660, vec![]), (0o606, vec![])] {
        listen(&socket, mode);
        assert_eq!(has(), wanted, "{mode:o}");
        fs::remove_file(&socket).unwrap();
    }
    // A file, a link to a good one, and one that belongs to somebody else.
    fs::write(&socket, "").unwrap();
    fs::set_permissions(&socket, Permissions::from_mode(0o600)).unwrap();
    assert!(has().is_empty());
    fs::remove_file(&socket).unwrap();
    listen(&folder.join("real"), 0o600);
    symlink(folder.join("real"), &socket).unwrap();
    assert!(has().is_empty());
    listen(&at(&folder, me() + 1), 0o600);
    assert!(has().is_empty());
}

/// The collector's comes first at boot, and then nobody has a socket at the helper.
#[test]
fn the_collectors_list_names_only_members_with_a_socket() {
    let (folder, collector) = places("s-list");
    let members = [me(), me() + 1];
    assert!(name_on(&collector, &folder, &members).is_err());
    listen(&collector, 0o660);
    assert!(name_on(&collector, &folder, &members).unwrap().is_empty());
    assert_eq!(named(&collector), Some(vec![]));
    listen(&at(&folder, me()), 0o600);
    assert_eq!(name_on(&collector, &folder, &members).unwrap(), [me()]);
    assert_eq!(named(&collector), Some(vec![me()]));
    // With a socket and no member any more.
    assert!(
        name_on(&collector, &folder, &[me() + 1])
            .unwrap()
            .is_empty()
    );
    assert_eq!(named(&collector), Some(vec![]));
}

#[test]
fn the_sockets_follow_the_group() {
    let (folder, collector) = places("s-follow");
    listen(&collector, 0o660);
    let (mine, gone, new) = (me(), me() + 1, me() + 2);
    listen(&at(&folder, mine), 0o600);
    listen(&at(&folder, gone), 0o600);
    // Not one of ours, so nobody touches it.
    fs::write(folder.join("note"), "").unwrap();
    name_on(&collector, &folder, &[mine]).unwrap();

    let mut asked = Vec::new();
    let done = follow(&folder, &collector, &[mine, new], |word, units| {
        // Whoever left is off the list before anything can fail.
        assert_eq!(named(&collector), Some(vec![]));
        asked.push(format!("{word} {}", units.join(" ")));
        if word == "stop" {
            fs::remove_file(at(&folder, gone))?;
        }
        // The new one's fails, and the other still gets in.
        Err(io::Error::other("one of them failed"))
    });
    let wanted = Followed {
        with: vec![mine],
        without: vec![new],
        still_there: vec![],
    };
    assert_eq!(done.unwrap(), wanted);
    assert_eq!(named(&collector), Some(vec![mine]));
    let unit = |user| format!("zcage-helper@{user}.socket");
    let start = format!("start {} {}", unit(mine), unit(new));
    assert_eq!(asked, [format!("stop {}", unit(gone)), start]);
    assert!(folder.join("note").exists());
}

#[test]
fn a_socket_that_does_not_go_is_named() {
    let (folder, collector) = places("s-stays");
    listen(&collector, 0o660);
    listen(&at(&folder, me()), 0o600);
    let done = follow(&folder, &collector, &[], |_, _| Err(io::Error::other("no")));
    assert_eq!(done.unwrap().still_there, [me()]);
    assert_eq!(named(&collector), Some(vec![]));
}

/// The collector may be stopped, and before the first socket there is no folder.
#[test]
fn neither_the_collector_nor_the_folder_has_to_be_there() {
    let (folder, collector) = places("s-first");
    fs::remove_dir(&folder).unwrap();
    let done = follow(&folder, &collector, &[me()], |word, _| {
        assert_eq!(word, "start");
        fs::create_dir(&folder)?;
        listen(&at(&folder, me()), 0o600);
        Ok(())
    });
    assert_eq!(done.unwrap().with, [me()]);
    assert!(!collector.exists());
}

/// A list that cannot be set is no small thing: somebody who left could still be on it.
#[test]
fn nothing_starts_if_the_collectors_list_cannot_be_emptied() {
    let (folder, collector) = places("s-no-list");
    fs::write(&collector, "").unwrap();
    let done = follow(&folder, &collector, &[me()], |_, _| {
        panic!("systemctl was asked")
    });
    assert!(done.is_err());
}

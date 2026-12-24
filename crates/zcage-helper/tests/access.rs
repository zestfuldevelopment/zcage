//! SEC-AUTH-002: the access list on the helper's socket, as the kernel took it. That it
//! lets a member in and no stranger needs other users, so the sandbox tests show it.
#![cfg(target_os = "linux")]

use rustix::fs::lgetxattr;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use zcage_helper::access::{set, set_both};

const NO_ID: u32 = u32::MAX;

fn folder(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn listen(at: &Path) -> UnixListener {
    let listener = UnixListener::bind(at).unwrap();
    fs::set_permissions(at, Permissions::from_mode(0o660)).unwrap();
    listener
}

/// What the kernel has: kind, rights and number of each entry.
fn list(at: &Path) -> Option<Vec<(u16, u16, u32)>> {
    let mut bytes = vec![0; 1 << 16];
    let length = lgetxattr(at, "system.posix_acl_access", &mut bytes[..]).ok()?;
    let (version, entries) = bytes[..length].split_first_chunk::<4>().unwrap();
    assert_eq!(u32::from_le_bytes(*version), 2);
    let entry = |e: &[u8]| {
        let [a, b, c, d, n @ ..]: [u8; 8] = e.try_into().unwrap();
        let (kind, rights) = (u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d]));
        (kind, rights, u32::from_le_bytes(n))
    };
    Some(entries.chunks(8).map(entry).collect())
}

fn mode(at: &Path) -> u32 {
    fs::symlink_metadata(at).unwrap().permissions().mode() & 0o7777
}

#[test]
fn each_member_is_in_the_list_and_the_mode_stays() {
    let at = folder("a-members").join("s");
    let listener = listen(&at);
    assert_eq!(list(&at), None);
    set(&at, &[1000, 1001]).unwrap();
    let with = |users: &[u32]| {
        let named = users.iter().map(|&user| (0x02, 6, user));
        let rest = [(0x04, 6, NO_ID), (0x10, 6, NO_ID), (0x20, 0, NO_ID)];
        let owner = [(0x01, 6, NO_ID)].into_iter();
        Some(owner.chain(named).chain(rest).collect::<Vec<_>>())
    };
    assert_eq!(list(&at), with(&[1000, 1001]));
    assert_eq!(mode(&at), 0o660);

    // The next list replaces it, so nobody stays who is no member any more.
    set(&at, &[1001]).unwrap();
    assert_eq!(list(&at), with(&[1001]));
    set(&at, &[]).unwrap();
    assert_eq!(list(&at), with(&[]));
    assert_eq!(mode(&at), 0o660);

    // A new socket at the same path has none.
    drop(listener);
    fs::remove_file(&at).unwrap();
    let _new = listen(&at);
    assert_eq!(list(&at), None);
}

/// The users that the list names.
fn named(at: &Path) -> Vec<u32> {
    let all = list(at).unwrap_or_default();
    let users = all.iter().filter(|(kind, ..)| *kind == 0x02);
    users.map(|(.., user)| *user).collect()
}

#[test]
fn the_collectors_socket_never_names_more_than_the_helpers() {
    let folder = folder("a-both");
    let [helper, collector] = ["h", "c"].map(|name| folder.join(name));
    assert!(set_both(&helper, &collector, &[1000]).is_err());

    // At boot the collector's comes first.
    let _collector = listen(&collector);
    set_both(&helper, &collector, &[1000, 1001]).unwrap();
    assert_eq!(named(&collector), [1000, 1001]);
    let listener = listen(&helper);
    set_both(&helper, &collector, &[1001, 1002]).unwrap();
    assert_eq!(named(&helper), [1001, 1002]);
    assert_eq!(named(&collector), [1001, 1002]);
    assert_eq!((mode(&helper), mode(&collector)), (0o660, 0o660));

    // The helper's cannot be set, so nobody is named on the collector's.
    drop(listener);
    fs::remove_file(&helper).unwrap();
    fs::write(&helper, "").unwrap();
    assert!(set_both(&helper, &collector, &[1003]).is_err());
    assert!(named(&collector).is_empty());

    // Without the collector's, the helper's still gets its list.
    fs::remove_file(&helper).unwrap();
    fs::remove_file(&collector).unwrap();
    let _helper = listen(&helper);
    set_both(&helper, &collector, &[1003]).unwrap();
    assert_eq!(named(&helper), [1003]);
}

#[test]
fn nothing_but_a_socket_gets_one() {
    let folder = folder("a-others");
    let [file, link, socket] = ["file", "link", "s"].map(|name| folder.join(name));
    fs::write(&file, "").unwrap();
    let _listener = listen(&socket);
    symlink(&socket, &link).unwrap();
    for other in [&file, &link, &folder, &folder.join("missing")] {
        assert!(set(other, &[1000]).is_err(), "{}", other.display());
    }
    assert_eq!(list(&file), None);
    assert_eq!(list(&socket), None);
}

//! SEC-AUD-006: the cipher of protected evidence, what a file is bound to, the
//! folder of keys and the folder of files. All content here is made up.
#![cfg(unix)]

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use zcage_audit_collector::evidence::{Bound, CONTENT_MAX, Error, Files, Keys, unused};

/// A new folder that is removed at the end.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("zc-e-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        Scratch(path)
    }

    fn keys(&self) -> (Keys, PathBuf) {
        let folder = self.0.join("keys");
        (Keys::init(&folder).unwrap(), folder)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const BOUND: Bound = Bound {
    store: 0x11,
    evidence: 0x22,
    intent: 0x33,
    user: 1001,
};
const CONTENT: &[u8] = b"a made-up command line with a marker";

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

/// Puts `content` in place of a file that nobody may write to.
fn overwrite(path: &Path, content: &[u8]) {
    mode(path, 0o600);
    fs::write(path, content).unwrap();
    mode(path, 0o400);
}

fn current(folder: &Path) -> PathBuf {
    let name = fs::read_to_string(folder.join("current")).unwrap();
    folder.join(format!("key-{}", name.trim_end()))
}

fn unusable<T: std::fmt::Debug>(result: Result<T, Error>) -> &'static str {
    match result {
        Err(Error::Unusable(why)) => why,
        other => panic!("{other:?}"),
    }
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let byte = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    digits.chunks(2).map(byte).collect()
}

/// The vector of the expired draft `draft-irtf-cfrg-xchacha-03`, appendix A.1,
/// as appendix A.3.1 prints it. An update of the package that changes the cipher
/// fails here. It shows nothing about timing or other flaws.
#[test]
fn the_cipher_gives_the_draft_s_vector() {
    let plaintext = hex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173
        73206f66202739393a204966204920636f756c64206f6666657220796f75206f
        6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73
        637265656e20776f756c642062652069742e",
    );
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce: [u8; 24] = hex("404142434445464748494a4b4c4d4e4f5051525354555657")
        .try_into()
        .unwrap();
    let expected = hex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
        731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
        2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
        21f9664c97637da9768812f615c68b13b52e
        c0875924c1c7987947deafd8780acf49",
    );

    let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
    let nonce = XNonce::from(nonce);
    let payload = Payload {
        msg: &plaintext,
        aad: &aad,
    };
    let sealed = cipher.encrypt(&nonce, payload).unwrap();
    assert_eq!(sealed, expected);
    let payload = Payload {
        msg: &sealed,
        aad: &aad,
    };
    assert_eq!(cipher.decrypt(&nonce, payload).unwrap(), plaintext);
}

#[test]
fn a_file_opens_only_for_what_it_is_bound_to() {
    let scratch = Scratch::new();
    let (keys, _) = scratch.keys();
    let file = keys.current().unwrap().seal(&BOUND, CONTENT).unwrap();
    assert_eq!(keys.open(&BOUND, &file).unwrap(), CONTENT);
    assert!(!file.windows(6).any(|part| part == b"marker"));

    // Another store, evidence, intent or user.
    for other in [
        Bound {
            store: 0x12,
            ..BOUND
        },
        Bound {
            evidence: 0x23,
            ..BOUND
        },
        Bound {
            intent: 0x34,
            ..BOUND
        },
        Bound {
            user: 1002,
            ..BOUND
        },
    ] {
        unusable(keys.open(&other, &file));
    }
}

#[test]
fn a_changed_file_does_not_open() {
    let scratch = Scratch::new();
    let (keys, _) = scratch.keys();
    let file = keys.current().unwrap().seal(&BOUND, CONTENT).unwrap();
    // Every byte, the header's too. A changed key ID names a key that is not
    // there, and any other change is damage.
    for at in 0..file.len() {
        let mut changed = file.clone();
        changed[at] ^= 1;
        assert!(keys.open(&BOUND, &changed).is_err(), "byte {at}");
    }
    for length in [0, 51, 67, file.len() - 1] {
        unusable(keys.open(&BOUND, &file[..length]));
    }
    let longer = [&file[..], &[0]].concat();
    unusable(keys.open(&BOUND, &longer));
}

#[test]
fn a_file_does_not_open_under_another_key_s_name() {
    let scratch = Scratch::new();
    let (keys, folder) = scratch.keys();
    let first = keys.current().unwrap();
    let file = first.seal(&BOUND, CONTENT).unwrap();
    let second = keys.new_key().unwrap();
    assert_ne!(second, first.id());
    let mut renamed = file.clone();
    renamed[12..28].copy_from_slice(&second.to_be_bytes());
    unusable(keys.open(&BOUND, &renamed));
    // Nor does a key file under another key's ID.
    let old = folder.join(format!("key-{:032x}", first.id()));
    let new = folder.join(format!("key-{second:032x}"));
    overwrite(&old, &fs::read(new).unwrap());
    unusable(keys.get(first.id()));
    unusable(keys.open(&BOUND, &file));
}

/// The sum shows damage. It does not make a file of another kind a key.
#[test]
fn a_key_file_of_another_kind_or_format_is_not_used() {
    let scratch = Scratch::new();
    let (keys, folder) = scratch.keys();
    let path = current(&folder);
    let whole = fs::read(&path).unwrap();
    for at in [0, 11] {
        let mut changed = whole[..60].to_vec();
        changed[at] ^= 1;
        let sum = Sha256::digest(&changed);
        changed.extend_from_slice(&sum);
        overwrite(&path, &changed);
        unusable(keys.current());
    }
}

#[test]
fn a_folder_is_not_taken_for_a_file_nor_a_file_for_a_folder() {
    let scratch = Scratch::new();
    let (keys, folder) = scratch.keys();
    let key = current(&folder);
    fs::remove_file(&key).unwrap();
    fs::create_dir(&key).unwrap();
    mode(&key, 0o700);
    assert_eq!(unusable(keys.current()), "it is not a file");

    let file = scratch.0.join("file");
    fs::write(&file, "").unwrap();
    mode(&file, 0o600);
    assert_eq!(unusable(Keys::at(&file).current()), "it is not a folder");
    assert_eq!(unusable(Files::at(&file).read(1)), "it is not a folder");
}

/// Read with the cipher alone, from the layout that the design gives.
#[test]
fn a_file_is_laid_out_as_the_design_says() {
    let scratch = Scratch::new();
    let (keys, folder) = scratch.keys();
    let id = keys.current().unwrap().id().to_be_bytes();
    let file = keys.current().unwrap().seal(&BOUND, CONTENT).unwrap();
    assert_eq!(&file[..8], b"zcageevd");
    assert_eq!(file[8..12], 1_u32.to_be_bytes());
    assert_eq!(file[12..28], id);

    let key = fs::read(current(&folder)).unwrap();
    assert_eq!(&key[..8], b"zcagekey");
    assert_eq!(key[8..12], 1_u32.to_be_bytes());
    assert_eq!(key[12..28], id);
    assert_eq!(key.len(), 92);

    let aad = [
        &b"zcage.evidence/1"[..],
        &BOUND.store.to_be_bytes(),
        &BOUND.evidence.to_be_bytes(),
        &BOUND.intent.to_be_bytes(),
        &BOUND.user.to_be_bytes(),
        &id,
    ]
    .concat();
    let cipher = XChaCha20Poly1305::new_from_slice(&key[28..60]).unwrap();
    let nonce: [u8; 24] = file[28..52].try_into().unwrap();
    let payload = Payload {
        msg: &file[52..],
        aad: &aad,
    };
    let content = cipher.decrypt(&XNonce::from(nonce), payload).unwrap();
    assert_eq!(content, CONTENT);

    // A file with more content than any may have does not open, though its
    // tag is right.
    let long = vec![b'x'; CONTENT_MAX + 1];
    let payload = Payload {
        msg: &long,
        aad: &aad,
    };
    let sealed = cipher.encrypt(&XNonce::from(nonce), payload).unwrap();
    unusable(keys.open(&BOUND, &[&file[..52], &sealed].concat()));
}

#[test]
fn each_file_has_a_nonce_of_its_own() {
    let scratch = Scratch::new();
    let (keys, _) = scratch.keys();
    let key = keys.current().unwrap();
    let one = key.seal(&BOUND, CONTENT).unwrap();
    let two = key.seal(&BOUND, CONTENT).unwrap();
    assert_ne!(one[28..52], two[28..52]);
    assert_ne!(one[52..], two[52..]);
    assert_eq!(one.len(), 52 + CONTENT.len() + 16);
}

#[test]
fn a_new_key_is_used_at_once_and_old_evidence_still_opens() {
    let scratch = Scratch::new();
    let (keys, folder) = scratch.keys();
    let first = keys.current().unwrap().seal(&BOUND, CONTENT).unwrap();
    let old = current(&folder);
    let id = keys.new_key().unwrap();
    assert_eq!(keys.current().unwrap().id(), id);
    let second = keys.current().unwrap().seal(&BOUND, CONTENT).unwrap();
    assert_eq!(keys.open(&BOUND, &first).unwrap(), CONTENT);
    assert_eq!(keys.open(&BOUND, &second).unwrap(), CONTENT);

    // A damaged old key stops nothing new.
    overwrite(&old, b"damaged");
    unusable(keys.open(&BOUND, &first));
    assert_eq!(keys.open(&BOUND, &second).unwrap(), CONTENT);
    keys.current().unwrap();
    fs::remove_file(&old).unwrap();
    assert!(matches!(keys.open(&BOUND, &first), Err(Error::Missing)));
}

/// As two `new-key` at the same moment, after a crash in an earlier one.
#[test]
fn new_keys_made_at_once_don_t_spoil_each_other() {
    let scratch = Scratch::new();
    let (keys, folder) = scratch.keys();
    fs::write(folder.join("current.new"), "half").unwrap();
    let made: Vec<u128> = std::thread::scope(|scope| {
        let many = || (0..50).map(|_| keys.new_key().unwrap()).collect::<Vec<_>>();
        let both: Vec<_> = (0..4).map(|_| scope.spawn(many)).collect();
        both.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    assert!(made.contains(&keys.current().unwrap().id()));
    for id in made {
        keys.get(id).unwrap();
    }
    // The first key, those made here and the name of the current one.
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 202);
}

#[test]
fn only_the_key_s_owner_can_reach_it() {
    let scratch = Scratch::new();
    let (_, folder) = scratch.keys();
    assert_eq!(mode_of(&folder), 0o700);
    assert_eq!(mode_of(&current(&folder)), 0o400);
    assert_eq!(mode_of(&folder.join("current")), 0o400);
}

#[test]
fn a_key_that_others_can_reach_or_that_is_damaged_is_not_used() {
    let scratch = Scratch::new();
    let (keys, folder) = scratch.keys();
    let key = current(&folder);

    for open in [0o740, 0o704] {
        mode(&folder, open);
        unusable(keys.current());
        unusable(keys.new_key());
        mode(&folder, 0o700);
    }
    for path in [&key, &folder.join("current")] {
        for open in [0o440, 0o404] {
            mode(path, open);
            unusable(keys.current());
            mode(path, 0o400);
        }
    }
    keys.current().unwrap();

    // Damage at each end and in the middle, and another length.
    let whole = fs::read(&key).unwrap();
    for at in [0, 11, 12, 30, whole.len() - 1] {
        let mut changed = whole.clone();
        changed[at] ^= 1;
        overwrite(&key, &changed);
        unusable(keys.current());
    }
    for changed in [
        whole[..whole.len() - 1].to_vec(),
        [&whole[..], &[0]].concat(),
    ] {
        overwrite(&key, &changed);
        unusable(keys.current());
    }
    overwrite(&key, &whole);
    keys.current().unwrap();

    // A link is not followed.
    let elsewhere = scratch.0.join("elsewhere");
    fs::rename(&key, &elsewhere).unwrap();
    symlink(&elsewhere, &key).unwrap();
    assert!(keys.current().is_err());
    fs::remove_file(&key).unwrap();
    assert!(matches!(keys.current(), Err(Error::Missing)));
}

#[test]
fn a_current_file_that_names_no_key_is_not_used() {
    let scratch = Scratch::new();
    let (keys, folder) = scratch.keys();
    let path = folder.join("current");
    for content in [
        "",
        "nonsense\n",
        "../../etc/passwd\n",
        "1\n",
        &"0".repeat(32),
    ] {
        overwrite(&path, content.as_bytes());
        unusable(keys.current());
    }
    overwrite(&path, format!("{}\n", "0".repeat(32)).as_bytes());
    assert!(matches!(keys.current(), Err(Error::Missing)));
    fs::remove_file(&path).unwrap();
    assert!(matches!(keys.current(), Err(Error::Missing)));
    // A new key puts it right.
    keys.new_key().unwrap();
    keys.current().unwrap();
}

#[test]
fn keys_are_made_only_in_an_empty_folder() {
    let scratch = Scratch::new();
    let (_, folder) = scratch.keys();
    assert!(!unused(&folder).unwrap());
    unusable(Keys::init(&folder));
    let other = scratch.0.join("other");
    assert!(unused(&other).unwrap());
    fs::create_dir(&other).unwrap();
    assert!(unused(&other).unwrap());
    mode(&other, 0o755);
    Keys::init(&other).unwrap();
    assert_eq!(mode_of(&other), 0o700);
}

#[test]
fn a_file_is_written_once_and_whole() {
    let scratch = Scratch::new();
    let folder = scratch.0.join("evidence");
    let files = Files::init(&folder).unwrap();
    files.write(7, b"first").unwrap();
    unusable(files.write(7, b"second"));
    assert_eq!(files.read(7).unwrap(), b"first");
    assert!(matches!(files.read(8), Err(Error::Missing)));
    let names: Vec<_> = fs::read_dir(&folder)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [format!("{:032x}", 7).as_str()]);
    assert_eq!(mode_of(&folder.join(&names[0])), 0o400);

    // What an interrupted write left is written over.
    let left = folder.join(format!("{:032x}.new", 9));
    fs::write(&left, "half").unwrap();
    files.write(9, b"whole").unwrap();
    assert_eq!(files.read(9).unwrap(), b"whole");
    assert!(!left.exists());

    mode(&folder, 0o750);
    unusable(files.write(10, b"x"));
    unusable(files.read(7));
}

#[test]
fn content_has_a_limit() {
    let scratch = Scratch::new();
    let (keys, _) = scratch.keys();
    let folder = scratch.0.join("evidence");
    let files = Files::init(&folder).unwrap();
    let key = keys.current().unwrap();
    let most = vec![b'x'; CONTENT_MAX];
    let file = key.seal(&BOUND, &most).unwrap();
    files.write(1, &file).unwrap();
    assert_eq!(keys.open(&BOUND, &files.read(1).unwrap()).unwrap(), most);
    unusable(key.seal(&BOUND, &vec![b'x'; CONTENT_MAX + 1]));
    // Nor is a longer file read.
    let longer = folder.join(format!("{:032x}", 2));
    fs::write(&longer, vec![b'x'; file.len() + 1]).unwrap();
    mode(&longer, 0o400);
    assert_eq!(unusable(files.read(2)), "it is too long");
}

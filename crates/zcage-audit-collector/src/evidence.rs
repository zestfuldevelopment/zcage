//! Protected evidence (SEC-AUD-006): a folder of keys, and a folder of files,
//! one for each piece of evidence, each encrypted and bound to its record. The
//! formats and the reasons for them are in
//! [the design](../../../docs/design/zb-m1-evidence.md).

use crate::random;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rustix::fs::OFlags;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use zeroize::Zeroizing;

/// The most bytes of content in one file.
pub const CONTENT_MAX: usize = 1 << 20;

const LABEL: &[u8; 16] = b"zcage.evidence/1";
const KEY_MAGIC: &[u8; 8] = b"zcagekey";
const FILE_MAGIC: &[u8; 8] = b"zcageevd";
const FORMAT: u32 = 1;
/// Magic, format, ID, key and sum.
const KEY_FILE: usize = 8 + 4 + 16 + 32 + 32;
/// Magic, format, key ID and nonce. The encrypted content and its tag follow.
const HEADER: usize = 8 + 4 + 16 + 24;
const TAG: usize = 16;
/// The file that names the key for new evidence.
const CURRENT: &str = "current";

#[derive(Debug)]
pub enum Error {
    /// There is no such folder or file.
    Missing,
    /// It is there and cannot be used.
    Unusable(&'static str),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Missing => f.write_str("it is missing"),
            Error::Unusable(why) => f.write_str(why),
            Error::Io(e) => e.fmt(f),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        match e.kind() {
            io::ErrorKind::NotFound => Error::Missing,
            _ => Error::Io(e),
        }
    }
}

/// What a file is bound to. **All of it comes from the audit record**, so a file
/// that was moved to another record, store or user does not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    pub store: u128,
    pub evidence: u128,
    /// The event ID of the intent.
    pub intent: u128,
    /// The launch's user, as the record names it. It is not the sender of the
    /// record, which is root for every intent.
    pub user: u32,
}

impl Bound {
    /// The authenticated data. Each part has a fixed length.
    fn data(&self, key: u128) -> Vec<u8> {
        [
            &LABEL[..],
            &self.store.to_be_bytes(),
            &self.evidence.to_be_bytes(),
            &self.intent.to_be_bytes(),
            &self.user.to_be_bytes(),
            &key.to_be_bytes(),
        ]
        .concat()
    }
}

/// One key. It is wiped when it is dropped.
pub struct Key {
    id: u128,
    bytes: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for Key {
    /// The ID and never the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({:032x})", self.id)
    }
}

impl Key {
    pub fn id(&self) -> u128 {
        self.id
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, Error> {
        XChaCha20Poly1305::new_from_slice(&self.bytes[..])
            .map_err(|_| Error::Unusable("the key has the wrong length"))
    }

    /// A file that holds `content`, encrypted with a new nonce.
    pub fn seal(&self, bound: &Bound, content: &[u8]) -> Result<Vec<u8>, Error> {
        if content.len() > CONTENT_MAX {
            return Err(Error::Unusable("the content is too long"));
        }
        let mut nonce = [0; 24];
        random::fill(&mut nonce)?;
        let payload = Payload {
            msg: content,
            aad: &bound.data(self.id),
        };
        let sealed = self
            .cipher()?
            .encrypt(&XNonce::from(nonce), payload)
            .map_err(|_| Error::Unusable("the content could not be encrypted"))?;
        Ok([
            &FILE_MAGIC[..],
            &FORMAT.to_be_bytes(),
            &self.id.to_be_bytes(),
            &nonce,
            &sealed,
        ]
        .concat())
    }
}

/// The folder of keys. Nothing is read until it is used, so a change needs no
/// restart, and the loss of one key leaves the others usable.
#[derive(Clone, Debug)]
pub struct Keys {
    folder: PathBuf,
}

impl Keys {
    pub fn at(folder: &Path) -> Keys {
        Keys {
            folder: folder.to_owned(),
        }
    }

    /// Makes the folder, which must be absent or empty, and the first key. Only
    /// an installation does this.
    pub fn init(folder: &Path) -> Result<Keys, Error> {
        make_folder(folder)?;
        let keys = Keys::at(folder);
        keys.new_key()?;
        Ok(keys)
    }

    /// Writes a new key and then names it as the current one. Whoever reads
    /// meanwhile finds the old name or the new one, each with its key. Old keys
    /// stay. A folder that is missing is made.
    pub fn new_key(&self) -> Result<u128, Error> {
        if matches!(private_folder(&self.folder), Err(Error::Missing)) {
            make_folder(&self.folder)?;
        }
        private_folder(&self.folder)?;
        let mut id = [0; 16];
        random::fill(&mut id)?;
        let mut bytes = Zeroizing::new([0; 32]);
        random::fill(&mut bytes[..])?;
        let id = u128::from_be_bytes(id);
        let mut content = Zeroizing::new(Vec::with_capacity(KEY_FILE));
        content.extend_from_slice(KEY_MAGIC);
        content.extend_from_slice(&FORMAT.to_be_bytes());
        content.extend_from_slice(&id.to_be_bytes());
        content.extend_from_slice(&bytes[..]);
        let sum = Sha256::digest(&content[..]);
        content.extend_from_slice(&sum);
        put(&self.folder, &key_name(id), &content, Over::Never)?;
        let current = format!("{id:032x}\n");
        put(&self.folder, CURRENT, current.as_bytes(), Over::Replace)?;
        Ok(id)
    }

    /// The key for new evidence.
    pub fn current(&self) -> Result<Key, Error> {
        private_folder(&self.folder)?;
        let name = private_file(&self.folder.join(CURRENT), 33)?;
        let id = std::str::from_utf8(&name)
            .ok()
            .and_then(|text| text.strip_suffix('\n'))
            .filter(|hex| hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|hex| u128::from_str_radix(hex, 16).ok());
        self.get(id.ok_or(Error::Unusable("`current` names no key"))?)
    }

    pub fn get(&self, id: u128) -> Result<Key, Error> {
        private_folder(&self.folder)?;
        let content = private_file(&self.folder.join(key_name(id)), KEY_FILE)?;
        let damaged = Error::Unusable("the key file is damaged or of another format");
        if content.len() != KEY_FILE {
            return Err(damaged);
        }
        let (held, sum) = content.split_at(KEY_FILE - 32);
        let head = [&KEY_MAGIC[..], &FORMAT.to_be_bytes(), &id.to_be_bytes()].concat();
        if Sha256::digest(held)[..] != *sum || held[..head.len()] != head {
            return Err(damaged);
        }
        let mut bytes = Zeroizing::new([0; 32]);
        bytes.copy_from_slice(&held[head.len()..]);
        Ok(Key { id, bytes })
    }

    /// The content of a file, if it is bound to `bound`. The file says which
    /// key to read, and that is authenticated too.
    pub fn open(&self, bound: &Bound, file: &[u8]) -> Result<Vec<u8>, Error> {
        let damaged = || Error::Unusable("the file is damaged, moved or of another format");
        if file.len() < HEADER + TAG || file.len() > HEADER + CONTENT_MAX + TAG {
            return Err(damaged());
        }
        let (header, sealed) = file.split_at(HEADER);
        let start = [&FILE_MAGIC[..], &FORMAT.to_be_bytes()].concat();
        if header[..start.len()] != start {
            return Err(damaged());
        }
        let (id, nonce) = header[start.len()..].split_at(16);
        let id = u128::from_be_bytes(id.try_into().map_err(|_| damaged())?);
        let nonce: [u8; 24] = nonce.try_into().map_err(|_| damaged())?;
        let payload = Payload {
            msg: sealed,
            aad: &bound.data(id),
        };
        let cipher = self.get(id)?.cipher()?;
        cipher
            .decrypt(&XNonce::from(nonce), payload)
            .map_err(|_| damaged())
    }
}

/// The folder of evidence files, each under its evidence ID.
#[derive(Clone, Debug)]
pub struct Files {
    folder: PathBuf,
}

impl Files {
    pub fn at(folder: &Path) -> Files {
        Files {
            folder: folder.to_owned(),
        }
    }

    /// Makes the folder, which must be absent or empty.
    pub fn init(folder: &Path) -> Result<Files, Error> {
        make_folder(folder)?;
        Ok(Files::at(folder))
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// Writes a file whole and syncs it before it gets its name. An ID that has
    /// a file is refused.
    pub fn write(&self, evidence: u128, content: &[u8]) -> Result<(), Error> {
        private_folder(&self.folder)?;
        put(&self.folder, &name_of(evidence), content, Over::Never)
    }

    pub fn read(&self, evidence: u128) -> Result<Vec<u8>, Error> {
        private_folder(&self.folder)?;
        let path = self.folder.join(name_of(evidence));
        let content = private_file(&path, HEADER + CONTENT_MAX + TAG)?;
        Ok(content.to_vec())
    }

    /// The evidence that has a file here, and what writes that were cut off left.
    /// Anything else in the folder is left out, and so is what is not a file.
    pub(crate) fn there(&self) -> Result<There, Error> {
        private_folder(&self.folder)?;
        let mut there = There::default();
        for entry in fs::read_dir(&self.folder)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|_| {
                // Nobody can say what it is if this fails.
                entry.file_type().is_ok_and(|kind| kind.is_file())
            }) else {
                continue;
            };
            if let Some(piece) = piece_of(name) {
                there.pieces.push(piece);
            } else if name.strip_suffix(HALF).and_then(piece_of).is_some() {
                there.halves.push(name.to_owned());
            }
        }
        Ok(there)
    }

    /// When the file `name` was written. `None` if there is none.
    pub(crate) fn modified(&self, name: &str) -> Option<SystemTime> {
        let found = fs::symlink_metadata(self.folder.join(name)).ok()?;
        found.modified().ok().filter(|_| found.is_file())
    }

    /// Takes the file `name` away. It is gone for good once
    /// [`sync`](Self::sync) has returned. `false` if it was gone already.
    pub(crate) fn remove(&self, name: &str) -> Result<bool, Error> {
        match fs::remove_file(self.folder.join(name)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn sync(&self) -> Result<(), Error> {
        Ok(File::open(&self.folder)?.sync_all()?)
    }
}

/// Where the service keeps evidence, with the keys for it.
#[derive(Clone, Debug)]
pub struct Evidence {
    pub files: Files,
    pub keys: Keys,
    /// The file that says how long evidence is kept.
    pub setting: PathBuf,
    /// Who that file and its folder belong to: root, and in a test the test's
    /// own user.
    pub owner: u32,
}

/// What a record says of a file that was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    pub evidence: u128,
    /// SHA-256 of the file.
    pub digest: [u8; 32],
    pub size: u64,
}

impl Evidence {
    pub fn at(files: &Path, keys: &Path, setting: &Path) -> Evidence {
        Evidence {
            files: Files::at(files),
            keys: Keys::at(keys),
            setting: setting.to_owned(),
            owner: 0,
        }
    }

    /// Writes `content` as a new piece of evidence, under the current key. It is
    /// on disk when this returns `Ok`.
    pub fn keep(
        &self,
        store: u128,
        intent: u128,
        user: u32,
        content: &[u8],
    ) -> Result<Written, Error> {
        let mut evidence = [0; 16];
        random::fill(&mut evidence)?;
        let bound = Bound {
            store,
            evidence: u128::from_be_bytes(evidence),
            intent,
            user,
        };
        let file = self.keys.current()?.seal(&bound, content)?;
        self.files.write(bound.evidence, &file)?;
        Ok(Written {
            evidence: bound.evidence,
            digest: Sha256::digest(&file).into(),
            size: file.len() as u64,
        })
    }

    /// The content that was bound to `bound`.
    pub fn read(&self, bound: &Bound) -> Result<Vec<u8>, Error> {
        self.keys.open(bound, &self.files.read(bound.evidence)?)
    }

    /// As [`read`](Self::read), of the file that has `digest`, written as a
    /// record has it.
    pub fn read_named(&self, bound: &Bound, digest: &str) -> Result<Vec<u8>, Error> {
        let file = self.files.read(bound.evidence)?;
        let held: String = Sha256::digest(&file)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if digest.strip_prefix("sha256:") != Some(&held) {
            return Err(Error::Unusable("the file is not the one that was written"));
        }
        self.keys.open(bound, &file)
    }
}

/// What a folder of evidence holds.
#[derive(Debug, Default)]
pub(crate) struct There {
    pub pieces: Vec<u128>,
    /// By their names.
    pub halves: Vec<String>,
}

/// What a file is called while it is written.
const HALF: &str = ".new";

/// The name of the file of `evidence`.
pub(crate) fn name_of(evidence: u128) -> String {
    format!("{evidence:032x}")
}

/// The evidence whose file has this name, if it is one.
fn piece_of(name: &str) -> Option<u128> {
    let piece = u128::from_str_radix(name, 16).ok()?;
    // Neither a sign, nor an upper case letter, nor another length.
    (name_of(piece) == name).then_some(piece)
}

fn key_name(id: u128) -> String {
    format!("key-{id:032x}")
}

/// Whether `folder` holds nothing, or is not there. An installation asks this
/// of all its folders before it makes any.
pub fn unused(folder: &Path) -> Result<bool, Error> {
    match fs::read_dir(folder) {
        Ok(mut held) => Ok(held.next().is_none()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
    }
}

fn make_folder(folder: &Path) -> Result<(), Error> {
    if !unused(folder)? {
        return Err(Error::Unusable("the folder is not empty"));
    }
    match DirBuilder::new().mode(0o700).create(folder) {
        Ok(()) => {
            let parent = folder.parent().filter(|p| !p.as_os_str().is_empty());
            File::open(parent.unwrap_or(Path::new(".")))?.sync_all()?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            fs::set_permissions(folder, Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// Whether only this user can reach what is in `folder`.
fn private_folder(folder: &Path) -> Result<(), Error> {
    let found = fs::symlink_metadata(folder)?;
    if !found.is_dir() {
        return Err(Error::Unusable("it is not a folder"));
    }
    only_ours(&found)
}

fn only_ours(found: &fs::Metadata) -> Result<(), Error> {
    if found.uid() != rustix::process::geteuid().as_raw() {
        return Err(Error::Unusable("it belongs to another user"));
    }
    if found.mode() & 0o077 != 0 {
        return Err(Error::Unusable("it is open to others"));
    }
    Ok(())
}

/// The content of a file that only this user can reach, of at most `most`
/// bytes. A link is not followed.
fn private_file(path: &Path, most: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let follow_no_link = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(follow_no_link.bits().cast_signed())
        .open(path)?;
    let found = file.metadata()?;
    if !found.is_file() {
        return Err(Error::Unusable("it is not a file"));
    }
    only_ours(&found)?;
    // One more than is allowed, to see that there is no more.
    let limit = most as u64 + 1;
    let mut content = Zeroizing::new(Vec::with_capacity(found.len().min(limit) as usize));
    file.take(limit).read_to_end(&mut content)?;
    if content.len() > most {
        return Err(Error::Unusable("it is too long"));
    }
    Ok(content)
}

/// Whether [`put`] may give a name that is taken.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Over {
    Never,
    Replace,
}

/// Writes `content` under a temporary name, syncs it, gives it `name` and syncs
/// the folder. So nobody finds a part of it under `name`.
///
/// One writes to a folder at a time, so that nobody removes or renames what
/// another is still writing. The lock ends with its holder, so what a crash
/// left under the temporary name is written over.
fn put(folder: &Path, name: &str, content: &[u8], over: Over) -> Result<(), Error> {
    let held = File::open(folder)?;
    held.lock()?;
    let path = folder.join(name);
    if over == Over::Never && fs::symlink_metadata(&path).is_ok() {
        return Err(Error::Unusable("the name is taken"));
    }
    let new = folder.join(format!("{name}{HALF}"));
    match fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&new)?;
    let written = file
        .set_permissions(Permissions::from_mode(0o400))
        .and_then(|()| file.write_all(content))
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&new, &path));
    if let Err(e) = written {
        let _ = fs::remove_file(&new);
        return Err(e.into());
    }
    held.sync_all()?;
    Ok(())
}

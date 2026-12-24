//! From a folder with the downloads to the folder of the image.

use crate::tar::{self, Refused, Taken};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use zcage_artifacts::{Archive, Artifact, Cpu, List};
use zcage_helper::release;
use zcage_protocol::message::Reason;

/// The name of the image on the list.
pub const IMAGE: &str = "image";
/// More than any package of the image has.
const DOWNLOAD_MAX: u64 = 64 << 20;

/// Why there is no image.
#[derive(Debug)]
pub enum Wrong {
    /// Root has no reason to build one.
    Root,
    /// The list has no image for this CPU.
    NotListed,
    /// A download is not there, or no plain file.
    Missing(String),
    /// A download has another digest. It was not opened.
    Changed(String),
    /// `dpkg-deb` could not be run, or refused the package.
    Unpack(String, String),
    /// The package holds something that it must not.
    Archive(String, Refused),
    /// A file of the package is not the listed one.
    File(String),
    /// The folder is there already, or could not be written.
    Write(PathBuf, io::Error),
    /// The finished image is not what a launch accepts.
    Refused(Reason),
}

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Wrong::Root => write!(f, "not as root"),
            Wrong::NotListed => write!(f, "the list has no image for this CPU"),
            Wrong::Missing(name) => write!(f, "the download {name:?} is missing"),
            Wrong::Changed(name) => write!(f, "the download {name:?} is not the listed one"),
            Wrong::Unpack(name, why) => write!(f, "{name:?} could not be unpacked: {why}"),
            Wrong::Archive(name, why) => write!(f, "in {name:?}: {why}"),
            Wrong::File(path) => write!(f, "the file {path:?} is not the listed one"),
            Wrong::Write(path, why) => write!(f, "{path:?}: {why}"),
            Wrong::Refused(why) => write!(f, "a launch would refuse it: {}", why.name()),
        }
    }
}

/// Whether the user with this number may use the program: everybody but root.
pub fn may_use(user: u32) -> Result<(), Wrong> {
    (user != 0).then_some(()).ok_or(Wrong::Root)
}

/// The addresses of the downloads and the name of each, in the form that `curl --config`
/// reads. The digests are in it as comments.
pub fn downloads(list: &List, cpu: Cpu) -> Result<String, Wrong> {
    let image = list.accepted(IMAGE, cpu).ok_or(Wrong::NotListed)?;
    let each = image.archives.iter().map(|a| {
        format!(
            "# {} {}, SHA-256 {}\nurl = \"{}\"\noutput = \"{}\"\n",
            a.name, a.version, a.sha256, a.from, a.name
        )
    });
    Ok(each.collect())
}

/// Makes the image for `cpu` in the new folder `to`. If anything is wrong, that folder
/// is gone again.
pub fn build(list: &List, cpu: Cpu, downloads: &Path, to: &Path) -> Result<(), Wrong> {
    let image = list.accepted(IMAGE, cpu).ok_or(Wrong::NotListed)?;
    // Everything is taken out and checked before anything is written.
    let mut files = BTreeMap::new();
    for archive in image.archives {
        let content = download(downloads, archive)?;
        let taken = unpack(archive, content)?;
        for &(path, digest, inside) in archive.files {
            // Each of these was asked for, so it is there.
            let file = taken.get(inside).filter(|t| sha256(&t.content) == digest);
            files.insert(path, file.ok_or(Wrong::File(path.to_owned()))?.clone());
        }
    }
    let mut new = DirBuilder::new();
    new.mode(0o755)
        .create(to)
        .map_err(|e| Wrong::Write(to.to_owned(), e))?;
    // The check is a second net: what `write` made should always pass it.
    let made = write(image, &files, to).and_then(|()| check(list, cpu, to));
    if made.is_err() {
        // This function made it.
        let _ = fs::remove_dir_all(to);
    }
    made
}

/// Whether `folder` is exactly the listed image, with the check of a launch. Its files
/// have to be the caller's own.
pub fn check(list: &List, cpu: Cpu, folder: &Path) -> Result<(), Wrong> {
    let facts = fs::symlink_metadata(folder);
    let facts = facts.map_err(|e| Wrong::Write(folder.to_owned(), e))?;
    let checked = release::check_artifact_for(cpu, folder, facts.uid(), list, IMAGE);
    checked.map_err(Wrong::Refused)
}

/// The bytes of a download, after their digest was found right. **What is checked here
/// is what is unpacked:** the file is not read again.
fn download(folder: &Path, archive: &Archive) -> Result<Vec<u8>, Wrong> {
    let missing = |_| Wrong::Missing(archive.name.to_owned());
    let path = folder.join(archive.name);
    if !fs::symlink_metadata(&path).map_err(missing)?.is_file() {
        return Err(Wrong::Missing(archive.name.to_owned()));
    }
    let mut content = Vec::new();
    let file = File::open(&path).map_err(missing)?;
    file.take(DOWNLOAD_MAX)
        .read_to_end(&mut content)
        .map_err(missing)?;
    // One that is longer has another digest too.
    match sha256(&content) == archive.sha256 {
        true => Ok(content),
        false => Err(Wrong::Changed(archive.name.to_owned())),
    }
}

/// `dpkg-deb` only turns the package into a `tar` stream here. It writes no file and
/// runs no script of the package.
fn unpack(archive: &Archive, content: Vec<u8>) -> Result<BTreeMap<String, Taken>, Wrong> {
    let failed = |why: String| Wrong::Unpack(archive.name.to_owned(), why);
    let mut child = Command::new("dpkg-deb")
        .args(["--fsys-tarfile", "-"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| failed(format!("dpkg-deb: {e}")))?;
    let (to, from) = (child.stdin.take(), child.stdout.take());
    let (Some(mut to), Some(mut from)) = (to, from) else {
        return Err(failed("no pipe".to_owned()));
    };
    // If it stops early, its exit status says so.
    let writer = thread::spawn(move || {
        let _ = to.write_all(&content);
    });
    let mut wanted: Vec<&str> = archive.files.iter().map(|f| f.2).collect();
    wanted.dedup();
    let taken = tar::take(&mut from, &wanted);
    drop(from);
    let _ = writer.join();
    let status = child.wait().map_err(|e| failed(e.to_string()))?;
    let taken = taken.map_err(|why| Wrong::Archive(archive.name.to_owned(), why))?;
    match status.success() {
        true => Ok(taken),
        false => Err(failed(status.to_string())),
    }
}

/// Every mode is set as it has to be, whatever the caller's `umask` is.
fn write(image: &Artifact, files: &BTreeMap<&str, Taken>, to: &Path) -> Result<(), Wrong> {
    let put = |path: &str, file: Option<&Taken>| -> io::Result<()> {
        let path = to.join(path);
        let mode = match file {
            None => {
                fs::create_dir(&path)?;
                0o755
            }
            Some(file) => {
                let mut new = OpenOptions::new();
                let new = new.write(true).create_new(true).mode(0o600);
                new.open(&path)?.write_all(&file.content)?;
                if file.program { 0o755 } else { 0o644 }
            }
        };
        fs::set_permissions(&path, Permissions::from_mode(mode))
    };
    // A folder comes before what is in it.
    let folders = image.all_folders().into_iter().map(|path| (path, None));
    let files = files.iter().map(|(&path, file)| (path, Some(file)));
    let top = fs::set_permissions(to, Permissions::from_mode(0o755));
    top.map_err(|e| Wrong::Write(to.to_owned(), e))?;
    for (path, file) in folders.chain(files) {
        put(path, file).map_err(|e| Wrong::Write(to.join(path), e))?;
    }
    Ok(())
}

fn sha256(content: &[u8]) -> String {
    let digest = Sha256::digest(content);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

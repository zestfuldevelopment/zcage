//! From the files that an administrator fetched to a finished folder of gVisor or of the
//! image (SEC-GOV-005, SEC-PLAT-003).
//!
//! **The digest comes first.** Each download is copied once into a folder that only root
//! can enter, and nothing reads what is inside before the copy has the listed digest. So
//! whoever can change the downloads can only make an installation fail.
//!
//! Every folder here has to be the caller's own. Nothing that is written is in its place
//! before the whole folder has passed the check of a launch.

use rustix::fs::OFlags;
use ruzstd::decoding::StreamingDecoder;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zcage_artifacts::{Archive, Cpu, List};
use zcage_helper::release;
use zcage_image::tar::{self, Refused};
use zcage_protocol::message::Reason;

/// More than any download has. gVisor's is the largest, with 63 MiB.
pub const DOWNLOAD_MOST: u64 = 128 << 20;

/// What an archive of one kind may need. **Both are our own numbers,** because the reader
/// for Zstandard has none for the output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Most {
    /// How far back the compressed text may refer. The reader keeps so much in memory.
    pub window: u64,
    /// What may come out. The reader can be up to 1 MiB further.
    pub output: u64,
}

/// One of Ubuntu's packages: an `ar` archive with a compressed `tar` archive in it.
pub const PACKAGE: Most = Most {
    window: 8 << 20,
    output: 64 << 20,
};
/// gVisor's archive, a compressed `tar` archive.
pub const BUNDLE: Most = Most {
    window: 128 << 20,
    output: 256 << 20,
};

/// Why an artifact is not there. Each names the download or the file.
#[derive(Debug)]
pub enum Wrong {
    /// The list has no such artifact for this CPU.
    NotListed(String),
    /// A download is not there, no plain file or can't be read.
    Missing(String, io::Error),
    /// A download has another digest. Nothing read what is in it.
    Changed(String),
    /// The archive holds something that it must not.
    Archive(String, Refused),
    /// A file has another digest than the list says.
    File(String),
    /// Something of ours could not be written, or is there already.
    Write(PathBuf, io::Error),
    /// The finished folder is not what a launch accepts.
    Refused(Reason),
}

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Wrong::NotListed(name) => write!(f, "the list has no {name} for this CPU"),
            Wrong::Missing(name, why) => write!(f, "the download {name:?}: {why}"),
            Wrong::Changed(name) => write!(f, "the download {name:?} is not the listed one"),
            Wrong::Archive(name, why) => write!(f, "in {name:?}: {why}"),
            Wrong::File(path) => write!(f, "the file {path:?} is not the listed one"),
            Wrong::Write(path, why) => write!(f, "{path:?}: {why}"),
            Wrong::Refused(why) => write!(f, "a launch would refuse it: {}", why.name()),
        }
    }
}

/// Makes the listed `name` for `cpu` in the new folder `to`, out of the folder
/// `downloads`. The copies are in `work` for that time. **If anything is wrong, `to` and
/// the copy are gone again.**
pub fn artifact(
    list: &List,
    name: &str,
    cpu: Cpu,
    downloads: &Path,
    work: &Path,
    to: &Path,
) -> Result<(), Wrong> {
    let artifact = list.accepted(name, cpu);
    let artifact = artifact.ok_or(Wrong::NotListed(name.to_owned()))?;
    let failed = |e| Wrong::Write(to.to_owned(), e);
    let mut new = DirBuilder::new();
    new.mode(0o700).create(to).map_err(failed)?;
    let made = (|| {
        // A folder comes before what is in it.
        for folder in artifact.all_folders() {
            let path = to.join(folder);
            let made = fs::create_dir(&path).and_then(|()| mode(&path, 0o755));
            made.map_err(|e| Wrong::Write(path, e))?;
        }
        for archive in artifact.archives {
            files(archive, downloads, work, to)?;
        }
        mode(to, 0o755).map_err(failed)?;
        // A second net: what was made should always pass it.
        let owner = fs::symlink_metadata(to).map_err(failed)?.uid();
        release::check_artifact_for(cpu, to, owner, list, name).map_err(Wrong::Refused)
    })();
    if made.is_err() {
        // This function made it.
        let _ = fs::remove_dir_all(to);
    }
    made
}

/// Copies the file `source` to the new file `to`, which stays only if it has the listed
/// digest. Its mode is 0600.
pub fn listed(source: &Path, to: &Path, digest: &str) -> Result<(), Wrong> {
    let mut copy = Copy::of(source, to, digest)?;
    // Otherwise it would go away here.
    copy.stays = true;
    Ok(())
}

/// Opens a file in a folder that isn't root's. A pipe in its place would otherwise wait
/// for somebody who writes to it.
pub fn plain(source: &Path) -> io::Result<File> {
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let mut old = OpenOptions::new();
    let old = old.read(true).custom_flags(flags.bits().cast_signed());
    let file = old.open(source)?;
    match file.metadata()?.is_file() {
        true => Ok(file),
        false => Err(io::Error::other("it is no plain file")),
    }
}

/// Every mode is set as it has to be, whatever the caller's `umask` is.
fn mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, Permissions::from_mode(mode))
}

/// Writes the listed files of one download below `to`.
fn files(archive: &Archive, downloads: &Path, work: &Path, to: &Path) -> Result<(), Wrong> {
    let name = crate::file_name(archive);
    let copy = Copy::of(&downloads.join(name), &work.join(name), archive.sha256)?;
    let refused = |why| Wrong::Archive(name.to_owned(), why);
    let bad = |e: io::Error| refused(Refused::Unread(e.kind()));
    let wanted: Vec<&str> = archive.files.iter().map(|f| f.2).collect();
    let give = |inside: &str, program: bool, from: &mut dyn Read| {
        // One file of a package can be in several places.
        let places = archive.files.iter().filter(|f| f.2 == inside);
        write(places, program, from, to)
    };
    let from = &copy.file;
    let done = if name.ends_with(".deb") {
        let inside = data(from).map_err(bad)?;
        let mut from = decoded(inside, PACKAGE).map_err(bad)?;
        tar::each(&mut from, &wanted, give)
    } else {
        let mut from = decoded(from, BUNDLE).map_err(bad)?;
        tar::each(&mut from, &wanted, give)
    };
    done.map_err(|why| match why {
        Stopped::Refused(why) => refused(why),
        Stopped::Wrong(why) => why,
    })
}

enum Stopped {
    Refused(Refused),
    Wrong(Wrong),
}

impl From<Refused> for Stopped {
    fn from(why: Refused) -> Stopped {
        Stopped::Refused(why)
    }
}

/// Writes one file to each of its places, and compares its digest with the listed one.
fn write<'a>(
    places: impl Iterator<Item = &'a (&'static str, &'static str, &'static str)>,
    program: bool,
    from: &mut dyn Read,
    to: &Path,
) -> Result<(), Stopped> {
    let mut open = Vec::new();
    for &(place, digest, _) in places {
        let path = to.join(place);
        let mut new = OpenOptions::new();
        let new = new.write(true).create_new(true).mode(0o600);
        match new.open(&path) {
            Ok(file) => open.push((path, file, place, digest)),
            Err(e) => return Err(Stopped::Wrong(Wrong::Write(path, e))),
        }
    }
    let mut sum = Sha256::new();
    let mut part = vec![0; 1 << 16];
    loop {
        let read = from.read(&mut part);
        let read = read.map_err(|e| Refused::Unread(e.kind()))?;
        if read == 0 {
            break;
        }
        sum.update(&part[..read]);
        for (path, file, ..) in &mut open {
            let written = file.write_all(&part[..read]);
            written.map_err(|e| Stopped::Wrong(Wrong::Write(path.clone(), e)))?;
        }
    }
    let found = hex(sum);
    for (path, file, place, digest) in open {
        if found != digest {
            return Err(Stopped::Wrong(Wrong::File(place.to_owned())));
        }
        let mode = Permissions::from_mode(if program { 0o755 } else { 0o644 });
        let done = file.set_permissions(mode).and_then(|()| file.sync_all());
        done.map_err(|e| Stopped::Wrong(Wrong::Write(path, e)))?;
    }
    Ok(())
}

/// A copy of a download with the listed digest, at its first byte. The file is gone when
/// this is.
struct Copy {
    file: File,
    path: PathBuf,
    stays: bool,
}

impl Copy {
    /// **The source is read once, and only the copy is used afterwards.**
    fn of(source: &Path, path: &Path, digest: &str) -> Result<Copy, Wrong> {
        let name = source.file_name().unwrap_or_default().to_string_lossy();
        let missing = |e| Wrong::Missing(name.clone().into_owned(), e);
        let failed = |e| Wrong::Write(path.to_owned(), e);
        let from = plain(source).map_err(missing)?;
        let mut new = OpenOptions::new();
        let new = new.read(true).write(true).create_new(true).mode(0o600);
        let file = new.open(path).map_err(failed)?;
        // From here on the file goes away again.
        let mut copy = Copy {
            file,
            path: path.to_owned(),
            stays: false,
        };
        let mut sum = Sha256::new();
        let mut part = vec![0; 1 << 16];
        // One that is longer has another digest too.
        let mut from = from.take(DOWNLOAD_MOST);
        loop {
            let read = from.read(&mut part).map_err(missing)?;
            if read == 0 {
                break;
            }
            sum.update(&part[..read]);
            copy.file.write_all(&part[..read]).map_err(failed)?;
        }
        if hex(sum) != digest {
            return Err(Wrong::Changed(name.into_owned()));
        }
        copy.file.rewind().map_err(failed)?;
        Ok(copy)
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        if !self.stays {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The files of a package, still compressed. A package has exactly three parts, and this
/// is the last. **If it is cut short or something follows it, its end is an error.**
pub fn data(mut from: impl Read) -> io::Result<impl Read> {
    let odd = || io::Error::new(ErrorKind::InvalidData, "no package of a known form");
    let mut start = [0; 8];
    from.read_exact(&mut start)?;
    if start != *b"!<arch>\n" {
        return Err(odd());
    }
    for name in ["debian-binary", "control.tar.zst", "data.tar.zst"] {
        let mut header = [0; 60];
        from.read_exact(&mut header)?;
        let size = std::str::from_utf8(&header[48..58]).map_err(|_| odd())?;
        let size: u64 = size.trim_end().parse().map_err(|_| odd())?;
        if header[..16] != *format!("{name:<16}").as_bytes()
            || header[58..] != *b"`\n"
            || size > DOWNLOAD_MOST
        {
            return Err(odd());
        }
        if name == "data.tar.zst" {
            return Ok(Last {
                from,
                left: size,
                padded: size % 2 == 1,
            });
        }
        // Each part begins at an even place.
        let mut part = Vec::new();
        let whole = size.next_multiple_of(2);
        from.by_ref().take(whole).read_to_end(&mut part)?;
        if name == "debian-binary" && part != *b"2.0\n" {
            return Err(odd());
        }
    }
    Err(odd())
}

/// The last part of a package.
struct Last<R> {
    from: R,
    left: u64,
    /// An odd part has one more byte behind it, which is not looked at yet.
    padded: bool,
}

impl<R: Read> Read for Last<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        if to.is_empty() {
            return Ok(0);
        }
        if self.left > 0 {
            let read = self.from.by_ref().take(self.left).read(to)?;
            self.left -= read as u64;
            return match read {
                0 => Err(ErrorKind::UnexpectedEof.into()),
                read => Ok(read),
            };
        }
        let mut behind = Vec::new();
        self.from.by_ref().take(2).read_to_end(&mut behind)?;
        let right: &[u8] = if self.padded { b"\n" } else { b"" };
        if behind != right {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "not the end of the package",
            ));
        }
        self.padded = false;
        Ok(0)
    }
}

/// What is in one Zstandard frame. **More than `most` is an error, and not an end,** and so
/// is a second frame or anything else behind the first.
pub fn decoded<R: Read>(from: R, most: Most) -> io::Result<impl Read> {
    let inner = StreamingDecoder::new_with_max_window_size(from, most.window);
    let inner = inner.map_err(|_| io::Error::new(ErrorKind::InvalidData, "no usable frame"))?;
    Ok(Decoded {
        inner,
        left: most.output,
    })
}

struct Decoded<R: Read> {
    inner: StreamingDecoder<R, ruzstd::decoding::FrameDecoder>,
    left: u64,
}

impl<R: Read> Read for Decoded<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        if to.is_empty() {
            return Ok(0);
        }
        let read = self.inner.read(to)?;
        self.left = match self.left.checked_sub(read as u64) {
            Some(left) => left,
            None => return Err(ErrorKind::FileTooLarge.into()),
        };
        // At the end of the frame there is nothing left to read.
        if read == 0 && self.inner.get_mut().read(&mut [0])? != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "more behind the end",
            ));
        }
        Ok(read)
    }
}

/// The SHA-256 of everything in `from`.
pub(crate) fn digest(mut from: impl Read) -> io::Result<String> {
    let mut sum = Sha256::new();
    let mut part = vec![0; 1 << 16];
    loop {
        match from.read(&mut part)? {
            0 => return Ok(hex(sum)),
            read => sum.update(&part[..read]),
        }
    }
}

fn hex(sum: Sha256) -> String {
    sum.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

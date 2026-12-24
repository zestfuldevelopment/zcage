//! The reviewed list of what zcage runs and did not build itself (SEC-GOV-005).
//!
//! [`list`] and `image.rs` hold the data and nothing else. **A list that contradicts itself does
//! not compile.** It is compiled into every program that uses it, so nobody can
//! change it on a machine.
#![forbid(unsafe_code)]

mod contradictions;
#[doc(hidden)]
pub mod example;
mod image;
pub mod list;

pub use list::LIST;
use std::collections::BTreeSet;

const _: () = LIST.check();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cpu {
    Arm64,
    X86_64,
}

impl Cpu {
    /// The one that this program was built for.
    #[cfg(target_arch = "aarch64")]
    pub const HERE: Cpu = Cpu::Arm64;
    #[cfg(target_arch = "x86_64")]
    pub const HERE: Cpu = Cpu::X86_64;
}

#[derive(Clone, Copy, Debug)]
pub struct Publisher {
    pub name: &'static str,
    /// Where the reviewer got the files. Each archive's address begins with it.
    pub from: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Listed,
    /// It never runs again. The entry keeps its digests, so that a refusal can
    /// name it.
    Withdrawn {
        why: &'static str,
    },
}

/// One file: its path below the artifact's folder, its SHA-256, and its path in the
/// archive. The archive has a plain file there, never a link.
pub type File = (&'static str, &'static str, &'static str);

/// One download, and what is taken out of it. Everything else in it is left there.
#[derive(Clone, Copy, Debug)]
pub struct Archive {
    pub name: &'static str,
    /// For people. **Versions of packages are never compared:** they have parts that
    /// [`List::minimum`] would read wrongly.
    pub version: &'static str,
    pub from: &'static str,
    pub sha256: &'static str,
    pub files: &'static [File],
}

/// One version of something, for one CPU.
#[derive(Clone, Copy, Debug)]
pub struct Artifact {
    pub name: &'static str,
    pub version: &'static str,
    pub cpu: Cpu,
    pub publisher: &'static str,
    pub state: State,
    pub archives: &'static [Archive],
    /// Folders that are there and empty.
    pub folders: &'static [&'static str],
}

impl Artifact {
    /// The path of each file below the artifact's folder, and its SHA-256.
    pub fn files(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        let all = self.archives.iter().flat_map(|a| a.files);
        all.map(|&(path, digest, _)| (path, digest))
    }

    /// Each folder below the artifact's own, by its path.
    pub fn all_folders(&self) -> BTreeSet<&'static str> {
        let above = |path: &'static str| path.match_indices('/').map(move |(at, _)| &path[..at]);
        let of_files = self.files().flat_map(|(path, _)| above(path));
        let empty = self.folders.iter();
        let empty = empty.flat_map(|&path| above(path).chain([path]));
        of_files.chain(empty).collect()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct List {
    pub publishers: &'static [Publisher],
    /// For each name, the oldest version that may run. An older entry is too old,
    /// whatever its state says.
    pub minimum: &'static [(&'static str, &'static str)],
    pub artifacts: &'static [Artifact],
}

/// What a file is that is not the accepted one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Other {
    Withdrawn,
    TooOld,
    WrongCpu,
    /// The list has no such file, or has it in another place.
    Unlisted,
}

impl List {
    /// The one version of `name` that may run on `cpu`.
    pub fn accepted(&self, name: &str, cpu: Cpu) -> Option<&'static Artifact> {
        let mut all = self.artifacts.iter();
        all.find(|a| a.name == name && a.cpu == cpu && self.accepts(a))
    }

    /// Says what a file of `name` is, by its digest. Use it only for a file that is
    /// not the accepted one: this gives the refusal its name and allows nothing.
    pub fn other(&self, name: &str, cpu: Cpu, digest: &str) -> Other {
        let mut worst = Other::Unlisted;
        // A script is the same file for both CPUs. In a wrong place it is no other CPU's.
        let accepted = self.accepted(name, cpu);
        let ours = accepted.is_some_and(|a| a.files().any(|f| f.1 == digest));
        for a in self.artifacts {
            if !a.files().any(|f| f.1 == digest) {
                continue;
            }
            // What was withdrawn anywhere is withdrawn, also under another name.
            if a.state != State::Listed {
                return Other::Withdrawn;
            }
            if a.name != name {
                continue;
            }
            if self.too_old(a) {
                worst = Other::TooOld;
            } else if a.cpu != cpu && !ours && worst == Other::Unlisted {
                worst = Other::WrongCpu;
            }
        }
        worst
    }

    const fn accepts(&self, a: &Artifact) -> bool {
        matches!(a.state, State::Listed) && !self.too_old(a)
    }

    /// Without a minimum everything is too old.
    const fn too_old(&self, a: &Artifact) -> bool {
        match self.minimum_of(a.name) {
            Some(minimum) => older(a.version, minimum),
            None => true,
        }
    }

    const fn minimum_of(&self, name: &str) -> Option<&'static str> {
        let mut i = 0;
        while i < self.minimum.len() {
            if same(self.minimum[i].0, name) {
                return Some(self.minimum[i].1);
            }
            i += 1;
        }
        None
    }

    /// Stops the build if this list contradicts itself.
    pub const fn check(&self) {
        if let Some(wrong) = self.contradiction() {
            panic!("{}", wrong);
        }
    }

    /// The first rule that this list breaks.
    pub const fn contradiction(&self) -> Option<&'static str> {
        let mut i = 0;
        while i < self.publishers.len() {
            if !begins(self.publishers[i].from, "https://") {
                return Some("a publisher without an https address");
            }
            let mut j = i + 1;
            while j < self.publishers.len() {
                if same(self.publishers[i].name, self.publishers[j].name) {
                    return Some("a publisher is there twice");
                }
                j += 1;
            }
            i += 1;
        }
        i = 0;
        while i < self.minimum.len() {
            let (name, _) = self.minimum[i];
            let mut j = i + 1;
            while j < self.minimum.len() {
                if same(name, self.minimum[j].0) {
                    return Some("a name has two minimums");
                }
                j += 1;
            }
            // SEC-PLAT-003: a version is for both CPUs or for none.
            let arm64 = match self.only(name, Cpu::Arm64) {
                Ok(version) => version,
                Err(wrong) => return Some(wrong),
            };
            match self.only(name, Cpu::X86_64) {
                Ok(version) if same(version, arm64) => {}
                Ok(_) => return Some("the two CPUs accept different versions"),
                Err(wrong) => return Some(wrong),
            }
            i += 1;
        }
        i = 0;
        while i < self.artifacts.len() {
            if let Some(wrong) = self.wrong_entry(i) {
                return Some(wrong);
            }
            i += 1;
        }
        None
    }

    /// The version that is accepted, if it is exactly one.
    const fn only(&self, name: &str, cpu: Cpu) -> Result<&'static str, &'static str> {
        let mut found = Err("a name without an accepted version");
        let mut i = 0;
        while i < self.artifacts.len() {
            let a = &self.artifacts[i];
            if same(a.name, name) && a.cpu as u8 == cpu as u8 && self.accepts(a) {
                if found.is_ok() {
                    return Err("two accepted versions of one name for one CPU");
                }
                found = Ok(a.version);
            }
            i += 1;
        }
        found
    }

    const fn wrong_entry(&self, at: usize) -> Option<&'static str> {
        let a = &self.artifacts[at];
        let Some(minimum) = self.minimum_of(a.name) else {
            return Some("an artifact without a minimum");
        };
        if !alike(a.version, minimum) {
            return Some("a version that can't be compared with its minimum");
        }
        let mut i = 0;
        while i < self.publishers.len() && !same(self.publishers[i].name, a.publisher) {
            i += 1;
        }
        if i == self.publishers.len() {
            return Some("a publisher that is not on the list");
        }
        if a.archives.is_empty() {
            return Some("an artifact without files");
        }
        let from = self.publishers[i].from;
        i = 0;
        while i < a.archives.len() {
            if let Some(wrong) = wrong_archive(a, i, from) {
                return Some(wrong);
            }
            i += 1;
        }
        i = 0;
        while i < a.folders.len() {
            if !stays_below(a.folders[i]) {
                return Some("a path that leaves the artifact's folder");
            }
            if is_taken(a, a.folders[i], (a.archives.len(), 0)) {
                return Some("a path is there twice");
            }
            let mut j = 0;
            while j < i {
                if lies_at_or_below(a.folders[i], a.folders[j])
                    || lies_at_or_below(a.folders[j], a.folders[i])
                {
                    return Some("a path is there twice");
                }
                j += 1;
            }
            i += 1;
        }
        i = at + 1;
        while i < self.artifacts.len() {
            let b = &self.artifacts[i];
            if same(a.name, b.name) && same(a.version, b.version) && a.cpu as u8 == b.cpu as u8 {
                return Some("a version is there twice for one CPU");
            }
            i += 1;
        }
        if self.accepts(a) && self.has_withdrawn(a) {
            return Some("an accepted file that was withdrawn");
        }
        None
    }

    const fn has_withdrawn(&self, a: &Artifact) -> bool {
        let mut i = 0;
        while i < self.artifacts.len() {
            let gone = &self.artifacts[i];
            let mut j = 0;
            while matches!(gone.state, State::Withdrawn { .. }) && j < gone.archives.len() {
                let mut k = 0;
                while k < gone.archives[j].files.len() {
                    if has_digest(a, gone.archives[j].files[k].1) {
                        return true;
                    }
                    k += 1;
                }
                j += 1;
            }
            i += 1;
        }
        false
    }
}

const fn has_digest(a: &Artifact, digest: &str) -> bool {
    let mut i = 0;
    while i < a.archives.len() {
        let files = a.archives[i].files;
        let mut j = 0;
        while j < files.len() {
            if same(files[j].1, digest) {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

const fn wrong_archive(a: &Artifact, at: usize, publisher: &str) -> Option<&'static str> {
    let archive = &a.archives[at];
    if !begins(archive.from, publisher) {
        return Some("an archive from another place than its publisher's");
    }
    if !is_digest(archive.sha256) {
        return Some("an archive without a SHA-256");
    }
    // The download gets this name.
    if !stays_below(archive.name) || has_slash(archive.name) {
        return Some("an archive whose name is no file name");
    }
    let mut i = 0;
    while i < at {
        if same(a.archives[i].name, archive.name) {
            return Some("an archive is there twice");
        }
        i += 1;
    }
    if archive.files.is_empty() {
        return Some("an artifact without files");
    }
    i = 0;
    while i < archive.files.len() {
        let (path, digest, inside) = archive.files[i];
        if !stays_below(path) {
            return Some("a path that leaves the artifact's folder");
        }
        if !stays_below(inside) {
            return Some("a path that leaves the archive");
        }
        if !is_digest(digest) {
            return Some("a file without a SHA-256");
        }
        if is_taken(a, path, (at, i)) {
            return Some("a path is there twice");
        }
        i += 1;
    }
    None
}

/// Whether a file before this place has `path`, lies below it, or would have to be a
/// folder for it.
const fn is_taken(a: &Artifact, path: &str, before: (usize, usize)) -> bool {
    let mut i = 0;
    while i < a.archives.len() && i <= before.0 {
        let files = a.archives[i].files;
        let mut j = 0;
        while j < files.len() && (i < before.0 || j < before.1) {
            if lies_at_or_below(files[j].0, path) || lies_at_or_below(path, files[j].0) {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

const fn lies_at_or_below(path: &str, folder: &str) -> bool {
    let (bytes, length) = (path.as_bytes(), folder.len());
    let fits = bytes.len() == length || (bytes.len() > length && bytes[length] == b'/');
    fits && begins(path, folder)
}

const fn has_slash(text: &str) -> bool {
    let text = text.as_bytes();
    let mut i = 0;
    while i < text.len() {
        if text[i] == b'/' {
            return true;
        }
        i += 1;
    }
    false
}

const fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && begins(a, b)
}

const fn begins(text: &str, with: &str) -> bool {
    let (text, with) = (text.as_bytes(), with.as_bytes());
    let mut i = 0;
    while i < with.len() {
        if i == text.len() || text[i] != with[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn is_digest(text: &str) -> bool {
    let text = text.as_bytes();
    let mut i = 0;
    while i < text.len() {
        if !matches!(text[i], b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        i += 1;
    }
    i == 64
}

/// Whether each part of the path is a plain name.
const fn stays_below(path: &str) -> bool {
    let path = path.as_bytes();
    let (mut i, mut start) = (0, 0);
    while i <= path.len() {
        if i == path.len() || path[i] == b'/' {
            let length = i - start;
            let dots = path.len() > start
                && path[start] == b'.'
                && (length == 1 || (length == 2 && path[start + 1] == b'.'));
            if length == 0 || dots {
                return false;
            }
            start = i + 1;
        }
        i += 1;
    }
    true
}

/// Compares the numbers in two versions, from left to right.
const fn older(a: &str, b: &str) -> bool {
    let (mut i, mut j) = (0, 0);
    loop {
        let (x, after_x) = number(a, i);
        let (y, after_y) = number(b, j);
        match (x, y) {
            (Some(x), Some(y)) if x == y => (i, j) = (after_x, after_y),
            (Some(x), Some(y)) => return x < y,
            (None, Some(_)) => return true,
            (_, None) => return false,
        }
    }
}

/// The next number in `text` from `i` on, and where it ends.
const fn number(text: &str, mut i: usize) -> (Option<u64>, usize) {
    let text = text.as_bytes();
    while i < text.len() && !text[i].is_ascii_digit() {
        i += 1;
    }
    let mut value = None;
    while i < text.len() && text[i].is_ascii_digit() {
        let so_far = match value {
            Some(v) => v,
            None => 0,
        };
        value = Some(so_far * 10 + (text[i] - b'0') as u64);
        i += 1;
    }
    (value, i)
}

/// Whether both versions have a number and the same text before the first one.
const fn alike(a: &str, b: &str) -> bool {
    let (x, y) = (a.as_bytes(), b.as_bytes());
    let mut i = 0;
    while i < x.len() && i < y.len() {
        if x[i].is_ascii_digit() && y[i].is_ascii_digit() {
            return true;
        }
        if x[i] != y[i] {
            return false;
        }
        i += 1;
    }
    false
}

//! The reviewed list of what zcage runs and did not build itself (SEC-GOV-005).
//!
//! [`list`] holds the data and nothing else. **A list that contradicts itself does
//! not compile.** It is compiled into every program that uses it, so nobody can
//! change it on a machine.
#![forbid(unsafe_code)]

mod contradictions;
#[doc(hidden)]
pub mod example;
pub mod list;

pub use list::LIST;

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

/// One version of something, for one CPU.
#[derive(Clone, Copy, Debug)]
pub struct Artifact {
    pub name: &'static str,
    pub version: &'static str,
    pub cpu: Cpu,
    pub publisher: &'static str,
    pub state: State,
    /// The address of the download and its SHA-256.
    pub archive: (&'static str, &'static str),
    /// The path of each file below the artifact's folder, and its SHA-256.
    pub files: &'static [(&'static str, &'static str)],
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
        for a in self.artifacts {
            if !a.files.iter().any(|f| f.1 == digest) {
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
            } else if a.cpu != cpu && worst == Other::Unlisted {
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
        if !begins(a.archive.0, self.publishers[i].from) {
            return Some("an archive from another place than its publisher's");
        }
        if !is_digest(a.archive.1) {
            return Some("an archive without a SHA-256");
        }
        if a.files.is_empty() {
            return Some("an artifact without files");
        }
        i = 0;
        while i < a.files.len() {
            if !stays_below(a.files[i].0) {
                return Some("a path that leaves the artifact's folder");
            }
            if !is_digest(a.files[i].1) {
                return Some("a file without a SHA-256");
            }
            let mut j = i + 1;
            while j < a.files.len() {
                if same(a.files[i].0, a.files[j].0) {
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
        if self.accepts(a) && self.has_withdrawn(a.files) {
            return Some("an accepted file that was withdrawn");
        }
        None
    }

    const fn has_withdrawn(&self, files: &[(&str, &str)]) -> bool {
        let mut i = 0;
        while i < self.artifacts.len() {
            let gone = &self.artifacts[i];
            let mut j = 0;
            while matches!(gone.state, State::Withdrawn { .. }) && j < gone.files.len() {
                let mut k = 0;
                while k < files.len() {
                    if same(gone.files[j].1, files[k].1) {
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

//! The settings of the computer in `/etc/zcage`, which only root can write
//! (SEC-CFG-002). The helper and the audit collector read them in the same way.
//!
//! [`read`] opens a file and [`numbers`] understands it. **What is there and can't be used
//! is an error, and nobody may put a default in its place.** What a setting means is with
//! whoever uses it. [`Limits`] is here because both do.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::{fs, io, path::Path};

/// Far more bytes than any setting takes.
pub const MOST: u64 = 4096;

/// What the file at `path` holds. `None`: nothing is there, not even a link.
///
/// The file and its folder have to belong to `owner`, and nobody else may write to either.
/// The programs give 0 here, and a test its own user. **So nobody else can put another
/// file, a link or a pipe there** between the look and the opening.
#[cfg(unix)]
pub fn read(path: &Path, owner: u32) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let refused = |why| Err(io::Error::new(io::ErrorKind::InvalidData, why));
    let look = |path| match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        found => found.map(Some),
    };
    let only_theirs = |facts: &fs::Metadata| facts.uid() == owner && facts.mode() & 0o022 == 0;
    let Some(folder) = path.parent().filter(|_| path.is_absolute()) else {
        return refused("a setting has a fixed place");
    };
    let Some(folder) = look(folder)? else {
        return Ok(None);
    };
    if !folder.is_dir() || !only_theirs(&folder) {
        return refused("somebody else could change the folder");
    }
    let Some(seen) = look(path)? else {
        return Ok(None);
    };
    // Opening a pipe would wait for somebody who writes to it.
    if !seen.is_file() {
        return refused("no regular file");
    }
    let file = fs::File::open(path)?;
    let facts = file.metadata()?;
    if (facts.dev(), facts.ino()) != (seen.dev(), seen.ino()) || !facts.is_file() {
        return refused("replaced while it was opened");
    }
    if !only_theirs(&facts) {
        return refused("somebody else could change it");
    }
    let mut text = Vec::new();
    file.take(MOST + 1).read_to_end(&mut text)?;
    if text.len() as u64 > MOST {
        return refused("too long");
    }
    Ok(Some(text))
}

/// The members of a JSON object whose values are whole numbers, which is all that a
/// setting has so far. **`None` for everything else:** another value, a name with anything
/// but small letters and `_`, a name that is there twice, and more text behind it.
pub fn numbers(text: &[u8]) -> Option<BTreeMap<&str, u64>> {
    let mut rest = std::str::from_utf8(text).ok()?;
    let mut all = BTreeMap::new();
    take(&mut rest, '{')?;
    if take(&mut rest, '}').is_none() {
        loop {
            take(&mut rest, '"')?;
            let (name, value) = rest.split_once('"')?;
            let fits = |c: char| c.is_ascii_lowercase() || c == '_';
            if name.is_empty() || !name.chars().all(fits) {
                return None;
            }
            rest = value;
            take(&mut rest, ':')?;
            rest = rest.trim_start_matches(SPACE);
            let end = rest.find(|c: char| !c.is_ascii_digit())?;
            let (digits, after) = rest.split_at(end);
            // JSON has no `007`.
            if digits.len() > 1 && digits.starts_with('0') {
                return None;
            }
            rest = after;
            // Two of one name would be read differently by different programs.
            if all.insert(name, digits.parse().ok()?).is_some() {
                return None;
            }
            if take(&mut rest, ',').is_none() {
                take(&mut rest, '}')?;
                break;
            }
        }
    }
    let nothing = rest.trim_start_matches(SPACE).is_empty();
    nothing.then_some(all)
}

/// What JSON allows between its parts.
const SPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// The next character, if it is this one.
fn take(rest: &mut &str, wanted: char) -> Option<()> {
    *rest = rest.trim_start_matches(SPACE).strip_prefix(wanted)?;
    Some(())
}

/// How much all members together may use, as `limits.json` says it. Both the helper and
/// the collector work out each member's part from these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The audit store, with what the collector needs for itself.
    pub audit_bytes: u64,
    /// Launches at the same time.
    pub launches: u32,
    /// Memory for launches and questions. `None`: half of the machine's.
    pub memory_bytes: Option<u64>,
}

impl Limits {
    pub const PATH: &str = "/etc/zcage/limits.json";
    /// What an installation writes.
    pub const NORMAL: Limits = Limits {
        audit_bytes: 4 << 30,
        launches: 64,
        memory_bytes: None,
    };
    /// Less would leave nothing for the members after the collector's own 64 MiB.
    pub const LEAST_AUDIT: u64 = 128 << 20;
    /// Each launch takes a slot of its own.
    pub const MOST_LAUNCHES: u32 = 1024;

    /// `None` unless all of it is understood. It never fills in a number that is missing,
    /// except that `memory_bytes` may be left out.
    pub fn parse(text: &[u8]) -> Option<Limits> {
        let mut all = numbers(text)?;
        let format = all.remove("format")?;
        let audit_bytes = all.remove("audit_bytes")?;
        let launches = u32::try_from(all.remove("launches")?).ok()?;
        let memory_bytes = all.remove("memory_bytes");
        let known = format == 1 && all.is_empty();
        let sound = audit_bytes >= Limits::LEAST_AUDIT
            && (1..=Limits::MOST_LAUNCHES).contains(&launches)
            && memory_bytes != Some(0);
        (known && sound).then_some(Limits {
            audit_bytes,
            launches,
            memory_bytes,
        })
    }

    /// The text that [`parse`](Limits::parse) reads.
    pub fn text(&self) -> String {
        let memory = self.memory_bytes;
        let memory = memory.map_or(String::new(), |m| format!(",\n  \"memory_bytes\": {m}"));
        format!(
            "{{\n  \"format\": 1,\n  \"audit_bytes\": {},\n  \"launches\": {}{memory}\n}}\n",
            self.audit_bytes, self.launches
        )
    }
}

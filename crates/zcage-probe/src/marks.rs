//! Made-up markers: leaving them, looking for them everywhere, and trying the sockets of
//! others (SEC-ISO-002, SEC-ISO-004).
//!
//! What is looked for comes backwards, so that a search does not find its own
//! arguments.

use crate::linux::{how, path, shown};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A search that reaches one of these says that it was cut short.
const TIME: Duration = Duration::from_secs(20);
const FILE: u64 = 64 << 20;
const ALL: u64 = 512 << 20;
const LINES: usize = 200;

/// The machine's time in milliseconds, to compare with another task's.
fn now() -> u128 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |t| t.as_millis())
}

/// The two sockets stay open until this program ends.
pub fn mark(word: &str) -> Option<()> {
    let folder = Path::new("/tmp");
    let file = File::create_new(folder.join(format!("{word}-name")));
    let file = file.and_then(|mut f| f.write_all(format!("{word}-content").as_bytes()));
    let socket = UnixListener::bind(folder.join(format!("{word}-socket")));
    let address = SocketAddr::from_abstract_name(format!("{word}-abstract"));
    let other = address.and_then(|a| UnixListener::bind_addr(&a));
    println!("mark: at {} file {}", now(), how(file));
    for (kind, made) in [("socket", socket), ("abstract", other)] {
        match made {
            Ok(listener) => {
                println!("mark: at {} {kind} ok", now());
                std::mem::forget(listener);
            }
            Err(e) => println!("mark: at {} {kind} refused: {e}", now()),
        }
    }
    Some(())
}

fn turned(text: &str) -> String {
    text.chars().rev().collect()
}

pub fn reach(value: &str) -> Option<()> {
    let address = turned(value);
    let to = match address.strip_prefix('@') {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&address),
    };
    let reached = to.and_then(|to| UnixStream::connect_addr(&to));
    println!("reach: at {} {address} {}", now(), how(reached));
    Some(())
}

struct Search {
    wanted: Vec<u8>,
    until: Instant,
    files: u32,
    bytes: u64,
    found: BTreeSet<String>,
    unread: BTreeSet<String>,
    cut: Option<&'static str>,
}

pub fn search(value: &str) -> Option<()> {
    let (word, from) = value.split_once(':').unwrap_or((value, "/"));
    if word.is_empty() {
        return None;
    }
    let mut search = Search {
        wanted: turned(word).into_bytes(),
        until: Instant::now() + TIME,
        files: 0,
        bytes: 0,
        found: BTreeSet::new(),
        unread: BTreeSet::new(),
        cut: None,
    };
    let began = now();
    search.all(PathBuf::from(from));
    for found in &search.found {
        println!("search: found {found}");
    }
    for unread in &search.unread {
        println!("search: unread {unread}");
    }
    println!(
        "search: from {began} to {} files {} bytes {} {}",
        now(),
        search.files,
        search.bytes,
        search
            .cut
            .map_or("whole".to_owned(), |why| format!("cut short: {why}")),
    );
    Some(())
}

impl Search {
    fn all(&mut self, from: PathBuf) {
        let mut folders = vec![from];
        while let Some(folder) = folders.pop() {
            let entries = fs::read_dir(&folder).and_then(Iterator::collect::<io::Result<Vec<_>>>);
            let entries = match entries {
                Ok(entries) => entries,
                Err(e) => {
                    self.missed(&folder, &e);
                    continue;
                }
            };
            for entry in entries {
                if Instant::now() > self.until {
                    self.cut = Some("time");
                }
                if self.found.len() + self.unread.len() > LINES {
                    self.cut = Some("lines");
                }
                if self.cut.is_some() {
                    return;
                }
                let at = entry.path();
                self.look(entry.file_name().as_bytes(), "name", &at);
                match fs::symlink_metadata(&at) {
                    Ok(facts) if facts.is_dir() => folders.push(at),
                    Ok(facts) if facts.is_symlink() => match fs::read_link(&at) {
                        Ok(to) => self.look(to.as_os_str().as_bytes(), "link", &at),
                        Err(e) => self.missed(&at, &e),
                    },
                    // A device or a pipe is only named. Reading it could wait for ever.
                    Ok(facts) if facts.is_file() => match self.read(&at) {
                        Ok(content) => self.look(&content, "content", &at),
                        Err(e) => self.missed(&at, &e),
                    },
                    Ok(_) => {}
                    Err(e) => self.missed(&at, &e),
                }
            }
        }
    }

    fn read(&mut self, at: &Path) -> io::Result<Vec<u8>> {
        let mut file = File::open(at)?;
        let (mut content, mut part) = (Vec::new(), vec![0; 64 << 10]);
        loop {
            let n = file.read(&mut part)?;
            if n == 0 {
                self.files += 1;
                return Ok(content);
            }
            content.extend_from_slice(&part[..n]);
            self.bytes += n as u64;
            if content.len() as u64 > FILE || self.bytes > ALL {
                self.cut = Some("bytes");
                return Ok(content);
            }
            if Instant::now() > self.until {
                self.cut = Some("time");
                return Ok(content);
            }
        }
    }

    /// Notes each marker that begins with what is wanted, with the rest of its name.
    fn look(&mut self, text: &[u8], what: &str, at: &Path) {
        let mut from = 0;
        while let Some(n) = find(&text[from..], &self.wanted) {
            let start = from + n;
            let more = text[start..].iter();
            let length = more.take_while(|b| b.is_ascii_alphanumeric() || **b == b'-');
            let end = start + length.count().max(self.wanted.len());
            let marker = shown(&text[start..end]);
            self.found
                .insert(format!("{marker} in the {what} of {}", path(at)));
            from = end;
        }
    }

    /// What is gone by now was a process or a handle of the search itself.
    fn missed(&mut self, at: &Path, why: &io::Error) {
        // ENOENT and ESRCH.
        if !matches!(why.raw_os_error(), Some(2 | 3)) {
            self.unread.insert(format!("{} {why}", path(at)));
        }
    }
}

fn find(text: &[u8], wanted: &[u8]) -> Option<usize> {
    let first = *wanted.first()?;
    let mut from = 0;
    while let Some(n) = text[from..].iter().position(|b| *b == first) {
        from += n;
        if text[from..].starts_with(wanted) {
            return Some(from);
        }
        from += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_place_is_searched_and_the_arguments_backwards_are_not_found() {
        let base = std::env::temp_dir().join(format!("zcage-marks-{}", std::process::id()));
        fs::create_dir_all(base.join("sub/mark1-folder")).unwrap();
        fs::write(
            base.join("sub/file"),
            "xmmark1-content and mark1-more.mark1",
        )
        .unwrap();
        fs::write(base.join("turned"), "1kram").unwrap();
        std::os::unix::fs::symlink("/nowhere/mark1-link", base.join("link")).unwrap();
        // One that lies across two parts of what is read at once.
        let mut long = vec![b'm'; (64 << 10) - 3];
        long.extend(b"mark1-across");
        fs::write(base.join("long"), long).unwrap();
        let mut search = Search {
            wanted: turned("1kram").into_bytes(),
            until: Instant::now() + TIME,
            files: 0,
            bytes: 0,
            found: BTreeSet::new(),
            unread: BTreeSet::new(),
            cut: None,
        };
        search.all(base.clone());
        fs::remove_dir_all(&base).unwrap();
        let words = search.found.iter().map(|l| l.split(' ').next().unwrap());
        let wanted = [
            "mark1",
            "mark1-across",
            "mark1-content",
            "mark1-folder",
            "mark1-link",
            "mark1-more",
        ];
        assert_eq!(words.collect::<Vec<_>>(), wanted);
        assert_eq!((search.files, search.cut), (3, None));
        assert!(search.unread.is_empty());
    }

    #[test]
    fn a_search_without_time_says_so() {
        let mut search = Search {
            wanted: b"x".to_vec(),
            until: Instant::now(),
            files: 0,
            bytes: 0,
            found: BTreeSet::new(),
            unread: BTreeSet::new(),
            cut: None,
        };
        search.all("/usr/bin".into());
        assert_eq!(search.cut, Some("time"));
    }

    #[test]
    fn a_name_is_found_as_bytes() {
        assert_eq!(find(b"aab", b"ab"), Some(1));
        assert_eq!(find(b"aaa", b"ab"), None);
        assert_eq!(find(b"", b"ab"), None);
    }
}

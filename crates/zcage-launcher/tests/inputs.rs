//! SEC-ISO-005, SEC-PLAT-004, SEC-AUTH-001: what the launcher sends of a folder,
//! and what makes it refuse.
#![cfg(target_os = "linux")]

use std::convert::Infallible;
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use zcage_launcher::inputs::{Unsent, Why, send};
use zcage_protocol::stream::{Caps, Name, Refused, Sender, Sink, Target, receive};

const CAPS: Caps = Caps {
    entries: 20,
    depth: 4,
    bytes: 50_000,
};

/// A new folder. The path is short, because a socket's path has to be.
fn folder(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn sent_to<W: Write>(at: &Path, caps: Caps, to: W) -> Result<W, Unsent> {
    let folder = File::open(at).unwrap();
    let mut sender = Sender::new(to);
    let mut left = caps;
    send(
        folder.as_fd(),
        Name::new(b"source").unwrap(),
        &mut left,
        &mut sender,
    )?;
    Ok(sender.end().unwrap())
}

#[track_caller]
fn refused(at: &Path, entry: &str, why: Why) {
    let unsent = sent_to(at, CAPS, Vec::new()).unwrap_err();
    assert_eq!(
        (
            String::from_utf8(unsent.entry).unwrap().as_str(),
            unsent.why
        ),
        (entry, why)
    );
}

/// Lists what arrives.
#[derive(Default)]
struct Log(Vec<String>);

impl Log {
    fn add(&mut self, what: &str, name: &[u8]) -> Result<(), Infallible> {
        self.0
            .push(format!("{what} {}", String::from_utf8_lossy(name)));
        Ok(())
    }
}

impl Sink for Log {
    type Error = Infallible;
    fn enter(&mut self, name: Name) -> Result<(), Infallible> {
        self.add("enter", name.as_bytes())
    }
    fn leave(&mut self) -> Result<(), Infallible> {
        self.add("leave", b"")
    }
    fn file(&mut self, name: Name, executable: bool, size: u64) -> Result<(), Infallible> {
        self.add(if executable { "program" } else { "file" }, name.as_bytes())?;
        self.add("size", size.to_string().as_bytes())
    }
    fn content(&mut self, bytes: &[u8]) -> Result<(), Infallible> {
        self.add("content", bytes)
    }
    fn file_done(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
    fn link(&mut self, name: Name, target: Target) -> Result<(), Infallible> {
        self.add("link", name.as_bytes())?;
        self.add("to", target.as_bytes())
    }
}

#[test]
fn a_folder_is_sent_whole_and_links_as_links() {
    let at = folder("whole");
    fs::create_dir(at.join("d")).unwrap();
    fs::write(at.join("d/run"), "").unwrap();
    fs::set_permissions(at.join("d/run"), Permissions::from_mode(0o750)).unwrap();
    fs::write(at.join("b"), "text").unwrap();
    fs::hard_link(at.join("b"), at.join("c")).unwrap();
    symlink("/etc/passwd", at.join("out")).unwrap();
    symlink("missing", at.join("a")).unwrap();
    let stream = sent_to(&at, CAPS, Vec::new()).unwrap();
    let mut log = Log::default();
    receive(&mut &stream[..], CAPS, &mut log).unwrap();
    let want = "enter source,link a,to missing,file b,size 4,content text,\
        file c,size 4,content text,enter d,program run,size 0,leave ,\
        link out,to /etc/passwd,leave ";
    assert_eq!(log.0.join(","), want);
}

#[test]
fn what_cannot_be_copied_is_named() {
    let at = folder("special");
    fs::create_dir(at.join("d")).unwrap();
    let _socket = UnixListener::bind(at.join("d/s")).unwrap();
    refused(&at, "d/s", Why::Special);
    fs::remove_file(at.join("d/s")).unwrap();
    // Opening this one for reading would wait for ever.
    let bits = rustix::fs::Mode::from(0o600);
    rustix::fs::mkfifoat(rustix::fs::CWD, at.join("d/p"), bits).unwrap();
    refused(&at, "d/p", Why::Special);
}

#[test]
fn what_the_caller_cannot_read_is_refused() {
    if rustix::process::geteuid().is_root() {
        return; // Root reads everything.
    }
    let at = folder("unreadable");
    fs::write(at.join("a"), "secret").unwrap();
    fs::set_permissions(at.join("a"), Permissions::from_mode(0o000)).unwrap();
    refused(&at, "a", Why::Unreadable);
    fs::remove_file(at.join("a")).unwrap();
    fs::create_dir(at.join("d")).unwrap();
    fs::set_permissions(at.join("d"), Permissions::from_mode(0o000)).unwrap();
    refused(&at, "d", Why::Unreadable);
    fs::set_permissions(at.join("d"), Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn the_caps_are_the_receivers() {
    let at = folder("caps");
    fs::create_dir_all(at.join("x/y")).unwrap();
    fs::write(at.join("x/y/f"), "12345").unwrap();
    // The folder itself, x, y and f: four entries, three deep, five bytes.
    let exact = Caps {
        entries: 4,
        depth: 3,
        bytes: 5,
    };
    let stream = sent_to(&at, exact, Vec::new()).unwrap();
    assert_eq!(
        receive(&mut &stream[..], exact, &mut Log::default()),
        Ok(())
    );
    let less = |change: fn(&mut Caps)| {
        let mut caps = exact;
        change(&mut caps);
        let theirs = receive(&mut &stream[..], caps, &mut Log::default()).unwrap_err();
        (sent_to(&at, caps, Vec::new()).unwrap_err().why, theirs)
    };
    assert_eq!(
        less(|c| c.entries = 3),
        (Why::TooManyEntries, Refused::TooManyEntries)
    );
    assert_eq!(less(|c| c.depth = 2), (Why::TooDeep, Refused::TooDeep));
    assert_eq!(less(|c| c.bytes = 4), (Why::TooLarge, Refused::TooLarge));
}

#[test]
fn folders_side_by_side_are_not_deeper_and_links_count() {
    let at = folder("beside");
    for name in ["a", "b", "c"] {
        fs::create_dir(at.join(name)).unwrap();
    }
    let caps = |entries| Caps {
        entries,
        depth: 2,
        bytes: 1,
    };
    assert!(sent_to(&at, caps(4), Vec::new()).is_ok());
    symlink("a", at.join("l")).unwrap();
    assert!(sent_to(&at, caps(5), Vec::new()).is_ok());
    // Four names fit the list, but the folder itself has used one entry.
    let unsent = sent_to(&at, caps(4), Vec::new()).unwrap_err();
    assert_eq!(unsent.why, Why::TooManyEntries);
    // Here the list fits, and only counting the link itself goes over.
    fs::create_dir(at.join("a/d")).unwrap();
    let deep = Caps {
        depth: 3,
        ..caps(5)
    };
    let unsent = sent_to(&at, deep, Vec::new()).unwrap_err();
    assert_eq!(
        (unsent.entry, unsent.why),
        (b"l".to_vec(), Why::TooManyEntries)
    );
}

/// Does something once, when the text `marker` goes past.
struct Then<F> {
    marker: &'static [u8],
    act: Option<F>,
    seen: Vec<u8>,
}

impl<F: FnOnce()> Write for Then<F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.seen.extend(bytes);
        let passed = self
            .seen
            .windows(self.marker.len())
            .any(|w| w == self.marker);
        if passed && let Some(act) = self.act.take() {
            act();
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_change_while_it_is_read_is_refused() {
    type Change = fn(&Path);
    // `big` takes several reads, so each change comes in the middle of it.
    let changes: [(&str, &str, Change); 7] = [
        ("longer", "big", |at| {
            let mut file = File::options().append(true).open(at.join("big")).unwrap();
            file.write_all(b"more").unwrap();
        }),
        ("shorter", "big", |at| {
            File::options()
                .write(true)
                .open(at.join("big"))
                .unwrap()
                .set_len(9_000)
                .unwrap();
        }),
        ("same-length", "big", |at| {
            let file = File::options().write(true).open(at.join("big")).unwrap();
            std::os::unix::fs::FileExt::write_all_at(&file, b"B", 39_999).unwrap();
        }),
        ("mode", "big", |at| {
            fs::set_permissions(at.join("big"), Permissions::from_mode(0o600)).unwrap();
        }),
        ("later-gone", "late", |at| {
            fs::remove_file(at.join("late")).unwrap()
        }),
        // The folder itself is at fault, so no entry is named.
        ("added", "", |at| fs::write(at.join("new"), "").unwrap()),
        ("renamed", "", |at| {
            fs::rename(at.join("a"), at.join("a2")).unwrap()
        }),
    ];
    for (name, entry, change) in changes {
        let at = folder(name);
        fs::write(at.join("a"), "").unwrap();
        fs::write(at.join("big"), vec![b'b'; 40_000]).unwrap();
        fs::set_permissions(at.join("big"), Permissions::from_mode(0o644)).unwrap();
        fs::write(at.join("late"), "").unwrap();
        let to = Then {
            marker: b"bbbb",
            act: Some(|| change(&at)),
            seen: Vec::new(),
        };
        let unsent = sent_to(&at, CAPS, to).err().expect(name);
        assert_eq!(unsent.entry, entry.as_bytes(), "{name}");
        assert_eq!(unsent.why, Why::Changed, "{name}");
    }
}

#[test]
fn a_file_swapped_for_a_link_gives_nothing_away() {
    let outer = folder("swapped");
    let at = outer.join("in");
    fs::create_dir_all(at.join("z")).unwrap();
    fs::create_dir(outer.join("other")).unwrap();
    fs::write(outer.join("other/f"), "elsewhere").unwrap();
    fs::write(at.join("a"), "start").unwrap();
    fs::write(at.join("z/f"), "mine").unwrap();
    let mut to = Then {
        marker: b"start",
        act: Some(|| {
            fs::rename(at.join("z"), outer.join("was")).unwrap();
            symlink("../other", at.join("z")).unwrap();
        }),
        seen: Vec::new(),
    };
    let unsent = sent_to(&at, CAPS, &mut to).err().unwrap();
    assert_eq!(unsent.why, Why::Changed);
    // The link may be sent as a link, but nothing behind it.
    assert!(!to.seen.windows(9).any(|w| w == b"elsewhere"));
}

#[test]
fn a_writer_that_went_away_is_noticed() {
    let at = folder("gone");
    fs::write(at.join("a"), "text").unwrap();
    let (from, to) = io::pipe().unwrap();
    drop(from);
    let unsent = sent_to(&at, CAPS, to).unwrap_err();
    assert_eq!(unsent.why, Why::NotTaken(io::ErrorKind::BrokenPipe));
}

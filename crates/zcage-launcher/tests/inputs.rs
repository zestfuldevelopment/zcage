//! SEC-ISO-005, SEC-PLAT-004, SEC-AUTH-001: what the launcher sends of a folder,
//! and what makes it refuse.
#![cfg(target_os = "linux")]

use std::convert::Infallible;
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zcage_authorize::{Others, Profile, Resource, Store, authorize};
use zcage_launcher::inputs::{Unsent, Why, send};
use zcage_policy::{ResourceKey, Right, RightSet, SubjectId};
use zcage_protocol::message::Limits;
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
        &Others::none(),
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

/// A folder `in` beside a file `outside`, which it holds no name of yet.
fn beside(name: &str) -> (PathBuf, PathBuf) {
    let outer = folder(name);
    let at = outer.join("in");
    fs::create_dir_all(at.join("d")).unwrap();
    fs::write(outer.join("outside"), "elsewhere").unwrap();
    (at, outer.join("outside"))
}

#[test]
fn a_file_that_also_has_a_name_outside_is_refused() {
    let (at, outside) = beside("named-outside");
    fs::write(at.join("a"), "mine").unwrap();
    fs::hard_link(&outside, at.join("d/x")).unwrap();
    refused(&at, "d/x", Why::NamedOutside);

    // More names inside make no difference. The first one is named.
    fs::hard_link(&outside, at.join("b")).unwrap();
    fs::hard_link(&outside, at.join("d/y")).unwrap();
    refused(&at, "b", Why::NamedOutside);

    // Once the one outside is gone, all of them are inside.
    fs::remove_file(&outside).unwrap();
    assert!(sent_to(&at, CAPS, Vec::new()).is_ok());
}

#[test]
fn several_files_are_counted_apart() {
    let (at, outside) = beside("counted-apart");
    // Two files with two names each: one all inside, one not.
    fs::write(at.join("a"), "mine").unwrap();
    fs::hard_link(at.join("a"), at.join("d/a")).unwrap();
    assert!(sent_to(&at, CAPS, Vec::new()).is_ok());
    fs::hard_link(&outside, at.join("z")).unwrap();
    refused(&at, "z", Why::NamedOutside);
}

#[test]
fn a_link_with_a_second_name_outside_is_refused_too() {
    let (at, outside) = beside("link-outside");
    let link = outside.with_file_name("link");
    symlink("somewhere", &link).unwrap();
    // This gives the link itself another name, not what it points to.
    fs::hard_link(&link, at.join("l")).unwrap();
    refused(&at, "l", Why::NamedOutside);
}

#[test]
fn a_refused_name_leaves_an_unfinished_stream() {
    let (at, outside) = beside("unfinished");
    fs::hard_link(&outside, at.join("x")).unwrap();
    let mut stream = Vec::new();
    let unsent = sent_to(&at, CAPS, &mut stream).err().unwrap();
    assert_eq!(unsent.why, Why::NamedOutside);
    let received = receive(&mut &stream[..], CAPS, &mut Log::default());
    assert_eq!(received, Err(Refused::CutShort));
}

#[test]
fn a_name_that_comes_or_goes_during_the_copy_is_refused() {
    type Change = fn(&Path, &Path);
    // `a` is read while each change happens. `m` and `d/n` come after it.
    let changes: [(&str, &str, Why, Change); 5] = [
        // The file being read gets a name outside.
        ("name-added", "a", Why::Changed, |at, outside| {
            fs::hard_link(at.join("a"), outside.with_file_name("new")).unwrap();
        }),
        // The file being read loses the name outside.
        ("name-removed", "a", Why::Changed, |at, outside| {
            fs::remove_file(outside.with_file_name("a2")).unwrap();
            assert!(at.join("a").exists());
        }),
        // A name of a later file appears outside.
        ("later-added", "m", Why::NamedOutside, |at, outside| {
            fs::hard_link(at.join("m"), outside.with_file_name("new")).unwrap();
        }),
        // One of two names goes away, and the other one is outside.
        ("moved-out", "d", Why::Changed, |at, outside| {
            fs::rename(at.join("d/n"), outside.with_file_name("n")).unwrap();
            fs::remove_dir(at.join("d")).unwrap();
        }),
        // A folder that comes later gets one more file from outside.
        ("later-linked", "d/x", Why::NamedOutside, |at, outside| {
            fs::hard_link(outside, at.join("d/x")).unwrap();
        }),
    ];
    for (name, entry, why, change) in changes {
        let (at, outside) = beside(name);
        fs::write(at.join("a"), vec![b'b'; 40_000]).unwrap();
        if name == "name-removed" {
            fs::hard_link(at.join("a"), outside.with_file_name("a2")).unwrap();
        }
        fs::write(at.join("m"), "").unwrap();
        fs::write(at.join("d/n"), "").unwrap();
        let to = Then {
            marker: b"bbbb",
            act: Some(|| change(&at, &outside)),
            seen: Vec::new(),
        };
        let unsent = sent_to(&at, CAPS, to).err().expect(name);
        let entry = entry.as_bytes().to_vec();
        assert_eq!((unsent.entry, unsent.why), (entry, why), "{name}");
    }
}

#[test]
fn one_name_that_moves_is_not_counted_twice() {
    let (at, outside) = beside("moved");
    fs::create_dir(at.join("c")).unwrap();
    // Two names, one of them inside. Moved ahead of the walk it is met twice.
    fs::hard_link(&outside, at.join("c/x")).unwrap();
    fs::write(at.join("cc"), "start").unwrap();
    let to = Then {
        marker: b"start",
        act: Some(|| fs::rename(at.join("c/x"), at.join("d/x")).unwrap()),
        seen: Vec::new(),
    };
    let unsent = sent_to(&at, CAPS, to).err().unwrap();
    assert_eq!((unsent.entry, unsent.why), (b"d/x".to_vec(), Why::Changed));
}

/// The owner's resources `source` and `notes` in `base`. `notes` may have been moved
/// into the other one, and be `later` seconds younger than the store says.
fn two_resources(base: &Path, later: u64) -> Store {
    let moved = base.join("source/deep/notes");
    let resource = |name: &str, key, later| {
        let path = base.join(name);
        let facts = fs::metadata(&path).or_else(|_| fs::metadata(&moved));
        let facts = facts.unwrap();
        let made = facts.created().map_or(0, |at| {
            at.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
        });
        Resource {
            name: name.into(),
            key: ResourceKey::new(key),
            path,
            device: facts.dev(),
            inode: facts.ino(),
            created: made + later,
        }
    };
    let policy = r#"{"format":"zcage.policy/v1alpha1","rules":[{"id":"a","subject":"explorer","resource":{"kind":"file_tree","name":"source"},"allow":["read"]}]}"#;
    let profile = Profile {
        name: "explorer".into(),
        subject: SubjectId::new(1),
        lifetime: Duration::from_secs(60),
        rights: RightSet::none().with(Right::Read),
        required: Vec::new(),
        limits: Limits {
            cpu_thousandths: 1,
            memory_bytes: 1,
            processes: 1,
            scratch_bytes: 1,
            wall_ms: 1,
            input_bytes: 1,
            input_entries: 1,
        },
    };
    let resources = vec![resource("source", 1, 0), resource("notes", 2, later)];
    Store::fixture(policy.into(), profile, resources)
}

/// Another resource of the owner's that was moved into the input is not at its own
/// path any more. Only its numbers tell.
#[test]
fn another_resource_that_was_moved_into_the_input_is_refused() {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap();
    let base = base.join(format!("zcage-moved-{}", std::process::id()));
    for folder in ["source/deep", "notes/more"] {
        fs::create_dir_all(base.join(folder)).unwrap();
    }
    let walk = |later| {
        let order = authorize(&two_resources(&base, later), &["source"]).unwrap();
        let input = &order.inputs()[0];
        let (mut left, mut to) = (CAPS, Sender::new(Vec::new()));
        let name = Name::new(b"source").unwrap();
        send(input.directory(), input.others(), name, &mut left, &mut to)
    };
    walk(0).unwrap();
    fs::rename(base.join("notes"), base.join("source/deep/notes")).unwrap();
    let unsent = walk(0).unwrap_err();
    assert_eq!(unsent.entry, b"deep/notes");
    assert_eq!(unsent.why, Why::Another("notes".into()));
    // A folder that only got the numbers of a deleted one is another folder.
    walk(1).unwrap();
    fs::remove_dir_all(base).unwrap();
}

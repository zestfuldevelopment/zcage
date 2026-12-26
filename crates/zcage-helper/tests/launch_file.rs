//! SEC-FS-002, SEC-AUD-005: a launch's file is never misread, whatever a death or a
//! fault has made of it. All of this runs without root, in a temporary folder.
#![cfg(target_os = "linux")]

use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::time::Duration;
use zcage_helper::launch_file::{
    Content, Disk, Fault, Folder, LaunchFile, Name, NotBegun, Place, RESERVE, Stopped, Taken,
    VERSION, read,
};
use zcage_helper::launch_state::{Entry, Kind, Message, Opened, State, UnitGroup};
use zcage_protocol::message::own::Fate;
use zcage_protocol::message::{Ending, Label, MESSAGE_MAX};

fn opened(request_id: u128) -> Opened {
    Opened {
        user: 1000,
        request_id,
        session: Label::new("a-session").unwrap(),
        slot: 1023,
        group: UnitGroup {
            unit: "zcage-helper@7-1234-1000.service".to_owned(),
            boot_id: 0x1234,
            inode: 0x5678,
        },
    }
}

const NAME: Name = Name {
    user: 1000,
    request_id: 7,
};

fn says(sequence: u64, kind: Kind) -> Entry {
    Entry::Message(Message {
        kind,
        sequence,
        event_id: sequence.into(),
        bytes: b"some bytes".to_vec(),
    })
}

/// `Folder::of` knows a launch that is over by its length alone.
#[test]
fn no_open_launch_is_as_short_as_one_that_is_over() {
    let (at, folder) = folder("shortest");
    let mut shortest = opened(7);
    shortest.session = Label::new("s").unwrap();
    shortest.group.unit = String::new();
    drop(folder.begin(shortest).unwrap());
    assert!(fs::metadata(at.join(NAME.text())).unwrap().len() > 50);
    fs::remove_dir_all(at).unwrap();
}

/// A launch from its first message to its last.
fn rest() -> Vec<Entry> {
    vec![
        says(1, Kind::SessionStarted),
        Entry::Delivered(1),
        says(2, Kind::Intent),
        Entry::Delivered(2),
        Entry::Starting(Duration::new(5, 6)),
        says(3, Kind::Outcome),
        says(4, Kind::SessionClosed),
        Entry::Settled,
        Entry::Delivered(3),
        Entry::Delivered(4),
    ]
}

/// An empty folder of its own, for root's launch files.
fn folder(name: &str) -> (PathBuf, Folder) {
    let at = std::env::temp_dir().join(format!("zcage-launch-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&at);
    fs::create_dir(&at).unwrap();
    let folder = Folder::open(&at).unwrap();
    (at, folder)
}

fn open(taken: Taken) -> LaunchFile {
    match taken {
        Taken::Open(file) => *file,
        other => panic!("{other:?}"),
    }
}

/// The name of a launch that runs stays in the kernel's memory, so that whether there
/// is one can be asked although the disk hangs. The file's own handle does not do that: it
/// was opened before the file had a name.
#[test]
fn whoever_begins_a_launch_holds_its_name() {
    let (at, folder) = folder("held");
    let file = folder.begin(opened(7)).unwrap();
    let path = fs::canonicalize(at.join(NAME.text())).unwrap();
    let held = || {
        let open = fs::read_dir("/proc/self/fd").unwrap();
        open.filter_map(|fd| fs::read_link(fd.ok()?.path()).ok())
            .any(|to| to == path)
    };
    assert!(held());
    assert!(folder.has(NAME).unwrap());
    drop(file);
    assert!(!held());
    fs::remove_dir_all(at).unwrap();
}

/// The bytes of a whole launch, and the state after each entry with its end.
fn whole(name: &str) -> (Vec<u8>, Vec<(usize, State)>) {
    let (at, folder) = folder(name);
    let mut file = folder.begin(opened(7)).unwrap();
    let path = at.join(NAME.text());
    let length = || fs::metadata(&path).unwrap().len() as usize;
    let mut states = vec![(length(), file.state().clone())];
    for entry in rest() {
        file.add(&entry).unwrap();
        states.push((length(), file.state().clone()));
    }
    let bytes = fs::read(&path).unwrap();
    fs::remove_dir_all(at).unwrap();
    (bytes, states)
}

/// The place behind the entry that ends there. Its last bytes are its sum.
fn after(bytes: &[u8], end: usize) -> Place {
    Place {
        at: end as u64,
        sum: bytes[end - 32..end].try_into().unwrap(),
    }
}

#[test]
fn a_file_cut_at_any_byte_says_what_its_whole_entries_say() {
    let (bytes, states) = whole("cut");
    let (first, _) = states[0];
    for cut in 0..=bytes.len() {
        let content = read(&bytes[..cut], NAME);
        if cut < first {
            // The file gets its name after its first entry, so no death makes this.
            assert!(matches!(content, Err(Fault::Damaged { .. })), "{cut}");
            continue;
        }
        let (end, state) = states.iter().rfind(|(end, _)| *end <= cut).unwrap();
        let state = Box::new(state.clone());
        let next = after(&bytes, *end);
        assert_eq!(content, Ok(Content::Open { state, next }), "{cut}");
    }
}

#[test]
fn a_changed_byte_is_found_wherever_it_is() {
    let (mut bytes, _) = whole("changed");
    for at in 0..bytes.len() {
        for change in [1, 2, 4, 8, 16, 32, 64, 128, 0xff] {
            bytes[at] ^= change;
            let content = read(&bytes, NAME);
            // In the version too: another one would stop everything.
            let found = matches!(content, Err(Fault::Damaged { .. }));
            assert!(found, "{at}, {change}: {content:?}");
            bytes[at] ^= change;
        }
    }
    assert!(read(&bytes, NAME).is_ok());
}

#[test]
fn entries_that_were_moved_lost_or_repeated_are_found() {
    let (bytes, states) = whole("moved");
    let ends: Vec<usize> = states.iter().map(|(end, _)| *end).collect();
    let entry = |n: usize| &bytes[ends[n - 1]..ends[n]];
    let head = &bytes[..ends[0]];
    let count = ends.len() - 1;
    for n in 1..count {
        let without = [&bytes[..ends[n - 1]], &bytes[ends[n]..]].concat();
        let twice = [&bytes[..ends[n]], entry(n), &bytes[ends[n]..]].concat();
        for changed in [without, twice] {
            assert!(read(&changed, NAME).is_err(), "entry {n}");
        }
    }
    let swapped = [head, entry(2), entry(1)].concat();
    assert!(read(&swapped, NAME).is_err());
    // Another launch's whole file under this name.
    let other = Name {
        request_id: 8,
        ..NAME
    };
    let foreign = Fault::Damaged {
        at: 16,
        why: "the file of another launch",
    };
    assert_eq!(read(&bytes, other), Err(foreign));
}

#[test]
fn another_version_is_told_apart_from_damage() {
    let (mut bytes, _) = whole("version");
    let other = VERSION + 1;
    bytes[8..12].copy_from_slice(&other.to_be_bytes());
    let half = read(&bytes, NAME);
    assert!(matches!(half, Err(Fault::Damaged { .. })), "{half:?}");
    bytes[12..16].copy_from_slice(&(!other).to_be_bytes());
    // Nothing of the rest is looked at.
    bytes[20] ^= 1;
    assert_eq!(read(&bytes, NAME), Err(Fault::Version(VERSION + 1)));
    bytes[0] ^= 1;
    assert!(matches!(read(&bytes, NAME), Err(Fault::Damaged { .. })));
}

#[test]
fn only_the_exact_name_is_a_launch() {
    let good = "1000-0000000000000000000000000000000a";
    let name = Name::parse(good).unwrap();
    assert_eq!((name.user, name.request_id), (1000, 10));
    assert_eq!(name.text(), good);
    for bad in [
        "",
        "1000",
        "1000-a",
        "01000-0000000000000000000000000000000a",
        "+1000-0000000000000000000000000000000a",
        "1000-0000000000000000000000000000000A",
        "1000-+000000000000000000000000000000a",
        "1000-0000000000000000000000000000000a ",
        "1000-0000000000000000000000000000000a.new",
        "4294967296-0000000000000000000000000000000a",
        "../1000-0000000000000000000000000000000a",
    ] {
        assert_eq!(Name::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn a_launch_goes_from_one_holder_to_the_next() {
    let (at, folder) = folder("whole");
    let mut file = folder.begin(opened(7)).unwrap();
    let mode = fs::metadata(at.join(NAME.text())).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
    // A second launch of this user with the ID, and `settle` while the helper lives.
    let again = folder.begin(opened(7)).unwrap_err();
    assert!(matches!(again, NotBegun::Used));
    assert!(matches!(folder.take(NAME), Taken::Running));
    let (first, second) = (&rest()[..3], &rest()[3..]);
    for entry in first {
        file.add(entry).unwrap();
    }
    // Never written: it could not be read again.
    assert!(file.add(&Entry::Settled).is_err());
    assert!(file.cut_down().is_err());

    // The helper has died in the middle of a write.
    let path = at.join(NAME.text());
    let good = fs::read(&path).unwrap();
    fs::write(&path, [&good[..], &good[16..44]].concat()).unwrap();
    let mut file = open(folder.take(NAME));
    assert_eq!(file.state().next_sequence(), 3);
    for entry in second {
        file.add(entry).unwrap();
    }
    drop(file);
    let file = open(folder.take(NAME));
    assert!(file.state().to_do().cut_down);
    file.cut_down().unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), 50);
    assert!(matches!(folder.take(NAME), Taken::Over));
    // The name stays used.
    let again = folder.begin(opened(7)).unwrap_err();
    assert!(matches!(again, NotBegun::Used));

    // A death between the new header and the cut.
    let over = fs::read(&path).unwrap();
    fs::write(&path, [&over[..], &good[50..]].concat()).unwrap();
    assert_eq!(folder.choose().unwrap().work, [NAME]);
    assert!(matches!(folder.take(NAME), Taken::Over));
    assert_eq!(fs::read(&path).unwrap(), over);
    fs::remove_dir_all(at).unwrap();
}

#[test]
fn a_message_of_any_length_that_the_collector_takes_fits() {
    let (at, folder) = folder("long");
    let mut file = folder.begin(opened(7)).unwrap();
    let message = |length| {
        Entry::Message(Message {
            kind: Kind::SessionStarted,
            sequence: 1,
            event_id: 1,
            bytes: vec![b'x'; length],
        })
    };
    assert!(file.add(&message(MESSAGE_MAX + 65)).is_err());
    file.add(&message(MESSAGE_MAX + 4)).unwrap();
    let state = file.state().clone();
    drop(file);
    assert_eq!(*open(folder.take(NAME)).state(), state);
    // Longer than a launch can make it. Nobody reads all of it.
    let path = at.join(NAME.text());
    let mut bytes = fs::read(&path).unwrap();
    bytes.resize((1 << 20) + 1, 0);
    fs::write(&path, bytes).unwrap();
    let why = "longer than any launch's file";
    let taken = folder.take(NAME);
    let so = matches!(&taken, Taken::Fault(Fault::Damaged { why: w, .. }) if *w == why);
    assert!(so, "{taken:?}");
    fs::remove_dir_all(at).unwrap();
}

/// The longest launch that `State` allows, with every message at its full length.
#[test]
fn the_last_word_always_fits() {
    let (at, folder) = folder("longest");
    let mut first = opened(7);
    first.session = Label::new(&"s".repeat(128)).unwrap();
    first.group.unit = "u".repeat(255);
    let mut file = folder.begin(first).unwrap();
    let kinds = [
        Kind::SessionStarted,
        Kind::Intent,
        Kind::WorkloadStarted,
        Kind::TimeLimit,
        Kind::LauncherGone,
        Kind::Stop,
        Kind::Unresolved,
        Kind::Outcome,
        Kind::SessionClosed,
    ];
    let message = |kind, sequence: u64| {
        Entry::Message(Message {
            kind,
            sequence,
            event_id: sequence.into(),
            // With its own length before it.
            bytes: vec![b'x'; MESSAGE_MAX + 4],
        })
    };
    for (kind, sequence) in kinds.into_iter().zip(1..) {
        file.add(&message(kind, sequence)).unwrap();
        file.add(&Entry::Delivered(sequence)).unwrap();
        if kind == Kind::Intent {
            file.add(&Entry::Starting(Duration::MAX)).unwrap();
        }
    }
    // There is no other one that it takes.
    for kind in kinds {
        assert!(file.add(&message(kind, 10)).is_err(), "{kind:?}");
    }
    file.add(&Entry::Settled).unwrap();
    drop(file);
    let file = open(folder.take(NAME));
    assert!(file.state().to_do().cut_down);
    let length = fs::metadata(at.join(NAME.text())).unwrap().len();
    assert!((500_000..600_000).contains(&length), "{length}");
    file.cut_down().unwrap();
    fs::remove_dir_all(at).unwrap();
}

/// Entries with the right sums that this program would never write.
#[test]
fn only_one_way_to_write_an_entry_is_read() {
    let (bytes, states) = whole("strict");
    // Up to the entry before `Starting`, which is the fifth.
    let (end, _) = states[4];
    let with = |body: &[u8]| {
        let length = body.len() as u32;
        let mut sum = Sha256::new();
        sum.update(&bytes[end - 32..end]);
        sum.update(body);
        let lengths = [length.to_be_bytes(), (!length).to_be_bytes()].concat();
        let all = [&bytes[..end], &lengths, body, &sum.finalize()].concat();
        read(&all, NAME)
    };
    let starting = |nanos: u32| [&[2][..], &5_u64.to_be_bytes(), &nanos.to_be_bytes()].concat();
    let message = |kind: u8| [&[3, kind][..], &3_u64.to_be_bytes(), &[9; 16]].concat();
    assert!(with(&starting(999_999_999)).is_ok());
    assert!(with(&message(4)).is_ok());
    for body in [
        starting(1_000_000_000),
        [starting(6), vec![0]].concat(),
        starting(6)[..12].to_vec(),
        message(0),
        message(10),
        vec![0],
        vec![7],
        Vec::new(),
    ] {
        let found = with(&body);
        assert!(matches!(found, Err(Fault::Damaged { .. })), "{body:?}");
    }
}

/// Every file as it is now, to show that nothing has changed.
fn picture(at: &PathBuf) -> Vec<(PathBuf, Vec<u8>)> {
    let files = fs::read_dir(at).unwrap().map(|e| e.unwrap().path());
    let mut files: Vec<_> = files
        .filter(|path| path.is_file())
        .map(|path| (path.clone(), fs::read(path).unwrap()))
        .collect();
    files.sort();
    files
}

#[test]
fn recover_finds_all_that_is_not_over_and_one_bad_file_blocks_no_other() {
    let (at, folder) = folder("choose");
    let name = |request_id| Name {
        user: 1000,
        request_id,
    };
    let path = |n| at.join(name(n).text());
    let all = rest();
    let make = |n, upto: usize| {
        let mut file = folder.begin(opened(n)).unwrap();
        for entry in &all[..upto] {
            file.add(entry).unwrap();
        }
        file
    };
    drop(make(1, 5)); // Not settled.
    drop(make(2, 8)); // Settled, and two messages not delivered.
    make(3, 10).cut_down().unwrap(); // Over.
    let running = make(4, 5);
    drop(make(5, 5));
    let mut bytes = fs::read(path(5)).unwrap();
    bytes[100] ^= 1;
    fs::write(path(5), bytes).unwrap();
    fs::write(path(6), "").unwrap();
    // One bit of a version, which must not look like another version.
    drop(make(10, 5));
    let mut bytes = fs::read(path(10)).unwrap();
    bytes[11] ^= 2;
    fs::write(path(10), bytes).unwrap();
    fs::create_dir(path(7)).unwrap();
    // It leads to a good file of that very launch, in another folder.
    let elsewhere = at.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    drop(Folder::open(&elsewhere).unwrap().begin(opened(8)).unwrap());
    symlink(elsewhere.join(name(8).text()), path(8)).unwrap();
    rustix::fs::mkfifoat(rustix::fs::CWD, path(9), rustix::fs::Mode::RUSR).unwrap();
    fs::write(at.join("notes.txt"), "not ours").unwrap();
    let before = picture(&at);

    let choice = folder.choose().unwrap();
    let wanted: Vec<Name> = [1, 2, 4, 5, 6, 7, 8, 9, 10].map(name).into();
    assert_eq!(choice.work, wanted);
    assert_eq!(choice.strange, ["elsewhere", "notes.txt"]);
    let found: Vec<char> = choice
        .work
        .into_iter()
        .map(|name| match folder.take(name) {
            Taken::Open(_) => 'o',
            Taken::Running => 'r',
            Taken::Fault(Fault::Damaged { .. }) => 'd',
            Taken::Failed(_) => 'f',
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(found, ['o', 'o', 'r', 'd', 'd', 'f', 'f', 'f', 'd']);
    drop(running);
    assert_eq!(picture(&at), before);

    // One file of another version, even of a launch that runs or is over.
    for (n, over) in [(1, false), (3, true)] {
        let good = fs::read(path(n)).unwrap();
        let mut other = good.clone();
        other[8..12].copy_from_slice(&2_u32.to_be_bytes());
        other[12..16].copy_from_slice(&(!2_u32).to_be_bytes());
        fs::write(path(n), &other).unwrap();
        let _held = (!over).then(|| fs::File::open(path(n)).unwrap());
        if let Some(held) = &_held {
            held.try_lock().unwrap();
        }
        let before = picture(&at);
        let stopped = folder.choose().unwrap_err();
        assert!(matches!(stopped, Stopped::Version(v, 2) if v == name(n)));
        assert_eq!(picture(&at), before);
        fs::write(path(n), good).unwrap();
    }
    fs::remove_dir_all(at).unwrap();
}

/// A disk in memory that fails at one call and notes them all.
#[derive(Default)]
struct Shaky {
    bytes: RefCell<Vec<u8>>,
    log: RefCell<Vec<&'static str>>,
    /// Which call fails, counted from now, and how much of a write is kept then.
    fails: Cell<Option<(usize, usize)>>,
}

impl Shaky {
    fn fails_now(&self, what: &'static str) -> Option<usize> {
        self.log.borrow_mut().push(what);
        match self.fails.take() {
            Some((0, kept)) => Some(kept),
            other => {
                self.fails.set(other.map(|(n, kept)| (n - 1, kept)));
                None
            }
        }
    }
}

fn full() -> io::Error {
    io::ErrorKind::StorageFull.into()
}

impl Disk for &Shaky {
    fn put(&self, new: &[u8], at: u64) -> io::Result<()> {
        let fails = self.fails_now("put");
        let new = &new[..fails.unwrap_or(new.len()).min(new.len())];
        let mut bytes = self.bytes.borrow_mut();
        let (at, end) = (at as usize, at as usize + new.len());
        let length = bytes.len().max(end);
        bytes.resize(length, 0);
        bytes[at..end].copy_from_slice(new);
        fails.map_or(Ok(()), |_| Err(full()))
    }

    fn cut(&self, length: u64) -> io::Result<()> {
        if self.fails_now("cut").is_some() {
            return Err(full());
        }
        self.bytes.borrow_mut().truncate(length as usize);
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        self.fails_now("sync").map_or(Ok(()), |_| Err(full()))
    }
}

/// A launch whose first entry is on the shaky disk.
fn on(disk: &Shaky) -> LaunchFile<&Shaky> {
    let (bytes, states) = whole(&format!("shaky-{:?}", std::thread::current().id()));
    let (end, state) = states[0].clone();
    *disk.bytes.borrow_mut() = bytes[..end].to_vec();
    LaunchFile::new(disk, state, after(&bytes, end))
}

#[test]
fn a_step_is_only_announced_once_it_is_on_disk() {
    let disk = Shaky::default();
    let mut file = on(&disk);
    let all = rest();
    file.add(&all[0]).unwrap();
    // Whatever a death left behind goes first.
    assert_eq!(*disk.log.borrow(), ["cut", "sync", "put", "sync"]);
    disk.log.borrow_mut().clear();
    for entry in &all[1..] {
        file.add(entry).unwrap();
    }
    assert_eq!(*disk.log.borrow(), ["put", "sync"].repeat(9));
    disk.log.borrow_mut().clear();
    file.cut_down().unwrap();
    // The header alone says that it is over, so it has to be there before the cut.
    assert_eq!(*disk.log.borrow(), ["put", "sync", "cut", "sync"]);
    assert_eq!(
        read(&disk.bytes.borrow(), NAME),
        Ok(Content::Over {
            fate: Fate::Ran(Ending::Unknown),
            whole: false
        })
    );
}

#[test]
fn a_write_that_failed_is_removed_before_the_next() {
    let all = rest();
    for kept in [0, 1, 7, 8, 20, 60] {
        let disk = Shaky::default();
        let mut file = on(&disk);
        file.add(&all[0]).unwrap();
        let state = file.state().clone();
        disk.fails.set(Some((0, kept)));
        assert!(file.add(&all[1]).is_err());
        assert_eq!(*file.state(), state, "the step was not announced");
        // There is room again.
        file.add(&all[1]).unwrap();
        let state = Box::new(file.state().clone());
        let bytes = disk.bytes.borrow();
        let next = after(&bytes, bytes.len());
        assert_eq!(read(&bytes, NAME), Ok(Content::Open { state, next }));
    }
}

/// After a sync that failed, the next one can succeed although bytes were lost. So
/// this holder never announces anything again.
#[test]
fn nothing_is_announced_after_a_lost_write() {
    let all = rest();
    let disk = Shaky::default();
    let mut file = on(&disk);
    file.add(&all[0]).unwrap();
    disk.fails.set(Some((1, 0)));
    assert!(file.add(&all[1]).is_err());
    let calls = disk.log.borrow().len();
    assert!(file.add(&all[1]).is_err());
    assert_eq!(disk.log.borrow().len(), calls, "it tried");
}

/// What the disk holds for the file, whatever its length is.
fn held(at: &std::path::Path) -> u64 {
    fs::metadata(at.join(NAME.text())).unwrap().blocks() * 512
}

/// SEC-RES-004: a launch gets the disk that its file may need before anything
/// runs, and keeps it until it is over, so that a disk that fills up meanwhile
/// does not keep its end from being written.
#[test]
fn a_launch_keeps_the_disk_that_its_file_may_need_until_it_is_over() {
    let (at, launches) = folder("reserve");
    let mut file = launches.begin(opened(NAME.request_id)).unwrap();
    assert!(held(&at) >= RESERVE);
    file.add(&says(1, Kind::SessionStarted)).unwrap();
    assert!(held(&at) >= RESERVE);
    drop(file);

    // The next holder writes without giving any of it back.
    let mut file = open(launches.take(NAME));
    file.add(&Entry::Delivered(1)).unwrap();
    assert!(held(&at) >= RESERVE);
    drop(file);

    // Also when it first has to remove an entry that was cut off.
    let whole = fs::metadata(at.join(NAME.text())).unwrap().len();
    let mut torn = OpenOptions::new()
        .append(true)
        .open(at.join(NAME.text()))
        .unwrap();
    torn.write_all(&[0]).unwrap();
    drop(torn);
    let mut file = open(launches.take(NAME));
    file.add(&Entry::Settled).unwrap();
    assert!(held(&at) >= RESERVE);
    assert!(fs::metadata(at.join(NAME.text())).unwrap().len() > whole);

    file.add(&says(2, Kind::SessionClosed)).unwrap();
    file.add(&Entry::Delivered(2)).unwrap();
    file.cut_down().unwrap();
    assert!(held(&at) < RESERVE / 4, "{}", held(&at));
}

/// SEC-RES-004: setting a file's length to what it is would give back what is
/// set aside for it. A write that fails can leave the file as long as it was, and
/// on a disk that is full by then the launch would lose the room for its end.
#[test]
fn a_cut_to_the_length_that_a_file_has_gives_nothing_back() {
    let (at, launches) = folder("same-length");
    drop(launches.begin(opened(NAME.request_id)).unwrap());
    let path = at.join(NAME.text());
    let there = OpenOptions::new().write(true).open(path).unwrap();
    Disk::cut(&there, there.metadata().unwrap().len()).unwrap();
    assert!(held(&at) >= RESERVE, "{}", held(&at));
}

/// A disk that has not so much free starts nothing. It is stood in for by asking
/// for more than any disk has.
#[test]
fn a_launch_whose_disk_cannot_be_set_aside_has_no_file() {
    let (at, launches) = folder("full");
    let launches = launches.reserving(1 << 60);
    let begun = launches.begin(opened(NAME.request_id));
    assert!(matches!(begun, Err(NotBegun::Failed(_))), "{begun:?}");
    assert!(!at.join(NAME.text()).exists());
}

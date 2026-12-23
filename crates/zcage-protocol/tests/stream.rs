//! SEC-PLAT-004 and SEC-ISO-005: what the input stream carries, and what it
//! refuses.

use std::collections::BTreeSet;
use std::io::{self, Read};
use zcage_protocol::stream::{
    Caps, NAME_MAX, Name, NotSent, Refused, Sender, Sink, TARGET_MAX, Target, receive,
};

const CAPS: Caps = Caps {
    entries: 8,
    depth: 3,
    bytes: 20_000,
};

/// Keeps what it was told, by full path. Like the real writer, it refuses an
/// entry that exists.
#[derive(Default)]
struct Tree {
    at: Vec<String>,
    made: BTreeSet<String>,
    open: Option<(String, u64, Vec<u8>)>,
    log: Vec<String>,
}

impl Tree {
    fn make(&mut self, name: Name) -> Result<String, &'static str> {
        assert!(self.open.is_none(), "an entry inside a file");
        let mut path = self.at.clone();
        path.push(String::from_utf8_lossy(name.as_bytes()).into_owned());
        let path = path.join("/");
        if self.made.insert(path.clone()) {
            Ok(path)
        } else {
            Err("exists")
        }
    }
}

impl Sink for Tree {
    type Error = &'static str;

    fn enter(&mut self, name: Name) -> Result<(), Self::Error> {
        let path = self.make(name)?;
        self.log.push(format!("{path}/"));
        self.at
            .push(String::from_utf8_lossy(name.as_bytes()).into_owned());
        Ok(())
    }

    fn leave(&mut self) -> Result<(), Self::Error> {
        self.at.pop().map(|_| ()).ok_or("left the copy")
    }

    fn file(&mut self, name: Name, executable: bool, size: u64) -> Result<(), Self::Error> {
        let path = self.make(name)?;
        let mark = if executable { "*" } else { "" };
        self.open = Some((format!("{path}{mark}"), size, Vec::new()));
        Ok(())
    }

    fn content(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.open.as_mut().ok_or("no file")?.2.extend(bytes);
        Ok(())
    }

    fn file_done(&mut self) -> Result<(), Self::Error> {
        let (path, size, content) = self.open.take().ok_or("no file")?;
        assert_eq!(content.len() as u64, size);
        let digest: u64 = content.iter().map(|&b| u64::from(b)).sum();
        self.log.push(format!("{path} {size} {digest}"));
        Ok(())
    }

    fn link(&mut self, name: Name, target: Target) -> Result<(), Self::Error> {
        let path = self.make(name)?;
        let target = String::from_utf8_lossy(target.as_bytes()).into_owned();
        self.log.push(format!("{path} -> {target}"));
        Ok(())
    }
}

type Outcome = Result<Vec<String>, Refused<&'static str>>;

fn read(stream: &[u8]) -> Outcome {
    let mut tree = Tree::default();
    receive(&mut &stream[..], CAPS, &mut tree).map(|()| tree.log)
}

fn refusal(stream: &[u8]) -> Refused<&'static str> {
    read(stream).expect_err("the stream was accepted")
}

fn name(text: &str) -> Name<'_> {
    Name::new(text.as_bytes()).unwrap()
}

fn text(bytes: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend(bytes);
    out
}

fn enter(name: &[u8]) -> Vec<u8> {
    [&[1][..], &text(name)].concat()
}

fn file(name: &[u8], size: u64, content: &[u8]) -> Vec<u8> {
    [&[2][..], &text(name), &[0], &size.to_be_bytes(), content].concat()
}

fn link(name: &[u8], target: &[u8]) -> Vec<u8> {
    [&[3][..], &text(name), &text(target)].concat()
}

const LEAVE: &[u8] = &[4];
const END: &[u8] = &[5];

/// A folder with a file, an empty file, a link and an empty folder.
fn good() -> Vec<u8> {
    let mut s = Sender::new(Vec::new());
    s.enter(name("in")).unwrap();
    s.file(name("a"), false, 3, &mut &b"abc"[..], || true)
        .unwrap();
    s.file(name("run"), true, 0, &mut io::empty(), || true)
        .unwrap();
    s.link(name("up"), Target::new(b"../../etc").unwrap())
        .unwrap();
    s.enter(name("empty")).unwrap();
    s.leave().unwrap();
    s.leave().unwrap();
    s.end().unwrap()
}

#[test]
fn a_folder_arrives_whole() {
    assert_eq!(
        read(&good()).unwrap(),
        [
            "in/",
            "in/a 3 294",
            "in/run* 0 0",
            "in/up -> ../../etc",
            "in/empty/"
        ]
    );
}

#[test]
fn a_file_larger_than_one_piece_arrives_whole() {
    let content = vec![1u8; 20_000];
    let mut s = Sender::new(Vec::new());
    s.file(name("big"), false, 20_000, &mut &content[..], || true)
        .unwrap();
    assert_eq!(read(&s.end().unwrap()).unwrap(), ["big 20000 20000"]);
}

#[test]
fn a_name_is_never_a_path() {
    let long = vec![b'a'; NAME_MAX + 1];
    for bad in [
        &b""[..],
        b".",
        b"..",
        b"/",
        b"/etc",
        b"a/b",
        b"../a",
        b"a\0",
        &long,
    ] {
        assert_eq!(Name::new(bad), None, "{bad:?}");
        for entry in [enter(bad), file(bad, 0, b"\x01"), link(bad, b"t")] {
            let got = refusal(&[&entry, END].concat());
            assert_eq!(got, Refused::BadName, "{bad:?}");
        }
    }
    // Legal on Linux, however odd. They stay bytes.
    for odd in [&b"..."[..], b".git", b" ", b"-rf", b"\xff\n", &long[1..]] {
        assert!(Name::new(odd).is_some(), "{odd:?}");
    }
}

#[test]
fn a_link_target_is_checked() {
    let long = vec![b'a'; TARGET_MAX + 1];
    for bad in [&b""[..], b"a\0b", &long] {
        assert_eq!(refusal(&link(b"l", bad)), Refused::BadTarget);
    }
    let longest = [&link(b"l", &long[1..])[..], END].concat();
    assert!(read(&longest).is_ok());
}

#[test]
fn nothing_goes_through_a_link() {
    // The only way into `l` is to enter it, and that makes it anew.
    let stream = [
        &link(b"l", b"/etc")[..],
        &enter(b"l"),
        &file(b"x", 0, b"\x01"),
    ]
    .concat();
    assert_eq!(refusal(&stream), Refused::Sink("exists"));
}

#[test]
fn a_repeated_name_is_refused() {
    let twice = [file(b"a", 0, b"\x01"), file(b"a", 0, b"\x01")].concat();
    assert_eq!(refusal(&twice), Refused::Sink("exists"));
}

#[test]
fn a_stream_stays_inside_and_ends_once() {
    assert_eq!(refusal(LEAVE), Refused::LeftTooFar);
    let too_far = [&enter(b"a")[..], LEAVE, LEAVE].concat();
    assert_eq!(refusal(&too_far), Refused::LeftTooFar);
    assert_eq!(
        refusal(&[&enter(b"a")[..], END].concat()),
        Refused::EndedInside
    );
    assert_eq!(refusal(&[END, END].concat()), Refused::AfterEnd);
    for kind in [0, 6, 255] {
        assert_eq!(refusal(&[kind]), Refused::UnknownKind(kind));
    }
}

#[test]
fn the_caps_hold_at_their_edges() {
    let files = |n: usize| -> Vec<u8> {
        (0..n)
            .flat_map(|i| file(i.to_string().as_bytes(), 0, b"\x01"))
            .collect()
    };
    assert!(read(&[&files(8)[..], END].concat()).is_ok());
    assert_eq!(refusal(&files(9)), Refused::TooManyEntries);
    // Folders and links count too, and the refused entry is not made.
    for ninth in [enter(b"x"), link(b"x", b"t")] {
        assert_eq!(
            refusal(&[files(8), ninth].concat()),
            Refused::TooManyEntries
        );
    }
    let folders = [enter(b"d"), LEAVE.to_vec()].concat();
    let mixed: Vec<u8> = (0..9)
        .flat_map(|i| {
            let mut f = folders.clone();
            f[3] = b'a' + i;
            f
        })
        .collect();
    assert_eq!(refusal(&mixed), Refused::TooManyEntries);

    let nested = |n: usize| [enter(b"d").repeat(n), LEAVE.repeat(n), END.to_vec()].concat();
    assert!(read(&nested(3)).is_ok());
    assert_eq!(refusal(&nested(4)), Refused::TooDeep);

    // The second size takes the total over. Its content is never asked for.
    let first = [file(b"a", 19_999, &[0; 19_999]), vec![1]].concat();
    assert!(read(&[&first[..], &file(b"b", 1, b"x\x01"), END].concat()).is_ok());
    assert_eq!(
        refusal(&[first, file(b"b", 2, b"")].concat()),
        Refused::TooLarge
    );
    assert_eq!(refusal(&file(b"a", u64::MAX, b"")), Refused::TooLarge);
}

#[test]
fn a_file_must_be_confirmed() {
    for mark in [0, 2, 255] {
        assert_eq!(refusal(&file(b"a", 1, &[b'x', mark])), Refused::Changed);
    }
    let mut bad_flag = file(b"a", 0, b"\x01");
    bad_flag[4] = 2;
    assert_eq!(refusal(&bad_flag), Refused::BadFlag);
}

#[test]
fn every_cut_is_refused() {
    let whole = good();
    for cut in 0..whole.len() {
        assert_eq!(refusal(&whole[..cut]), Refused::CutShort, "cut at {cut}");
    }
}

#[test]
fn a_changed_byte_never_escapes_or_panics() {
    // `Tree` fails the test if it is told anything out of order, and `leave`
    // fails if the stream climbs out.
    let whole = good();
    for at in 0..whole.len() {
        for value in 0..=255 {
            let mut changed = whole.clone();
            changed[at] = value;
            assert_ne!(read(&changed), Err(Refused::Sink("left the copy")));
        }
    }
}

#[test]
fn a_file_that_changed_leaves_an_unfinished_stream() {
    let send = |size, content: &[u8], same| {
        let mut out = Vec::new();
        let mut s = Sender::new(&mut out);
        let sent = s.file(name("a"), false, size, &mut &content[..], || same);
        assert!(matches!(sent, Err(NotSent::Changed)));
        out
    };
    // Shorter, longer, and the same length with other facts.
    for stream in [
        send(4, b"abc", true),
        send(2, b"abc", true),
        send(3, b"abc", false),
    ] {
        assert_eq!(refusal(&stream), Refused::CutShort);
    }
}

#[test]
fn a_failed_read_is_not_an_end() {
    struct Fails;
    impl Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }
    let unreadable = Refused::Unreadable(io::ErrorKind::ConnectionReset);
    // Also after `end`, where the end of the input has to be seen.
    let got = receive(&mut END.chain(Fails), CAPS, &mut Tree::default());
    assert_eq!(got, Err(unreadable));

    let mut s = Sender::new(Vec::new());
    let sent = s.file(name("a"), false, 1, &mut Fails, || true);
    assert!(matches!(sent, Err(NotSent::Read(_))));
}

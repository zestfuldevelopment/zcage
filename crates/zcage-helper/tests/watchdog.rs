//! SEC-RES-002: the helper reports only while its main loop looks at something.
#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_helper::watchdog::Watchdog;

const LIMIT: Duration = Duration::from_millis(300);

/// A stand-in for systemd.
fn systemd(name: &str) -> (PathBuf, UnixDatagram) {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_file(&path);
    let socket = UnixDatagram::bind(&path).unwrap();
    socket.set_nonblocking(true).unwrap();
    (path, socket)
}

fn heard(socket: &UnixDatagram) -> Vec<String> {
    let mut all = Vec::new();
    let mut space = [0; 100];
    while let Ok(n) = socket.recv(&mut space) {
        all.push(String::from_utf8(space[..n].to_vec()).unwrap());
    }
    all
}

fn environment(path: &str) -> impl Fn(&str) -> Option<OsString> {
    move |name| match name {
        "NOTIFY_SOCKET" => Some(path.into()),
        "WATCHDOG_PID" => Some("77".into()),
        "WATCHDOG_USEC" => Some("300000".into()),
        _ => None,
    }
}

#[test]
fn it_reports_while_it_looks_and_only_then() {
    let (path, socket) = systemd("w-looks");
    let mut watchdog = Watchdog::new(environment(path.to_str().unwrap()), 77, LIMIT).unwrap();
    assert!(heard(&socket).is_empty());
    watchdog.ready().unwrap();
    assert_eq!(heard(&socket), ["READY=1"]);

    // It waits longer than the limit, and at no time is a report overdue.
    let until = Instant::now() + LIMIT * 2;
    let mut last = Instant::now();
    let mut reports = 0;
    let found: Option<()> = watchdog
        .until(until, || {
            for word in heard(&socket) {
                assert_eq!(word, "WATCHDOG=1");
                reports += 1;
                last = Instant::now();
            }
            assert!(last.elapsed() < LIMIT);
            Ok(None)
        })
        .unwrap();
    assert_eq!(found, None);
    // Not at every look, which would be about 120.
    assert!((4..=13).contains(&reports), "{reports}");

    // It does something else. Nobody reports for it.
    heard(&socket);
    sleep(LIMIT);
    assert!(heard(&socket).is_empty());
    // A look that hangs or fails is not reported either.
    let mut hangs = 0;
    let failed = watchdog.until::<()>(until, || {
        sleep(LIMIT);
        hangs += heard(&socket).len();
        Err(io::ErrorKind::Other.into())
    });
    assert!(failed.is_err());
    assert_eq!((hangs, heard(&socket).len()), (0, 0));
}

#[test]
fn what_is_found_is_given_back_even_after_the_deadline() {
    let (path, _socket) = systemd("w-found");
    let mut watchdog = Watchdog::new(environment(path.to_str().unwrap()), 77, LIMIT).unwrap();
    let past = Instant::now();
    assert_eq!(watchdog.until(past, || Ok(Some(5))).unwrap(), Some(5));
    let mut looks = 0;
    let found = watchdog.until(past + LIMIT, || {
        looks += 1;
        Ok((looks == 3).then_some("third"))
    });
    assert_eq!(found.unwrap(), Some("third"));
}

#[test]
fn a_systemd_that_takes_nothing_does_not_hold_the_helper_up() {
    let (path, _socket) = systemd("w-full");
    let mut watchdog = Watchdog::new(environment(path.to_str().unwrap()), 77, LIMIT).unwrap();
    // Until its queue is full.
    while watchdog.ready().is_ok() {}
    let since = Instant::now();
    let found: Option<()> = watchdog.until(since + LIMIT, || Ok(None)).unwrap();
    assert_eq!(found, None);
    assert!(since.elapsed() < LIMIT * 3);
}

#[test]
fn without_a_watchdog_of_its_own_it_does_not_start() {
    let (path, _socket) = systemd("w-none");
    let path = path.to_str().unwrap();
    // The same socket by a relative path, which would depend on the folder.
    let up = std::env::current_dir().unwrap().components().count() - 1;
    let relative = "../".repeat(up) + &path[1..];
    assert!(fs::exists(&relative).unwrap());
    let refused = Watchdog::new(environment(&relative), 77, LIMIT).err();
    assert_eq!(refused.unwrap().name(), "no_notify_socket");
    let with = |changed: &'static str, value: Option<&'static str>| {
        let usual = environment(path);
        let variable = move |name: &str| match name == changed {
            true => value.map(OsString::from),
            false => usual(name),
        };
        Watchdog::new(variable, 77, LIMIT).err().map(|e| e.name())
    };
    assert_eq!(with("", None), None);
    for (name, value, wanted) in [
        ("WATCHDOG_PID", None, "no_watchdog"),
        ("WATCHDOG_PID", Some("78"), "no_watchdog"),
        ("WATCHDOG_USEC", None, "no_watchdog"),
        ("WATCHDOG_USEC", Some("0"), "other_watchdog_limit"),
        ("WATCHDOG_USEC", Some("300001"), "other_watchdog_limit"),
        ("WATCHDOG_USEC", Some("30000000"), "other_watchdog_limit"),
        ("NOTIFY_SOCKET", None, "no_notify_socket"),
        ("NOTIFY_SOCKET", Some("notify"), "no_notify_socket"),
        (
            "NOTIFY_SOCKET",
            Some("/nonexistent/notify"),
            "no_notify_socket",
        ),
    ] {
        assert_eq!(with(name, value), Some(wanted), "{name}={value:?}");
    }
}

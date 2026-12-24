//! SEC-AUD-002: a connection that has ended holds no file descriptor, without
//! another connection having to come. Alone in its file, because it counts the
//! descriptors of the whole process.
#![cfg(unix)]

use std::fs;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::{Duration, Instant};
use zcage_audit_collector::evidence::{Evidence, Files, Keys};
use zcage_audit_collector::service::{Limits, Sockets, UserOf, start};
use zcage_audit_store::Store;
use zcage_protocol::message::Label;
use zcage_protocol::message::audit::{Answer, Connection, Event, Said};

fn open_descriptors() -> usize {
    fs::read_dir("/dev/fd").unwrap().count()
}

#[test]
fn an_ended_connection_holds_no_descriptor() {
    let folder = std::env::temp_dir().join(format!("zc-d-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir(&folder).unwrap();
    Store::init(&folder.join("s")).unwrap();
    Files::init(&folder.join("ev")).unwrap();
    Keys::init(&folder.join("keys")).unwrap();
    let helper = folder.join("h");
    let sockets = Sockets {
        helper: UnixListener::bind(&helper).unwrap(),
        launcher: UnixListener::bind(folder.join("l")).unwrap(),
    };
    let user_of: UserOf = Box::new(|_| Ok(0));
    let host = Label::new("host-fixture").unwrap();
    let running = start(
        &folder.join("s"),
        Evidence::at(
            &folder.join("ev"),
            &folder.join("keys"),
            &folder.join("audit.json"),
        ),
        sockets,
        host,
        user_of,
        Limits::default(),
    )
    .unwrap();

    let connect = |n: u128| {
        let mut stream = UnixStream::connect(&helper).unwrap();
        let said = Said {
            event_id: n,
            epoch: n,
            sequence: 1,
            at: Duration::from_secs(1_767_225_600),
            event: Event::SessionStarted,
        };
        let answer = Connection::open(&mut stream).unwrap().tell(&said);
        assert_eq!(answer.unwrap(), Answer::Kept);
        stream
    };
    // The first record makes the store's segment, which stays open.
    drop(connect(1));
    thread::sleep(Duration::from_millis(500));
    let before = open_descriptors();
    let held: Vec<_> = (2..34).map(connect).collect();
    // Two for the collector and one for this end of each.
    assert_eq!(open_descriptors(), before + 3 * held.len());
    drop(held);
    let begun = Instant::now();
    while open_descriptors() != before {
        let left = open_descriptors();
        assert!(begun.elapsed() < Duration::from_secs(30), "{left} {before}");
        thread::sleep(Duration::from_millis(50));
    }
    running.stop().unwrap();
    fs::remove_dir_all(&folder).unwrap();
}

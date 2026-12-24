//! SEC-RES-002, SEC-ISO-005: no limit is shorter than what can happen inside it,
//! and a socket is given up at its deadline.

use std::time::Duration;
use zcage_protocol::time::*;

#[test]
fn each_limit_is_longer_than_everything_inside_it() {
    let table: &[(&str, Duration, &[Duration])] = &[
        // The sandbox and the writer are ended, one after the other. Each has a mount.
        ("CLEAN", CLEAN, &[EMPTY, DELETE, UNMOUNT, EMPTY, UNMOUNT]),
        ("TO_GREETING", TO_GREETING, &[GREETING]),
        // Two waits for the collector: for the room, and for the start of the
        // session, a second room included if it restarted. And the last words if
        // the launch ends there.
        (
            "TO_INPUT",
            TO_INPUT,
            &[MESSAGE, RECORD, OTHER, RECORD, RECORD, CLEAN],
        ),
        (
            "TO_READY",
            TO_READY,
            // The writer's group is ended before the copies are sealed.
            // And two waits for the collector: for the intent, and the last words
            // if it is refused after them.
            &[
                COPY, EMPTY, CREATE, READY, QUESTION, OTHER, CLEAN, RECORD, RECORD,
            ],
        ),
        // One of the first two: it ends by itself, or is ended at its limit.
        // With the word of the start and the last words.
        (
            "AFTER_TASK",
            AFTER_TASK,
            &[NOTE, GONE, EMPTY, OTHER, CLEAN, RECORD],
        ),
        // The longest waits in which the helper cannot report.
        ("WATCHDOG", WATCHDOG, &[REPORT, MESSAGE, ANSWER]),
        ("TO_ANSWER", TO_ANSWER, &[MESSAGE, ANSWER]),
        // `settle` ends the groups and hands over the last record.
        ("STOP", STOP, &[EMPTY, RECORD, OTHER]),
        // The last launch that `recover` begins has all of that too.
        // And then tells the collector that the old rooms are free.
        (
            "RECOVERED",
            RECOVERED,
            &[RECOVER, EMPTY, RECORD, OTHER, RECORD],
        ),
        (
            "RUN",
            RUN,
            &[GREETING, TO_INPUT, TO_READY, TASK, AFTER_TASK],
        ),
    ];
    for (name, outer, inside) in table {
        let sum: Duration = inside.iter().sum();
        assert!(*outer > sum, "{name} is {outer:?}, and inside is {sum:?}");
    }
}

#[cfg(unix)]
mod sockets {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::thread::{sleep, spawn};
    use std::time::Instant;

    const SHORT: Duration = Duration::from_millis(300);

    #[test]
    fn a_slow_sender_does_not_move_the_deadline() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let sender = spawn(move || {
            while theirs.write_all(b"x").is_ok() {
                sleep(SHORT / 10);
            }
        });
        let since = Instant::now();
        let mut whole = [0; 1000];
        let read = Until::new(&ours, since + SHORT).read_exact(&mut whole);
        assert!(read.is_err());
        assert!(since.elapsed() < SHORT * 5, "{:?}", since.elapsed());
        drop(ours);
        sender.join().unwrap();
    }

    #[test]
    fn a_side_that_takes_nothing_is_given_up() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let since = Instant::now();
        let sent = Until::new(&ours, since + SHORT).write_all(&vec![0; 8 << 20]);
        assert!(sent.is_err());
        assert!(since.elapsed() < SHORT * 5, "{:?}", since.elapsed());
        // Afterwards nothing is even tried.
        assert!(Until::new(&ours, since).read(&mut [0]).is_err());
    }
}

//! SEC-RES-002, SEC-ISO-005: no limit is shorter than what can happen inside it,
//! and a socket is given up at its deadline.

use std::time::Duration;
use zcage_protocol::time::*;

/// What a helper does from the order to its request for the input. First the launches
/// of others that nobody has settled, then the lock of the slots. Then two or three waits
/// for the collector: for the room, and for the start of the session, a second room
/// included if it restarted.
const INPUT: &[Duration] = &[
    MESSAGE, OTHERS, EMPTY, RECORD, MESSAGE, RECORD, OTHER, RECORD, RECORD,
];
/// From there until everything is ready. The writer's group is ended before the copies
/// are sealed. And two waits for the collector: for the intent, and the last words if it
/// is refused after them.
const PREPARE: &[Duration] = &[COPY, EMPTY, CREATE, READY, QUESTION, OTHER, RECORD, RECORD];
/// After the task. One of the first two: it ends by itself, or is ended at its limit.
/// With the word of the start and the last words.
const FINISH: &[Duration] = &[NOTE, GONE, EMPTY, OTHER, RECORD];
/// Any of these can end in the cleanup. If the helper hangs at the end of that, systemd
/// kills it and settles the launch, and only then the connection ends.
const LOST: &[Duration] = &[CLEAN, WATCHDOG, STOP];

#[test]
fn each_limit_is_longer_than_everything_inside_it() {
    let table: &[(&str, Duration, &[Duration])] = &[
        // The sandbox and the writer are ended, one after the other. Each has a mount.
        ("CLEAN", CLEAN, &[EMPTY, DELETE, UNMOUNT, EMPTY, UNMOUNT]),
        ("TO_GREETING", TO_GREETING, &[GREETING]),
        ("TO_INPUT", TO_INPUT, &[INPUT, LOST].concat()),
        ("TO_READY", TO_READY, &[PREPARE, LOST].concat()),
        ("AFTER_TASK", AFTER_TASK, &[FINISH, LOST].concat()),
        // The longest waits in which the helper cannot report.
        ("WATCHDOG", WATCHDOG, &[REPORT, MESSAGE, ANSWER]),
        ("WATCHDOG", WATCHDOG, &[REPORT, GREETING, MESSAGE]),
        // The last words, and then the answer to the launcher.
        ("WATCHDOG", WATCHDOG, &[REPORT, RECORD, MESSAGE]),
        // The start of the session, with a second room after a restart of the collector.
        ("WATCHDOG", WATCHDOG, &[REPORT, RECORD, RECORD]),
        // One launch of others. It has to report before each.
        ("WATCHDOG", WATCHDOG, &[REPORT, EMPTY, RECORD]),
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
            &[&[GREETING], INPUT, PREPARE, &[TASK], FINISH, &[CLEAN]].concat(),
        ),
    ];
    for (name, outer, inside) in table {
        let sum: Duration = inside.iter().sum();
        assert!(*outer > sum, "{name} is {outer:?}, and inside is {sum:?}");
    }
}

/// After the launcher's exit, if nothing hangs but a collector that only listens. **Whoever
/// started zcage is promised that nothing is left 10 seconds later.**
#[test]
fn a_collector_that_does_not_answer_keeps_no_launch_for_10_seconds() {
    let most = Duration::from_secs(10);
    let busy = Duration::from_secs(1);
    for after in [
        // The launcher has its answer, and the helper has nothing more to do.
        &[RECORD_SETTLED][..],
        // It is killed while the word of the start is sent.
        &[NOTE, RECORD_UNHEARD, RECORD_SETTLED],
        // The helper is killed, and the launcher hears of it only after all of this.
        &[RECORD_SETTLED],
    ] {
        let sum: Duration = after.iter().sum();
        assert!(sum + busy < most, "{sum:?}");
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

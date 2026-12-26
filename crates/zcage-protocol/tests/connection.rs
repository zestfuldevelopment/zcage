//! SEC-AUD-005: after an error a connection is not used again, so a late answer
//! is never taken for the next message's.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::time::Duration;
use zcage_protocol::message::audit::{Answer, Connection, Event, Said, Why, encode_answer};
use zcage_protocol::message::{Unread, VERSION, write_greeting};

/// A collector's side that does what the test lists.
#[derive(Default)]
struct Peer {
    /// What each read gets. `None`: the time limit passes first.
    reads: VecDeque<Option<Vec<u8>>>,
    write_fails: bool,
    written: Vec<u8>,
}

impl Read for Peer {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let Some(next) = self.reads.pop_front() else {
            return Ok(0);
        };
        let Some(mut bytes) = next else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let n = bytes.len().min(into.len());
        into[..n].copy_from_slice(&bytes[..n]);
        let rest = bytes.split_off(n);
        if !rest.is_empty() {
            self.reads.push_front(Some(rest));
        }
        Ok(n)
    }
}

impl Write for Peer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.write_fails {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.written.extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn said(sequence: u64) -> Said {
    Said {
        event_id: u128::from(sequence),
        epoch: 0x900,
        sequence,
        at: Duration::from_secs(1),
        // A session starts with its first message and no other.
        event: match sequence {
            1 => Event::SessionStarted,
            _ => Event::SessionClosed,
        },
    }
}

fn greeting() -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    write_greeting(&mut bytes).unwrap();
    Some(bytes)
}

fn kept() -> Option<Vec<u8>> {
    Some(encode_answer(Answer::Kept))
}

#[test]
fn a_late_answer_is_not_the_next_messages() {
    let mut peer = Peer {
        reads: [greeting(), None, kept()].into(),
        ..Peer::default()
    };
    let mut connection = Connection::open(&mut peer).unwrap();
    assert!(connection.tell(&said(1)).is_err());
    assert!(!connection.is_open());
    let refused = connection.tell(&said(2)).unwrap_err();
    assert_eq!(refused.to_string(), "this connection was given up");
    // The answer to the first is still unread, and the second was never sent.
    assert_eq!(peer.reads.len(), 1);
    let sent = peer.written.len();
    let mut one = Peer {
        reads: [greeting(), kept()].into(),
        ..Peer::default()
    };
    Connection::open(&mut one).unwrap().tell(&said(1)).unwrap();
    assert_eq!(sent, one.written.len());
}

#[test]
fn a_connection_that_answers_goes_on() {
    let mut peer = Peer {
        reads: [greeting(), kept(), Some(encode_answer(Answer::Conflicting))].into(),
        ..Peer::default()
    };
    let mut connection = Connection::open(&mut peer).unwrap();
    assert_eq!(connection.tell(&said(1)).unwrap(), Answer::Kept);
    assert_eq!(connection.tell(&said(2)).unwrap(), Answer::Conflicting);
    assert!(connection.is_open());
}

/// SEC-AUD-005: nobody starts a task on a `Kept` for a message that did not
/// arrive whole.
#[test]
fn of_a_message_that_could_not_be_written_only_a_refusal_is_passed_on() {
    let refused = Answer::Refused(Why::NotRoot);
    for (answer, passed_on) in [
        (Answer::Kept, None),
        (Answer::Conflicting, None),
        (refused, Some(refused)),
    ] {
        let mut peer = Peer {
            reads: [greeting(), Some(encode_answer(answer)), kept()].into(),
            write_fails: true,
            ..Peer::default()
        };
        let mut connection = Connection::open(&mut peer).unwrap();
        assert_eq!(connection.tell(&said(1)).ok(), passed_on, "{answer:?}");
        assert!(!connection.is_open());
        assert!(connection.tell(&said(2)).is_err());
    }
}

#[test]
fn a_message_that_gets_neither_written_nor_answered_ends_the_connection() {
    let mut peer = Peer {
        reads: [greeting(), None, kept()].into(),
        write_fails: true,
        ..Peer::default()
    };
    let mut connection = Connection::open(&mut peer).unwrap();
    let failed = connection.tell(&said(1)).unwrap_err();
    assert_eq!(failed.kind(), io::ErrorKind::BrokenPipe);
    assert!(!connection.is_open());
}

#[test]
fn a_message_that_is_not_sent_leaves_the_connection() {
    let mut peer = Peer {
        reads: [greeting(), kept()].into(),
        ..Peer::default()
    };
    let mut connection = Connection::open(&mut peer).unwrap();
    // No record has the sequence number 0.
    assert!(connection.tell(&said(0)).is_err());
    assert!(connection.is_open());
    assert_eq!(connection.tell(&said(1)).unwrap(), Answer::Kept);
}

#[test]
fn a_collector_of_another_version_is_sent_nothing() {
    let of = |version: u16| Some([&b"zcage:"[..], &version.to_be_bytes()].concat());
    for (read, expected) in [
        // The one before answered a result with a short word.
        (of(VERSION - 1), Unread::Version(VERSION - 1)),
        (of(VERSION + 1), Unread::Version(VERSION + 1)),
        (Some(encode_answer(Answer::Kept)), Unread::Invalid),
        (None, Unread::Broken),
    ] {
        let mut peer = Peer {
            reads: [read, kept()].into(),
            ..Peer::default()
        };
        let opened = Connection::open(&mut peer).map(drop);
        assert_eq!(opened, Err(expected));
        assert_eq!(Some(peer.written), greeting());
    }
}

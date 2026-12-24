//! SEC-AUD-005: after an error a connection is not used again, so a late answer
//! is never taken for the next message's.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::time::Duration;
use zcage_protocol::message::audit::{Answer, Connection, Event, Said, encode_answer};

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

fn kept() -> Option<Vec<u8>> {
    Some(encode_answer(Answer::Kept))
}

#[test]
fn a_late_answer_is_not_the_next_messages() {
    let mut peer = Peer {
        reads: [None, kept()].into(),
        ..Peer::default()
    };
    let mut connection = Connection::new(&mut peer);
    assert!(connection.tell(&said(1)).is_err());
    assert!(!connection.is_open());
    let refused = connection.tell(&said(2)).unwrap_err();
    assert_eq!(refused.to_string(), "this connection was given up");
    // The answer to the first is still unread, and the second was never sent.
    assert_eq!(peer.reads.len(), 1);
    let sent = peer.written.len();
    let mut one = Peer {
        reads: [kept()].into(),
        ..Peer::default()
    };
    Connection::new(&mut one).tell(&said(1)).unwrap();
    assert_eq!(sent, one.written.len());
}

#[test]
fn a_connection_that_answers_goes_on() {
    let mut peer = Peer {
        reads: [kept(), Some(encode_answer(Answer::Conflicting))].into(),
        ..Peer::default()
    };
    let mut connection = Connection::new(&mut peer);
    assert_eq!(connection.tell(&said(1)).unwrap(), Answer::Kept);
    assert_eq!(connection.tell(&said(2)).unwrap(), Answer::Conflicting);
    assert!(connection.is_open());
}

#[test]
fn an_answer_to_a_message_that_could_not_be_written_ends_the_connection() {
    let mut peer = Peer {
        reads: [kept(), kept()].into(),
        write_fails: true,
        ..Peer::default()
    };
    let mut connection = Connection::new(&mut peer);
    assert_eq!(connection.tell(&said(1)).unwrap(), Answer::Kept);
    assert!(!connection.is_open());
    assert!(connection.tell(&said(2)).is_err());
}

#[test]
fn a_message_that_gets_neither_written_nor_answered_ends_the_connection() {
    let mut peer = Peer {
        reads: [None, kept()].into(),
        write_fails: true,
        ..Peer::default()
    };
    let mut connection = Connection::new(&mut peer);
    let failed = connection.tell(&said(1)).unwrap_err();
    assert_eq!(failed.kind(), io::ErrorKind::BrokenPipe);
    assert!(!connection.is_open());
}

#[test]
fn a_message_that_is_not_sent_leaves_the_connection() {
    let mut peer = Peer {
        reads: [kept()].into(),
        ..Peer::default()
    };
    let mut connection = Connection::new(&mut peer);
    // No record has the sequence number 0.
    assert!(connection.tell(&said(0)).is_err());
    assert!(connection.is_open());
    assert_eq!(connection.tell(&said(1)).unwrap(), Answer::Kept);
}

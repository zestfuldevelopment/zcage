//! SEC-AUD-004 and SEC-AUD-005: a user's questions of the collector and its
//! replies, and what is refused of each.

use zcage_protocol::message::Unread;
use zcage_protocol::message::audit::{
    Answer, Checked, Found, LISTED_MAX, Listed, Sent, Standing, State, Why, encode_check,
    encode_checked, encode_question, encode_reply, read, read_checked, read_reply, read_sent,
};

/// The message with `body`, and a length that fits it.
fn framed(body: &[u8]) -> Vec<u8> {
    let mut message = (body.len() as u32).to_be_bytes().to_vec();
    message.extend(body);
    message
}

fn refused<T: std::fmt::Debug>(read: Result<T, Unread>) {
    assert!(matches!(read, Err(Unread::Invalid)), "{read:?}");
}

#[test]
fn a_question_is_read_as_it_was_sent_and_holds_nothing_more() {
    let id = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef;
    let result = encode_question(id);
    let sent = read_sent(&mut result.as_slice()).unwrap();
    assert_eq!(sent, Sent::Result(id));
    let check = encode_check();
    assert_eq!(read_sent(&mut check.as_slice()).unwrap(), Sent::Check);
    // Whoever reads records only takes neither.
    refused(read(&mut result.as_slice()));
    refused(read(&mut check.as_slice()));
    for question in [&result[4..], &check[4..]] {
        let longer = framed(&[question, &[0]].concat());
        refused(read_sent(&mut longer.as_slice()));
    }
    let shorter = framed(&result[4..result.len() - 1]);
    refused(read_sent(&mut shorter.as_slice()));
}

fn one(state: State) -> Listed {
    Listed {
        epoch: 7,
        helpers: true,
        state,
    }
}

fn checked(listed: Vec<Listed>) -> Checked {
    Checked {
        lost: true,
        sessions: 300,
        incomplete: 200,
        listed,
    }
}

#[test]
fn a_reply_is_read_as_it_was_sent() {
    let states = [State::Complete, State::Open, State::NoEnd, State::Damaged];
    let standings = [
        Standing::Refused,
        Standing::Decided,
        Standing::NoOutcome,
        Standing::Disputed,
        Standing::NotStarted,
        Standing::Exited(255),
        Standing::Signalled(64),
        Standing::TimeLimit,
        Standing::EndUnknown,
        Standing::Unresolved,
    ];
    for standing in standings {
        for session in states {
            let found = Found { standing, session };
            let reply = encode_reply(Ok(found));
            assert_eq!(read_reply(&mut reply.as_slice()).unwrap(), Ok(found));
            let succeeded = standing == Standing::Exited(0) && session == State::Complete;
            assert_eq!(found.succeeded(), succeeded);
        }
    }
    let succeeded = |session| {
        let standing = Standing::Exited(0);
        Found { standing, session }.succeeded()
    };
    assert_eq!(states.map(succeeded), [true, false, false, false]);
    let reply = encode_reply(Err(Why::NoResult));
    let read = read_reply(&mut reply.as_slice()).unwrap();
    assert_eq!(read, Err(Why::NoResult));
    let most = checked(states.repeat(LISTED_MAX / 4).into_iter().map(one).collect());
    for reply in [checked(Vec::new()), most] {
        let bytes = encode_checked(Ok(&reply));
        assert_eq!(read_checked(&mut bytes.as_slice()).unwrap(), Ok(reply));
    }
    let bytes = encode_checked(Err(Why::StoreUnknown));
    let read = read_checked(&mut bytes.as_slice()).unwrap();
    assert_eq!(read, Err(Why::StoreUnknown));
}

#[test]
fn a_reply_that_this_would_not_write_is_refused() {
    let found = Found {
        standing: Standing::Decided,
        session: State::Complete,
    };
    let result = encode_reply(Ok(found))[4..].to_vec();
    let check = encode_checked(Ok(&checked(vec![one(State::NoEnd)])))[4..].to_vec();
    let changed = |body: &[u8], at: usize, to: u8| {
        let mut body = body.to_vec();
        body[at] = to;
        framed(&body)
    };
    // No such standing, and no such state.
    for bytes in [(1, 11), (2, 0), (2, 5)].map(|(at, to)| changed(&result, at, to)) {
        refused(read_reply(&mut bytes.as_slice()));
    }
    // The flag, more incomplete than there are, a count past the limit, and in
    // the one session its producer and its state.
    let count = 10;
    let wrong = [
        (1, 2),
        (6, 0xff),
        (count, LISTED_MAX as u8 + 1),
        (count + 17, 2),
        (count + 18, 5),
    ];
    for (at, to) in wrong {
        let bytes = changed(&check, at, to);
        refused(read_checked(&mut bytes.as_slice()));
    }
    // One session over the limit, all of them there.
    let mut over = check[..=count].to_vec();
    over[count] = LISTED_MAX as u8 + 1;
    over.extend(check[count + 1..].repeat(LISTED_MAX + 1));
    refused(read_checked(&mut framed(&over).as_slice()));
    for body in [&result, &check] {
        let longer = framed(&[body.as_slice(), &[0]].concat());
        refused(read_reply(&mut longer.as_slice()));
        refused(read_checked(&mut longer.as_slice()));
    }
    // Neither reply is taken for the other, or for the answer to a record.
    refused(read_checked(&mut framed(&result).as_slice()));
    refused(read_reply(&mut framed(&check).as_slice()));
    let kept = zcage_protocol::message::audit::encode_answer(Answer::Kept);
    refused(read_reply(&mut kept.as_slice()));
}

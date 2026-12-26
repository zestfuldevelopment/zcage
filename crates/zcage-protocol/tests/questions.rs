//! SEC-AUD-004 and SEC-AUD-005: a user's questions of the collector and its
//! replies, and what is refused of each.

use zcage_protocol::message::audit::{
    Answer, Argument, Checked, Content, End, Found, LISTED_MAX, Listed, Ran, Sent, Standing, State,
    Status, Why, encode_answer, encode_check, encode_checked, encode_question, encode_read,
    encode_recovered, encode_reply, encode_room, encode_room_question, encode_shown, read,
    read_answer, read_checked, read_reply, read_sent, read_shown,
};
use zcage_protocol::message::{ARGUMENTS_MAX, MESSAGE_MAX, Unread};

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
    let command = encode_read(id);
    let sent = read_sent(&mut command.as_slice()).unwrap();
    assert_eq!(sent, Sent::Read(id));
    // Whoever reads records only takes none of them.
    refused(read(&mut result.as_slice()));
    refused(read(&mut check.as_slice()));
    refused(read(&mut command.as_slice()));
    for question in [&result[4..], &check[4..], &command[4..]] {
        let longer = framed(&[question, &[0]].concat());
        refused(read_sent(&mut longer.as_slice()));
    }
    for question in [&result, &command] {
        let shorter = framed(&question[4..question.len() - 1]);
        refused(read_sent(&mut shorter.as_slice()));
    }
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

/// An end that says as much as an end can.
fn ended() -> End {
    End {
        result: Ran::Terminated,
        cause: Some("workload_exit".to_owned()),
        trigger: None,
        exit_status: Some(Status::ExitCode(0)),
        reported_exit_status: None,
    }
}

fn found(standing: Standing) -> Found {
    Found {
        correlation_id: None,
        standing,
    }
}

/// Every answer, with each of its parts in each way.
fn every_answer() -> Vec<Found> {
    let most = "a".repeat(64);
    let cancelled = End {
        result: Ran::NotStarted,
        cause: Some("cancelled".to_owned()),
        trigger: Some(most.clone()),
        exit_status: Some(Status::Signal(255)),
        reported_exit_status: Some(Status::ExitCode(u32::MAX)),
    };
    let nothing = End {
        result: Ran::Unresolved,
        cause: None,
        trigger: None,
        exit_status: None,
        reported_exit_status: None,
    };
    let standings = [
        Standing::Refused {
            reason: "not_authorized".to_owned(),
            unmet: Vec::new(),
            whole: true,
        },
        // The longest that the audit's rules allow.
        Standing::Refused {
            reason: most.clone(),
            unmet: vec![most; 64],
            whole: false,
        },
        Standing::Open,
        Standing::Ended(ended()),
        Standing::Ended(cancelled.clone()),
        Standing::InDoubt(nothing),
        Standing::InDoubt(cancelled),
        Standing::EndLost,
        Standing::RecordsMissing,
        Standing::RecordsDisagree,
    ];
    let id = |standing: Standing| Found {
        correlation_id: Some(u128::MAX - 1),
        standing,
    };
    let without = standings.clone().map(found);
    without.into_iter().chain(standings.map(id)).collect()
}

#[test]
fn a_reply_is_read_as_it_was_sent() {
    for answer in every_answer() {
        let reply = encode_reply(Ok(&answer));
        assert!(reply.len() < 5 * 1024, "{}", reply.len());
        assert_eq!(read_reply(&mut reply.as_slice()).unwrap(), Ok(answer));
    }
    let reply = encode_reply(Err(Why::NoResult));
    let read = read_reply(&mut reply.as_slice()).unwrap();
    assert_eq!(read, Err(Why::NoResult));
    let states = [State::Complete, State::Open, State::NoEnd, State::Damaged];
    let most = checked(states.repeat(LISTED_MAX / 4).into_iter().map(one).collect());
    for reply in [checked(Vec::new()), most] {
        let bytes = encode_checked(Ok(&reply));
        assert_eq!(read_checked(&mut bytes.as_slice()).unwrap(), Ok(reply));
    }
    let bytes = encode_checked(Err(Why::StoreUnknown));
    let read = read_checked(&mut bytes.as_slice()).unwrap();
    assert_eq!(read, Err(Why::StoreUnknown));
}

/// SEC-AUD-004: only zcage's success is one, and a word that is not known never
/// makes one.
#[test]
fn only_a_clean_end_with_the_hosts_code_0_is_a_success() {
    assert!(found(Standing::Ended(ended())).succeeded());
    let changed: [fn(&mut End); 7] = [
        |end| end.result = Ran::NotStarted,
        |end| end.result = Ran::Unresolved,
        |end| end.cause = None,
        |end| end.cause = Some("cancelled".to_owned()),
        |end| end.cause = Some("a_new_cause".to_owned()),
        |end| end.exit_status = Some(Status::ExitCode(1)),
        // Only a process inside said so.
        |end| {
            end.exit_status = None;
            end.reported_exit_status = Some(Status::ExitCode(0));
        },
    ];
    for change in changed {
        let mut end = ended();
        change(&mut end);
        assert!(!found(Standing::Ended(end.clone())).succeeded(), "{end:?}");
    }
    assert!(!found(Standing::InDoubt(ended())).succeeded());
    for answer in every_answer() {
        let is = answer.standing == Standing::Ended(ended());
        assert_eq!(answer.succeeded(), is, "{answer:?}");
    }
}

/// SEC-AUD-004: each word is one by the audit's rule, and each list has a limit.
#[test]
fn a_reply_with_a_word_or_a_list_that_breaks_the_rules_is_refused() {
    let refusal = |reason: &str, unmet: Vec<String>| {
        let reason = reason.to_owned();
        found(Standing::Refused {
            reason,
            unmet,
            whole: true,
        })
    };
    let long = "a".repeat(65);
    let mut wrong = vec![refusal("linux", vec!["a".to_owned(); 65])];
    for word in ["", "A", "1a", "_a", "a b", "a-b", "\u{e9}", long.as_str()] {
        wrong.push(refusal(word, Vec::new()));
        wrong.push(refusal("linux", vec![word.to_owned()]));
        for cause in [true, false] {
            let mut end = ended();
            match cause {
                true => end.cause = Some(word.to_owned()),
                false => end.trigger = Some(word.to_owned()),
            }
            wrong.push(found(Standing::Ended(end)));
        }
    }
    for answer in wrong {
        let reply = encode_reply(Ok(&answer));
        refused(read_reply(&mut reply.as_slice()));
    }
    // The end's result and the kind of each status, in the shortest end.
    let shortest = End {
        result: Ran::Unresolved,
        cause: None,
        trigger: None,
        exit_status: None,
        reported_exit_status: None,
    };
    let body = encode_reply(Ok(&found(Standing::Ended(shortest))))[4..].to_vec();
    assert_eq!(body[3..], [3, 0, 0, 0, 0]);
    for (at, to) in [(3, 0), (3, 4), (4, 2), (5, 2), (6, 3), (7, 3)] {
        let mut body = body.clone();
        body[at] = to;
        refused(read_reply(&mut framed(&body).as_slice()));
    }
}

#[test]
fn a_reply_that_this_would_not_write_is_refused() {
    let result = encode_reply(Ok(&found(Standing::Open)))[4..].to_vec();
    let check = encode_checked(Ok(&checked(vec![one(State::NoEnd)])))[4..].to_vec();
    let changed = |body: &[u8], at: usize, to: u8| {
        let mut body = body.to_vec();
        body[at] = to;
        framed(&body)
    };
    // No such flag, and no such answer.
    for (at, to) in [(1, 2), (2, 0), (2, 8)] {
        let bytes = changed(&result, at, to);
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

fn given(text: &str) -> Argument {
    Argument::Given(text.to_owned())
}

/// SEC-AUD-006: what a read gives arrives as it was said, and a command that
/// could not arrive is said to be unavailable.
#[test]
fn a_command_that_was_read_arrives_as_it_is_or_not_at_all() {
    let shown = |content: &Content| {
        let bytes = encode_shown(Ok(content));
        read_shown(&mut bytes.as_slice()).unwrap().unwrap()
    };
    let command = vec![
        given("/bin/echo"),
        Argument::Withheld,
        given(""),
        given("é\n"),
    ];
    for content in [
        Content::Given(command.clone()),
        Content::Expired,
        Content::Unavailable,
        Content::NothingRecorded,
    ] {
        assert_eq!(shown(&content), content);
    }
    // The longest that fits, and the most arguments.
    let long = |length: usize| Content::Given(vec![given(&"a".repeat(length))]);
    let fits = MESSAGE_MAX - 7;
    assert_eq!(shown(&long(fits)), long(fits));
    let most = Content::Given(vec![Argument::Withheld; ARGUMENTS_MAX]);
    assert_eq!(shown(&most), most);
    for content in [
        long(fits + 1),
        long(1 << 17),
        Content::Given(vec![Argument::Withheld; ARGUMENTS_MAX + 1]),
        Content::Given(Vec::new()),
    ] {
        assert_eq!(shown(&content), Content::Unavailable);
    }
    for why in [Why::NoResult, Why::NotKept, Why::Root] {
        let bytes = encode_shown(Err(why));
        assert_eq!(read_shown(&mut bytes.as_slice()).unwrap(), Err(why));
    }

    let body = encode_shown(Ok(&Content::Given(command)))[4..].to_vec();
    let expired = encode_shown(Ok(&Content::Expired))[4..].to_vec();
    // No such code, no argument, more than a command has, and more or less than
    // the message says.
    let changed = |at: usize, to: u8| {
        let mut changed = body.clone();
        changed[at] = to;
        changed
    };
    for wrong in [
        changed(1, 5),
        vec![body[0], 1, 0, 0],
        changed(3, ARGUMENTS_MAX as u8 + 1),
        changed(3, 3),
        changed(3, 5),
        [
            &body[..2],
            &[0, ARGUMENTS_MAX as u8 + 1],
            &[1; ARGUMENTS_MAX + 1],
        ]
        .concat(),
        [&body[..], &[0]].concat(),
        body[..body.len() - 1].to_vec(),
        [&expired[..], &[0]].concat(),
    ] {
        refused(read_shown(&mut framed(&wrong).as_slice()));
    }
    // It is no other reply, and no other reply is it.
    refused(read_reply(&mut framed(&body).as_slice()));
    refused(read_checked(&mut framed(&body).as_slice()));
    let reply = encode_reply(Ok(&found(Standing::Open)));
    refused(read_shown(&mut reply.as_slice()));
}

/// SEC-RES-004: the one reason that says more than its code, which is how long
/// there will be no room.
#[test]
fn over_limit_says_how_many_seconds() {
    for seconds in [0, 1, 70, u32::MAX] {
        let why = Why::OverLimit(seconds);
        let answer = encode_answer(Answer::Refused(why));
        assert_eq!(answer[6..], seconds.to_be_bytes());
        let read = read_answer(&mut answer.as_slice()).unwrap();
        assert_eq!(read, Answer::Refused(why));
        let reply = encode_reply(Err(why));
        assert_eq!(read_reply(&mut reply.as_slice()).unwrap(), Err(why));
        let checked = encode_checked(Err(why));
        assert_eq!(read_checked(&mut checked.as_slice()).unwrap(), Err(why));
        let shown = encode_shown(Err(why));
        assert_eq!(read_shown(&mut shown.as_slice()).unwrap(), Err(why));
    }
    // Without all four bytes, or with one more, it is no answer.
    let body = encode_answer(Answer::Refused(Why::OverLimit(70)))[4..].to_vec();
    for wrong in [
        body[..body.len() - 1].to_vec(),
        body[..2].to_vec(),
        [&body[..], &[0]].concat(),
    ] {
        refused(read_answer(&mut framed(&wrong).as_slice()));
        refused(read_shown(&mut framed(&wrong).as_slice()));
    }
}

/// SEC-RES-004: the two messages about room, and what only they are answered
/// with.
#[test]
fn a_message_about_room_is_read_as_it_was_sent_and_holds_nothing_more() {
    let session = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef;
    let room = encode_room(u32::MAX - 1, session);
    let sent = read_sent(&mut room.as_slice()).unwrap();
    let user = u32::MAX - 1;
    assert_eq!(sent, Sent::Room { user, session });
    let asked = encode_room_question();
    assert_eq!(read_sent(&mut asked.as_slice()).unwrap(), Sent::AskRoom);
    let recovered = encode_recovered();
    let sent = read_sent(&mut recovered.as_slice()).unwrap();
    assert_eq!(sent, Sent::Recovered);
    for message in [room, asked, recovered] {
        // None is a record.
        refused(read(&mut message.as_slice()));
        let body = &message[4..];
        refused(read_sent(&mut framed(&[body, &[0]].concat()).as_slice()));
    }
    refused(read_sent(&mut framed(&encode_room(1, 2)[4..24]).as_slice()));

    let granted = encode_answer(Answer::Granted);
    assert_eq!(
        read_answer(&mut granted.as_slice()).unwrap(),
        Answer::Granted
    );
    for why in [Why::StorePartFull, Why::AuditQuota] {
        let answer = encode_answer(Answer::Refused(why));
        let read = read_answer(&mut answer.as_slice()).unwrap();
        assert_eq!(read, Answer::Refused(why));
    }
}

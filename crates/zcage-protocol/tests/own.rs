//! SEC-PLAT-007, SEC-AUTH-002: the questions about one's own launches and their answers.

use zcage_protocol::message::needs::{Condition, Found, State};
use zcage_protocol::message::own::*;
use zcage_protocol::message::{
    Ask, Ending, Label, Left, Reason, Unread, encode_ask, read_ask, read_reply,
};

fn asked(question: Question) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_question(&mut bytes, question).unwrap();
    bytes
}

fn answers() -> Vec<Answer> {
    let listed = |request_id, stage, started_ms| Listed {
        request_id,
        stage,
        started_ms,
    };
    let four = vec![
        listed(1, Stage::Preparing, None),
        listed(u128::MAX, Stage::Running, Some(u64::MAX)),
        listed(3, Stage::Ending, Some(0)),
        listed(4, Stage::Unresolved, Some(5)),
    ];
    let mut all = vec![
        Answer::Listed {
            launches: Vec::new(),
            whole: true,
        },
        Answer::Listed {
            launches: four,
            whole: false,
        },
        Answer::Listed {
            launches: vec![listed(9, Stage::Running, Some(1)); LIST_MAX],
            whole: true,
        },
        Answer::Accepted,
        Answer::Unknown,
        Answer::NotAnswered,
    ];
    for stage in [
        Stage::Preparing,
        Stage::Running,
        Stage::Ending,
        Stage::Unresolved,
    ] {
        all.push(Answer::There(stage));
    }
    for fate in [
        Fate::NotStarted,
        Fate::Ran(Ending::Exited(0)),
        Fate::Ran(Ending::Exited(255)),
        Fate::Ran(Ending::Signalled(64)),
        Fate::Ran(Ending::TimeLimit),
        Fate::Ran(Ending::LauncherGone),
        Fate::Ran(Ending::Unknown),
        Fate::Ran(Ending::AuditQuota),
    ] {
        all.push(Answer::Over(fate, Left::NOTHING));
        all.push(Answer::Over(fate, Left::RECORDS));
    }
    let hold = |found: Found, &c| found.with(c, State::Holds);
    let good = Condition::ALL.iter().fold(Found::NOTHING_CHECKED, hold);
    let old = State::Fails(Reason::ReleaseTooOld);
    for found in [
        Found::NOTHING_CHECKED,
        good,
        good.with(Condition::Gvisor, old),
    ] {
        all.push(Answer::Checked(found));
    }
    all
}

#[test]
fn each_question_arrives_and_has_no_place_for_more_than_an_id() {
    for (question, length) in [
        (Question::List, 1),
        (Question::Stop(7), 17),
        (Question::Ended(u128::MAX), 17),
    ] {
        let bytes = asked(question);
        assert_eq!(bytes.len(), 4 + length);
        let read = read_opening(&mut &bytes[..]);
        assert_eq!(read, Ok(Opening::Question(question)));
        // One byte more, or one less, is no question.
        let resized = |body: &[u8]| [&(body.len() as u32).to_be_bytes()[..], body].concat();
        let longer = resized(&[&bytes[4..], &[0]].concat());
        let shorter = resized(&bytes[4..bytes.len() - 1]);
        for other in [longer, shorter] {
            assert_eq!(read_opening(&mut &other[..]), Err(Unread::Invalid));
        }
        for end in 1..bytes.len() {
            assert_eq!(read_opening(&mut &bytes[..end]), Err(Unread::Broken));
        }
        // It is no part of a launch, and no answer.
        assert_eq!(read_ask(&mut &bytes[..]), Err(Unread::Invalid));
        assert_eq!(read_answer(&mut &bytes[..]), Err(Unread::Invalid));
        assert_eq!(read_reply(&mut &bytes[..]), Err(Unread::Invalid));
    }
    // A connection cannot begin in the middle of a launch.
    let go = encode_ask(&Ask::Go).unwrap();
    assert_eq!(read_opening(&mut &go[..]), Err(Unread::Invalid));
}

/// SEC-PLAT-002: only the profile is asked about. There is no place for an input, a path
/// or a user.
#[test]
fn the_question_about_the_machine_names_a_profile_and_nothing_else() {
    let profile = Label::new("explorer").unwrap();
    let mut bytes = Vec::new();
    write_check(&mut bytes, &profile).unwrap();
    assert_eq!(bytes.len(), 4 + 1 + 2 + "explorer".len());
    let read = read_opening(&mut &bytes[..]);
    assert_eq!(read, Ok(Opening::Check(profile)));
    let framed = |body: &[u8]| [&(body.len() as u32).to_be_bytes()[..], body].concat();
    let not_a_label = [&bytes[4..7], b"explore/"].concat();
    for body in [
        [&bytes[4..], &[0]].concat(),
        bytes[4..bytes.len() - 1].to_vec(),
        bytes[4..5].to_vec(),
        not_a_label,
    ] {
        let read = read_opening(&mut &framed(&body)[..]);
        assert_eq!(read, Err(Unread::Invalid), "{body:?}");
    }
    assert_eq!(read_ask(&mut &bytes[..]), Err(Unread::Invalid));
    assert_eq!(read_answer(&mut &bytes[..]), Err(Unread::Invalid));
}

#[test]
fn each_answer_arrives_and_every_other_byte_is_another_answer_or_none() {
    let all = answers();
    for answer in &all {
        let bytes = encode_answer(answer).unwrap();
        assert_eq!(read_answer(&mut &bytes[..]).as_ref(), Ok(answer));
        for at in 4..bytes.len().min(80) {
            for value in 0..=255 {
                let mut changed = bytes.clone();
                changed[at] = value;
                if let Ok(read) = read_answer(&mut &changed[..]) {
                    // There is one way only to write each answer.
                    assert_eq!(encode_answer(&read).unwrap(), changed);
                }
            }
        }
        for end in 1..bytes.len() {
            assert_eq!(read_answer(&mut &bytes[..end]), Err(Unread::Broken));
        }
    }
}

#[test]
fn what_no_reader_takes_is_not_written() {
    let one = Listed {
        request_id: 1,
        stage: Stage::Running,
        started_ms: None,
    };
    let long = Answer::Listed {
        launches: vec![one; LIST_MAX + 1],
        whole: true,
    };
    assert!(encode_answer(&long).is_err());
    // One launch more than a list can have, written by hand.
    let most = Answer::Listed {
        launches: vec![one; LIST_MAX],
        whole: true,
    };
    let mut bytes = encode_answer(&most).unwrap();
    let last = bytes[bytes.len() - 26..].to_vec();
    bytes.extend(last);
    let length = bytes.len() as u32 - 4;
    bytes[..4].copy_from_slice(&length.to_be_bytes());
    bytes[6..8].copy_from_slice(&(LIST_MAX as u16 + 1).to_be_bytes());
    assert_eq!(read_answer(&mut &bytes[..]), Err(Unread::Invalid));
    // A launch that may still run is not over.
    let unresolved = Answer::Over(Fate::Ran(Ending::Unresolved), Left::NOTHING);
    assert!(encode_answer(&unresolved).is_err());
    let bytes = encode_answer(&Answer::Over(Fate::Ran(Ending::Unknown), Left::NOTHING));
    let mut bytes = bytes.unwrap();
    bytes[5] = 3;
    assert_eq!(read_answer(&mut &bytes[..]), Err(Unread::Invalid));
}

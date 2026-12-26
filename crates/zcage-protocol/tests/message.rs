//! SEC-ISO-005: the order says only what it has a place for, and a damaged one is
//! refused.

use std::collections::BTreeSet;
use zcage_protocol::message::needs::{Answer, Condition, Found, State};
use zcage_protocol::message::{
    ARGUMENTS_MAX, Ask, Command, Ending, Granted, Holder, INPUTS_MAX, Label, Launch, Left, Limits,
    MESSAGE_MAX, REPLY_MAX, RULES_MAX, Reason, Reply, Rights, Unread, VERSION,
    decode_reply_message, encode_ask, encode_reply, read_ask, read_greeting, read_reply,
    write_greeting,
};

fn label(text: &str) -> Label {
    Label::new(text).unwrap()
}

fn command(arguments: &[&str]) -> Option<Command> {
    Command::new(arguments.iter().map(|a| a.to_string()).collect())
}

/// Every field has a value of its own, so a swapped pair shows.
fn order() -> Launch {
    let holder = |n| Holder {
        subject: n,
        sandbox: n + 1,
    };
    Launch {
        request_id: 1 << 100,
        profile: label("explorer"),
        policy_revision: std::array::from_fn(|i| i as u8),
        requester: holder(3),
        recipient: holder(5),
        granted: vec![Granted {
            event_id: 2,
            input: label("source"),
            parent: 7,
            grant_id: 8,
            resource: 9,
            generation: 10,
            requested: Rights {
                read: true,
                write: true,
            },
            requested_delegable: Rights::default(),
            held: Rights {
                read: true,
                write: false,
            },
            delegable: Rights {
                read: false,
                write: true,
            },
            decided_at_ms: 11,
            requested_expires_at_ms: 12,
            expires_at_ms: 13,
            rules: vec![label("rule-a"), label("rule-b")],
        }],
        command: command(&["/probe", "", "sp ace", "é"]).unwrap(),
        limits: Limits {
            cpu_thousandths: 14,
            memory_bytes: 15,
            processes: 16,
            scratch_bytes: 17,
            wall_ms: 18,
            input_bytes: 19,
            input_entries: 20,
        },
    }
}

fn encoded() -> Vec<u8> {
    encode_ask(&Ask::Launch(Box::new(order()))).unwrap()
}

/// `body` with a correct length in front.
fn framed(body: &[u8]) -> Vec<u8> {
    [&(body.len() as u32).to_be_bytes()[..], body].concat()
}

#[test]
fn an_order_arrives_as_it_was_sent() {
    let two = [encoded(), encode_ask(&Ask::Go).unwrap()].concat();
    let mut from = &two[..];
    assert_eq!(read_ask(&mut from), Ok(Ask::Launch(Box::new(order()))));
    assert_eq!(read_ask(&mut from), Ok(Ask::Go));
    assert_eq!(read_ask(&mut from), Err(Unread::Closed));
}

#[test]
fn every_reply_arrives_as_it_was_sent() {
    let mut replies = vec![Reply::SendInput, Reply::Ready];
    replies.extend((0..=255).map(|c| Reply::Ended(Ending::Exited(c), Left::NOTHING)));
    replies.extend((1..=64).map(|s| Reply::Ended(Ending::Signalled(s), Left::NOTHING)));
    let others = [
        Ending::TimeLimit,
        Ending::LauncherGone,
        Ending::Stopped,
        Ending::Unknown,
        Ending::Unresolved,
        Ending::AuditQuota,
    ];
    for how in others {
        replies.push(Reply::Ended(how, Left::NOTHING));
    }
    let refused = |&reason| Reply::Refused(reason, Left::NOTHING);
    replies.extend(Reason::ALL.iter().map(refused));
    for left in PARTS {
        replies.push(Reply::Ended(Ending::Exited(0), left));
        replies.push(Reply::Refused(Reason::Noswap, left));
    }
    let none = Found::NOTHING_CHECKED;
    replies.push(Reply::NotReady(none));
    for &condition in Condition::ALL {
        replies.push(Reply::NotReady(none.with(condition, State::Holds)));
        for &why in condition.reasons() {
            replies.push(Reply::NotReady(none.with(condition, State::Fails(why))));
        }
    }
    let mut seen = BTreeSet::new();
    for reply in replies {
        let message = encode_reply(reply);
        assert_eq!(decode_reply_message(&message), Ok(reply));
        assert_eq!(read_reply(&mut &message[..]), Ok(reply));
        assert!(message.len() <= REPLY_MAX);
        assert!(seen.insert(message), "{reply:?} reads as another reply");
    }
    let names: BTreeSet<_> = Reason::ALL.iter().map(|r| r.name()).collect();
    assert_eq!(names.len(), Reason::ALL.len());
}

/// Everything that a launch can leave.
const PARTS: [Left; 6] = [
    Left::PROCESSES,
    Left::GROUPS,
    Left::MOUNTS,
    Left::FILES,
    Left::USERS,
    Left::RECORDS,
];

#[test]
fn what_was_left_has_a_name_for_each_part() {
    assert!(Left::NOTHING.names().is_empty());
    let all = PARTS.into_iter().fold(Left::NOTHING, Left::and);
    assert_eq!(all.names().len(), PARTS.len());
    for part in PARTS {
        assert_eq!(part.names().len(), 1);
        assert!(all.has(part) && !Left::NOTHING.has(part));
    }
    assert_eq!(
        Left::MOUNTS.and(Left::RECORDS).names(),
        ["mounts", "unkept records"]
    );
}

#[test]
fn only_the_same_version_is_read_any_further() {
    let mut greeting = Vec::new();
    write_greeting(&mut greeting).unwrap();
    // Not one byte of the message behind it is taken.
    let mut both = &[&greeting[..], &encoded()].concat()[..];
    assert_eq!(read_greeting(&mut both), Ok(()));
    assert_eq!(both, encoded());

    // The one before, and the next one.
    for version in [0, VERSION - 1, VERSION + 1, u16::MAX] {
        greeting[6..].copy_from_slice(&version.to_be_bytes());
        let read = read_greeting(&mut &greeting[..]);
        assert_eq!(read, Err(Unread::Version(version)));
    }
    greeting[0] ^= 1;
    assert_eq!(read_greeting(&mut &greeting[..]), Err(Unread::Invalid));
    // Without a greeting, an order is nothing that is known.
    assert_eq!(read_greeting(&mut &encoded()[..]), Err(Unread::Invalid));
    assert_eq!(read_greeting(&mut &greeting[..0]), Err(Unread::Closed));
    for cut in 1..greeting.len() {
        let read = read_greeting(&mut &greeting[..cut]);
        assert_eq!(read, Err(Unread::Broken));
    }
}

#[test]
fn only_a_signal_that_exists_can_end_a_workload() {
    let ended = encode_reply(Reply::Ended(Ending::Signalled(9), Left::NOTHING));
    for signal in [0, 65, 127, 128, 137, 255] {
        let mut message = ended.clone();
        message[6] = signal;
        assert_eq!(decode_reply_message(&message), Err(Unread::Invalid));
    }
}

#[test]
fn a_cut_message_is_refused() {
    let whole = encoded();
    assert_eq!(read_ask(&mut &whole[..0]), Err(Unread::Closed));
    for cut in 1..whole.len() {
        assert_eq!(read_ask(&mut &whole[..cut]), Err(Unread::Broken));
    }
    // The same with a length that fits the cut.
    let body = &whole[4..];
    for cut in 1..body.len() {
        assert_eq!(
            read_ask(&mut &framed(&body[..cut])[..]),
            Err(Unread::Invalid)
        );
    }
}

#[test]
fn nothing_may_be_added() {
    let body = [&encoded()[4..], &[0]].concat();
    assert_eq!(read_ask(&mut &framed(&body)[..]), Err(Unread::Invalid));
    for extra in [&[2, 0][..], &[2, 2]] {
        assert_eq!(read_ask(&mut &framed(extra)[..]), Err(Unread::Invalid));
    }
    let two = [encode_reply(Reply::Ready), encode_reply(Reply::Ready)].concat();
    assert_eq!(decode_reply_message(&two), Err(Unread::Invalid));
}

#[test]
fn a_length_is_checked_before_it_is_used() {
    for length in [0, MESSAGE_MAX as u32 + 1, u32::MAX] {
        assert_eq!(
            read_ask(&mut &length.to_be_bytes()[..]),
            Err(Unread::Invalid)
        );
    }
}

#[test]
fn each_side_refuses_the_other_ones_messages() {
    for reply in [
        Reply::SendInput,
        Reply::Ready,
        Reply::Refused(Reason::Noswap, Left::NOTHING),
    ] {
        assert_eq!(
            read_ask(&mut &encode_reply(reply)[..]),
            Err(Unread::Invalid)
        );
    }
    assert_eq!(read_reply(&mut &encoded()[..]), Err(Unread::Invalid));
    // An unknown reason, ending or kind is no reply, so never a success.
    for body in [
        &[6, 0, 0][..],
        &[6, 255, 0],
        &[6, 1],
        &[6, 1, 64],
        &[5, 4, 0, 0],
        &[5, 1, 1, 0],
        &[5, 0, 0],
        &[5, 0, 0, 64],
        &[5, 0, 0, 0, 0],
        &[0],
        &[9],
    ] {
        assert_eq!(read_reply(&mut &framed(body)[..]), Err(Unread::Invalid));
    }
}

#[test]
fn a_changed_byte_gives_a_valid_order_or_none() {
    let whole = encoded();
    let mut accepted = 0;
    for at in 0..whole.len() {
        for flip in 1..=255 {
            let mut changed = whole.clone();
            changed[at] ^= flip;
            if let Ok(ask) = read_ask(&mut &changed[..]) {
                // Whatever was read says exactly those bytes, and nothing else.
                assert_eq!(encode_ask(&ask).unwrap(), changed);
                assert_ne!(ask, Ask::Launch(Box::new(order())));
                accepted += 1;
            }
        }
    }
    assert!(accepted > 0);
}

#[test]
fn a_label_is_never_a_path() {
    let longest = "a".repeat(128);
    for good in ["a", "0", "Source.v1_x:y-z", "a..b", &longest] {
        assert!(Label::new(good).is_some(), "{good}");
    }
    let long = "a".repeat(129);
    for bad in [
        "", ".", "..", "/a", "a/b", "-a", "a b", "é", "a\0", "a\n", &long,
    ] {
        assert!(Label::new(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn a_command_names_a_program_inside_the_sandbox() {
    let many = vec!["/p"; ARGUMENTS_MAX + 1];
    assert!(command(&many[1..]).is_some());
    for bad in [
        &[][..],
        &[""],
        &["probe"],
        &["../p"],
        &["/p", "a\0b"],
        &many,
    ] {
        assert!(command(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn an_order_too_long_to_read_is_not_sent() {
    let mut long = order();
    let argument = "a".repeat(MESSAGE_MAX / 2);
    long.command = command(&["/p", &argument, &argument]).unwrap();
    assert!(encode_ask(&Ask::Launch(Box::new(long))).is_err());

    let rules = |count| {
        let mut many = order();
        many.granted[0].rules = vec![label("r"); count];
        encode_ask(&Ask::Launch(Box::new(many)))
    };
    assert!(read_ask(&mut &rules(RULES_MAX).unwrap()[..]).is_ok());
    assert!(rules(RULES_MAX + 1).is_err());
}

#[test]
fn a_launch_has_one_input_to_the_most() {
    let with = |count| {
        let mut many = order();
        let one = many.granted[0].clone();
        many.granted = (0..count)
            .map(|n| Granted {
                event_id: 100 + n as u128,
                input: label(&format!("input-{n}")),
                ..one.clone()
            })
            .collect();
        many
    };
    let encode = |order| encode_ask(&Ask::Launch(Box::new(order)));
    for count in [1, 2, INPUTS_MAX] {
        let sent = encode(with(count)).unwrap();
        let read = read_ask(&mut &sent[..]);
        assert_eq!(read, Ok(Ask::Launch(Box::new(with(count)))), "{count}");
    }
    for count in [0, INPUTS_MAX + 1] {
        assert!(encode(with(count)).is_err(), "{count}");
    }
    // Whoever sends another count is not read either. It stands before the first input.
    let sent = encoded();
    let first = [&2u128.to_be_bytes()[..], &[0, 6], b"source"].concat();
    let at = sent.windows(first.len()).position(|w| w == first).unwrap() - 2;
    assert_eq!(sent[at..at + 2], [0, 1]);
    for count in [0, 2, INPUTS_MAX as u8 + 1] {
        let mut wrong = sent.clone();
        wrong[at + 1] = count;
        assert_eq!(read_ask(&mut &wrong[..]), Err(Unread::Invalid), "{count}");
    }
}

#[test]
fn the_longest_names_and_rules_of_all_inputs_leave_room_for_the_command() {
    let long = |n: usize| label(&format!("{n:0>128}"));
    let mut most = order();
    let one = most.granted[0].clone();
    let each = RULES_MAX / INPUTS_MAX;
    most.granted = (0..INPUTS_MAX)
        .map(|n| Granted {
            input: long(n),
            rules: (0..each).map(|rule| long(n * each + rule)).collect(),
            ..one.clone()
        })
        .collect();
    let sent = encode_ask(&Ask::Launch(Box::new(most))).unwrap();
    assert!(sent.len() < 13 * 1024, "{}", sent.len());
}

fn all_hold() -> Found {
    let all = Condition::ALL.iter();
    all.fold(Found::NOTHING_CHECKED, |f, &c| f.with(c, State::Holds))
}

/// SEC-PLAT-002: what was not checked never counts as fine.
#[test]
fn only_a_machine_with_every_condition_checked_is_available() {
    assert_eq!(all_hold().answer(), Answer::Available);
    assert_eq!(Found::NOTHING_CHECKED.answer(), Answer::Unknown);
    for &condition in Condition::ALL {
        let open = all_hold().with(condition, State::NotChecked);
        assert_eq!(open.answer(), Answer::Unknown, "{}", condition.name());
        assert!(open.not_checked().eq([condition]));
        for &why in condition.reasons() {
            // Also if nobody looked at anything else.
            for found in [all_hold(), Found::NOTHING_CHECKED] {
                let found = found.with(condition, State::Fails(why));
                assert_eq!(found.answer(), Answer::Refused, "{}", condition.name());
                assert!(found.failed().eq([(condition, why)]));
            }
        }
        // A reason of something else says nothing about this condition.
        let odd = all_hold().with(condition, State::Fails(Reason::Expired));
        assert_eq!(odd.state(condition), State::NotChecked);
    }
    let names: BTreeSet<_> = Condition::ALL.iter().map(|c| c.name()).collect();
    assert_eq!(names.len(), Condition::ALL.len());
}

#[test]
fn a_damaged_list_of_conditions_is_refused() {
    let good = encode_reply(Reply::NotReady(Found::NOTHING_CHECKED));
    let body = &good[4..];
    assert_eq!(body.len(), 1 + Condition::ALL.len());
    let invalid = |body: &[u8]| decode_reply_message(&framed(body)) == Err(Unread::Invalid);
    assert!(!invalid(body));
    assert!(invalid(&body[..body.len() - 1]));
    assert!(invalid(&[body, &[0]].concat()));
    // A refusal in which everything holds contradicts itself.
    assert!(invalid(&encode_reply(Reply::NotReady(all_hold()))[4..]));
    for (n, condition) in Condition::ALL.iter().enumerate() {
        for byte in 0..=255 {
            let mut changed = body.to_vec();
            changed[1 + n] = byte;
            let reasons = condition.reasons().iter();
            let mut known = reasons.map(|&why| {
                let found = Found::NOTHING_CHECKED.with(*condition, State::Fails(why));
                encode_reply(Reply::NotReady(found))[5 + n]
            });
            let allowed = byte == 0 || byte == 255 || known.any(|b| b == byte);
            assert_eq!(invalid(&changed), !allowed, "{} {byte}", condition.name());
        }
    }
}

/// SEC-PLAT-002: a record has one word for each thing that is missing, so no two may
/// share one, and each has to be a word that a record takes.
#[test]
fn everything_that_is_missing_has_a_word_of_its_own() {
    let mut words = Vec::new();
    for &condition in Condition::ALL {
        for &why in condition.reasons() {
            words.push(condition.lacks(why));
        }
        words.push(format!("{}_not_checked", condition.name()));
    }
    for (i, word) in words.iter().enumerate() {
        assert!(!words[..i].contains(word), "{word} is there twice");
        assert!(word.len() <= 64 && word.starts_with(|c: char| c.is_ascii_lowercase()));
        let fits = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
        assert!(word.chars().all(fits), "{word}");
    }
    for (condition, why, word) in [
        (
            Condition::TestedSystem,
            Reason::NotEvaluated,
            "not_evaluated",
        ),
        (
            Condition::Gvisor,
            Reason::ReleaseChanged,
            "gvisor_release_changed",
        ),
        (Condition::Gvisor, Reason::BackendMissing, "backend_missing"),
        (
            Condition::CpuController,
            Reason::ControlGroups,
            "cpu_controller",
        ),
        (Condition::Noswap, Reason::Noswap, "noswap"),
        (
            Condition::Slot,
            Reason::TooManyLaunches,
            "too_many_launches",
        ),
        (Condition::Slot, Reason::NoMemoryLeft, "no_memory_left"),
        (Condition::Slot, Reason::Busy, "busy"),
    ] {
        assert_eq!(condition.lacks(why), word);
    }

    // What fails comes first, and what nobody looked at is there too.
    let found = all_hold()
        .with(Condition::Gvisor, State::NotChecked)
        .with(
            Condition::PidsController,
            State::Fails(Reason::ControlGroups),
        )
        .with(Condition::TestedSystem, State::Fails(Reason::NotEvaluated));
    let words = ["not_evaluated", "pids_controller", "gvisor_not_checked"];
    assert_eq!(found.unmet(), words);
    assert_eq!(all_hold().unmet(), Vec::<String>::new());
}

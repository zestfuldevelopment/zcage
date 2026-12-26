//! SEC-FS-002, SEC-AUD-005: what is left to do after a death at any step, compared
//! with the table in `docs/design/zb-m1-helper.md`, and that doing it always ends well.
#![cfg(target_os = "linux")]

use std::time::Duration;
use zcage_helper::launch_state::{Entry, Kind, Message, Missing, Opened, State, UnitGroup, Word};
use zcage_protocol::message::Label;
use zcage_protocol::message::audit::{Event, Said, encode, read};

const STARTED: Duration = Duration::from_secs(5);

fn opened() -> Entry {
    Entry::Opened(Opened {
        user: 1000,
        request_id: 7,
        session: Label::new("a-session").unwrap(),
        slot: 3,
        group: UnitGroup {
            unit: "zcage-helper@1.service".to_owned(),
            boot_id: 8,
            inode: 9,
        },
    })
}

/// Its event ID is made from the number and the kind.
fn says(sequence: u64, kind: Kind) -> Entry {
    Entry::Message(Message {
        kind,
        sequence,
        event_id: u128::from(sequence) * 100 + kind as u128,
        bytes: vec![kind as u8],
    })
}

fn state(entries: &[Entry]) -> State {
    let (Entry::Opened(first), rest) = entries.split_first().map(|(f, r)| (f.clone(), r)).unwrap()
    else {
        panic!("not opened first");
    };
    let mut state = State::new(first);
    for entry in rest {
        assert_eq!(state.add(entry), Ok(()), "{entry:?} in {entries:?}");
    }
    state
}

/// The answer in a few words.
fn to_do(entries: &[Entry]) -> String {
    let state = state(entries);
    let to_do = state.to_do();
    let mut words = Vec::new();
    if to_do.end.is_some() {
        words.push("end".to_owned());
    }
    match to_do.outcome {
        None => {}
        Some(Missing::NotStarted) => words.push("not_started".to_owned()),
        Some(Missing::Ran { unresolved, .. }) => {
            words.push(if unresolved { "still" } else { "ran" }.to_owned());
        }
    }
    if to_do.slot == Some(3) {
        words.push("slot".to_owned());
    }
    if to_do.close {
        words.push("close".to_owned());
    }
    for message in to_do.send {
        words.push(format!("send{}", message.sequence));
    }
    if to_do.cut_down {
        words.push("cut".to_owned());
    }
    words.join(" ")
}

/// Each entry of a whole launch, and what is left to do if it is the last one. The
/// letters are the steps of the design's table.
fn whole() -> Vec<(char, Entry, &'static str)> {
    vec![
        ('B', opened(), "end slot"),
        ('B', says(1, Kind::SessionStarted), "end slot close send1"),
        ('B', Entry::Delivered(1), "end slot close"),
        ('C', says(2, Kind::Intent), "end not_started slot send2"),
        ('C', Entry::Delivered(2), "end not_started slot"),
        ('D', Entry::Starting(STARTED), "end ran slot"),
        ('D', says(3, Kind::WorkloadStarted), "end ran slot send3"),
        ('D', Entry::Delivered(3), "end ran slot"),
        ('D', says(4, Kind::TimeLimit), "end ran slot send4"),
        ('D', Entry::Delivered(4), "end ran slot"),
        ('E', says(5, Kind::Outcome), "end slot close send5"),
        ('E', Entry::Delivered(5), "end slot close"),
        ('E', says(6, Kind::SessionClosed), "end slot send6"),
        ('E', Entry::Settled, "send6"),
        ('F', Entry::Delivered(6), "cut"),
    ]
}

fn entries(of: Vec<(char, Entry, &str)>) -> Vec<Entry> {
    of.into_iter().map(|(_, entry, _)| entry).collect()
}

#[test]
fn each_step_leaves_what_the_table_says() {
    let whole = whole();
    let all = entries(whole.clone());
    for (at, (step, entry, wanted)) in whole.iter().enumerate() {
        assert_eq!(to_do(&all[..=at]), *wanted, "{step}: {entry:?}");
    }
}

/// The table's words for "helper dies": what a reader of the records learns.
#[test]
fn the_word_depends_on_the_start_and_on_what_survived() {
    let all = entries(whole());
    let word = |upto: usize, gone| {
        let state = state(&all[..upto]);
        state.to_do().outcome.and_then(|missing| missing.word(gone))
    };
    // A, B: no intent, so no outcome.
    assert_eq!(word(3, true), None);
    // C: it never ran, whatever survived of its setup.
    for gone in [true, false] {
        assert_eq!(word(5, gone), Some(Word::NotStarted));
    }
    // D, before and after there is a reason to end it.
    let started = STARTED;
    assert_eq!(word(6, true), Some(Word::Unknown { started }));
    for (upto, cancellation) in [(8, None), (10, Some(400 + Kind::TimeLimit as u128))] {
        let wanted = Word::Unresolved {
            started,
            cancellation,
        };
        assert_eq!(word(upto, false), Some(wanted));
    }
    // A second reason, such as a stop during the kill, does not replace the first.
    let twice = [&all[..10], &[says(5, Kind::Stop)]].concat();
    let twice = state(&twice);
    let missing = twice.to_do().outcome.unwrap();
    let cancellation = Some(400 + Kind::TimeLimit as u128);
    let wanted = Word::Unresolved {
        started,
        cancellation,
    };
    assert_eq!(missing.word(false), Some(wanted));
    // E: the word that is written counts.
    assert_eq!(word(11, true), None);

    // It was unresolved, and is said once. The true outcome may follow.
    let unresolved = [&all[..8], &[says(4, Kind::Unresolved)]].concat();
    assert_eq!(to_do(&unresolved), "end still slot send4");
    let state = state(&unresolved);
    let missing = state.to_do().outcome.unwrap();
    assert_eq!(missing.word(false), None);
    assert_eq!(missing.word(true), Some(Word::Unknown { started }));
}

#[test]
fn an_intent_that_was_refused_leaves_no_gap() {
    let all = entries(whole());
    // The helper was still there, and wrote nothing after the intent.
    let mut refused = all[..4].to_vec();
    refused.push(Entry::Refused(2));
    assert_eq!(to_do(&refused), "end slot close");
    assert_eq!(state(&refused).next_sequence(), 2);
    refused.extend([says(2, Kind::SessionClosed), Entry::Settled]);
    assert_eq!(to_do(&refused), "send2");

    // `settle` had written the rest, and the collector was away until now.
    let mut late = all[..4].to_vec();
    late.extend([
        says(3, Kind::Outcome),
        says(4, Kind::SessionClosed),
        Entry::Settled,
    ]);
    assert_eq!(to_do(&late), "send2 send3 send4");
    late.push(Entry::Refused(2));
    assert_eq!(to_do(&late), "close");
    late.push(says(2, Kind::SessionClosed));
    assert_eq!(to_do(&late), "send2");
    late.push(Entry::Delivered(2));
    assert_eq!(to_do(&late), "cut");
}

#[test]
fn what_no_helper_would_write_is_refused() {
    let all = entries(whole());
    let first = |n: usize| all[..n].to_vec();
    let unresolved = [first(8), vec![says(4, Kind::Unresolved)]].concat();
    let refused = [first(4), vec![Entry::Refused(2)]].concat();
    let settled = [first(3), vec![Entry::Settled]].concat();
    let stopped = [first(5), vec![says(3, Kind::Stop)]].concat();
    // The intent is kept, and it was given up before the start.
    let never = [first(5), vec![says(3, Kind::Outcome)]].concat();
    let same_id = Entry::Message(Message {
        kind: Kind::Intent,
        sequence: 2,
        event_id: 100,
        bytes: Vec::new(),
    });
    for (before, entry) in [
        (first(1), opened()),
        (first(1), says(1, Kind::Intent)),
        (first(1), says(2, Kind::SessionStarted)),
        (first(1), Entry::Delivered(1)),
        (first(3), says(2, Kind::SessionStarted)),
        (first(3), says(3, Kind::Intent)),
        (first(3), same_id),
        (first(3), says(2, Kind::Outcome)),
        (first(3), says(2, Kind::Stop)),
        (first(3), Entry::Starting(STARTED)),
        (first(2), Entry::Refused(1)),
        // The intent is written, and not kept.
        (first(4), Entry::Starting(STARTED)),
        (first(4), Entry::Delivered(1)),
        (first(4), Entry::Delivered(3)),
        (first(4), Entry::Refused(1)),
        (first(5), Entry::Refused(2)),
        (first(5), says(3, Kind::Intent)),
        (first(5), says(3, Kind::WorkloadStarted)),
        (first(5), says(3, Kind::Unresolved)),
        (first(5), says(3, Kind::SessionClosed)),
        (first(5), Entry::Settled),
        (first(6), Entry::Starting(STARTED)),
        (never, Entry::Starting(STARTED)),
        (first(8), says(4, Kind::WorkloadStarted)),
        (first(8), Entry::Settled),
        // Each reason once, so that nobody can fill the file.
        (first(10), says(5, Kind::TimeLimit)),
        (stopped, says(4, Kind::Stop)),
        (unresolved.clone(), says(5, Kind::Unresolved)),
        (unresolved.clone(), says(5, Kind::Stop)),
        (unresolved.clone(), says(5, Kind::SessionClosed)),
        (unresolved, Entry::Settled),
        (first(11), says(6, Kind::Outcome)),
        (first(11), says(6, Kind::Stop)),
        (first(13), says(7, Kind::SessionClosed)),
        (first(14), Entry::Settled),
        (refused, says(2, Kind::Intent)),
        (settled.clone(), says(2, Kind::Intent)),
        (
            vec![opened(), Entry::Settled],
            says(1, Kind::SessionStarted),
        ),
    ] {
        let mut state = state(&before);
        let was = state.clone();
        assert!(state.add(&entry).is_err(), "{entry:?} after {before:?}");
        assert_eq!(state, was, "{entry:?} left something behind");
    }
    assert_eq!(to_do(&settled), "close");
}

/// A collector and a machine, as far as they matter here.
#[derive(Clone, Debug, Default)]
struct World {
    away: bool,
    /// It has started again since the decision, so it takes no new intent.
    forgot: bool,
    has: Vec<Message>,
    survivor: bool,
    slot_free: bool,
    cut: bool,
}

/// What `settle` will do with the answer, one entry at a time.
fn settle(entries: &mut Vec<Entry>, world: &mut World) {
    loop {
        let state = state(entries);
        let to_do = state.to_do();
        let gone = to_do.end.is_none() || !world.survivor;
        let next = state.next_sequence();
        let word = to_do.outcome.and_then(|missing| missing.word(gone));
        entries.push(if let Some(word) = word {
            let kind = match word {
                Word::Unresolved { .. } => Kind::Unresolved,
                _ => Kind::Outcome,
            };
            says(next, kind)
        } else if to_do.slot.is_some() && gone {
            assert!(to_do.outcome.is_none());
            world.slot_free = true;
            Entry::Settled
        } else if to_do.close {
            says(next, Kind::SessionClosed)
        } else if let (Some(message), false) = (to_do.send.first(), world.away) {
            let kept = world.has.contains(message);
            if message.kind == Kind::Intent && world.forgot && !kept {
                Entry::Refused(message.sequence)
            } else {
                if !kept {
                    world.has.push((*message).clone());
                }
                Entry::Delivered(message.sequence)
            }
        } else {
            world.cut |= to_do.cut_down;
            return;
        });
    }
}

/// No gap, no intent without its last word, and nothing left.
fn ended_well(world: &World, about: &str) {
    let numbers: Vec<u64> = world.has.iter().map(|m| m.sequence).collect();
    let wanted: Vec<u64> = (1..=numbers.len() as u64).collect();
    assert_eq!(numbers, wanted, "{about}");
    let count = |kind| world.has.iter().filter(|m| m.kind == kind).count();
    assert_eq!(count(Kind::Intent), count(Kind::Outcome), "{about}");
    assert_eq!(
        count(Kind::SessionStarted),
        count(Kind::SessionClosed),
        "{about}"
    );
    assert!(count(Kind::Unresolved) <= 1, "{about}");
    let last = world.has.last().map(|m| m.kind);
    assert!(last.is_none_or(|k| k == Kind::SessionClosed), "{about}");
    assert!(world.slot_free && world.cut, "{about}: {world:?}");
}

/// The helper dies after each entry, and `settle` dies after each of its own. The
/// collector is there, comes back, or comes back and has forgotten the decision. The
/// message that was being sent has arrived or not. Something survives the first try or
/// not.
#[test]
fn every_death_ends_with_whole_records_and_nothing_left() {
    let all = entries(whole());
    let mut tried = 0;
    for upto in 1..=all.len() {
        for choice in 0..16 {
            let is = |bit: u8| choice & (1 << bit) != 0;
            let (away, forgot, arrived, survivor) = (is(0), is(1), is(2), is(3));
            let state = state(&all[..upto]);
            let send = state.to_do().send.len();
            let written = all[..upto].iter().filter_map(|e| match e {
                Entry::Message(m) => Some(m.clone()),
                _ => None,
            });
            let written: Vec<Message> = written.collect();
            let known = written.len() - send;
            let has = written[..known + usize::from(arrived).min(send)].to_vec();
            let world = World {
                away,
                forgot,
                survivor,
                has,
                slot_free: state.to_do().slot.is_none(),
                ..World::default()
            };

            let mut first = all[..upto].to_vec();
            settle(&mut first, &mut world.clone());
            // Killed after any of its entries. What it had sent is in the entries,
            // except for the last message, which had arrived or not.
            for again in upto..=first.len() {
                let about = format!("{upto} {choice:04b} {again}: {first:?}");
                let mut entries = first[..again].to_vec();
                let mut world = world.clone();
                for entry in &entries[upto..] {
                    if let Entry::Delivered(sequence) = entry {
                        let sent = first[..again].iter().rev().find_map(|e| match e {
                            Entry::Message(m) if m.sequence == *sequence => Some(m.clone()),
                            _ => None,
                        });
                        let sent = sent.unwrap();
                        if !world.has.contains(&sent) {
                            world.has.push(sent);
                        }
                    }
                    world.slot_free |= *entry == Entry::Settled;
                }
                world.away = false;
                world.survivor = false;
                settle(&mut entries, &mut world);
                ended_well(&world, &about);
                tried += 1;
            }
        }
    }
    assert!(tried > 500, "{tried}");
}

/// A message as the helper writes it, under this number.
fn message(sequence: u64, kind: Kind) -> Entry {
    let said = Said {
        event_id: u128::from(sequence) * 100 + kind as u128,
        epoch: 9,
        sequence,
        at: STARTED,
        event: Event::SessionClosed,
    };
    Entry::Message(Message {
        kind,
        sequence,
        event_id: said.event_id,
        bytes: encode(&said).unwrap(),
    })
}

/// SEC-RES-004: a workload's start that is over the audit quota is given up, and
/// what was written after it takes the numbers that are free. That follows from
/// the file alone, so every reading gives the same.
#[test]
fn a_refused_start_of_the_workload_leaves_no_gap() {
    let mut all = entries(whole());
    all.truncate(5);
    all.extend([
        Entry::Starting(STARTED),
        message(3, Kind::WorkloadStarted),
        message(4, Kind::TimeLimit),
        message(5, Kind::Outcome),
        Entry::Refused(3),
    ]);
    let after = state(&all);
    assert_eq!(after, state(&all));
    let send = after.to_do().send;
    let kinds: Vec<_> = send.iter().map(|m| (m.kind, m.sequence)).collect();
    assert_eq!(kinds, [(Kind::TimeLimit, 3), (Kind::Outcome, 4)]);
    for (one, sequence) in send.iter().zip(3..) {
        let said = read(&mut &one.bytes[..]).unwrap();
        assert_eq!((said.sequence, said.event_id), (sequence, one.event_id));
    }
    assert_eq!(after.next_sequence(), 5);

    // Nothing else behind the intent can be refused for good.
    let mut limit = all[..5].to_vec();
    limit.extend([Entry::Starting(STARTED), message(3, Kind::TimeLimit)]);
    assert!(state(&limit).add(&Entry::Refused(3)).is_err());
}

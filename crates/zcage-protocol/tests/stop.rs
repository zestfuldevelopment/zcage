//! SEC-RES-002, SEC-AUD-005: the record that says the user asked for a stop, and the
//! outcomes that name it, arrive as they were sent, and none names itself.

use std::time::Duration;
use zcage_protocol::message::Label;
use zcage_protocol::message::audit::{Event, Launched, Outcome, Said, encode, read};

/// The ID of every record here.
const OWN: u128 = 6;

fn launch() -> Launched {
    Launched {
        request_id: 1,
        caller: 1000,
        parent: Some(2),
        workload: 3,
        sandbox: 4,
        gvisor: Label::new("release-fixture").unwrap(),
        policy_revision: [5; 32],
        rules: vec![Label::new("rule-read").unwrap()],
    }
}

fn said(event: Event) -> Said {
    Said {
        event_id: OWN,
        epoch: 7,
        sequence: 8,
        at: Duration::from_secs(9),
        event,
    }
}

fn why(intent: u128) -> Said {
    said(Event::Stop {
        launch: launch(),
        intent,
    })
}

fn end(outcome: Outcome) -> Said {
    said(Event::Outcome {
        launch: launch(),
        intent: 10,
        outcome,
    })
}

fn ran(cancellation: Option<u128>) -> Said {
    end(Outcome::Stopped {
        started: Duration::from_secs(8),
        ended: Duration::from_secs(9),
        cancellation,
    })
}

fn never(cancellation: Option<u128>) -> Said {
    end(Outcome::StoppedBeforeStart { cancellation })
}

#[test]
fn the_records_of_a_stop_arrive_as_they_were_sent() {
    let all = [
        why(10),
        ran(Some(11)),
        ran(None),
        never(Some(11)),
        never(None),
    ];
    for sent in all {
        let bytes = encode(&sent).unwrap();
        let mut rest = &bytes[..];
        assert_eq!(read(&mut rest).unwrap(), sent);
        assert!(rest.is_empty());
    }
}

#[test]
fn a_record_of_a_stop_does_not_name_itself() {
    assert!(encode(&why(OWN)).is_err());
    assert!(encode(&ran(Some(OWN))).is_err());
    assert!(encode(&never(Some(OWN))).is_err());
}

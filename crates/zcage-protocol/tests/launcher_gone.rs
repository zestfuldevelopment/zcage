//! SEC-RES-002, SEC-AUD-005: the record that says the launcher is gone, and the
//! outcome that names it, arrive as they were sent, and neither names itself.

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
    said(Event::LauncherGone {
        launch: launch(),
        intent,
    })
}

fn end(cancellation: Option<u128>) -> Said {
    said(Event::Outcome {
        launch: launch(),
        intent: 10,
        outcome: Outcome::LauncherGone {
            started: Duration::from_secs(8),
            ended: Duration::from_secs(9),
            cancellation,
        },
    })
}

#[test]
fn the_records_of_a_launcher_that_is_gone_arrive_as_they_were_sent() {
    for sent in [why(10), end(Some(11)), end(None)] {
        let bytes = encode(&sent).unwrap();
        let mut rest = &bytes[..];
        assert_eq!(read(&mut rest).unwrap(), sent);
        assert!(rest.is_empty());
    }
}

#[test]
fn the_record_of_why_does_not_name_itself_as_its_intent() {
    assert!(encode(&why(OWN)).is_err());
}

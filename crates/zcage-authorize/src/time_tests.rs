//! What `authorize` does with each reading of the clock, which only the crate
//! can supply.

use crate::*;
use std::fs;
use std::os::unix::fs::MetadataExt;
use zcage_policy::{Reason, Right};

const POLICY: &[u8] = br#"{"format":"zcage.policy/v1alpha1","rules":[
    {"id":"a","subject":"explorer","resource":{"kind":"file_tree","name":"a"},"allow":["read"]},
    {"id":"b","subject":"explorer","resource":{"kind":"file_tree","name":"b"},"allow":["read"]}]}"#;

/// A store over two fresh directories, `a`, which is required, and `b`.
fn run(
    test: &str,
    readings: &[Option<u64>],
    inputs: &[&str],
) -> (Result<LaunchOrder, Refusal>, usize) {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap();
    let base = base.join(format!("zcage-time-{}-{test}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let resource = |name: &str, key| {
        let path = base.join(name);
        fs::create_dir(&path).unwrap();
        let found = fs::metadata(&path).unwrap();
        Resource {
            name: name.into(),
            key: ResourceKey::new(key),
            path,
            device: found.dev(),
            inode: found.ino(),
            created: made(&found),
        }
    };
    let store = Store {
        policy: POLICY.to_vec(),
        profile: Profile {
            name: "explorer".into(),
            subject: SubjectId::new(1),
            lifetime: Duration::from_millis(100),
            rights: RightSet::none().with(Right::Read),
            required: vec!["a".into()],
            backend: BACKEND.to_owned(),
            limits: Limits {
                cpu_thousandths: 1000,
                memory_bytes: 1 << 28,
                processes: 16,
                scratch_bytes: 1 << 20,
                wall_ms: 60_000,
                input_bytes: 1 << 20,
                input_entries: 100,
            },
        },
        others: Vec::new(),
        resources: vec![resource("a", 1), resource("b", 2)],
        settings: Settings::default(),
        files: Vec::new(),
        own: place::Own::none(),
    };
    let mut readings = readings.iter();
    let mut read = 0;
    let asked = Asked {
        inputs,
        ..Asked::default()
    };
    let mut report = Report::new(&store, &asked);
    let result = authorize_at(&store, &asked, &mut report, || {
        read += 1;
        readings.next().copied().flatten().map(Timestamp)
    });
    fs::remove_dir_all(&base).unwrap();
    (result, read)
}

fn denied_for_time(decided: &Decided) -> bool {
    decided.decided_at.is_none()
        && matches!(decided.answer, Answer::Denied(Reason::TimeUnavailable))
}

#[test]
fn the_clock_is_read_for_each_decision_and_once_more() {
    let readings = [Some(1000), Some(1010), Some(1020)];
    let (result, read) = run("each", &readings, &["a", "b"]);
    let order = result.unwrap();
    assert_eq!(read, 3);
    let [a, b] = order.decisions() else {
        panic!("two decisions")
    };
    assert_eq!(a.decided_at.map(|t| t.0), Some(1000));
    assert_eq!(b.decided_at.map(|t| t.0), Some(1010));
    assert_eq!(b.requested_expires_at.0, 1110);
    assert_eq!(order.expires_at().0, 1100, "the earliest");
}

#[test]
fn no_time_is_passed_on_as_no_time_and_denied() {
    let (result, _) = run("none", &[None], &["a"]);
    let refusal = result.unwrap_err();
    assert_eq!(refusal.why(), &Why::Denied("a".into()));
    assert!(denied_for_time(&refusal.decisions()[0]));
}

#[test]
fn a_clock_that_goes_backwards_stays_unusable() {
    let readings = [Some(1000), Some(999), Some(2000)];
    let (result, _) = run("backwards", &readings, &["a", "b"]);
    let refusal = result.unwrap_err();
    assert_eq!(refusal.why(), &Why::NoTime);
    assert!(refusal.decisions()[0].in_full());
    assert!(denied_for_time(&refusal.decisions()[1]));
}

#[test]
fn a_grant_that_expired_before_the_order_is_made_gives_none() {
    let (result, _) = run("late", &[Some(1000), Some(1100)], &["a"]);
    let refusal = result.unwrap_err();
    assert_eq!(refusal.why(), &Why::Expired("a".into()));
    assert!(refusal.decisions()[0].in_full());
}

#[test]
fn an_order_needs_a_time_to_be_checked_against() {
    let (result, _) = run("unchecked", &[Some(1000), None], &["a"]);
    assert_eq!(result.unwrap_err().why(), &Why::NoTime);
}

fn made(found: &fs::Metadata) -> u64 {
    let made = found.created().ok();
    made.map_or(0, |at| at.duration_since(UNIX_EPOCH).unwrap().as_secs())
}

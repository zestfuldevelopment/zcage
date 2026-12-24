//! SEC-AUTH-005 and SEC-AUD-003: what the helper is asked for is what the core
//! granted, for a real order.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Duration;
use zcage_authorize::{
    Asked, LaunchOrder, Profile, Resource, SomeLimits, Store, authorize, authorize_as,
};
use zcage_launcher::order::{NotAsked, message, takes, unsupported};
use zcage_policy::{ResourceKey, Right, RightSet, SubjectId};
use zcage_protocol::message::{Ask, Command, Label, Launch, Limits, Rights, encode_ask, read_ask};

const LIMITS: Limits = Limits {
    cpu_thousandths: 500,
    memory_bytes: 1 << 28,
    processes: 32,
    scratch_bytes: 1 << 20,
    wall_ms: 1000,
    input_bytes: 1000,
    input_entries: 10,
};

/// An order for the inputs `asked`. The policy lets each be read, by a rule of
/// the name `allow-<input>`.
fn order(test: &str, asked: &[&str]) -> LaunchOrder {
    let read = RightSet::none().with(Right::Read);
    authorize(&store(test, asked, "explorer", read), asked).unwrap()
}

fn store(test: &str, asked: &[&str], profile: &str, rights: RightSet) -> Store {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("order-{test}"));
    let _ = fs::remove_dir_all(&base);
    let mut resources = Vec::new();
    let mut rules = Vec::new();
    for (key, name) in (7..).zip(asked) {
        let path = base.join(name.replace(' ', "-"));
        fs::create_dir_all(&path).unwrap();
        let path = fs::canonicalize(path).unwrap();
        let facts = fs::metadata(&path).unwrap();
        rules.push(format!(
            r#"{{"id":"allow-{key}","subject":"{profile}","resource":{{"kind":"file_tree","name":"{name}"}},"allow":["read","write"]}}"#
        ));
        resources.push(Resource {
            name: (*name).to_owned(),
            key: ResourceKey::new(key),
            path,
            device: facts.dev(),
            inode: facts.ino(),
            created: made(&facts),
        });
    }
    let policy = format!(
        r#"{{"format":"zcage.policy/v1alpha1","rules":[{}]}}"#,
        rules.join(",")
    );
    let profile = Profile {
        name: profile.into(),
        subject: SubjectId::new(5),
        lifetime: Duration::from_secs(60),
        rights,
        required: vec![],
        limits: LIMITS,
    };
    Store::fixture(policy.into_bytes(), profile, resources)
}

fn ask(order: &LaunchOrder) -> Result<Launch, NotAsked> {
    let command = Command::new(vec!["/probe".to_owned()]).unwrap();
    message(order, 99, command)
}

#[test]
fn the_message_says_what_was_granted() {
    let order = order("granted", &["source"]);
    assert!(takes(&order));
    let asked = ask(&order).unwrap();
    let g = &asked.granted;
    let read = Rights {
        read: true,
        write: false,
    };
    assert_eq!(asked.request_id, order.request_id());
    assert_eq!(asked.policy_revision, order.policy_revision().get());
    assert_eq!((g.event_id, g.resource), (99, 7));
    assert_eq!(Some(g.input.clone()), Label::new("source"));
    assert_eq!(g.recipient.subject, 5);
    assert_ne!(g.requester, g.recipient);
    // The policy allows writing too, and nobody asked for that.
    assert_eq!((g.requested, g.held), (read, read));
    assert_eq!(g.delegable, Rights::default());
    assert_eq!(g.rules, [Label::new("allow-7").unwrap()]);
    assert_eq!(g.expires_at_ms, g.decided_at_ms + 60_000);
    assert_eq!(asked.limits, LIMITS);
    let sent = encode_ask(&Ask::Launch(Box::new(asked.clone()))).unwrap();
    assert_eq!(read_ask(&mut &sent[..]), Ok(Ask::Launch(Box::new(asked))));
}

#[test]
fn an_order_with_two_inputs_is_not_cut_to_one() {
    let order = order("two", &["source", "notes"]);
    assert_eq!(ask(&order), Err(NotAsked::NotOneInput));
    assert!(!takes(&order));
}

/// SEC-POL-004: nobody hands over other limits than those of the order.
#[test]
fn the_limits_are_those_that_the_order_settled() {
    let read = RightSet::none().with(Right::Read);
    let store = store("limits", &["source"], "explorer", read);
    let asked = Asked {
        inputs: &["source"],
        limits: SomeLimits {
            wall_ms: Some(LIMITS.wall_ms - 1),
            processes: Some(LIMITS.processes + 1),
            ..SomeLimits::default()
        },
        ..Asked::default()
    };
    let order = authorize_as(&store, &asked).0.unwrap();
    let limits = Limits {
        wall_ms: LIMITS.wall_ms - 1,
        ..LIMITS
    };
    assert_eq!(ask(&order).unwrap().limits, limits);
}

#[test]
fn a_profile_that_this_version_cannot_enforce_is_not_asked_for() {
    let read = RightSet::none().with(Right::Read);
    let write = RightSet::none().with(Right::Write);
    let (name, only) = ("explorer_profile", "read_only_inputs");
    for (n, (profile, rights, unmet)) in [
        ("explorer", read, vec![]),
        ("builder", read, vec![name]),
        ("explorer", read.with(Right::Write), vec![only]),
        ("builder", write, vec![name, only]),
    ]
    .into_iter()
    .enumerate()
    {
        let store = store(&format!("unsupported-{n}"), &["source"], profile, rights);
        assert_eq!(unsupported(&store), unmet);
        let asked = ask(&authorize(&store, &["source"]).unwrap());
        assert_eq!(
            asked.err(),
            (!unmet.is_empty()).then_some(NotAsked::Profile)
        );
    }
}

/// When it was made, as the owner's store says it.
fn made(facts: &fs::Metadata) -> u64 {
    let made = facts.created().ok();
    made.map_or(0, |at| {
        at.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
    })
}

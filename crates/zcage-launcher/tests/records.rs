//! SEC-AUD-003 and SEC-AUD-005: what the core answered and why a launch did not
//! go ahead reach the collector, in order, and `Ok` is said only when the
//! collector has them. Orders and refusals are real ones. The collector is told
//! who its peers are, so nothing here runs as root.
#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zcage_audit_collector::evidence::{Evidence, Files, Keys};
use zcage_audit_collector::service::{Limits, Running, Sockets, UserOf, start_limited};
use zcage_audit_collector::usage::{Allowances, init};
use zcage_audit_store::{Store as AuditStore, check};
use zcage_authorize::{
    Asked, BACKEND, LaunchOrder, Profile, Refusal, Resource, SomeLimits, Store, authorize,
    authorize_as,
};
use zcage_launcher::order;
use zcage_launcher::records::{NotRecorded, Records, SOCKET, Stopped};
use zcage_policy::{ResourceKey, Right, RightSet, SubjectId};
use zcage_protocol::message::audit::{
    Answer, Connection, Event, Launched, Redacted, Said, Sent, Standing, State as Session, Why,
    encode_answer, encode_room_question, read_sent,
};
use zcage_protocol::message::needs::{Condition, Found, State};
use zcage_protocol::message::{Command, Label, Reason as Helper, read_greeting, write_greeting};

const USER: u32 = 1001;
/// Long enough for a busy runner, where the collector answers.
const PATIENT: Duration = Duration::from_secs(30);

/// A new folder for one test, short, as a socket's path is.
struct Ground(PathBuf);

impl Ground {
    fn new() -> Ground {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("zc-l-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        AuditStore::init(&path.join("s")).unwrap();
        Files::init(&path.join("ev")).unwrap();
        Keys::init(&path.join("keys")).unwrap();
        Ground(path)
    }

    fn launcher(&self) -> PathBuf {
        self.0.join("l")
    }

    fn records(&self) -> Records {
        Records::new(self.launcher(), PATIENT).unwrap()
    }

    fn collector(&self) -> Running {
        self.collector_with(None)
    }

    /// One whose member has an allowance of 100 KiB for launches, and a clock
    /// that stands.
    fn limited_collector(&self) -> Running {
        self.limited_at(Box::new(|| Duration::from_secs(1000)))
    }

    /// The same, with the clock that the test gives.
    fn limited_at(&self, clock: Box<dyn Fn() -> Duration + Send + Sync>) -> Running {
        let folder = self.0.join("usage");
        fs::create_dir(&folder).unwrap();
        init(&folder, &self.0.join("s")).unwrap();
        self.collector_with(Some(Allowances {
            folder,
            audit_bytes: (64 << 20) + (800 << 10),
            members: 1,
            boot: 1,
            clock,
            every: Duration::from_secs(3600),
        }))
    }

    fn collector_with(&self, allowances: Option<Allowances>) -> Running {
        let bound = |name| {
            let path = self.0.join(name);
            let _ = fs::remove_file(&path);
            UnixListener::bind(path).unwrap()
        };
        let sockets = Sockets {
            helper: bound("h"),
            launcher: bound("l"),
        };
        let helper = self.0.join("h");
        let user_of: UserOf = Box::new(move |peer| {
            let at = peer.local_addr()?;
            let root = at.as_pathname() == Some(helper.as_path());
            Ok(if root { 0 } else { USER })
        });
        let host = Label::new("host-fixture").unwrap();
        let evidence = Evidence::at(
            &self.0.join("ev"),
            &self.0.join("keys"),
            &self.0.join("audit.json"),
        );
        let store = self.0.join("s");
        let limits = Limits::default();
        start_limited(&store, evidence, sockets, host, user_of, limits, allowances).unwrap()
    }

    /// The stored records that launchers sent, read without the store's crate.
    fn stored(&self) -> Vec<Value> {
        let bytes = fs::read(self.0.join("s/segment-0000000000000001")).unwrap();
        let mut rest = &bytes[92..];
        let mut records = Vec::new();
        while !rest.is_empty() {
            let length = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let record: Value = serde_json::from_slice(&rest[12..12 + length]).unwrap();
            if record["producer"]["role"] == "launcher" {
                records.push(record);
            }
            rest = &rest[12 + length + 32..];
        }
        records
    }

    /// An order or a refusal for the inputs `asked`, of which the policy lets
    /// those in `allowed` be read, and those in `write` written too. Where there
    /// is one of those, the profile needs both rights. `required` must be
    /// granted.
    fn ask(
        &self,
        asked: &[&str],
        allowed: &[&str],
        required: &[&str],
    ) -> Result<LaunchOrder, Refusal> {
        self.ask_to_write(asked, allowed, &[], required)
    }

    fn ask_to_write(
        &self,
        asked: &[&str],
        allowed: &[&str],
        write: &[&str],
        required: &[&str],
    ) -> Result<LaunchOrder, Refusal> {
        authorize(&self.store(allowed, write, required), asked)
    }

    fn store(&self, allowed: &[&str], write: &[&str], required: &[&str]) -> Store {
        self.store_at(["source", "notes"], allowed, write, required)
    }

    /// `folders` says where `source` and `notes` are.
    fn store_at(
        &self,
        folders: [&str; 2],
        allowed: &[&str],
        write: &[&str],
        required: &[&str],
    ) -> Store {
        self.store_with(BACKEND, folders, allowed, write, required)
    }

    fn store_with(
        &self,
        backend: &str,
        folders: [&str; 2],
        allowed: &[&str],
        write: &[&str],
        required: &[&str],
    ) -> Store {
        let mut resources = Vec::new();
        let mut rules = Vec::new();
        for (key, name) in (7..).zip(["source", "notes"]) {
            let path = self.0.join(folders[usize::from(name == "notes")]);
            fs::create_dir_all(&path).unwrap();
            let path = fs::canonicalize(path).unwrap();
            let facts = fs::metadata(&path).unwrap();
            if allowed.contains(&name) {
                let rights = match write.contains(&name) {
                    true => r#""read","write""#,
                    false => r#""read""#,
                };
                rules.push(format!(
                    r#"{{"id":"allow-{key}","subject":"explorer","resource":{{"kind":"file_tree","name":"{name}"}},"allow":[{rights}]}}"#
                ));
            }
            resources.push(Resource {
                name: name.to_owned(),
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
            name: "explorer".into(),
            subject: SubjectId::new(5),
            lifetime: Duration::from_secs(60),
            rights: match write.is_empty() {
                true => RightSet::none().with(Right::Read),
                false => RightSet::none().with(Right::Read).with(Right::Write),
            },
            required: required.iter().map(|r| (*r).to_owned()).collect(),
            backend: backend.to_owned(),
            limits: zcage_protocol::message::Limits {
                cpu_thousandths: 1000,
                memory_bytes: 1 << 28,
                processes: 16,
                scratch_bytes: 1 << 20,
                wall_ms: 60_000,
                input_bytes: 1 << 20,
                input_entries: 100,
            },
        };
        Store::fixture(policy.into_bytes(), profile, resources)
    }

    fn order(&self) -> LaunchOrder {
        self.ask(&["source"], &["source"], &["source"]).unwrap()
    }
}

impl Drop for Ground {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The type of each stored record of a launcher, and the reason where there is
/// one.
fn told(records: &[Value]) -> Vec<String> {
    let of = |r: &Value| {
        let kind = r["event_type"].as_str().unwrap().to_owned();
        let body = &r["body"];
        let said = body["reason"]["value"].as_str();
        let said = said.filter(|_| kind == "launch.refused");
        let said = said.or_else(|| body["decision"]["value"].as_str());
        said.map_or(kind.clone(), |said| format!("{kind} {said}"))
    };
    records.iter().map(of).collect()
}

const STARTED: &str = "producer.epoch_started";
const CLOSED: &str = "producer.epoch_closed";
const GRANTED: &str = "authorization.decision granted";
const DENIED: &str = "authorization.decision denied";

#[test]
fn the_collector_takes_an_intent_for_the_decision_that_the_launcher_recorded() {
    let ground = Ground::new();
    let running = ground.collector();
    let order = ground.order();
    let mut records = ground.records();
    let [decision] = records.ordered(&order).unwrap()[..] else {
        panic!("one input, one decision");
    };
    let command = Command::new(vec!["/probe".to_owned()]).unwrap();
    let launch = order::message(&order, &[decision], command).unwrap();
    let granted = &launch.granted[0];
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let said = |event_id, sequence, event| Said {
        event_id,
        epoch: 0x900,
        sequence,
        at: now,
        event,
    };
    let stream = UnixStream::connect(ground.0.join("h")).unwrap();
    let mut helper = Connection::open(stream).unwrap();
    let started = said(1, 1, Event::SessionStarted);
    assert_eq!(helper.tell(&started).unwrap(), Answer::Kept);
    let intent = Event::Intent {
        launch: Launched {
            request_id: launch.request_id,
            caller: USER,
            parent: Some(granted.parent),
            workload: launch.recipient.subject,
            sandbox: launch.recipient.sandbox,
            gvisor: Label::new("release-fixture").unwrap(),
            policy_revision: launch.policy_revision,
            rules: granted.rules.clone(),
        },
        profile: launch.profile.clone(),
        decisions: vec![granted.event_id],
        command: Redacted::of(&launch.command),
        limits: launch.limits,
    };
    assert_eq!(helper.tell(&said(2, 2, intent)).unwrap(), Answer::Kept);
    records.close().unwrap();
    running.stop().unwrap();
    assert_eq!(told(&ground.stored()), [STARTED, GRANTED, CLOSED]);
}

#[test]
fn the_collector_takes_an_intent_for_the_decisions_of_two_inputs() {
    let ground = Ground::new();
    let running = ground.collector();
    let both = ["notes", "source"];
    let order = ground.ask(&both, &both, &[]).unwrap();
    let mut records = ground.records();
    let ids = records.ordered(&order).unwrap();
    let command = Command::new(vec!["/probe".to_owned()]).unwrap();
    let launch = order::message(&order, &ids, command).unwrap();
    let granted = &launch.granted;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let said = |event_id, sequence, event| Said {
        event_id,
        epoch: 0x900,
        sequence,
        at: now,
        event,
    };
    let stream = UnixStream::connect(ground.0.join("h")).unwrap();
    let mut helper = Connection::open(stream).unwrap();
    let started = said(1, 1, Event::SessionStarted);
    assert_eq!(helper.tell(&started).unwrap(), Answer::Kept);
    let intent = Event::Intent {
        launch: Launched {
            request_id: launch.request_id,
            caller: USER,
            // Each has an authority of its own.
            parent: None,
            workload: launch.recipient.subject,
            sandbox: launch.recipient.sandbox,
            gvisor: Label::new("release-fixture").unwrap(),
            policy_revision: launch.policy_revision,
            rules: granted.iter().flat_map(|g| g.rules.clone()).collect(),
        },
        profile: launch.profile.clone(),
        decisions: granted.iter().map(|g| g.event_id).collect(),
        command: Redacted::of(&launch.command),
        limits: launch.limits,
    };
    assert_eq!(helper.tell(&said(2, 2, intent)).unwrap(), Answer::Kept);
    records.close().unwrap();
    running.stop().unwrap();
    assert_eq!(told(&ground.stored()), [STARTED, GRANTED, GRANTED, CLOSED]);
}

#[test]
fn a_launch_that_stops_after_its_order_says_which_decision_it_followed() {
    let seen = |name| json!({ "status": "present", "value": name, "source": "host_observed" });
    let not = |reason| json!({ "status": "absent", "reason": reason });
    // The helper's reason, if it was the helper that refused (SEC-AUD-003).
    for (what, reason, detail, written) in [
        (
            Stopped::Input,
            "input_refused",
            Some(Helper::InputRefused),
            seen("input_refused"),
        ),
        (
            Stopped::Order,
            "order_refused",
            Some(Helper::OverCap),
            seen("over_cap"),
        ),
        (Stopped::Order, "order_refused", None, not("not_observed")),
        (
            Stopped::Audit,
            "audit_unavailable",
            None,
            not("not_applicable"),
        ),
    ] {
        let ground = Ground::new();
        let running = ground.collector();
        let order = ground.order();
        let mut records = ground.records();
        let ids = records.ordered(&order).unwrap();
        records.stopped(what, None, detail).unwrap();
        records.close().unwrap();
        running.stop().unwrap();
        let stored = ground.stored();
        let refused = format!("launch.refused {reason}");
        assert_eq!(told(&stored), [STARTED, GRANTED, &refused, CLOSED]);
        let refusal = &stored[2];
        let after = &refusal["body"]["authorization_event_id"]["value"];
        assert_eq!(*after, stored[1]["event_id"], "{reason}");
        assert_eq!(
            after.as_str().unwrap().replace('-', ""),
            format!("{:032x}", ids[0])
        );
        assert_eq!(refusal["request_id"], stored[1]["request_id"]);
        assert_eq!(refusal["body"]["profile"]["value"], "explorer");
        assert_eq!(refusal["body"]["detail"], written, "{reason}");
        assert_eq!(refusal["who"]["workload"], stored[1]["who"]["workload"]);
    }
}

/// SEC-PLAT-002, SEC-AUD-003: the record names everything that kept the launch from
/// starting, and does not call it a bad order.
#[test]
fn a_machine_that_is_not_ready_is_recorded_with_all_that_is_missing() {
    let good = Condition::ALL
        .iter()
        .fold(Found::NOTHING_CHECKED, |f, &c| f.with(c, State::Holds));
    let untested = good.with(Condition::TestedSystem, State::Fails(Helper::NotEvaluated));
    let two = untested.with(Condition::Noswap, State::Fails(Helper::Noswap));
    let open = good.with(Condition::Collector, State::NotChecked);
    let seen = |name| json!({ "status": "present", "value": name, "source": "host_observed" });
    let not = json!({ "status": "absent", "reason": "not_applicable" });
    for (found, unmet, detail) in [
        (untested, vec!["not_evaluated"], seen("not_evaluated")),
        (two, vec!["not_evaluated", "noswap"], seen("not_evaluated")),
        // Nothing is known to fail, and nothing started all the same.
        (open, vec!["collector_not_checked"], not),
    ] {
        let ground = Ground::new();
        let running = ground.collector();
        let order = ground.order();
        let mut records = ground.records();
        records.ordered(&order).unwrap();
        records
            .stopped(Stopped::NotReady(found), None, None)
            .unwrap();
        records.close().unwrap();
        running.stop().unwrap();
        let stored = ground.stored();
        let refused = "launch.refused prerequisite_unmet";
        assert_eq!(told(&stored), [STARTED, GRANTED, refused, CLOSED]);
        let body = &stored[2]["body"];
        assert_eq!(body["unmet"]["value"], json!(unmet));
        assert_eq!(body["detail"], detail, "{unmet:?}");
        let after = &body["authorization_event_id"]["value"];
        assert_eq!(*after, stored[1]["event_id"]);
    }

    // The helper never says this, and there is nothing to write.
    let ground = Ground::new();
    let running = ground.collector();
    let mut records = ground.records();
    records.ordered(&ground.order()).unwrap();
    let nothing = records.stopped(Stopped::NotReady(good), None, None);
    assert!(nothing.is_err(), "{nothing:?}");
    running.stop().unwrap();
}

#[test]
fn a_refusal_records_each_decision_and_a_reason_only_where_they_do_not_say_all() {
    type Asked = [&'static [&'static str]; 3];
    let cases: [(&str, Asked, &[&str]); 4] = [
        // Nothing granted: the decisions say all.
        (
            "nothing",
            [&["source", "notes"], &[], &["source"]],
            &[STARTED, DENIED, DENIED, CLOSED],
        ),
        (
            "a required one",
            [&["source", "notes"], &["notes"], &["source"]],
            &[
                STARTED,
                DENIED,
                GRANTED,
                "launch.refused input_not_granted",
                CLOSED,
            ],
        ),
        (
            "one not asked for",
            [&["notes"], &["notes"], &["source"]],
            &[STARTED, "launch.refused invalid_request", CLOSED],
        ),
        (
            "one asked for twice",
            [&["source", "source"], &["source"], &[]],
            &[STARTED, "launch.refused invalid_request", CLOSED],
        ),
    ];
    for (name, [asked, allowed, required], want) in cases {
        let ground = Ground::new();
        let running = ground.collector();
        let refusal = ground.ask(asked, allowed, required).unwrap_err();
        let mut records = ground.records();
        records.refused(&refusal, "explorer").unwrap();
        records.close().unwrap();
        running.stop().unwrap();
        let stored = ground.stored();
        assert_eq!(told(&stored), want, "{name}");
        if name == "a required one" {
            let after = &stored[3]["body"]["authorization_event_id"]["value"];
            assert_eq!(*after, stored[1]["event_id"]);
        }
        let report = check(&ground.0.join("s")).unwrap();
        assert!(report.conflicts.is_empty(), "{name}: {report:?}");
    }
}

/// SEC-POL-004: the file is refused, or it leaves out an input that nothing starts
/// without. The record names the decision about that input, and not the last one.
#[test]
fn a_repository_file_that_ends_a_launch_is_recorded_with_its_input() {
    let head = r#"{"format":"zcage.repository/v1alpha1""#;
    for (input, rest) in [
        ("source", r#","rights":["write"]}"#),
        ("notes", r#","leave_out":["source"]}"#),
    ] {
        let ground = Ground::new();
        let running = ground.collector();
        fs::create_dir(ground.0.join(input)).unwrap();
        let file = ground.0.join(input).join(".zcage.json");
        fs::write(file, format!("{head}{rest}")).unwrap();
        let both = ["source", "notes"];
        let refusal = ground.ask(&both, &both, &["source"]).unwrap_err();
        let mut records = ground.records();
        records.refused(&refusal, "explorer").unwrap();
        records.close().unwrap();
        running.stop().unwrap();
        let stored = ground.stored();
        let refused = "launch.refused input_refused";
        assert_eq!(told(&stored), [STARTED, GRANTED, GRANTED, refused, CLOSED]);
        let after = &stored[3]["body"]["authorization_event_id"]["value"];
        assert_eq!(*after, stored[1]["event_id"], "{input}");
        assert_eq!(stored[1]["body"]["committed"]["value"], true);
        let report = check(&ground.0.join("s")).unwrap();
        assert!(report.conflicts.is_empty(), "{report:?}");
    }
}

/// SEC-POL-004: the caller asks for what only the owner can choose.
#[test]
fn a_caller_that_asks_for_more_is_recorded_as_an_invalid_request() {
    let ground = Ground::new();
    let running = ground.collector();
    let store = ground.store(&["source"], &[], &["source"]);
    let mut records = ground.records();
    let ask = |profile, wall_ms| {
        let asked = Asked {
            inputs: &["source"],
            profile,
            limits: SomeLimits {
                wall_ms,
                ..SomeLimits::default()
            },
            messages: None,
        };
        authorize_as(&store, &asked).0
    };
    for refused in [ask(Some("builder"), None), ask(None, Some(0))] {
        records.refused(&refused.unwrap_err(), "explorer").unwrap();
    }
    running.stop().unwrap();
    let invalid = "launch.refused invalid_request";
    assert_eq!(told(&ground.stored()), [STARTED, invalid, invalid]);
}

#[test]
fn a_profile_that_this_version_cannot_enforce_is_recorded_with_what_is_missing() {
    let ground = Ground::new();
    let running = ground.collector();
    let mut records = ground.records();
    let unmet = vec!["explorer_profile".to_owned(), "read_only_inputs".to_owned()];
    records.unsupported("builder", unmet.clone()).unwrap();
    running.stop().unwrap();
    let stored = ground.stored();
    assert_eq!(
        told(&stored),
        [STARTED, "launch.refused profile_unsupported"]
    );
    assert_eq!(stored[1]["body"]["profile"]["value"], "builder");
    let said = &stored[1]["body"]["unmet"];
    assert_eq!(*said.get("value").unwrap_or(said), Value::from(unmet));
}

/// SEC-ISO-001: whether the launcher asked for an order or not, the record says the same.
#[test]
fn a_profile_with_another_backend_is_recorded_as_unsupported() {
    let ground = Ground::new();
    let running = ground.collector();
    let mut records = ground.records();
    let store = ground.store_with("runc", ["source", "notes"], &["source"], &[], &[]);
    let unmet = order::unsupported(&store);
    assert_eq!(unmet, ["gvisor_backend"]);
    let refusal = authorize(&store, &["source"]).unwrap_err();
    records.refused(&refusal, "explorer").unwrap();
    records.unsupported("explorer", unmet.clone()).unwrap();
    running.stop().unwrap();
    let stored = ground.stored();
    let refused = "launch.refused profile_unsupported";
    assert_eq!(told(&stored), [STARTED, refused, refused]);
    for record in &stored[1..] {
        let said = &record["body"]["unmet"];
        let said = said.get("value").unwrap_or(said);
        assert_eq!(*said, Value::from(unmet.clone()));
    }
}

/// SEC-POL-004: a mistake in the owner's store, so no decision is recorded, and the
/// refusal says which kind it is.
#[test]
fn a_folder_that_no_input_may_be_is_recorded_as_a_missing_prerequisite() {
    let ground = Ground::new();
    let running = ground.collector();
    let mut records = ground.records();
    let store = ground.store_at(["source", "source/deep"], &["source"], &[], &[]);
    let refusal = authorize(&store, &["source"]).unwrap_err();
    records.refused(&refusal, "explorer").unwrap();
    running.stop().unwrap();
    let stored = ground.stored();
    let refused = "launch.refused prerequisite_unmet";
    assert_eq!(told(&stored), [STARTED, refused]);
    let said = stored[1]["body"]["unmet"].to_string();
    assert!(said.contains("input_without_other_resource"), "{said}");
    let report = check(&ground.0.join("s")).unwrap();
    assert!(report.conflicts.is_empty(), "{report:?}");
}

#[test]
fn too_many_inputs_are_an_unmet_limit() {
    let ground = Ground::new();
    let running = ground.collector();
    let mut records = ground.records();
    let names: Vec<String> = (0..17).map(|n| format!("i{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let refusal = ground.ask(&names, &["source"], &[]).unwrap_err();
    records.refused(&refusal, "explorer").unwrap();
    records.close().unwrap();
    running.stop().unwrap();
    let stored = ground.stored();
    let refused = "launch.refused prerequisite_unmet";
    assert_eq!(told(&stored), [STARTED, refused, CLOSED]);
    let said = &stored[1]["body"]["unmet"];
    let unmet = Value::from(vec!["inputs_within_limit"]);
    assert_eq!(*said.get("value").unwrap_or(said), unmet);
}

#[test]
fn an_input_without_a_resource_is_recorded_as_unresolved() {
    let ground = Ground::new();
    let running = ground.collector();
    fs::create_dir_all(ground.0.join("source")).unwrap();
    let mut records = ground.records();
    // The policy has a rule for `source`, and a link is there now.
    let store = ground.store(&["source"], &[], &[]);
    fs::rename(ground.0.join("source"), ground.0.join("moved")).unwrap();
    std::os::unix::fs::symlink("moved", ground.0.join("source")).unwrap();
    let refusal = authorize(&store, &["source"]).unwrap_err();
    records.refused(&refusal, "explorer").unwrap();
    running.stop().unwrap();
    let stored = ground.stored();
    assert_eq!(told(&stored), [STARTED, DENIED]);
    let said = stored[1]["body"].to_string();
    assert!(said.contains("resource_unresolved"), "{said}");
    // No rule matches a resource that nobody knows.
    let rules = |record: &Value| record["why"]["policy_rules"]["value"].clone();
    assert_eq!(rules(&stored[1]), Value::Array(Vec::new()));
    let report = check(&ground.0.join("s")).unwrap();
    assert!(report.conflicts.is_empty(), "{report:?}");
}

#[test]
fn an_input_granted_in_part_is_recorded_as_not_committed() {
    let ground = Ground::new();
    let running = ground.collector();
    let both = ["source", "notes"];
    let refusal = ground.ask_to_write(&both, &both, &["notes"], &both);
    let mut records = ground.records();
    records.refused(&refusal.unwrap_err(), "explorer").unwrap();
    running.stop().unwrap();
    let stored = ground.stored();
    let refused = "launch.refused input_not_granted";
    assert_eq!(told(&stored), [STARTED, GRANTED, GRANTED, refused]);
    let committed = |n: usize| stored[n]["body"]["committed"]["value"].clone();
    assert_eq!([committed(1), committed(2)], [false, true]);
    let after = &stored[3]["body"]["authorization_event_id"]["value"];
    assert_eq!(*after, stored[1]["event_id"]);
}

#[test]
fn a_refused_input_is_named_by_its_own_decision() {
    let both = ["source", "notes"];
    for (input, decision) in [(Some("source"), 1), (Some("notes"), 2), (None, 2)] {
        let ground = Ground::new();
        let running = ground.collector();
        let mut records = ground.records();
        records
            .ordered(&ground.ask(&both, &both, &both).unwrap())
            .unwrap();
        records.stopped(Stopped::Input, input, None).unwrap();
        running.stop().unwrap();
        let stored = ground.stored();
        let after = &stored[3]["body"]["authorization_event_id"]["value"];
        assert_eq!(*after, stored[decision]["event_id"], "{input:?}");
    }
}

#[test]
fn what_did_not_arrive_goes_first_when_the_collector_is_back() {
    let ground = Ground::new();
    let order = ground.order();
    let mut records = ground.records();
    // No collector: it is not waited for.
    let since = Instant::now();
    let said = records.ordered(&order);
    assert!(matches!(said, Err(NotRecorded::NotKept(_))), "{said:?}");
    assert!(since.elapsed() < PATIENT / 2);
    let running = ground.collector();
    records.stopped(Stopped::Audit, None, None).unwrap();
    records.close().unwrap();
    running.stop().unwrap();
    let want = [STARTED, GRANTED, "launch.refused audit_unavailable", CLOSED];
    assert_eq!(told(&ground.stored()), want);
}

/// A collector that greets and answers each message of a connection as `answer`
/// says, by the number of the message over all connections. `None` hangs up.
fn made_up(
    ground: &Ground,
    answer: impl Fn(usize) -> Option<Answer> + Send + 'static,
) -> Receiver<Vec<u8>> {
    let path = ground.launcher();
    let listener = UnixListener::bind(path).unwrap();
    let (taken, messages) = mpsc::channel();
    thread::spawn(move || {
        let mut n = 0;
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut serve = || -> io::Result<()> {
                read_greeting(&mut stream).map_err(|_| io::ErrorKind::Other)?;
                write_greeting(&mut stream)?;
                loop {
                    let mut length = [0; 4];
                    stream.read_exact(&mut length)?;
                    let mut body = vec![0; u32::from_be_bytes(length) as usize];
                    stream.read_exact(&mut body)?;
                    let _ = taken.send([length.to_vec(), body].concat());
                    n += 1;
                    let Some(answer) = answer(n) else {
                        return Ok(());
                    };
                    stream.write_all(&encode_answer(answer))?;
                }
            };
            let _ = serve();
        }
    });
    messages
}

#[test]
fn a_message_whose_connection_breaks_goes_out_again_as_it_was() {
    let ground = Ground::new();
    // The second message gets no answer the first two times.
    let messages = made_up(&ground, |n| (!(2..=3).contains(&n)).then_some(Answer::Kept));
    let order = ground.order();
    ground.records().ordered(&order).unwrap();
    let taken: Vec<Vec<u8>> = messages.try_iter().collect();
    assert_eq!(taken.len(), 4);
    assert!(taken[1] == taken[2] && taken[2] == taken[3], "{taken:?}");
    assert_ne!(taken[0], taken[1]);
}

#[test]
fn a_busy_collector_is_asked_again_and_one_that_did_not_keep_is_not() {
    let ground = Ground::new();
    let messages = made_up(&ground, |n| match n {
        1 => Some(Answer::Refused(Why::Busy)),
        _ => Some(Answer::Kept),
    });
    let order = ground.order();
    ground.records().ordered(&order).unwrap();
    assert_eq!(messages.try_iter().count(), 3);

    for why in [Why::NotKept, Why::Stopping, Why::StoreUnknown, Why::Invalid] {
        let ground = Ground::new();
        let messages = made_up(&ground, move |_| Some(Answer::Refused(why)));
        let said = ground.records().ordered(&ground.order());
        assert!(
            matches!(said, Err(NotRecorded::NotKept(_))),
            "{why:?} {said:?}"
        );
        assert_eq!(messages.try_iter().count(), 1, "{why:?}");
    }
    // SEC-RES-004: asking again at once would only be counted again.
    let ground = Ground::new();
    let messages = made_up(&ground, |_| Some(Answer::Refused(Why::OverLimit(70))));
    let said = ground.records().ordered(&ground.order());
    assert!(matches!(said, Err(NotRecorded::OverLimit(70))), "{said:?}");
    assert_eq!(messages.try_iter().count(), 1);
    let ground = Ground::new();
    let messages = made_up(&ground, |_| Some(Answer::Refused(Why::StorePartFull)));
    let said = ground.records().ordered(&ground.order());
    assert!(matches!(said, Err(NotRecorded::StorePartFull)), "{said:?}");
    assert_eq!(messages.try_iter().count(), 1);
    let ground = Ground::new();
    let _messages = made_up(&ground, |_| Some(Answer::Conflicting));
    let said = ground.records().ordered(&ground.order());
    assert!(matches!(said, Err(NotRecorded::Disputed)), "{said:?}");
}

/// SEC-RES-004, SEC-AUD-004: the allowance runs out in the middle of a session.
/// The session still gets its end, with no gap, and nothing is counted twice.
#[test]
fn a_session_over_its_limit_still_ends() {
    let ground = Ground::new();
    let running = ground.limited_collector();
    let order = ground.order();
    let mut records = ground.records();
    let mut kept = 0;
    let said = loop {
        match records.ordered(&order) {
            Ok(_) => kept += 1,
            Err(why) => break why,
        }
        assert!(kept < 100, "no limit");
    };
    assert!(matches!(said, NotRecorded::OverLimit(_)), "{said:?}");
    assert!(kept > 1, "{kept}");
    records.close().unwrap();

    let stream = UnixStream::connect(ground.launcher()).unwrap();
    let checked = Connection::open(&stream).unwrap().check().unwrap().unwrap();
    assert_eq!(
        (checked.sessions, checked.incomplete),
        (1, 0),
        "{checked:?}"
    );
    let stream = UnixStream::connect(ground.launcher()).unwrap();
    let mut asked = Connection::open(&stream).unwrap();
    let found = asked.ask(order.request_id()).unwrap().unwrap();
    assert_eq!(
        (found.standing, found.session),
        (Standing::Decided, Session::Complete)
    );
    running.stop().unwrap();

    let stored = ground.stored();
    let decisions = [GRANTED].repeat(kept);
    assert_eq!(
        told(&stored),
        [&[STARTED][..], &decisions, &[CLOSED]].concat()
    );
    for (n, record) in (1..).zip(&stored) {
        assert_eq!(record["producer"]["sequence"], json!(n));
    }
    let file = fs::read(ground.0.join("usage/usage")).unwrap();
    let file: Value = serde_json::from_slice(&file).unwrap();
    assert_eq!(file["members"][0]["counted"]["launches"], 1, "{file}");
}

/// SEC-RES-004, SEC-AUD-004: the same when the member's part of the store is full,
/// in the middle of a session. No time helps, and the end was paid with the start.
#[test]
fn a_session_whose_part_fills_up_still_ends() {
    let ground = Ground::new();
    let days = Arc::new(AtomicUsize::new(0));
    let passed = days.clone();
    let running = ground.limited_at(Box::new(move || {
        let days = passed.load(Ordering::SeqCst) as u64;
        Duration::from_secs(1000 + days * 86_400)
    }));
    let order = ground.order();
    // A session each day until one is refused for space, not for the day.
    let mut sessions = 0;
    let kept = loop {
        let mut records = ground.records();
        let mut kept = 0;
        let said = loop {
            match records.ordered(&order) {
                Ok(_) => kept += 1,
                Err(why) => break why,
            }
            assert!(kept < 100, "no limit");
        };
        records.close().unwrap();
        sessions += 1;
        match said {
            NotRecorded::StorePartFull => break kept,
            NotRecorded::OverLimit(_) => days.fetch_add(1, Ordering::SeqCst),
            why => panic!("{why:?}"),
        };
        assert!(sessions < 40, "never full");
    };
    // The session that the part filled up in had started.
    assert!(kept > 0, "{sessions}");
    let stream = UnixStream::connect(ground.launcher()).unwrap();
    let checked = Connection::open(&stream).unwrap().check().unwrap().unwrap();
    assert_eq!(
        (checked.sessions, checked.incomplete),
        (sessions, 0),
        "{checked:?}"
    );
    running.stop().unwrap();
    let stored = ground.stored();
    assert_eq!(told(&stored).last().map(|kind| &kind[..]), Some(CLOSED));
}

/// What the collector was sent: the number of each record, and whether it is the
/// end of the session.
fn sent(messages: &[Vec<u8>]) -> Vec<(u64, bool)> {
    let of = |message: &Vec<u8>| match read_sent(&mut &message[..]) {
        Ok(Sent::Record(said)) => (said.sequence, matches!(said.event, Event::SessionClosed)),
        _ => panic!("not a record"),
    };
    messages.iter().map(of).collect()
}

/// SEC-RES-004: only a refusal by a limit drops what waits. Anything else may
/// have been stored, or may be later, so it is sent again as it was.
#[test]
fn a_record_over_a_limit_is_dropped_and_no_other() {
    for why in [Why::OverLimit(70), Why::StorePartFull] {
        // The start is kept, the decision is not, and then the end.
        let ground = Ground::new();
        let messages = made_up(&ground, move |n| match n {
            2 => Some(Answer::Refused(why)),
            _ => Some(Answer::Kept),
        });
        let mut records = ground.records();
        records.ordered(&ground.order()).unwrap_err();
        // Nothing can follow a decision that is not there.
        let after = records.stopped(Stopped::Audit, None, None);
        assert!(
            matches!(after, Err(NotRecorded::Unfit("no decision"))),
            "{why:?} {after:?}"
        );
        records.close().unwrap();
        let taken: Vec<Vec<u8>> = messages.try_iter().collect();
        assert_eq!(sent(&taken), [(1, false), (2, false), (2, true)], "{why:?}");

        // The start itself is refused: there is no session, and so no end.
        let ground = Ground::new();
        let messages = made_up(&ground, move |_| Some(Answer::Refused(why)));
        let mut records = ground.records();
        records.ordered(&ground.order()).unwrap_err();
        records.close().unwrap();
        assert_eq!(messages.try_iter().count(), 1, "{why:?}");
    }
    let ground = Ground::new();
    let messages = made_up(&ground, |n| match n {
        2 => Some(Answer::Refused(Why::NotKept)),
        _ => Some(Answer::Kept),
    });
    let mut records = ground.records();
    records.ordered(&ground.order()).unwrap_err();
    records.close().unwrap();
    let taken: Vec<Vec<u8>> = messages.try_iter().collect();
    assert_eq!(taken[1], taken[2]);
    assert_eq!(
        sent(&taken),
        [(1, false), (2, false), (2, false), (3, true)]
    );
}

/// SEC-RES-004, SEC-AUD-004: a record that waited for another reason can be
/// refused by a limit later. What waits behind it is dropped, the end is not.
#[test]
fn the_end_still_goes_when_a_waiting_record_is_over_a_limit() {
    for why in [Why::OverLimit(70), Why::StorePartFull] {
        let script = move |n| match n {
            2 => Some(Answer::Refused(Why::NotKept)),
            3 => Some(Answer::Refused(why)),
            _ => Some(Answer::Kept),
        };
        let limit = |said: &Result<(), NotRecorded>| {
            matches!(
                said,
                Err(NotRecorded::OverLimit(70) | NotRecorded::StorePartFull)
            )
        };

        // The end is what waits behind it. The end takes its number.
        let ground = Ground::new();
        let messages = made_up(&ground, script);
        let mut records = ground.records();
        records.ordered(&ground.order()).unwrap_err();
        let said = records.close();
        assert!(limit(&said), "{why:?} {said:?}");
        let taken: Vec<Vec<u8>> = messages.try_iter().collect();
        assert_eq!(
            sent(&taken),
            [(1, false), (2, false), (2, false), (2, true)],
            "{why:?}"
        );

        // Another decision waits behind it, and goes with it.
        let ground = Ground::new();
        let messages = made_up(&ground, script);
        let mut records = ground.records();
        records.ordered(&ground.order()).unwrap_err();
        let said = records.ordered(&ground.order()).map(drop);
        assert!(limit(&said), "{why:?} {said:?}");
        records.close().unwrap();
        let taken: Vec<Vec<u8>> = messages.try_iter().collect();
        assert_eq!(
            sent(&taken),
            [(1, false), (2, false), (2, false), (2, true)],
            "{why:?}"
        );

        // It is the start that waited: there is no session, and so no end.
        let ground = Ground::new();
        let messages = made_up(&ground, move |n| match n {
            1 => Some(Answer::Refused(Why::NotKept)),
            _ => Some(Answer::Refused(why)),
        });
        let mut records = ground.records();
        records.ordered(&ground.order()).unwrap_err();
        let said = records.close();
        assert!(limit(&said), "{why:?} {said:?}");
        let taken: Vec<Vec<u8>> = messages.try_iter().collect();
        assert_eq!(sent(&taken), [(1, false), (1, false)], "{why:?}");
    }
}

/// SEC-RES-004: asked before the policy, and nothing is recorded.
#[test]
fn whether_there_is_room_is_asked_without_a_record() {
    let ground = Ground::new();
    let messages = made_up(&ground, |_| Some(Answer::Granted));
    ground.records().room().unwrap();
    let taken: Vec<Vec<u8>> = messages.try_iter().collect();
    assert_eq!(taken, [encode_room_question()]);
    for (why, expected) in [
        (Why::OverLimit(70), "Err(OverLimit(70))"),
        (Why::StorePartFull, "Err(StorePartFull)"),
    ] {
        let ground = Ground::new();
        let _messages = made_up(&ground, move |_| Some(Answer::Refused(why)));
        let said = ground.records().room();
        assert_eq!(format!("{said:?}"), expected);
    }
    // No yes, so it is not taken for one.
    let ground = Ground::new();
    let _messages = made_up(&ground, |_| Some(Answer::Kept));
    let said = ground.records().room();
    assert!(matches!(said, Err(NotRecorded::NotKept(_))), "{said:?}");
}

/// SEC-RES-004: others in the way are not a no. The question is asked again,
/// within the call's deadline.
#[test]
fn a_busy_collector_is_asked_again_about_room() {
    let ground = Ground::new();
    let asked = AtomicUsize::new(0);
    let messages = made_up(&ground, move |_| {
        Some(match asked.fetch_add(1, Ordering::SeqCst) {
            0 | 1 => Answer::Refused(Why::Busy),
            _ => Answer::Granted,
        })
    });
    ground.records().room().unwrap();
    assert_eq!(messages.try_iter().count(), 3);

    let ground = Ground::new();
    let _messages = made_up(&ground, |_| Some(Answer::Refused(Why::Busy)));
    let short = Duration::from_millis(400);
    let records = Records::new(ground.launcher(), short).unwrap();
    let since = Instant::now();
    let said = records.room();
    assert!(matches!(said, Err(NotRecorded::NotKept(_))), "{said:?}");
    let took = since.elapsed();
    assert!(took >= short && took < short * 3, "{took:?}");
}

#[test]
fn a_call_ends_at_its_deadline() {
    let ground = Ground::new();
    // It hangs up at once, every time.
    let _messages = made_up(&ground, |_| None);
    let short = Duration::from_millis(400);
    let order = ground.order();
    let mut records = Records::new(ground.launcher(), short).unwrap();
    let since = Instant::now();
    let said = records.ordered(&order);
    assert!(matches!(said, Err(NotRecorded::NotKept(_))), "{said:?}");
    let took = since.elapsed();
    assert!(took >= short && took < short * 3, "{took:?}");
}

#[test]
fn nothing_is_said_before_there_is_something_to_say() {
    let ground = Ground::new();
    let mut records = ground.records();
    records.close().unwrap();
    let stopped = records.stopped(Stopped::Order, None, None);
    assert!(matches!(stopped, Err(NotRecorded::Unfit(_))), "{stopped:?}");
}

#[test]
fn the_socket_is_the_one_that_the_unit_makes() {
    let unit = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/units/zcage-audit-launcher.socket"
    );
    let unit = fs::read_to_string(unit).unwrap();
    let listens = format!("ListenStream={SOCKET}");
    assert!(unit.lines().any(|line| line == listens), "{unit}");
}

/// When it was made, as the owner's store says it.
fn made(facts: &fs::Metadata) -> u64 {
    let made = facts.created().ok();
    made.map_or(0, |at| {
        at.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
    })
}

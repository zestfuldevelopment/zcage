//! SEC-AUD-004 and SEC-AUD-006: a user reads the command of their own launch,
//! and every such read is recorded. Every command is made up.

use super::*;
use std::fs::Permissions;
use zcage_audit_collector::evidence::Bound;
use zcage_audit_collector::records;
use zcage_protocol::message::audit::{Argument, Content, encode_read, read_shown};

/// A marker in the command, which no record may hold.
const MARKER: &str = "made-up-argument";

fn command() -> Vec<String> {
    let words = ["/made-up-program", MARKER, "--token=made-up", "two words"];
    words.map(str::to_owned).to_vec()
}

fn given() -> Content {
    let given = |text: &str| Argument::Given(text.to_owned());
    Content::Given(vec![
        given("/made-up-program"),
        given(MARKER),
        Argument::Withheld,
        given("two words"),
    ])
}

/// The helper's intent of [`command`], as its record 2, for `USER`'s grant.
fn launch_intent(decision: u128) -> Event {
    Event::Intent {
        launch: launched(USER),
        profile: Label::new("explorer").unwrap(),
        decisions: vec![decision],
        command: Redacted::of(&Command::new(command()).unwrap()),
        limits: crate::LIMITS,
    }
}

/// A collector that has `USER`'s intent, and the helper that sent it.
fn launch(collector: &Collector) -> Producer {
    let mut launcher = Producer::start(collector, USER, 1);
    launcher.keep(2, decided());
    let decision = launcher.event_id(2);
    let mut helper = Producer::start(collector, ROOT, 2);
    helper.keep(2, launch_intent(decision));
    helper
}

impl Collector {
    fn command(&self, user: u32, request: u128) -> Result<Content, Why> {
        self.asker(user).read(request).unwrap()
    }
}

/// The file of the one piece of evidence.
fn evidence_file(folder: &Folder) -> PathBuf {
    let mut entries = fs::read_dir(folder.0.join("ev")).unwrap();
    let one = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    one
}

fn key_file(folder: &Folder) -> PathBuf {
    let keys = folder.0.join("keys");
    let current = fs::read_to_string(keys.join("current")).unwrap();
    keys.join(format!("key-{}", current.trim()))
}

fn replace(path: &PathBuf, bytes: &[u8]) {
    let mode = |mode| fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    mode(0o600);
    fs::write(path, bytes).unwrap();
    mode(0o400);
}

/// What the collector's records of reads say, without what differs in every
/// record.
fn bodies(folder: &Folder) -> Vec<serde_json::Value> {
    reads(folder).iter().map(|r| r["body"].clone()).collect()
}

fn hex(record: &serde_json::Value) -> &str {
    record.as_str().unwrap()
}

#[test]
fn a_user_is_given_their_command_and_the_read_is_recorded() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    launch(&collector);
    assert_eq!(collector.command(USER, REQUEST), Ok(given()));
    collector.stop();
    let records = folder.records();
    let intent = records.iter().find(|r| r["event_type"] == "launch.intent");
    let reference = &intent.unwrap()["body"]["command"]["value"];
    let [read] = &bodies(&folder)[..] else {
        panic!("not one read")
    };
    let value = |member: &str| read[member]["value"].clone();
    assert_eq!(value("requester")["id"], "uid-1001");
    assert_eq!(value("operation"), "read");
    assert_eq!(value("decision"), "allowed");
    assert_eq!(value("content"), "given");
    let target = value("target");
    assert_eq!(
        hex(&target["request_id"]).replace('-', ""),
        format!("{REQUEST:032x}")
    );
    assert_eq!(target["store"], reference["store"]);
    assert_eq!(target["object"], reference["object"]);
    for record in &records {
        assert!(!record.to_string().contains(MARKER), "{record}");
    }
    // The collector that opens the store later knows the same.
    let collector = try_start(&folder, roomy()).unwrap();
    assert_eq!(collector.command(USER, REQUEST), Ok(given()));
    collector.stop();
}

#[test]
fn another_users_request_is_answered_and_recorded_like_one_nobody_has_used() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    launch(&collector);
    let others = raw(&collector, OTHER, &encode_read(REQUEST));
    let unused = raw(&collector, OTHER, &encode_read(UNUSED));
    assert_eq!(others, unused);
    let no_result = read_shown(&mut framed(&others).as_slice()).unwrap();
    assert_eq!(no_result, Err(Why::NoResult));
    collector.stop();
    let [mut others, unused] = <[_; 2]>::try_from(bodies(&folder)).unwrap();
    assert_eq!(others["decision"]["value"], "denied");
    assert_eq!(others["content"]["status"], "absent");
    // All but the ID that was asked for.
    others["target"] = unused["target"].clone();
    assert_eq!(others, unused);
    let target = unused["target"]["value"].as_object().unwrap();
    assert_eq!(target.len(), 1);
}

fn framed(body: &[u8]) -> Vec<u8> {
    let mut message = (body.len() as u32).to_be_bytes().to_vec();
    message.extend(body);
    message
}

#[test]
fn root_and_the_helper_read_nothing_of_a_command() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    launch(&collector);
    assert_eq!(collector.command(ROOT, REQUEST), Err(Why::Root));
    let mut helper = collector.helper();
    helper.write_all(&encode_read(REQUEST)).unwrap();
    let answer = read_shown(&mut helper).unwrap();
    assert_eq!(answer, Err(Why::WrongSocket));
    collector.stop();
    assert!(reads(&folder).is_empty());
}

#[test]
fn a_request_without_an_intent_has_no_command() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut launcher = Producer::start(&collector, USER, 1);
    launcher.keep(2, decided());
    let none = collector.command(USER, REQUEST);
    assert_eq!(none, Ok(Content::NothingRecorded));
    collector.stop();
    let [read] = &bodies(&folder)[..] else {
        panic!("not one read")
    };
    assert_eq!(read["content"]["value"], "nothing_recorded");
    assert_eq!(read["target"]["value"].as_object().unwrap().len(), 1);
}

/// What a read gives after `harm`, and the collector's record of it.
fn after(harm: impl FnOnce(&Folder, &Collector, &mut Producer)) -> Content {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    let mut helper = launch(&collector);
    harm(&folder, &collector, &mut helper);
    let content = collector.command(USER, REQUEST).unwrap();
    collector.stop();
    let [read] = &bodies(&folder)[..] else {
        panic!("not one read")
    };
    let said = match content {
        Content::Given(_) => "given",
        Content::Expired => "expired",
        Content::Unavailable => "unavailable",
        Content::NothingRecorded => "nothing_recorded",
    };
    assert_eq!(read["decision"]["value"], "allowed");
    assert_eq!(read["content"]["value"], said);
    let named = read["target"]["value"].as_object().unwrap().len();
    assert_eq!(named > 1, said == "given");
    content
}

#[test]
fn a_command_that_cannot_be_read_as_it_was_written_is_unavailable() {
    let gone = after(|folder, _, _| fs::remove_file(evidence_file(folder)).unwrap());
    assert_eq!(gone, Content::Unavailable);
    let damaged = after(|folder, _, _| {
        let file = evidence_file(folder);
        let mut bytes = fs::read(&file).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        replace(&file, &bytes);
    });
    assert_eq!(damaged, Content::Unavailable);
    let lost = after(|folder, _, _| fs::remove_file(key_file(folder)).unwrap());
    assert_eq!(lost, Content::Unavailable);
    let wrong = after(|folder, _, _| {
        let file = key_file(folder);
        let mut bytes = fs::read(&file).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        replace(&file, &bytes);
    });
    assert_eq!(wrong, Content::Unavailable);
}

/// A file that opens, and is not the one that the record names.
#[test]
fn another_file_in_the_place_of_the_evidence_is_not_shown() {
    let other = after(|folder, _, helper| {
        let file = evidence_file(folder);
        let name = file.file_name().unwrap().to_str().unwrap();
        let format = fs::read_to_string(folder.store().join("format")).unwrap();
        let store = format.lines().last().unwrap().strip_prefix("store ");
        let bound = Bound {
            store: u128::from_str_radix(store.unwrap(), 16).unwrap(),
            evidence: u128::from_str_radix(name, 16).unwrap(),
            intent: helper.event_id(2),
            user: USER,
        };
        let words = vec!["/another-program".to_owned()];
        let words = Redacted::of(&Command::new(words).unwrap());
        let content = records::evidence(&words).to_string();
        let key = folder.evidence().keys.current().unwrap();
        let sealed = key.seal(&bound, content.as_bytes()).unwrap();
        replace(&file, &sealed);
        assert!(folder.evidence().read(&bound).is_ok());
    });
    assert_eq!(other, Content::Unavailable);
}

#[test]
fn a_request_with_two_intents_shows_neither() {
    let two = after(|_, collector, _| {
        let mut again = Producer::start(collector, ROOT, 3);
        let mut launcher = Producer::start(collector, USER, 4);
        launcher.keep(2, decided_again());
        let decision = launcher.event_id(2);
        again.keep(2, launch_intent(decision));
    });
    assert_eq!(two, Content::Unavailable);
}

/// A second grant of the same request, for another input.
fn decided_again() -> Event {
    let Event::Decision(mut decision) = decided() else {
        unreachable!()
    };
    decision.input = Label::new("another-source").unwrap();
    Event::Decision(decision)
}

#[test]
fn a_setting_that_cannot_be_read_shows_nothing() {
    let setting = |text: &'static str| {
        after(move |folder, _, _| {
            let path = folder.0.join("audit.json");
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        })
    };
    let newer = setting(r#"{"format": 2, "evidence_days": 30}"#);
    assert_eq!(newer, Content::Unavailable);
    let longer = setting(r#"{"format": 1, "evidence_days": 3650}"#);
    assert_eq!(longer, given());
}

/// Each read takes its connection's place for a while and then ends it, given
/// or not.
#[test]
fn a_read_ends_its_connection_after_a_pause() {
    let folder = Folder::new();
    let limits = Limits {
        refused: Duration::from_millis(300),
        ..roomy()
    };
    let collector = try_start(&folder, limits).unwrap();
    launch(&collector);
    // So does the one who asks.
    let mut mine = collector.asker(USER);
    assert_eq!(mine.read(REQUEST).unwrap(), Ok(given()));
    assert!(!mine.is_open());
    for request in [REQUEST, UNUSED] {
        collector.user.store(USER, Ordering::SeqCst);
        let mut stream = greeted(&collector.launcher);
        let begun = Instant::now();
        stream.write_all(&encode_read(request)).unwrap();
        let _ = read_shown(&mut stream).unwrap();
        assert!(closed(&mut stream));
        let took = begun.elapsed();
        assert!(took >= limits.refused, "{took:?}");
    }
    collector.stop();
}

#[test]
fn a_command_is_not_shown_if_the_read_cannot_be_recorded() {
    let folder = Folder::new();
    let collector = try_start(&folder, roomy()).unwrap();
    launch(&collector);
    collector.stop();
    fill(&folder);
    let collector = try_start(&folder, roomy()).unwrap();
    // No further segment can be made, so there is room for a few records only.
    let mode = |mode| fs::set_permissions(folder.store(), Permissions::from_mode(mode));
    mode(0o500).unwrap();
    let mut shown = 0;
    let last = loop {
        match collector.command(USER, REQUEST) {
            Ok(content) if shown < 100 => {
                assert_eq!(content, given());
                shown += 1;
            }
            other => break other,
        }
    };
    mode(0o700).unwrap();
    assert_eq!(last, Err(Why::NotKept));
    collector.stop();
    let stored = fs::read(folder.store().join("segment-0000000000000001")).unwrap();
    let text = String::from_utf8_lossy(&stored);
    assert_eq!(text.matches("\"audit.read\"").count(), shown);
}

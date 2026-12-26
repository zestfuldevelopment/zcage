//! What the stored intents name as their commands, and what a user's read of one
//! gives (SEC-AUD-004, SEC-AUD-006). It is built from records as they are
//! stored, so it says the same after a restart.

use crate::evidence::{Bound, Evidence};
use crate::expiry::{Due, Piece};
use crate::records::{self, Shown};
use crate::setting;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io;
use std::mem;
use std::time::Duration;
use zcage_audit_store::{Ages, ingested_at};
use zcage_protocol::message::ARGUMENTS_MAX;
use zcage_protocol::message::audit::{Argument, Content, Redacted};
use zeroize::{Zeroize, Zeroizing};

/// An intent that is stored.
pub(crate) struct Intent {
    pub(crate) event_id: u128,
    /// The user that the launch was for.
    pub(crate) user: u32,
    /// Its place in the log, and when the collector got it, as the record says.
    place: usize,
    got: Option<Duration>,
    /// The record's reference to the evidence.
    pub(crate) command: Value,
}

impl Intent {
    /// The evidence of its command, if one was kept.
    fn object(&self) -> Option<u128> {
        let object = self.command["value"]["object"].as_str();
        let object = object.filter(|_| self.command["status"] == "present");
        object.and_then(number)
    }

    /// Whether it counts from before `oldest`, by what `ages` says of the
    /// clock, or the computer has been on for `kept` since. One whose age is
    /// not known yet is older only by the second.
    fn is_older(&self, ages: &Ages, oldest: Option<Duration>, kept: Duration) -> bool {
        if ages.passed(self.place) >= kept {
            return true;
        }
        // One without a time is no record of the collector's.
        let counts = self.got.and_then(|got| ages.counts_from(self.place, got));
        oldest
            .zip(counts)
            .is_some_and(|(oldest, counts)| counts < oldest)
    }
}

/// The time that evidence has to be older than at `now`, if it is kept for
/// `days`. `None` if there is none since 1970.
pub(crate) fn oldest(now: Duration, days: u32) -> Option<Duration> {
    now.checked_sub(kept(days))
}

pub(crate) fn kept(days: u32) -> Duration {
    Duration::from_secs(u64::from(days) * 86_400)
}

#[derive(Default)]
pub(crate) struct Commands {
    stored: Vec<Intent>,
    /// By the sender and the intent's event ID. More than one if two records
    /// have that ID.
    by_intent: HashMap<(u32, u128), Vec<usize>>,
    /// By the launch's user and the request ID.
    by_request: HashMap<(u32, u128), Vec<usize>>,
    /// The evidence whose expiry is recorded.
    expired: HashSet<u128>,
    /// From when each record counts, by what the records say of the clock.
    pub(crate) ages: Ages,
}

impl Commands {
    /// `record`, from `sender`, is stored, and was not before.
    pub(crate) fn note(&mut self, sender: u32, record: &Value) {
        let place = self.ages.note(record);
        match record["event_type"].as_str() {
            Some("launch.intent") => self.intend(sender, record, place),
            Some("evidence.expired") => {
                let object = record["body"]["evidence"]["value"]["object"].as_str();
                self.expired.extend(object.and_then(number));
            }
            _ => {}
        }
    }

    fn intend(&mut self, sender: u32, record: &Value, place: usize) {
        let event_id = record["event_id"].as_str().and_then(number);
        let request = record["request_id"].as_str().and_then(number);
        let user = record["who"]["caller"]["value"]["id"]
            .as_str()
            .and_then(|id| id.strip_prefix("uid-")?.parse().ok());
        let (Some(event_id), Some(request), Some(user)) = (event_id, request, user) else {
            return;
        };
        let at = self.stored.len();
        self.stored.push(Intent {
            event_id,
            user,
            place,
            got: ingested_at(record),
            command: record["body"]["command"].clone(),
        });
        self.by_intent
            .entry((sender, event_id))
            .or_default()
            .push(at);
        self.by_request.entry((user, request)).or_default().push(at);
    }

    /// Which of `files` are due if evidence from before `oldest` is not kept. One
    /// that several intents name is kept until all of them are old enough.
    pub(crate) fn due(&self, files: &[u128], oldest: Option<Duration>, kept: Duration) -> Due {
        // The latest intent of each, and whether all are old enough.
        let mut named: HashMap<u128, Option<(&Intent, bool)>> =
            files.iter().map(|&file| (file, None)).collect();
        for intent in &self.stored {
            let place = intent.object().and_then(|object| named.get_mut(&object));
            let Some(place) = place else {
                continue;
            };
            let old = intent.is_older(&self.ages, oldest, kept);
            *place = Some(match *place {
                Some((latest, all)) if latest.got > intent.got => (latest, all && old),
                Some((_, all)) => (intent, all && old),
                None => (intent, old),
            });
        }
        let mut due = Due::default();
        for (object, intent) in named {
            match intent {
                _ if self.expired.contains(&object) => due.recorded.push(object),
                Some((intent, true)) => due.expired.push(Piece {
                    object,
                    intent: intent.event_id,
                }),
                Some((_, false)) => {}
                None => due.unnamed.push(object),
            }
        }
        due
    }

    /// Those stored under this sender and event ID.
    pub(crate) fn of_intent(&self, sender: u32, event_id: u128) -> Vec<&Intent> {
        let at = self.by_intent.get(&(sender, event_id));
        at.into_iter()
            .flatten()
            .map(|&at| &self.stored[at])
            .collect()
    }

    /// What the command of `user`'s own request `request` gives at `now`, and
    /// what the record of the read says of it. `now` is `None` if the clock
    /// gives no time.
    pub(crate) fn read(
        &self,
        evidence: &Evidence,
        store: u128,
        user: u32,
        request: u128,
        now: Option<Duration>,
    ) -> (Content, Shown) {
        let unavailable = (Content::Unavailable, Shown::Unavailable);
        let nothing = (Content::NothingRecorded, Shown::NothingRecorded);
        let expired = (Content::Expired, Shown::Expired);
        let at = self.by_request.get(&(user, request));
        let intent = match at.map(Vec::as_slice) {
            None | Some([]) => return nothing,
            Some(&[one]) => &self.stored[one],
            Some(_) => return unavailable,
        };
        if intent.command["status"] != "present" {
            return nothing;
        }
        let reference = &intent.command["value"];
        let Some(object) = reference["object"].as_str().and_then(number) else {
            return unavailable;
        };
        if self.expired.contains(&object) {
            return expired;
        }
        // Without the setting, the age that is allowed is not known.
        let days = setting::evidence_days(&evidence.setting, evidence.owner);
        let (Some(days), Some(now)) = (days, now) else {
            return unavailable;
        };
        if intent.is_older(&self.ages, oldest(now, days), kept(days)) {
            return expired;
        }
        let bound = Bound {
            store,
            evidence: object,
            intent: intent.event_id,
            user,
        };
        let digest = reference["digest"].as_str().unwrap_or_default();
        let content = evidence.read_named(&bound, digest).map(Zeroizing::new);
        let command = content.ok().and_then(|content| command_of(&content));
        match command {
            Some(arguments) => {
                let given = Shown::Given { store, object };
                (Content::Given(arguments), given)
            }
            None => unavailable,
        }
    }
}

/// The text of [`records::evidence`], which is what gets encrypted, in a buffer that is
/// wiped. It has its whole length from the start, so that no part of the text is
/// left where a shorter buffer grew.
pub(crate) fn evidence_text(command: &Redacted) -> Zeroizing<Vec<u8>> {
    struct Length(usize);
    impl io::Write for Length {
        fn write(&mut self, part: &[u8]) -> io::Result<usize> {
            self.0 += part.len();
            Ok(part.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let document = records::evidence(command);
    let mut length = Length(0);
    // A value is always JSON, and neither writer fails.
    let counted = serde_json::to_writer(&mut length, &document);
    let mut text = Zeroizing::new(Vec::with_capacity(length.0));
    let written = serde_json::to_writer(&mut *text, &document);
    debug_assert!(counted.is_ok() && written.is_ok());
    text
}

/// The command that [`records::evidence`] wrote, the program's own name first. `None`
/// for anything else.
fn command_of(content: &[u8]) -> Option<Vec<Argument>> {
    let mut held: Value = serde_json::from_slice(content).ok()?;
    taken(&mut held)
}

/// The command in `held`. **No text stays in it:** each argument is moved out,
/// and all else is wiped, also if `held` is no command.
fn taken(held: &mut Value) -> Option<Vec<Argument>> {
    let arguments = arguments_of(held);
    wipe_texts(held);
    arguments
}

/// Nothing is moved out unless all of it is a command, so that none is dropped
/// half way.
fn arguments_of(held: &mut Value) -> Option<Vec<Argument>> {
    if held["schema_version"] != records::SCHEMA_VERSION {
        return None;
    }
    let vector = held
        .pointer_mut("/arguments/value/vector")?
        .as_array_mut()?;
    let is_argument = |one: &Value| match one["encoding"].as_str() {
        Some("utf8") => one["data"].is_string(),
        Some("withheld") => true,
        _ => false,
    };
    let fits = !vector.is_empty() && vector.len() <= ARGUMENTS_MAX;
    if !fits || !vector.iter().all(is_argument) {
        return None;
    }
    let argument = |one: &mut Value| {
        let utf8 = one["encoding"] == "utf8";
        match one.get_mut("data") {
            Some(Value::String(text)) if utf8 => Argument::Given(mem::take(text)),
            _ => Argument::Withheld,
        }
    };
    Some(vector.iter_mut().map(argument).collect())
}

fn wipe_texts(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(all) => all.iter_mut().for_each(wipe_texts),
        Value::Object(members) => members.values_mut().for_each(wipe_texts),
        _ => {}
    }
}

pub(crate) fn number(id: &str) -> Option<u128> {
    u128::from_str_radix(&id.replace('-', ""), 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Files, Keys};
    use serde_json::json;
    use std::fs;
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use zcage_protocol::message::Command;

    const STORE: u128 = 1;
    const INTENT_ID: u128 = 7;
    const REQUEST: u128 = 0x100;
    const USER: u32 = 1001;
    /// When the collector got the intent.
    const GOT: Duration = Duration::new(1_767_225_600, 5);
    const DAY: Duration = Duration::from_secs(86_400);

    /// A folder with a key, and one intent whose evidence is in it.
    struct Stored {
        folder: PathBuf,
        evidence: Evidence,
        commands: Commands,
        object: u128,
        arguments: Vec<Argument>,
    }

    fn intent(command: Value) -> Value {
        json!({
            "event_type": "launch.intent",
            "event_id": records::uuid(INTENT_ID),
            "request_id": records::uuid(REQUEST),
            "who": { "caller": { "value": { "id": format!("uid-{USER}") } } },
            "ingestion": { "ingested_at": records::utc(GOT) },
            "body": { "command": command },
        })
    }

    impl Stored {
        fn new(name: &str) -> Stored {
            let id = std::process::id();
            let folder = std::env::temp_dir().join(format!("zc-commands-{name}-{id}"));
            let _ = fs::remove_dir_all(&folder);
            fs::create_dir(&folder).unwrap();
            Files::init(&folder.join("ev")).unwrap();
            Keys::init(&folder.join("keys")).unwrap();
            fs::set_permissions(&folder, Permissions::from_mode(0o755)).unwrap();
            let [files, keys, setting] = ["ev", "keys", "audit.json"].map(|n| folder.join(n));
            let evidence = Evidence {
                owner: rustix::process::getuid().as_raw(),
                ..Evidence::at(&files, &keys, &setting)
            };
            let command = Command::new(vec!["/bin/tool".to_owned()]).unwrap();
            let command = Redacted::of(&command);
            let content = records::evidence(&command).to_string();
            let written = evidence
                .keep(STORE, INTENT_ID, USER, content.as_bytes())
                .unwrap();
            let reference = records::reference(
                STORE,
                written.evidence,
                &written.digest,
                written.size,
                &command,
            );
            let mut commands = Commands::default();
            commands.note(0, &intent(reference));
            Stored {
                folder,
                evidence,
                commands,
                object: written.evidence,
                arguments: command.arguments().to_vec(),
            }
        }

        fn read(&self, now: Option<Duration>) -> (Content, Shown) {
            self.commands
                .read(&self.evidence, STORE, USER, REQUEST, now)
        }

        fn given(&self) -> (Content, Shown) {
            let shown = Shown::Given {
                store: STORE,
                object: self.object,
            };
            (Content::Given(self.arguments.clone()), shown)
        }

        fn keeps(&self, days: u32) {
            let text = format!(r#"{{"format": 1, "evidence_days": {days}}}"#);
            fs::write(&self.evidence.setting, text).unwrap();
            let mode = Permissions::from_mode(0o644);
            fs::set_permissions(&self.evidence.setting, mode).unwrap();
        }
    }

    impl Drop for Stored {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.folder);
        }
    }

    const EXPIRED: (Content, Shown) = (Content::Expired, Shown::Expired);
    const UNAVAILABLE: (Content, Shown) = (Content::Unavailable, Shown::Unavailable);

    #[test]
    fn a_command_is_given_until_it_is_older_than_the_setting_says() {
        let stored = Stored::new("age");
        let tick = Duration::from_nanos(1);
        let at = |age| stored.read(Some(GOT + age));
        // Without the file it is the default.
        assert_eq!(at(setting::DAYS * DAY), stored.given());
        assert_eq!(at(setting::DAYS * DAY + tick), EXPIRED);
        stored.keeps(1);
        assert_eq!(at(DAY), stored.given());
        assert_eq!(at(DAY + tick), EXPIRED);
        stored.keeps(3650);
        assert_eq!(at(3650 * DAY), stored.given());
        // A clock that was set back makes nothing old.
        assert_eq!(stored.read(Some(Duration::from_secs(1))), stored.given());
        // Without a clock or a setting, the age cannot be judged.
        assert_eq!(stored.read(None), UNAVAILABLE);
        fs::write(&stored.evidence.setting, "{}").unwrap();
        assert_eq!(at(tick), UNAVAILABLE);
    }

    /// As [`read`](Commands::read) judges it, to the same moment.
    #[test]
    fn evidence_is_due_once_every_intent_that_names_it_is_older() {
        let mut stored = Stored::new("due");
        let object = stored.object;
        let tick = Duration::from_nanos(1);
        let files = [object, 5];
        let due = |commands: &Commands, now| {
            let mut due = commands.due(&files, oldest(now, 1), kept(1));
            assert_eq!(mem::take(&mut due.unnamed), [5]);
            due
        };
        let expired = |intent| Due {
            expired: vec![Piece { object, intent }],
            ..Due::default()
        };
        assert_eq!(due(&stored.commands, GOT + DAY), Due::default());
        assert_eq!(due(&stored.commands, GOT + DAY + tick), expired(INTENT_ID));
        // A clock that was set back, and one before all time.
        assert_eq!(due(&stored.commands, Duration::ZERO), Due::default());

        // A second record that names the same piece, a second later.
        let mut second = intent(stored.commands.stored[0].command.clone());
        second["event_id"] = records::uuid(INTENT_ID + 1).into();
        let later = GOT + Duration::from_secs(1);
        second["ingestion"]["ingested_at"] = records::utc(later).into();
        stored.commands.note(0, &second);
        assert_eq!(due(&stored.commands, later + DAY), Due::default());
        let both = due(&stored.commands, later + DAY + tick);
        assert_eq!(both, expired(INTENT_ID + 1));

        // One without a time is no record of the collector's, and says nothing.
        let mut timeless = second;
        timeless["ingestion"] = json!({});
        stored.commands.note(0, &timeless);
        assert_eq!(due(&stored.commands, later + 100 * DAY), Due::default());

        stored.commands.expired.insert(object);
        let recorded = Due {
            recorded: vec![object],
            ..Due::default()
        };
        assert_eq!(due(&stored.commands, GOT), recorded);
        // Only what has a file is due.
        assert_eq!(stored.commands.due(&[], None, kept(1)), Due::default());
    }

    #[test]
    fn a_recorded_expiry_decides() {
        let mut stored = Stored::new("expiry");
        let fixture =
            include_str!("../../../fixtures/audit/accept/collector-evidence-expired.json");
        let mut expiry: Value = serde_json::from_str(fixture).unwrap();
        let object = |id| format!("{id:032x}").into();
        expiry["body"]["evidence"]["value"]["object"] = object(stored.object + 1);
        stored.commands.note(995, &expiry);
        assert_eq!(stored.read(Some(GOT)), stored.given());
        expiry["body"]["evidence"]["value"]["object"] = object(stored.object);
        stored.commands.note(995, &expiry);
        // Whatever the setting says now, and also if it cannot be read.
        stored.keeps(3650);
        assert_eq!(stored.read(Some(GOT)), EXPIRED);
        fs::write(&stored.evidence.setting, "{}").unwrap();
        assert_eq!(stored.read(Some(GOT)), EXPIRED);
        assert_eq!(stored.read(None), EXPIRED);
    }

    #[test]
    fn an_intent_without_a_reference_recorded_no_command() {
        let mut stored = Stored::new("none");
        stored.commands = Commands::default();
        let absent = json!({ "status": "absent", "reason": "capture_policy" });
        stored.commands.note(0, &intent(absent));
        let nothing = (Content::NothingRecorded, Shown::NothingRecorded);
        assert_eq!(stored.read(Some(GOT)), nothing);
    }

    /// The text to encrypt has its whole length from the start, so no part of
    /// it is left where a shorter buffer grew (SEC-AUD-006). JSON escapes most of
    /// these characters, so the text is far longer than the command.
    #[test]
    fn the_text_of_a_command_is_written_into_a_buffer_that_never_grows() {
        let hard = "\"\\\n\t\u{1}\u{1f}é\u{2028}".repeat(500);
        let command = Command::new(vec!["/bin/tool".to_owned(), hard.clone(), hard]).unwrap();
        let command = Redacted::of(&command);
        let text = evidence_text(&command);
        assert_eq!(
            text.as_slice(),
            records::evidence(&command).to_string().as_bytes()
        );
        assert_eq!(text.capacity(), text.len());
    }

    #[test]
    fn a_command_is_read_as_it_was_written_and_nothing_else_is() {
        let given = |text: &str| Argument::Given(text.to_owned());
        let command = vec![
            "/bin/tool".to_owned(),
            "--token=x".to_owned(),
            "é".to_owned(),
        ];
        let command = Redacted::of(&Command::new(command).unwrap());
        let written = records::evidence(&command);
        let read = command_of(written.to_string().as_bytes());
        let expected = vec![given("/bin/tool"), Argument::Withheld, given("é")];
        assert_eq!(read, Some(expected));

        let vector = |vector: Value| {
            let mut other = written.clone();
            other["arguments"]["value"]["vector"] = vector;
            other
        };
        let one = json!({ "encoding": "utf8", "data": "a" });
        let most = vec![one.clone(); ARGUMENTS_MAX];
        assert!(command_of(vector(json!(most)).to_string().as_bytes()).is_some());
        fn texts(value: &Value) -> usize {
            match value {
                Value::String(text) => usize::from(!text.is_empty()),
                Value::Array(all) => all.iter().map(texts).sum(),
                Value::Object(members) => members.values().map(texts).sum(),
                _ => 0,
            }
        }
        let mut held = written.clone();
        assert!(taken(&mut held).is_some());
        assert_eq!(texts(&held), 0, "{held}");
        let mut newer = written.clone();
        newer["schema_version"] = "zcage.audit/v2".into();
        for wrong in [
            newer,
            vector(json!([])),
            vector(json!(vec![one.clone(); ARGUMENTS_MAX + 1])),
            vector(json!([one, { "encoding": "base64", "data": "YQ==" }])),
            vector(json!([{ "encoding": "utf8" }])),
            vector(json!([{ "data": "a" }])),
            vector(json!({ "0": one })),
            json!([]),
        ] {
            let read = command_of(wrong.to_string().as_bytes());
            assert_eq!(read, None, "{wrong}");
            let mut held = wrong.clone();
            assert_eq!(taken(&mut held), None, "{wrong}");
            assert_eq!(texts(&held), 0, "{held}");
        }
        assert_eq!(command_of(b"/bin/tool"), None);
    }
}

//! What zcage tells other programs (SEC-PLAT-002, SEC-PLAT-006, SEC-PLAT-007,
//! SEC-AUD-003): the documents of `docs/design/zb-m1-formats.md` and their writer.
//! **Only `zcage result` writes one yet.**
//!
//! A document is one JSON object on one line, in printable ASCII. No type here has a
//! place for an argument, a path, a user name, text from a policy or the detailed
//! reason for a denial. The one name of the owner's is the profile's.

mod line;
pub mod table;
pub mod texts;

use line::Json;
pub use table::{End, Outcome, Recorded, Reporter, Status};
use zcage_protocol::message::own::Stage;

/// The `format` of every document.
pub const FORMAT: u64 = 1;
/// The longest message of the report channel, with the end of its line. A pipe takes
/// as much as a whole.
pub const MESSAGE_MAX: usize = 4096;
/// How a name of an unmet condition ends if nobody checked it.
const NOT_CHECKED: &str = "_not_checked";

/// A name in a document, by the audit schema's rule for its names: a small letter,
/// then small letters, digits and `_`, 64 at most. So it is never a path and never a
/// sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    pub fn new(text: &str) -> Option<Token> {
        let small = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
        let first = text.bytes().next()?.is_ascii_lowercase();
        (first && text.len() <= 64 && text.bytes().all(small)).then(|| Token(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A message of the report channel, `zcage.launch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// zcage does not go ahead. Nothing ran.
    Refused {
        /// `None` only if the computer gave no random number.
        request_id: Option<u128>,
        correlation_id: Option<u128>,
        reason: Token,
        /// What is missing. A name that is no [`Token`] is left out, and so are
        /// names for which there is no room. Then `whole` is `false`.
        unmet: Vec<String>,
    },
    /// The workload is about to start. From here on it may run.
    Launching {
        request_id: u128,
        correlation_id: Option<u128>,
        stops_with_caller: bool,
    },
    /// zcage has nothing more to report.
    Ended {
        request_id: u128,
        correlation_id: Option<u128>,
        end: End,
        /// Nothing of the workload's output was lost. **`false` also if zcage cannot
        /// tell.** It is written only for `terminated`.
        output_whole: bool,
    },
}

impl Message {
    /// Its line, with the end of the line. At most [`MESSAGE_MAX`] bytes.
    pub fn line(&self) -> String {
        let head = |kind, request: Option<u128>, correlation: Option<u128>| {
            vec![
                ("format", Json::Number(FORMAT)),
                ("document", Json::from("zcage.launch")),
                ("type", Json::from(kind)),
                ("request_id", Json::id(request)),
                ("correlation_id", Json::id(correlation)),
            ]
        };
        match self {
            Message::Refused {
                request_id,
                correlation_id,
                reason,
                unmet,
            } => {
                let mut names = tokens(unmet);
                loop {
                    let mut all = head("refused", *request_id, *correlation_id);
                    all.push(("reason", Json::from(reason.as_str())));
                    all.push(("unmet", Json::names(&names)));
                    all.push(("whole", Json::Bool(names.len() == unmet.len())));
                    let line = line::of(all);
                    // Without any name it is far shorter than that.
                    if line.len() <= MESSAGE_MAX || names.pop().is_none() {
                        return line;
                    }
                }
            }
            Message::Launching {
                request_id,
                correlation_id,
                stops_with_caller,
            } => {
                let mut all = head("launching", Some(*request_id), *correlation_id);
                all.push(("stops_with_caller", Json::Bool(*stops_with_caller)));
                line::of(all)
            }
            Message::Ended {
                request_id,
                correlation_id,
                end,
                output_whole,
            } => {
                let mut all = head("ended", Some(*request_id), *correlation_id);
                all.extend(end.members());
                if matches!(end, End::Terminated { .. }) {
                    all.push(("output_whole", Json::Bool(*output_whole)));
                }
                line::of(all)
            }
        }
    }

    /// Whether this message says that the launch was a success.
    pub fn succeeded(&self) -> bool {
        matches!(self, Message::Ended { end, output_whole: true, .. } if end.succeeded())
    }
}

/// The names that can stand in a document.
fn tokens(names: &[String]) -> Vec<&str> {
    let token = |name: &&String| Token::new(name).is_some();
    names.iter().filter(token).map(String::as_str).collect()
}

/// `zcage.result`: what the audit collector shows of one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answered {
    pub request_id: u128,
    pub answer: Answer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Refused {
        correlation_id: Option<u128>,
        reason: Token,
        unmet: Vec<String>,
        /// Every name that the record has is in `unmet`.
        whole: bool,
    },
    Open {
        correlation_id: Option<u128>,
    },
    /// **It says nothing about the workload's output,** because the audit does not
    /// record whether it was whole.
    Ended {
        correlation_id: Option<u128>,
        end: End,
    },
    /// A record is missing that could say something else.
    InDoubt {
        correlation_id: Option<u128>,
        end: End,
    },
    Unknown(Unknown),
}

/// Why the answer is `unknown`. Where nothing may be said about whose ID it is,
/// there is no correlation ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unknown {
    /// No record under this ID, or another user's. There is no `why`.
    NoSuchId,
    NotReached,
    /// Nothing of it runs any more.
    EndLost {
        correlation_id: Option<u128>,
    },
    /// It may still run.
    RecordsMissing {
        correlation_id: Option<u128>,
    },
    /// Something may still run.
    RecordsDisagree {
        correlation_id: Option<u128>,
    },
}

impl Answered {
    pub fn line(&self) -> String {
        let (correlation, word) = match &self.answer {
            Answer::Refused { correlation_id, .. } => (*correlation_id, "refused"),
            Answer::Open { correlation_id } => (*correlation_id, "open"),
            Answer::Ended { correlation_id, .. } => (*correlation_id, "ended"),
            Answer::InDoubt { correlation_id, .. } => (*correlation_id, "in_doubt"),
            Answer::Unknown(why) => (
                match *why {
                    Unknown::NoSuchId | Unknown::NotReached => None,
                    Unknown::EndLost { correlation_id }
                    | Unknown::RecordsMissing { correlation_id }
                    | Unknown::RecordsDisagree { correlation_id } => correlation_id,
                },
                "unknown",
            ),
        };
        let mut all = vec![
            ("format", Json::Number(FORMAT)),
            ("document", Json::from("zcage.result")),
            ("request_id", Json::id(Some(self.request_id))),
            ("correlation_id", Json::id(correlation)),
            ("answer", Json::from(word)),
        ];
        match &self.answer {
            Answer::Refused {
                reason,
                unmet,
                whole,
                ..
            } => {
                let names = tokens(unmet);
                all.push(("reason", Json::from(reason.as_str())));
                // A name that breaks the rule is left out, as on the channel.
                let whole = *whole && names.len() == unmet.len();
                all.push(("unmet", Json::names(&names)));
                all.push(("whole", Json::Bool(whole)));
            }
            Answer::Open { .. } => {}
            Answer::Ended { end, .. } => all.extend(end.members()),
            Answer::InDoubt { end, .. } => {
                all.extend(end.members());
                all.push(("why", Json::from("records_missing")));
            }
            Answer::Unknown(why) => {
                let word = match why {
                    Unknown::NoSuchId => None,
                    Unknown::NotReached => Some("not_reached"),
                    Unknown::EndLost { .. } => Some("end_lost"),
                    Unknown::RecordsMissing { .. } => Some("records_missing"),
                    Unknown::RecordsDisagree { .. } => Some("records_disagree"),
                };
                all.extend(word.map(|word| ("why", Json::from(word))));
            }
        }
        line::of(all)
    }
}

/// `zcage.list`: the user's own launches that are not over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    /// No launch of the user is missing here.
    pub whole: bool,
    /// The oldest first.
    pub launches: Vec<Listed>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listed {
    At {
        request_id: u128,
        correlation_id: Option<u128>,
        stage: Stage,
        started_at_unix_ms: Option<u64>,
    },
    /// Its file cannot be read.
    Unreadable { request_id: u128 },
}

impl List {
    pub fn line(&self) -> String {
        let one = |listed: &Listed| {
            let (request, correlation, stage, started) = match *listed {
                Listed::At {
                    request_id,
                    correlation_id,
                    stage,
                    started_at_unix_ms,
                } => (request_id, correlation_id, stage, started_at_unix_ms),
                Listed::Unreadable { request_id } => (request_id, None, Stage::Unresolved, None),
            };
            let stage = match stage {
                Stage::Preparing => "preparing",
                Stage::Running => "running",
                Stage::Ending => "ending",
                Stage::Unresolved => "unresolved",
            };
            let mut all = vec![
                ("request_id", Json::id(Some(request))),
                ("correlation_id", Json::id(correlation)),
                ("stage", Json::from(stage)),
                ("started_at_unix_ms", Json::time(started)),
            ];
            if matches!(listed, Listed::Unreadable { .. }) {
                all.push(("why", Json::from("record_unreadable")));
            }
            Json::Object(all)
        };
        line::of(vec![
            ("format", Json::Number(FORMAT)),
            ("document", Json::from("zcage.list")),
            ("whole", Json::Bool(self.whole)),
            (
                "launches",
                Json::List(self.launches.iter().map(one).collect()),
            ),
        ])
    }
}

/// `zcage.stop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    pub request_id: u128,
    pub answer: Stopping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopping {
    /// It is going to be ended. It has not ended.
    Accepted,
    Over,
    /// `unresolved`: it may still run.
    RecordUnreadable,
    /// `unresolved`: it may still run.
    NotRecorded,
    /// No launch of this user with this ID.
    Unknown,
    /// `unknown`: nobody could be asked.
    NotReached,
}

impl Stop {
    pub fn line(&self) -> String {
        let (answer, why) = match self.answer {
            Stopping::Accepted => ("accepted", None),
            Stopping::Over => ("over", None),
            Stopping::RecordUnreadable => ("unresolved", Some("record_unreadable")),
            Stopping::NotRecorded => ("unresolved", Some("not_recorded")),
            Stopping::Unknown => ("unknown", None),
            Stopping::NotReached => ("unknown", Some("not_reached")),
        };
        let mut all = vec![
            ("format", Json::Number(FORMAT)),
            ("document", Json::from("zcage.stop")),
            ("request_id", Json::id(Some(self.request_id))),
            ("answer", Json::from(answer)),
        ];
        all.extend(why.map(|why| ("why", Json::from(why))));
        line::of(all)
    }
}

/// `zcage.capabilities`: what this computer can do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    /// The release of this program.
    pub version: &'static str,
    /// What it was built for.
    pub target: &'static str,
    pub profiles: Profiles,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Profiles {
    Shown(Vec<Profile>),
    /// The settings cannot be read, so no profile can be shown. What is unmet.
    Unshown(Vec<String>),
}

/// One profile of the owner's settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The owner's name for it.
    pub name: String,
    /// Its backend is gVisor. Another one is not named, because its name is the
    /// owner's text.
    pub gvisor: bool,
    /// What a launch would be refused for, with the names of a refusal, also those
    /// that end in `_not_checked`.
    pub unmet: Vec<String>,
}

impl Profile {
    /// `available`, `unavailable` or `unknown`. It counts every name, also one that
    /// is no [`Token`] and is not written.
    fn state(&self) -> &'static str {
        if self.unmet.is_empty() {
            "available"
        } else if self.unmet.iter().all(|name| name.ends_with(NOT_CHECKED)) {
            "unknown"
        } else {
            "unavailable"
        }
    }

    fn json(&self) -> Json<'_> {
        let (mut failed, mut not_checked) = (Vec::new(), Vec::new());
        for name in tokens(&self.unmet) {
            match name.strip_suffix(NOT_CHECKED) {
                Some(condition) => not_checked.push(condition),
                None => failed.push(name),
            }
        }
        let backend = if self.gvisor {
            Json::from("gvisor")
        } else {
            Json::Null
        };
        Json::Object(vec![
            ("name", Json::from(self.name.as_str())),
            ("backend", backend),
            ("state", Json::from(self.state())),
            ("unmet", Json::names(&failed)),
            ("not_checked", Json::names(&not_checked)),
        ])
    }
}

impl Capabilities {
    pub fn line(&self) -> String {
        let formats = || Json::List(vec![Json::Number(FORMAT)]);
        let contracts = Json::Object(vec![
            ("launch_request", formats()),
            ("capabilities", formats()),
            ("result", formats()),
            ("list", formats()),
            ("stop", formats()),
            ("audit_schema", Json::names(&["zcage.audit/v1"])),
        ]);
        let profiles = match &self.profiles {
            Profiles::Shown(profiles) => profiles.iter().map(Profile::json).collect(),
            Profiles::Unshown(_) => Vec::new(),
        };
        let mut all = vec![
            ("format", Json::Number(FORMAT)),
            ("document", Json::from("zcage.capabilities")),
            ("product", Json::from("zcage")),
            ("version", Json::from(self.version)),
            ("target", Json::from(self.target)),
            ("contracts", contracts),
            ("profiles", Json::List(profiles)),
        ];
        if let Profiles::Unshown(unmet) = &self.profiles {
            all.push(("unmet", Json::names(&tokens(unmet))));
        }
        line::of(all)
    }
}

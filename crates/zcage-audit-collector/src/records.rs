//! Builds a record from a producer's message and the collector's own facts
//! (SEC-AUD-002). A message cannot say who sent it, when it arrived or what role
//! the sender has.
//!
//! `tests/records.rs` holds these to the fixtures that CI checks against the
//! audit schema.

use serde_json::{Value, json};
use std::num::NonZeroU64;
use std::time::Duration;
use zcage_protocol::message::audit::{
    Argument, Correlation, Decision, Event, Launched, Outcome, Redacted, Refusal, Refused, Said,
    Verdict, Why,
};
use zcage_protocol::message::{Holder, Label, Limits, Reason, Rights};

/// The largest number that the audit format takes.
const MAX_COUNT: u64 = (1 << 53) - 1;
/// The user that the helper runs as.
const HELPER: u32 = 0;
/// The version of every record and of evidence.
pub(crate) const SCHEMA_VERSION: &str = "zcage.audit/v1";

/// The socket that a message came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Socket {
    /// Root's, for the helper.
    Helper,
    /// The `zcage` group's, for the launcher.
    Launcher,
}

/// What the collector knows for itself when a message arrives.
#[derive(Clone, Copy, Debug)]
pub struct Received<'a> {
    pub socket: Socket,
    /// The sender's user, from the kernel.
    pub sender: u32,
    /// The collector's clock, since 1970.
    pub at: Duration,
    pub log_position: u64,
    /// This machine's name and CPU.
    pub host: &'a Label,
    pub arch: &'a str,
    /// Whose launch the helper's session is, if it has room for one.
    pub member: Option<u32>,
}

/// Whether the user may use the socket. A role comes from both together, never
/// from the user alone.
pub fn admit(socket: Socket, sender: u32) -> Result<(), Why> {
    match (socket, sender == HELPER) {
        (Socket::Helper, false) => Err(Why::NotRoot),
        (Socket::Launcher, true) => Err(Why::Root),
        _ => Ok(()),
    }
}

/// The record of what `said` says.
pub fn record(said: &Said, from: &Received) -> Result<Value, Why> {
    admit(from.socket, from.sender)?;
    let helper = from.socket == Socket::Helper;
    let the_helpers = match said.event {
        Event::SessionStarted | Event::SessionClosed => None,
        Event::Decision(_) | Event::Refusal(_) => Some(false),
        Event::Intent { .. }
        | Event::WorkloadStarted { .. }
        | Event::TimeLimit { .. }
        | Event::LauncherGone { .. }
        | Event::Stop { .. }
        | Event::Outcome { .. } => Some(true),
    };
    if the_helpers.is_some_and(|theirs| theirs != helper) {
        return Err(Why::WrongSocket);
    }
    let (kind, phase, body) = match &said.event {
        Event::SessionStarted => (
            "producer.epoch_started",
            "standalone",
            json!({ "previous_epoch": absent("unknown") }),
        ),
        Event::SessionClosed => closed(),
        Event::Decision(decision) => ("authorization.decision", "standalone", answered(decision)),
        Event::Refusal(refusal) => ("launch.refused", "standalone", refused(refusal)),
        Event::Intent {
            profile,
            decisions,
            limits,
            ..
        } => (
            "launch.intent",
            "intent",
            intent(profile, decisions, limits),
        ),
        Event::WorkloadStarted { started, .. } => (
            "execution.started",
            "progress",
            json!({ "started_at": seen(utc(*started)) }),
        ),
        Event::TimeLimit { .. } => cancelled("wall_time_limit"),
        Event::LauncherGone { .. } => cancelled("launcher_gone"),
        Event::Stop { launch, .. } => asked_to_stop(launch.caller),
        Event::Outcome { outcome, .. } => ("execution.outcome", "outcome", ending(*outcome)),
    };
    let (producer, role) = match helper {
        true => ("zcage-helper", "supervisor"),
        false => ("zcage", "launcher"),
    };
    let mut record = Envelope {
        event_id: said.event_id,
        producer,
        role,
        epoch: said.epoch,
        sequence: said.sequence,
        at: said.at,
        ingested_at: from.at,
        log_position: from.log_position,
    }
    .around(kind, phase, body);
    match &said.event {
        // No record of its session names them before the intent, so the start
        // says whose it is. In `ingestion`, which is not part of what was sent.
        Event::SessionStarted if helper => {
            let whose = from
                .member
                .map(|user| seen(json!({ "kind": "service", "id": format!("uid-{user}") })));
            record["ingestion"]["caller"] = whose.unwrap_or_else(|| absent("not_observed"));
        }
        Event::SessionStarted | Event::SessionClosed => {}
        Event::Decision(decision) => about_decision(&mut record, decision, from),
        Event::Refusal(refusal) => about_refusal(&mut record, refusal, from),
        Event::Intent {
            launch, decisions, ..
        } => about(&mut record, launch, decisions[0], from),
        Event::WorkloadStarted { launch, intent, .. } => {
            about(&mut record, launch, *intent, from);
            record["intent_event_id"] = uuid(*intent).into();
        }
        Event::TimeLimit { launch, intent } | Event::LauncherGone { launch, intent } => {
            about(&mut record, launch, *intent, from);
            record["intent_event_id"] = uuid(*intent).into();
            let none = absent("not_applicable");
            record["caller_statements"] = json!({ "rationale": none, "claimed_identity": none });
        }
        Event::Stop { launch, intent } => {
            about(&mut record, launch, *intent, from);
            record["intent_event_id"] = uuid(*intent).into();
            // A stop has no field for either.
            let none = absent("not_supplied");
            record["caller_statements"] = json!({ "rationale": none, "claimed_identity": none });
        }
        Event::Outcome {
            launch,
            intent,
            outcome,
        } => {
            let cause = cancellation(*outcome).unwrap_or(*intent);
            about(&mut record, launch, cause, from);
            record["intent_event_id"] = uuid(*intent).into();
            record["workload_statements"] =
                json!({ "reported_exit_status": absent("not_observed") });
        }
    }
    Ok(record)
}

/// The body of an intent. It holds no command: [`reference`] gives the member
/// that names it, and without one it is as with capture switched off.
fn intent(profile: &Label, decisions: &[u128], limits: &Limits) -> Value {
    // The names are this program's own.
    let limits: serde_json::Map<String, Value> = limits
        .named()
        .into_iter()
        .map(|(name, value)| (name.to_owned(), json!(value)))
        .collect();
    let decisions: Vec<String> = decisions.iter().map(|&d| uuid(d)).collect();
    json!({
        "authorization_event_ids": seen(json!(decisions)),
        "profile": seen(profile.as_str()),
        "command": absent("capture_policy"),
        // Nothing tells which image of the reviewed list the sandbox has.
        "root_image": absent("not_observed"),
        "limits": seen(json!(limits)),
        // The helper starts every task here.
        "working_directory": seen(json!({ "convention": "posix", "string": utf8("/") })),
        "guest_visibility": seen("entry_command_only"),
    })
}

/// What is kept as evidence of a command: the document that
/// `schemas/audit/evidence.schema.json` describes.
pub fn evidence(command: &Redacted) -> Value {
    let arguments = command.arguments();
    let vector: Vec<Value> = arguments.iter().map(argument).collect();
    let executable = match arguments.first() {
        Some(Argument::Given(path)) => seen(json!({ "convention": "posix", "string": utf8(path) })),
        _ => absent("redacted"),
    };
    json!({
        "schema_version": SCHEMA_VERSION,
        "executable": executable,
        "arguments": seen(json!({ "convention": "posix", "vector": vector })),
    })
}

/// An intent's `body.command`: where the evidence of `command` was written.
pub fn reference(
    store: u128,
    evidence: u128,
    digest: &[u8; 32],
    size: u64,
    command: &Redacted,
) -> Value {
    let withheld = command.arguments().contains(&Argument::Withheld);
    let omissions: &[&str] = match withheld {
        true => &["suspected_credential"],
        false => &[],
    };
    let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    seen(json!({
        "store": id(store),
        "object": id(evidence),
        "digest": format!("sha256:{digest}"),
        "size_bytes": size,
        "omissions": omissions,
    }))
}

/// The body of a decision.
fn answered(d: &Decision) -> Value {
    let unused = || absent("not_applicable");
    let holder = |h: Holder| seen(json!({ "subject": id(h.subject), "sandbox": id(h.sandbox) }));
    let number = |n: u64| seen(n.to_string());
    let (decision, reason, committed, held, delegable, withheld, expires) = match d.verdict {
        Verdict::Granted {
            held,
            expires_at_ms,
            committed,
        } => {
            let (asked, pass_on) = (d.requested, d.requested_delegable);
            let delegable = Rights {
                read: pass_on.read && held.read,
                write: pass_on.write && held.write,
            };
            let withheld = Rights {
                read: asked.read && !held.read,
                write: asked.write && !held.write,
            };
            (
                "granted",
                unused(),
                committed,
                seen(names(held)),
                seen(names(delegable)),
                seen(names(withheld)),
                number(expires_at_ms),
            )
        }
        Verdict::Denied(why) => (
            "denied",
            seen(why.name()),
            false,
            unused(),
            unused(),
            unused(),
            unused(),
        ),
    };
    let resource = d.resource.map_or_else(
        || absent("unknown"),
        |key| seen(json!({ "kind": "file_tree", "key": id(key) })),
    );
    json!({
        "requested_at": absent("not_observed"),
        "payloads": { "prompt": unused(), "tool_input": unused() },
        "operation": seen("launch"),
        "input": seen(d.input.as_str()),
        "committed": seen(committed),
        "decision": seen(decision),
        "reason": reason,
        "grant_id": seen(id(d.grant_id)),
        "requester": holder(d.requester),
        "recipient": holder(d.recipient),
        "resource": resource,
        "rights_vocabulary": seen(1),
        "requested": seen(names(d.requested)),
        "requested_delegable": seen(names(d.requested_delegable)),
        "held": held,
        "delegable": delegable,
        "withheld": withheld,
        "generation": number(d.generation),
        "decided_at_unix_ms": d.decided_at_ms.map_or_else(|| absent("not_observed"), number),
        "requested_expires_at_unix_ms": number(d.requested_expires_at_ms),
        "expires_at_unix_ms": expires,
    })
}

/// The body of a refusal.
fn refused(r: &Refusal) -> Value {
    let unused = || absent("not_applicable");
    json!({
        "requested_at": absent("not_observed"),
        "reason": seen(r.reason.name()),
        "detail": why_not(r.detail, match r.reason {
            // The helper refused, and its reason did not get here.
            Refused::InputRefused { .. } | Refused::OrderRefused { .. } => "not_observed",
            _ => "not_applicable",
        }),
        "unmet": r.reason.unmet().map_or_else(unused, |unmet| seen(json!(unmet))),
        "profile": r.profile.as_ref().map_or_else(|| absent("not_observed"), |p| seen(p.as_str())),
        "authorization_event_id": r.reason.after().map_or_else(unused, |d| seen(uuid(d))),
    })
}

fn about_decision(record: &mut Value, d: &Decision, from: &Received) {
    let none = absent("not_applicable");
    record["request_id"] = uuid(d.request_id).into();
    record["caused_by"] = none.clone();
    record["who"] = who(from.sender, Some(d.parent), Some(d.recipient.subject));
    record["where"] = place(from, absent("not_yet_known"), Some(d.recipient.sandbox));
    record["why"] = why(d.request_id, Some(d.parent), d.policy_revision, &d.rules);
    record["caller_statements"] = caller_statements(d.correlation);
    record["workload_statements"] = json!({ "rationale": none, "claimed_identity": none });
}

fn about_refusal(record: &mut Value, r: &Refusal, from: &Received) {
    let after = r.reason.after();
    record["request_id"] = uuid(r.request_id).into();
    record["caused_by"] = after.map_or_else(|| absent("not_applicable"), |d| seen(uuid(d)));
    record["who"] = who(from.sender, r.parent, r.workload);
    record["where"] = place(from, absent("not_yet_known"), r.sandbox);
    record["why"] = why(r.request_id, r.parent, r.policy_revision, &r.rules);
    record["caller_statements"] = caller_statements(r.correlation);
}

/// Only the caller's own ID has a place in a message yet.
fn caller_statements(correlation: Correlation) -> Value {
    let correlation = match correlation {
        Correlation::NotSupplied => absent("not_supplied"),
        Correlation::Redacted => absent("redacted"),
        Correlation::Given(c) => {
            json!({ "status": "present", "value": uuid(c), "source": "caller_statement" })
        }
    };
    json!({
        "correlation_id": correlation,
        "rationale": absent("not_supplied"),
        "claimed_identity": absent("not_supplied"),
    })
}

/// One event of the collector's own session. No message makes these, so no
/// producer can claim the role.
/// What came of a user's read of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    /// The collector has nothing of the asker's under the request ID.
    Denied,
    /// The command was given, from this evidence.
    Given {
        store: u128,
        object: u128,
    },
    Expired,
    Unavailable,
    NothingRecorded,
}

/// What can be said of the last record of a store that a new one replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastRecord {
    /// The store couldn't be read.
    Unknown,
    /// It had no record.
    None,
    At {
        position: u64,
        /// SHA-256 of the record as the store holds it.
        digest: [u8; 32],
    },
}

#[derive(Clone, Copy, Debug)]
pub struct Own {
    pub event_id: u128,
    pub epoch: u128,
    pub sequence: u64,
    pub at: Duration,
    pub log_position: u64,
}

impl Own {
    /// The start of the collector's run. `previous` is the run before and its
    /// last sequence number, or `None` for the first run over a store.
    pub fn started(&self, previous: Option<(u128, NonZeroU64)>) -> Value {
        let previous = match previous {
            Some((epoch, last)) => seen(json!({ "epoch": uuid(epoch), "last_sequence": last })),
            None => absent("not_applicable"),
        };
        let body = json!({ "previous_epoch": previous });
        self.envelope()
            .around("producer.epoch_started", "standalone", body)
    }

    /// `user` asked for the result of a request and was told that there is
    /// none. It says the same of a request that is another user's.
    pub fn read_refused(&self, user: u32, request: u128) -> Value {
        let target = json!({ "request_id": uuid(request) });
        let content = absent("not_applicable");
        self.access(user, "result", target, "denied", content)
    }

    /// `user` asked for the command of a request, and `what` is what came of it.
    pub fn read(&self, user: u32, request: u128, what: Shown) -> Value {
        let mut target = json!({ "request_id": uuid(request) });
        let allowed = |content| ("allowed", seen(content));
        let (decision, content) = match what {
            Shown::Denied => ("denied", absent("not_applicable")),
            Shown::Given { store, object } => {
                target["store"] = id(store).into();
                target["object"] = id(object).into();
                allowed("given")
            }
            Shown::Expired => allowed("expired"),
            Shown::Unavailable => allowed("unavailable"),
            Shown::NothingRecorded => allowed("nothing_recorded"),
        };
        self.access(user, "read", target, decision, content)
    }

    fn access(
        &self,
        user: u32,
        operation: &str,
        target: Value,
        decision: &str,
        content: Value,
    ) -> Value {
        let body = json!({
            "requester": seen(json!({ "kind": "service", "id": format!("uid-{user}") })),
            "operation": seen(operation),
            "target": seen(target),
            "decision": seen(decision),
            "content": content,
        });
        self.envelope().around("audit.read", "standalone", body)
    }

    /// How many requests of `user`'s were refused since `since` because an
    /// allowance had no room, and have no records of their own (SEC-RES-004).
    pub fn counted(
        &self,
        user: u32,
        since: Duration,
        launches: u64,
        results: u64,
        reads: u64,
    ) -> Value {
        let body = json!({
            "requester": seen(json!({ "kind": "service", "id": format!("uid-{user}") })),
            "since": seen(utc(since)),
            "counts": seen(json!({
                "launches": launches,
                "results": results,
                "reads": reads,
            })),
        });
        self.envelope()
            .around("requests.counted", "standalone", body)
    }

    /// The collector's clocks at the record's time: which start of the
    /// computer it is, and how long ago that was on the clock that nobody sets.
    /// A wrong time of day is corrected by these (SEC-AUD-006).
    pub fn clock_read(&self, boot: u128, since_boot: Duration) -> Value {
        // The most that a count of the format holds.
        let most = (1 << 53) - 1;
        let milliseconds = u64::try_from(since_boot.as_millis());
        let body = json!({
            "boot_id": seen(uuid(boot)),
            "since_boot_ms": seen(milliseconds.unwrap_or(most).min(most)),
        });
        self.envelope().around("clock.read", "standalone", body)
    }

    /// The collector is about to delete the evidence `object` of `store`, which
    /// the intent `intent` names, because it is older than `days` days.
    pub fn expired(&self, store: u128, object: u128, intent: u128, days: u32) -> Value {
        let body = json!({
            "evidence": seen(json!({ "store": id(store), "object": id(object) })),
            "referring_event_id": seen(uuid(intent)),
            "retention_days": seen(days),
        });
        self.envelope()
            .around("evidence.expired", "standalone", body)
    }

    pub fn closed(&self) -> Value {
        let (kind, phase, body) = closed();
        self.envelope().around(kind, phase, body)
    }

    /// The end of the last run over a store that a new one replaced.
    pub fn replaced(&self) -> Value {
        let body = json!({ "reason": seen("new_store") });
        self.envelope()
            .around("producer.epoch_closed", "standalone", body)
    }

    /// Which store the one that this is written to follows (SEC-AUD-005).
    /// `previous` is the old store's ID, or `None` if nobody can say it.
    pub fn began(&self, previous: Option<u128>, last: LastRecord) -> Value {
        let unknown = || absent("unknown");
        let previous = previous.map_or_else(unknown, |store| seen(id(store)));
        let (position, record) = match last {
            LastRecord::Unknown => (unknown(), unknown()),
            LastRecord::None => (absent("not_applicable"), absent("not_applicable")),
            LastRecord::At {
                position,
                digest: of,
            } => (seen(position), seen(digest(&of))),
        };
        let body = json!({
            "previous_store": previous,
            "last_position": position,
            "last_digest": record,
        });
        self.envelope().around("store.began", "standalone", body)
    }

    fn envelope(&self) -> Envelope {
        Envelope {
            event_id: self.event_id,
            producer: "zcage-collector",
            role: "collector",
            epoch: self.epoch,
            sequence: self.sequence,
            at: self.at,
            ingested_at: self.at,
            log_position: self.log_position,
        }
    }
}

fn closed() -> (&'static str, &'static str, Value) {
    let body = json!({ "reason": seen("shutdown") });
    ("producer.epoch_closed", "standalone", body)
}

/// What every record carries.
struct Envelope {
    event_id: u128,
    producer: &'static str,
    role: &'static str,
    epoch: u128,
    sequence: u64,
    at: Duration,
    ingested_at: Duration,
    log_position: u64,
}

impl Envelope {
    fn around(self, kind: &str, phase: &str, body: Value) -> Value {
        json!({
            "schema_version": SCHEMA_VERSION,
            "event_id": uuid(self.event_id),
            "event_type": kind,
            "phase": phase,
            "producer": {
                "id": self.producer,
                "role": self.role,
                "epoch": uuid(self.epoch),
                "sequence": self.sequence,
            },
            "event_time": utc(self.at),
            "ingestion": {
                "collector_id": "zcage-collector",
                "ingested_at": utc(self.ingested_at),
                "log_position": self.log_position,
            },
            "body": body,
        })
    }
}

/// Who, where and why of an event of the helper's.
fn about(record: &mut Value, launch: &Launched, caused_by: u128, from: &Received) {
    record["request_id"] = uuid(launch.request_id).into();
    record["caused_by"] = seen(uuid(caused_by));
    record["who"] = who(launch.caller, launch.parent, Some(launch.workload));
    let backend = seen(json!({
        "name": "gvisor",
        "version": launch.gvisor.as_str(),
        "guest_os": "linux",
        "guest_arch": from.arch,
    }));
    record["where"] = place(from, backend, Some(launch.sandbox));
    // Nobody computes a digest of the copies yet.
    record["where"]["snapshot"] = absent("not_observed");
    record["why"] = why(
        launch.request_id,
        launch.parent,
        Some(launch.policy_revision),
        &launch.rules,
    );
    // A chain is one line of delegation. Two roots in it would read as one that
    // delegated to the other.
    if launch.parent.is_none() {
        record["why"]["delegation_chain"] = absent("not_applicable");
    }
}

fn who(caller: u32, parent: Option<u128>, workload: Option<u128>) -> Value {
    let unused = || absent("not_applicable");
    json!({
        "caller": seen(json!({ "kind": "service", "id": format!("uid-{caller}") })),
        "agent": unused(),
        "parent": parent.map_or_else(unused, |p| seen(id(p))),
        "workload": workload.map_or_else(|| absent("not_yet_known"), |w| seen(id(w))),
        "model": unused(),
        "provider": unused(),
    })
}

/// Where, before the copies are made.
fn place(from: &Received, backend: Value, sandbox: Option<u128>) -> Value {
    json!({
        "host": seen(from.host.as_str()),
        "backend": backend,
        "sandbox": sandbox.map_or_else(|| absent("not_yet_known"), |s| seen(id(s))),
        "snapshot": absent("not_yet_known"),
        "destination": absent("not_applicable"),
    })
}

fn why(request: u128, parent: Option<u128>, revision: Option<[u8; 32]>, rules: &[Label]) -> Value {
    let rules: Vec<&str> = rules.iter().map(Label::as_str).collect();
    let (policy_revision, policy_rules) = match revision {
        Some(revision) => (seen(digest(&revision)), seen(rules)),
        None => (absent("not_observed"), absent("not_applicable")),
    };
    json!({
        // One request is one task for now.
        "task": seen(id(request)),
        // The launcher asks with a root authority, so the chain has one part.
        "delegation_chain": parent.map_or_else(|| absent("unknown"), |p| seen(json!([id(p)]))),
        "policy_revision": policy_revision,
        "policy_rules": policy_rules,
        "approval": absent("not_applicable"),
    })
}

/// zcage itself asked for the end, so nobody else did.
fn cancelled(trigger: &str) -> (&'static str, &'static str, Value) {
    let body = json!({
        "trigger": seen(trigger),
        "requested_by": absent("not_applicable"),
    });
    ("cancellation.request", "progress", body)
}

/// The user whose launch it is asked for its end. Only that user can.
fn asked_to_stop(user: u32) -> (&'static str, &'static str, Value) {
    let body = json!({
        "trigger": seen("explicit_request"),
        "requested_by": seen(format!("uid-{user}")),
    });
    ("cancellation.request", "progress", body)
}

fn cancellation(outcome: Outcome) -> Option<u128> {
    match outcome {
        Outcome::TimeLimit { cancellation, .. }
        | Outcome::LauncherGone { cancellation, .. }
        | Outcome::Stopped { cancellation, .. }
        | Outcome::StoppedBeforeStart { cancellation }
        | Outcome::Unresolved { cancellation, .. } => cancellation,
        _ => None,
    }
}

/// A reason of the helper's, by the name in its own list, or why there is none.
fn why_not(reason: Option<Reason>, else_: &str) -> Value {
    reason.map_or_else(|| absent(else_), |r| seen(r.name()))
}

/// The body of an outcome. A status that was not seen is never a success.
fn ending(outcome: Outcome) -> Value {
    let lost = || absent("not_observed");
    let unused = || absent("not_applicable");
    let link = |id: Option<u128>| id.map_or_else(|| absent("unknown"), |id| seen(uuid(id)));
    let detail = match outcome {
        Outcome::NotStarted(why) => why_not(why, "not_observed"),
        Outcome::TimeLimit { .. } => seen("wall_ms"),
        // No limit ended it, so this is the helper's reason.
        Outcome::LauncherGone { .. } => why_not(Some(Reason::LauncherGone), "not_observed"),
        Outcome::Exited { .. } | Outcome::Signalled { .. } => unused(),
        Outcome::Unknown { .. } | Outcome::Unresolved { .. } => lost(),
        Outcome::Stopped { .. } | Outcome::StoppedBeforeStart { .. } => {
            why_not(Some(Reason::Stopped), "not_observed")
        }
        // The limit that ended it.
        Outcome::AuditQuota { .. } => seen("audit_quota"),
    };
    let (result, status, cause, cancellation) = match outcome {
        Outcome::NotStarted(_) => ("not_started", unused(), seen("setup_failed"), unused()),
        Outcome::Exited { code, .. } => (
            "terminated",
            seen(json!({ "kind": "exit_code", "code": code })),
            seen("workload_exit"),
            unused(),
        ),
        Outcome::Signalled {
            signal,
            core_dumped,
            ..
        } => (
            "terminated",
            seen(json!({ "kind": "signal", "signal": signal, "core_dumped": core_dumped })),
            seen("workload_exit"),
            unused(),
        ),
        Outcome::TimeLimit { cancellation, .. }
        | Outcome::LauncherGone { cancellation, .. }
        | Outcome::Stopped { cancellation, .. } => {
            ("terminated", lost(), seen("cancelled"), link(cancellation))
        }
        Outcome::StoppedBeforeStart { cancellation } => (
            "not_started",
            unused(),
            seen("cancelled"),
            link(cancellation),
        ),
        Outcome::Unknown { .. } => ("terminated", absent("unknown"), absent("unknown"), unused()),
        Outcome::Unresolved { cancellation, .. } => {
            ("unresolved", lost(), lost(), link(cancellation))
        }
        Outcome::AuditQuota { .. } => ("terminated", lost(), seen("resource_limit_kill"), unused()),
    };
    let (started_at, ended_at, elapsed_us) = match outcome {
        Outcome::NotStarted(_) | Outcome::StoppedBeforeStart { .. } => {
            (unused(), unused(), unused())
        }
        Outcome::Unresolved { started, .. } => (seen(utc(started)), lost(), lost()),
        Outcome::Exited { started, ended, .. }
        | Outcome::Signalled { started, ended, .. }
        | Outcome::TimeLimit { started, ended, .. }
        | Outcome::LauncherGone { started, ended, .. }
        | Outcome::Stopped { started, ended, .. }
        | Outcome::Unknown { started, ended }
        | Outcome::AuditQuota { started, ended } => {
            // The clock may have been set back in between.
            let elapsed = ended.checked_sub(started).map(|e| e.as_micros());
            let elapsed = elapsed.and_then(|e| u64::try_from(e).ok());
            let elapsed = elapsed.filter(|&e| e <= MAX_COUNT);
            (
                seen(utc(started)),
                seen(utc(ended)),
                elapsed.map_or_else(lost, seen),
            )
        }
    };
    let cost = match outcome {
        Outcome::NotStarted(_) | Outcome::StoppedBeforeStart { .. } => unused(),
        _ => lost(),
    };
    json!({
        "result": seen(result),
        "exit_status": status,
        "cause": cause,
        "detail": detail,
        "cancellation_event_id": cancellation,
        "started_at": started_at,
        "ended_at": ended_at,
        "elapsed_us": elapsed_us,
        "guest_visibility": seen("entry_command_only"),
        "cost": {
            "cpu_time_us": cost,
            "peak_memory_bytes": cost,
            "input_tokens": absent("not_applicable"),
            "output_tokens": absent("not_applicable"),
            "spend": absent("not_applicable"),
        },
    })
}

/// A value that the host saw.
fn seen(value: impl Into<Value>) -> Value {
    json!({ "status": "present", "value": value.into(), "source": "host_observed" })
}

fn absent(reason: &str) -> Value {
    json!({ "status": "absent", "reason": reason })
}

fn names(rights: Rights) -> Vec<&'static str> {
    let named = [(rights.read, "read"), (rights.write, "write")];
    named.iter().filter(|r| r.0).map(|r| r.1).collect()
}

/// An argument as the schema holds it. A withheld one keeps its place, and
/// neither its length nor a digest of it is recorded.
fn argument(argument: &Argument) -> Value {
    match argument {
        Argument::Given(text) => utf8(text),
        Argument::Withheld => {
            json!({ "encoding": "withheld", "withheld_reason": "suspected_credential" })
        }
    }
}

fn utf8(text: &str) -> Value {
    json!({ "encoding": "utf8", "data": text })
}

fn id(raw: u128) -> String {
    format!("{raw:032x}")
}

pub(crate) fn uuid(raw: u128) -> String {
    let hex = id(raw);
    let part = |from: usize, to: usize| &hex[from..to];
    [
        part(0, 8),
        part(8, 12),
        part(12, 16),
        part(16, 20),
        part(20, 32),
    ]
    .join("-")
}

fn digest(sha256: &[u8; 32]) -> String {
    let hex: String = sha256.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// UTC with nanoseconds. The date is Howard Hinnant's `civil_from_days`.
pub(crate) fn utc(since_1970: Duration) -> String {
    let seconds = since_1970.as_secs();
    let days = seconds / 86_400 + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let shifted = (5 * day + 2) / 153;
    let date = day - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = era * 400 + year + u64::from(month <= 2);
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    let nanos = since_1970.subsec_nanos();
    format!("{year:04}-{month:02}-{date:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_utc() {
        for (seconds, want) in [
            (0, "1970-01-01T00:00:00.000000007Z"),
            (951_782_399, "2000-02-28T23:59:59.000000007Z"),
            (951_782_400, "2000-02-29T00:00:00.000000007Z"),
            (1_767_225_599, "2025-12-31T23:59:59.000000007Z"),
            (4_107_542_400, "2100-03-01T00:00:00.000000007Z"),
        ] {
            assert_eq!(utc(Duration::new(seconds, 7)), want);
        }
    }
}

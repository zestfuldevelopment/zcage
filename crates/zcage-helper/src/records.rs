//! The audit records of one launch (SEC-AUD-003, SEC-AUD-005), in the format of
//! `docs/design/audit-schema.md`.
//!
//! The helper writes them to its own file and is its own collector for now. What
//! a decision says comes from the launcher, and the helper cannot check it.

use serde_json::{Value, json};
use std::fs::File;
use std::io::{self, Write};
use std::time::Duration;
use zcage_protocol::message::{Granted, Holder, Label, Launch, Reason, Rights};

/// The largest number that the audit format takes.
const MAX_COUNT: u64 = (1 << 53) - 1;

/// What stays the same for one run of the helper.
#[derive(Clone, Debug)]
pub struct Producer {
    /// A new random ID for each run.
    pub epoch: u128,
    pub host: Label,
    /// The user that the order came from. Nobody has authenticated them.
    pub caller: u32,
    pub gvisor: &'static str,
}

/// One record's own ID, and when it was made, since 1970.
#[derive(Clone, Copy, Debug)]
pub struct Stamp {
    pub event_id: u128,
    pub at: Duration,
}

/// What the helper saw of a launch that it had recorded as intended. Each case
/// holds only what a record of it may say, so every value gives a valid record.
#[derive(Clone, Copy, Debug)]
pub enum Outcome {
    /// The workload never ran.
    NotStarted,
    /// The sandbox reported this exit code.
    Exited {
        started: Duration,
        ended: Duration,
        code: u8,
    },
    /// The sandbox reported that this signal ended it.
    Signalled {
        started: Duration,
        ended: Duration,
        signal: u8,
        core_dumped: bool,
    },
    /// It ran past its time and was ended.
    TimeLimit {
        started: Duration,
        ended: Duration,
        /// The record of that, unless it could not be kept.
        cancellation: Option<u128>,
    },
    /// It is gone, and how it ended was lost.
    Unknown { started: Duration, ended: Duration },
    /// The host cannot say whether it is gone.
    Unresolved {
        started: Duration,
        /// The record of the time limit, if there is one.
        cancellation: Option<u128>,
    },
}

/// The records of one run, in order.
pub struct Records<'a> {
    producer: Producer,
    order: &'a Launch,
    sequence: u64,
}

/// A value that the host saw.
fn seen(value: impl Into<Value>) -> Value {
    json!({ "status": "present", "value": value.into(), "source": "host_observed" })
}

fn absent(reason: &str) -> Value {
    json!({ "status": "absent", "reason": reason })
}

impl<'a> Records<'a> {
    pub fn new(producer: Producer, order: &'a Launch) -> Self {
        Records {
            producer,
            order,
            sequence: 0,
        }
    }

    pub fn epoch_started(&mut self, stamp: Stamp) -> Value {
        // Nothing is kept from an earlier run, so a lost end would go unseen.
        let body = json!({ "previous_epoch": absent("unknown") });
        self.envelope(stamp, "producer.epoch_started", "standalone", body)
    }

    pub fn epoch_closed(&mut self, stamp: Stamp) -> Value {
        let body = json!({ "reason": seen("shutdown") });
        self.envelope(stamp, "producer.epoch_closed", "standalone", body)
    }

    /// The decision `g` of the order, which covers one input. Its event ID is the
    /// launcher's.
    pub fn decision(&mut self, g: &Granted, at: Duration) -> Value {
        let stamp = Stamp {
            event_id: g.event_id,
            at,
        };
        let holder =
            |h: Holder| seen(json!({ "subject": id(h.subject), "sandbox": id(h.sandbox) }));
        let withheld = Rights {
            read: g.requested.read && !g.held.read,
            write: g.requested.write && !g.held.write,
        };
        let body = json!({
            "requested_at": absent("not_observed"),
            "payloads": {
                "prompt": absent("not_applicable"),
                "tool_input": absent("not_applicable"),
            },
            "input": seen(g.input.as_str()),
            // An order is made only from committed grants.
            "committed": seen(true),
            "operation": seen("launch"),
            "decision": seen("granted"),
            "reason": absent("not_applicable"),
            "grant_id": seen(id(g.grant_id)),
            "requester": holder(self.order.requester),
            "recipient": holder(self.order.recipient),
            "resource": seen(json!({ "kind": "file_tree", "key": id(g.resource) })),
            "rights_vocabulary": seen(1),
            "requested": seen(names(g.requested)),
            "requested_delegable": seen(names(g.requested_delegable)),
            "held": seen(names(g.held)),
            "delegable": seen(names(g.delegable)),
            "withheld": seen(names(withheld)),
            "generation": seen(g.generation.to_string()),
            "decided_at_unix_ms": seen(g.decided_at_ms.to_string()),
            "requested_expires_at_unix_ms": seen(g.requested_expires_at_ms.to_string()),
            "expires_at_unix_ms": seen(g.expires_at_ms.to_string()),
        });
        let mut record = self.envelope(stamp, "authorization.decision", "standalone", body);
        self.about(&mut record, None, std::slice::from_ref(g));
        record["where"]["backend"] = absent("not_yet_known");
        record["where"]["snapshot"] = absent("not_yet_known");
        // The order has no place for them.
        record["caller_statements"] = json!({
            "correlation_id": absent("not_supplied"),
            "rationale": absent("not_supplied"),
            "claimed_identity": absent("not_supplied"),
        });
        record["workload_statements"] = no_statements();
        record
    }

    /// Must be on disk before the sandbox is made.
    pub fn intent(&mut self, stamp: Stamp) -> Value {
        let decisions: Vec<u128> = self.order.granted.iter().map(|g| g.event_id).collect();
        // The helper keeps no evidence, so its own record names no command
        // (SEC-AUD-006).
        let limits: serde_json::Map<String, Value> = self
            .order
            .limits
            .named()
            .into_iter()
            .map(|(name, value)| (name.to_owned(), json!(value)))
            .collect();
        let body = json!({
            "authorization_event_ids": seen(decisions.iter().map(|&d| uuid(d)).collect::<Vec<_>>()),
            "profile": seen(self.order.profile.as_str()),
            "command": absent("capture_policy"),
            // Nothing tells which image of the reviewed list the sandbox has.
            "root_image": absent("not_observed"),
            "limits": seen(json!(limits)),
            "working_directory": seen(json!({
                "convention": "posix",
                "string": { "encoding": "utf8", "data": "/" },
            })),
            "guest_visibility": seen("entry_command_only"),
        });
        let mut record = self.envelope(stamp, "launch.intent", "intent", body);
        // The others are in the list.
        self.about_the_launch(&mut record, decisions.first().copied());
        record
    }

    /// The workload ran past its time. Must be on disk before it is stopped.
    pub fn time_limit(&mut self, stamp: Stamp, intent: u128) -> Value {
        let body = json!({
            "trigger": seen("wall_time_limit"),
            "requested_by": absent("not_applicable"),
        });
        let mut record = self.envelope(stamp, "cancellation.request", "progress", body);
        self.about_the_launch(&mut record, Some(intent));
        record["intent_event_id"] = uuid(intent).into();
        record["caller_statements"] = no_statements();
        record
    }

    /// Closes the intent. A status that was not seen is never a success.
    /// `why` is the reason that it did not start, if it did not.
    pub fn outcome(
        &mut self,
        stamp: Stamp,
        intent: u128,
        outcome: Outcome,
        why: Option<Reason>,
    ) -> Value {
        let lost = || absent("not_observed");
        let unused = || absent("not_applicable");
        let link = |id: Option<u128>| id.map_or_else(|| absent("unknown"), |id| seen(uuid(id)));
        let detail = match outcome {
            Outcome::NotStarted => why.map_or_else(lost, |why| seen(why.name())),
            Outcome::TimeLimit { .. } => seen("wall_ms"),
            Outcome::Exited { .. } | Outcome::Signalled { .. } => unused(),
            Outcome::Unknown { .. } | Outcome::Unresolved { .. } => lost(),
        };
        let (result, status, cause, cancellation) = match outcome {
            Outcome::NotStarted => ("not_started", unused(), seen("setup_failed"), unused()),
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
            Outcome::TimeLimit { cancellation, .. } => {
                ("terminated", lost(), seen("cancelled"), link(cancellation))
            }
            Outcome::Unknown { .. } => {
                ("terminated", absent("unknown"), absent("unknown"), unused())
            }
            Outcome::Unresolved { cancellation, .. } => {
                ("unresolved", lost(), lost(), link(cancellation))
            }
        };
        let (started_at, ended_at, elapsed_us) = match outcome {
            Outcome::NotStarted => (unused(), unused(), unused()),
            Outcome::Unresolved { started, .. } => (seen(utc(started)), lost(), lost()),
            Outcome::Exited { started, ended, .. }
            | Outcome::Signalled { started, ended, .. }
            | Outcome::TimeLimit { started, ended, .. }
            | Outcome::Unknown { started, ended } => {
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
            Outcome::NotStarted => unused(),
            _ => lost(),
        };
        let body = json!({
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
        });
        let cancelled_by = match outcome {
            Outcome::TimeLimit { cancellation, .. } | Outcome::Unresolved { cancellation, .. } => {
                cancellation
            }
            _ => None,
        };
        let mut record = self.envelope(stamp, "execution.outcome", "outcome", body);
        self.about_the_launch(&mut record, Some(cancelled_by.unwrap_or(intent)));
        record["intent_event_id"] = uuid(intent).into();
        record["workload_statements"] = json!({ "reported_exit_status": absent("not_observed") });
        record
    }

    fn envelope(&mut self, stamp: Stamp, kind: &str, phase: &str, body: Value) -> Value {
        self.sequence += 1;
        let at = utc(stamp.at);
        json!({
            "schema_version": "zcage.audit/v1",
            "event_id": uuid(stamp.event_id),
            "event_type": kind,
            "phase": phase,
            "producer": {
                "id": "zcage-helper",
                "role": "supervisor",
                "epoch": uuid(self.producer.epoch),
                "sequence": self.sequence,
            },
            "event_time": at,
            "ingestion": {
                "collector_id": "zcage-helper",
                "ingested_at": at,
                "log_position": self.sequence,
            },
            "body": body,
        })
    }

    /// Who, where and why, as far as the helper knows.
    fn about_the_launch(&self, record: &mut Value, caused_by: Option<u128>) {
        self.about(record, caused_by, &self.order.granted);
    }

    /// The same for a record that only `grants` of the order are behind.
    fn about(&self, record: &mut Value, caused_by: Option<u128>, grants: &[Granted]) {
        let rules = grants.iter().flat_map(|g| &g.rules).map(Label::as_str);
        let rules: Vec<&str> = rules.collect();
        // An authority is named only if it is behind all of them.
        let parent = grants.first().map(|g| g.parent);
        let parent = parent.filter(|&one| grants.iter().all(|g| g.parent == one));
        let none = || absent("not_applicable");
        record["request_id"] = uuid(self.order.request_id).into();
        record["caused_by"] = caused_by.map_or_else(|| absent("not_applicable"), |c| seen(uuid(c)));
        record["who"] = json!({
            "caller": seen(json!({ "kind": "service", "id": format!("uid-{}", self.producer.caller) })),
            "agent": absent("not_applicable"),
            "parent": parent.map_or_else(none, |one| seen(id(one))),
            "workload": seen(id(self.order.recipient.subject)),
            "model": absent("not_applicable"),
            "provider": absent("not_applicable"),
        });
        record["where"] = json!({
            "host": seen(self.producer.host.as_str()),
            "backend": seen(json!({
                "name": "gvisor",
                "version": self.producer.gvisor,
                "guest_os": "linux",
                "guest_arch": std::env::consts::ARCH,
            })),
            "sandbox": seen(id(self.order.recipient.sandbox)),
            // Nobody computes a digest of the copies yet.
            "snapshot": absent("not_observed"),
            "destination": absent("not_applicable"),
        });
        record["why"] = json!({
            // One request is one task for now.
            "task": seen(id(self.order.request_id)),
            // The launcher asks with a root authority, so the chain has one part.
            "delegation_chain": parent.map_or_else(none, |one| seen(json!([id(one)]))),
            "policy_revision": seen(digest(&self.order.policy_revision)),
            "policy_rules": seen(rules),
            "approval": absent("not_applicable"),
        });
    }
}

/// Appends one record as one line. It is on disk when this returns `Ok`.
pub fn append(to: &mut File, record: &Value) -> io::Result<()> {
    let mut line = serde_json::to_vec(record)?;
    line.push(b'\n');
    to.write_all(&line)?;
    to.sync_all()
}

fn no_statements() -> Value {
    let none = absent("not_applicable");
    json!({ "rationale": none, "claimed_identity": none })
}

fn names(rights: Rights) -> Vec<&'static str> {
    let named = [(rights.read, "read"), (rights.write, "write")];
    named.iter().filter(|r| r.0).map(|r| r.1).collect()
}

fn id(raw: u128) -> String {
    format!("{raw:032x}")
}

fn uuid(raw: u128) -> String {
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
fn utc(since_1970: Duration) -> String {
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

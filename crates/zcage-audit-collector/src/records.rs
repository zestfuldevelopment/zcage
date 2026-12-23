//! Builds a record from a producer's message and the collector's own facts
//! (SEC-AUD-002). A message cannot say who sent it, when it arrived or what role
//! the sender has.
//!
//! `tests/records.rs` holds these to the fixtures that CI checks against the
//! audit schema.

use serde_json::{Value, json};
use std::time::Duration;
use zcage_protocol::message::Label;
use zcage_protocol::message::audit::{Event, Launched, Outcome, Said};

/// The largest number that the audit format takes.
const MAX_COUNT: u64 = (1 << 53) - 1;
/// The user that the helper runs as.
const HELPER: u32 = 0;

/// What the collector knows for itself when a message arrives.
#[derive(Clone, Copy, Debug)]
pub struct Received<'a> {
    /// The sender's user, from the kernel.
    pub sender: u32,
    /// The collector's clock, since 1970.
    pub at: Duration,
    pub log_position: u64,
    /// This machine's name and CPU.
    pub host: &'a Label,
    pub arch: &'a str,
}

/// The sender may not say this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotTheSendersToSay;

/// The record of what `said` says.
pub fn record(said: &Said, from: &Received) -> Result<Value, NotTheSendersToSay> {
    let helper = from.sender == HELPER;
    let (kind, phase, body) = match &said.event {
        Event::Started => (
            "producer.epoch_started",
            "standalone",
            json!({ "previous_epoch": absent("unknown") }),
        ),
        Event::Closed => (
            "producer.epoch_closed",
            "standalone",
            json!({ "reason": seen("shutdown") }),
        ),
        Event::TimeLimit { .. } | Event::Outcome { .. } if !helper => {
            return Err(NotTheSendersToSay);
        }
        Event::TimeLimit { .. } => (
            "cancellation.request",
            "progress",
            json!({
                "trigger": seen("wall_time_limit"),
                "requested_by": absent("not_applicable"),
            }),
        ),
        Event::Outcome { outcome, .. } => ("execution.outcome", "outcome", ending(*outcome)),
    };
    let (producer, role) = match helper {
        true => ("zcage-helper", "supervisor"),
        false => ("zcage", "launcher"),
    };
    let mut record = json!({
        "schema_version": "zcage.audit/v1alpha1",
        "event_id": uuid(said.event_id),
        "event_type": kind,
        "phase": phase,
        "producer": {
            "id": producer,
            "role": role,
            "epoch": uuid(said.epoch),
            "sequence": said.sequence,
        },
        "event_time": utc(said.at),
        "ingestion": {
            "collector_id": "zcage-collector",
            "ingested_at": utc(from.at),
            "log_position": from.log_position,
        },
        "body": body,
    });
    match &said.event {
        Event::Started | Event::Closed => {}
        Event::TimeLimit { launch, intent } => {
            about(&mut record, launch, *intent, from);
            record["intent_event_id"] = uuid(*intent).into();
            let none = absent("not_applicable");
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

/// Who, where and why.
fn about(record: &mut Value, launch: &Launched, caused_by: u128, from: &Received) {
    let rules: Vec<&str> = launch.rules.iter().map(Label::as_str).collect();
    record["request_id"] = uuid(launch.request_id).into();
    record["caused_by"] = seen(uuid(caused_by));
    record["who"] = json!({
        "caller": seen(json!({ "kind": "service", "id": format!("uid-{}", launch.caller) })),
        "agent": absent("not_applicable"),
        "parent": seen(id(launch.parent)),
        "workload": seen(id(launch.workload)),
        "model": absent("not_applicable"),
        "provider": absent("not_applicable"),
    });
    record["where"] = json!({
        "host": seen(from.host.as_str()),
        "backend": seen(json!({
            "name": "gvisor",
            "version": launch.gvisor.as_str(),
            "guest_os": "linux",
            "guest_arch": from.arch,
        })),
        "sandbox": seen(id(launch.sandbox)),
        // Nobody computes a digest of the copies yet.
        "snapshot": absent("not_observed"),
        "destination": absent("not_applicable"),
    });
    record["why"] = json!({
        // One request is one task for now.
        "task": seen(id(launch.request_id)),
        // The launcher asks with a root authority, so the chain has one part.
        "delegation_chain": seen(json!([id(launch.parent)])),
        "policy_revision": seen(digest(&launch.policy_revision)),
        "policy_rules": seen(rules),
        "approval": absent("not_applicable"),
    });
}

fn cancellation(outcome: Outcome) -> Option<u128> {
    match outcome {
        Outcome::TimeLimit { cancellation, .. } | Outcome::Unresolved { cancellation, .. } => {
            cancellation
        }
        _ => None,
    }
}

/// The body of an outcome. A status that was not seen is never a success.
fn ending(outcome: Outcome) -> Value {
    let lost = || absent("not_observed");
    let unused = || absent("not_applicable");
    let link = |id: Option<u128>| id.map_or_else(|| absent("unknown"), |id| seen(uuid(id)));
    let (result, status, cause, cancellation) = match outcome {
        Outcome::NotStarted => ("not_started", unused(), seen("setup_failed"), unused()),
        Outcome::Exited { code, .. } => (
            "terminated",
            seen(json!({ "kind": "exit_code", "code": code })),
            seen("workload_exit"),
            unused(),
        ),
        Outcome::TimeLimit { cancellation, .. } => {
            ("terminated", lost(), seen("cancelled"), link(cancellation))
        }
        Outcome::Unknown { .. } => ("terminated", absent("unknown"), absent("unknown"), unused()),
        Outcome::Unresolved { cancellation, .. } => {
            ("unresolved", lost(), lost(), link(cancellation))
        }
    };
    let (started_at, ended_at, elapsed_us) = match outcome {
        Outcome::NotStarted => (unused(), unused(), unused()),
        Outcome::Unresolved { started, .. } => (seen(utc(started)), lost(), lost()),
        Outcome::Exited { started, ended, .. }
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
    json!({
        "result": seen(result),
        "exit_status": status,
        "cause": cause,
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

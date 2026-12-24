//! Records, and a second writer of the format, made from `README.md` alone.

#![allow(dead_code)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub const ID: [u8; 16] = [7; 16];
pub const OWNER: u32 = 1000;
pub const ROOT: u32 = 0;
pub const COLLECTOR: u32 = 998;
pub const HEADER: usize = 92;
pub const FIRST: &str = "segment-0000000000000001";
pub const SECOND: &str = "segment-0000000000000002";

/// A folder that is removed when this is dropped.
pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("zcage-audit-{}-{n}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Folder(path)
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Every file in a folder, with its bytes. An empty `new-file` is the next
/// segment that waits, and is left out.
pub fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let entry = |e: fs::DirEntry| {
        let name = e.file_name().into_string().unwrap();
        (name, fs::read(e.path()).unwrap())
    };
    fs::read_dir(dir)
        .unwrap()
        .map(|e| entry(e.unwrap()))
        .filter(|(name, content)| name != "new-file" || !content.is_empty())
        .collect()
}

/// The parts of a record that the store reads.
#[derive(Clone)]
pub struct R {
    pub event: u32,
    pub producer: &'static str,
    pub role: &'static str,
    pub session: u32,
    pub sequence: u64,
    pub kind: &'static str,
    pub intent: Option<u32>,
}

pub fn uuid(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

/// A launcher's record number `sequence` of `session`.
pub fn launcher(event: u32, session: u32, sequence: u64, kind: &'static str) -> R {
    R {
        event,
        producer: "launcher",
        role: "launcher",
        session,
        sequence,
        kind,
        intent: None,
    }
}

pub fn collector(event: u32, session: u32, sequence: u64, kind: &'static str) -> R {
    R {
        producer: "zcage-collector",
        role: "collector",
        ..launcher(event, session, sequence, kind)
    }
}

pub const STARTED: &str = "producer.epoch_started";
pub const CLOSED: &str = "producer.epoch_closed";
pub const DECISION: &str = "authorization.decision";
pub const INTENT: &str = "launch.intent";
pub const OUTCOME: &str = "execution.outcome";

impl R {
    pub fn at(&self, position: u64) -> Value {
        let mut record = json!({
            "schema_version": "zcage.audit/v1",
            "event_id": uuid(self.event),
            "event_type": self.kind,
            "producer": {
                "id": self.producer,
                "role": self.role,
                "epoch": uuid(self.session),
                "sequence": self.sequence,
            },
            "ingestion": {
                "collector_id": "zcage-collector",
                "ingested_at": "2026-01-01T00:00:00Z",
                "log_position": position,
            },
        });
        if let Some(intent) = self.intent {
            record["intent_event_id"] = uuid(intent).into();
        }
        record
    }
}

/// A whole session of one user: start, a decision and close.
pub fn session(event: u32, session: u32) -> Vec<(u32, R)> {
    vec![
        (OWNER, launcher(event, session, 1, STARTED)),
        (OWNER, launcher(event + 1, session, 2, DECISION)),
        (OWNER, launcher(event + 2, session, 3, CLOSED)),
    ]
}

/// Records in log order: a collector session around those `inside`.
pub fn collected(event: u32, session: u32, inside: Vec<(u32, R)>) -> Vec<(u32, R)> {
    let mut all = vec![(COLLECTOR, collector(event, session, 1, STARTED))];
    all.extend(inside);
    all.push((COLLECTOR, collector(event + 1, session, 2, CLOSED)));
    all
}

pub fn format_text() -> String {
    let id: String = ID.iter().map(|b| format!("{b:02x}")).collect();
    format!("zcage audit store 1\nrecords zcage.audit/v1\nstore {id}\n")
}

/// The header of a segment after one that ended well at `previous_end`.
pub fn header(number: u64, first: u64, previous_end: u64) -> Vec<u8> {
    header_after(number, first, previous_end, previous_end)
}

pub fn header_after(number: u64, first: u64, previous_end: u64, previous_length: u64) -> Vec<u8> {
    let mut out = b"zcageseg".to_vec();
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&ID);
    for n in [number, first, previous_end, previous_length] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    let sum = Sha256::digest(&out);
    out.extend_from_slice(&sum);
    assert_eq!(out.len(), HEADER);
    out
}

pub fn frame(sender: u32, record: &[u8]) -> Vec<u8> {
    let length = record.len() as u32;
    let mut out = length.to_be_bytes().to_vec();
    out.extend_from_slice(&(!length).to_be_bytes());
    out.extend_from_slice(&sender.to_be_bytes());
    out.extend_from_slice(record);
    let mut sum = Sha256::new();
    sum.update(&out[..4]);
    sum.update(&out[8..]);
    out.extend_from_slice(&sum.finalize());
    out
}

/// The frames of `records`, whose first log position is `from`.
pub fn frames(records: &[(u32, R)], from: u64) -> Vec<Vec<u8>> {
    let numbered = records.iter().zip(from..);
    numbered
        .map(|((sender, r), at)| frame(*sender, r.at(at).to_string().as_bytes()))
        .collect()
}

/// A store with one segment that holds `frames`.
pub fn store(frames: &[Vec<u8>]) -> Folder {
    let dir = Folder::new();
    fs::write(dir.join("format"), format_text()).unwrap();
    let mut segment = header(1, 1, 0);
    frames.iter().for_each(|f| segment.extend_from_slice(f));
    fs::write(dir.join(FIRST), segment).unwrap();
    dir
}

pub fn store_of(records: &[(u32, R)]) -> Folder {
    store(&frames(records, 1))
}

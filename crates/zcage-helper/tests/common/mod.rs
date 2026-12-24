//! A valid launch order for the tests. All of it is made up.
#![allow(dead_code)]

pub mod filter;

use std::path::PathBuf;
use zcage_protocol::message::{Command, Granted, Holder, Label, Launch, Limits, Rights};

pub const READ: Rights = Rights {
    read: true,
    write: false,
};
pub const WRITE: Rights = Rights {
    read: false,
    write: true,
};
pub const BOTH: Rights = Rights {
    read: true,
    write: true,
};

pub fn label(text: &str) -> Label {
    Label::new(text).unwrap()
}

pub fn command(arguments: &[&str]) -> Command {
    Command::new(arguments.iter().map(|a| a.to_string()).collect()).unwrap()
}

pub fn order() -> Launch {
    let holder = |n| Holder {
        subject: n,
        sandbox: n + 1,
    };
    Launch {
        request_id: 0x100,
        profile: label("explorer"),
        policy_revision: [0xa1; 32],
        granted: Granted {
            event_id: 0x101,
            input: label("source"),
            requester: holder(0x201),
            recipient: holder(0x203),
            parent: 0x301,
            grant_id: 0x302,
            resource: 0x401,
            generation: 1,
            requested: BOTH,
            requested_delegable: Rights::default(),
            held: READ,
            delegable: Rights::default(),
            decided_at_ms: 1_767_225_600_000,
            requested_expires_at_ms: 1_767_225_700_000,
            expires_at_ms: 1_767_225_660_000,
            rules: vec![label("rule-read")],
        },
        command: command(&["/probe", "read=/in", "two words", ""]),
        limits: Limits {
            cpu_thousandths: 500,
            memory_bytes: 512 << 20,
            processes: 32,
            scratch_bytes: 1 << 20,
            wall_ms: 20_000,
            input_bytes: 1 << 20,
            input_entries: 100,
        },
    }
}

/// A new empty folder for one test, below Cargo's own folder for them.
pub fn folder(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

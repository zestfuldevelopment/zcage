//! The sandbox's whole specification, built here and nowhere else (SEC-ISO-001,
//! SEC-ISO-003, SEC-RES-001). The GV numbers are the settings in
//! `docs/decisions/0001-linux-backend.md`.

use crate::calls;
use serde_json::{Value, json};
use std::path::Path;
use zcage_protocol::message::Launch;

/// Where the workload finds the copies: `/in/`, then the input's name.
pub const INPUTS: &str = "/in";
/// All that the workload finds in its environment. `runsc` would add a missing
/// `HOME` by itself (GV20).
pub const ENVIRONMENT: &[&str] = &["PATH=/", "HOME=/"];
/// The user and group that the workload sees itself as.
pub const WORKLOAD: u32 = 1000;
/// Host processes and threads of the sandbox itself. The workload's own limit is
/// inside the sandbox (GV13).
pub const HOST_TASKS: u32 = 1024;
const CPU_PERIOD_US: u32 = 100_000;

/// The host's user and group IDs for one task. No two tasks share any, and none
/// is the caller's.
#[derive(Clone, Copy, Debug)]
pub struct Ids {
    /// Makes the copies. It means nothing inside the sandbox.
    pub writer: u32,
    /// Opens the copies for the sandbox.
    pub files: u32,
    /// Stands for the workload on the host.
    pub workload: u32,
}

/// What the helper made for this task.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    /// The root image, already checked.
    pub image: &'a Path,
    /// The read-only copies.
    pub copies: &'a Path,
    /// A control group that does not exist yet (GV5).
    pub cgroup: &'a str,
    pub ids: Ids,
}

/// The CPU quota that `limits` stands for, per [`CPU_PERIOD_US`].
fn cpu_quota_us(thousandths: u32) -> u64 {
    u64::from(thousandths) * u64::from(CPU_PERIOD_US) / 1000
}

/// What `cpu.max`, `memory.max`, `memory.swap.max` and `pids.max` must say once
/// the sandbox exists and before it starts.
pub fn expected_limits(order: &Launch) -> [(&'static str, String); 4] {
    let l = &order.limits;
    [
        (
            "cpu.max",
            format!("{} {CPU_PERIOD_US}", cpu_quota_us(l.cpu_thousandths)),
        ),
        ("memory.max", l.memory_bytes.to_string()),
        ("memory.swap.max", "0".to_owned()),
        ("pids.max", HOST_TASKS.to_string()),
    ]
}

/// The bundle's `config.json`. It carries no annotation (GV7) and no hook.
pub fn config(order: &Launch, place: Place) -> Value {
    with_filter(order, place, calls::filter(order.profile.as_str()))
}

/// What a program says and holds if it was built with [`config_with`].
#[cfg(feature = "other-calls")]
pub const OTHER_CALLS: &str = "zcage-tests-only-another-call-filter";

/// The same with another filter of system calls, for the tests only.
#[cfg(feature = "other-calls")]
pub fn config_with(order: &Launch, place: Place, filter: Value) -> Value {
    with_filter(order, place, filter)
}

fn with_filter(order: &Launch, place: Place, filter: Value) -> Value {
    let l = &order.limits;
    let ids = json!([
        { "containerID": 0, "hostID": place.ids.files, "size": 1 },
        { "containerID": WORKLOAD, "hostID": place.ids.workload, "size": 1 },
    ]);
    json!({
        "ociVersion": "1.1.0",
        "hostname": "zcage",
        "root": { "path": place.image, "readonly": true },
        "process": {
            "terminal": false,
            "user": { "uid": WORKLOAD, "gid": WORKLOAD },
            "cwd": "/",
            "env": ENVIRONMENT,
            "args": order.command.arguments(),
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": [], "effective": [], "permitted": [], "inheritable": [], "ambient": [],
            },
            "rlimits": [
                { "type": "RLIMIT_NPROC", "soft": l.processes, "hard": l.processes },
                { "type": "RLIMIT_NOFILE", "soft": 256, "hard": 256 },
            ],
        },
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc" },
            {
                "destination": "/tmp", "type": "tmpfs", "source": "tmpfs",
                "options": ["nosuid", "nodev", "noexec", format!("size={}", l.scratch_bytes)],
            },
            {
                "destination": INPUTS, "type": "bind", "source": place.copies,
                "options": ["bind", "ro", "nosuid", "nodev"],
            },
        ],
        "linux": {
            "cgroupsPath": place.cgroup,
            "namespaces": [
                { "type": "pid" }, { "type": "ipc" }, { "type": "uts" },
                { "type": "mount" }, { "type": "network" }, { "type": "user" },
            ],
            "uidMappings": ids,
            "gidMappings": ids,
            "resources": {
                "devices": [{ "allow": false, "access": "rwm" }],
                "cpu": { "quota": cpu_quota_us(l.cpu_thousandths), "period": CPU_PERIOD_US },
                // `swap` counts memory too, so the same number allows none (GV16).
                "memory": { "limit": l.memory_bytes, "swap": l.memory_bytes },
                "pids": { "limit": HOST_TASKS },
            },
            "seccomp": filter,
        },
    })
}

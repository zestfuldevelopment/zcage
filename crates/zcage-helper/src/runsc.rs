//! How `runsc` is called. No other code names a flag of it (SEC-ISO-005).

use std::io::{PipeReader, PipeWriter};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// All flags that do not depend on the task. Some repeat a default, so that a
/// later release cannot change it unseen. Never here: `--rootless`,
/// `--ignore-cgroups` or anything that debugs, traces or profiles (GV2, GV3,
/// GV14).
const FLAGS: &[&str] = &[
    "--platform=systrap",      // GV15
    "--network=none",          // GV1
    "--overlay2=none",         // GV8
    "--directfs=false",        // GV11
    "--device-cgroup=enforce", // GV4
    "--oci-seccomp=true",      // GV10
    "--host-uds=none",         // GV15
    "--host-fifo=none",        // GV15
    "--character-device-policy=emulated-only",
    "--sandbox-creation-cpu-policy=1x",  // GV6
    "--sandbox-lifecycle-cpu-policy=1x", // GV6
    "--control-rpc-stop-timeout=15s",    // GV12
    "--host-settings=check",             // GV23
    "--sidecar-release-enforcement-policy=ALWAYS",
];

/// The three streams of the workload. `runsc` changes their owner and hands them
/// over, so they are pipes that the helper made, by type (GV17).
pub struct Streams {
    pub stdin: PipeReader,
    pub stdout: PipeWriter,
    pub stderr: PipeWriter,
}

/// One checked `runsc`.
#[derive(Clone, Debug)]
pub struct Runsc {
    pub program: PathBuf,
    /// Holds one folder for each task, which is all that a command is told about.
    pub states: PathBuf,
}

impl Runsc {
    /// `runsc`'s notes on the task `id` alone. `runsc` also mounts an empty network
    /// namespace in there, for its file server, and leaves it to its caller. Tasks
    /// with one folder would share it (GV21).
    pub fn state(&self, id: &str) -> PathBuf {
        self.states.join(id)
    }

    /// What `create` writes into [`state`](Runsc::state) before it has saved the task
    /// there, apart from the namespace that it mounts: its lock, the file that it saves
    /// into before that gets its name, and the Sentry's socket
    /// (`runsc/container/state_file.go`). `delete` knows of no task until it is saved.
    pub fn unsaved(&self, id: &str) -> [PathBuf; 3] {
        let note = |end| self.state(id).join(format!("{id}_sandbox:{id}.{end}"));
        [note("lock"), note("state.tmp"), self.control_socket(id)]
    }

    /// Where the Sentry of the task `id` takes questions (`createControlSocket` in
    /// `runsc/sandbox/sandbox.go`).
    pub fn control_socket(&self, id: &str) -> PathBuf {
        self.state(id).join(format!("runsc-{id}.sock"))
    }

    /// Makes the sandbox and starts nothing in it.
    pub fn create(&self, id: &str, bundle: &Path, streams: Streams) -> Command {
        let mut command = self.command("create", id);
        command.arg("--bundle").arg(bundle).arg(id);
        command
            .stdin(streams.stdin)
            .stdout(streams.stdout)
            .stderr(streams.stderr);
        command
    }

    pub fn start(&self, id: &str) -> Command {
        self.short("start", id, &[id])
    }

    /// Prints the exit status that the sandbox reports. A separate command,
    /// because `runsc run` can report another one as the workload's (GV12).
    pub fn wait(&self, id: &str) -> Command {
        self.short("wait", id, &[id])
    }

    pub fn delete(&self, id: &str) -> Command {
        self.short("delete", id, &["--force", id])
    }

    fn short(&self, verb: &str, id: &str, arguments: &[&str]) -> Command {
        let mut command = self.command(verb, id);
        command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// The helper's own environment never reaches `runsc`: a variable in it could
    /// choose the programs that `runsc` runs (GV18).
    fn command(&self, verb: &str, id: &str) -> Command {
        let mut command = Command::new(&self.program);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .arg("--root")
            .arg(self.state(id))
            .args(FLAGS)
            .arg(verb);
        command
    }
}

//! How long each part of a launch may take, for the launcher and the helper
//! (SEC-RES-002, SEC-ISO-005).
//!
//! **All limits are here,** so that nobody waits for ever, and nobody gives up on
//! a program that is still within its own limits. `tests/time.rs` adds them up:
//! each outer one has to be longer than everything that can happen inside it.

use std::time::{Duration, Instant};

/// The whole first word and version, from either side.
pub const GREETING: Duration = Duration::from_secs(5);
/// The whole of the launcher's next message, and room for a reply to it.
pub const MESSAGE: Duration = Duration::from_secs(10);
/// The copies, from the helper's request for the input to the writer's end.
pub const COPY: Duration = Duration::from_secs(60);
/// `runsc create`.
pub const CREATE: Duration = Duration::from_secs(60);
/// Until the sandbox's processes have given up what they start with (GV22).
pub const READY: Duration = Duration::from_secs(20);
/// Until the Sentry has answered on the connection that is kept (GV12).
pub const QUESTION: Duration = Duration::from_secs(20);
/// Until the sandbox has ended by itself after its task. Less than the 15 seconds
/// that the Sentry waits for an open connection.
pub const GONE: Duration = Duration::from_secs(5);
/// Until a control group is empty after everything in it was ended.
pub const EMPTY: Duration = Duration::from_secs(10);
/// Until a mount is free to be removed after its last process has ended.
pub const UNMOUNT: Duration = Duration::from_secs(1);
/// `runsc delete`.
pub const DELETE: Duration = Duration::from_secs(30);
/// For what has no limit of its own on a busy machine: reading digests, writing
/// records to disk, mounts and folders.
pub const OTHER: Duration = Duration::from_secs(30);
/// From connecting to the audit collector to its answer, for all that one record
/// of the helper's waits for. `settle` has it once for all that waits.
pub const RECORD: Duration = Duration::from_secs(10);
/// The longest that the word of a workload's start holds up the question for its
/// end. Far less than the 15 seconds that the Sentry waits for it (GV12).
pub const NOTE: Duration = Duration::from_secs(1);
/// The same for the helper's last words once the launcher is gone. Nobody waits for them,
/// and what doesn't arrive waits in the launch's file.
pub const RECORD_UNHEARD: Duration = Duration::from_secs(3);
/// The same for a unit's stop command once nothing of the launch is left.
pub const RECORD_SETTLED: Duration = Duration::from_secs(2);
/// The end of a launch: its sandbox and its writer are ended, the sandbox is
/// deleted and everything else is removed.
pub const CLEAN: Duration = Duration::from_secs(60);

/// The longest that a task may run.
pub const TASK: Duration = Duration::from_secs(600);
/// How often the helper tells systemd that its main loop goes on, while it waits.
pub const REPORT: Duration = Duration::from_secs(5);
/// How long systemd lets the helper live without such a report.
pub const WATCHDOG: Duration = Duration::from_secs(30);
/// How long systemd lets the stop command settle a launch.
pub const STOP: Duration = Duration::from_secs(60);
/// The longest that a stop of the unit can take. systemd waits as long as for the stop
/// command in each of five stages: after two signals, for the command, and after two
/// more. Each of the four signals is SIGKILL here, so only a process that the kernel
/// can't end lets those waits run out.
pub const STOPPED: Duration = Duration::from_secs(5 * STOP.as_secs());
/// How long a `recover` at the start of the machine goes on to the next launch.
pub const RECOVER: Duration = Duration::from_secs(120);
/// How long systemd lets it run. It can have begun one more right before its time.
pub const RECOVERED: Duration = Duration::from_secs(200);
/// How long systemd lets the sockets of all members be made, or follow the group.
pub const SOCKETS: Duration = Duration::from_secs(60);
/// How long a helper goes on to the next launch of others before its own. It settles the
/// one that it has begun, so all of them together have this time, [`EMPTY`] and [`RECORD`].
pub const OTHERS: Duration = Duration::from_secs(10);
/// How long one helper may live at all. This stands behind the watchdog.
pub const RUN: Duration = Duration::from_secs(1200);

/// How long the helper looks for the answer to a question about launches.
pub const ANSWER: Duration = Duration::from_secs(5);
/// How often the helper of a running launch looks whether it was stopped.
pub const STOP_LOOK: Duration = Duration::from_secs(1);
/// How long a caller waits for the answer to such a question.
pub const TO_ANSWER: Duration = Duration::from_secs(20);

// The launcher's limits for a helper that has a launch. The connection ends only when
// systemd has ended the unit. So a helper that hangs at its last moment is still within
// them, with its watchdog and its stop command.

/// How long the launcher waits for the helper's greeting.
pub const TO_GREETING: Duration = Duration::from_secs(15);
/// From the order to the request for the input, or to a refusal. Launches of
/// others are settled in it, the room for this one is asked for and its
/// session's start recorded.
pub const TO_INPUT: Duration = Duration::from_secs(270);
/// From there until everything is ready, or to a refusal. The input is sent in it.
pub const TO_READY: Duration = Duration::from_secs(420);
/// From the end of the task's own time to the answer.
pub const AFTER_TASK: Duration = Duration::from_secs(240);
/// How much longer the launcher waits for the end of the task's output once the
/// helper has answered or is gone.
pub const OUTPUT: Duration = Duration::from_secs(5);

/// The time until `deadline`, or `None` after it. To a socket, a time-out of zero
/// would mean none at all.
pub fn left(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    (!left.is_zero()).then_some(left)
}

/// A socket that nobody waits on after a deadline, however slowly the other side
/// sends or takes. A time-out of the socket alone counts for one read only.
#[cfg(unix)]
pub struct Until<'a> {
    stream: &'a std::os::unix::net::UnixStream,
    deadline: Instant,
}

#[cfg(unix)]
mod until {
    use super::{Until, left};
    use std::io::{self, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    impl<'a> Until<'a> {
        pub fn new(stream: &'a UnixStream, deadline: Instant) -> Self {
            Until { stream, deadline }
        }

        fn left(&self) -> io::Result<Option<Duration>> {
            left(self.deadline)
                .map(Some)
                .ok_or_else(|| io::ErrorKind::TimedOut.into())
        }
    }

    impl Read for Until<'_> {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            self.stream.set_read_timeout(self.left()?)?;
            let mut stream = self.stream;
            stream.read(into)
        }
    }

    impl Write for Until<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.stream.set_write_timeout(self.left()?)?;
            let mut stream = self.stream;
            stream.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

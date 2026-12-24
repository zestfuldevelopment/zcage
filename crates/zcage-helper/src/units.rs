//! The helper's unit files (SEC-ISO-005, SEC-AUTH-002, SEC-RES-002).
//!
//! **They are made only here,** from the same numbers and paths that the programs use.
//! `packaging/units` holds the result, and a test compares the two. To write it again:
//! `cargo run -p zcage-helper --example units -- packaging/units`.
//!
//! systemd passes over a setting that it does not know in that section, and only its
//! log says so. So the tests compare sections as well.

use crate::caller::GROUP;
use crate::connection::SOCKET;
use zcage_protocol::time::{RUN, STOP, WATCHDOG};

/// The installed helper.
pub const PROGRAM: &str = "/opt/zcage/zcage-helper";
/// How many launches there can be at once.
const CONNECTIONS: u32 = 64;

/// The name and the text of each file.
pub fn all() -> [(&'static str, String); 3] {
    [
        ("zcage.slice", slice()),
        ("zcage-helper.socket", socket()),
        ("zcage-helper@.service", service()),
    ]
}

fn slice() -> String {
    "\
[Unit]
Description=Everything of zcage
"
    .to_owned()
}

fn socket() -> String {
    format!(
        "\
[Unit]
Description=Where zcage asks for a sandbox
# By default, a socket comes before `sockets.target` and each service after it. This one
# comes after a service, so at boot each would wait for the other.
DefaultDependencies=no
# What a restart interrupted is settled first.
Requires=zcage-recover.service sysinit.target
After=zcage-recover.service sysinit.target
Conflicts=shutdown.target
Before=shutdown.target

[Socket]
ListenStream={SOCKET}
SocketUser=root
SocketGroup={GROUP}
SocketMode=0660
# Each member by name, so that nobody has to log in again.
ExecStartPost={PROGRAM} members
Accept=yes
# Otherwise the file stays behind.
RemoveOnStop=yes
MaxConnections={CONNECTIONS}
# Otherwise one member could make the socket fail for everybody.
TriggerLimitIntervalSec=0

[Install]
WantedBy=multi-user.target
"
    )
}

fn service() -> String {
    let [watchdog, run, stop] = [WATCHDOG, RUN, STOP].map(|limit| limit.as_secs());
    format!(
        "\
[Unit]
Description=One launch of zcage
CollectMode=inactive-or-failed

[Service]
Type=notify
# No program that the helper starts can report for it.
NotifyAccess=main
ExecStart={PROGRAM}
ExecStopPost={PROGRAM} settle
Slice=zcage.slice

# What it mounts is gone with its last process, and nobody else sees it.
PrivateMounts=yes
# The connection is the only handle that comes from outside.
StandardInput=socket
StandardOutput=journal
StandardError=journal

WatchdogSec={watchdog}
WatchdogSignal=SIGKILL
RuntimeMaxSec={run}
TimeoutStopSec={stop}
KillSignal=SIGKILL
KillMode=control-group

Delegate=cpu memory pids io
# A task at its memory limit must not end its helper.
OOMPolicy=continue
"
    )
}

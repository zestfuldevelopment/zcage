//! The helper's unit files (SEC-ISO-005, SEC-AUTH-002, SEC-RES-002).
//!
//! **They are made only here,** from the same numbers and paths that the programs use.
//! `packaging/units` holds the result, and a test compares the two. To write it again:
//! `cargo run -p zcage-helper --example units -- packaging/units`.
//!
//! systemd passes over a setting that it does not know in that section, and only its
//! log says so. So the tests compare sections as well.

use crate::group::CONTROLLERS;
use crate::sockets::FOLDER;
use zcage_protocol::time::{RECOVERED, RUN, SOCKETS, STOP, WATCHDOG};

/// The installed helper.
pub const PROGRAM: &str = "/opt/zcage/zcage-helper";
/// How many connections one member can have at once: 16 for launches, and 8 that only
/// questions are to use.
const CONNECTIONS: u32 = 24;
/// How many starts one member can cause in [`STARTS_IN`] seconds. More of them wait.
const STARTS: u32 = 20;
const STARTS_IN: u32 = 2;

/// The name and the text of each file.
pub fn all() -> [(&'static str, String); 5] {
    [
        ("zcage.slice", slice()),
        ("zcage-recover.service", recover()),
        ("zcage-sockets.service", sockets()),
        ("zcage-helper@.socket", socket()),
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

/// It stays "not running" after its end, so that each start of the collector runs it again.
fn recover() -> String {
    let limit = RECOVERED.as_secs();
    format!(
        "\
[Unit]
Description=Settles the launches of zcage that were interrupted
# Only an order. Asking for the collector would start one that an administrator stopped.
After=zcage-audit.service

[Service]
Type=oneshot
ExecStart={PROGRAM} recover
Slice=zcage.slice
TimeoutStartSec={limit}
"
    )
}

fn sockets() -> String {
    let limit = SOCKETS.as_secs();
    format!(
        "\
[Unit]
Description=A socket for each member of zcage
# What a restart interrupted is settled before anybody can connect.
Requires=zcage-recover.service
After=zcage-recover.service

[Service]
Type=oneshot
# It counts as running, so that a stop of it stops every socket.
RemainAfterExit=yes
ExecStart={PROGRAM} sockets
# After a change of the group.
ExecReload={PROGRAM} sockets
Slice=zcage.slice
TimeoutStartSec={limit}

[Install]
WantedBy=multi-user.target
"
    )
}

/// The instance is the member's number.
fn socket() -> String {
    format!(
        "\
[Unit]
Description=Where member %i asks zcage for a sandbox
PartOf=zcage-sockets.service
# By default, a socket comes before `sockets.target` and each service after it. This one
# comes after a service, so at boot each would wait for the other.
DefaultDependencies=no
Requires=sysinit.target
After=zcage-recover.service sysinit.target
Conflicts=shutdown.target
Before=shutdown.target

[Socket]
ListenStream={FOLDER}/%i.sock
# Otherwise systemd makes a slice for this template, which is on no list of ours.
Slice=zcage.slice
SocketUser=%i
SocketGroup=root
SocketMode=0600
Accept=yes
# Otherwise the file stays behind.
RemoveOnStop=yes
MaxConnections={CONNECTIONS}
# Otherwise a member could make their socket fail for good.
TriggerLimitIntervalSec=0
# Otherwise a member could keep systemd busy with starts.
PollLimitIntervalSec={STARTS_IN}
PollLimitBurst={STARTS}
"
    )
}

fn service() -> String {
    let [watchdog, run, stop] = [WATCHDOG, RUN, STOP].map(|limit| limit.as_secs());
    let controllers = CONTROLLERS.join(" ");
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

Delegate={controllers}
# A task at its memory limit must not end its helper.
OOMPolicy=continue
"
    )
}

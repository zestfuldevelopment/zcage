# The installed helper

Design for part P5 of the [ZB-M1 plan](zb-m1-plan.md): the helper as a system service, its cleanup, its installer and its threats (SEC-ISO-005, SEC-FS-002, SEC-AUTH-002, SEC-AUD-005, SEC-PLAT-007).

**P5-1 is built and in use. The [table of parts](#order-of-work) says which others are built, and nothing uses those yet.** Everything else here is a plan. These words say how far each fact is known:

- **Seen:** tried with harmless user units on systemd 255.4, without root. Not tried with the real helper, with gVisor or as a system unit.
- **Read:** found in the source of systemd v255, gVisor `release-20261222.0` or Linux 6.8.
- Anything without such a word is what we intend to build. [What has not been tried](#what-has-not-been-tried) lists the largest gaps.

## Summary

1. One systemd unit for each launch. Everything of a launch runs in that unit's control group, not next to it as today.
2. All files of a launch are in one memory filesystem inside the unit's own mount namespace. When its last process is gone, the kernel removes the mounts. So the cleanup after a crash never unmounts anything and never kills by process number.
3. The helper writes each step to one file for each launch, which only root can open, and syncs it before it acts. Whoever cleans up reads only that file.
4. One piece of code, `settle`, ends an interrupted launch. The unit's stop command, the next launch and the boot unit all use it.
5. The connection to the launcher closes only after the cleanup, because systemd holds it too.

## Units

The installer starts these in this order, and later the boot does. A connection starts an instance. No other unit starts the collector.

| Unit | What it is |
| --- | --- |
| `zcage.slice` | Everything of zcage. It stays active after the last launch (seen) |
| `zcage-audit.service` | The collector. `Restart=no`, and `Sockets=` with both of its sockets |
| Two socket units of the collector, one for the helper and one for the launcher | Each has `BindsTo=zcage-audit.service`, so it ends whenever the collector does |
| `zcage-recover.service` | Runs after the collector and before the helper's sockets. It settles what a restart interrupted and delivers records that were not acknowledged |
| `zcage-sockets.service` | Makes a socket for each member: the helper with the one word `sockets`. `oneshot` with `RemainAfterExit=yes`, 60 seconds at most, wanted by `multi-user.target`. A reload follows the group, and a stop stops every socket |
| `zcage-helper@<number>.socket` | `/run/zcage/helper/<number>.sock` with the member's user number. It is theirs, mode 0600. `Accept=yes`, `RemoveOnStop=yes`, `PartOf=zcage-sockets.service`, `DefaultDependencies=no`, and the limits below |
| `zcage-helper@.service` | One for each connection |

**No launch starts the collector.** A helper that cannot reach it refuses. A collector that has stopped for good, for example after a failed sync, must not come back because somebody connects.

- With `BindsTo=`, the collector's sockets end together with it, also while a connection is waiting. With a client that connected all the time, there was one start in each of 72 runs that ended in three ways, and five starts without the setting (seen).
- The service has to name both sockets in `Sockets=`. Otherwise it started with only one of them (seen).
- **Starting one of these sockets starts the collector** (seen). So no other unit may want or require them or the collector: not the helper's sockets, not `zcage-recover.service` and no launch. These have only an order, `After=`. Only the installer and the boot start the collector, or an administrator.

**`zcage-recover.service` runs at every start of the collector.** The collector's unit wants it, and it is a `oneshot` without `RemainAfterExit=yes`. With that setting it would count as running, and a second start would do nothing. Seen: it ran again when the collector was started again. `zcage-sockets.service` requires it, so it also runs at each start of that unit, and the unit does not start after it has failed (seen with the one socket that there was before). Running it twice changes nothing. One socket alone only has an order after it. So an administrator who starts one by hand after a failed recovery passes it over.

**It does not run again at each launch.** An instance has only an order after its socket and pulls nothing in, and a reload for a changed group doesn't either. Seen: 12 launches, one run. [`tests/user_units.rs`](../../crates/zcage-helper/tests/user_units.rs) counts it, so that a changed setting is noticed.

**The sockets have no default dependencies.** By default a socket comes before `sockets.target`, and a service after it. Ours come after a service, so each would wait for the other, and systemd would leave something out at boot, perhaps every socket of the computer. `systemd-analyze verify` found this cycle, and finds none in the units as they are now. A test asks it both. So each socket names what it still needs itself: `sysinit.target` before it, and its end at a shutdown.

**Limits of each socket.** With `TriggerLimitIntervalSec=0` it never fails for good. By default, 200 starts in 2 seconds do that (read). `MaxConnections=24` leaves room for 16 launches and 8 questions. `PollLimitBurst=20` in 2 seconds lets one member cause 10 starts a second, and more wait.

### Settings of an instance

**Built without root in P5-2a, and not installed anywhere:** [`units.rs`](../../crates/zcage-helper/src/units.rs) makes the unit files of the slice, the sockets and the instance, and [`packaging/units`](../../packaging/units) holds them. A test compares each setting with a second list. systemd only logs a setting that is in the wrong section and passes over it (seen with `CollectMode=`, which belongs to `[Unit]`), so the test compares sections too.

| Setting | Why |
| --- | --- |
| `Type=notify`, `WatchdogSec=30`, `WatchdogSignal=SIGKILL` | A helper that hangs no longer holds up the task's time limit. A stopped program was ended after the watchdog's time (seen) |
| `RuntimeMaxSec=20min` | Stands behind the watchdog. See [time limits](#time-limits) |
| `KillSignal=SIGKILL`, `KillMode=control-group` | One road for every end that is not clean: kill, then settle. With SIGTERM, a process that ignores it held everything up for the full time-out (seen) |
| `ExecStopPost=` the helper with the one word `settle` | Runs after a kill of the helper, a time-out, a missed watchdog and a stop of the unit or the slice (seen for each) |
| `Delegate=cpu cpuset io memory pids`, `OOMPolicy=continue`, `Slice=zcage.slice` | Own groups below the unit, with only the controllers that we use or that `runsc` insists on. We set no value for `cpuset` and `io`: `runsc` doesn't start without them (the second real run ended there). While a launch runs, systemd turns these five on for the whole machine too, if they weren't. `Delegate=yes` would turn on all that systemd supports. A task that reaches its memory limit must not end its helper |
| `CollectMode=inactive-or-failed` | No failed units pile up |
| `NotifyAccess=main` | No program that the helper starts can report in its place |
| `StandardInput=socket`, output to the journal | The connection is the only handle that comes from outside. systemd gives it no name this way (seen). So the helper checks the address of the socket that it came in on. The folder and the form of the name are fixed in the program, and only a test build can name another. It refuses if anything else than the standard three handles is open. **Then it puts `/dev/null` in the place of its standard input,** so no program that it starts can hold the connection open or read from it |

The groups are `<unit>/helper`, `setup`, `writer` and `sandbox`. The helper moves itself to `helper/` first, because a group that holds processes cannot hand out limits. [`unit_group.rs`](../../crates/zcage-helper/src/unit_group.rs) makes these paths. It refuses if the helper is not directly in an instance of its own unit in `zcage.slice`, or if systemd made that instance for another user than the one who connected. systemd writes the user at the end of the instance's name. The rest of the name is longer from v258 on (read in v252 and v255 to v263). The helper takes exactly these forms, so a systemd that names them in another way starts nothing.

**What systemd does at a stop** (read and seen). It sends SIGKILL to the main process and then to each process of the group and of the groups below. It looks again until it finds no new process, and it never sends it twice to one that survives. So `settle` has to repeat it. The group was empty when the stop command began, but with a harmless process and not with gVisor under load. The stop command runs in `<unit>/.control`, so `settle` ends the four named groups and never the whole unit, or it would end itself. If the stop command is killed too, systemd still ended the rest and removed the groups. Stopping a socket does not stop running launches (seen again with a member's own). Stopping the slice does.

**A stop takes 300 seconds at most** (read). systemd goes through five stages and gives each the 60 seconds of `TimeoutStopSec=`: two signals, the stop command and two more signals. Each signal is SIGKILL here, so an ordinary stop takes as long as `settle` does, which is 60 seconds at most. Only a process that the kernel can't end makes it longer. A test compares this number with the unit.

**What the helper sees of the machine.** `PrivateMounts=yes` gives the unit mounts of its own. In them the helper mounts its own control group in the place of all of them, and an empty filesystem in memory at `/run/zcage/work` for the files of this launch. It unmounts both before it answers. After a crash they are gone with the last process. It refuses if its mounts are those of the first process, or if it cannot tell, because these mounts would then change the whole machine.

**The helper and `runsc`.** The helper stays in `<unit>/helper`. A new process is where its parent is, so the helper goes to `setup` for as long as it takes to start a `runsc`, and back.

**Controllers above our group.** `runsc` turns on every controller of the machine in each group from the root down to its own (read, `createCgroupPaths`). That changes a file of the machine that is not ours. The answer is a control group namespace whose root is the unit's own group, so that `runsc` sees nothing above it. [`own_view.rs`](../../crates/zcage-helper/src/own_view.rs) makes it. The kernel has one filesystem for all control groups, also in such a namespace, and refuses to mount one at a place where it already is (`do_add_mount`, read at Linux 7.0; the first real run was refused there). So the helper mounts it in its own folder and moves it to `/sys/fs/cgroup`. At the end it takes it away and looks whether the machine's own is there again. `runsc` makes its group in this namespace. **Seen** in the sandbox tests on both CPUs: every task ran in it, the machine's own mounts stayed as they were, and no controller stayed on that was off before. All five were on already on GitHub's machines, so a machine that has one off is not tested.

**A possible later step:** the helper makes the group `sandbox` and sets its limits before `runsc` starts, so they hold before any process is there, and `cpuset` isn't needed. From its source, `runsc` accepts a group that exists and sets only its swap limit; it has to be tried that every limit then still holds, and that the group is removed at the end.

## Who may ask

| Caller | Gets |
| --- | --- |
| Not a member of `zcage` | The kernel refuses the connection. No code of ours runs |
| A member, at another member's socket | The kernel refuses the connection |
| A member, at their own | The kernel gives the user ID, and the socket's name counts for nothing. If the two differ, the helper refuses. The helper also looks for the user in the group as it is now, so somebody who was removed is refused, although their old session still has the group |
| Root | Refused, because zcage would read task files with root's rights |
| `zcage-audit`, `zcage-tasks` and every ID of [their ranges](#user-ids) | Refused by number, whatever the group says |
| The workload | Has no path to the socket, no network and no host sockets |

**Built:** [`members.rs`](../../crates/zcage-protocol/src/members.rs) decides this for the helper and for the collector, from `/etc/passwd`, `/etc/group`, `/etc/subuid` and `/etc/subgid` ([which of their files count](#user-ids)). Only the group's own list of members counts, and not that somebody has it as their first group. A number with no name or with two is refused, and so is everybody if the group is missing or there twice. **Published limit:** a user that only a company directory knows is refused as unknown.

**A user can put bytes that are no text into these lists and into the table of mounts:** into their own line of `/etc/passwd`, and into the path of a mount of their own. [`text.rs`](../../crates/zcage-protocol/src/text.rs) replaces them, so they cost only the line that they are in, and no line is left out. A name with such a byte is nobody's. Of a mount, only its place is compared.

**One socket for each member.** With one for all, a member who connects all the time held up everybody. Tried with systemd 255 without root: during such a flood, an answer on the same socket took 8 to 12 seconds, and then systemd closed it without a word. On a second socket it took 6 to 33 ms. systemd can count the users of a local socket itself only since version 256.

- **It is theirs, so nobody has to log in again** after they were added to the group. Root can connect too, and the helper refuses.
- [`sockets.rs`](../../crates/zcage-helper/src/sockets.rs) starts the units of all members and stops those of everybody else. It calls `/usr/bin/systemctl` with fixed words and numbers, and with an empty environment. A socket that fails is named in the log and keeps nobody else out.
- **After a change of the group, an administrator runs `systemctl reload zcage-sockets.service`.** Until then a new member has no socket. A removed one still has theirs, and the helper closes each new connection without a word, because it reads the group each time. A reload while `zcage-recover.service` runs waits for it and can run out of its own 60 seconds. It then says that it failed, and nobody new gets in at the collector until the next reload.
- Launches that run go on, and so do the sockets of the others (seen without root).

**The collector's socket is still one for all,** `root:zcage` with mode 0660. The collector takes the connections itself and refuses at once. A session gets its groups at login, so a user who was just added could not connect yet. A POSIX access list on it names each member, and the kernel checks that at each connection, also for old sessions.

- **It names only members who have a socket at the helper,** and others have no rights. So nobody gets further at the collector than at the helper, except that a stop of `zcage-sockets.service` leaves the list as it was, and the collector then checks each member itself. A member who cannot be resolved is left out and named in the unit's log, and the others get in.
- The list disappears whenever the socket is made again (seen). So the collector's unit sets it at each start: `ExecStartPost=`, the helper with the one word `members`. At boot the collector comes first and nobody has a socket yet, so the list is empty until `zcage-sockets.service` has made them. **`members` starts no unit,** because the helper's sockets wait for the collector.
- Before anything else, a change takes everybody off the list. Somebody who left is not on it whatever fails afterwards.
- It uses the system call and not the `setfacl` program, which may not be installed. [`access.rs`](../../crates/zcage-helper/src/access.rs) sets it and reads it back. The mode that is shown stays 0660 (seen).
- An old session of a removed member still has the group, so the kernel lets it in here. The collector closes it without a word or a record. A connection that is open already goes on until it ends.
- If the collector cannot read the two files, it refuses every launcher and says so in its log. If the helper's program is broken, the collector's socket doesn't start either. Nothing could start or be settled then anyway.

**Not tried yet,** because it needs other users: a member without a new login gets in at both, and nobody else does.

**Limits for connections.** The greeting has 5 seconds, so idle connections do not fill the 24 places of a member for long. After those, systemd closes a connection without a word (seen), and the launcher says that no helper answered. The unit's name contains the user ID, so counting needs no other state. **There is no limit for all members together yet.** Until P10 sets one, each member can start 24 launches.

## Messages

**Built in P5-1.** Before any message, each side sends a fixed word and the version of the messages, the launcher first. A side that reads another version reads nothing more. The launcher reports `version_unknown`, and the helper tells its own version and closes. Any change to a message is a new version.

**Built in P5-1.** The helper's last answer says what its cleanup left: nothing, or processes, control groups, mounts, files, user IDs, and records that were not kept. If the helper said nothing, the launcher says that this is not known, and never that nothing is left.

**Built in P5-5a, and answered by the helper since P5-5b:** the questions `list`, `stop <ID>` and `ended <ID>`, in [`own.rs`](../../crates/zcage-protocol/src/message/own.rs). They come in place of a launch, as the first message after the greeting. An ID is all that they can hold: no path, no name and no user. With them the messages have version 2. `check` comes with P6.

## Time limits

**Rule: no wait is without a limit, all limits are in one table in the code, and a test shows that each outer one is larger than the sum of what can happen inside it.** The table is [`time.rs`](../../crates/zcage-protocol/src/time.rs) and the test is [`tests/time.rs`](../../crates/zcage-protocol/tests/time.rs). Later parts add theirs to both.

| Built in P5-1 | Seconds | Inside it |
| --- | --- | --- |
| Launcher: the helper's greeting | 15 | The greeting (5) |
| Launcher: from the order to the request for the input | 270 | Message 10, settling launches of others 30 (10 to begin with one, 10 to end it, 10 for the collector), the lock of the slots 10, the room 10, the start of the session 20, small steps 30, cleanup 60, a helper that hangs 90 |
| Launcher: until everything is ready | 420 | Copies 60, end of the writer 10, `create` 60, giving up rights 20, first answer of the Sentry 20, small steps 30, two records at 10 each, cleanup 60, a helper that hangs 90 |
| Launcher: after the task's own time | 240 | The word of the start 1, end of the sandbox 5, or ending it 10, small steps 30, the last records 10 (3 if the launcher is gone), cleanup 60, a helper that hangs 90 |
| Launcher: rest of the output after the answer or a loss | 5 | Nothing |
| Cleanup | 60 | Ending the sandbox 10, `delete` 30, ending the writer 10, two unmounts of 1 |

**A helper that hangs** (since P5-2b) is within the launcher's limits: 30 seconds until systemd kills it, and 60 for the stop command. systemd holds the connection until then. So the launcher hears that the helper is lost and doesn't give up first. The limits also have room for the records that P5-4 delivers in between, up to three before the task and one after it, with 10 seconds each.

Reading digests, writing records to disk and making folders have no limit of their own. The 30 seconds for them are an estimate, not a limit that anything enforces. The watchdog will enforce one. The launcher keeps its limits in every case, and what it says after one is that the result is unknown.

**No wait for a disk holds a task past its time limit** (ZCAG-96, SEC-AUTH-004). Before `runsc start`, the helper starts [a second thread](zb-m1-users.md#a-task-ends-at-its-time-limit-on-any-disk) that ends the sandbox at the deadline, at [a stop](#stop-running) and when the launcher is gone, and does nothing else. The deadline is on `CLOCK_BOOTTIME`, which counts the computer's sleep. Tests without root use a slow disk. On GitHub's machines the sandbox case `fail.time-limit-slow-record` tests it, with only the helper's own write held up.

**Published limits:**

- A helper that never gets back from its disk is ended by the watchdog. `settle` then says `unknown`, and no record says that it was the time limit.
- The second thread depends on the helper's memory staying there. The helper locks what it has mapped when the thread starts. No test shows this on a disk that really hangs.
- The timer does not wake a computer. After a sleep, the task runs until the thread gets the processor.
- If the second thread cannot end the sandbox, the first one tries when it gets to it. Behind both are the watchdog, `ExecStopPost` and `RuntimeMaxSec`.

**The launcher's rules.** It never turns a lost connection, a missing answer or nonsense into an exit status. It says whether all of the output was read and taken. A program that takes the output slowly still gets all that the launcher has read, so it can hold the launcher up. A folder on a filesystem that does not answer can too. Both belong to the caller.

**Planned with the units.** These are in the table and its test since P5-2a.

| Limit | Planned | Has to be larger than |
| --- | --- | --- |
| `WatchdogSec` | 30 | The time between two reports |
| `TimeoutStopSec` | 60 | `settle` with its delivery: ending the groups 10, delivery 10 (2 once nothing is left), small steps 30 |
| `zcage-sockets.service` | 60 | Nothing of ours. systemd makes the sockets, and by default such a unit has no limit |
| `RuntimeMaxSec` | 20 min | All steps before the task, a task of 10 minutes and all steps after it. These are about 17 minutes together |
| `recover` at the start of the machine: beginning with one more launch | 120 | Nothing. After it, those that are left are named |
| `TimeoutStartSec` of `zcage-recover.service` | 200 | The 120, one launch that it began right before (ending the groups 10, delivery 10, small steps 30), and then the message to the collector 10 |
| A new launch: beginning with one more launch of others | 10 | Nothing. The one that it has begun is finished, so all together take 30 at most, without small steps |
| Looking for an answer about one's launches | 5 | Nothing. After it, a list says that it is not whole |
| A caller that waits for such an answer | 20 | Message 10, looking for the answer 5 |
| Between two looks for a stop | 1 | Nothing |

**Every wait inside a step reports to the watchdog,** because steps may take 60 seconds and the watchdog ends the helper after 30. It reports only while it really checks something, such as whether a child has ended. A thread that reports by itself would hide a hanging helper.

**Built in P5-2a:** [`watchdog.rs`](../../crates/zcage-helper/src/watchdog.rs). Only its one waiting loop can report, after it has looked at what it waits for, and it cannot be given to another thread. The helper does not start if the unit has another limit than the table.

## User IDs

- **Where.** A system account `zcage-tasks`, which nobody can log in as, owns 3,072 user IDs and 3,072 group IDs in `/etc/subuid` and `/etc/subgid`. The two ranges can start at different numbers, so the helper reads both.
- **How.** The installer chooses the numbers and gives them to the account with `usermod --add-subuids` and `--add-subgids`, each as [a step of its own](zb-m1-artifacts.md#what-it-asks-of-the-machine). It reads back what was given. `useradd` could do it too, but takes 65,536 IDs by default and chooses them itself.
- **Why an account of its own.** The owner of such a range may use its IDs. With `zcage-audit` as the owner, the collector could act as a task.
- The installer checks that no account, group or other range has any of the numbers.

**The helper takes the numbers that the account really has** (ZCAG-106). There is no fixed range any more. [`ranges.rs`](../../crates/zcage-protocol/src/ranges.rs) reads `/etc/passwd`, `/etc/group`, `/etc/subuid` and `/etc/subgid`, and the helper and the collector both use it. It asks no program and no directory.

- **Only a file that is root's and that nobody else can write is read,** in a folder of which the same is true. A link is not followed. If one of the four is another file than that, nobody is served. `subuid` or `subgid` may be missing, which gives no range.
- **One reading for each launch.** Who may ask, whether the ranges are good and which numbers the task gets all come from the same text.
- **A launch needs, for users and for groups on their own,** exactly one range of the account, by its name or its number, of exactly 3,072. Otherwise it is refused with `no_identity`, and the helper's log says which of these it is:

| In the log | The range |
| --- | --- |
| `range_missing` | The account has none |
| `range_wrong_size` | It has not 3,072 numbers, also if it has more |
| `range_doubled` | The account has more than one |
| `range_overlapping` | A number of it is in another range, is a user's, a user's first group or a group's, or is 0, 65534, 65535 or 4294967295 |
| `range_file_unclear` | A line of the file says nothing that is understood, so what it gives is not known |

- **The callers who are refused by number** are those with any number that any line of the account gives, also if no launch may use that range. So a bad range stops launches, and `list`, `stop` and `ended` still work.
- **A launch's file holds its slot and no user ID.** So a launch that was recorded with other numbers is settled as any other, and a process that survived keeps its slot.

**Published limits.** Numbers that are not in these four files are not seen:

- those of a company directory, also one that the system asks for ranges of user IDs, such as through SSSD;
- those of `systemd-nspawn`, which takes numbers from 524288 on and writes no line.

A system where one of the four files is a link is refused. **Changing the account's range by hand while a launch runs, or while a process of one survived, is not supported:** a new slot could then get a number that is in use.

**A slot says whose it is.** A launch takes one of 1,024 slots of three IDs, for the writer, the files and the workload. A slot is one symbolic link, `/run/zcage/ids/<number>`, whose target is the launch's name. Making it is one step and fails if the slot is taken. The number goes to the launch's file before that. `settle` removes a slot only if it names its own launch. So a helper that died before it had the slot, or that found it taken, never costs another launch its IDs. Nothing follows the link. It is given back last, when the groups are confirmed empty and the files are gone.

If no slot is free, the launch is refused with `no_identity`. A user can also have [too many launches or too little memory left](zb-m1-users.md#6-places-and-memory). All Sentries still share host user 65534, as the [backend decision](../decisions/0001-linux-backend.md#host-identity-of-each-process) says.

## The launch's file

**Built without root in P5-3a:** [`launch_file.rs`](../../crates/zcage-helper/src/launch_file.rs) reads and writes the file, and [`launch_state.rs`](../../crates/zcage-helper/src/launch_state.rs) says what its entries mean. [`delivery.rs`](../../crates/zcage-helper/src/delivery.rs) writes each message to it and sends it to the collector. Since P4d the test-only helper writes one for each launch ([`audit.rs`](../../crates/zcage-helper/src/audit.rs)). `opened` has the number of the slot and is written before the slot is made.

`/var/lib/zcage/launches/<user>-<request ID>`, for root only. It starts with the version of its format. Each entry has its length and a SHA-256 and is synced before the step that it announces. A cut last entry is ignored, because its step was never taken. Everything else that is not as written is damage. Each sum also covers the one before. Otherwise a file without its `starting` entry would still read well, and would say that the task never ran.

The version stands there twice, the second time with every bit turned. So a damaged version is damage of one file and not another version, which would stop everything. **Every later version has to keep this start of the file.**

Each reason to end a task is written once at most: the time limit, a launcher that has gone, a stop. So a launch can never fill its file and leave no room for the last word.

The file gets its name after its lock and its first entry. So nobody finds one that is empty, or unlocked while its helper lives.

1. `opened`: the slot, user, request ID, the caller's session name, the unit, **the boot ID and the inode number of the unit's control group**
2. `starting`: before the question for the exit status and `runsc start`
3. `message`: **every message to the collector, with its sequence number, before it is sent**. These are the start and end of the producer's session, the intent, the start of the task, the time limit, `launcher_gone`, a stop and the outcome
4. `delivered`: for each message that the collector acknowledged
5. `refused`: the collector will never take this intent
6. `settled`: nothing of the launch is left on the machine

**`settled` and "all delivered" are two facts.** A launch can be settled while its records still wait for the collector. The file is cut down to 50 bytes only when both are true. They say that the launch is over and how it ended, with a sum over the file's name and that. So `ended` can still answer long after the collector has the records.

**An intent can be refused for good.** The collector takes one only for a grant that it has kept since its last start. Otherwise it answers `NotDecided`, and nothing was written. Then nothing ran, so nothing is missing. `refused` drops the intent and all that was written after it, which was never sent. The end of the session takes the number that is free again. After `NotKept` or no answer, nothing is known, and the same message is sent again with the same number.

This file is also the spool, so the plan's `zcage-spool.service` is not needed. Messages keep their event ID and sequence number, so sending one again gives one record. The outcome is written before it is sent. Otherwise the helper could send "exited 0" and die, and `settle` would then send "unknown" under the same ID.

**The lock.** The helper holds a lock on the file while it lives, and the kernel frees it at its death. Whoever gets the lock may settle the file, so two cannot do it at once. No child inherits the handle. Otherwise a surviving child would keep the lock of a dead helper.

### `settle`

**Built without root in P5-3b (a):** [`settle.rs`](../../crates/zcage-helper/src/settle.rs) has all rules of `settle` and `recover`. What touches the machine is behind an interface: the boot ID, the control group, the slot and the collector. In a test the helper dies after each entry of its file, and then `settle` dies at each of its own steps.

1. Take the lock and read the file. An unknown version: change nothing, say so and fail.
2. **Compare the boot ID and the inode number of the unit's group.** The counter in a unit's name starts again after a restart, so another launch can have the same name. If either differs, the old group is gone, and nothing is killed.
3. End `helper`, `setup`, `writer` and `sandbox` of that unit through a handle on the group that was compared. Repeat until each is empty, for at most 10 seconds. The first two come first, because only they can start something in another group or move something there.
4. Write the outcome into the file.
5. Remove the slot if it names this launch. Write `settled`. Take away the mark of a stop.
6. Write the end of the session. Send what waits, and note `delivered`. If the collector is away, the records wait in the file. The collector gets 10 seconds at most. **In the unit's stop command it gets 2 once nothing of the launch is left** (since ZCAG-93), because the unit is there until that command has ended.
7. If nothing waits, cut the file down.

**The outcome comes from the file alone.** A record of it names the policy, the rules, the workload and the sandbox. The intent's message has all of these, and it is in the file before it is sent. So `settle` needs neither the caller nor the policy nor the collector, and says exactly what the intent said.

**Sending comes last,** so that a collector that does not answer holds up neither the end of the processes nor the slot.

**There is no mount to remove.** Each launch has a mount namespace of its own, which ends with its last process.

The unit's stop command knows no request ID. It finds the launch by the unit's name, the boot ID and the inode number of the group, among the files of the user in the unit's name. If one of these files cannot be read, it does not say that there is no launch.

If a process survives, or the group cannot be looked at, the outcome is `unresolved`, and that is said once. The process is named in the log, the slot is kept and `settled` is not written. **The helper keeps the lock of the launch's file until it has answered its launcher** (since ZCAG-93). Without that, another launch could begin to settle this one and end the helper, and the launcher would be told neither how the task ended nor what is left. The producer's session stays open, because the [audit format](audit-schema.md) lets the true outcome follow. That is written when the group is empty at last, or has gone with a restart. The next launch settles up to 4 such files before its own, and the boot unit all of them.

**Built without root in P5-3b (b):** [`machine.rs`](../../crates/zcage-helper/src/machine.rs) is the real side of that interface. The words `settle` and `recover` use it, and so does the helper before its own launch. **It has run with real groups,** in the sandbox tests on both CPUs: a helper was killed while its task ran, and once the stop command ended and recorded the launch, once the next launch did.

- It holds the root of the control groups open, and takes it only if it is the root of the whole machine. In any other view no unit of ours would be found, and each launch would be taken for one that is gone.
- The root is known by having no `cgroup.events`. A group that was removed while it is held answers `ENOENT` for a file in it, and `ENODEV` for one that was opened before. Both were seen on Linux 7.0.
- From there it opens the slice, the unit and each of the four groups one after the other, and follows no link. The inode number is read from the handle that is then used to end the group.
- Only a name that isn't there counts as an empty group. Every other error is one, and the other groups are ended all the same.
- If a group is not empty at the end and no process of it can be found, that is an error too, and not "nobody".

**What its tests show, and what not.** The groups are ordinary files in a folder that the test makes, and a thread of the test takes the place of the kernel. That shows the rules and the order. It does not show that the kernel behaves in this way. The cases with real groups come with the units.

### `recover`

- It looks at each file that is not settled **or** not fully delivered.
- The first look reads only the start of each file and takes no lock. A lock that is held only for a look could make a `settle` give up.
- It skips a file whose lock is held, because that launch is running or being settled.
- A damaged file is named and keeps its slot. So is one that the system does not let it read, with the system's error and not as damage. The others go on.
- A file of an unknown version stops everything. No file is changed, and no launch is accepted. If one appears while others are being settled, it stops there and says what it had done before.
- The next launch begins after its own name in the order of the names and goes round. Otherwise four launches that cannot be settled would always take the four places.
- A collector that did not answer once is not asked again for the other launches. Their records wait.
- At the start of the machine it begins no further launch after 120 seconds and names those that are left. The unit has 200 seconds.
- A new launch settles 4 of others at most, and begins with none after 10 seconds. So one that cannot be ended costs each new launch 10 seconds, and all together 30 at most. **It reports to the watchdog before each of them.** It does this while it still sees the whole machine, and before anything of its own launch exists. If a file has another version, or the folder cannot be read, the launch is refused with `host_failure`.
- The boot unit also makes `/run/zcage/ids`, `stop`, `work` and `helper`. If it fails, no member gets a socket. It does not fail because of one launch that cannot be ended: that one is named, and keeps its slot.

### It cannot touch what is not ours

It never lists the machine and picks. It starts from names in a folder that only root can write, which must match one exact pattern. It ends processes only through `cgroup.kill` of a group that it has compared. It uses no process numbers, never unmounts and never deletes a tree. It opens each path step by step from a held folder and follows no link.

## Each part killed at each step

A: connected, no file yet. B: file open, copies being made. C: intent written. D: `starting` written, until the task has ended. E: cleanup. F: answer sent.

| Dies | A, B | C | D | E | F |
| --- | --- | --- | --- | --- | --- |
| **Launcher** | Nothing starts. No intent, so no outcome | Nothing starts. Outcome `not_started` | The helper stops the task. `launcher_gone`, then the outcome | Cleanup goes on, the outcome is kept | Nothing to do |
| **Helper** | systemd ends the unit, `settle` closes the file | `not_started` | It is ended, how is `unknown`. If a process survives, `unresolved` | A written outcome is sent as it is, otherwise `unknown` | `settle` finds `settled` |
| **Collector** | Refused, `audit_unavailable` | No acknowledgement, so nothing starts. `not_started` waits in the file | Time limit, stop and limits still work. The outcome waits. Readers see an intent without an outcome | As D | As D |
| **Machine** | Memory files, mounts, groups and processes are gone. The boot unit closes the file | `not_started` | `unknown` | The written outcome, otherwise `unknown` | Delivered if it was not |

**What the launcher learns.** systemd keeps its own copy of the connection until the stop command has ended (seen). So the end of the connection means that the cleanup is over. `settle` does not write to it, because the helper may have died in the middle of a message. The launcher asks once on a new connection, `ended <request ID>`, and gets the answer from the launch's file. If nobody answers, it says that it is not known whether anything is left.

**Tests.** The test build stops at a named step, and then the part is killed. After each: no process, group, mount, file or slot, exactly one last outcome of the right kind, after at most one `unresolved`, and the next launch works. Also:

- a kill between "number written" and "slot made", while another launch holds that slot, which must keep it
- a group of the same name after a simulated restart, which must not be harmed
- a kill between "message written" and "message sent", and between "sent" and "delivered noted"
- a damaged file, a locked file and one of an unknown version, each next to good ones
- look-alikes of processes, groups, mounts, folders and files, and a second user's running launch, which must all be unchanged
- step D 50 times under load, and `runsc create` interrupted at random moments 200 times

A simulated restart stops everything without its stop command, deletes `/run/zcage` and starts the units in the boot's order.

**The rows of the [verification matrix](../verification-matrix.md)** that P5 belongs to, with the names of their cases. None of these exists yet, unless [`sandbox-cases.txt`](../../crates/zcage-helper/sandbox-cases.txt) has it.

| Row | Cases |
| --- | --- |
| SEC-ISO-005 | `caller.*`, `message.*`, `installed.not-writable`, `input.readable`, `input.unreadable`, `trace.opens` in both and in a later failure, `trace.rights` |
| SEC-AUTH-002 | `session.same-name` |
| SEC-FS-002 | `killed.<part>.<step>`, `restart.simulated`, `restart.next-task-finds-nothing` |
| SEC-AUD-005 | `collector.lost-after-start`: the task is stopped anyway, unresolved until it is delivered, then exactly one outcome |
| The rest of P5 | `request-id.used`, `list.after-parent-gone`, `stop.after-parent-gone`, `stop.other-user`, `stop.no-record`, `stop.twice`, `launcher.time-limit` |

### A launcher that is gone

**Built in ZCAG-93.** The nine cases `gone.*` in [`sandbox-cases.txt`](../../crates/zcage-helper/sandbox-cases.txt) passed on GitHub's machines on 26 December 2026, on x86-64 and on ARM, in [the run at `ae76e1b`](https://github.com/zestfuldevelopment/zcage/actions/runs/51887181537). On each, `gone.while-preparing` ended twice as `not_started` and three times as `launcher_gone`, and nothing was left.

[The run before it](https://github.com/zestfuldevelopment/zcage/actions/runs/51884807206) had found two faults. A case named `sleep` without its folder, which a task doesn't find. And a launcher that was killed during `runsc create` left a file in `runsc`'s folder, and the helper failed with it. See [below](#create-cut-off).

**"Gone" means that nobody holds the launcher's end of the connection any more.** The kernel says so, also after a kill. The helper only asks for that and reads nothing.

- **A launcher that is silent is not gone,** and neither is one that has only closed its sending half. If in doubt, the task goes on to its time limit.
- **It is zcage's own launcher, and not the program that started zcage.** If that one is gone while the launcher runs, the task goes on to its own end.
- The launcher gives its end to nobody: it is closed in each program that it starts. A copy that somebody made of it would keep the task running, up to its time limit.

The helper looks after it has settled launches of others, after the copies and so before the intent, before the start, and all the time while it waits for `runsc create`, for the sandbox to be ready and for the task. While the task runs, the second thread waits for the end of the connection too (ZCAG-72), so a disk that hangs doesn't keep the task running.

A launcher that is killed while the copies are made leaves a cut input behind. The writer ends at once and refuses it. The launch still says `launcher_gone`, and not that the input was refused.

- **Before the start:** `not_started`, with `launcher_gone` as the detail. Before the intent there is no record.
- **While the task runs:** whichever thread sees it first ends the sandbox. The first one writes the reason to the launch's file: before the end if it saw it first, and after it if the second thread did. The records are a cancellation with the trigger `launcher_gone` and an outcome that names it. The sandbox is ended even if the reason can't be written.
- **The start itself can be cut off for this.** The Sentry may then say at once that nothing has started. With the launcher gone, that is the launcher's end too, and not `unknown`.
- **If the task has ended by itself in the same moment, its own end counts.** A first thread that saw it first looks for the Sentry's answer once more after it has written the reason. The outcome then has the exit code, and the cancellation stays as a record that nothing names.
- **One reason at most.** After a time limit or a stop, this is not written any more, and the other way round. At one look the deadline comes first, then a stop, then the launcher's end.

<a id="create-cut-off"></a>

### A `runsc create` that is cut off

The helper ends `runsc create` if nobody waits any more, or after its 60 seconds. `runsc` saves a task only at the end of `create`, and `runsc delete --force` knows of no task that isn't saved: it removes nothing and reports success. By then `create` can have put these into the task's state folder:

| Name | What writes it |
| --- | --- |
| `<id>_sandbox:<id>.lock` | `StateFile.LockForNew`, which `container.New` calls first |
| `null-netns` | `pinNullNetNS`, as the file server starts. The namespace is mounted on it |
| `runsc-<id>.sock` | `createControlSocket`, as the Sentry starts |
| `<id>_sandbox:<id>.state.tmp` | `StateFile.SaveLocked`, before the file gets the name that ends in `.state` |

This was read in gVisor's source at `release-20261222.0`: `runsc/container/container.go`, `state_file.go` and `null_netns.go`, `runsc/sandbox/sandbox.go` and `runsc/cmd/delete.go`.

- **After a `create` that it cut off, the helper removes these,** once nothing in the groups `setup` and `sandbox` runs any more. It removes the names and follows no link.
- **After a `create` that ended by itself, anything in the folder is news** and counts as left. That is also so if something other than the helper ended it, such as the kernel for lack of memory.
- If the folder still isn't empty, the log names what is in it, at most five names.

### How long an end takes

**What a caller may rely on: 10 seconds after the first of them has ended, helper, stop command, unit and groups are gone.** A case fails above that. This holds on a machine that isn't overloaded, and nothing below may happen.

| End | From | Waits for the collector |
| --- | --- | --- |
| Normal | The launcher's exit | The stop command 2 s. The launcher has waited for the rest itself |
| Launcher killed while the task runs | Its kill | The word of the start 1 s, the last records 3 s, the stop command 2 s |
| Helper killed | Its kill | The stop command 2 s |

Measured on GitHub's machines on 26 December 2026, 5 times each, in milliseconds. The [first](https://github.com/zestfuldevelopment/zcage/actions/runs/51884807206) and the [second run](https://github.com/zestfuldevelopment/zcage/actions/runs/51887181537) got other processors:

| End | x86-64, AMD EPYC 7763 (first) | x86-64, Intel Xeon 6975P-C (second) | ARM, Neoverse-V3 (first) | ARM, Neoverse-N2 (second) |
| --- | --- | --- | --- | --- |
| Normal | 36 | 26 to 28 | 19 to 24 | 28 |
| Launcher killed while the task runs | 56 to 62 | 46 to 52 | 40 to 50 | 54 to 59 |
| Helper killed | 49 to 54 | 34 to 39 | 31 to 36 | 41 to 51 |

**Published limits. These waits can take longer:**

- A launcher that is killed while the helper waits before the start for a collector that doesn't answer: for the room 10 seconds, for the start of the session 20, for the intent 10. The first that isn't answered ends the launch, so they don't add up.
- **A launcher that is killed while the helper settles launches of others: up to 30 seconds.** The helper looks again right after that.
- A launcher that is killed while the helper reads digests or waits for the lock of the slots. The digests have no limit of their own, and the lock can take 10 seconds. Nothing has started then, and nothing has in the point above.
- A launcher that is killed after its task has ended, while the helper waits for a collector that doesn't answer with the last records: 10 seconds, and then the stop command's 2.
- `runsc delete` that hangs: 30 seconds. Wherever the kernel can't end a process, the 10 seconds don't hold: each group is waited for 10 seconds. A folder or a disk that doesn't answer has no limit but the watchdog's 30 seconds.
- **If something of the launch is left, ending it comes before the clock.** The stop command then keeps its 60 seconds.
- A helper that hangs: up to 30 seconds until the watchdog ends it. **No case shows this for zcage's helper.** It needs the helper's process to be stopped as root on GitHub's machines, which isn't allowed yet. The stopped program that was [seen to be ended](#settings-of-an-instance) was another one.

**What the short waits cost: a record can come later.** It is in the launch's file. The next launches send such records before their own, up to 4 each and whoever they belong to. So does `zcage-recover.service`, which runs at each start of the collector. If neither comes, it can wait for days. Until then the audit has an intent without an outcome, and a question about that launch gets the answer that it is open. The tests count how many launches of a run had such a record while the collector was well.

## The installer

[Preflight, checked files, the root image and the installation](zb-m1-artifacts.md) is the design of P6. It has the full list of what lies where, and says where it differs from this section.

A Rust program of its own, `zcage-install`, with `install`, `uninstall` and `check`. It needs no network and refuses if it is not root.

**[One list](zb-m1-artifacts.md#the-installations-own-list)** is compiled into it, and `packaging/admin-install.toml` is written from it. It has every file and folder, link with its target, socket with its type and the collector's access list, download with its address and SHA-256, account, group, ID range and unit. The links that enable units are on it too. So the list and what is done cannot differ.

| Installed | Where |
| --- | --- |
| Programs, `runsc`, root image, digests | `/opt/zcage` |
| Configuration | `/etc/zcage` |
| Units | `/etc/systemd/system` |
| Sockets, slots and the work folder, made by the units | `/run/zcage` |
| Records and launch files | `/var/lib/zcage` |
| Accounts | `zcage-audit`, `zcage-tasks`, group `zcage` |

No program is ever in a data folder. If a path on the list already exists, the installer refuses and names it, except for kept records (below). If others can write to a folder above one of ours, it refuses and does not repair it.

**From a user's folder to root's.** It makes a new folder that only root can enter. It opens each source without following links and copies its bytes once. It compares the SHA-256 of the copy, sets owner and mode, syncs, and renames the folder into place. The source is not read again. Units come last. A failure undoes what this run made, in reverse order, and [so does an uninstall after a kill](zb-m1-artifacts.md#if-the-installer-is-killed).

gVisor's digests are compiled in. zcage's own are in a file `sums`, and the administrator gives its digest as an argument until P6 can check the publisher. **The digest must come from another place than the download,** for example the release page, and not from a file in the same folder. Whoever can change the installer that an administrator runs has already won. This cannot be closed here.

**Uninstall** refuses while launches run and names them, unless it is told to stop them. It stops the sockets, `zcage.slice` and the collector, and then removes exactly what is on the list. One stop of `zcage-sockets.service` stops every member's socket, and systemd removes the file of each (`RemoveOnStop=`, seen).

**It keeps the records and the launch files,** because a launch file can hold records that the collector never got. Before it stops the collector, it tries to deliver them for a limited time, and it says how many are left. It also keeps `zcage-audit`, because its number could otherwise go to a new account, which would then own them. An option removes everything. It says before what will be lost, with the number of records that were not delivered. If a process survives the kill, the uninstall says so and keeps `zcage-tasks` and its range, so that nobody else gets IDs that are still in use.

**Install after an uninstall that kept records.** The kept folders and the account are accepted only with exactly the expected owner, mode and format. For launch files the same rules count as for records. **A new store is never made where one should be:** an account without its store is refused and named. There is no update in place at first. It is an uninstall that keeps the records and then an install.

**The test compares pictures of the machine** before the install, after it, after launches and after the uninstall. What was added must equal the list in both directions. A made-up extra file and a missing one must fail it.

## Rights

This is from reading. P5-7 takes each right away in turn. One whose removal breaks nothing is dropped.

| Right | For |
| --- | --- |
| `CAP_SYS_ADMIN` | Mounts, namespaces, `runsc` |
| `CAP_SETUID`, `CAP_SETGID` | The writer, the file server and their ID maps |
| `CAP_SYS_CHROOT`, `CAP_SETPCAP` | `runsc`, and the Sentry when it gives up its rights |
| `CAP_CHOWN` | The folder of the copies |
| `CAP_KILL` | Ending processes of other users |
| `CAP_SYS_PTRACE` | Reading `/proc` of the sandbox before the start (GV22) |
| Not wanted: `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH` | See below |

**Without `CAP_DAC_OVERRIDE`, root's helper cannot open another user's private file directly.** This is no proof that it never reads one. With `CAP_SETUID` it could still become the file's owner, and files that everyone can read stay readable. So it supports the proof by trace and does not replace it.

The unit also takes away the network, homes, writing outside `/run/zcage` and the launch files, new privileges and core dumps. `ProtectKernelTunables=`, `ProtectKernelLogs=` and `ProtectProc=` are **left out on purpose**. They put mounts over parts of `/proc`. The kernel then refuses the Sentry a fresh one, and gVisor falls back to a copy of the host's (read in both). They look safer and would make the sandbox weaker. A test reads the Sentry's mount table and fails if that happened. System call filters are left out too, because the sandbox's own processes would inherit them.

**The trace** covers the whole machine from the first action to the last: start and end of every thread, each lasting change of rights, each move between control groups and each open of a task file. It is compared with the approved list. An unknown entry fails, and so do lost events. A test program that takes a right for a moment in a second thread must be caught.

## What leaves the program

The trial switches move to a program of the test crate that is never installed. The installed helper takes no argument, or one word: `settle`, `recover`, `sockets` or `members`. A test searches the installed file for the names of the switches and test steps. The guard that refuses any machine but a disposable one leaves last, in a pull request of its own, after the security review. **Until then the installed helper refuses every launch,** also on a GitHub machine, unless its unit has GitHub's two variables. systemd gives a service none of them, so the tests add them to the unit. A test of the helper as anybody would install it is possible only after P5-8.

## Request IDs, list and stop

A launch's file is made with "must not exist" and stays after the launch. So the same user cannot use a request ID twice, also after a restart (`request_id_used`). The user is part of the name, so nobody learns whether another user has used an ID.

**Built without root in P5-5a:** [`answers.rs`](../../crates/zcage-helper/src/answers.rs) answers, and [`stops.rs`](../../crates/zcage-helper/src/stops.rs) makes and finds the mark of a stop.

**Since P5-5b the helper answers,** and takes the mark away when it settles its own launch. [`asked.rs`](../../crates/zcage-helper/src/asked.rs) does it on the connection that asked, before any launch of others is settled. **The launch's own helper [acts on the mark](#stop-running),** and the launcher has `list`, `ended` and `stop`. With a real launch, the cases `own.*` in [`sandbox-cases.txt`](../../crates/zcage-helper/sandbox-cases.txt) test `list` and `ended` while a task runs and after it, another member's questions about it, that its ID stays used, and `stop` before the start, right before it, while the task runs and while the helper's write is held up.

| Asked | Answer |
| --- | --- |
| `list` | The asker's own launches that are not over: request ID, start and state. It also says whether the list is whole |
| `stop` | Accepted: it leaves a mark, and the launch ends. It doesn't say how, or that the task never started |
| `stop` again, or while the launch is being ended | Accepted, changes nothing |
| `stop` after the end | The same as `ended` |
| `ended` | The state, or how it ended and whether records still wait for the collector |
| Another user's ID, or one that never was | `unknown`, the same bytes |
| One's own file that is damaged, of another version or not readable | Not answered. The launch may still be running. The helper's log has the reason |

The states are `preparing`, `running`, `ending` and `unresolved`. **A launch is over only when its file says `settled`,** and never because its helper has died.

**The user comes from the kernel and is part of the file's name.** So another user's ID leads to a file that does not exist, just as an ID that never was. No file of another user is opened. A file that is there is never `unknown`, and only its own user can learn that it cannot be read.

**A launch that is "not answered"** may still be running. A `stop` leaves its mark there all the same, and it stays until the launch is settled or the machine starts again. The launch's own helper looks for it by name and not in the file, so a helper that still works ends the task within a second. Otherwise the task ends at its time limit. The answer stays "not answered", nobody guesses from a unit's name which launch is meant, and an administrator finds the reason in the helper's log. The mark never meets another launch: launch files are never deleted, and an ID that has one is refused, a damaged file as well. The launcher's words for this answer promise no end before the time limit ([`NOT_ANSWERED`](../../crates/zcage-launcher/src/helper.rs)).

Any instance answers from the launch files. So this works when the program that started zcage is gone, and without the collector. It takes no lock, because a `settle` that found the lock held would give up. The helper may write at the same moment, so a file is read until two readings are the same.

<a id="stop-running"></a>

**The mark of a stop** is an empty file in `/run/zcage/stop` with the launch's name, so it also says who asked. Only the launch's own helper acts on it, and only it records a stop: `settle` writes none.

**Promise:** a stop accepted before the last look keeps the task from starting; a later one ends it within a second. `accepted` means "it ends", never "it hasn't started".

- **From when the launch holds its ID**, the helper looks wherever it looks whether anybody still waits: the mark first, then the launcher's connection. After a stop, nothing more is begun.
- **The last look** is right before `runsc start`, after `starting` is in the file and once the second thread runs.
- **While the task runs,** the second thread looks once a second, and the first one looks while it waits. A look takes no memory and reads no disk: the folder is opened and the name made before the start, and `/run` is in memory.
- **If it cannot look,** nothing starts (`host_failure`). While the task runs, a failed look is no stop: the second thread looks again a second later, the launcher and the time limit still count, and the log says afterwards that a look failed. **Published limit:** a task whose mark can never be looked at goes on to its end or its time limit, although its stop was accepted.
- **Records.** A `cancellation.request` with the trigger `explicit_request`, asked by the launch's user, at most 12 KiB and written once. Before the start the outcome is `not_started` with the cause `cancelled` and names it, and the launcher hears `cancelled`. Before the intent there is no record but the refusal. After the start the outcome is `terminated` with the cause `cancelled` and names it.
- **One reason, the first.** At one look: the deadline, then a stop, then the launcher's end. If the task has ended by itself first, its own end counts. A time limit or a lost launcher that came first stays the reason, although the stop was `accepted`.
- **Published limits:** a stop while the inputs are copied doesn't cut the copies short, so the launch ends when they are done, after 60 seconds at most. The second thread can end the task before the first has written the reason, so the record follows the kill. A stop in the last second before the deadline can be recorded as the time limit.

**The one who is asked first looks only whether the launch's file has a name.** Without one the answer is `unknown`, and no mark is made. If it cannot look, it goes on as if the file were there. **Then it leaves the mark, and only then reads the file,** so a stop counts from when it is asked. It takes the mark away if the launch is over. Nothing takes one away before that, and launch files are never deleted. So the mark that an accepted stop relies on stays until the launch is over, also when several stop at once. Whoever settles a launch takes the mark away after it has written `settled`, so one of the two always sees the other.

**The launch's helper keeps the file's name in memory** while it runs, with a handle opened by that name (`O_PATH`). The file's own handle was opened before the file had a name, and holds none. Without this the kernel could drop the name when memory is short, and then the first look would wait for a disk that hangs, with no mark made. This has not been tried with a disk that hangs.

**A mark can stay behind** after its launch is over, if the one who would take it away is killed first: a stop of a launch that is over, or whoever has just written `settled`. It meets no other launch, because the ID stays used, and it is gone with the next restart.

**Limits:** a list has 64 launches at most and reads 256 files at most. A list that reaches one of these limits, or the 5 seconds, says that it is not whole. So does one that found a file that is damaged, of another version or not readable, because that launch may still run. Files of launches that are over cost no reading, but their names and lengths are looked at. **Their length alone says that they are over,** because no open launch's file is so short. If something else had cut one to just that length, a list would leave it out, but `ended` and `stop` are not answered for it, and `recover` names it. Reading the start of each file was tried: the first list with 100,000 of them took 1.8 seconds, and with 300,000 it ran past the 5 seconds. They are never deleted. Measured once on one computer, with a release build and the names already in memory:

| Finished launches | A list for their user | A list for another user |
| --- | --- | --- |
| 1,000 | 0.7 ms | 0.4 ms |
| 10,000 | 10 ms | 4 ms |
| 100,000 | 0.15 s | 0.04 s |
| 300,000 | 0.5 s | 0.12 s |

So it would take millions of them to reach the 5 seconds. [P10](zb-m1-users.md) limits how many a user can have: each launch needs room in the user's part of the audit store.

## Threats

For the security review. **W** is the workload, or a sandbox that it has broken out of. **M** is a program that runs as a member of the group. **U** is a user outside the group. Root is out of scope, except where it could do harm by accident. "Test" says what will be tested, unless it says "built".

| # | Way in | What they control | What stops them | Test |
| --- | --- | --- | --- | --- |
| T1 | The sockets | U, W: nothing but the attempt. M: another member's | Owner, mode and the collector's access list. Reserved IDs refused by number. No path into the sandbox | Refused for a stranger, for 65534, for a reserved ID, from the workload, and for a member at another one's |
| T2 | Greeting and messages | M: every byte, the timing, a cut at any point | Version first, fixed fields, lengths checked, one deadline for each whole message, no `unsafe` code | Built for the messages, an unknown version and a missing greeting. The rest with the unit |
| T3 | Handles sent along | M: up to the kernel's limit | None is used, all are closed | A message with handles leaves none open |
| T4 | The input stream | M: names, sizes, order | Written without rights, into a filesystem with a fixed size and no programs or devices, then sealed | Built. Again with the installed helper |
| T5 | Numbers in the order | M: limits, times, IDs, labels | Largest values from root's own file. Labels are recorded as the caller's statement | Over each limit by one |
| T6 | Many connections | M: how many and how long | 64 in all, 16 for each user, 5 seconds for the greeting | 500 connections of one member, then another's launch works |
| T7 | A used or foreign request ID | M: the ID | Names contain the user. Foreign and unknown get the same answer | Both, also after a restart |
| T8 | Programs and settings | M, U: their own copy before the install | The digest of root's copy counts. Only root can write any folder on the way | The source is changed during the install |
| T9 | Environment, limits and terminal of the caller | M: nothing | The helper is systemd's child, not the caller's | Its environment and handles equal a list |
| T10 | A kill at a bad moment | M: their launcher, at any time | Each step is on disk before it is taken | [Every kill](#each-part-killed-at-each-step) |
| T11 | A cleanup that hits a stranger | M: when, and names or process numbers that come again | No process numbers. Boot ID and inode number of the group. Slots that name their launch | Look-alikes, and a slot that another launch holds |
| T12 | Links and swapped folders | M, U: nothing in root's folders. W: its own copy | No path of a caller is opened. Steps from held folders without links | A link at each place where the helper opens something |
| T13 | Something survives the end | W: processes that ignore signals or fork | The kill is repeated until the group is empty, otherwise `unresolved`. The slot is kept | Under load, 50 and 200 times |
| T14 | An ID with two tasks | W: a process of an earlier task | The slot is given back last | All slots taken, and an unsettled one is not given out |
| T15 | A broken-out Sentry reaches other tasks | W: user 65534, shared by all Sentries | Own namespaces and no rights. **Not fully closed** | P11 |
| T16 | A broken-out file server | W: its reserved ID | It sees one filesystem, and only its own copies have its ID | It tries another task's process and files |
| T17 | False records | M: decisions that never happened | What the helper says counts only from root's socket. A decision alone never shows access | P4 |
| T18 | A full disk | M: one small file for each launch, records | **Not closed until [P10](zb-m1-users.md) and P12.** New launches stop, and stopping a task still works | A full disk |
| T19 | The collector is broken into | False acknowledgements | It cannot reach root's sockets or files. It can make a launch start without a kept record. **Its integrity is assumed** | None possible |
| T20 | `runsc` or systemd has a fault | Whatever the fault gives | Pinned release and digest, fewer rights, no network, no homes. Otherwise trusted | The list of rights |

**Limits to publish**

1. A fault in the helper or in `runsc` gives root on the host, less the rights that the unit takes away. `CAP_SYS_ADMIN` alone is nearly root. The shorter list makes a mistake less harmful and is no second wall.
2. Any program of a member can ask for a sandbox without a decision. It gets nothing that it could not already read.
3. Being in the group is the right to use zcage. A member can start 24 launches at a time and slow the machine within the limits, until [P10](zb-m1-users.md#2-the-parts) gives each an equal part and sets a limit for all together.
4. All Sentries share a host user (T15).
5. The collector's own integrity is assumed (T19).

**What a reviewer should try first:** the order of the entries in the launch's file against the steps, the comparison in `settle` before the kill, the installer between "folder made" and "folder renamed", and whether anything can hold the mount namespace open after the unit's last process has gone. The helper gives away only the two output pipes and the writer's input pipe.

## Order of work

| Part | What | New as root, on disposable machines only |
| --- | --- | --- |
| **P5-1** | Version, what was left, time limits. **Built** | Nothing |
| P5-2a | The connection, who may ask, the watchdog, the paths of the groups, and the text of the units. **Built, not used yet** | Nothing |
| P5-2b | The helper in a unit: its use of P5-2a, a socket for each member, the collector's access list, mount namespace | Units, group, test users |
| P5-3a | The launch's file, its lock, and what is still to do after a death. **Built, not used yet** | Nothing |
| P5-3b (a) | The rules of `settle` and `recover`. **Built** | Nothing |
| P5-3b (b) | Slots, `settle` in the unit, `zcage-recover.service`. **Built, and has run in the sandbox tests.** | `zcage-tasks` with its range |
| P5-4 | Delivery to the collector | `zcage-audit` |
| P5-5a | Used IDs, `list`, `stop` and `ended`: messages, answers and the mark. **Built, not used yet** | Nothing |
| P5-5b | Their use in the helper and in `settle`, two sessions. **The helper answers, and a running launch acts on a stop** | Nothing new |
| P5-6 | List, installer, uninstall | All of it, by the installer |
| P5-7 | Fewer rights, whole trace | A wider trace, runs with one right less |
| P5-8 | The guard and the test-only mode leave, after the security review | Nothing |

## Where this differs from the plan

The plan's text changes with the part that each of these belongs to.

1. No `zcage-spool.service`. The launch's file is the spool, and `zcage-recover.service` delivers.
2. Groups below the unit and not next to it, and a mount namespace for each launch.
3. `list`, `stop` and used IDs come from root's launch files and work without the collector.
4. 1,024 slots of three IDs, owned by an account that nobody uses.
5. A watchdog in front of the longest run time.
6. The end of the connection means that the cleanup is over.

## What has not been tried

- The units anywhere but on GitHub's machines, which have Ubuntu 24.04 and Linux 7.0. There the sandbox tests run them on both CPUs, with gVisor and two test users.
- `runsc` with fewer rights.
- A process that survives the first kill, and a kill at each single step with real groups.
- `usermod` giving an account its two ranges, on a whole machine.
- That a crash gives back all memory of the copies. After a kill, 207 of about 286 MiB came back within 0.03 seconds, and the test stopped looking then.
- A real restart or power cut. The tests can only simulate one. Other distributions, company directories and other security modules are not tested either.
- The order of the units at a real boot. Only `systemd-analyze verify` (255.4) has looked at it.
- A real helper that hangs, so that the watchdog ends it. That was tried only with a user's systemd, a stand-in for the helper that starts one `sleep`, and a time of 2 seconds.
- The numbers in the table of planned limits.

**A limit of every such file:** after a failed sync, `settle` may read an entry from memory that never reached the disk. If the machine then dies too, the file can be damaged, or another last word can follow under the same number. Nothing can rule that out.

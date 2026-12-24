# ZB-M1 build plan

**23 December 2026 · Proposed · Nothing here is built or verified** · [Milestones](../milestones.md) · [Verification matrix](../verification-matrix.md) · [Requirements](../requirements.md) · [Backend decision](../decisions/0001-linux-backend.md)

This plan says what zcage builds for ZB-M1, in which order, and how each requirement is proved: the 32 ZB-M1 rows of the matrix. It assumes gVisor with a small root helper, and a sandbox that gets copies of its inputs. Settings named GV1 to GV20 are those of the backend decision, and the [trial results](../decisions/0001-trial-results.md) show which of the problems behind them were seen.

## Summary

- **Shape.** An unprivileged launcher asks the proved core for a grant. A root helper, one instance per task, runs the sandbox. A collector under its own user ID keeps the audit store.
- **First slice.** Three pull requests: the authorization crate, then the sandbox parts that need no root, then one read-only task on GitHub's machines, with copies, no network, limits, audit records and cleanup. The last is a test build that cannot be installed.
- **Largest risk: exit status.** `runsc wait` can lose a short task's exit status, so a caller could not tell a passing test from a failing one. Piece P2 settles this right after the first slice.
- **Proof.** Unit tests on every host, and sandbox tests as root only on GitHub's disposable machines.

## Project owner's decision

On 23 December 2026 the project owner decided what the first Linux preview is. The rest of this plan is our design.

- **It is read-only.** Building and testing code come with ZB-M2.
- **It needs one installation with admin rights.** That adds the helper as a service and a separate system account for the audit records.
- **The policy file belongs to the owner's account.** Published limit: a program running as the owner, outside the sandbox, can edit the policy or skip zcage.

## Parts

| Part | Trusted for | Runs as | Interface | Left out on purpose |
| --- | --- | --- | --- | --- |
| Launcher, `zcage` | Choosing inputs, asking the core, committing the grant, reading inputs, showing output | The caller | Command line, and a report channel | A daemon, detached tasks, network, writable workspaces |
| Policy core, `zcage-policy` | The decision | Inside the launcher | `decide` | No change for ZB-M1 |
| Helper, `zcage-helper` | Isolation, limits, teardown, launch records | Root | A local socket and a closed list of messages | Policy, paths or options from the caller |
| Execution observer | Saying how a sandbox started and ended | Part of each helper instance | Records to the collector | Trace points inside the sandbox |
| Sandbox, `runsc` and its file server | Containing the workload | See the [backend decision](../decisions/0001-linux-backend.md#host-identity-of-each-process) | A spec and flags that the helper builds | `do`, `--rootless`, networking, debug logs, trace points |
| Audit collector and store | Keeping records, stamping identity, showing what is missing, answering reads | A system user, `zcage-audit` | A local socket: records in, and reads of one's own launches | Remote storage, signatures, search |
| Policy, resource and settings stores | What the owner allows | Files the owner writes | Versioned files outside every workspace | Editing commands. Rollback refusal (ZB-M3) |
| Report channel | Telling the caller how the launch went | Written by the launcher | A file descriptor the caller opens | Anything the workload can write to |
| Read-only commands | Answering without starting a workload | The caller | `zcage capabilities --json`, `result`, `settings`, `audit check`, `audit read`. `result` and the two `audit` commands ask the collector | Stopping anything, and opening the store directly |
| Own-launch commands | Listing and stopping one's own launches ([SEC-PLAT-007](../requirements.md#sec-plat-007)) | The caller | `zcage list`, `zcage stop <request-id>` | Anything about another user's launches |

One launch goes like this.

1. The launcher loads the owner's policy, opens the named resource and asks the core. A denial is recorded and ends here.
2. It commits the grant, connects to the helper and sends a launch order, then a stream of the input files that it read itself.
3. The helper checks the caller and the order, writes the copies without privilege, and verifies `runsc` and the root image.
4. The helper sends the intent record and waits for the collector to say it is durable. Then it creates the sandbox and reads back every limit. It starts the sandbox once the launcher has reported that the launch is going ahead.
5. The helper passes the read ends of the output pipes to the launcher. No workload byte passes through root.
6. The helper waits, enforces the time limit, records the outcome, deletes the sandbox and unmounts the copies.

**Report timing.** The launcher writes `going ahead` to the report channel after the helper has read back the limits and before `start`. If that write fails, nothing starts. After it, a closed channel does not stop the task.

**What this computer can run.** `zcage capabilities --json` prints one JSON document and starts no work. It holds its own format version, then the product, version and target, then the versions zcage accepts of its launch request and its audit schema. Each profile has a state (`available`, `unavailable` or `unknown`), what is unmet and what was not checked.

**Messages other programs read.** P8 publishes made-up sample files for `capabilities` and for the launch messages on the report channel, each with the reading expected of it. It also publishes a written promise: a new field never changes what the rest means, so a reader may ignore a field it does not know. An unknown message type or value stays unknown. It never counts as a success, a refusal or `available`. Policy, request and audit formats stay as strict as they are. [What zcage tells other programs](zb-m1-formats.md) has the formats.

## Hard design questions

### 1. How copies are made

**Recommendation: the launcher reads, an unprivileged writer writes, and the copies sit on a per-task filesystem in memory that is then made read-only.**

1. The launcher resolves the resource's directory from `/`, refusing a link anywhere on the path, and checks that it is the directory the owner's store names, by device and inode. It opens it once and walks it from that handle. It never follows a link or crosses a mount point (`openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_XDEV`). It sends each entry through a pipe that the helper made and only the writer reads.
2. The helper mounts a `tmpfs` for the task, with `size`, `nr_inodes`, `noswap`, `nosuid` and `nodev`, inside a folder that only root and the group of this task's file server can enter. The mount belongs to a writer's user ID from this task's own range, so no two tasks share a writer. It is never the file server's, the sandbox's or the caller's. **Published limit:** the kernel must accept `noswap`. The mount itself is the test, not the kernel's version: if it fails, nothing starts and the refusal names `noswap`, which is never left out. Linux has had it since 6.4, so an older version is a hint about the cause and no more. The helper uses the older `mount` call, because `fsmount` returns a handle and so opens the top folder as root.
3. The helper starts the writer, a small program of its own, in the mount with that user ID and no groups. So no process has to open the folder as root. Until the helper has moved the writer to its control group and read back the limits there, it keeps the only sending end of the pipe, so the writer has no input to act on. The writer answers by its exit status alone, and root never reads the stream. It opens each parent beneath the mount, following no link, and creates one new name at a time. Files and folders end up readable by all and writable by none.
4. The helper kills anything the writer left and reaps it. Then it remounts the whole filesystem read-only, not only one mount of it, giving `noswap` again. We expect the kernel to refuse if any file is still open for writing. A test must show it.
5. Teardown unmounts the filesystem, which deletes the copies.

The helper mounts and unmounts with system calls, not the `mount` tools, which can open paths as root. Every folder above the task's folder lets the file server pass through. Otherwise `runsc` opens the source as root.

Root never creates, opens or lists a task file, as SEC-ISO-005 and the condition on `runsc` require. The copies are not owned by root, because changing their owner would make root walk the tree, and nobody but root can change them all the same. The [backend decision](../decisions/0001-linux-backend.md#inputs-are-copies) says the same.

| Input | Treatment |
| --- | --- |
| Folder | Copied. Entry count and depth are capped |
| Symbolic link | Copied as a link, never followed. It resolves inside the sandbox only |
| Hard link | Refused if the file also has a name outside the folder. If all its names are inside, each is copied as its own file and counted each time |
| Socket, pipe or device | The launch is refused and the entry is named. Nothing is left out silently |
| Mount point inside the tree | Refused, [bind mounts too](https://man7.org/linux/man-pages/man2/openat2.2.html) (`RESOLVE_NO_XDEV`) |
| Unreadable to the caller | Refused |
| Too large | Refused before the helper is asked, and again by the helper. The preview's cap is set by the profile and limited by the helper's configuration |
| Changes while copied | The launcher compares size, times and inode before and after each file, and refuses on a difference. If an entry has only just changed, it first waits until the next change must get a later time |

A copy is not a snapshot of one instant. A change that leaves every file's own facts alone, such as a rename between two reads, can give a mix. Records say `not_observed` for the snapshot until ZB-M2 defines a digest rule.

**Hard links, for users.** One file can have several names, in different folders. If a file in the chosen folder also has a name somewhere else, zcage refuses the whole folder and names that file, because it may be one that nobody chose. The system tells only how many names a file has, not where they are, so zcage refuses harmless ones too. Some package managers, build caches and local Git clones make such files. A plain copy of the folder, made with `cp -r`, has none and is accepted.

**Published limit:** this relies on the file system's own count of names. If a file system reports fewer names than there are, as some network file systems and those run by an ordinary program may, zcage can't see the name outside and copies the file.

**Published limit:** a change is seen by the time that the kernel gives it. Up to Linux 6.12 that time comes from a clock with ticks of 1 to 10 milliseconds, so two changes in one tick can get the same time. zcage therefore looks again at what has only just changed, for up to three seconds in the whole copy, and then refuses with `Changed`. A file whose time lies further in the future is refused too, until it is changed again. This rests on the kernel's source: we ran it on Linux 7.0 only, which gives finer times. **It doesn't help** if the computer's clock is set back during the copy, if a network file system takes its times from another computer's clock, or if a file system rounds its times to something between a tick and a second. Then a file that somebody renames at the right moment can still count twice and hide its name outside.

### 2. The helper

**Recommendation: a socket-activated systemd service, one root instance for each launch.** It is not a setuid program or a `sudo` rule, because both inherit state from the caller: environment, descriptors, limits and terminal.

[The installed helper](zb-m1-helper.md) is the full design, with its threats. It lists where it differs from this section. The text here changes with the part that builds each difference.

- **Authentication.** The kernel gives the caller's user ID on the socket. Only members of a `zcage` group may connect. The list is root-owned.
- **Messages.** A closed set: `check` (facts that only root can see), `launch`, `list` and `cancel`. An unknown message or member ends the connection.
- **`launch` carries** the request ID, each decision's event ID, the profile, the policy revision, each grant's expiry, the name of an installed root image, the argument vector, limits, a time limit and then the input stream. It carries no host path, `runsc` flag, mount, spec or environment name. The argument vector runs inside the sandbox only. The helper checks each expiry against the current time, and an expired grant starts nothing.
- **Ceilings.** A root-owned file caps every limit. An order above a cap is refused, never lowered.
- **Repeats.** An order with a request ID that was already used is refused. The used IDs are kept where only root can write, so a new instance or a reboot does not forget them.
- **List and cancel** (SEC-PLAT-007) need no launcher. They matter when the program that started zcage is gone while the launcher still runs and the task goes on until its time limit: the user, or that program after a restart, can then list and stop it. A new instance answers from a root-owned record of running tasks and passes a cancel to the instance that holds the task. Neither needs the policy, settings or audit store to be readable. If that one does not act, its unit is stopped. A cancel is confirmed only as accepted, and the end is reported separately. Asking again changes nothing. For another user's launch, or an ID with no record, the answer is unknown and nothing more. **Published limit:** another program running as the same user can also stop these launches. It cannot start anything or widen access that way.
- **Groups.** The helper empties its supplementary groups just before it starts `runsc`. Before `start` it reads each sandbox process's groups and refuses a list that is not empty.
- **Identities.** Each running task gets its own range of host IDs, reserved at installation, for its writer and its file server. **Its Sentry does not use that range. With these settings the Sentries of all tasks share host user 65534**, as the [backend decision](../decisions/0001-linux-backend.md#host-identity-of-each-process) says. So the user does not separate them. What does is that each has its own namespaces and empty root and drops all capabilities after setup. P11 tests what an escaped one could reach.
- **Installation.** An administrator installs it once: binaries, `runsc`, root image and reviewed list in a root-owned folder, configuration in `/etc/zcage`, the units, the `zcage-audit` user, the group and the ID range. None of these can be changed without root. No test installs anything outside a disposable machine.

The helper does not call the core. A grant cannot leave the process that made it, and calling the core in the helper would put the policy, loader and resolver into root. So the helper acts on the launcher's order, and the launcher stays trusted for that link.

### 3. If zcage's own process dies

**Recommendation: the helper instance owns the time limit, and systemd stands behind it.**

| What dies | What happens |
| --- | --- |
| The program that called `zcage` | The launcher ignores the closed pipe, and the task goes on until its time limit |
| The launcher | The helper sees the socket close, stops the task and records why. A signal to `zcage` is a cancel |
| The helper instance | The unit's stop command kills the task's control group, deletes the sandbox and copies, and records `unresolved`, or `terminated` with exit status `unknown` once the sandbox is confirmed gone |
| The helper hangs | The unit's own maximum run time ends it, and the stop command runs |
| The collector | No new launch starts. Running tasks can still be cancelled. The helper keeps the outcome in a root-owned spool. A root unit, `zcage-spool.service`, starts whenever the collector does and delivers it under the same producer session and sequence |
| The host | A boot service removes what is left and records the outcomes, before the socket accepts a launch |

### 4. The audit store

**Recommendation: a collector service under its own user ID, with a store only that user can open.** The owner's ordinary identity cannot alter it. Root can.

- The collector takes each producer's identity from the kernel. It accepts intent, start, cancellation and outcome records from the helper only, and decisions and refusals from the launcher. Producers send typed messages in a closed format, which hold only what that producer may say. The collector builds each record from the message and its own facts, so identity, ingestion time and log position are never in the message. It checks an intent's policy revision and expiry against the decisions it names.
- **The collector has two sockets, and a role comes from the socket and the user together.** The helper's is root's, mode 0600, and the collector still checks that the peer is root. The launcher's is the `zcage` group's, mode 0660, and root is refused there, with a reason of its own. Each takes only its own messages. So reads are on the launcher's socket alone, and root cannot read through the collector: an administrator checks a copy. Only root can change the folder that holds the sockets. `zcage` itself refuses to run as root, before it asks for anything.
- It refuses an intent unless every decision it names is a grant, from the same user and for the same request. This is no boundary against a program running as the owner, which can send both. It stops mistakes and makes a skipped decision visible.
- It acknowledges a record only once it is on disk. The same event ID again from the same user is one event. Different content under it is a conflict, and both are kept. Event IDs and sessions belong to the user that sent them, so one user cannot disturb another's records.
- Each launcher run and each helper instance is a new producer that closes its own session. A session without its closing record, or an intent without an outcome, is reported as incomplete. The collector has a session of its own that spans many launches, and at its start it reports that the last one has no end.
- **Reads go through the collector, and nobody else opens the store's files.** Its socket has a closed set of read operations: the result for a request ID (`result`), which sessions are complete (`audit check`) and protected evidence (`audit read`). It takes the user from the kernel and answers only for that user's own records. It records every read of protected evidence, allowed or denied. `audit check` can also be pointed at a copy that an administrator made.
- **Records a user can cause are limited for each user.** Each protected read and each stop request makes a record, so a program running as the user could otherwise fill the store by asking again and again. Over the limit, a protected read is refused and a stop still works. Further requests that change nothing are counted, not recorded one by one. The collector keeps that count on disk, so a restart does not lose it. The room kept for containment records is never used up. **None of this is built before P10,** and [its design](zb-m1-users.md) says how. Each `result` that the collector refuses is a record, so until then anyone in the `zcage` group can ask for request IDs that nobody has used, fill the store and so stop every launch. A refused question ends its connection, which first keeps its place for 100 ms. That slows one user to about 80 such records a second, about 6 GB a day, and limits nothing. Records of refused launches are larger and have no such pause: about 120 GB a day on the disk that we measured.
- Protected evidence is encrypted (SEC-AUD-006), to protect a copy that leaves the store, such as a backup or a removed disk. The key is kept apart from the store, and only the collector can read it. The fields needed to check completeness stay clear. This does not protect against root, and we publish that. [Protected evidence](zb-m1-evidence.md) is the proposed full design, and lists where it differs.
- The collector links no schema checker: it is the one user that can alter the store, and it reads what any user in the group sends. The schema judges records in tests: CI runs every type of record that the collector builds through the checker in `schemas/audit/check`.
- The store is zcage's own append-only files, which [`zcage-audit-store`](../../crates/zcage-audit-store/README.md) writes and checks. A check of a copy needs only frames, sessions, sequences and event IDs, so `zcage audit check` can do it without a schema.
- The last schema change in ZB-M1 makes the version `zcage.audit/v1`. The changes are at least a trigger for a launcher that has gone, a record of a read, and an intent that names several decisions, so that one input's denial is not read as replacing another's grant.

**Published limit.** In a copy of a store, a cut at the end of one of the collector's sessions is not seen: the whole sessions after it can be removed and nothing shows. A cut inside a collector session removes that session's end, and is reported. A copy of a store that is still running looks the same, so it is never called complete. An older copy of the whole store is not seen either. Without an outside anchor none of this can be closed, and ZB-M1's check does not ask for one.

### 5. Where the core sits

**Recommendation: one new crate, `zcage-authorize`, is the only road from a request to a launch order.** It loads the owner's stores, resolves the resource, builds the request, calls `decide`, commits, and returns a `LaunchOrder`. Only its committer can make that type, and only from a grant for this request. The helper client accepts nothing else. Compile tests like those in [`seal.rs`](../../crates/zcage-policy/src/seal.rs) show that other code cannot build or change one. Every zcage crate in the launcher forbids unsafe code, and dependencies are pinned by `Cargo.lock`.

The limit of this: the helper accepts an order from any permitted user. A process running as the owner can therefore ask it for a sandbox without a decision. It gets no file it could not already read, in a tighter box than it has, and it could run the command without zcage anyway. The owner's policy binds workloads and callers that use `zcage`, as [GAP-01](../threat-model.md#gap-01) already says.

The owner's resource store maps names to directories, so a root authority exists only for a directory the owner chose. The core decides one resource at a time. So a launch with two inputs is two requests, decided and committed one after the other, with no change to the core. The profile says which inputs a launch must have. If a required one is denied, nothing starts. A denied optional one is left out.

A policy rule's subject is the profile. The preview ships one, `explorer`. A launch uses the profile that the owner's store gives. A caller or a repository file that names another is refused, even one that grants nothing more. The tests add a second, narrower fixture profile, so that the refusal is tested on a profile that exists. A repository file can otherwise only ask for less: fewer rights or tighter limits.

## gVisor settings

The helper builds the whole spec and every flag, so these are not settable by a caller. Each needs a test that fails if the setting is dropped.

| Setting | Closes |
| --- | --- |
| `--network=none`, never `do` or `--rootless` | GV1, GV2 |
| Cgroups enforced, a new path per task that must not exist, every limit read back before `start`, CPU limits during setup, swap equal to memory | GV3 to GV6, GV16 |
| A generated spec with no `dev.gvisor.*` annotation, `terminal` off | GV7, GV17 |
| `--overlay2=none`, read-only root, a sized `/tmp` | GV8, GV9 |
| `--oci-seccomp=true` with a profile, `--directfs=false`, `--platform=systrap`, `--host-uds=none`, `--host-fifo=none` | GV10, GV11, GV15 |
| `create` and `start` separately, never `wait` or `--no-root-container`. The status is asked on a connection opened before the start, with `--control-rpc-stop-timeout=15s` | GV12 |
| `RLIMIT_NPROC`, soft equal to hard | GV13 |
| No profiling, debug, strace or test flags | GV14 |
| Cleared environment, a digest check of `runsc` and every companion | GV18 |
| Empty supplementary groups | GV19 |
| `HOME` set in the spec | GV20 |
| A state folder for each task, and removal of the network namespace that `runsc` mounts there | GV21 |
| Wait until the file server and the Sentry have given up what they have to | GV22 |

**Setup time.** The limits of SEC-RES-001 cover the task and its descendants. So they are in force and read back before any workload instruction runs, and a test shows it. Setup is zcage's own work: the helper's unit limits it, and it is recorded separately.

## First slice

**Three pull requests.** S1 is two, so that what needs no root is reviewed by itself.

**S0, `zcage-authorize`.** It needs no root and no sandbox. It loads a fixture policy, builds the request, calls `decide`, commits and returns a `LaunchOrder`. Negative tests: a denying policy gives no order. Other code cannot build or change one. A grant for an earlier request, one that was never committed and one whose state has changed give no order.

**S1a, the parts that need no root.** The messages and the input stream, the writer, the spec and `runsc` flags with a test for each setting, the checks of the order and of the release's digests, the audit records, the probe program and the [list of sandbox cases](../../crates/zcage-helper/sandbox-cases.txt). It starts no sandbox, so it shows what `runsc` is told and not what `runsc` does. The tests for GV19 and for reading limits back (GV5) come with S1b, because they need root.

**S1b, the sandbox.** It adds the launcher as a library, the helper's steps as root in a test-only mode, a program that runs the listed cases, and the `sandbox` workflow. The `zcage` command comes later. What runs, on both Linux CPUs:

1. A test user owns a small folder. The launcher loads a fixture policy, asks the core, commits and streams the folder.
2. The helper, started with `sudo` by the test, makes the copies, verifies the pinned `runsc` and its companions, and builds the spec.
3. The sandbox runs the probe, a static program that is the whole root image. It reads the copies, then tries to write them and the root, to reach the network and to fork past the limit.
4. The launcher records the decision, and the helper the intent and the outcome, with the audit collector. No sandbox is created unless the collector has the intent. The test checks the stored records with the audit checker.
5. The test confirms that the original folder is unchanged and no mount, control group, process or state is left.

The helper listens on a socket for one launcher, serves it and ends. So it knows the caller's user from the kernel. An order whose time limit would end after its grant does is refused, before the copies are made and again just before the start.

Negative tests: a denying policy starts no sandbox. A `runsc` with one changed byte never runs. A missing `runsc` refuses, with no fallback. A file that only group 0 can read is refused, and every sandbox process has an empty group list. A trace of every open shows no task file opened with root's authority, including a launch that fails after the copies exist. A task that outlives its limit is killed.

The test-only mode is a build feature that no release has, and it refuses to run anywhere but a GitHub-hosted machine. Limits are CPU, memory, swap, process count and wall time, fixed in the profile. Inputs are folders and regular files. Everything else is refused.

**S0 and S1 together touch** SEC-POL-001, SEC-AUTH-005, SEC-GOV-005, SEC-ISO-001, SEC-ISO-002, SEC-ISO-003, SEC-ISO-005, SEC-FS-001, SEC-FS-002, SEC-NET-001, SEC-RES-001, SEC-RES-002, SEC-AUD-003, SEC-AUD-005, SEC-PLAT-003 and SEC-PLAT-004. S0 alone touches SEC-AUTH-005 and SEC-POL-001. **Neither meets any requirement in full.** In particular S1 authenticates no caller, has no installed helper, no audit identity, no reviewed seccomp allowlist, no disk I/O limit and no output cap, and it may report exit status as unknown.

**More limits of S1:**

- If the helper itself dies halfway, its mounts, control groups and processes stay. On GitHub's machines the job's time limit ends them and the machine is thrown away. P5 closes this.
- If the helper dies while a task runs, the launcher says within a few seconds that the result is unknown, and that some output may be missing. It never reports a success. But nothing ends the task then, until P5's units do.
- It refuses a request ID that the same user has used, as long as the launch's file is there. Nothing keeps those files across a new install yet. P5 closes this.
- Digests are checked before the first use, in a folder that only root can change. A change by root between the check and the use is not noticed. P6 decides whether to close this.
- A refusal before the intent record is reported to the launcher and not recorded.
- A decision record says what the launcher said. The helper cannot check it.
- The trace covers opens of files in memory, where the tests keep the originals and the copies. It does not cover other ways to reach a file, such as an access check or reading a link. The kernel can skip a single open without telling anyone, and the controls would not show it.
- Processes are read at two moments: just before the start, and once while a task runs. So a process or a change of rights in between is not seen. The [backend decision](../decisions/0001-linux-backend.md#blocking-gap-runtime-and-gofer-privileges) asks for a check from the helper's first action to the end of teardown before a configuration counts as evaluated. P5 brings it.
- S1 alone can miss the exit status of a task that ends at once. The result is then `unknown`. P2 closes this.

**They do not touch** SEC-GOV-004, SEC-GOV-006, SEC-POL-004, SEC-CFG-001, SEC-CFG-002, SEC-AUTH-002, SEC-ISO-004, SEC-RES-004, SEC-AUD-002, SEC-AUD-004, SEC-AUD-006, SEC-AUD-008, SEC-OUT-002, SEC-PLAT-002, SEC-PLAT-006 and SEC-PLAT-007.

## Order after the first slice

One pull request each, except S1, which is two. S0 and S1 are the first slice.

| Piece | Needs | Proves | Negative tests |
| --- | --- | --- | --- |
| **P1.** Say what may be added to the policy and request formats without a new version | None | No matrix case | Documents only. Existing refusals of unknown members stay |
| **P2.** Exit status that survives a short task. The helper opens a connection to the sandbox before the start and [asks on it](../decisions/0001-linux-backend.md#observation-coverage). If that fails its tests: an idle first process with `runsc exec`, with every GV setting rechecked. A second container under `--no-root-container` is out, because its file server could not be checked before the start (GV22) | S1 | No matrix case by itself. P8 depends on it | A task that ends at once, with a helper that asks 10 seconds late on purpose, and 1,000 times on both CPUs, with no unknown status. A killed Sentry gives unknown, never success. So does every answer that is not whole and valid. For the fallback also: a workload that kills or imitates the first process gains no false success. If neither way keeps the status, the piece stops and goes back to the squad lead. SEC-PLAT-006 is not weakened |
| **P3.** Copies in full: links, hard links, special files, mounts, caps, changing inputs | S1 | SEC-PLAT-004, SEC-FS-001 | Each row of the table above. A link out of scope, another alias (a hard link to a file outside), a path swapped between check and open, and the granted folder swapped before the copy. A hostile stream with `..`, an absolute name, or a link followed by a child. A held writable handle makes the remount fail. Writes to scratch succeed up to its size and fail past it |
| **P4.** Audit collector, store and completeness check | S1 | SEC-AUD-002, SEC-AUD-004, SEC-AUD-005, SEC-AUD-008, SEC-CFG-002 | The owner and the workload cannot alter the store. A duplicate is one event. A gap, a removed closing record and a removed tail are reported. An unknown format is left unchanged and nothing starts. Sink loss before and after dispatch. Conflicting fixture metadata leaves the trusted fields unchanged and reported intent labelled. A producer stopped without a clean close leaves its session incomplete. Another user's read is refused and recorded. An intent with no allowing decision, or one from another user or for another request, is refused. **Published limits:** the identities that can still alter the store (root, and groups or capabilities equal to it), and that a cut at the end of a collector session, and an older copy of the whole store, leave no trace |
| **P5.** Installed helper: socket, caller checks, units, ID ranges, crash and boot cleanup, which also has to find the mounts of GV21. **Separate security review** | S1, P4 | SEC-ISO-005, SEC-AUTH-002, SEC-FS-002, SEC-AUD-005 | An unlisted user and the workload are refused. An unknown message, a path, an extra member. Non-root cannot write binaries or configuration. Kill the launcher, the helper and the collector. When the helper is killed, the launcher reports the loss within a limited time. Simulated restart. Trace of opens. Trace of every process and every change of rights, from the helper's first action to the end of teardown. Two sessions with the same name are told apart. A request ID used before is refused. A list and a stop after the program that started zcage is gone, with the launcher still running. A stop by another user and for an ID without a record answers unknown and stops nothing. A repeated stop changes nothing |
| **P6.** Preflight, backend selector, reviewed artifact list, preview root image | P5 | SEC-PLAT-002, SEC-PLAT-003, SEC-ISO-001, SEC-GOV-005 | A dependency whose digest differs from its pin fails the build. A kernel that refuses `noswap` is refused by that name. The helper's `check` operation tries the mount in a mount namespace of its own. Without the helper, `noswap` is "not checked" and the profile is `unknown`, never `available`. Passing is no claim that an untested system is supported. For `runsc` and the image on both CPUs: altered, unlisted publisher, withdrawn, below minimum, replaced after verification, wrong CPU. A missing controller or backend refuses with its name and starts nothing |
| **P7.** Owner's stores, profiles, settings and `zcage settings`. [Several inputs](zb-m1-inputs.md) | P4, P5 | SEC-POL-004, SEC-POL-001, SEC-CFG-001, SEC-CFG-002, SEC-AUTH-005 | A repository file narrows the ceiling, and neither it nor a caller can widen it or choose a wider profile. A caller's different profile with no extra rights is refused. Each rejected policy fixture starts nothing, and the valid one's revision is recorded and matches the policy used. Another user and the workload cannot write the store. An unknown format is refused unchanged, with no default or older copy. A resource that contains a zcage store is refused. A settings marker outside the grant never shows. For SEC-AUTH-005, every mount, handle, device and channel of a launched workload matches its grant. With two inputs and `read` removed from one, the workload runs and cannot reach it. A denial starts nothing. A grant from an earlier request and one never committed are refused |
| **P8.** Report channel, `zcage result`, `capabilities`, `list` and `stop` | P2, P4, P6, P7 | SEC-PLAT-006, SEC-PLAT-007, SEC-AUD-003, SEC-CFG-002 | The matrix row for SEC-PLAT-006: a forged refusal, a killed launcher, a closed channel, another user's ID, an unchecked prerequisite. For SEC-PLAT-007: a list shows only one's own running launches, a stop is confirmed only as accepted with the end reported separately, and another user, an ID without a record and a repeated stop behave as in P5. For SEC-AUD-003: successful, denied, signalled and interrupted commands, compared with an outside observer, with coverage labels checked. For SEC-CFG-002: each store newer and, separately, unreadable, with a valid older copy beside it, on read, write and launch, with preflight naming it. A store made unknown while a task runs still lets the task be cancelled and stopped. Each sample reads as expected: an extra field changes nothing, and an unknown type or value is never a success, a refusal or `available`. `capabilities` starts nothing |
| **P9.** Safe display of output | S1 | SEC-OUT-002 | Cursor, title, clipboard and link sequences, bidirectional and invisible characters, a forged zcage message. Ordinary text in several scripts stays readable |
| **P12.** Protected evidence: encryption, `audit read`, access log, retention | P4 | SEC-AUD-006 | Synthetic secrets are redacted. An allowed read and a denied read both work as intended and are both recorded. Expired records go. A copy of the store without the key shows no protected content, and only the collector can read the key. Publish that root can |
| **P10.** All limits and shared capacity | P4, P5, P12 | SEC-RES-001, SEC-RES-002, SEC-RES-004 | Each quota against outside counters, output cap, fork and thread floods, task count and combined reservation over the ceiling, one task over its audit quota, filled by a test producer through the real collector, with room kept for containment records. One user's repeated protected reads and stop requests pass the limit: reads are refused, a stop still works and containment room remains. The count of further requests survives a restart of the collector. Oversized policy and request. A limit missing or different when read back means no workload instruction runs |
| **P11.** Explorer's [seccomp allowlist](zb-m1-calls.md), isolation between tasks and the network checks | P5 | SEC-ISO-003, SEC-ISO-004, SEC-ISO-002, SEC-NET-001 | A disallowed call fails in parent and child. Two tasks see no marker of each other. What a Sentry that escaped could reach of another task, since they share a host user. Host-only markers never appear. IPv4, IPv6 and DNS fixtures see no traffic. Publish the side-channel limit and the host settings that reduce it |
| **P13.** Run every ZB-M1 check on each configuration and record the results | All above | SEC-PLAT-003 (the repeat on each CPU) | The matrix rows as written |
| **P14.** Before the first public release | P13 | SEC-GOV-004, SEC-GOV-005, SEC-GOV-006 | The matrix rows: unapproved changes to each protected surface cannot merge. A rebuild from the record matches, and fails with an input removed. The release traces to its published provenance (SEC-GOV-005) |

P2, P3, P4 and P9 can run side by side after S1.

## What proves each matrix row

Each case of each row, and the piece that proves it. S0 and S1 show some cases earlier. P13 runs them all again on each configuration.

| Row | Cases and the piece that proves them |
| --- | --- |
| SEC-GOV-004 | **P14:** a change to any of the six protected surfaces cannot merge without the proof owner. Contributor and agent test identities cannot approve their own change, alter the rules or merge. Permission records show that neither can reach a credential that could. The ZB-M0 list and its check are repeated |
| SEC-GOV-005 | **P6:** altered, unlisted, withdrawn and too old files, binary and image, on both CPUs. A file replaced after the check never runs. A dependency with the wrong digest fails the build. **P14:** a release traces to its source and toolchain |
| SEC-GOV-006 | **P14:** a clean rebuild matches, with differences explained. A record with an input removed is incomplete. One changed byte fails |
| SEC-POL-001 | **P7:** the valid fixture starts a workload and its revision is recorded. Each rejected one starts nothing |
| SEC-POL-004 | **P7:** a repository file narrows access. Wider access or a wider profile from a file or caller has no effect. A caller's other profile with no extra rights is refused. The workload and other host users cannot write the store. The recorded digest matches |
| SEC-CFG-001 | **P7:** the documented order decides, and the report names the source, down to the default. A tighter limit applies and a looser one does not. A marker outside the grant never shows |
| SEC-CFG-002 | **P4** (audit) and **P7** (policy, settings): a known version loads and launches. A newer and an unreadable store, each with an older copy beside it, refuse read, write and launch and keep their bytes. **P8:** preflight names the store. With a store unknown during a task, cancel and stop still work |
| SEC-AUTH-002 | **P5:** two sessions with the same name are attributed by the host's binding |
| SEC-AUTH-005 | **S0:** a grant for an earlier request, or never committed, is refused. **P7:** mounts, handles, devices and channels match the grant. With `read` removed from one of two inputs, the workload runs without it. A denial starts nothing |
| SEC-ISO-001 | **P6:** the backend's identity is checked from outside. With it disabled, no workload process starts |
| SEC-ISO-002 | **P11:** host-only markers are absent from environment, open handles, devices and mounts |
| SEC-ISO-003 | **P11:** effective settings of parent and child. An allowed call works and a disallowed one fails |
| SEC-ISO-004 | **P11:** two concurrent tasks see their own markers and nothing of each other. The side-channel limit and the settings that reduce it are published |
| SEC-ISO-005 | **P5:** the workload and unlisted users are refused. An unknown operation, a path and an extra option do nothing. Binaries and configuration cannot be written. A readable file arrives and an unreadable one is refused. Opens are traced in both, and in a later failure. A run on main is never started again, because GitHub then lists only the new attempt's evidence. A second run is a new one, and a failed one keeps its evidence. The separate review is linked |
| SEC-FS-001 | **P3:** source writes fail, scratch writes succeed up to the cap, host files are unchanged |
| SEC-FS-002 | **P5:** after every exit path and a simulated restart, the next task recovers no file or handle. A real restart cannot be shown on hosted machines |
| SEC-NET-001 | **P11:** IPv4, IPv6 and DNS fixtures receive nothing |
| SEC-OUT-002 | **P9:** control, link, bidirectional and invisible sequences reach the terminal inactive. A forged zcage message is shown as the workload's. Ordinary text in several scripts is readable |
| SEC-RES-001 | **P10:** each quota against outside counters |
| SEC-RES-002 | **P10:** a timed task with children and capped output: completion reason, empty process group, resources released |
| SEC-RES-004 | **P10:** a task over its audit quota ends, the other finishes and containment is recorded. A test producer fills the quota through the real collector, and the result says the workload could not cause those records itself. ZB-M3 repeats this with a broker. Past the per-user limit, protected reads are refused and a stop still works. The task-count and combined ceilings refuse without shrinking running reservations. An oversized policy and request are refused before evaluation |
| SEC-AUD-002 | **P4:** conflicting metadata leaves trusted fields unchanged and reported intent labelled |
| SEC-AUD-003 | **P8:** successful, denied, signalled and interrupted commands match an outside observer, with correct coverage labels |
| SEC-AUD-004 | **P4:** the workload and the owner cannot alter the store. A duplicate is one event. A missing sequence is reported. The identities that can alter it are listed |
| SEC-AUD-005 | **P4:** with the sink lost before dispatch, nothing starts. **P5:** lost after dispatch, the task can still be stopped and its outcome is explicitly unresolved until delivered |
| SEC-AUD-006 | **P12:** secrets and source text are redacted. Reads are allowed, denied and recorded as intended. Records expire |
| SEC-AUD-008 | **P4:** an intact session is complete. With the closing record removed, the last records removed, or a producer stopped uncleanly, it is incomplete |
| SEC-PLAT-002 | **P6:** a permitted profile runs on both CPUs. With a required facility removed, the refusal names it, no marker appears and nothing runs on the host |
| SEC-PLAT-003 | **P6:** a mismatched image is refused before guest code runs. **P13:** isolation, network, quota, audit and cleanup checks on both CPUs |
| SEC-PLAT-004 | **P3:** an allowed file opens. A link, another alias and a path replaced between check and open are denied. Resolved identity is compared with the grant |
| SEC-PLAT-006 | **P8:** a forged refusal changes nothing and the channel is closed to the workload. A removed backend is refused by name. A killed zcage, before or after `going ahead`, is unresolved. A channel closed before it starts nothing, and closed after keeps the audit. A lost exit status is unknown (with P2). A later query by ID matches the audit. Another user or a missing ID gets unknown. Missing and unchecked prerequisites are both named, and nothing starts |
| SEC-PLAT-007 | **P8:** each user lists only their own. Another's launch and a missing ID answer unknown alike, and the launch runs on. A stop leaves the others. A launch whose starter was killed is listed and stopped. Each stop gives reason, empty group and released resources. A delayed end answers only accepted. A repeated stop changes nothing |

## Testing

| Where | What | Rights |
| --- | --- | --- |
| Every host, existing workflows | Core, loader, decoder, authorize, spec building, stream parsing, record building, display. On macOS and Windows, that a launch is refused as unsupported | None |
| A new workflow on `ubuntu-24.04` and `ubuntu-24.04-arm` | Everything that needs `runsc`, mounts, control groups or services | `sudo` on the disposable machine, a read-only token, no secrets |

- Linux-only code is compiled for Linux only, so the workspace still builds on all four hosts.
- A sandbox test that cannot run must fail, not skip. The workflow counts the cases it expects.
- The workflow downloads gVisor by pinned release and checks every digest before root runs anything.
- Each run keeps its evidence as the proof gate does, with the commit, CPU, kernel, `runsc` digest and results.
- Adding the workflow to the required checks is a change to the branch rules, made by the squad lead.

**What hosted machines cannot show:** other kernels and distributions, a real reboot, hosts with other security modules or without systemd, behaviour under real desktop load, hardware side channels and resistance to escape. A result there supports that configuration only.

## Open problems

- **Disk I/O.** Inputs and scratch are in memory, so the limit applies to reading the root image. The test must use a case that reaches the disk.
- **Memory.** Copies occupy memory for the whole task. The preview therefore suits small projects. A disk-backed copy is later work.
- **Profile names.** This plan uses `explorer`. Whether `readonly` is an alias is still to be settled.

# ZB-M1 build plan

**23 December 2026 · Proposed · Nothing here is built or verified** · [Milestones](../milestones.md) · [Verification matrix](../verification-matrix.md) · [Requirements](../requirements.md) · [Backend decision](../decisions/0001-linux-backend.md)

This plan says what zcage builds for ZB-M1, in which order, and how each of the 31 requirements is proved. It assumes gVisor with a small root helper, and a sandbox that gets copies of its inputs. The [trial results](https://github.com/zestfuldevelopment/zcage/pull/35) and settings GV19 and GV20 are still in review.

## Summary

- **Shape.** An unprivileged launcher asks the proved core for a grant. A root helper, one instance per task, runs the sandbox. A collector under its own user ID keeps the audit store.
- **First slice.** One read-only task on GitHub's machines, with copies, no network, limits, audit records and cleanup. It is a test build that cannot be installed.
- **Largest risk: exit status.** With the settings chosen today, a short task's exit status can be lost, so a caller could not tell a passing test from a failing one. This is settled right after the first slice.
- **Proof.** Unit tests on every host, and sandbox tests as root only on GitHub's disposable machines.

## Parts

| Part | Trusted for | Runs as | Interface | Left out on purpose |
| --- | --- | --- | --- | --- |
| Launcher, `zcage` | Choosing inputs, asking the core, committing the grant, reading inputs, showing output | The caller | Command line, and a report channel | A daemon, detached tasks, network, writable workspaces |
| Policy core, `zcage-policy` | The decision | Inside the launcher | `decide` | No change for ZB-M1 |
| Helper, `zcage-helper` | Isolation, limits, teardown, launch records | Root | A local socket and a closed list of messages | Policy, paths or options from the caller |
| Execution observer | Saying how a sandbox started and ended | Part of each helper instance | Records to the collector | Trace points inside the sandbox |
| Sandbox, `runsc` and its file server | Containing the workload | See the [backend decision](../decisions/0001-linux-backend.md#host-identity-of-each-process) | A spec and flags that the helper builds | `do`, `--rootless`, networking, debug logs, trace points |
| Audit collector and store | Keeping records, stamping identity, showing what is missing | A system user, `zcage-audit` | A local socket | Remote storage, signatures, search |
| Policy, resource and settings stores | What the owner allows | Files the owner writes | Versioned files outside every workspace | Editing commands. Rollback refusal (ZB-M3) |
| Report channel | Telling the caller how the launch went | Written by the launcher | A file descriptor the caller opens | Anything the workload can write to |
| Read-only commands | Answering without starting a workload | The caller | `zcage profiles`, `result`, `settings`, `audit check` | Listing and stopping launches. SEC-PLAT-007 would add them. It is optional and not approved |

One launch goes like this.

1. The launcher loads the owner's policy, opens the named resource and asks the core. A denial is recorded and ends here.
2. It commits the grant, connects to the helper and sends a launch order, then a stream of the input files that it read itself.
3. The helper checks the caller and the order, writes the copies without privilege, and verifies `runsc` and the root image.
4. The helper sends the intent record and waits for the collector to say it is durable. Then it creates the sandbox, reads back every limit and starts it.
5. The helper passes the read ends of the output pipes to the launcher. No workload byte passes through root.
6. The helper waits, enforces the time limit, records the outcome, deletes the sandbox and unmounts the copies.

## Hard design questions

### 1. How copies are made

**Recommendation: the launcher reads, an unprivileged writer writes, and the copies sit on a per-task filesystem in memory that is then made read-only.**

1. The launcher opens the resource's directory once and walks it from that handle. It never follows a link or crosses a mount point (`openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_XDEV`). It sends each entry over the helper's socket.
2. The helper mounts a `tmpfs` for the task, with `size`, `nr_inodes` and `noswap`, inside a folder that only root and the file server's group can enter. The mount belongs to a user ID that nothing else uses.
3. A child of the helper moves into the mount, then drops to that user ID with no groups, and writes the entries. So no process has to open the folder as root. It creates each entry anew and follows no link. Files and folders end up readable by all and writable by none.
4. After the child exits, the helper remounts the filesystem read-only. We expect the kernel to refuse if any file is still open for writing. A test must show it.
5. Teardown unmounts the filesystem, which deletes the copies.

Root never creates, opens or lists a task file, as SEC-ISO-005 and the condition on `runsc` require. This changes one step of the design recorded in [pull request 35](https://github.com/zestfuldevelopment/zcage/pull/35): the copies are not owned by root, because changing their owner would make root walk the tree. Nobody but root can change them all the same. The record needs that edit.

| Input | Treatment |
| --- | --- |
| Folder | Copied. Entry count and depth are capped |
| Symbolic link | Copied as a link, never followed. It resolves inside the sandbox only |
| Hard link | Each name is copied as its own file and counted each time |
| Socket, pipe or device | The launch is refused and the entry is named. Nothing is left out silently |
| Mount point inside the tree | Refused |
| Unreadable to the caller | Refused |
| Too large | Refused before the helper is asked, and again by the helper. The preview's cap is set by the profile and limited by the helper's configuration |
| Changes while copied | The launcher compares size, times and inode before and after each file, and refuses on a difference |

A copy is not a snapshot of one instant. A change that leaves every file's own facts alone, such as a rename between two reads, can give a mix. Records say `not_observed` for the snapshot until ZB-M2 defines a digest rule.

### 2. The helper

**Recommendation: a socket-activated systemd service, one root instance for each launch.** It is not a setuid program or a `sudo` rule, because both inherit state from the caller: environment, descriptors, limits and terminal.

- **Authentication.** The kernel gives the caller's user ID on the socket. Only members of a `zcage` group may connect. The list is root-owned.
- **Messages.** A closed set: `check` (facts that only root can see), `launch` and `cancel`. An unknown message or member ends the connection.
- **`launch` carries** the request ID, the decision's event ID, the name of an installed root image, the argument vector, limits, a time limit and then the input stream. It carries no host path, `runsc` flag, mount, spec or environment name. The argument vector runs inside the sandbox only.
- **Ceilings.** A root-owned file caps every limit. An order above a cap is refused, never lowered.
- **Cancel** works by request ID, for the user who launched. Repeating it changes nothing.
- **Groups.** The helper empties its supplementary groups just before it starts `runsc`. Before `start` it reads each sandbox process's groups and refuses a list that is not empty.
- **Identities.** Each running task gets its own range of host IDs, reserved at installation, so two sandboxes never share a user.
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
| The collector | No new launch starts. Running tasks can still be cancelled. The helper keeps the outcome in a root-owned spool and delivers it later |
| The host | A boot service removes what is left and records the outcomes, before the socket accepts a launch |

### 4. The audit store

**Recommendation: a collector service under its own user ID, with a store only that user can open.** The owner's ordinary identity cannot alter it. Root can.

- The collector takes each producer's identity from the kernel. It accepts intent, start, cancellation and outcome records from the helper only, and decisions and refusals from the launcher. It stamps identity, ingestion time and log position itself.
- It acknowledges a record only once it is on disk. The same event ID again is one event. Different content under it is a conflict, and both are kept.
- Each launcher run and each helper instance is a new producer that closes its own session. So no producer lives long enough to hide its last records: a session without its closing record, or an intent without an outcome, is reported as incomplete.
- The checks now in `schemas/audit/check` move into a library that the collector and `zcage audit check` both use.
- Schema changes, such as a trigger for a launcher that has gone, land before the first writer makes the version `zcage.audit/v1`.

Removing a whole newest session from a copy of the store leaves no trace without an outside anchor. ZB-M1's check does not ask for one.

### 5. Where the core sits

**Recommendation: one new crate, `zcage-authorize`, is the only road from a request to a launch order.** It loads the owner's stores, resolves the resource, builds the request, calls `decide`, commits, and returns a `LaunchOrder`. Only its committer can make that type, and only from a grant for this request. The helper client accepts nothing else. Compile tests like those in [`seal.rs`](../../crates/zcage-policy/src/seal.rs) show that other code cannot build or change one. Every zcage crate in the launcher forbids unsafe code, and dependencies are pinned by `Cargo.lock`.

The limit of this: the helper accepts an order from any permitted user. A process running as the owner can therefore ask it for a sandbox without a decision. It gets no file it could not already read, in a tighter box than it has, and it could run the command without zcage anyway. The owner's policy binds workloads and callers that use `zcage`, as [GAP-01](../threat-model.md#gap-01) already says.

The owner's resource store maps names to directories, so a root authority exists only for a directory the owner chose. A policy rule's subject is the profile. The preview has one profile, `explorer`, and refuses other names.

## gVisor settings

The helper builds the whole spec and every flag, so these are not settable by a caller. Each needs a test that fails if the setting is dropped.

| Setting | Closes |
| --- | --- |
| `--network=none`, never `do` or `--rootless` | GV1, GV2 |
| Cgroups enforced, a new path per task that must not exist, every limit read back before `start`, CPU limits during setup, swap equal to memory | GV3 to GV6, GV16 |
| A generated spec with no `dev.gvisor.*` annotation, `terminal` off | GV7, GV17 |
| `--overlay2=none`, read-only root, a sized `/tmp` | GV8, GV9 |
| `--oci-seccomp=true` with a profile, `--directfs=false`, `--platform=systrap`, `--host-uds=none`, `--host-fifo=none` | GV10, GV11, GV15 |
| `create`, `start` and `wait` separately, never `--no-root-container` until piece P2 settles it | GV12 |
| `RLIMIT_NPROC`, soft equal to hard | GV13 |
| No profiling, debug, strace or test flags | GV14 |
| Cleared environment, a digest check of `runsc` and every companion | GV18 |
| Empty supplementary groups | GV19 |
| `HOME` set in the spec | GV20 |

## First slice

**One pull request.** It adds `zcage-authorize`, a Linux sandbox crate, a test-only helper mode, a probe program and the sandbox workflow.

What runs, on both Linux CPUs:

1. A test user owns a small folder. `zcage` loads a fixture policy, asks the core, commits and streams the folder.
2. The helper, started with `sudo` by the test, makes the copies, verifies the pinned `runsc` and its companions, and builds the spec.
3. The sandbox runs the probe, a static program that is the whole root image. It reads the copies, then tries to write them and the root, to reach the network and to fork past the limit.
4. The helper appends a decision, an intent and an outcome record to a root-owned file, flushing the intent before `create`. The test checks them with the audit checker.
5. The test confirms that the original folder is unchanged and no mount, control group, process or state is left.

Negative tests: a denying policy starts no sandbox. A `runsc` with one changed byte never runs. A missing `runsc` refuses, with no fallback. A file that only group 0 can read is refused, and every sandbox process has an empty group list. A trace of every open shows no task file opened with root's authority, including a launch that fails after the copies exist. A task that outlives its limit is killed.

The test-only mode is a build feature that no release has, and it refuses to run anywhere but a GitHub-hosted machine. Limits are CPU, memory, swap, process count and wall time, fixed in the profile. Inputs are folders and regular files. Everything else is refused.

**It touches** SEC-POL-001, SEC-AUTH-005, SEC-GOV-005, SEC-ISO-001, SEC-ISO-002, SEC-ISO-003, SEC-ISO-005, SEC-FS-001, SEC-FS-002, SEC-NET-001, SEC-RES-001, SEC-RES-002, SEC-AUD-003, SEC-AUD-005, SEC-PLAT-003 and SEC-PLAT-004. **It meets none of them in full.** In particular it authenticates no caller, has no installed helper, no audit identity, no reviewed seccomp allowlist, no disk I/O limit and no output cap, and it may report exit status as unknown.

**It does not touch** SEC-GOV-004, SEC-GOV-006, SEC-POL-004, SEC-CFG-001, SEC-CFG-002, SEC-AUTH-002, SEC-ISO-004, SEC-RES-004, SEC-AUD-002, SEC-AUD-004, SEC-AUD-006, SEC-AUD-008, SEC-OUT-002, SEC-PLAT-002 and SEC-PLAT-006.

If the diff is too large to review well, split off `zcage-authorize` as its own pull request first. It needs no sandbox.

## Order after the first slice

One pull request each. S1 is the first slice.

| Piece | Needs | Proves | Negative tests |
| --- | --- | --- | --- |
| **P1.** Say what may be added to the policy and request formats without a new version | None | SEC-CFG-002 (part) | Documents only. Existing refusals of unknown members stay |
| **P2.** Exit status that survives a short task. Try a second container under `--no-root-container`, and an idle first process with `runsc exec`. Recheck every GV setting for the one chosen | S1 | SEC-AUD-003, SEC-PLAT-006 | A task that ends at once, many times on both CPUs, with no unknown status. A killed Sentry gives unknown, never success. A workload that kills or imitates the first process gains no false success |
| **P3.** Copies in full: links, hard links, special files, mounts, caps, changing inputs | S1 | SEC-PLAT-004, SEC-FS-001, SEC-ISO-002, SEC-RES-004 (input size) | Each row of the table above. A link out of scope, another alias, a path swapped between check and open. A hostile stream with `..`, an absolute name, or a link followed by a child. A held writable handle makes the remount fail |
| **P4.** Audit collector, store and completeness check | S1 | SEC-AUD-002, SEC-AUD-004, SEC-AUD-005, SEC-AUD-008, SEC-CFG-002 (audit) | The owner and the workload cannot alter the store. A duplicate is one event. A gap, a removed closing record and a removed tail are reported. An unknown format is left unchanged and nothing starts. Sink loss before and after dispatch |
| **P5.** Installed helper: socket, caller checks, units, ID ranges, crash and boot cleanup. **Separate security review** | S1, P4 | SEC-ISO-005, SEC-AUTH-002, SEC-FS-002, SEC-RES-002 | An unlisted user and the workload are refused. An unknown message, a path, an extra member. Non-root cannot write binaries or configuration. Kill the launcher, the helper and the collector. Simulated restart. Trace of opens. Two sessions with the same name are told apart |
| **P6.** Preflight, backend selector, reviewed artifact list, preview root image | P5 | SEC-PLAT-002, SEC-PLAT-003, SEC-ISO-001, SEC-GOV-005 | For `runsc` and the image on both CPUs: altered, unlisted publisher, withdrawn, below minimum, replaced after verification, wrong CPU. A missing controller or backend refuses with its name and starts nothing |
| **P7.** Owner's stores, profiles, settings and `zcage settings` | S1 | SEC-POL-004, SEC-POL-001, SEC-CFG-001, SEC-CFG-002 (policy, settings), SEC-AUTH-005 | A repository file and a caller cannot widen. Another user and the workload cannot write the store. An unknown format is refused unchanged, with no default or older copy. A resource that contains a zcage store is refused. A settings marker outside the grant never shows |
| **P8.** Report channel, `zcage result` and `zcage profiles` | P2, P4, P6 | SEC-PLAT-006, SEC-PLAT-002 | The matrix row for SEC-PLAT-006: a forged refusal, a killed launcher, a closed channel, another user's ID, an unchecked prerequisite |
| **P9.** Safe display of output | S1 | SEC-OUT-002 | Cursor, title, clipboard and link sequences, bidirectional and invisible characters, a forged zcage message |
| **P10.** All limits and shared capacity | P4, P5 | SEC-RES-001, SEC-RES-002, SEC-RES-004 | Each quota against outside counters, output cap, fork and thread floods, task count and combined reservation over the ceiling, one task over its audit quota with room kept for containment records, oversized policy and request |
| **P11.** Explorer's seccomp allowlist, isolation between tasks and the network checks | P5 | SEC-ISO-003, SEC-ISO-004, SEC-ISO-002, SEC-NET-001 | A disallowed call fails in parent and child. Two tasks see no marker of each other. Host-only markers never appear. IPv4, IPv6 and DNS fixtures see no traffic. Publish the side-channel limit |
| **P12.** Protected evidence: encryption, read access, access log, retention | P4 | SEC-AUD-006 | Synthetic secrets are redacted, a denied read is logged, expired records go |
| **P13.** Run every ZB-M1 check on each configuration and record the results | All above | All 31 except SEC-GOV-004 and SEC-GOV-006 | The matrix rows as written |
| **P14.** Before the first public release | P13 | SEC-GOV-004, SEC-GOV-006 | The matrix rows: unapproved changes to each protected surface cannot merge. A rebuild from the record matches, and fails with an input removed. The release traces to its published provenance (SEC-GOV-005) |

P2, P3, P4, P7 and P9 can run side by side after S1.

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

- **SEC-AUD-006 and encryption.** On one computer, a key that the collector can read protects copies of the store, not the store from root. The requirement does not say what the encryption is for. P12 needs that answered.
- **SEC-RES-001 and setup time.** CPU used before the task's control group exists is outside its limit (GV6). The plan bounds it with the helper's own unit and records it. Whether that satisfies the requirement is open.
- **Disk I/O.** Inputs and scratch are in memory, so the limit applies to reading the root image. The test must use a case that reaches the disk.
- **Memory.** Copies occupy memory for the whole task. The preview therefore suits small projects. A disk-backed copy is later work.
- **Profile names.** This plan uses `explorer`. Whether `readonly` is an alias is still to be settled.

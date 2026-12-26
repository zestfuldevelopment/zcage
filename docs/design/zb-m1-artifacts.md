# Preflight, checked files, the root image and the installation

**Status:** design of P6 (ZCAG-76). **Built so far:** P6-1, which is the [list of files](#3-the-list-of-files) and the comparison of two builds, the [first half of P6-2](#what-of-this-is-built) (ZCAG-78), and the [image's files with their builder](#how-the-image-is-made) (ZCAG-79). Nothing else is. It touches SEC-PLAT-002, SEC-PLAT-003, SEC-ISO-001 and SEC-GOV-005, which stay Pending until P13. It adds to [the installer in the helper's design](zb-m1-helper.md#the-installer), and says where it differs.

"Read" marks what was found in the source of gVisor `release-20261222.0`. "Measured" marks what was counted on this image's files without running them. Nothing here was tried as root.

## What changes for people who use zcage

- **zcage runs only on systems that it was tested on.** On any other kernel series, or with other gVisor files, it refuses and says why. At first this means Linux 7.0 on x86-64 and ARM64.
- **A task finds a small set of tools:** `bash`, `sh`, the usual file and text commands, `grep`, `rg`, `sed`, `awk`, `find`, `diff`, `jq`, `patch`, `tar`, `gzip` and `less`. It has no `git`, Python, Node, Perl or compiler yet.
- **Before a launch, zcage names everything that is missing,** not only the first thing. What it could not check is named too, and never counts as fine.
- **An administrator installs zcage** and decides who may use it. The administrator also fetches gVisor and the tools from their publishers. zcage hands out neither.
- **A new gVisor comes only with a new zcage.** An update is an uninstall that keeps the records, and then an install. No launch may run meanwhile.
- **An uninstall keeps the records,** unless it is told to remove everything.

## 1. Preflight

**One function in the helper looks at everything.** The question `check` and every launch use the same one, so their answers can't differ. A launch calls it before it makes a file, takes a slot or asks for input. It goes through all conditions and does not stop at the first that fails.

| Answer | When |
| --- | --- |
| `available` | Every condition was looked at and holds |
| `refused` | At least one does not hold. All of those are named, and also all that could not be checked |
| `unknown` | None is known to fail, but at least one could not be checked. Also whenever the helper can't be reached |

A launch needs `available`. With either of the others nothing starts.

`available` says what was true at that moment. It is no promise for the launch, which looks again. It is also no statement about a system that was never tested.

**What `zcage` checks without the helper**

| Condition | Name of the refusal |
| --- | --- |
| Linux, and a CPU that this program was built for | `platform_unsupported` |
| Not root, and exactly one entry for the user in `/etc/passwd` | As in [the stores](zb-m1-stores.md) |
| The four stores can be read, and the profile asks only for what the helper can enforce | As in the stores |
| The helper's socket is there | `helper_missing` |
| The kernel lets this user connect | `not_a_member` |

If one of the last two fails, it is named and everything in the next table is "not checked". The answer is `unknown`, as the [plan](zb-m1-plan.md) wants it, and a launch is refused with that name.

**What only the helper can check**

| Condition | How | Name |
| --- | --- | --- |
| A filesystem in memory that never swaps | It mounts one with `noswap` in its own mount namespace and removes it. A version number is no test | `noswap` |
| Control groups | Only version 2 at `/sys/fs/cgroup`. `cpu`, `memory` and `pids` are handed to its unit. It makes a group below its own, sets each limit, reads it back and removes the group. `memory.swap.max` and `cgroup.kill` are there | `control_groups`, with the controller |
| Namespaces | The seven kinds are in `/proc/self/ns`, and the machine's limit for each is not 0 | `namespaces` |
| System call filters | The kernel has them. gVisor needs them for itself on the host. Our own list of calls is applied by gVisor, not by the host | `call_filter` |
| Range of user IDs | One good range each in `/etc/subuid` and `/etc/subgid` ([what is good](zb-m1-helper.md#user-ids)) | `no_identity` |
| gVisor, zcage's own files and the image | [Below](#3-the-list-of-files) | See there |
| A tested system | The kernel series, CPU and page size are on the list below | `not_evaluated` |
| The collector | It accepts a connection. No record is written | `audit_unavailable` |
| A free slot, and room in the [user's part](zb-m1-users.md#6-places-and-memory) | It counts and takes none | `no_identity`, `too_many_launches`, `no_memory_left` or `busy` |

- **`check` starts no program, not even `runsc`,** and asks for no input. The mount and the group end with its unit. So it can't say that gVisor will start. The result says "not started", and the first launch shows it.
- The order in which a launch refuses does not change. Only the refusal gets a list. That changes the message, so its version goes up.
- **Access lists** are no condition of a launch, because whoever got this far has connected. The units set them at the start of the sockets and fail if they can't.
- **Whether `io` is needed** is decided with the first run of the helper in its unit. If so, it joins the controllers.
- P8 shows all this as `zcage capabilities`.
- **Published limit: `check` costs something.** Each one mounts a filesystem, makes a group and reads gVisor and the image. Every member can ask as often as they like, until [P10](zb-m1-users.md#4-the-allowance) limits it to one at a time for each.

**A tested system.** The [backend decision](../decisions/0001-linux-backend.md#what-evaluated-means) allows only evaluated configurations, and wants a mismatch refused. A new list, `evaluated`, has one entry for each: kernel series (such as `7.0`), CPU, page size, gVisor version and profile. The helper's build is part of it by itself, because the list is compiled in. **The list is empty until P13** has reviewed results. Until then only the test build has entries, for GitHub's machines. **So a normal build refuses everywhere until then,** and the first complete test of a normal build comes only after P13. The guard for disposable machines leaves later still.

**[`evaluated.rs`](../../crates/zcage-helper/src/evaluated.rs) holds this list, and it is a proof file:** an entry lets zcage run on a system, so it needs the proof owner's approval (SEC-GOV-004). gVisor's version is written out there. A new gVisor on the list of files is therefore not tested until somebody says so here. The entries for GitHub's machines are in it too. If GitHub changes to another kernel series, every case refuses with `not_evaluated`, and the run's first lines name the kernel that it found and the one that was expected.

**Two kernels of one series can differ, and we have a real example.** GitHub's x86-64 machines are in two clouds. In the 18 sandbox runs of 24 December 2026 whose records we kept, nine had the kernel `7.0.0-1018-aws` and nine `7.0.0-1020-azure`. Those in Azure had four different processors, from AMD and from Intel. The ARM64 machines of these runs all had `7.0.0-1020-azure`.

- **The entry `7.0` takes both kernels.** For the tests that is fine. The same 105 cases passed on x86-64 with each of them: run 51532747459 (`azure`) at `b0f25e0` and run 51537112195 (`aws`) at `bae9e28`.
- **Evidence names the full kernel and the cloud of its run,** never only "GitHub's x86-64 machine".
- **Before P13,** the complete list of cases must have passed on both kernels for x86-64. Otherwise the entry names only the one that was tested.

### What of this is built

[`judge`](../../crates/zcage-helper/src/preflight.rs) holds all rules of the second table except the image, which comes with P6-4. It only compares facts and touches nothing. So each rule is tested with made-up machines, without root.

- **A launch uses it today** for gVisor's files, zcage's own files, the tested system, the namespaces, the system call filters and the two ranges of user and group IDs. If one of them does not hold, the launch is refused before anything is made. It takes its numbers from the ranges that were judged.
- **All other facts are still "not checked".** So no answer can be `available` yet. **A normal build therefore refuses every launch,** also if somebody adds a system to the list too early. Only the build for the sandbox tests goes on when something was not checked, because nothing could start there otherwise. A test in each of the two builds shows it. In the test build, each of today's checks is still where it was, such as `noswap` at the mount and the limits at the control groups, and ends the launch there.
- **The refusal** is a new message, `NotReady`, in version 6. It has one byte for each condition: it holds, it was not checked, or the reason why it fails. So nothing can be left out, and no text of the machine gets into it. The three controllers and the two ID ranges are conditions of their own. A launch is refused with the first reason in the message's order.
- **The record of such a refusal** is `prerequisite_unmet` and names everything in `unmet`. Each thing has a word of its own: `not_evaluated`, `cpu_controller` or `gvisor_release_changed`, and `noswap_not_checked` for what nobody could look at. `detail` has the first reason. Any other refusal by the helper stays `order_refused`, with the reason in `detail`.
- **The question `check`** is a message since version 8. It holds the profile's name and nothing else, and its answer has the same byte for each condition. The running helper doesn't answer it yet.
- **[`facts.rs`](../../crates/zcage-helper/src/facts.rs) looks at the real machine.** It also has the control groups and the collector, which nothing uses yet, because they need the helper's own unit. What can't be read is "not checked". The control groups were tried without root in a unit of an ordinary user, also with each controller missing.
- **Not built:** `noswap` by a real mount, the free slots, the use of all facts by the helper in its unit, and the cases in the sandbox. They come after ZCAG-70 and ZCAG-71. Then the exception for the test build goes away.

**Published limit.** A kernel series says more than we test. Distributions change their kernels, so another `7.0` can behave differently from the one in our runs.

*Left out:* a warning instead of a refusal. SEC-ISO-001 asks for an evaluated sandbox, and a warning is soon ignored. A range such as "7.0 or newer" claims what nobody has tested. A file in which an administrator accepts another system would be possible, but it weakens a decision of the project owner, so only they can add it.

## 2. The choice of the backend

There is one backend, `gvisor`, and it is compiled in. So there is nothing to fall back to.

- A profile may name it: `"backend": "gvisor"`. Any other name refuses the launch with `backend_unsupported` and shows the name. Without the member it is `gvisor`. The order has no such field, so no caller can ask the helper for another. **Built:** the launcher's core makes no order for such a profile, and asks the policy nothing. The audit record says `profile_unsupported` with `gvisor_backend`. `zcage settings` shows the name.
- If gVisor's folder is not there, the refusal is `backend_missing` (built). If a file is wrong, it has that file's reason.
- **The only programs that the helper starts are `runsc` and its own writer.** Neither gets the task's command as a program to run on the host. The writer gets no command at all, and `runsc` gets a specification.

*Left out:* choosing by what the machine has, such as KVM. gVisor has this as `--platform=auto`, and it is off (GV15). An environment variable or option for the backend: nobody needs it while there is one.

## 3. The list of files

**[`list.rs`](../../crates/zcage-artifacts/src/list.rs) is the reviewed list,** with the files of the image in [`image.rs`](../../crates/zcage-artifacts/src/image.rs). Both are proof files: every change needs the proof owner's approval (SEC-GOV-004). They hold data only, without a function, macro or condition, so whoever approves a change sees nothing but names, versions, digests and states. The helper compiles it in, and the installer will too. So the installation and each launch use one list, and nobody can change it on the machine.

| Part | What it holds |
| --- | --- |
| `publishers` | A name, and the address where the reviewer got the files |
| `minimum` | For each name, the oldest version that may run |
| `artifacts` | Name, version, CPU, publisher, state (listed, or withdrawn with the reason), the downloads, and the empty folders. Each download has a name, a version, its address and SHA-256, and the files that are taken out of it: the path here, the SHA-256, and the path in the download |

**For each name and CPU, exactly one entry can be accepted:** the listed one that is not below the minimum. An older entry is too old, whatever its state says. So raising the minimum needs no other change.

**A list that contradicts itself does not compile.** [The rules](../../crates/zcage-artifacts/src/lib.rs) refuse, among others: a publisher that is not named, a download from another place than its publisher's, no accepted version or two, another version for x86-64 than for ARM64, the same path twice, a file where another path needs a folder, a path that leads out of the folder or the download, and an entry without files or digests. For each rule there is [an example that must not compile](../../crates/zcage-artifacts/src/contradictions.rs).

**A withdrawn entry keeps its digests, and always wins.** Otherwise the refusal could not say `release_withdrawn`. An accepted entry with a digest that is withdrawn anywhere is a contradiction. So if a new release has a file that is the same as in a withdrawn one, that file is left out of the withdrawn entry.

**Versions of packages are only shown and never compared.** Debian's versions have parts such as `1:` and `~`, and the comparison with the minimum would read them wrongly. The image's own version is the one that counts.

The number of the list comes later, with the installer (P5-6).

*Left out:* the same as JSON. The program that runs as root would then need a strict reader, only for a text that is compiled into it. A contradiction would show in a test or at the start, not in the build.

**When a file on the machine is not the listed one,** the helper looks for its digest in the other entries. This only gives the refusal its name:

| Found | Name |
| --- | --- |
| In a withdrawn entry | `release_withdrawn` |
| In an entry below the minimum | `release_too_old` |
| In the entry for the other CPU | `release_wrong_cpu` |
| Nowhere, or in another place | `release_changed` |
| A listed file is missing | `release_missing` |

If a digest is in several of them, the first of these names counts. The first three came with version 4 of the messages between launcher, helper and collector.

A file that is not on the list, a link where a file belongs, or anything that others can write also refuses, as before. The check is in [`release.rs`](../../crates/zcage-helper/src/release.rs).

**What "publisher" means here.** gVisor's release has no signature: its tag is unsigned, and GitHub holds no attestation for its files (looked up on 24 December 2026). So nothing on the machine can prove who made it. The entry says where the reviewer got it, and the digest makes sure that it is the same file. Ubuntu signs its package lists. The reviewer checks that signature when the list is made, and the helper doesn't.

**Published limit.** The list is as old as the installed zcage. A version that is withdrawn later is known only to the next release. In an emergency an administrator stops `zcage-sockets.service`, which stops new launches.

*Left out:* fetching the list from the network, because the helper has none and it would make launches depend on a service. A list in `/etc/zcage`: root could widen it, and a second place would have to be reviewed.

### A file that is replaced after the check

Today a file is read, checked and later opened again by its path. A replacement by root in between is not noticed. The [matrix](../verification-matrix.md) wants it never to run, so this changes:

- **Programs** (gVisor's and the copy writer). The helper opens each file once, makes a mount from this handle and puts it into its own mount namespace, read-only. Then it reads the digest through the same handle. `runsc` is started there. It looks for its companions beside the path of its own program (read). **P6-3 has to show in the trace that it finds those of the mount** and not those in `/opt/zcage`. A new file under the old name in `/opt/zcage` is another file, so it isn't used.
- **The root image.** The helper copies each file once into a filesystem in memory and takes the digest of the bytes that it writes. Then it makes the filesystem read-only. The sandbox gets the copy. The image has 24 MB, and every launch reads all of it today already.
- **Writing into a program in place** keeps the same file. The kernel refuses it while the program runs. Before each start of `runsc` and before the workload starts, the helper compares size and times of the open handle with those at the check. If they differ, nothing starts.

**Published limits.** Root can set clocks, write to memory and replace the helper itself. This closes mistakes and races, such as an update at the wrong moment, and not an attack by root. Each launch needs about 25 MB more memory outside the task's limit. It is counted in the group of the helper's own unit, not in the task's. The unit has no limit on memory today. If it gets one, it must leave room for this, or a launch would fail. [P10](zb-m1-users.md#6-places-and-memory) adds it for each launch.

*Left out:* copying gVisor into memory too, because its programs are much larger than the image. `fs-verity`: not every filesystem has it. One image file with a filesystem in it: it needs a loop device, or an annotation that we forbid (GV7).

## 4. gVisor's files

A release has nine programs. With zcage's settings, `runsc` starts three others (read):

| File | Installed | Why |
| --- | --- | --- |
| `runsc` | Yes | Makes the sandbox, and is its file server |
| `gvisor-bin/gvisor_sentry` | Yes | The sandbox's kernel |
| `gvisor-bin/gvisor-sentry-prewarmer` | Yes | Starts the Sentry. Without it `runsc create` fails |
| `gvisor-bin/gvisor-proc-umounter` | Yes | The file server gives up `/proc` with it |
| `gvisor-bin/runsc-fd-parking` | No | Holds handles of KVM and of network links. We have neither |
| `gvisor-bin/checkpointgofer` | No | Saves and restores sandboxes |
| `gvisor-bin/runsc-netgofer` | No | Network through a helper. We have `--network=none` |
| `gvisor-bin/runsc-metric-server` | No | Metrics |
| `containerd-shim-runsc-v1` | No | For containerd |

What isn't there can't be started. This is from reading, so the first run with four files has to pass every listed case on both CPUs, and the trace must show no attempt to start another. If one is needed, it stays and the table says why.

**The digest of the archive** is on the list too, beside those of the four files. The installer checks the archive before it opens it.

**An update of gVisor** is a pull request with a new entry. Its description has the new release's notes, the settings of the [backend decision](../decisions/0001-linux-backend.md#silent-downgrade-paths-and-unsafe-defaults) compared with the new source, and a `sandbox` run on both CPUs. The old entry stays as withdrawn, or the minimum goes up. gVisor made 13 releases in the last four weeks and lists no security advisories on GitHub (looked up on 24 December 2026). So a fix can be in any release without a warning. **The squad lead reads the notes** once a week and before each release of zcage. If a fix concerns us, the new version comes as a pull request of its own, and the old entry is withdrawn.

## 5. The root image

**The image is `preview-1`:** 95 files with 24 MB on each CPU (measured), in [`image.rs`](../../crates/zcage-artifacts/src/image.rs). They come from 25 packages of Ubuntu 24.04, which the [tests' image](zb-m1-calls.md#the-image-with-the-tools) already uses. The list of calls was measured with these tools. Where a package has a link, such as `sh`, `awk`, the loader and most names of libraries, the image has a copy.

**The packages have Ubuntu's security updates** of the snapshot of 24 December 2026. The date in an address only says when the list was looked up. A package that never got such an update is still the one of April 2024. The digests come from Ubuntu's lists for the release and for its security updates, whose signatures were checked.

**So that the image doesn't get old,** [`updates.py`](../../crates/zcage-image/updates.py) compares our versions with Ubuntu's signed lists and names each package with a newer one. It needs no root. The squad lead runs it once a week and before each release of zcage, together with gVisor's release notes. What an update fixes is then looked up and not guessed. If it concerns us, a new image comes as a pull request, and the old one goes below the minimum or is withdrawn. It is no required check, because it would fail without a change of ours. *Limit:* it compares only packages that come from Ubuntu, so not the tests' Node.

| Part | Size | In `preview-1` |
| --- | --- | --- |
| Shells, file commands and their libraries | 14 MB | Yes |
| `grep`, `rg`, `sed`, `awk`, `find`, `diff`, `jq`, `patch`, `tar`, `gzip`, `less` | 9 MB | Yes |
| `git` | 4 MB | No. It refuses a folder that belongs to somebody else, as `/in` does, unless it is told otherwise. That needs a decision about its settings first |
| Python with its library | 29 MB, about 750 files | No. The first candidate for `preview-2` |
| Node | 156 MB | No. Every launch would copy it |
| Perl | 4 MB | No. The other tools cover it |

- **Every file has its own entry** with its digest, and comes from a listed download. The image has no file of ours, no settings and no list of users.
- **No links.** A command with several names is there as a copy for each. The helper refuses links, so nobody has to think about where one leads.
- Empty folders for the mounts: `/proc`, `/dev`, `/sys`, `/tmp` and `/in`.
- The order names the image. Only an installed name on the list is accepted.
- **zcage doesn't hand these files out.** The administrator gets the packages from Ubuntu's snapshot, with their licences. If we ever ship an image ourselves, the licences ask us for the sources too. That is a decision of its own.

### How the image is made

[`zcage-image`](../../crates/zcage-image/src/build.rs) makes the folder of the image from the listed downloads. It is for us and the tests. **It is no installer:** it writes to a new folder that it is given, and refuses to run as root. Whether the installer uses the same code is decided with P5-6.

1. `zcage-image downloads arm64` prints the addresses, for `curl --config`. The program itself opens no connection.
2. It reads each download once, and checks the SHA-256 of these bytes before anything opens them.
3. `dpkg-deb` turns the same bytes into a `tar` stream. It writes no file, and no script of a package runs.
4. [Our own reader](../../crates/zcage-image/src/tar.rs) takes the listed files out of the stream. **One path that leads outside, or one kind of entry that it doesn't know, refuses the whole package,** also if nobody asked for that entry. A listed file that is a link, is there twice, or would run with its owner's rights is refused too.
5. Only when every file has its listed digest, it writes them: 0755 for programs and folders, 0644 for the rest. Then the finished folder has to pass the check of a launch. If anything fails, the folder is removed. That last check is a second net: no test notices if it is taken out, because no list was found that gets so far and is still wrong.

- **Tested with made-up packages** for each refusal. The real packages were unpacked for both CPUs, twice each in different folders, with the same result. A separate script with another `tar` reader found the same files and modes.
- **The `sandbox` workflow makes the image twice** on each CPU, as the ordinary user, and compares the two. Nothing of it is installed or runs there yet.
- **No file of the image was run,** and nothing of this ran as root.
- *Limit:* `dpkg-deb` and its decompression come from the computer that builds. They only see bytes with a listed digest, and what they return is checked again.
- *Left out:* a package for `tar` or `.deb`. The reader is small, refuses what it doesn't know, and brings no outside code into the build.

**No `/dev/shm`.** Only Python's process pools were found to need it, and Python isn't in the image. It would be a second place that a task can write to. If it comes with Python, it is a filesystem of its own with `noexec,nosuid,nodev` and a size. The size is taken from the task's scratch limit, so both together stay within it, and P10 tests that.

*Left out:* only our test program, which is of no use to anybody. BusyBox: one file and smaller, but its commands differ from those that people and agents expect, and the list of calls was not measured with it. A distribution's whole base image: hundreds of files that no task needs.

## 6. What an installation puts where

**Nothing of this is installed or tried anywhere but on GitHub's machines that are deleted after the run.** Every entry is new. If one is there already, the installer refuses and names it, except for kept data. It never changes a folder that was there before.

| Path | What | Owner and mode |
| --- | --- | --- |
| `/opt/zcage` | Folder | root, 0755 |
| `/opt/zcage/zcage`, `zcage-helper`, `zcage-copy-writer`, `zcage-audit-collector`, `zcage-install` | Our programs. The last one is needed for the uninstall | root, 0755 |
| `/opt/zcage/sums` | The digests of our programs and units | root, 0644 |
| `/opt/zcage/gvisor` | gVisor's files: nine today, and [four](#4-gvisors-files) after P6-3 | root, 0755 |
| `/opt/zcage/image` | Folder | root, 0755 |
| `/opt/zcage/image/preview-1` | The root image | root, 0755 and 0644 |
| `/usr/local/bin/zcage` | Link to `/opt/zcage/zcage` | |
| `/etc/zcage` | Folder | root, 0755 |
| `/etc/zcage/limits.json`, `audit.json` | The highest limits that an order may have (the [plan's](zb-m1-plan.md) ceilings), and [how long protected evidence is kept](zb-m1-evidence.md). Both are installed with their normal values | root, 0644 |
| `/etc/systemd/system/zcage.slice`, `zcage-audit.service`, `zcage-audit-helper.socket`, `zcage-audit-launcher.socket`, `zcage-recover.service`, `zcage-sockets.service`, `zcage-helper@.socket`, `zcage-helper@.service` | [Units](../../packaging/units) | root, 0644 |
| `/etc/systemd/system/multi-user.target.wants/zcage-audit.service`, `zcage-sockets.service` | Links to these two units, so that the boot starts them | |
| `/run/zcage`, `/run/zcage/audit` | Folders | root, 0755 |
| `/run/zcage/helper` | Folder with [one socket for each member](zb-m1-helper.md#who-may-ask), such as `1000.sock`. Which ones there are depends on the group, so they are not on the list. `zcage-recover.service` makes the folder, so it is there without members too | root, 0755. Each socket is the member's, 0600 |
| `/run/zcage/audit/launcher.sock` | Socket for members | `root:zcage`, 0660, and an access list with members only |
| `/run/zcage/audit/helper.sock` | Socket for the helper | root, 0600 |
| `/run/zcage/ids`, `stop`, `work` | Slots, marks of a stop, and where each launch mounts its own files. `zcage-recover.service` makes them, so they are there before the first launch and stay | root, 0700 |
| `/var/lib/zcage` | Folder | root, 0755 |
| `/var/lib/zcage/launches` | [Files of the launches](zb-m1-helper.md) | root, 0700 |
| `/var/lib/zcage/store` | The store in use. One folder, so that [a new store](zb-m1-new-store.md) takes its place in one step | root, 0755 |
| `/var/lib/zcage/store/audit`, `evidence` | Records and their evidence | `zcage-audit`, 0700 |
| `/var/lib/zcage/keys`, `usage` | Keys, and [how much each member used](zb-m1-users.md) | `zcage-audit`, 0700 |
| `/var/lib/zcage/old` | Earlier stores with their evidence. Empty until there is [a command for a new store](zb-m1-new-store.md) | root, 0755 |
| `/var/lib/zcage/installed` | The number of the newest list that was ever installed here, the numbers of our accounts and groups, and [the steps of the installation](#if-the-installer-is-killed) | root, 0644 |

| Account or group | For |
| --- | --- |
| Account and group `zcage-audit` | The collector. No login |
| Account and group `zcage-tasks` | Owns 3,072 user IDs and 3,072 group IDs in `/etc/subuid` and `/etc/subgid`. No login |
| Group `zcage` | Who may use zcage. Empty after the installation |

**Standing units** are the slice, the collector, its two sockets, `zcage-recover.service` and `zcage-sockets.service`. `install` starts them, and nothing starts them later except the boot and an administrator. `zcage-recover.service` runs once during `install` and then with each start of the collector. No unit, timer or log file exists that isn't on the list. Logs go to the journal.

**Slots are links that name no file,** only a launch. So they can't be on the list. They are gone when the launch's command has ended, unless a process survived.

**No setting of the machine is written:** nothing in `/proc/sys`, nothing in `/sys` outside our own control groups, and no controller is switched on above our unit. If a condition fails, the installer says what an administrator could change and changes nothing.

### Who does it, and in which steps

1. **An ordinary user fetches.** `zcage-install downloads` prints each address with its digest, in the form that `curl` reads. zcage has no code for the network here.
2. **The administrator runs `sudo zcage-install install`** with the folder of the build, the folder of the downloads and the digest of `sums`. That digest has to come from another place than the files, as the [helper's design](zb-m1-helper.md#the-installer) says. It asks no question and needs no terminal and no network.
3. The installer runs the machine's part of preflight first. If something is missing, it changes nothing.
4. It copies each archive into a folder that only root can enter, and checks the copy's digest **before** it reads what is inside. Then it takes out only the listed files, checks each and puts them in place. Then the collector's `init` begins the stores, and only after it come the links that start units at a boot.
5. It starts the standing units, and says in one sentence what the group `zcage` allows: its members can start sandboxes and read their own records.
6. **The administrator adds the members.** The installer never does, and says how. To add one, to remove one, and after each change:

   ```sh
   usermod --append --groups zcage <name>
   gpasswd --delete <name> zcage
   systemctl reload zcage-sockets.service
   ```

<a id="when-init-runs"></a>**When `init` runs.** It begins the store in `audit`, the folder of `evidence` and the first key in `keys`. A store is whole if `audit` has its file `format`, `keys` has its file `current` and the folder of `evidence` is there, which stays empty until a launch.

**What `init` leaves is not use.** That is the file `format` in `audit`, one key and `current` in `keys`, and the same while each is being made under another name. The other three stores stay empty. No record goes into any of these: the audit store writes records into its `segment-…` files, which it makes under the name `new-file` too, so the content of `audit` is looked at as well. A second key, or anything else, means that something ran.

| The record of kept data | The three | `install` |
| --- | --- | --- |
| None, or nothing ran | All empty | Runs `init` |
| Nothing ran | All whole | Uses them: only the installation was not finished |
| Nothing ran | Partly begun | Refuses, and names `uninstall --remove-data`. No launch was possible, so nothing is lost |
| Something ran | All whole | Uses them |
| Something ran | One is empty, missing or not whole | Refuses, names it and says to put it back. It doesn't name `--remove-data`, because the others may hold everything that was recorded |

The last row is also what a data disk that isn't mounted looks like, so `init` must not run there. **Not every such disk is noticed:** a folder of `evidence` counts as whole as soon as it is there, because expiry can rightly empty it. So if only this folder is on a disk that isn't mounted, and the folder under it has the owner and mode that zcage gave it, `install` goes on. It begins nothing anew and removes nothing, but what is written from then on lands under the disk.

**Published limit:** if a damaged `begun` lost its `never-run` line, stores that were only partly begun get the answer of the last row, although there is nothing to put back. So do stores that are empty or not made yet, where `install` was killed before `init`. The answer doesn't name `--remove-data`, because zcage can't tell this from lost data. Whoever knows that nothing ran here can remove them with it.

### What it asks of the machine

**Built without root** in [`real.rs`](../../crates/zcage-install/src/real.rs) (ZCAG-86). It starts only programs with an absolute path, with a fixed environment and no shell.

| For | How |
| --- | --- |
| Accounts and groups | `groupadd`, `useradd`, `userdel` and `groupdel` of the system. The number is chosen before: the highest free one for system accounts, which no user and no group has. `getent` is asked too, so names from a company directory count |
| The two ID ranges | `usermod --add-subuids` and `--add-subgids`, the same numbers in both. The lowest 3,072 that no range, user or group has. A line that nobody understands refuses the installation |
| Store and first key | `zcage-audit-collector init`, as `zcage-audit`. [Only on stores that nothing ran on](#when-init-runs) |
| How many records an uninstall keeps or removes | `zcage-audit-collector count`, as `zcage-audit`, one call for each store |
| Units | `systemctl` |
| Running launches | The slots in `/run/zcage/ids`. A helper without a slot counts too, if it is still there after 5 seconds |
| Processes that survived | Every process with an ID of `zcage-tasks` or its ranges |

- **`useradd` gets `--no-log-init`.** Without it, it also writes to the machine's log of logins (seen, where it was refused without root). That file isn't on the list.
- **`init` and `count` get the installer's lock as their input,** which neither reads (a test gives them an input that never ends). So the lock is held until the program has ended, also if the installer is killed before. `new-store`'s own calls need another way, because they read their input (ZCAG-92).
- **An uninstall closes the helper's socket and asks again which launches run.** If one started in between, it goes on, the socket opens again and the uninstall refuses. A kill between these two steps leaves only the socket closed.
- **The order at the end:** the members' sockets, then the launches, then the collector, because the launches still have records for it. Afterwards no process may be in `zcage.slice`, except one of a task that survived.
- **Before an installation** it applies the same rules as a launch to the kernel, the CPU, the namespaces, the call filter and the control groups' version. What needs a unit is left to `check`. The list of reviewed systems is empty, so a release build refuses everywhere.
- **`new-store` is not offered.** The collector has [its words](zb-m1-new-store.md) for it, but the installer can't start them yet, and the helper's `recover` isn't built. These two calls say so.

**Tried without root:** the system's own tools for accounts on made-up files, programs of the test's own in the place of the collector and of the tools, and a user's systemd with harmless units under our names. **Not tried:** any of it as root, a company directory, and the real units.

### Reading archives

**Built** in [`unpack.rs`](../../crates/zcage-install/src/unpack.rs) (ZCAG-86). The steps of an installation use it. Ubuntu's packages and gVisor's archive are compressed with Zstandard. The formats around and inside that, `ar` and `tar`, are read by our own code, which takes only regular files with listed names.

- **The digest comes first.** The download is opened once, without following a link, and copied. Only a copy with the listed digest is read. So whoever can change the downloads can only make an installation fail.
- **Our own limits:** a window of 8 MiB for a package and 128 MiB for gVisor's archive, which is what these files need. At most 64 and 256 MiB may come out. More is an error, and never looks like the end.
- **Nothing half-made stays.** A new folder gets the files, and each is compared with its digest. Then the whole folder has to pass the check of a launch. If anything fails, the folder and the copy are gone.
- **A package ends with its third part.** One that is cut short, or that has anything behind it, is refused.
- **It writes in small parts,** so the largest archive needs little more memory than its window.

**The outside package is `ruzstd` 0.9.1,** and only the installer has it. A test refuses it in any other program, and any other version or option of it. What we know of it from reading its source:

| | |
| --- | --- |
| Licence, other packages | MIT, written in Rust. None, because its optional parts are off |
| `unsafe` | 31 blocks in two files. They reserve memory for a ring of bytes and copy in it. We found no way past its checks, which is no proof |
| Maintainer | One person publishes it, with a release every three to six months |
| Known security report | GHSA-x3f4-45xf-rjm7, reads outside of the buffer, from 0.7.0 to before 0.7.3. This version isn't affected |
| Output | It has no limit, so ours is around it. It can be up to 1 MiB further than what it gave out |
| Damaged input | It can end the program with a panic. For an installation that is the same as being killed |
| Checksum in the archive | It isn't compared. Our digests are |

All input has passed its digest before, so a mistake in these readers can't be used by whoever sends a file. The helper gets none of them.

*Left out:* the system's `tar`, `zstd` and `dpkg-deb`, run as root. They aren't on every system, and each would be one more program that root starts. Unpacked files from the user: it works, but the user's folder would then have to match the list by hand.

### If the installer is killed

**The steps are built** in [`steps.rs`](../../crates/zcage-install/src/steps.rs) (ZCAG-86). [What they ask of the machine](#what-it-asks-of-the-machine) is behind an interface, and their tests have a made-up one.

Without a trace, a killed `install` would leave files that the next one takes for somebody else's. So it says what it is about to make before it makes it.

**The file `/var/lib/zcage/begun`** is only there while `install`, `uninstall`, [`new-store`](zb-m1-new-store.md#3-the-steps) or `remove-store` works, or after one was killed. It is root's, 0644, and holds no secret. `install` refuses while it is there and names `uninstall`, which works from every such state and can be repeated. After `new-store` or `remove-store` it names that instead, and `uninstall` works too. The first line has the format, the number of the list, what is being done, one random number, the digest of `sums`, and the digest of the `installed` that the command found, or `none`. A line `never-run` can follow ([below](#kept-data)). Then comes one line for each step, synced before the step.

1. **It only selects from the list that is compiled in.** A line with anything else is refused and named, and nothing is removed. A last line that was cut short is ignored, because its step was never taken.
2. **Only what looks as we would have made it is removed:** the kind, the owner and the mode, for a file its digest, for an account or group its number. Everything else stays and is named. If one of our own folders is a link or a file by now, it is named, nothing is looked up through it, and the rest goes. That can also happen in the middle of a command. So each folder that something is read in or removed from is opened in one way only, from the top, and the kernel refuses a link at every part of the path. So a number is chosen and written down before the account is made. **The system's tools change several files one after another,** so each group, each account and each of the two ID ranges is a step of its own, and the clean-up looks at each by itself. A group stays as long as a user of that name does, because the system wouldn't remove it. **A setting in `/etc/zcage`** that somebody changed before a killed or failed `install` ended has another content than ours, so it stays too, also where no data does.
3. <a id="kept-data"></a>**Without `--remove-data`, no command removes a store that this same process didn't make itself.** The stores are `launches`, `store/audit`, `store/evidence`, `keys`, `usage` and `old`, where the earlier stores are. Nothing that is missing, changed or written down decides otherwise. **Two other commands remove something of a store, and only what they are for:** [`remove-store`](zb-m1-new-store.md) removes the one old store that it is told to, and `new-store` removes a new store that never came into use, also one of a killed run.
   - **An `install` that fails** removes what it made in this run, which it knows from memory and not from the record, and only as long as it hasn't made a link for the boot. From then on a unit can have run, so the stores stay and are named.
   - **After a kill,** `uninstall` leaves every store that is there and names it. `uninstall --remove-data` removes them. So a nearly empty store can stay. That is the price for never deciding about data from what is missing.
   - **Where a store stays, its owners stay with it.** The unfinished installation then ends as an uninstall that keeps the data does: the settings and `zcage-audit` stay, and `installed` says so. A line of something that isn't there is dropped, or the next `install` would miss it: the last one, which a kill can leave so, and where this installation started nothing and no store holds anything, every one, also after a kill while a failing `install` cleaned up. **That is the price:** what is moved away while `uninstall` runs counts as somebody else's when it comes back. `install` then refuses, and `uninstall --remove-data` leaves it and names it. A line of something that is there stays. A beginning that was cut in its lines of kept things gets the missing ones from the record beside it, and keeps its own.
   - **Half-made `.zcage-` names never held data,** and go.
   - **`never-run`** is in the record of kept data as long as no installation here has made a link for the boot or started a unit. So nothing can have run on the data, and a later installation may begin it anew. Without the line, something can have run. A record can lose a line, so before a command keeps this one it also looks into the stores and asks the record that `begun` was written beside. Something in a store that `init` doesn't leave there, or a store that nobody can look into, means that something ran. **Whoever reads the line: it counts only if all six stores are there at that moment and hold nothing but what `init` leaves.** A record can be one that no command can correct, because what was begun beside it is gone. `install` takes the line over then, and also where it [begins the stores](#when-init-runs) itself: an earlier installation may have been killed before it made all six, and no store holds anything. It reads the line before it begins a store. **A store that the record of kept data lists and that is missing still stops `install`,** whatever the line says.

**The order of removal.** The units are stopped. Then go the links in `multi-user.target.wants`, which start units at boot, so that a power cut in the middle doesn't leave a half removed installation to be started. Then the six stores, `launches` last of them, and then the rest. A link starts its unit whatever it points to. So with `--remove-data` no store goes while something is at the place of one of these links: the command stops and says to remove it. It looks for every such link of the list, whatever the record says, as a boot would, so also behind a link in place of the folder. If nobody can look, the link counts as there. **Every unit is stopped, with or without its file,** once a `/run` line or a line of a link is in the record.
4. **Its own place comes first and goes last.** Both commands refuse a `/var/lib/zcage` that is a link or that somebody else owns or can change. `install` also refuses one with any other mode than the listed one. It sets that mode itself, whatever the `umask` is. If `/var/lib/zcage` wasn't there, making it is the first step. A kill right after it, or right before its removal, leaves an empty folder. `uninstall` removes that if owner and mode are ours, and an empty folder is all that this can remove.

**Without a record nothing is said to be gone.** If neither `begun` nor `installed` is there, `uninstall` looks for everything on the list, for our group and accounts and for half-made names. That includes what is behind a link, because it only reads names. If any of it is there, it refuses, names each and changes nothing, and an empty `/var/lib/zcage` stays. A disk that isn't mounted looks like this. If nothing of ours is there but `/var/lib/zcage` isn't empty, which a removal with `--remove-data` can leave, the answer says to move away what is in it. `install` gives the same answer as `uninstall` here, so neither sends to the other in vain. After any other `uninstall`, whatever of ours is there and isn't kept data is named, on every run, so also on the one after a kill that came between the last step and the answer. `check` names it too.

**The system's folders are looked at first.** These are the ones that were there before us, such as `/opt` and `/usr/local/bin`, and everything above them. If one that something of ours went into is a link, a file or a pipe by now, `uninstall` refuses before its first change: the units still run and the records are still there. It names each such folder and says to put it back. An administrator may have moved `/opt` to another disk, so our programs can still be behind the link, and without the record nobody would know of them. It is the same after a kill, and with `--remove-data` after an uninstall that kept the data. Another owner or mode, or a folder that is missing, is no reason to refuse. If we made `multi-user.target.wants` ourselves, it counts as one of our own folders. If a system's folder is swapped in the middle of a command, the command stops, names the folder and keeps `begun`. `uninstall` goes on from there when the folder is back.

**A refusal means that nothing was changed.** Once a command has removed something, it names what stays and never says that it refused.

**Nothing is ever half there under its real name.** A file or folder is made beside its place, as `.zcage-` with the random number, synced, and renamed only when it is whole. This rename never replaces anything. `/opt/zcage` is one such folder, so it appears as a whole. A kill can leave something half-made under that other name only, and nobody else has that name. The number has to be 32 hexadecimal digits before it becomes part of a path. Such a leftover is removed without following a link and without entering another mount.

**The end is one step too:** `begun` is renamed to `installed`. It may replace an older `installed` of kept data. Killed right before it, both are there, and `uninstall` cleans up and leaves the older one. Killed right after it, the installation is complete. So `installed` has the same lines (the digest in its first line means nothing any more): the number of the newest list that was ever installed here, the numbers of the accounts, and whether we made `multi-user.target.wants`. Without that an uninstall couldn't know whose folder it is. An uninstall that keeps the data ends in the same way, and its `installed` says that only data is left. If the disk reports an error for just this step, `install` cleans nothing up, because it is all there. It fails and says to run `uninstall` and then install again, since a power cut could still undo the renaming.

| Killed in | What the next command does |
| --- | --- |
| `install` | `uninstall` takes away what this run made, except the data |
| `uninstall` | `uninstall` goes on |
| `uninstall --remove-data` | Only `uninstall --remove-data` goes on. Everything else refuses, because half of the data could be gone |

`uninstall --remove-data` after a killed `install` first cleans up as above. Then it begins as an ordinary one and says what will be lost.

**Both records are looked at before the first change.** `uninstall` can replace or remove `installed` while it goes on with `begun`. So `begun` says which one it was written beside, by its SHA-256. That gives one rule: **`installed` has exactly that digest, or `begun` says `none` and there is none.** Anything else is refused, and both files are named. So a valid record that belongs to another moment is noticed too, whatever it says. A new `begun` that takes the place of an unfinished one keeps what it says there. That is always `none`, because it only happens to an installation that found no data. A command that starts from `installed` takes that file's own.

**One exception:** beside the `begun` of a removal, `installed` may also be missing. `uninstall --remove-data` takes it away right before `begun`, so a kill between the two leaves that, and so does a surviving process that `begun` has to wait for. Nothing is left without a name, because this `begun` has every line of the other one.

The answer says what to do, and it compares the records before it says anything about `--remove-data`. **If `installed` is a good record but not that one, nobody can tell which of the two doesn't belong there. Then `begun` has to be moved away,** because without it data goes only with `--remove-data`, whichever was wrong. If `installed` was the wrong one and says that only data is left, `uninstall` removes nothing of what the killed installation made, and names it. So does the next `install`, and `uninstall` cleans it up once `begun` is back and `installed` is away. The data stays all the same. If `installed` is no record that can be read, it has to be moved away if `begun` is of a removal or says `none`, because `begun` then has all that is needed. So the answer never says to delete a record, only to keep it somewhere else. In every other case the record that was there has to be put back. If it is lost, what `zcage-install list` names has to be removed by hand, because no program can tell any more whether all of it is ours. The answer names `begun` for that, which lists what was there with the numbers of its owners. **`new-store` and `remove-store` begin only in a whole installation,** so their `begun` always has a digest, and one that says `none` is no record of ours. **Beside another `installed`, their answer is not to move `begun` away:** the record that was there has to be put back, and then the command or `uninstall` goes on. It doesn't name `begun` as a list, because this one has no accounts and no numbers in it. The answer says to leave the data: `/etc/zcage`, `/var/lib/zcage` with all that is in them, and the account `zcage-audit`, which owns records. The list marks the data and names what we make besides. If `begun` itself is odd, or the only record is, the record has to be put back: without it nobody can say what is ours, and what `zcage-install list` names has to be removed by hand. An odd `.begun` has to be moved away. A kill can leave half of it, also before its group is set. So any content is fine, but it has to be a plain file of root's that nobody else can write, and with another group only root may read it.

**`installed` gets its name only when it is whole.** So unlike in `begun`, a cut last line there is damage, and so is a missing line of an entry or account where it says that the installation is complete. Such a record is refused. `install` also refuses a path or account of the kept kind that is there and that the record of kept data doesn't list: it isn't known to be ours. And what is in the way of a rename, which replaces nothing, is never taken away by the cleaning up.

**Each record is looked at again right before it is changed, replaced or removed.** `begun` has to be, line for line, what the command knows of it, and `installed` has to have its digest. If one was swapped by then, also for another valid record, the command stops and names it. If `begun` disappears during `install`, that cleans up what it made. If `installed` disappears after the cleaning up, `uninstall` says that the data stays without a record, also with `--remove-data`. The lock is on the folder `/var/lib/zcage` itself, so there is no file for it.

**Two renames may replace something,** both inside `/var/lib/zcage` and both only a record of ours: this one, and a new beginning of `begun`. That one is written as `.begun` first. It replaces `begun` when the cleaning up leaves a store, and so goes on as an uninstall that keeps the data. `new-store` does it too, once it knows the new store's ID.

**Only a program with the same list goes on with `begun`.** Another one refuses and names the list that is needed. Its digests are others, so it would take our own programs for somebody else's. Data that an uninstall kept has no digests, so any program can remove it.

**If a process of a launch survived,** `zcage-tasks` and its ranges stay, or somebody else could get numbers that are in use. The record has the first of these numbers, so the processes are found even when the account was removed by hand. `begun` stays with them, and the answer says to run the same command again when the process has ended, or `uninstall` after a failed `install`. An uninstall that keeps the data writes them into `installed` instead. **`install` refuses while such a process is alive** and names it. The slot that keeps its number from a second launch is in `/run/zcage`, which an uninstall removes, so a new installation would give the number out again.

**The record of kept data speaks only for the data and the accounts.** Its lines for programs and units are of an installation that was taken away. So `uninstall --remove-data` beside kept data stops no unit and removes no folder that somebody else has made since.

**Two at once:** `/var/lib/zcage` is locked while a command works. A killed command loses the lock by itself, and a second one refuses and changes nothing. `install` also ends only when `zcage-recover.service` has finished and every entry of the list is there.

**Built, without root:** the steps run against [real files in an ordinary folder](../../crates/zcage-install/tests/steps.rs). Each kill is a process of its own that ends at one step, so nothing of it can clean up.

- **`install` and `uninstall`, with and without `--remove-data`, are ended at every step.** Afterwards everything is as it was before, or that and the kept data. For every seventh step of `install`, the cleaning up is ended at each of its own steps too.
- **Kept data has a test of its own.** It ends `install` at every step, and then `uninstall` at one more, and compares every byte, owner and mode.
- **The rule for data has one test of its own.** After each step of `install`, also beside kept data, of `uninstall` and of `uninstall --remove-data`, with and without a boot after it, each line of either record is cut or taken away, and each store is moved away, replaced by a link or given to somebody else. Then an `install` that fails before the links, `install`, `uninstall` and an `install` that fails after them run, with an `uninstall` again at the end, all without `--remove-data`. No folder or file of a store that was there is gone.
- **`never-run` is tried against a damaged `begun`.** Installations are killed once their links are there, on a new machine and beside kept data, and the machine boots. Then each line of `begun` is cut or taken away, and `uninstall` runs. Kept data never says `never-run` then.
- **A failing `install` is killed at every step,** also while it cleans up, on a new machine and on kept data that lacks stores and holds nothing. What it leaves can be installed on.
- **One test is for the whole kind of mistake.** After each step of `install`, `uninstall` and `uninstall --remove-data`, and for a finished installation, each path of ours is taken away, and once more an empty folder of another owner is put in its place. Then `uninstall` and `install` run while a process of a launch is alive. No file of the data changes, whatever is left is named or kept, and no `install` succeeds.
- **One rule is checked in every case, also after each kill.** After a refusal no file or folder has changed, not even back and forth. After an uninstall, whatever is still there of ours is named or is kept data. If a command can't go on, `begun` is still there. What isn't on the list is as it was.
- **A wrong `installed`** beside each unfinished command, in 14 forms, is refused while the units still run: other kinds of files, valid records of another command, one with a single other number, and none at all. A swap before each step is tried with a link, a file, another valid record and none.
- **Links, files and pipes** in place of our folders are named, and nothing behind them changes. An uninstall is also repeated with a folder that becomes a link right before each of its steps.
- **The same in place of each of the system's folders** is refused while the units still run, for a whole installation, after a kill and beside kept data. With the folder back, an uninstall leaves nothing. `install` and `uninstall` are also repeated with each of these folders swapped right before each step.
- **A disk that reports an error** is tried at every sync of `install` and `uninstall`, also beside kept data and after a kill. The next `uninstall` then does its work, and no kept data is gone that wasn't asked for.
- **Things of somebody else** under each of our names, before and during an installation, stay as they are and are named.

**What this can't show:** a real power cut, because no test here takes the power away. The tests check only that each line is synced before its step. Also not shown: the system's own tools for accounts and systemd, and a second command that starts in the moment between opening `/var/lib/zcage` and locking it. The code looks for that, but no test can hit the moment. A disk that fails a second time, while `install` cleans up after the first error, isn't tried either.

**Three limits stay:**

- **Without a record nobody can say whether `multi-user.target.wants` is ours,** so an empty one that we made can stay without being named. And nothing is seen behind a link that leads nowhere, such as to a disk that isn't there. The accounts and units usually still show that zcage is there.
- `install` makes new files by their path, in folders that it has checked or just made. Only the rename into place goes through the open folder. All these folders are root's, so only root could swap one.
- Nothing closes the short moment between comparing a file's digest and removing it. Whoever can change our files then is root too.

### Update, uninstall and what is kept

| | An ordinary uninstall | `--remove-data` |
| --- | --- | --- |
| Running launches | Refused with their names, or stopped if told so | The same |
| Programs, image, units, sockets, `/run/zcage` | Removed | Removed |
| `/etc/zcage` | Kept | Removed |
| `launches`, `store`, `old`, `keys`, `usage`, `installed` | **Kept, all together** | Removed. It first says how many records and pieces of evidence are lost |
| `zcage-audit` | Kept, because its number owns the records | Removed |
| `zcage-tasks` and its range | Removed, unless a process survived | The same |
| Group `zcage` | Kept with its members, so that an update doesn't ask for them again. A new install says who is in it | Removed |

- **Records, evidence and keys stay or go together.** Evidence without its key can't be read, and a key without evidence is of no use. The keys are for the evidence in `old` too. `usage` goes with them, or a new install would give everybody a new allowance.
- **What was kept is accepted at the next install only if it is exactly as expected:** owner, mode, format, and the numbers in `installed`. Anything else is refused and named. In `/etc/zcage` an administrator may have changed values. They are accepted if the file is valid.
- **An older zcage is not installed over a newer one's data.** The installer compares its list's number with `/var/lib/zcage/installed` and refuses a smaller one. Otherwise going back would bring back a withdrawn gVisor. Whoever really wants to go back has to remove the data.
- <a id="the-count"></a>**An uninstall says how many records and pieces of evidence it kept or removed,** over the store in use and every old one. The collector counts them, as `zcage-audit`, after the units have stopped and before the first thing is removed. Root never reads what is in a store. Where nothing ran, there is nothing to count.
- **A removal names each store with its size before it stops anything,** because nothing asks in between.
- **A store that nobody can count is named with its size and why,** and is never counted as none. It doesn't stop `--remove-data`: the administrator asked for the removal by name, and a damaged store has to be removable. The collector isn't asked if its program or its number has changed, or for longer than 10 minutes, as long as [`stores` gives it](zb-m1-new-store.md#1-where-the-command-lives) for the same store.
- **Data that was kept before can't be counted again,** because the collector is gone by then. `--remove-data` says that. The earlier uninstall said the number.
- After `--remove-data` nothing on the list is left, and no process, mount or control group of ours. No file that was there before has changed, except for what the system's own tools write. **Expected from what the tools do, and not seen in a run as root yet:**

| What the system's tools leave | Why |
| --- | --- |
| `/etc/passwd-`, `group-`, `shadow-`, `gshadow-`, `subuid-` and `subgid-` | A copy from before the last change. **It can still name our accounts.** The files without the `-` can't |
| `/etc/.pwd.lock` | An empty lock file. It stays if it wasn't there before |
| Lines in the system's journal and in the text files of its log service, such as `/var/log/auth.log` | The tools and systemd say what they did, with the names of our accounts and units |
- If `multi-user.target.wants` was not there before, the installer makes it, writes that down, and removes it when it is empty. If somebody else uses it by then, it stays and is named.

*Left out:* an update in place. It would need two versions side by side and a way back, and an uninstall that keeps the data does the same with parts that are tested anyway.

### The installation's own list

**Built** in [`zcage-install`](../../crates/zcage-install/src/lib.rs) (ZCAG-86). **Nothing was installed with it yet,** and until the review of ZB-M1 it goes past the check for root only on GitHub's machines that are deleted afterwards.

- **[`entries.rs`](../../crates/zcage-install/src/entries.rs) is our own part:** each path of the tables above with its kind, owner and mode, and whether an ordinary uninstall keeps it. It holds data only, like the [list of files](#3-the-list-of-files), and will be compiled into the installer.
- **gVisor's files and the image's come from the list of files.** Each is an entry of its own. So an installation and a launch can't differ.
- **[`packaging/admin-install.toml`](../../packaging/admin-install.toml) is written from both,** for people and for other programs. It says what an installation adds to a machine, with each download's address and SHA-256, and nothing else. What only one CPU has says so in `targets`. The installer doesn't read it.
- **For each member the file has two entries more,** with `{uid}` for their user number: the unit `zcage-helper@{uid}.socket`, which stands, and its socket. `zcage-sockets.service` makes them and not the installer.
- **The command that makes them after a change of the group isn't in the file,** because whoever reads it refuses the whole list for a key that it doesn't know. A comment names it. A declaration that runs it after somebody joins comes later, with the commands for an installation.
- **`entries.rs` and `admin-install.toml` are proof files:** every change needs the proof owner's approval (SEC-GOV-004).

**Tests compare in both directions,** each with something that was written separately: the file with what the program prints, the files of others with the list of files, the units with `packaging/units` and the sockets, links, programs and folders that these name, our programs with what we build, and every path, owner and mode with the table above. Another test will compare the list with a machine before and after ([helper's design](zb-m1-helper.md#the-installer)).

`zcage-install downloads` prints what has to be fetched for this computer, with the digests. Each file keeps its publisher's name, which has the CPU in it. `curl --config` reads it, and takes nothing that doesn't come over https, also after a redirect.

**If Ubuntu's server doesn't answer,** `zcage-install mirrors` prints the same packages with their address at Launchpad, in the same form. `curl` can't try a second address by itself. gVisor's download has only one. The list names these addresses as `mirrors`, and the same digest holds for all of them. A file with another digest is refused, wherever it came from. All 50 packages for both CPUs were fetched from Launchpad on 24 December 2026 and had the listed digest. Whoever changes the list has to try that again.

*Left out:* a TOML reader in the installer. It would be a new package in a program that root runs, only for a text that we wrote ourselves.

## 7. What somebody needs to build the same bytes

Each release has a file `build.json`: the commit, the Rust version, the target, the exact commands, the digests of `Cargo.lock` and of `list.rs`, the version of the C linker and the digest of each program. Together with the repository this is enough to try it again (SEC-GOV-005, SEC-GOV-006). P14 publishes it with a signed statement of GitHub's.

**Built:** [`build-check.sh`](../../packaging/build-check.sh) runs on both Linux CPUs for every pull request.

- **The same bytes twice.** It builds `zcage`, `zcage-audit-collector` and `zcage-copy-writer` from the same commit in two folders, with two home folders for Cargo, and compares them. Rust writes these paths into a program, so the build replaces them with fixed names. `zcage-helper` is missing here, because it has no release build before its guard leaves.
- **A dependency with a wrong digest fails the build.** `Cargo.lock` has the digests, and every command has `--locked`. The script changes one digest in a copy and expects this failure and no other.
- **Seen once on two machines:** for commit `90dd26f` on ARM64, GitHub's machine and one of our own gave the same three digests. Both had Ubuntu 24.04. **Not shown:** a second machine for x86-64, or another version of the linker or the C library. P14 does that for a release.
- **What we can't rebuild:** gVisor's programs and Ubuntu's packages. We take them as their publishers built them. Only the digest says that everybody has the same ones.
- **Not covered:** the C linker and the C library's parts that go into our programs come from the machine that builds. Their versions are written down, not pinned.

## 8. Tests

All with made-up files or changed copies. The names are for `sandbox-cases.txt`.

| Case | Expected | Where |
| --- | --- | --- |
| `check.available`, `check.leaves-nothing` | All conditions named and true. Same mounts, groups, processes and files before and after | Sandbox |
| `check.no-noswap`, `check.no-controller` | The refusal has this name, and the other conditions are there too | Sandbox |
| `check.several` | Two conditions fail at once, and both are named. **Built without root,** for every pair | Without root, and in the sandbox |
| `check.no-helper`, `check.not-a-member` | The name, everything behind it "not checked", and `unknown`. A launch starts nothing | Sandbox |
| `check.not-evaluated` | A made-up kernel series that isn't listed refuses. **Built** | Without root |
| `backend.missing`, `backend.disabled` | With gVisor's folder gone, or `runsc` not executable, there is no marker of the workload, and the trace shows no start of its program on the host | Sandbox |
| `backend.identity` | From outside: each process of the sandbox runs a file with a listed digest | Sandbox |
| `backend.other-name` | A profile with another backend is refused with the name. **Built** | Without root |
| `files.changed`, `files.missing`, `files.extra`, for gVisor and the image | The name of the table, before `runsc` starts | Sandbox |
| `files.withdrawn`, `files.too-old`, `files.wrong-cpu`, for both | The same, with made-up lists. **Built without root** | Without root, and in the sandbox with the tests' own helper |
| An unlisted publisher | The list does not compile. **Built** | Without root |
| `files.replaced` | The test replaces each file between check and use, by renaming and by writing in place. The new one never runs | Sandbox |
| `image.build` | Every listed file and nothing else. A changed or missing download, a link and a path that leads outside refuse. **Built** | Without root |
| `image.tools` | Each tool prints its normal output, and what is not in the image is not found | Sandbox |
| `gvisor.four-files` | The whole list of cases with only four files | Sandbox |
| A wrong digest, and two builds | The build fails. The bytes are the same. **Built** | Without root |
| Contradictions in the list | Each is named. **Built** | Without root |
| The installation's own list | It agrees with this one in both directions. **Built** | Without root |

**For withdrawn and too old versions** the helper needs another list, and the installed one has no way to take one. So the [tests' own helper](zb-m1-peers.md#a-second-program-for-the-tests) gets one more word, `list`, with made-up entries that are compiled in. It is the same program and the same guard, and the words and lists never get into the installed file. The matrix asks to see that such a file never runs, and only a run in the sandbox shows that.

**What can't be shown:** that gVisor's publisher is who we think, that a system outside the list would work or fail, that root can't get around the checks, and that a version with an unknown flaw is refused. The tests of the installation come with P5-6.

## Where this differs from the helper's design

The [helper's design](zb-m1-helper.md) changes with the part that each of these belongs to.

1. Four files of gVisor instead of nine, and gVisor's digests come from the list of files.
2. Programs run from handles, and the image from memory. This closes the gap that the [plan](zb-m1-plan.md) left to P6.
3. The installer reads the downloaded archives itself, and refuses a smaller list number.
4. An ordinary uninstall also keeps `/etc/zcage` and the group `zcage`.
5. `own/` and `own.sums` go away. Our files lie in `/opt/zcage`, with the digests in `sums`.

## The parts

| Part | What | New as root, on GitHub's machines only |
| --- | --- | --- |
| P6-1 | The list of files, the names of the refusals, the minimum and withdrawn entries. Two builds compared. **Built** | Nothing |
| P6-2 | Preflight: the conditions, the list in a refusal, the profile's `backend`. **Built** (ZCAG-78). The facts of the real machine and `check` follow | The mount and the group that `check` tries. The helper does both today for a launch |
| P6-3 | Programs from their handles, the image in memory, four files of gVisor | Mounts in the helper's own mount namespace. The new word of the tests' helper |
| P6-4 | `preview-1` and its cases. **Built** (ZCAG-79): its files as data, and the builder. The installed image and its cases follow | A second image in `/opt/zcage` |
| P5-6 | The installer, with the tables of part 6. **Its list, the reading of archives and the steps are built** (ZCAG-86) | All of it, as the helper's design says |

P6-1 and the first halves of P6-2 and P6-4 need only `main`. The others wait for the helper in its unit (P5-2b and P5-3b).

## What is still open

1. **`ruzstd`.** Approved for the installer only, in exactly this version, after its code was read ([what we know of it](#reading-archives)).
2. **For the project owner to know:** zcage refuses every system that wasn't tested, and the first image has no `git`, Python or Node. Both hold unless the project owner decides otherwise.

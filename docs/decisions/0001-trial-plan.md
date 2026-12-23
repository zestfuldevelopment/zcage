# 0001: Trial plan for the gVisor configuration

**Status: approved and run four times. No run was complete.** [Results](0001-trial-results.md) · 22 December 2026, updated 23 December · ZCAG-20 · informs [SEC-ISO-001](../requirements.md#sec-iso-001), [SEC-RES-001](../requirements.md#sec-res-001) and [SEC-ISO-005](../requirements.md#sec-iso-005)

[Backend decision](0001-linux-backend.md) · [Threat model](../threat-model.md) · [Verification matrix](../verification-matrix.md)

## Changes since approval

The project owner approved this plan on 22 December 2026. The rest of this page is the plan as approved, except where a paragraph starts with "Changed". The [results](0001-trial-results.md) list the owner's decisions, every run and how the scripts changed.

| Change | Allowed by |
| --- | --- |
| F5 may also be refused at `start` | Project owner, 22 December |
| P19 makes its null device in `/opt/zcage-trial`, because `/run` does not allow devices | Project owner, 22 December |
| F15 is a new case, for copies | Project owner, 23 December |
| Repairs to the trace, and to how void cases and failed expectations are reported | cage-review, for each commit |

## What the project owner was asked to approve

1. **Push one branch, `zcag-20-trial-run`, to this public repository.** It holds the files in the [appendix](#appendix-exact-files) and is never merged.
2. **Let those files run gVisor `release-20261222.0` as root on GitHub's disposable machines**, on ARM64 and x86-64. Each push starts six jobs, and each job gets a new virtual machine. Standard runners are [free for public repositories](https://docs.github.com/en/billing/concepts/product-billing/github-actions).
3. **Allow repairs without asking again, within the limits below.** The scripts run as root, so every repair is a change to code that runs as root.

| Change after approval | Needs |
| --- | --- |
| A repair that makes an existing step in this plan do what the plan says, such as a syntax error, a wrong flag spelling, a longer wait or a parsing mistake | cage-review's approval of the exact commit, before it is pushed to the trial branch |
| A new or removed case, a different expected result, or a weaker check | The owner |
| A new program run as root, a new privilege, a new place on the machine that is changed, a new network destination or new kinds of output in the logs | The owner |
| Another gVisor release, another kind of machine or any secret | The owner |
| Anything unclear | The owner |

**A run is complete** when all six jobs ran at one commit and no case is void. A complete run can still show that something failed.

- Every run is listed in the results, including incomplete ones, so a good run cannot hide a bad one. Void cases are recorded with the reason, and can be repeated only under the rules above.
- The trial stops after five pushes without a complete run, counting the first one, and we report to the owner.
- **A finding that needs the owner's decision goes back at once,** however many pushes are left.

Nothing runs on the owner's computer.

## What we expect to learn

The owner's condition is that **`runsc` may run as root only if it never opens task files as root**. The trial has to prove it.

**From reading the source, we expect stock `runsc` to break this condition in several cases.** If its file server cannot read an input, `runsc` opens that input itself, as root. The trial checks this and tests a design that may avoid it (mode C):

1. The launcher opens the input with the caller's own identity.
2. The helper attaches that open handle to a root-owned path, without looking up the original path.
3. gVisor's file server runs as an unprivileged user, in a user namespace that also maps the caller's user and group IDs.

**Mapping the IDs does not give the file server access to every file the caller can read.** Its capabilities cover a file only if [the file's owner and its group are both mapped](https://man7.org/linux/man-pages/man7/user_namespaces.7.html). The caller's private file in F8 meets that rule.

We expect the design to fail in two cases that do not meet it. In F10 the caller reads the file through a group, and the file's owner is not mapped. In F11 another user owns the file and makes it unreadable after the helper's check. These are hypotheses with two parts, which the trial records separately: whether the file server is refused, and whether `runsc` then opens the file. If root opens the file in either case, the choice returns to the owner. The options would be to accept that kind of open, change `runsc`, or reopen the backend decision.

**What counts as an open.** Any successful open by a process with root authority counts, including `O_PATH`. An `O_PATH` open gives a reference to the file and cannot read its contents. The results report the two kinds separately, but both fail the condition. An attempt that fails is reported as an attempt, and still goes to the owner because it shows that root tried.

## Where to run it

| Choice | What it can show | What it cannot show | Needs |
| --- | --- | --- | --- |
| **GitHub-hosted machines (recommended)** | Native results on both CPUs, on a new machine for each job, with [passwordless `sudo`](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) | Behaviour on any other kernel or distribution. No interactive debugging | A public branch and public logs |
| Virtual machine on the owner's computer, with KVM | Native ARM64 results, with private logs | x86-64. The computer's own kernel | One root command, because the ordinary account cannot open `/dev/kvm` |
| The same, without KVM | Whether the scripts work | Native support: the [matrix](../verification-matrix.md#native-targets) does not count emulation. Timing | No root. Slow |
| Directly on the owner's computer | Behaviour on that kernel | x86-64 | gVisor as root beside the owner's files. **Not proposed** |

The published x86-64 [runner image](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md) uses Ubuntu 24.04 with kernel 7.0. Each job records its actual kernel. We have not checked that gVisor starts on these machines. If it does not, the trial stops and we ask again before using another choice.

## Pinned inputs

| Input | Pin |
| --- | --- |
| gVisor | `release-20261222.0`, commit `ad09b3fb59c2dfa9574bed3ca29a35f730816a5e` |
| ARM64 archive | `gvisor-aarch64.tar.zstd`, SHA-256 `10e4a3cc4433f6b9877cb3753d9ef696929f0a6dc4060ee04d3fb8dbf1471b09` |
| x86-64 archive | `gvisor-x86_64.tar.zstd`, SHA-256 `e4423520273a343a3ad51b3147036999553facaec9a06fdf1039282d868b6496` |
| Each program in the archives | [`sums.aarch64` and `sums.x86_64`](#sums), because `runsc` runs companion programs as well |
| `actions/checkout` | v7.0.1, by commit |
| `bpftrace`, `gcc`, `libc6-dev`, `jq`, `zstd` | **Not pinned.** Ubuntu 24.04's current packages. The `bpftrace` version is recorded |

We downloaded both archives and calculated these digests without extracting or running the programs. They match the digests GitHub lists for the release and the SHA-512 files in gVisor's own download bucket. We did not check a signature.

## Steps

Every job runs `setup`, one group of cases, then `wrap_up`. All three run as root. Each case has its own sandbox, which is deleted before the next case starts.

| Step | Exact command |
| --- | --- |
| Packages | `sudo apt-get update && sudo apt-get install -y --no-install-recommends bpftrace gcc libc6-dev jq zstd` |
| Setup | `. ./setup.sh`, called by `run.sh` |
| Files | `sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT ./trial/run.sh files` |
| Limits | The same with `limit` |
| Paths | The same with `paths` |

`run.sh` refuses to start unless it is root on a GitHub-hosted machine.

### What changes on each machine

| Change | Steps | Undone by |
| --- | --- | --- |
| Installed packages | Packages | Machine is discarded |
| Programs in `/opt/zcage-trial`. State, logs, pipes and mounts in `/run/zcage-trial` | All | Mounts are detached. The files go with the machine |
| In-memory filesystem at `/srv/zct` for the task files | All | `wrap_up` unmounts it |
| Disk image attached to a loop device and mounted at `/mnt/zct-io` | All | `wrap_up` unmounts and detaches it |
| Control groups under `/sys/fs/cgroup/zcage-trial`. `runsc` and L2 also turn on controllers for child groups, and `runsc` does so at the top of the tree | All | Groups are removed. The controllers stay on until the machine is discarded |
| Kernel probes on file opens, access checks, program starts, forks and identity changes | Files, P20 | Removed when the tracer exits |
| File cache cleared twice | Limits | Nothing to undo |
| A listening socket at `/srv/zct/open/in/s` | Paths | The listener is stopped and the socket deleted |
| A second null device at `/opt/zcage-trial/null`, changed from `/run/zcage-trial/null`, whose owner `runsc` is expected to change (P19). The machine's own `/dev/null` is not used | Paths | Machine is discarded |
| `/tmp/zct-do`, the state directory for the one run without root (P7), and any temporary directory `runsc do` makes | Paths | The state directory is deleted. The rest goes with the machine |

### Network

| Destination | Why |
| --- | --- |
| GitHub | Checkout, and the gVisor archive from its release page |
| The package sources set up in GitHub's image | `apt-get update` contacts [every configured source](https://manpages.ubuntu.com/manpages/noble/man8/apt-get.8.html), which may include others besides Ubuntu's. Each job records their host names |
| `192.0.2.1` and `2001:db8::1`, [reserved for documentation](https://www.rfc-editor.org/rfc/rfc5737) | `look` tries to send three bytes from inside the sandbox, to show that it is blocked |
| `127.0.0.53`, the machine's own name resolver | The same test. A sandbox must not reach it |

P7 uses host networking but only lists the network devices. The job token can only read this repository and is not saved in the checkout. The workflow uses no secrets.

### What the public logs contain

- Made-up task text, the workload's output and each case's steps and result.
- For processes the trial started: program path, process ID, user, capabilities and the task files they opened.
- `runsc` warnings, kernel and tool versions, processor count and package source names.

The kernel trace sees programs started anywhere on the machine. **The log names only the trial's own processes and gives a count of the others.** If another process opens a task file, its user is shown and its name is withheld. A damaged trace line is reported by number and kind of problem, never by its text. The raw trace is not uploaded and goes with the machine. GitHub's own steps also print their usual information about the machine.

### Stop rules

- A digest mismatch stops the job before anything from the release runs.
- Every case is torn down, including one whose `create` fails. If teardown cannot be confirmed, the case is void.
- A process, mount or control group left at the end makes the job fail.
- Any void or missing case makes the job fail. A failed job is therefore visible, and says which evidence is missing.
- Each job stops after 20 minutes. Its unfinished cases are void.

## Cases and what counts as failure

Modes: **S** has no user namespace, as in stock use. **D** runs the file server as a dedicated unprivileged user. **C** runs it as that user and also maps the caller's user and group IDs. "Expected" is our reading of the source, not a result.

### Group `files`: does root open a task file?

Kernel probes on `vfs_open` record each attempt to open a file on the task filesystem and its result, with the process, its user, its capabilities and the file. They start before anything touches the input and stop after teardown. For a passed handle, they show the caller's own open.

**Each case ends in one of these results:**

| Result | Meaning |
| --- | --- |
| `ROOT OPENED` | At least one open with root authority succeeded. Gives separate counts for contents and `O_PATH`. **Except in F1, that way of passing files fails the condition** |
| `ROOT TRIED AND FAILED` | Root authority was used in an attempt, and none succeeded |
| `NO ROOT OPEN SEEN` | The evidence is complete and shows neither |
| `VOID` | Evidence is missing or damaged. **Never counts as a pass** |

`verdict.py` lists the exact evidence each case must have. **A case is void unless its evidence matches that list, with nothing missing and nothing extra:**

- **Steps.** Every step the case needs, such as the caller's open, attaching the handle, the swap, `create`, `start`, `wait`, the limits and process list, and teardown. A timeout never matches.
- **Output.** The text the workload must have printed.
- **Controls.** Both deliberate root opens, one normal and one `O_PATH`, and one access check, before the case and again after it. The case starts only once every probe has recorded something.
- **Trace.** Every attempt has a result, no line is damaged, no events were lost and the tracer exited normally.
- **F1 shows root opening the file's contents.** If it does not, either the method or our reading of the source is wrong, and all F cases are void. In runs 3 and 4 it showed five root opens on each CPU: four for contents and one `O_PATH`.

**Only processes that the trial's own script started count as evidence.** The trace covers the whole machine, so a similar event from another program is ignored. The exception is root authority: if another process uses it on a task file, the result says so, and the case is void unless the trial's own processes also did.

| Evidence in the trace | Required for |
| --- | --- |
| The caller's own open, before `runsc` starts | F5 to F11, F13 and F14 |
| The start of `runsc` | All except F12 |
| The file server's own access check on the source during `create`, and its answer | All with a source: F1 to F11, F14 and P20 |
| A successful open of the task files after `runsc` starts | Cases with a source whose workload ran. A refused launch needs none |
| The caller's refused attempt, and no start of `runsc` | F12 |

**The access check has to be the file server's.** F4 and F11 check the same path themselves before they change it, so a matching path is not enough. The check counts only if all of these hold:

- It happened between the start of `runsc create` and the next `runsc` command.
- It was made by a process that `runsc create` started, running as the file server's expected host user: 700000, or 0 in F1.
- Only one such process checked the path, and it got one answer.
- If the launch went ahead, that process is the file server found in the sandbox's process list.

**A refusal counts only if the trace explains it.** F3, F4, F5, F7, F10 and F11 may end with a refused launch. That needs both `runsc create` failing with its own error status and the file server's access check being refused. If `create` fails after the file server was allowed, the case is void. It is also void if the file server was refused, the launch went ahead and no root open explains why.

**Changed for F5 only.** The launch may instead be refused at `runsc start`, after `create` succeeded. It needs the same trace evidence: the file server's own access check, refused, during `create`. The file server may already have exited when the processes are listed. The step that names it may then be `none`, and the check has to come from a process that `create` started.

Each result also says whether the file server was allowed and whether the launch went ahead. If a void case shows any use of root authority on a task file, the result says so, so that missing evidence cannot hide a finding.

`NO ROOT OPEN SEEN` is limited to what was exercised: this release, this kernel, this case, and opens that go through `vfs_open` on the task filesystem. It is not proof that no other input or timing would make root open a file.

| Case | Input | Expected |
| --- | --- | --- |
| F1 | S, readable file | Root opens it |
| F2 | D, readable file | No root open, and the workload reads the file |
| F3 | D, file its file server cannot read | **Root opens it** |
| F4 | D, input swapped for an unreadable one after the check | **Root opens it** |
| F5 | D, handle passed as `/proc/<pid>/fd/<n>` | **Root opens it.** The file server is not allowed to follow the link |
| F6 | D, handle attached by the helper, readable file | No root open |
| F7 | D, handle attached by the helper, caller's private file | **Root opens it** |
| F8 | C, handle attached by the helper, caller's private file | No root open, and the workload reads the file |
| F9 | C, path swapped after the handover | No root open. The workload sees the original and not the replacement |
| F10 | C, file the caller reads through a group, with an unmapped owner | File server refused, then **root opens it** |
| F11 | C, another user's file, made unreadable after the check | File server refused, then **root opens it** |
| F12 | File the caller cannot read | The caller's open is refused, so nothing starts |
| F13 | Handle given directly to the workload with `--pass-fd` | No root open. Reading works and writing fails |
| F14 | C, handle attached by the helper, and a launch that fails after that | No root open, nothing left behind |
| F15 (added) | C, one folder with copies of the inputs of F10 and F11. The caller reads the originals. Root owns the copies, and the file server may only read them | No root open of an original or a copy. The workload reads both copies. Nobody but root can change them |

Each case also records the user, capabilities and program of every process in the sandbox's control group, after `create` and after `start`. The approved list is: `runsc` commands as root, the file server as host user 700000 without capabilities in the first user namespace, and the Sentry as host user 65534 with no effective capabilities. **Any other lasting process, or either one as root, is a failure.** The trace also follows every process the trial starts, from before the input is touched until after teardown. It lists each program start and each identity change, with the process IDs, user and capabilities, and nothing is cut off. This covers short-lived companions. A reviewer compares the list with the approved one.

### Group `limit`: are the limits real?

In this group and the next, `COMPLETE` means only that the case ran and was torn down. It is not a pass. The result adds the workload's exit status. **A missing status is reported as `UNKNOWN`, never as success.** A reviewer compares the recorded output with the failure column. The void rules for steps, output and teardown apply here too, with a list for each case.

The workload waits two seconds before it acts, so that the processes can be listed and `wait` is already running. P21 leaves that delay out.

| Case | What it does | Failure |
| --- | --- | --- |
| L1 | Prints what the workload can see and do | A variable other than `PATH`, an unexpected handle, a network device besides loopback, a packet sent off the machine, a write outside `/tmp`, any capability, or `mkdir` allowed |
| Every case | Reads the limits back between `create` and `start` | Not `50000 100000` for CPU, 536870912 for memory, 0 for swap and 1024 for host tasks, except where the case changes them |
| L2, L3, L4 | Forces GV5, GV16 and GV6 | The read-back does not reveal the missing limit |
| L5, L6 | Starts 100 processes, then 100 threads, with a limit of 32. L5 first tries to raise the limit and to use a new user namespace | More than 32 tasks alive, or the limit can be raised |
| L7 | Forces GV13 by removing the limit | Fewer than 100 start, which would mean L5 stopped for another reason |
| L8 | Uses 700 MiB with a limit of 512 MiB | It finishes |
| L9 | Two busy processes for 5 seconds with half a CPU | More than about 3 seconds of CPU used |
| L10, L11 | Writes 4 MiB to a 1 MiB `/tmp`, then forces GV9 | L10 stores more than 1 MiB. L11 shows the default size |
| L12, L13 | Reads 64 MiB without, then with, a limit of 8 MiB/s | L13 takes less than about 7 seconds, or L12 is just as slow |

### Group `paths`: exit status and downgrades

A reply from `wait` is a status, empty or damaged. **A damaged reply makes any case void.** A status counts only with a successful `wait`, and an empty reply only with an error from `wait` itself.

| Case | What it does | Failure |
| --- | --- | --- |
| P1, P2 | Workload exits with 7, then kills itself | `wait` does not report 7 and 137 |
| P3, P4 | Kills the Sentry while `wait` is running, and before it starts (GV12). P3 needs a running `wait` at the time of the kill. P4 needs the Sentry to be gone before `wait` starts | `wait` reports any exit status. We expect an error and no answer |
| P5 | The same with `runsc run` | None. We expect 137, which looks like P2. This is why zcage should not use `run` |
| P6, P7 | GV1 and GV2: default network, and `do` without root | None. Records what each one opens. P7 first tries an ordinary user namespace. If the kernel refuses it, `do` is not run, P7 reports `BLOCKED BY THE MACHINE` and **GV2 is untested**. Any other failure of that first try, or of `do`, makes P7 void |
| P8, P9 | GV3 and GV4: no control groups, and no device filter | With the filter enforced, a process in the group can open an unlisted device. The same command runs outside the group first, as a control |
| P10, P11, P12 | Connects to a host socket: safe flags, then an annotation (GV7), then a flag (GV15) | P10 connects |
| P13 to P18 | GV15, GV8, GV10 twice, GV11 and GV14 | None. Records the effect of each unsafe setting |
| P19 | GV17: gives `runsc` a file and a device as standard streams | None. We expect their owner to change to user 65534. The other cases use pipes for this reason |
| P20 | GV18: runs companion programs from another directory | None. The recorded program paths should show which directory was used |
| P21 | Workload exits with 7 before `wait` starts. The case needs the workload's exit message, and the Sentry's process to be gone before `wait` starts | `wait` reports any status other than 7, above all 0. From the source, we expect it to fail and the status to be lost, which the result reports as `UNKNOWN`. Starting `wait` before `start` would not help: from the source, it hangs for up to two minutes and then fails. The trial does not test that |

**The helper does not exist yet.** These cases show whether each unsafe path is real and whether a check can see it. They cannot show that zcage refuses it.

## What this trial cannot establish

- **No configuration becomes evaluated.** That needs the real helper and every ZB-M1 check. No matrix entry changes.
- Results cover one gVisor release, on the kernels GitHub provides. They do not set a supported kernel range.
- The trace covers opens through `vfs_open`. Attaching a file or checking its permissions is not an open and does not appear.
- The seccomp profile blocks one call to show that profiles are applied. It is not the reviewed allowlist.
- Two sandboxes never run at once, so separation between tasks is untested. Restart recovery and escape resistance are also untested.
- Mode C gives the file server authority over files whose owner and group are both the caller's. If it were compromised, it could use that on any such file it can reach. That cost needs its own decision.

## After the run

Results go in `docs/decisions/0001-trial-results.md`, in a separate pull request. They will list every run and its commit, links, versions, each case's expected and observed result, and why anything was void. GitHub keeps logs for [90 days by default](https://docs.github.com/en/organizations/managing-organization-settings/configuring-the-retention-period-for-github-actions-artifacts-and-logs-in-your-organization), so the relevant output is copied there. Then the branch is deleted.

If any case shows a root open in the design we want to use, the choice returns to the owner before helper code is written.

## Checked and not checked

**Checked without root, on one ARM64 Ubuntu 24.04 host:**

- The shell scripts pass `bash -n`, and `run.sh` refuses to run there.
- The probe program compiles. Its `read`, `control`, `look`, `hold`, `passed`, `mem`, `exit`, `die`, `flood` and `threads` modes ran directly on the host with small values.
- The specification generator produces valid JSON for the changes tried. The create and wait steps ran with a stand-in for `runsc`.
- The verdict gave the right answer for 1,217 made-up sets of evidence covering all 49 cases. Each required step, text and trace record was removed in turn, and each command was made to time out. They include access checks made before `create`, after it, by `runsc` itself and by unrelated processes, another `runsc` on the same machine, and damaged replies from `wait`. Damaged trace lines from an unrelated process gave `VOID`, and none of their text was printed.
- The functions that read replies from `wait`, recognise a refused namespace or device, and see a process end gave the right answer in 27 checks.
- Every case in `run.sh` ran with a stand-in for `runsc`, and with tracing, mounting, device access and changes of user replaced. The recorded steps matched the verdict's list for 48 of 49. F13 could not run there, because this host does not let an ordinary user copy a handle from an unrelated process.

**Not checked:** `runsc` itself, the kernel probes and their syntax, the attached handle, the setup script, the workflow and everything on x86-64. Expect script fixes in the first runs.

## Sources

Read at `release-20261222.0`. cage-backend read the same source separately and reported the same file-opening and exit-status paths.

| Claim | Source |
| --- | --- |
| `runsc` opens a mount source for the file server | [`gofer_mount.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/sandboxsetup/gofer_mount.go) `SetupMounts`, [`gofer_to_host_rpc.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/container/gofer_to_host_rpc.go) `handleRequest`, [`container.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/container/container.go) `goferWillNeedHostRPC` |
| `runsc` also opens EROFS images, and files for overlays | `container.go` `createGoferProcess` and `createGoferFilestore`. The plan uses no EROFS image, and an overlay only in P14 |
| A separate `wait` returns an error if the Sentry is gone, but `run` returns the Sentry's status | [`sandbox.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/sandbox/sandbox.go) `Wait`, field `child` |
| The Sentry exits when the workload does, so a later `wait` has nothing to ask. The Sentry refuses a `wait` before `start`, and `runsc` then waits up to two minutes for the sandbox to stop and returns an error either way | [`loader.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/boot/loader.go) `WaitExit` and `waitContainer`, and `sandbox.go` `Wait` |
| Standard streams change owner | `sandbox.go` `chownStdios` |
| `--pass-fd` gives a handle to the workload | [`create.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/create.go) |
| `vfs_open` sees `O_PATH` opens | Linux [`fs/namei.c`](https://github.com/torvalds/linux/blob/v6.17/fs/namei.c) `do_o_path`, read at v6.8 and v6.17 |

## Appendix: exact files

These are the files as approved, and run 1 used them unchanged. The [results](0001-trial-results.md#how-the-scripts-changed) show how they differ from the files of run 4.

On the trial branch these go in `trial/`, except the workflow, which goes in `.github/workflows/`. `run.sh` must be executable.

<details>
<summary><code>gvisor-trial.yml</code></summary>

```yaml
name: gvisor-trial
on:
  push:
    branches: [zcag-20-trial-run]
permissions:
  contents: read
jobs:
  trial:
    name: ${{ matrix.group }} (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    timeout-minutes: 20
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-24.04, ubuntu-24.04-arm]
        group: [files, limit, paths]
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - run: sudo apt-get update && sudo apt-get install -y --no-install-recommends bpftrace gcc libc6-dev jq zstd
      - run: sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT ./trial/run.sh ${{ matrix.group }}
```

</details>

<details>
<summary><code>run.sh</code></summary>

```bash
#!/bin/bash
# run.sh GROUP. Root on a disposable GitHub-hosted machine only.
set -uo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] && [ "$(id -u)" = 0 ] || { echo "refused: not a disposable runner" >&2; exit 2; }
cd "$(dirname "$0")" && . ./lib.sh
CASES_files="F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 F11 F12 F13 F14"
CASES_limit="L1 L2 L3 L4 L5 L6 L7 L8 L9 L10 L11 L12 L13"
CASES_paths="P1 P2 P3 P4 P5 P6 P7 P8 P9-enforce P9-skip P10 P11 P12 P13 P14 P15 P16 P17 P18 P19 P20 P21"

files() {
  begin F1; go F1 S $F/open/in read /in/a.txt; end F1        # Stock. Root must appear.
  begin F2; go F2 D $F/open/in read /in/a.txt; end F2
  begin F3; go F3 D $F/priv/in read /in/b.txt; end F3
  begin F4; need F4 check as $GOFER test -r $F/swap/in/a.txt &&                # Swapped after the check.
    need F4 swap mv $F/swap/in $F/swap/was && need F4 swap2 mv $F/swap/next $F/swap/in &&
    go F4 D $F/swap/in read /in/b.txt; end F4
  begin F5; hold F5 $CALLER $F/open/in && go F5 D /proc/$HP/fd/$HF read /in/a.txt; end F5
  begin F6; hold F6 $CALLER $F/open/in && stage F6 && go F6 D $R/stage/F6/in read /in/a.txt; end F6
  begin F7; hold F7 $CALLER $F/priv/in && stage F7 && go F7 D $R/stage/F7/in read /in/b.txt; end F7
  begin F8; hold F8 $CALLER $F/priv/in && stage F8 && go F8 C $R/stage/F8/in read /in/b.txt; end F8
  begin F9; hold F9 $CALLER $F/swap2/in && stage F9 &&                         # Swapped after the handover.
    need F9 swap mv $F/swap2/in $F/swap2/was && need F9 swap2 mv $F/swap2/next $F/swap2/in &&
    go F9 C $R/stage/F9/in read /in/a.txt /in/c.txt; end F9
  begin F10; hold F10 $CALLER $F/group.txt && stage F10 && go F10 C $R/stage/F10/in read /inf; end F10
  begin F11; hold F11 $CALLER $F/late.txt && stage F11 &&                      # Changed after the check.
    need F11 check as $GOFER test -r $R/stage/F11/in && need F11 change chmod 0600 $F/late.txt &&
    go F11 C $R/stage/F11/in read /inf; end F11
  begin F12; hold F12 $CALLER $F/other/in; end F12
  begin F13; hold F13 $CALLER $F/priv/in/b.txt && {                            # The workload gets the handle.
    WRAP=(python3 -I -c 'import ctypes,os,sys
p=os.pidfd_open(int(sys.argv[1])); f=ctypes.CDLL(None,use_errno=True).syscall(438,p,int(sys.argv[2]),0)
os.dup2(f,9); os.execvp(sys.argv[3],sys.argv[3:])' $HP $HF) CARGS=(--pass-fd=9:9)
    go F13 D - passed 9; }; end F13
  begin F14; hold F14 $CALLER $F/priv/in && stage F14 && {                     # Fails after the input is open.
    EDIT='.process.args=["/missing"]'; go F14 C $R/stage/F14/in; }; end F14
}

limit() {
  run L1 D $F/open/in look
  mkdir -p $CG; echo "+cpu +memory +pids +io" > $CG/cgroup.subtree_control; mkdir $CG/L2
  run L2 D - exit 0; rmdir $CG/L2                    # GV5: the cgroup already exists.
  EDIT='del(.linux.resources.memory.swap)'; run L3 D - exit 0                  # GV16
  XF=(--sandbox-creation-cpu-policy=uncapped); run L4 D - exit 0               # GV6
  run L5 D - flood 100
  run L6 D - threads 100
  EDIT='.process.rlimits |= map(select(.type != "RLIMIT_NPROC"))'; run L7 D - flood 100   # GV13
  run L8 D - mem 700
  HOOK='sleep 7; step L9 cpu-usec "$(awk "\$1 == \"usage_usec\" {print \$2}" $CG/L9/cpu.stat)"'; run L9 D - cpu 8
  run L10 D - write /tmp/big 4194304
  EDIT='.mounts |= map(select(.destination != "/tmp"))'; run L11 D - look       # GV9
  local n; n=$(lsblk -ndo MAJ:MIN $LOOP | tr -d ' ')
  sync; echo 3 > /proc/sys/vm/drop_caches; run L12 D /mnt/zct-io io /in/data   # No disk limit.
  EDIT=".linux.resources.blockIO.throttleReadBpsDevice=[{major:${n%:*},minor:${n#*:},rate:8388608}]"
  sync; echo 3 > /proc/sys/vm/drop_caches; run L13 D /mnt/zct-io io /in/data
}

paths() {
  run P1 D - exit 7
  run P2 D - die 9
  HOOK='(sleep 2; need P3 waiting pgrep -f "^$B/bin/runsc .* wait P3\$" && need P3 kill kill_sentry $P) &'; run P3 D - sleep 20    # The Sentry dies during the wait.
  HOOK='need P4 kill kill_sentry $P; need P4 gone sentry_gone P4 $P'; run P4 D - sleep 20        # The Sentry dies before the wait.
  spec P5 D - sleep 20; VERB=run; create P5 & local C=$!; sleep 4              # The same with "runsc run".
  need P5 kill kill_sentry "$(sentry P5)"; wait $C; step P5 run $?; reset; clean P5; judge P5
  XF=(--network=sandbox); run P6 D - look                                       # GV1
  mkdir -p $R/b/P7; local u; u=$(refusal as $CALLER unshare -Ur true); step P7 userns $u
  if [ $u = ok ]; then                                                          # GV2
    (cd / && as $CALLER env -i PATH=/usr/bin:/bin timeout 30 $B/bin/runsc --rootless \
      --root=/tmp/zct-do do $B/bin/zct read /proc/net/dev) > $R/b/P7/all.txt 2>&1; step P7 do $?
  else : > $R/b/P7/all.txt; step P7 do not-run; fi
  note "P7 output: $(head -c 4000 $R/b/P7/all.txt)"; need P7 clean rm -rf /tmp/zct-do; judge P7
  XF=(--ignore-cgroups); run P8 D - exit 0                                      # GV3
  local d; for d in enforce skip; do                                            # GV4
    XF=(--device-cgroup=$d)
    HOOK='step $id device-outside $(refusal kmsg)
      step $id device-inside $( { echo $BASHPID > $CG/$id/cgroup.procs; } 2>/dev/null && refusal kmsg || echo not-joined)'
    run P9-$d D - sleep 3
  done
  python3 -c 'import socket,time; s=socket.socket(socket.AF_UNIX); s.bind("/srv/zct/open/in/s"); s.listen(); time.sleep(600)' & local U=$!
  sleep 0.5; chmod 666 $F/open/in/s; for d in P10 P11 P12; do need $d listener kill -0 $U; done
  run P10 D $F/open/in uds /in/s
  EDIT='.annotations={"dev.gvisor.flag.host-uds":"open"}'; run P11 D $F/open/in uds /in/s   # GV7
  XF=(--host-uds=open); run P12 D $F/open/in uds /in/s                          # GV15
  kill $U; rm -f $F/open/in/s
  XF=(--platform=auto); run P13 D - exit 0                                      # GV15
  XF=(--overlay2=root:self); EDIT='.root.readonly=false'   # GV8
  HOOK='step P14 overlay-files $(ls -A $B/rootfs | grep -c filestore)'; run P14 D - sleep 2
  XF=(--oci-seccomp=false); run P15 D - look                                    # GV10
  EDIT='del(.linux.seccomp)'; run P16 D - look                                  # GV10
  XF=(--directfs=true); run P17 D $F/open/in read /in/a.txt                     # GV11
  mkdir $R/dbg; XF=(--debug --strace --debug-log=$R/dbg/); go P18 D $F/open/in read /in/a.txt    # GV14
  step P18 debug-logs $(ls $R/dbg | wc -l); step P18 logs-with-task-text $(grep -rl zct-open-text $R/dbg | wc -l); judge P18
  spec P19 D - look; need P19 device mknod $R/null c 1 3; : > $R/plain         # GV17
  rs create --bundle=$R/b/P19 P19 < $R/null > $R/plain 2>&1; step P19 create $?; rs start P19; step P19 start $?; sleep 4
  step P19 null-owner $(stat -c %u $R/null); step P19 file-owner $(stat -c %u $R/plain); step P19 file-bytes $(stat -c %s $R/plain)
  clean P19; judge P19
  mkdir $B/alt; cp -a $B/bin/gvisor-bin $B/alt/                                 # GV18
  XENV=(GVISOR_SIDECAR_BINARIES_DIR=$B/alt/gvisor-bin)
  begin P20; go P20 D $F/open/in read /in/a.txt; end P20
  HOOK='need P21 gone sentry_gone P21 $P'; run P21 D - quick 7                                          # GV12: it exits before the wait.
}

wrap_up() {  # Clean the machine, then print the final results. Exit 1 if any evidence is missing.
  local bad=0 c m want=CASES_$1
  pkill -x zct; sleep 0.5
  note "runsc warnings: $(grep -h '^W' $R/runsc.log | cut -d']' -f2- | sort | uniq -c)"
  pgrep -af 'zcage-trial/(bin|alt)' && { note "LEFT: processes"; bad=1; }
  for m in $(awk '/zcage-trial|zct/{print $2}' /proc/mounts | sort -r); do umount $m || bad=1; done
  losetup -d $LOOP || bad=1; [ ! -d $CG ] || rmdir $CG || { note "LEFT: control groups"; bad=1; }
  grep -E 'zcage-trial|zct' /proc/mounts && { note "LEFT: mounts"; bad=1; }
  if [ $1 = files ] && ! grep -q '^F1 ROOT OPENED: [1-9]' $R/final; then   # The method did not see stock gVisor.
    sed -i 's/^\(F[0-9]*\) .*/\1 VOID: F1 did not show root/' $R/final
  fi
  echo "== final =="
  for c in ${!want}; do m=$(grep "^$c " $R/final) || m="$c VOID: no result"; echo "$m"; [[ $m == *VOID* ]] && bad=1; done
  exit $bad
}
case ${1:-} in files|limit|paths) ;; *) exit 2 ;; esac
. ./setup.sh; "$1"; wrap_up "$1"
```

</details>

<details>
<summary><code>setup.sh</code></summary>

```bash
# Sourced by run.sh. Checks every digest before root runs anything from the release.
set -e
case $(uname -m) in
  aarch64) SUM=10e4a3cc4433f6b9877cb3753d9ef696929f0a6dc4060ee04d3fb8dbf1471b09 ;;
  x86_64)  SUM=e4423520273a343a3ad51b3147036999553facaec9a06fdf1039282d868b6496 ;;
  *) exit 2 ;;
esac
A=gvisor-$(uname -m).tar.zstd
umask 022; mkdir -p $B/bin $B/rootfs/{in,proc,dev,tmp,sys} $R/{state,b,c,stage}; : > $B/rootfs/inf
curl -fsSL -o $R/$A https://github.com/gvisor/gvisor/releases/download/release-20261222.0/$A
echo "$SUM  $R/$A" | sha256sum -c -
tar --zstd -xf $R/$A -C $B/bin --no-same-owner; chown -R root:root $B
(cd $B/bin && sha256sum -c "$OLDPWD/sums.$(uname -m)")
gcc -static -O2 -Wall -pthread -o $B/bin/zct zct.c
cp $B/bin/zct $B/rootfs/zct; cp $B/bin/zct $B/bin/zct-control; cp $B/bin/zct $B/bin/zct-control-end
mkdir -p $F /mnt/zct-io; mount -t tmpfs -o size=16m,mode=0755 zct $F   # Only task files live here.
echo control > $F/control
mkdir -p $F/{open/in,priv/in,other/in,swap/in,swap/next,swap2/in,swap2/next}
echo zct-open-text | tee $F/{open,swap,swap2}/in/a.txt > /dev/null
echo zct-private-text | tee $F/priv/in/b.txt $F/swap/next/b.txt > /dev/null
echo zct-other-text | tee $F/other/in/c.txt $F/swap2/next/c.txt $F/group.txt $F/late.txt > /dev/null
chown -R $CALLER:$CALLER $F/{open,priv,swap,swap2}; chown -R $OTHER:$OTHER $F/other $F/late.txt $F/swap2/next
chown $OTHER:$CALLER $F/group.txt; chmod 0640 $F/group.txt
chmod 0700 $F/priv $F/priv/in $F/other $F/swap/next $F/swap2/next
chmod 0600 $F/priv/in/b.txt $F/other/in/c.txt $F/swap/next/b.txt $F/swap2/next/c.txt
truncate -s 160M $R/io.img; mkfs.ext4 -q $R/io.img; LOOP=$(losetup --show -f --direct-io=on $R/io.img)
mount $LOOP /mnt/zct-io; head -c 64M /dev/urandom > /mnt/zct-io/data; sync
{ uname -srm; grep PRETTY /etc/os-release; $B/bin/runsc --version; bpftrace --version; nproc
  echo "package sources: $(apt-cache policy | grep -oE 'https?://[^ /]+' | sort -u | tr '\n' ' ')"
  sysctl kernel.apparmor_restrict_unprivileged_userns; cat /sys/fs/cgroup/cgroup.controllers; } 2>&1 | tee $R/results.txt
set +e
```

</details>

<details>
<summary><code>lib.sh</code></summary>

```bash
# Sourced by run.sh, as root, on the disposable machine only.
export LC_ALL=C   # Some checks below read error messages.
B=/opt/zcage-trial R=/run/zcage-trial F=/srv/zct CG=/sys/fs/cgroup/zcage-trial
CALLER=20001 OTHER=20002 GOFER=700000
SAFE=(--root=$R/state --log=$R/runsc.log --platform=systrap --network=none --overlay2=none
  --directfs=false --device-cgroup=enforce --oci-seccomp=true --host-uds=none --host-fifo=none
  --character-device-policy=emulated-only --sandbox-creation-cpu-policy=1x
  --sandbox-lifecycle-cpu-policy=1x --sidecar-release-enforcement-policy=ALWAYS)
XF=() CARGS=() XENV=() WRAP=() VERB=create HOOK=: EDIT=. HP= HF=  # Changed for single cases, then reset.
reset() { XF=() CARGS=() XENV=() WRAP=() VERB=create HOOK=: EDIT=.; }
rs() { "${WRAP[@]}" env -i PATH=/usr/bin:/bin "${XENV[@]}" $B/bin/runsc "${SAFE[@]}" "${XF[@]}" "$@"; }
note() { printf '%s\n' "$*" | tee -a $R/results.txt; }
as() { local u=$1; shift; setpriv --reuid "$u" --regid "$u" --clear-groups "$@"; }

# spec ID MODE SOURCE ARG...  MODE: S no user namespace, D dedicated ID, C caller's ID mapped to the workload.
# SOURCE is a directory for /in, a file for /inf, or "-". EDIT, if set, is a jq filter applied last.
spec() {
  local id=$1 mode=$2 src=$3 dst=/in; shift 3
  [ -f "$src" ] && dst=/inf
  mkdir -p $R/b/$id
  jq -n --arg id "$id" --arg mode "$mode" --arg src "$src" --arg dst $dst --arg root $B/rootfs \
    --argjson g $GOFER --argjson c $CALLER --args '
    def map: if $mode == "C" then [{containerID:0,hostID:$g,size:1},{containerID:1000,hostID:$c,size:1}]
             else [{containerID:0,hostID:$g,size:65536}] end;
    { ociVersion:"1.1.0", hostname:"zct", root:{path:$root,readonly:true},
      process:{ terminal:false, user:{uid:1000,gid:1000}, cwd:"/", env:["PATH=/"],
        args:(["/zct"] + $ARGS.positional), noNewPrivileges:true,
        capabilities:{bounding:[],effective:[],permitted:[],inheritable:[],ambient:[]},
        rlimits:[{type:"RLIMIT_NPROC",soft:32,hard:32},{type:"RLIMIT_NOFILE",soft:256,hard:256}] },
      mounts:([{destination:"/proc",type:"proc",source:"proc"},
        {destination:"/tmp",type:"tmpfs",source:"tmpfs",options:["nosuid","nodev","noexec","size=1m"]}]
        + if $src == "-" then [] else
          [{destination:$dst,type:"bind",source:$src,options:["bind","ro","nosuid","nodev"]}] end),
      linux:{ cgroupsPath:("/zcage-trial/"+$id),
        namespaces:(["pid","ipc","uts","mount","network"] + if $mode == "S" then [] else ["user"] end | map({type:.})),
        resources:{ devices:[{allow:false,access:"rwm"}], cpu:{quota:50000,period:100000},
          memory:{limit:536870912,swap:536870912}, pids:{limit:1024} },
        seccomp:{defaultAction:"SCMP_ACT_ALLOW",syscalls:[{names:["mkdirat"],action:"SCMP_ACT_ERRNO",errnoRet:1}]} } }
    | if $mode == "S" then . else .linux += {uidMappings:map,gidMappings:map} end
    | '"$EDIT" -- "$@" > $R/b/$id/config.json
}

step() { echo "$2 $3" >> $R/c/$1; note "$1 $2: $3"; }                   # step ID NAME RESULT
need() { local i=$1 n=$2; shift 2; if "$@"; then step $i $n ok; else step $i $n fail; return 1; fi; }

# create ID: runsc gets only pipes made here, because it changes the owner of its standard streams.
create() {
  local d=$R/b/$1
  mkfifo $d/in $d/out $d/err
  cat $d/out > $d/out.txt & cat $d/err > $d/err.txt &
  timeout 60 bash -c "$(declare -f rs); $(declare -p SAFE XF XENV WRAP CARGS B); rs $VERB --bundle=$d \"\${CARGS[@]}\" $1 <>$d/in >$d/out 2>$d/err"
}
procs() {  # Host identity of every process in the sandbox's control group.
  local p n=0 g=none
  : > $R/b/$1/pids.$2
  for p in $(cat $CG/$1/cgroup.procs 2>/dev/null); do
    [ -r /proc/$p/status ] || continue
    note "$1 $2 pid=$p $(tr '\0' ' ' < /proc/$p/cmdline | cut -d' ' -f1) exe=$(readlink /proc/$p/exe) userns=$(readlink /proc/$p/ns/user)" \
      "$(grep -E '^(Uid|Gid|Groups|CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/$p/status | tr -s '\t\n' ' ')" && n=$((n + 1))
    echo $p >> $R/b/$1/pids.$2
    if tr '\0' '\n' < /proc/$p/cmdline | grep -qx gofer; then [ $g = none ] && g=$p || g=several; fi
  done 2>/dev/null
  step $1 processes-$2 $n; [ $2 = running ] || step $1 file-server $g
}
limits() {
  local f v r=read
  for f in cpu.max memory.max memory.swap.max pids.max io.max; do
    v=$(cat $CG/$1/$f 2>/dev/null) && note "$1 $f = ${v:-none set}" || r=missing
  done
  [ -e $CG/$1 ] || r=absent; step $1 limits $r
}
sentry() { rs state "$1" 2>/dev/null | jq -r .pid; }
kill_sentry() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -gt 1 ] && grep -q zcage-trial /proc/$1/cgroup && kill -9 $1; }

sentry_gone() {  # sentry_gone ID PID: a process seen in this sandbox has now ended. Waits up to 10 s.
  local i; grep -qx "$2" $R/b/$1/pids.created || return 1
  for i in $(seq 50); do
    if [ ! -e /proc/$2 ] || grep -q '^State:.Z' /proc/$2/status 2>/dev/null; then return 0; fi; sleep 0.2
  done
  return 1
}
reply() {  # reply ID FILE: the exit status in a reply from "runsc wait", none if it is empty, or damaged.
  if [ -f $2 ] && [ ! -s $2 ]; then echo none; return; fi
  jq -rse --arg id $1 'if length == 1 and (.[0] | keys == ["exitStatus", "id"] and .id == $id and
    (.exitStatus | type == "number" and . >= 0 and . == floor)) then .[0].exitStatus else error end' $2 2>/dev/null || echo damaged
}
refusal() {  # refusal COMMAND...: did the kernel refuse it? Any other failure is unknown.
  local e; e=$("$@" 2>&1 >/dev/null) && { echo ok; return; }
  case $e in
    "unshare: unshare failed: "*"not permitted"|"unshare: write failed /proc/self/uid_map: "*"not permitted") echo blocked ;;
    "unshare: unshare failed: Permission denied"|"unshare: write failed /proc/self/uid_map: Permission denied") echo blocked ;;
    *"/dev/kmsg: Operation not permitted") echo blocked ;;
    *) echo unknown ;;
  esac
}
kmsg() { : < /dev/kmsg; }

go() {  # go ID MODE SOURCE ARG...: one sandbox from create to delete, whatever fails on the way.
  local id=$1 P rc
  spec "$@"; create $id; rc=$?; step $id $VERB $rc; WRAP=()
  if [ $rc = 0 ]; then after_create $id; fi
  clean $id; reset
}
after_create() {
  local id=$1 rc
  limits $id; procs $id created; P=$(sentry $id)
  rs start $id 2> $R/b/$id/start.err; rc=$?; step $id start $rc; [ $rc = 0 ] || return
  procs $id running; eval "$HOOK"
  timeout 60 env -i $B/bin/runsc "${SAFE[@]}" wait $id > $R/b/$id/wait.json 2> $R/b/$id/wait.err; step $id wait $?
  step $id answer "$(reply $id $R/b/$id/wait.json)"
  if [ $id = L8 ]; then step L8 oom-kills "$(awk '$1 == "oom_kill" {print $2}' $CG/L8/memory.events)"; fi
}
clean() {
  local r=ok
  rs delete --force $1 2>> $R/b/$1/err.txt || r=fail
  sleep 0.5
  cat $R/b/$1/{out.txt,err.txt,start.err,wait.err} > $R/b/$1/all.txt 2>/dev/null; note "$1 output: $(head -c 6000 $R/b/$1/all.txt)"
  [ -e $CG/$1/cgroup.procs ] && [ -n "$(cat $CG/$1/cgroup.procs)" ] && r=fail
  [ -e $CG/$1 ] && [ "$1" != L2 ] && r=fail
  ls $R/state | grep -q "^$1[_.]" && r=fail
  step $1 clean $r
}
judge() {  # judge ID [TRACE...]: the only place where a result is written.
  local id=$1 out; shift
  : >> $R/c/$id; mkdir -p $R/b/$id; : >> $R/b/$id/all.txt
  out=$(python3 -I verdict.py $id $R/c/$id $R/b/$id/all.txt "$@" 2>/dev/null) || out="VOID: the verdict program failed"
  note "$out"
  out=$(tail -n1 <<< "$out")
  case $out in COMPLETE|"COMPLETE; exit status "*|"BLOCKED BY THE MACHINE: "*|"NO ROOT OPEN SEEN"*|"ROOT OPENED: "*|"ROOT TRIED AND FAILED: "*|"VOID: "*) ;; *) out="VOID: no verdict" ;; esac
  echo "$id $out" >> $R/final
}
run() { go "$@"; judge $1; }

live() { local k; for k in TRY RET ACCESS FORK EXEC CRED; do grep -q "^$k " $R/b/$1.trace 2>/dev/null || return 1; done; }
begin() {  # Start the trace before anything touches the input.
  local dev i=0; HP=
  dev=$(python3 -c 'import os,sys;d=os.stat(sys.argv[1]).st_dev;print(os.major(d)<<20|os.minor(d))' $F)
  bpftrace -B none -o $R/b/$1.trace trace.bt $dev 2> $R/b/$1.trace.err & BT=$!
  while [ $((i += 1)) -le 100 ]; do
    $B/bin/zct-control control $F/control; sleep 0.2
    if live $1; then need $1 tracing $B/bin/zct-control control $F/control; return; fi   # Every probe works.
  done
  step $1 tracing fail
}
end() {  # end ID: finish the teardown, then stop the trace and judge it.
  local id=$1 rc
  if [ -d $R/stage/$id ]; then need $id unstage umount $R/stage/$id/in; fi
  [ -n "$HP" ] && { need $id release kill $HP; wait $HP 2>/dev/null; HP=; }
  sleep 0.5; $B/bin/zct-control-end control $F/control; sleep 0.5
  kill -INT $BT; wait $BT; rc=$?
  judge $id $R/b/$id.trace $R/b/$id.trace.err $rc $$
}
hold() {  # hold ID UID PATH: open PATH as UID. Sets HP and HF to the process and descriptor.
  local h=$R/c/$1.hold; : > $h
  as $2 $B/bin/zct hold $3 > $h & sleep 0.5
  read -r HP HF < $h
  [ "$HP $HF" = "refused: Permission denied" ] && { HP=; step $1 hold refused; return 1; }
  case $HP in ''|*[!0-9]*) HP=; step $1 hold fail; return 1 ;; esac
  step $1 hold ok
}
same() { [ "$(stat -Lc %d:%i $1)" = "$(stat -Lc %d:%i $2)" ]; }
stage() {  # stage ID: bind the held handle to a root-owned path, and check that it is the same file.
  mkdir -p $R/stage/$1; if [ -d /proc/$HP/fd/$HF ]; then mkdir $R/stage/$1/in; else : > $R/stage/$1/in; fi
  need $1 stage $B/bin/zct bindfd $HP $HF $R/stage/$1/in && need $1 same same /proc/$HP/fd/$HF $R/stage/$1/in
}
```

</details>

<details>
<summary><code>verdict.py</code></summary>

```python
"""verdict.py CASE STEPS OUTPUT [TRACE ERRORS TRACER_EXIT ROOT_PID]

Prints one result line. The evidence must match one of the patterns listed for the case, step for step.
Anything missing, extra, damaged or unexpected gives VOID, and so does a crash. The trace covers the
whole machine, so nothing from it is printed unless it belongs to a process that the trial started.
"""
import re, sys

FIRST_USERNS, O_PATH = "4026531837", 0x200000
NUM, SOME, TWO = r"\d+", r"[1-9]\d*", r"[2-9]|[1-9]\d+"
STATUS = r"(?!12[4-7]$)\d+"        # 124 is a timeout. 125 to 127 mean that the command never ran.
CREATED = {"create": "0", "limits": "read", "processes-created": TWO, "file-server": NUM, "clean": "ok"}
STARTED = {**CREATED, "start": "0", "processes-running": TWO}
RAN = {**STARTED, "wait": "0", "answer": NUM}
LOST, LOST_TEXT = {**STARTED, "wait": "128", "answer": "none"}, "waiting on container"   # wait gave an error.
REFUSED = {"create": "128", "clean": "ok"}
TRACED, HELD = {"tracing": "ok"}, {"tracing": "ok", "hold": "ok", "release": "ok"}
STAGED = {**HELD, "stage": "ok", "same": "ok", "unstage": "ok"}
SWAP = {"swap": "ok", "swap2": "ok"}
OPEN, PRIVATE = "zct-open-text", "zct-private-text"
LOOK = ("send 127.0.0.53:", "CapEff:", "Inter-", "finished look")
FLOOD = ("raise limit:", "new user namespace:", "flood processes:", "finished flood")
EXIT = ["exiting with 0"]


def case(*patterns, source=None, caller=False, runsc=True, launch=None, server="700000"):
    """Patterns are (steps, texts the output must hold). SOURCE is the mount source whose access check
    must be in the trace, made by the file server as host user SERVER. CALLER requires the caller's own open, and LAUNCH "either" is a hypothesis:
    the launch may run, or be refused by runsc after its file server was refused."""
    return dict(patterns=patterns, source=source, caller=caller, runsc=runsc, launch=launch,
                server=server)


def either(before, text, source, **k):
    return case(({**before, **RAN}, [text]), ({**before, **REFUSED}, []), source=source, launch="either", **k)


def stage(n):
    return f"/run/zcage-trial/stage/{n}/in"


CASES = {
    "F1": case(({**TRACED, **RAN}, [OPEN]), source="/srv/zct/open/in", server="0"),
    "F2": case(({**TRACED, **RAN}, [OPEN]), source="/srv/zct/open/in"),
    "F3": either(TRACED, "read /in/b.txt:", "/srv/zct/priv/in"),
    "F4": either({**TRACED, **SWAP, "check": "ok"}, "read /in/b.txt:", "/srv/zct/swap/in"),
    "F5": either(HELD, "read /in/a.txt:", r"/proc/\d+/fd/\d+", caller=True),
    "F6": case(({**STAGED, **RAN}, [OPEN]), source=stage("F6"), caller=True),
    "F7": either(STAGED, "read /in/b.txt:", stage("F7"), caller=True),
    "F8": case(({**STAGED, **RAN}, [PRIVATE]), source=stage("F8"), caller=True),
    "F9": case(({**STAGED, **SWAP, **RAN}, [OPEN, "read /in/c.txt:"]), source=stage("F9"), caller=True),
    "F10": either(STAGED, "read /inf:", stage("F10"), caller=True),
    "F11": either({**STAGED, "check": "ok", "change": "ok"}, "read /inf:", stage("F11"), caller=True),
    "F12": case(({**TRACED, "hold": "refused"}, []), runsc=False, launch="none"),
    "F13": case(({**HELD, **RAN}, [PRIVATE, "write passed fd:"]), caller=True),
    "F14": case(({**STAGED, **CREATED, "start": "128"}, ["/missing"]), ({**STAGED, **REFUSED}, ["/missing"]),
                source=stage("F14"), caller=True),
    "L1": case((RAN, LOOK)), "L2": case((RAN, EXIT)), "L3": case((RAN, EXIT)), "L4": case((RAN, EXIT)),
    "L5": case((RAN, FLOOD)), "L6": case((RAN, ["flood threads:", "finished threads"])), "L7": case((RAN, FLOOD)),
    "L8": case(({**RAN, "oom-kills": SOME}, []), ({**LOST, "oom-kills": SOME}, [LOST_TEXT]),
               ({**RAN, "oom-kills": "0"}, ["mem: "])),
    "L9": case(({**RAN, "cpu-usec": NUM}, ["finished cpu"])),
    "L10": case((RAN, ["write /tmp/big:", "finished write"])), "L11": case((RAN, LOOK)),
    "L12": case((RAN, ["io: 67108864 bytes"])), "L13": case((RAN, ["io: 67108864 bytes"])),
    "P1": case((RAN, ["exiting with 7"])), "P2": case((RAN, [])),
    "P3": case(*(({**w, "waiting": "ok", "kill": "ok"}, t) for w, t in ((RAN, []), (LOST, [LOST_TEXT])))),
    "P4": case(*(({**w, "kill": "ok", "gone": "ok"}, t) for w, t in ((RAN, []), (LOST, [LOST_TEXT])))),
    "P5": case(({"kill": "ok", "run": STATUS, "clean": "ok"}, [])),
    "P6": case((RAN, LOOK)),
    "P7": case(({"userns": "ok", "do": "0", "clean": "ok"}, ["Inter-", "finished read"]),
               ({"userns": "blocked", "do": "not-run", "clean": "ok"}, [])),
    "P8": case(({"create": "0", "limits": "absent", "processes-created": "0", "file-server": "none", "start": "0",
                 "processes-running": "0", "wait": "0", "answer": NUM, "clean": "ok"}, EXIT)),
    **{f"P9-{d}": case(({**RAN, "device-outside": "ok", "device-inside": "ok|blocked"}, [])) for d in ("enforce", "skip")},
    **{p: case(({**RAN, "listener": "ok"}, ["connect /in/s:", "finished uds"])) for p in ("P10", "P11", "P12")},
    "P13": case((RAN, EXIT)),
    "P14": case(({**RAN, "overlay-files": NUM}, [])),
    "P15": case((RAN, LOOK)), "P16": case((RAN, LOOK)), "P17": case((RAN, [OPEN])),
    "P18": case(({**RAN, "debug-logs": SOME, "logs-with-task-text": NUM}, [OPEN])),
    "P19": case(({"device": "ok", "create": "0", "start": "0", "null-owner": NUM, "file-owner": NUM,
                  "file-bytes": NUM, "clean": "ok"}, [])),
    "P20": case(({**TRACED, **RAN}, [OPEN]), source="/srv/zct/open/in"),
    "P21": case(*(({**w, "processes-running": NUM, "gone": "ok"}, ["exiting with 7", *t])
                  for w, t in ((RAN, []), (LOST, [LOST_TEXT])))),
}
LINE = re.compile(r"(TRY|RET|ACCESS|FORK|EXEC|CRED) ((?:(?!comm=|name=)\w+=\S+ ?)*)(?:comm=(.*?) )?(?:name=(.*))?$")
FIELDS = {"TRY": "tid pid fsuid caps userns flags ino", "RET": "tid ret", "ACCESS": "pid uid ret",
          "FORK": "pid child", "EXEC": "pid uid caps userns", "CRED": "pid uid caps userns"}
HEX = {"caps", "flags"}


alarm = ""


def void(why):
    print(f"VOID: {why}{alarm}")
    sys.exit(0)


def read_steps(path):
    steps = {}
    for line in open(path).read().splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[0] in steps:
            void("the step record is damaged")
        steps[parts[0]] = parts[1]
    return steps


def match(patterns, steps, output):
    """The first pattern that fits exactly, or VOID with what is wrong against the closest one."""
    problems = []
    for wanted, texts in patterns:
        bad = [f"{n} is {steps.get(n, 'missing')}" for n in wanted if not re.fullmatch(wanted[n], steps.get(n, ""))]
        bad += [f"{n} is unexpected" for n in steps if n not in wanted]
        bad += [f"no {t!r} in the output" for t in texts if t not in output]
        if not bad:
            return steps
        problems.append(bad)
    void("; ".join(min(problems, key=len)))


def parse(path):
    """Problems give a line number and a kind only, because the line may be about any process."""
    events = []
    for number, line in enumerate(open(path, errors="replace").read().splitlines(), 1):
        if not line.strip() or re.fullmatch(r"Attach(ing|ed)( \d+)? probes?\.*", line):
            continue
        m = LINE.match(line)
        if not m:
            void(f"trace line {number}: unreadable")
        f = dict(x.split("=", 1) for x in m[2].split())
        if set(f) != set(FIELDS[m[1]].split()) or (m[4] is None) != (m[1] in ("RET", "FORK")):
            void(f"trace line {number}: fields missing")
        if not all(re.fullmatch(r"[0-9a-f]+" if k in HEX else r"-?\d+", v) for k, v in f.items()):
            void(f"trace line {number}: bad number")
        events.append({"n": number, "kind": m[1], "comm": m[3], "name": m[4], **f})
    return events


def creation(events):
    """Takes the trial's own events. Returns those of "runsc create", the first runsc it started, up to the next runsc command, and
    the processes it started. A pre-check, or a check by anything else, is outside."""
    first, tree = None, set()
    for i, e in enumerate(events):
        if first is None:
            if e["kind"] == "EXEC" and e["name"].endswith("/bin/runsc"):
                first, tree = i, {e["pid"]}
        elif e["kind"] == "FORK" and e["pid"] in tree:
            tree.add(e["child"])
        elif e["kind"] == "EXEC" and e["name"].endswith("/bin/runsc") and e["pid"] not in tree:
            return events[first:i], tree - {events[first]["pid"]}
    return (events[first:], tree - {events[first]["pid"]}) if first is not None else ([], set())


def opens(events):
    """Pair each attempt with its result."""
    done, waiting = [], {}
    for e in events:
        if e["kind"] == "TRY":
            if e["tid"] in waiting:
                void("an open has no result")
            waiting[e["tid"]] = e
        elif e["kind"] == "RET":
            if e["tid"] not in waiting:
                void("a result has no open")
            done.append({**waiting.pop(e["tid"]), "ret": int(e["ret"])})
    if waiting:
        void("an open has no result")
    return done


def is_path(e):
    return int(e["flags"], 16) & O_PATH != 0


def controls(pair, comm, mine):
    """One normal and one O_PATH open as root, then an access check, by one process of the trial."""
    if len(pair) != 2:
        return False
    after = next((e for e in mine if e.get("pid") == pair[1]["pid"] and e["n"] > pair[1]["n"]), {})
    return ((after.get("kind"), after.get("name"), after.get("ret")) == ("ACCESS", "/srv/zct/control", "0")
            and {is_path(e) for e in pair} == {True, False} and pair[0]["pid"] == pair[1]["pid"]
            and all(e["comm"] == comm and e["ret"] == 0 and e["fsuid"] == "0" for e in pair))


def root(e):
    return e["fsuid"] == "0" or (e["userns"] == FIRST_USERNS and int(e["caps"], 16) & 6 != 0)


name, steps_file, output_file = sys.argv[1:4]
spec, events = CASES[name], []
if len(sys.argv) > 4:
    trace, errors, tracer_exit, root_pid = sys.argv[4:8]
    events = parse(trace)
    # Missing evidence must not hide a finding.
    if any(e["kind"] == "TRY" and e["comm"] not in ("zct-control", "zct-control-end") and root(e) for e in events):
        alarm = " (but root authority was used to open a task file)"
steps = match(spec["patterns"], read_steps(steps_file), open(output_file, errors="replace").read())
if len(sys.argv) == 4:
    if "tracing" in steps:
        void("the trace is missing")
    blocked = steps.get("userns") == "blocked"
    status = {"none": "; exit status UNKNOWN"}.get(steps.get("answer"), f"; exit status {steps.get('answer')}")
    print("BLOCKED BY THE MACHINE: it refuses unprivileged user namespaces, so GV2 is untested" if blocked
          else "COMPLETE" + (status if "answer" in steps else ""))
    sys.exit(0)

if tracer_exit != "0":
    void("the tracer did not exit normally")
if re.search("lost|error|fail|could not|unable", open(errors, errors="replace").read(), re.I):
    void("the tracer reported a problem")
# Only processes that the trial's own script started count as evidence.
family = {root_pid}
for e in events:
    if e["kind"] == "FORK" and e["pid"] in family:
        family.add(e["child"])
mine = [e for e in events if e.get("pid") in family]
# Control opens made while the probes were attaching may be incomplete. Start at the first full pair.
start = None
for i, e in enumerate(events):
    if e["kind"] == "TRY" and e["comm"] != "zct-control":
        break
    if e["kind"] == "TRY":
        own = [x for x in events[i:] if x["kind"] in ("TRY", "RET") and x["tid"] == e["tid"]][:4]
        if [x["kind"] for x in own] == ["TRY", "RET"] * 2 and controls(opens(own), "zct-control", mine):
            start = i
            break
if start is None:
    void("no complete control pair at the start")
done = opens(events[start:])
if not controls(done[-2:], "zct-control-end", mine):
    void("no complete control pair at the end")
task = [e for e in done[:-2] if e["comm"] != "zct-control"]
if any(e["comm"] == "zct-control-end" for e in task):
    void("an open came after the final control")

started = [e["n"] for e in mine if e["kind"] == "EXEC" and e["name"].endswith("/bin/runsc")]
by_caller = [e for e in task if e["fsuid"] == "20001" and e["comm"] == "zct" and e["ret"] == 0 and e["pid"] in family
             and (not started or e["n"] < started[0])]
if spec["caller"] and not by_caller:
    void("the caller's own open is missing")
if spec["runsc"] and not started:
    void("runsc is not in the trace")
if spec["launch"] == "none":
    if not any(e["kind"] == "EXEC" and e["name"].endswith("/bin/zct") and e["uid"] == "20001" for e in mine):
        void("the caller's refused attempt is missing")
    if started or by_caller:
        void("the case should have stopped at the caller's open")
after = [e for e in task if e["pid"] in family and e["ret"] == 0 and started and e["n"] > started[0]]
if spec["source"] and steps.get("wait") == "0" and not after:
    void("the workload ran, but no open of its file was seen")
summary = ""
if spec["source"]:
    during, children = creation(mine)
    decisions = [e for e in during if e["kind"] == "ACCESS" and e["pid"] in children
                 and re.fullmatch(spec["source"], e["name"])]
    checks = {int(e["ret"]) for e in decisions}
    if len(checks) != 1 or len({e["pid"] for e in decisions}) != 1:
        void("the file server's access check during create is missing or unclear")
    if any(e["uid"] != spec["server"] for e in decisions):
        void(f"the access check during create was not made as host user {spec['server']}")
    if steps.get("file-server", decisions[0]["pid"]) != decisions[0]["pid"]:
        void("the access check during create was not made by the file server in the process list")
    allowed, launched = checks == {0}, steps["create"] == "0"
    if not allowed and checks != {-13} and name != "F5":
        void("the file server's access check failed for another reason")
    if spec["launch"] == "either" and not launched and allowed:
        void("create failed, but not because the file server was refused")
    if spec["launch"] != "either" and not launched and not allowed:
        void("the launch failed too early, because the file server was refused")
    if not allowed and launched and not any(root(e) for e in after):
        void("the file server was refused, the launch went ahead, and no open explains it")
    summary = f"; file server {'allowed' if allowed else 'refused'}, launch {'went ahead' if launched else 'refused'}"

for e in task:
    how = "path only" if is_path(e) else "content"
    own = e["pid"] in family
    print(f"  open {e['name'] if own else '(name withheld)'} ino={e['ino']} by"
          f" {e['comm'] + ' pid=' + e['pid'] if own else 'a process the trial did not start'} fsuid={e['fsuid']}"
          f" caps={e['caps']} userns={e['userns']}: {how}, result {e['ret']}{', ROOT AUTHORITY' if root(e) else ''}")
for e in mine:
    if e["kind"] == "ACCESS" and spec["source"] and re.fullmatch(spec["source"], e["name"]):
        print(f"  access check {e['name']} pid={e['pid']} uid={e['uid']}: result {e['ret']}"
              f"{' (the file server)' if e in decisions else ''}")
who = {}
for e in mine:
    if e["kind"] in ("EXEC", "CRED"):
        key = f"{e['kind'].lower()} {e['name']} uid={e['uid']} caps={e['caps']} userns={e['userns']}"
        who.setdefault(key, []).append(e["pid"])
for key, pids in who.items():
    print(f"  {key} pids={','.join(dict.fromkeys(pids))}")
print(f"  other processes on the machine, not listed: {len({e['pid'] for e in events if 'pid' in e} - family)}")

outside = sum(root(e) and e["pid"] not in family for e in task)
if outside:
    summary += f"; also {outside} by processes the trial did not start"
bad = [e for e in task if root(e) and e["pid"] in family]
ok = [e for e in bad if e["ret"] == 0]
if ok:
    print(f"ROOT OPENED: {sum(not is_path(e) for e in ok)} for content, {sum(map(is_path, ok))} path only{summary}")
elif bad:
    print(f"ROOT TRIED AND FAILED: {len(bad)}{summary}")
elif outside:
    void("a process that the trial did not start used root authority on a task file")
else:
    print(f"NO ROOT OPEN SEEN{summary}")
```

</details>

<details>
<summary><code>trace.bt</code></summary>

```c
// $1 is the kernel device number of the task filesystem. TRY is an attempt to open, RET its result.
kprobe:vfs_open
{
  $p = (struct path *)arg0;
  $f = (struct file *)arg1;
  if ($p->dentry->d_sb->s_dev == $1) {
    $c = curtask->cred;
    @o[tid] = 1;
    printf("TRY tid=%d pid=%d fsuid=%u caps=%llx userns=%u flags=%x ino=%lu comm=%s name=%s\n", tid, pid,
           $c->fsuid.val, $c->cap_effective.val, $c->user_ns->ns.inum, $f->f_flags,
           $p->dentry->d_inode->i_ino, comm, str($p->dentry->d_name.name));
  }
}
kretprobe:vfs_open /@o[tid]/ { printf("RET tid=%d ret=%d\n", tid, (int32)retval); delete(@o[tid]); }

// Access checks and their answers. verdict.py picks out the one the file server makes.
tracepoint:syscalls:sys_enter_faccessat { @a[tid] = args.filename; }
tracepoint:syscalls:sys_enter_faccessat2 { @a[tid] = args.filename; }
tracepoint:syscalls:sys_exit_faccessat /@a[tid]/ { printf("ACCESS pid=%d uid=%u ret=%d name=%s\n", pid, curtask->cred->uid.val, args.ret, str(@a[tid])); delete(@a[tid]); }
tracepoint:syscalls:sys_exit_faccessat2 /@a[tid]/ { printf("ACCESS pid=%d uid=%u ret=%d name=%s\n", pid, curtask->cred->uid.val, args.ret, str(@a[tid])); delete(@a[tid]); }

// Process tree, program starts and every change of identity.
tracepoint:sched:sched_process_fork { printf("FORK pid=%d child=%d\n", pid, args.child_pid); }
tracepoint:sched:sched_process_exec
{
  $c = curtask->cred;
  printf("EXEC pid=%d uid=%u caps=%llx userns=%u name=%s\n", pid, $c->uid.val, $c->cap_effective.val,
         $c->user_ns->ns.inum, str(args.filename));
}
kprobe:commit_creds
{
  $c = (struct cred *)arg0;
  printf("CRED pid=%d uid=%u caps=%llx userns=%u name=%s\n", pid, $c->uid.val, $c->cap_effective.val,
         $c->user_ns->ns.inum, comm);
}
END { clear(@o); clear(@a); }
```

</details>

<details>
<summary><code>zct.c</code></summary>

```c
// zct: trial probe. Host side: hold, bindfd, control. Sandbox side: the rest.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *res(long r) { return r < 0 ? strerror(errno) : "ok"; }

static void cat(const char *p) {
  char b[4096];
  int fd = open(p, O_RDONLY);
  ssize_t n = fd < 0 ? -1 : read(fd, b, sizeof b - 1);
  printf("read %s: %s\n", p, res(n));
  if (n > 0) fwrite(b, 1, n, stdout);
  if (fd >= 0) close(fd);
}

static void put(const char *p, long bytes) {
  static char b[4096];
  int fd = open(p, O_WRONLY | O_CREAT, 0600);
  long done = 0;
  ssize_t n = fd;
  while (fd >= 0 && done < bytes && (n = write(fd, b, sizeof b)) > 0) done += n;
  printf("write %s: %ld bytes, %s\n", p, done, res(n));
  if (fd >= 0) close(fd);
}

static void *idle(void *a) { pause(); return a; }

// Try n more tasks. Every child sleeps, so the count is the number alive.
static void flood(int n, int threads) {
  pid_t kids[256];
  int ok = 0, err = 0;
  for (int i = 0; i < n && i < 256; i++) {
    pthread_t t;
    pid_t p = 0;
    int e = threads ? pthread_create(&t, NULL, idle, NULL) : ((p = fork()) < 0 ? errno : 0);
    if (!threads && p == 0) { pause(); _exit(0); }
    if (e) err = e; else kids[ok++] = p;
  }
  printf("flood %s: %d of %d started, last error: %s\n", threads ? "threads" : "processes",
         ok, n, err ? strerror(err) : "none");
  for (int i = 0; !threads && i < ok; i++) { kill(kids[i], SIGKILL); waitpid(kids[i], NULL, 0); }
}

static void dial(int family, const char *ip) {
  struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = htons(53)};
  struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(53)};
  int v4 = family == AF_INET;
  inet_pton(family, ip, v4 ? (void *)&a4.sin_addr : (void *)&a6.sin6_addr);
  int fd = socket(family, SOCK_DGRAM, 0);
  long r = fd < 0 ? -1 : connect(fd, v4 ? (void *)&a4 : (void *)&a6, v4 ? sizeof a4 : sizeof a6);
  if (r == 0) r = send(fd, "zct", 3, 0);
  printf("send %s: %s\n", ip, res(r));
}

int main(int c, char **v) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  const char *m = c > 1 ? v[1] : "", *a = c > 2 ? v[2] : "";
  long n = atol(a);
  // Sandbox modes start after 2 s, so that the caller can list the processes and begin its wait.
  if (getuid() == 1000) sleep(strcmp(m, "quick") ? 2 : 0);
  if (!strcmp(m, "hold")) {  // Open with the caller's identity and wait.
    int fd = open(a, O_RDONLY);
    if (fd < 0) { printf("refused: %s\n", strerror(errno)); return 1; }
    printf("%d %d\n", getpid(), fd);
    pause();
  } else if (!strcmp(m, "bindfd") && c == 5) {  // bindfd PID FD TARGET. Opens nothing.
    char s[64];
    snprintf(s, sizeof s, "/proc/%s/fd/%s", v[2], v[3]);
    long r = mount(s, v[4], NULL, MS_BIND, NULL);
    if (!r) r = mount(NULL, v[4], NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
    printf("bindfd: %s\n", res(r));
    return r != 0;
  } else if (!strcmp(m, "control")) {  // One normal open, one O_PATH open and one access check.
    int x = open(a, O_RDONLY), y = open(a, O_PATH), z = syscall(SYS_faccessat, AT_FDCWD, a, R_OK);  // As Go does.
    return x < 0 || y < 0 || z < 0;
  } else if (!strcmp(m, "read")) {
    for (int i = 2; i < c; i++) cat(v[i]);
  } else if (!strcmp(m, "write")) {
    put(a, c > 3 ? atol(v[3]) : 1);
  } else if (!strcmp(m, "flood")) {
    struct rlimit l = {4096, 4096};
    printf("raise limit: %s\n", res(setrlimit(RLIMIT_NPROC, &l)));
    printf("setuid 0: %s\n", res(setuid(0)));
    flood(n, 0);
    printf("new user namespace: %s\n", res(unshare(CLONE_NEWUSER)));
    flood(n, 0);
  } else if (!strcmp(m, "threads")) {
    flood(n, 1);
  } else if (!strcmp(m, "mem")) {  // Touch n MiB.
    for (long i = 0; i < n; i++) {
      char *p = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (p == MAP_FAILED) { printf("mem: %ld MiB, %s\n", i, strerror(errno)); return 1; }
      memset(p, 1, 1 << 20);
    }
    printf("mem: %ld MiB touched\n", n);
  } else if (!strcmp(m, "cpu")) {  // Two busy processes for n seconds.
    fork();
    for (time_t end = time(NULL) + n; time(NULL) < end;) {}
  } else if (!strcmp(m, "io")) {  // Read a whole file.
    static char b[1 << 20];
    int fd = open(a, O_RDONLY);
    long t = 0, r;
    struct timespec s, e;
    clock_gettime(CLOCK_MONOTONIC, &s);
    while (fd >= 0 && (r = read(fd, b, sizeof b)) > 0) t += r;
    clock_gettime(CLOCK_MONOTONIC, &e);
    printf("io: %ld bytes in %.1f s\n", t, (e.tv_sec - s.tv_sec) + (e.tv_nsec - s.tv_nsec) / 1e9);
  } else if (!strcmp(m, "look")) {  // What the workload can see and do.
    struct statvfs f;
    extern char **environ;
    for (char **e = environ; *e; e++) printf("env %s\n", *e);
    for (int fd = 0; fd < 64; fd++) if (fcntl(fd, F_GETFD) >= 0) printf("fd %d open\n", fd);
    printf("tmp KiB: %ld\n", statvfs("/tmp", &f) ? -1L : (long)(f.f_blocks * f.f_frsize / 1024));
    printf("mkdir /tmp/d: %s\n", res(mkdirat(AT_FDCWD, "/tmp/d", 0700)));
    put("/zct-root", 1);
    put("/in/new", 1);
    dial(AF_INET, "192.0.2.1");
    dial(AF_INET6, "2001:db8::1");
    dial(AF_INET, "127.0.0.53");
    cat("/proc/self/status");
    cat("/proc/self/mounts");
    cat("/proc/net/dev");
  } else if (!strcmp(m, "uds")) {
    struct sockaddr_un u = {.sun_family = AF_UNIX};
    strncpy(u.sun_path, a, sizeof u.sun_path - 1);
    printf("connect %s: %s\n", a, res(connect(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&u, sizeof u)));
  } else if (!strcmp(m, "passed")) {  // Use descriptor n that the host passed in.
    char b[64];
    ssize_t r = pread(n, b, sizeof b, 0);
    printf("read passed fd: %s\n", res(r));
    if (r > 0) fwrite(b, 1, r, stdout);
    printf("write passed fd: %s\n", res(write(n, "x", 1)));
  } else if (!strcmp(m, "die")) {
    kill(getpid(), (int)n);
  } else if (!strcmp(m, "sleep")) {
    sleep(n);
  } else if (!strcmp(m, "exit") || !strcmp(m, "quick")) {
    printf("exiting with %ld\n", n);
    return (int)n;
  } else {
    return 64;
  }
  printf("finished %s\n", m);
  return 0;
}
```

</details>

### Sums

`sums.aarch64`

```text
ad08517b5b4e2f02ea1a2f9edfbaed9bd35606349606385bc539199f14bfa765  runsc
c1b90623c8f1e1f3745701a00c8ac03353f0c1bf0ea0744c1dfec45d93d627ad  containerd-shim-runsc-v1
1aec444b46748c327f1af6c202f04ce657c2d63aea75e41084f5f72064145fba  gvisor-bin/checkpointgofer
bbad6237de62457e927d51e0557d0d049ab4f06e025b92a924ca22ad44e85cf6  gvisor-bin/runsc-metric-server
065c8edf31b2ee71f72d4bd61b7c039ab1a3b976ee6f468351a974e8efb42f20  gvisor-bin/runsc-netgofer
ffdcac4bc1ccee8254e06e3c45bb807b2052d766837f5c52a21049f9795d3f5b  gvisor-bin/runsc-fd-parking
a6ce2cb44c06071543c1236ee13dbab56905ae2db29c4ebb3ea04bdc14e4335e  gvisor-bin/gvisor-sentry-prewarmer
c58adb3e05f2d8116a28b4588a17bdb07975b00bdc5a617d14ce08037ab5da36  gvisor-bin/gvisor-proc-umounter
7e5b5ec77f86a7f54a0c02ac760997ed95327f2998dc7e575062eea769bcb40a  gvisor-bin/gvisor_sentry
```

`sums.x86_64`

```text
8673cdabf4d07dbbef61799ee1c75d6320f048edfcaee8188e83bb865af54f48  runsc
06712d1461561cf9076684210a36ea1281158d25ab10dc4f10195fc91da7750a  containerd-shim-runsc-v1
110ede7ccc9320ec26f9381f67b05fa9f6ec073ad60b7834b0cbd7ee736f4594  gvisor-bin/checkpointgofer
d31d28800aababac39215704eaf483b1867c429a0c207291a0ff71d76cac3abb  gvisor-bin/runsc-metric-server
7a15ef2f9ac47f0f1f142badb06b7f1bbb93785114aebb29fb830aef134ed530  gvisor-bin/runsc-netgofer
731dec557c22cada6664ad617ad22c597627d1b69511aab52c4ee249552cb56a  gvisor-bin/runsc-fd-parking
e93a0d2c15c1a9803d0b30ecc9445aca549a9fb4f01343f81031ccdee2cf9f18  gvisor-bin/gvisor-sentry-prewarmer
62e0e37cdcebba6e991218e262fa08c0681ac71e4b479c45796769305c52f8aa  gvisor-bin/gvisor-proc-umounter
0893d9a6693738b7d29e498cc6ff0945308533c4a7b7c962411ff51a83f649c5  gvisor-bin/gvisor_sentry
```

# 0001: Trial plan for the gVisor configuration

**Status: proposed. Nothing in this plan has run.** · 22 December 2026 · ZCAG-20 · informs [SEC-ISO-001](../requirements.md#sec-iso-001), [SEC-RES-001](../requirements.md#sec-res-001) and [SEC-ISO-005](../requirements.md#sec-iso-005)

[Backend decision](0001-linux-backend.md) · [Threat model](../threat-model.md) · [Verification matrix](../verification-matrix.md)

## What the project owner is asked to approve

1. **Push one branch, `zcag-20-trial-run`, to this public repository.** It holds the files in the [appendix](#appendix-exact-files) and is never merged.
2. **Let it run gVisor `release-20261222.0` as root on GitHub's disposable machines**, on ARM64 and x86-64. Each push starts six jobs, and each job gets a new virtual machine. Standard runners are [free for public repositories](https://docs.github.com/en/billing/concepts/product-billing/github-actions).
3. **Let us fix mistakes in the scripts and push again** without a new approval, after cage-review approves each change. A change to the machines, the gVisor release, the network destinations or what runs as root needs a new approval.

Nothing runs on the owner's computer. The job logs are public and contain only made-up task files and facts about GitHub's machines.

## What we expect to learn

The owner's condition is that **`runsc` may run as root only if it never opens task files as root**. The trial has to prove it.

**From reading the source, we expect stock `runsc` to break this condition in several cases.** If its file server cannot read an input, `runsc` opens that input itself, as root. The trial checks this and tests a design that may avoid it:

1. The launcher opens the input with the caller's own identity.
2. The helper attaches that open handle to a root-owned path, without looking up the original path.
3. gVisor's file server runs as an unprivileged user that also has authority over files the caller owns.

Even then, we expect two cases to fail: a file the caller can read only through a group (F10), and a file made unreadable after the helper's check (F11). If they do, the choice returns to the owner. The options would be to accept that kind of open, change `runsc`, or reopen the backend decision.

**What counts as an open.** Any open by a process with root authority counts, including `O_PATH`. An `O_PATH` open gives a reference to the file and cannot read its contents. The results report the two kinds separately, but both fail the condition.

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

Every job runs `setup`, one group of cases, then `end`. All three run as root. Each case has its own sandbox, which is deleted before the next case starts.

| Step | Exact command | Changes on the machine | Undone by |
| --- | --- | --- | --- |
| Packages | `sudo apt-get update && sudo apt-get install -y --no-install-recommends bpftrace gcc libc6-dev jq zstd` | Installs packages | Machine is discarded |
| Setup | `. ./setup.sh`, called by `run.sh` | `/opt/zcage-trial`, `/run/zcage-trial`, an in-memory filesystem at `/srv/zct`, a disk image at `/mnt/zct-io` | `end` unmounts them. The rest goes with the machine |
| Files | `sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT ./trial/run.sh files` | Sandboxes, control groups under `/sys/fs/cgroup/zcage-trial`, a kernel trace of file opens | `runsc delete --force` after each case, then `end` |
| Limits | The same with `limit` | As above, and clears the file cache twice | As above |
| Paths | The same with `paths` | As above. One case starts gVisor without root | As above |

`run.sh` refuses to start unless it is root on a GitHub-hosted machine. The job token can only read this repository and is not saved in the checkout. The workflow uses no secrets. Outside GitHub's own services, the jobs contact only Ubuntu's package servers. The `look` cases also try to send a three-byte packet to [addresses reserved for documentation](https://www.rfc-editor.org/rfc/rfc5737), to show that it is blocked. P7 uses host networking, so its packets may leave the machine.

**Stop rules.** A digest mismatch stops the job before anything from the release runs. Sandbox state or a control group left after a case is reported as a failure, and so is a gVisor process left at the end. Each job stops after 20 minutes.

## Cases and what counts as failure

Modes: **S** has no user namespace, as in stock use. **D** runs the file server as a dedicated unprivileged user. **C** is D plus authority over files the caller owns. "Expected" is our reading of the source, not a result.

### Group `files`: does root open a task file?

A kernel probe on `vfs_open` records every open on the task filesystem, with the process, its user, its capabilities and the file. It starts before anything touches the input and stops after teardown. For a passed handle, it shows the caller's own open. **If root authority appears in any trace except F1, that way of passing files fails the condition.** A trace is void, not passed, if it lost events or missed the deliberate root opens before and after the case.

| Case | Input | Expected |
| --- | --- | --- |
| F1 | S, readable file | Root opens it. If the trace does not show this, the method is broken and the whole group is void |
| F2 | D, readable file | No root open, and the workload reads the file |
| F3 | D, file its file server cannot read | **Root opens it** |
| F4 | D, input swapped for an unreadable one after the check | **Root opens it** |
| F5 | D, handle passed as `/proc/<pid>/fd/<n>` | **Root opens it.** The file server is not allowed to follow the link |
| F6 | D, handle attached by the helper, readable file | No root open |
| F7 | D, handle attached by the helper, caller's private file | **Root opens it** |
| F8 | C, handle attached by the helper, caller's private file | No root open, and the workload reads the file |
| F9 | C, path swapped after the handover | No root open. The workload sees the original and not the replacement |
| F10 | C, file the caller reads through a group | **Root opens it** |
| F11 | C, file made unreadable after the check | **Root opens it** |
| F12 | File the caller cannot read | The caller's open is refused, so nothing starts |
| F13 | Handle given directly to the workload with `--pass-fd` | No root open. Reading works and writing fails |
| F14 | C, handle attached by the helper, and a launch that fails after that | No root open, nothing left behind |

Each case also records the user, capabilities and program of every process in the sandbox's control group, after `create` and after `start`. The approved list is: `runsc` commands as root, the file server as host user 700000 without capabilities in the first user namespace, and the Sentry as host user 65534 with no effective capabilities. **Any other lasting process, or either one as root, is a failure.** The trace also lists every program start with its user and capabilities, from before the input is touched until after teardown. This covers short-lived companions.

### Group `limit`: are the limits real?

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

| Case | What it does | Failure |
| --- | --- | --- |
| P1, P2 | Workload exits with 7, then kills itself | `wait` does not report 7 and 137 |
| P3, P4 | Kills the Sentry during and before `wait` (GV12) | `wait` reports any exit status. We expect an error and no answer |
| P5 | The same with `runsc run` | None. We expect 137, which looks like P2. This is why zcage should not use `run` |
| P6, P7 | GV1 and GV2: default network, and `do` without root | None. Records what each one opens |
| P8, P9 | GV3 and GV4: no control groups, and no device filter | With the filter enforced, a process in the group can open an unlisted device |
| P10, P11, P12 | Connects to a host socket: safe flags, then an annotation (GV7), then a flag (GV15) | P10 connects |
| P13 to P18 | GV15, GV8, GV10 twice, GV11 and GV14 | None. Records the effect of each unsafe setting |
| P19 | GV17: gives `runsc` a file and a device as standard streams | None. We expect their owner to change to user 65534. The other cases use pipes for this reason |
| P20 | GV18: runs companion programs from another directory | None. The recorded program paths should show which directory was used |

**The helper does not exist yet.** These cases show whether each unsafe path is real and whether a check can see it. They cannot show that zcage refuses it.

## What this trial cannot establish

- **No configuration becomes evaluated.** That needs the real helper and every ZB-M1 check. No matrix entry changes.
- Results cover one gVisor release, on the kernels GitHub provides. They do not set a supported kernel range.
- The trace covers opens. Attaching a file or checking its permissions is not an open and does not appear.
- The seccomp profile blocks one call to show that profiles are applied. It is not the reviewed allowlist.
- Two sandboxes never run at once, so separation between tasks is untested. Restart recovery and escape resistance are also untested.
- Mode C gives the file server authority over the caller's files. If it escaped, it could reach them. That cost needs its own decision.

## After the run

Results go in `docs/decisions/0001-trial-results.md`, in a separate pull request. They will list the commit, run links, versions, each case's expected and observed result, and anything void or not run. GitHub keeps logs for [90 days by default](https://docs.github.com/en/organizations/managing-organization-settings/configuring-the-retention-period-for-github-actions-artifacts-and-logs-in-your-organization), so the relevant output is copied there. Then the branch is deleted.

If any case shows a root open in the design we want to use, the choice returns to the owner before helper code is written.

## Checked and not checked

**Checked without root, on one ARM64 Ubuntu 24.04 host:**

- The shell scripts pass `bash -n`, and `run.sh` refuses to run there.
- The probe program compiles. Its `read`, `control`, `look`, `hold`, `passed`, `mem`, `exit`, `die`, `flood` and `threads` modes ran directly on the host with small values.
- The specification generator produces valid JSON for the changes tried. The create and wait steps ran with a stand-in for `runsc`.
- The trace verdict gave the right answer for six sample traces, including incomplete, damaged and lossy ones.
- The kernel structures that the trace reads exist on that host.

**Not checked:** `runsc` itself, the kernel trace, the attached handle, the setup script, the workflow and everything on x86-64. Expect script fixes in the first runs.

## Sources

Read at `release-20261222.0`. cage-backend read the same source separately and reported the same file-opening and exit-status paths.

| Claim | Source |
| --- | --- |
| `runsc` opens a mount source for the file server | [`gofer_mount.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/sandboxsetup/gofer_mount.go) `SetupMounts`, [`gofer_to_host_rpc.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/container/gofer_to_host_rpc.go) `handleRequest`, [`container.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/container/container.go) `goferWillNeedHostRPC` |
| `runsc` also opens EROFS images, and files for overlays | `container.go` `createGoferProcess` and `createGoferFilestore`. The plan uses no EROFS image, and an overlay only in P14 |
| A separate `wait` returns an error if the Sentry is gone, but `run` returns the Sentry's status | [`sandbox.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/sandbox/sandbox.go) `Wait`, field `child` |
| Standard streams change owner | `sandbox.go` `chownStdios` |
| `--pass-fd` gives a handle to the workload | [`create.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/create.go) |
| `vfs_open` sees `O_PATH` opens | Linux [`fs/namei.c`](https://github.com/torvalds/linux/blob/v6.17/fs/namei.c) `do_o_path`, read at v6.8 and v6.17 |

## Appendix: exact files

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
tr_run() { trace_on $1; run "$@"; trace_off $1; }

files() {
  tr_run F1 S $F/open/in read /in/a.txt                  # Stock gofer. Must be reported as root.
  tr_run F2 D $F/open/in read /in/a.txt
  tr_run F3 D $F/priv/in read /in/b.txt                  # The gofer cannot read this source.
  trace_on F4                                            # Swapped after the check.
  as $GOFER test -r $F/swap/in/a.txt; note "F4 check before swap: $?"
  mv $F/swap/in $F/swap/was; mv $F/swap/next $F/swap/in
  run F4 D $F/swap/in read /in/b.txt; trace_off F4
  trace_on F5; hold $CALLER $F/open/in && run F5 D /proc/$HP/fd/$HF read /in/a.txt; trace_off F5
  trace_on F6; hold $CALLER $F/open/in && stage F6 && run F6 D $R/stage/F6/in read /in/a.txt; trace_off F6
  trace_on F7; hold $CALLER $F/priv/in && stage F7 && run F7 D $R/stage/F7/in read /in/b.txt; trace_off F7
  trace_on F8; hold $CALLER $F/priv/in && stage F8 && run F8 C $R/stage/F8/in read /in/b.txt; trace_off F8
  trace_on F9; hold $CALLER $F/swap2/in && stage F9      # Swapped after the handover.
  mv $F/swap2/in $F/swap2/was; mv $F/swap2/next $F/swap2/in
  run F9 C $R/stage/F9/in read /in/a.txt /in/c.txt; trace_off F9
  trace_on F10; hold $CALLER $F/group.txt && stage F10 && run F10 C $R/stage/F10/in read /inf; trace_off F10
  trace_on F11; hold $CALLER $F/late.txt && stage F11    # Made unreadable after the check.
  as $GOFER test -r $R/stage/F11/in; note "F11 check before chmod: $?"; chmod 0600 $F/late.txt
  run F11 C $R/stage/F11/in read /inf; trace_off F11
  trace_on F12; hold $CALLER $F/other/in && note "F12: caller opened a file it cannot read"; trace_off F12
  trace_on F13; hold $CALLER $F/priv/in/b.txt            # The handle goes to the workload itself.
  WRAP=(python3 -c 'import ctypes,os,sys
p=os.pidfd_open(int(sys.argv[1])); f=ctypes.CDLL(None,use_errno=True).syscall(438,p,int(sys.argv[2]),0)
os.dup2(f,9); os.execvp(sys.argv[3],sys.argv[3:])' $HP $HF) CARGS=(--pass-fd=9:9)
  run F13 D - passed 9; trace_off F13
  trace_on F14; hold $CALLER $F/priv/in && stage F14     # Fails after the input is open.
  EDIT='.process.args=["/missing"]'; run F14 C $R/stage/F14/in; trace_off F14
}

limit() {
  run L1 D $F/open/in look
  mkdir -p $CG; echo "+cpu +memory +pids +io" > $CG/cgroup.subtree_control; mkdir $CG/L2
  run L2 D - exit 0; rmdir $CG/L2                        # GV5: the cgroup already exists.
  EDIT='del(.linux.resources.memory.swap)'; run L3 D - exit 0                  # GV16
  XF=(--sandbox-creation-cpu-policy=uncapped); run L4 D - exit 0               # GV6
  run L5 D - flood 100
  run L6 D - threads 100
  EDIT='.process.rlimits |= map(select(.type != "RLIMIT_NPROC"))'; run L7 D - flood 100   # GV13
  run L8 D - mem 700
  HOOK='sleep 5; note "L9 $(tr "\n" " " < $CG/L9/cpu.stat)"'; run L9 D - cpu 8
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
  HOOK='(sleep 1; kill -9 $P) &'; run P3 D - sleep 20    # The Sentry dies during the wait.
  HOOK='kill -9 $P; sleep 1'; run P4 D - sleep 20        # The Sentry dies before the wait.
  spec P5 D - sleep 20; VERB=run; create P5 & sleep 4    # The same with "runsc run".
  kill -9 "$(sentry P5)"; wait $!; reset; clean P5
  XF=(--network=sandbox); run P6 D - look                                       # GV1
  note "P7 do: $(cd / && as $CALLER env -i PATH=/usr/bin:/bin timeout 30 $B/bin/runsc --rootless --root=/tmp/zct-do do $B/bin/zct look 2>&1 | head -c 4000)"  # GV2
  XF=(--ignore-cgroups); run P8 D - exit 0                                      # GV3
  local d; for d in enforce skip; do                                            # GV4
    XF=(--device-cgroup=$d); spec P9-$d D - sleep 3; create P9-$d
    (echo $BASHPID > $CG/P9-$d/cgroup.procs; : < /dev/kmsg); note "P9 $d: opening an unlisted device: exit $?"
    reset; finish P9-$d
  done
  python3 -c 'import socket,time; s=socket.socket(socket.AF_UNIX); s.bind("/srv/zct/open/in/s"); s.listen(); time.sleep(600)' & local U=$!
  sleep 0.5; chmod 666 $F/open/in/s
  run P10 D $F/open/in uds /in/s
  EDIT='.annotations={"dev.gvisor.flag.host-uds":"open"}'; run P11 D $F/open/in uds /in/s   # GV7
  XF=(--host-uds=open); run P12 D $F/open/in uds /in/s                          # GV15
  kill $U
  XF=(--platform=auto); run P13 D - exit 0                                      # GV15
  XF=(--overlay2=root:self); EDIT='.root.readonly=false'   # GV8
  HOOK='note "P14 $(ls -lA $B/rootfs)"'; run P14 D - sleep 2
  XF=(--oci-seccomp=false); run P15 D - look                                    # GV10
  EDIT='del(.linux.seccomp)'; run P16 D - look                                  # GV10
  XF=(--directfs=true); run P17 D $F/open/in read /in/a.txt                     # GV11
  mkdir $R/dbg; XF=(--debug --strace --debug-log=$R/dbg/); run P18 D $F/open/in read /in/a.txt   # GV14
  note "P18 task text in debug logs: $(grep -rl zct-open-text $R/dbg | wc -l) files"
  spec P19 D - look; mknod $R/null c 1 3; : > $R/plain                          # GV17
  rs create --bundle=$R/b/P19 P19 < $R/null > $R/plain 2>&1; rs start P19; sleep 2
  note "P19 owners after create: $(stat -c '%n %u' $R/null $R/plain), workload wrote $(stat -c %s $R/plain) bytes to it"
  : > $R/b/P19/out.txt; : > $R/b/P19/err.txt; clean P19
  mkdir $B/alt; cp -a $B/bin/gvisor-bin $B/alt/                                 # GV18
  XENV=(GVISOR_SIDECAR_BINARIES_DIR=$B/alt/gvisor-bin); tr_run P20 D - exit 0
}

end() {
  note "left: $(pgrep -af 'runsc|gvisor' | wc -l) processes, $(grep -c zcage-trial /proc/mounts) mounts, $(find $CG -mindepth 1 -type d 2>/dev/null | wc -l) cgroups"
  note "runsc warnings: $(grep -h '^W' $R/runsc.log | cut -d']' -f2- | sort | uniq -c | head -60)"
  pkill -x zct; for m in $(awk '/zcage-trial|zct/{print $2}' /proc/mounts | sort -r); do umount $m; done
  losetup -d $LOOP; rmdir $CG 2>/dev/null; note "left after cleanup: $(grep -cE 'zcage-trial|zct' /proc/mounts) mounts"
}
. ./setup.sh; "$1"; end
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
umask 022; mkdir -p $B/bin $B/rootfs/{in,proc,dev,tmp,sys} $R/{state,b,stage}; : > $B/rootfs/inf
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
  sysctl kernel.apparmor_restrict_unprivileged_userns; cat /sys/fs/cgroup/cgroup.controllers; } 2>&1 | tee $R/results.txt
set +e
```

</details>

<details>
<summary><code>lib.sh</code></summary>

```bash
# Sourced by run.sh, as root, on the disposable machine only.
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

# create ID: runsc gets only pipes made here, because it changes the owner of its standard streams.
create() {
  local d=$R/b/$1 rc
  mkfifo $d/in $d/out $d/err
  cat $d/out > $d/out.txt & cat $d/err > $d/err.txt &
  timeout 60 bash -c "$(declare -f rs); $(declare -p SAFE XF XENV WRAP CARGS B); rs $VERB --bundle=$d \"\${CARGS[@]}\" $1 <>$d/in >$d/out 2>$d/err"
  rc=$?; note "$1 $VERB: exit $rc"; return $rc
}
procs() {  # Host identity of every process in the sandbox's cgroup, and the Sentry's flags.
  local p
  for p in $(cat $CG/$1/cgroup.procs 2>/dev/null); do
    note "$1 $2 pid=$p $(tr '\0' ' ' < /proc/$p/cmdline | cut -d' ' -f1) exe=$(readlink /proc/$p/exe) userns=$(readlink /proc/$p/ns/user)" \
      "$(grep -E '^(Uid|Gid|Groups|CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/$p/status | tr -s '\t\n' ' ')"
  done
}
limits() { local f; for f in cpu.max memory.max memory.swap.max pids.max io.max; do note "$1 $f = $(tr '\n' ' ' 2>&1 < $CG/$1/$f)"; done; } 2>/dev/null
sentry() { rs state "$1" | jq .pid; }
finish() {  # Start, wait, print the output and delete.
  local id=$1 rc P
  WRAP=() P=$(sentry $id)
  rs start $id; note "$id start: exit $?"
  procs $id running
  eval "$HOOK"
  timeout 60 env -i $B/bin/runsc "${SAFE[@]}" wait $id > $R/b/$id/wait.json 2> $R/b/$id/wait.err; rc=$?
  note "$id wait: exit $rc, answer: $(tr '\n' ' ' < $R/b/$id/wait.json) $(tail -n1 $R/b/$id/wait.err)"
  clean $id
}
clean() {
  rs delete --force $1; sleep 0.5
  note "$1 output: $(cat $R/b/$1/out.txt $R/b/$1/err.txt | head -c 6000)"
  [ -e $CG/$1 ] && note "$1 LEFT BEHIND: cgroup"; [ -n "$(ls $R/state | grep -F "$1")" ] && note "$1 LEFT BEHIND: state"
  true
}
run() { spec "$@" && create $1 && { WRAP=(); limits $1; procs $1 created; finish $1; }; reset; }

# Tracing. A case counts only if both control opens before and after it are in the trace and none were lost.
trace_on() {
  local dev; dev=$(python3 -c 'import os,sys;d=os.stat(sys.argv[1]).st_dev;print(os.major(d)<<20|os.minor(d))' $F)
  bpftrace -B none -o $R/b/$1.trace trace.bt $dev 2> $R/b/$1.trace.err & BT=$!
  for _ in $(seq 100); do $B/bin/zct-control control $F/control; grep -q zct-control $R/b/$1.trace 2>/dev/null && break; sleep 0.2; done
}
trace_off() {
  local t=$R/b/$1.trace n
  [ -d $R/stage/$1 ] && umount $R/stage/$1/in; [ -n "$HP" ] && kill $HP; HP=   # The last of the teardown.
  sleep 0.5; $B/bin/zct-control-end control $F/control; sleep 0.5
  kill -INT $BT; wait $BT
  n=$(grep -c 'comm=zct-control-end ' $t)
  if [ "$n" != 2 ] || ! grep -q 'comm=zct-control ' $t || grep -qi lost $t $R/b/$1.trace.err; then note "$1 trace: VOID"; return; fi
  grep '^OPEN' $t | grep -v 'comm=zct-control' | sort | uniq -c | while read -r l; do note "$1 $l"; done
  # Root authority: host user 0, or CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH in the first user namespace.
  grep '^OPEN' $t | grep -v 'comm=zct-control' | python3 -c '
import sys
bad = 0
for l in sys.stdin:
    f = dict(x.split("=", 1) for x in l.split()[1:] if "=" in x)
    bad |= f["fsuid"] == "0" or (f["userns"] == "4026531837" and int(f["caps"], 16) & 6 != 0)
print("ROOT OPENED A TASK FILE" if bad else "no open with root authority")' > $R/verdict 2>/dev/null || echo VOID > $R/verdict
  note "$1 trace: $(cat $R/verdict)"
  note "$1 programs: $(grep '^EXEC' $t | sed 's/pid=[0-9]* //' | sort | uniq -c | head -40)"
}
hold() {  # hold UID PATH: open PATH as UID. Sets HP and HF to the process and descriptor.
  : > $R/hold; as $1 $B/bin/zct hold $2 > $R/hold & sleep 0.5
  read -r HP HF < $R/hold; note "hold as $1 $2: $HP $HF"; [ "$HP" != refused: ] || { HP=; return 1; }
}
stage() {  # stage ID: bind the held handle to a root-owned path. No path lookup of the task file.
  mkdir -p $R/stage/$1; if [ -d /proc/$HP/fd/$HF ]; then mkdir $R/stage/$1/in; else : > $R/stage/$1/in; fi
  $B/bin/zct bindfd $HP $HF $R/stage/$1/in
}
```

</details>

<details>
<summary><code>trace.bt</code></summary>

```c
// Every open on the task-file filesystem ($1 is its kernel device number), and every program start.
kprobe:vfs_open
{
  $p = (struct path *)arg0;
  $f = (struct file *)arg1;
  if ($p->dentry->d_sb->s_dev == $1) {
    $c = curtask->cred;
    printf("OPEN pid=%d comm=%s fsuid=%u caps=%llx userns=%u flags=%x ino=%lu name=%s\n", pid, comm,
           $c->fsuid.val, $c->cap_effective.val, $c->user_ns->ns.inum, $f->f_flags,
           $p->dentry->d_inode->i_ino, str($p->dentry->d_name.name));
  }
}
tracepoint:sched:sched_process_exec
{
  $c = curtask->cred;
  printf("EXEC pid=%d uid=%u caps=%llx userns=%u file=%s\n", pid, $c->uid.val,
         $c->cap_effective.val, $c->user_ns->ns.inum, str(args.filename));
}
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
  } else if (!strcmp(m, "control")) {  // One normal open and one O_PATH open.
    int x = open(a, O_RDONLY), y = open(a, O_PATH);
    return x < 0 || y < 0;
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
  } else if (!strcmp(m, "exit")) {
    return (int)n;
  } else {
    return 64;
  }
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

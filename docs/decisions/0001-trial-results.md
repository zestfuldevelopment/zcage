# 0001: Results of the gVisor trial

**Status: finished, and recorded as incomplete. Four runs, none of them complete. The project owner accepted runs 3 and 4 as enough to continue. Nothing here is verified.** · 23 December 2026 · ZCAG-20 · informs [SEC-ISO-001](../requirements.md#sec-iso-001), [SEC-RES-001](../requirements.md#sec-res-001) and [SEC-ISO-005](../requirements.md#sec-iso-005)

[Trial plan](0001-trial-plan.md) · [Backend decision](0001-linux-backend.md) · [Verification matrix](../verification-matrix.md)

## Summary

The project owner's condition is that **`runsc` may run as root only if it never opens task files as root**.

- **Giving the sandbox the original files does not meet the condition.** In F10 and F11, `runsc` opened the input file itself as root, on both CPUs, in both runs that gave them a verdict. It opened the path only and did not read the contents.
- **Giving the sandbox copies met it in the one case we ran.** In F15 no root open or attempt was seen on either CPU, and the workload read both copies.
- **No run was complete.** By the plan's rule, every run had at least one void case. Runs 3 and 4 together give every case a verdict on both CPUs, but not at one commit. The owner [accepted them](#the-owners-answer-on-the-void-cases) as enough to continue with gVisor and copies.
- **The file server and the Sentry keep root's supplementary group.** With original files, this could let the sandbox read a file that its caller cannot, which would break [SEC-AUTH-001](../requirements.md#sec-auth-001). The helper must [drop it](#finding-the-sandbox-keeps-roots-supplementary-group). This comes from the source and the process lists. No case tested it.

No [matrix](../verification-matrix.md) entry changes. The helper does not exist yet, so nothing here shows that zcage enforces anything.

## The owner's answer on the void cases

On 23 December 2026 at 18:14 UTC the project owner answered **"Yes, continue"**. Runs 3 and 4 are accepted together as enough to continue with gVisor and copies.

- The trial stays recorded as incomplete, and the fifth push stays unused.
- The condition on `runsc` does not change.
- Nothing counts as verified until the real launcher and helper pass their own tests.

## What the project owner decided

| When (UTC) | Decision |
| --- | --- |
| 22 December, 23:16 | Run the trial, as written in the plan |
| 22 December, 23:33 | F5 may be refused at `start` as well as at `create`, with the same trace evidence. P19 makes its null device in `/opt/zcage-trial` |
| 22 December, 23:58 | Finish the trial before choosing what to do about root opens |
| 23 December, 16:23 | Give the sandbox copies of its inputs. One new case, F15, may test that. The condition on `runsc` does not change |
| 23 December, 18:14 | [Continue](#the-owners-answer-on-the-void-cases) with gVisor and copies, on the evidence of runs 3 and 4 together |

## Runs

All four ran `release-20261222.0` on GitHub's `ubuntu-24.04` and `ubuntu-24.04-arm` machines. In run 4 these had kernel 7.0.0-1020-azure and bpftrace 0.20.2. The plan allows five pushes. Four were used, and no job was run twice.

| Run | Started (UTC) | Commit | Result |
| --- | --- | --- | --- |
| [1](https://github.com/zestfuldevelopment/zcage/actions/runs/51196611284) | 22 December, 23:21 | `727603aa341ae97966b1bcdb94ce10fad91c15fd` | **Incomplete.** F1 to F14, P19 and P20 void on both CPUs |
| [2](https://github.com/zestfuldevelopment/zcage/actions/runs/51201680169) | 22 December, 23:50 | `42a65cc593ec9bf809a0cc53500096bded279c1c` | **Incomplete.** F1 to F14 and P20 void on both CPUs |
| [3](https://github.com/zestfuldevelopment/zcage/actions/runs/51257222062) | 23 December, 05:33 | `f571faa82a32099c0cc50823bea691e2b828d0b0` | **Incomplete.** F2 void on x86-64 |
| [4](https://github.com/zestfuldevelopment/zcage/actions/runs/51392579319) | 23 December, 17:18 | `58f32320f9609909800e0ca197ffd04d0e93d7dd` | **Incomplete.** F8 void on x86-64 and F7 on ARM64 |

### Why cases were void

| Run | Cases | Reason |
| --- | --- | --- |
| 1, 2 | F1 to F14, both CPUs | F1 did not show root opening the file, which by the plan voids every F case. F1 itself was void because access checks were missing from the trace |
| 1, 2 | P20, both CPUs | Access checks were missing from the trace |
| 1 | P19, both CPUs | `create` failed. `/run` does not allow devices, so the null device could not be used there |
| 3 | F2, x86-64 | Two trace lines had the same time, so their order is unclear |
| 4 | F8, x86-64 | The same |
| 4 | F7, ARM64 | The same. The result adds that root authority was used on a task file, by a process it could not identify |

**Missing access checks.** The likely cause is a change in Ubuntu's kernel, through which the system call trace points reached bpftrace from the first CPU only. Run 3 used a kernel probe instead, and none has been missing since. That fits the explanation but does not prove it. In run 2 one case, F13 on ARM64, also never started tracing, most likely for the same reason.

**Equal times.** The rule voids a case if any two trace lines on the whole machine have the same time, even from programs the trial did not start. It voided 1 of 30 traces in run 3 and 2 of 32 in run 4. The log does not show which lines they were. Each case has its own trace, so a tie in one does not affect another.

## Did root open a task file?

"Path only" is an `O_PATH` open, which cannot read the contents. The plan counts it as an open. **Bold** marks a void case.

| Case | Input | Expected | Run 3, x86-64 | Run 3, ARM64 | Run 4, x86-64 | Run 4, ARM64 |
| --- | --- | --- | --- | --- | --- | --- |
| F1 | S, readable | Root opens | 4 content, 1 path only | Same | Same | Same |
| F2 | D, readable | None | **Void** | None seen | None seen | None seen |
| F3 | D, file server cannot read it | Root opens | 1 path only | Same | Same | Same |
| F4 | D, swapped after the check | Root opens | 1 path only | Same | Same | Same |
| F5 | D, `/proc/<pid>/fd/<n>` | Root opens | 1 path only | Same | Same | Same |
| F6 | D, attached, readable | None | None seen | None seen | None seen | None seen |
| F7 | D, attached, private | Root opens | 1 path only | 1 path only | 1 path only | **Void** |
| F8 | C, attached, private | None | None seen | None seen | **Void** | None seen |
| F9 | C, path swapped after handover | None | None seen | None seen | None seen | None seen |
| F10 | C, read through a group | Root opens | 1 path only | Same | Same | Same |
| F11 | C, made unreadable after the check | Root opens | 1 path only | Same | Same | Same |
| F12 | Caller cannot read it | Refused | Refused, none seen | Same | Same | Same |
| F13 | `--pass-fd` | None | None seen | None seen | None seen | None seen |
| F14 | C, launch fails | None | None seen | None seen | None seen | None seen |
| **F15** | C, copies | None | Not run | Not run | None seen | None seen |
| P20 | D, companions elsewhere | None | None seen | None seen | None seen | None seen |

- **Every expectation from the source held** where a case has a verdict.
- F1's five opens were all by its file server, which runs as root in stock use: three of the folder and two of the file.
- In F3, F4, F5, F7, F10 and F11 the file server was refused, and then `runsc` opened the source. The workload was refused in all of them. F5's launch failed at `start`. The others went ahead, and the workload got "Permission denied".
- "None seen" is limited to this release, these kernels, these cases and opens through `vfs_open`.
- **The trace does not record groups.** "None seen" therefore cannot show an open that succeeded only through [host group 0](#finding-the-sandbox-keeps-roots-supplementary-group). F15 could not have had one: each folder above the copies is open to everyone or to the file server's own group, and the copies are readable by everyone. The same user also read them with an empty list of extra groups, before the launch.

### Raw lines: the originals

GitHub deletes its logs after a time, so the lines this record relies on are copied here. `userns=4026531837` is the machine's first user namespace. `fsuid=0` there is real root. For each case the log prints every open first and the access check after them, so the order of the lines is not the order of events. From the source, the check comes first ([`gofer_mount.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/sandboxsetup/gofer_mount.go) `SetupMounts`).

<details>
<summary>Run 4, x86-64: every root open in F1 to F14, and the file server's answer</summary>

```text
F1   open in ino=4 by exe pid=3956 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
F1   open in ino=4 by exe pid=3956 fsuid=0 caps=4001f userns=4026531837: content, result 0, ROOT AUTHORITY
F1   open in ino=4 by exe pid=3956 fsuid=0 caps=4001f userns=4026531837: content, result 0, ROOT AUTHORITY
F1   open a.txt ino=16 by exe pid=3956 fsuid=0 caps=4001f userns=4026531837: content, result 0, ROOT AUTHORITY
F1   open a.txt ino=16 by exe pid=3956 fsuid=0 caps=4001f userns=4026531837: content, result 0, ROOT AUTHORITY
F1   access check /srv/zct/open/in pid=3956 uid=0: result 0 (the file server)
F3   open in ino=6 by runsc pid=4546 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
F3   access check /srv/zct/priv/in pid=4553 uid=700000: result -13 (the file server)
F4   open in ino=11 by runsc pid=4855 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
F4   access check /srv/zct/swap/in pid=4862 uid=700000: result -13 (the file server)
F5   open in ino=4 by runsc pid=5164 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
F5   access check /proc/5152/fd/3 pid=5171 uid=700000: result -13 (the file server)
F7   open in ino=6 by runsc pid=5658 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
F7   access check /run/zcage-trial/stage/F7/in pid=5665 uid=700000: result -13 (the file server)
F10  open group.txt ino=23 by runsc pid=6624 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
F10  access check /run/zcage-trial/stage/F10/in pid=6631 uid=700000: result -13 (the file server)
F11  open late.txt ino=24 by runsc pid=6947 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
F11  access check /run/zcage-trial/stage/F11/in pid=6954 uid=700000: result -13 (the file server)
```

</details>

<details>
<summary>ARM64: F10 and F11 in run 4, and F7 in run 3</summary>

```text
Run 4  F10  open group.txt ino=23 by runsc pid=5567 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
Run 4  F10  access check /run/zcage-trial/stage/F10/in pid=5574 uid=700000: result -13 (the file server)
Run 4  F11  open late.txt ino=24 by runsc pid=5890 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
Run 4  F11  access check /run/zcage-trial/stage/F11/in pid=5897 uid=700000: result -13 (the file server)
Run 3  F7   open in ino=6 by runsc pid=4468 fsuid=0 caps=1ffffffffff userns=4026531837: path only, result 0, ROOT AUTHORITY
Run 3  F7   access check /run/zcage-trial/stage/F7/in pid=4475 uid=700000: result -13 (the file server)
```

</details>

## F15: giving the sandbox copies

One launch got one folder holding copies of two inputs, of the kinds used in F10 and F11.

1. The caller (host user 20001) read each original with their own identity.
2. The file server's user (host 700000) wrote the copies.
3. Before the launch, root took ownership of both copies and their folder, and made the copies read-only for everyone. The group is the file server's. An outer folder, open only to root and that group, keeps other users out. These steps open no file.
4. Another user, the caller and the file server's user each tried to add text to both copies. **All were refused.**
5. The original of the F11 kind was made unreadable. Then the sandbox started.

**On both CPUs:** `NO ROOT OPEN SEEN; file server allowed, launch went ahead`, with "no root open" for each original and each copy. Every open recorded was by the caller or the file server's user.

<details>
<summary>Run 4, x86-64: every open recorded in F15</summary>

ARM64 has the same 15 opens and differs only in process and namespace numbers.

```text
open group.txt ino=23 by zct pid=7874 fsuid=20001 caps=0 userns=4026531837: content, result 0
open group-copy.txt ino=28 by tee pid=7876 fsuid=700000 caps=0 userns=4026531837: content, result 0
open late2.txt ino=25 by zct pid=7879 fsuid=20001 caps=0 userns=4026531837: content, result 0
open late2-copy.txt ino=29 by tee pid=7881 fsuid=700000 caps=0 userns=4026531837: content, result 0
open group.txt ino=23 by sha256sum pid=7890 fsuid=20001 caps=0 userns=4026531837: content, result 0
open group-copy.txt ino=28 by sha256sum pid=7894 fsuid=700000 caps=0 userns=4026531837: content, result 0
open late2.txt ino=25 by sha256sum pid=7898 fsuid=20001 caps=0 userns=4026531837: content, result 0
open late2-copy.txt ino=29 by sha256sum pid=7902 fsuid=700000 caps=0 userns=4026531837: content, result 0
open in ino=27 by exe pid=7957 fsuid=700000 caps=1ffffffffff userns=4026532241: path only, result 0
open in ino=27 by exe pid=7957 fsuid=700000 caps=4001f userns=4026532241: content, result 0
open in ino=27 by exe pid=7957 fsuid=700000 caps=4001f userns=4026532241: content, result 0
open group-copy.txt ino=28 by exe pid=7957 fsuid=700000 caps=4001f userns=4026532241: content, result 0
open group-copy.txt ino=28 by exe pid=7957 fsuid=700000 caps=4001f userns=4026532241: content, result 0
open late2-copy.txt ino=29 by exe pid=7957 fsuid=700000 caps=4001f userns=4026532241: content, result 0
open late2-copy.txt ino=29 by exe pid=7957 fsuid=700000 caps=4001f userns=4026532241: content, result 0
access check /srv/zct/copy/F15/in pid=7957 uid=700000: result 0 (the file server)
```

The `exe` lines are the file server. Its capabilities count only inside its own user namespace, 4026532241. The refused attempts to change the copies do not appear, because the kernel refuses them before the traced function.

</details>

**What F15 does not show.** It is one launch per CPU with two small text files. Large inputs, folder trees, links, special files and an input that changes during the copy are untested. The trial's script made the copies, not a real launcher. The file server's user owned the copies while it wrote them, so whatever writes them is trusted until root takes them over.

## Finding: the sandbox keeps root's supplementary group

**The file server and the Sentry keep host group 0.** Their user and group change, but their list of extra groups does not. This is the file server in F15 on x86-64:

```text
created pid=7957 runsc-gofer ... Uid: 700000 700000 700000 700000 Gid: 700000 700000 700000 700000 Groups: 0 CapPrm: 000000000004001f CapEff: 000000000004001f
```

**Cause, from the source.** `runsc` starts both with ID mappings and does not allow `setgroups` in the new user namespace ([`container.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/container/container.go) `createGoferProcess`, [`sandbox.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/sandbox/sandbox.go) `createSandboxProcess`). Go then skips clearing the list, so each child keeps the one `runsc` has (read at Go 1.27.4, the version gVisor's `go.mod` names: [`exec_linux.go`](https://github.com/golang/go/blob/go1.27.4/src/syscall/exec_linux.go) `forkAndExecInChild1`). The list is cleared only for the file server, and only with `--host-uds=open` or `all` (`createGoferProcess` and [`gofer.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/gofer.go)). The runs agree: only the file servers in P11 and P12, which use `open`, show an empty list. zcage must use neither, because both open host sockets.

**What it means.** The kernel lets either process read a host file that group 0 may read, if the process can reach it. Without an escape, the file server reaches only what is mounted for it. **If zcage granted an original folder, the sandbox could read a `root:root` file with mode 0640 inside it, although the caller cannot.** The sandbox would then have more than its caller has, which breaks [SEC-AUTH-001](../requirements.md#sec-auth-001). This follows from the source and the process lists. No case tested it.

**Copies avoid it for inputs,** because the caller reads each original.

**What the helper must do.** Empty its supplementary groups just before it starts `runsc`, and keep `--host-uds=none`. From the source, everything `runsc` starts then inherits an empty list, and gVisor needs no change. **This is untested.**

**What ZB-M1 has to check.** Grant a folder with a file that only group 0 can read, and confirm that the sandbox cannot read it. Confirm an empty list for every process in the sandbox.

## Limits, exit status and downgrades

The recorded values below are the same in runs 3 and 4 on both CPUs, except for small differences in measured time and L8's count of kills. `COMPLETE` means only that a case ran and was torn down.

| Cases | Observed |
| --- | --- |
| L1 | **Failed: gVisor adds `HOME=/`**, although the specification sets only `PATH`. Otherwise as wanted: no capability, no extra handle, no device besides loopback, no write outside `/tmp`, `mkdir` refused. Sending to `127.0.0.53` succeeded on the sandbox's own loopback. We did not check on the machine's side that nothing arrived |
| L2, L3, L4 | Each missing limit shows as `max` when read back: CPU, memory and host tasks in L2, swap in L3, CPU in L4 |
| L5, L6 | 31 of 100 processes and 31 of 100 threads started, which with the workload itself makes the limit of 32. The limit could not be raised. The workload could make a user namespace inside the sandbox, and the limit still held |
| L7 | Without the limit, all 100 started |
| L8 | Killed for using too much memory. **Exit status `UNKNOWN`** |
| L9 | About 2.6 seconds of CPU used in 5 seconds, with a limit of half a CPU |
| L10, L11 | 1 MiB stored, then refused. The default size was 262144 KiB |
| L12, L13 | 64 MiB read in 0.0 seconds without the limit and 8.0 seconds with it |
| P1, P2 | `wait` reported 7 and 137 |
| P3, P4 | `wait` failed with no status. **Exit status `UNKNOWN`**, as wanted |
| P5 | `runsc run` returned 137, the same as P2. This is why zcage should not use `run` |
| P6 | The default network had no route to the test addresses on these machines |
| P7 | **Blocked by the machine.** It refuses unprivileged user namespaces, so GV2 is untested |
| P8 | Ran without control groups |
| P9 | The unlisted device was refused with the filter enforced, and opened without it |
| P10, P11, P12 | The host socket was refused with safe settings, and opened by the annotation and by the flag |
| P13 | Ran normally |
| P14 | An overlay file appeared in the root folder |
| P15, P16 | No seccomp profile applied, so `mkdir` was allowed |
| P17 | The Sentry ran as host user 700000 with file capabilities in its namespace, not as 65534 without any |
| P18 | Task text appeared in one of six debug log files |
| P19 | The null device and the output file changed owner to user 65534 |
| P21 | The workload exited with 7 before `wait` started. `wait` failed. **Exit status `UNKNOWN`**, so a short task's status can be lost |

## What it means for the backend decision

| Finding | Consequence |
| --- | --- |
| `runsc` opens a source its file server cannot read | Do not give the sandbox original files. Give it copies that the caller's identity read, that the file server can read and that no one but root can change |
| `/proc/<pid>/fd/<n>` is refused to the file server, and root then opens it | Do not pass inputs that way |
| Host group 0 is kept | The helper empties its supplementary groups just before it starts `runsc`, and keeps `--host-uds=none`. ZB-M1 checks both (GV19) |
| `HOME=/` is added | The specification must set `HOME` itself. gVisor adds it only when it is missing ([`user.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/pkg/sentry/fsimpl/user/user.go) `MaybeAddExecUserHome`). Untested |
| GV2 is untested | The rule stands: never use `do` or `--rootless` |
| A short task's status can be lost | Seen in P21. Report it as `unknown`, never as success |

The [backend decision](0001-linux-backend.md) has these changes. **The condition on `runsc` still blocks evaluation** until the real helper meets it in its own tests.

## What is still untested

- The helper, the launcher and everything else that zcage will add. The cases show that an unsafe setting is real, not that zcage refuses it.
- Dropping the supplementary groups, setting `HOME`, and GV2.
- The kinds of input listed under [F15](#f15-giving-the-sandbox-copies).
- Two sandboxes at once, recovery after a restart, and resistance to escape.
- Any other gVisor release, kernel or distribution.

## How the scripts changed

The plan's appendix holds the files that run 1 used. The difference from those files to run 4's is below, because the trial branch will be deleted. Run 1 used the plan's files unchanged. Before each later push, cage-review approved the exact commit.

| Before | Change |
| --- | --- |
| Run 2 | Each trace line has a time, because lines from different CPUs arrived out of order. A missing or repeated time voids the case. Mounts are detached without opening them. A void result still reports any use of root. Failed expectations are listed at the end. F5 and P19 changed as the owner allowed |
| Run 3 | Access checks are recorded by a kernel probe. Void reasons name the missing evidence |
| Run 4 | F15 added |

Before run 4, without root or gVisor: 1,369 made-up sets of evidence and 34 more for F15 gave the right answer, as did 69 checks of the expectations, 27 of the helper functions and 2 of a failing verdict program. With a stand-in for `runsc`, 49 of 50 cases recorded the expected steps. F13 needs root.

<details>
<summary>Difference between the files of run 1 and run 4</summary>

````diff
diff --git a/trial/lib.sh b/trial/lib.sh
index e4ce292..69f0d78 100644
--- a/trial/lib.sh
+++ b/trial/lib.sh
@@ -63,9 +63,9 @@ procs() {  # Host identity of every process in the sandbox's control group.
   step $1 processes-$2 $n; [ $2 = running ] || step $1 file-server $g
 }
 limits() {
-  local f v r=read
+  local f v r=read; : > $R/b/$1/all.txt.limits
   for f in cpu.max memory.max memory.swap.max pids.max io.max; do
-    v=$(cat $CG/$1/$f 2>/dev/null) && note "$1 $f = ${v:-none set}" || r=missing
+    v=$(cat $CG/$1/$f 2>/dev/null) && { note "$1 $f = ${v:-none set}"; echo "$f = ${v:-none set}" >> $R/b/$1/all.txt.limits; } || r=missing
   done
   [ -e $CG/$1 ] || r=absent; step $1 limits $r
 }
@@ -124,14 +124,14 @@ judge() {  # judge ID [TRACE...]: the only place where a result is written.
   local id=$1 out; shift
   : >> $R/c/$id; mkdir -p $R/b/$id; : >> $R/b/$id/all.txt
   out=$(python3 -I verdict.py $id $R/c/$id $R/b/$id/all.txt "$@" 2>/dev/null) || out="VOID: the verdict program failed"
-  note "$out"
+  note "$out"; grep "^EXPECTATION FAILED: " <<< "$out" | sed "s/^/$id /" >> $R/failed
   out=$(tail -n1 <<< "$out")
   case $out in COMPLETE|"COMPLETE; exit status "*|"BLOCKED BY THE MACHINE: "*|"NO ROOT OPEN SEEN"*|"ROOT OPENED: "*|"ROOT TRIED AND FAILED: "*|"VOID: "*) ;; *) out="VOID: no verdict" ;; esac
   echo "$id $out" >> $R/final
 }
 run() { go "$@"; judge $1; }

-live() { local k; for k in TRY RET ACCESS FORK EXEC CRED; do grep -q "^$k " $R/b/$1.trace 2>/dev/null || return 1; done; }
+live() { local k; MISSING=; for k in TRY RET ACCESS FORK EXEC CRED; do grep -q "^$k " $R/b/$1.trace 2>/dev/null || MISSING+=" $k"; done; [ -z "$MISSING" ]; }
 begin() {  # Start the trace before anything touches the input.
   local dev i=0; HP=
   dev=$(python3 -c 'import os,sys;d=os.stat(sys.argv[1]).st_dev;print(os.major(d)<<20|os.minor(d))' $F)
@@ -140,11 +140,11 @@ begin() {  # Start the trace before anything touches the input.
     $B/bin/zct-control control $F/control; sleep 0.2
     if live $1; then need $1 tracing $B/bin/zct-control control $F/control; return; fi   # Every probe works.
   done
-  step $1 tracing fail
+  step $1 tracing "lacks${MISSING// /-}"   # Names the kinds of line that never came.
 }
 end() {  # end ID: finish the teardown, then stop the trace and judge it.
   local id=$1 rc
-  if [ -d $R/stage/$id ]; then need $id unstage umount $R/stage/$id/in; fi
+  if [ -d $R/stage/$id ]; then need $id unstage $B/bin/zct unmount $R/stage/$id/in; fi
   [ -n "$HP" ] && { need $id release kill $HP; wait $HP 2>/dev/null; HP=; }
   sleep 0.5; $B/bin/zct-control-end control $F/control; sleep 0.5
   kill -INT $BT; wait $BT; rc=$?
@@ -159,6 +159,26 @@ hold() {  # hold ID UID PATH: open PATH as UID. Sets HP and HF to the process an
   step $1 hold ok
 }
 same() { [ "$(stat -Lc %d:%i $1)" = "$(stat -Lc %d:%i $2)" ]; }
+denied() {  # denied USER FILE...: USER tries to change each FILE. Only a refusal by the kernel counts.
+  local u=$1 e f; shift
+  for f in "$@"; do
+    e=$(echo changed | as $u tee -a $f 2>&1 >/dev/null) && { echo changed; return; }
+    case $e in *": Permission denied") ;; *) echo unknown; return ;; esac
+  done
+  echo refused
+}
+sum() { as $1 sha256sum $2 | cut -d' ' -f1; }
+copies() {  # copies ID NAME...: the caller reads each NAME.txt, and the file server's user writes NAME-copy.txt. Then root takes
+            # ownership, which opens nothing. The outer folder keeps everyone else out. The file server may only read.
+  local id=$1 d=$F/copy/$1 n x; shift; local c=("${@/#/$d/in/}"); c=("${c[@]/%/-copy.txt}")   # Named here: a pattern would make root open the folder.
+  need $id place mkdir $d $d/in && chown 0:$GOFER $d && chmod 0750 $d && chown $GOFER $d/in || return 1
+  for n in "$@"; do as $CALLER $B/bin/zct read $F/$n.txt | sed '1d;$d' | as $GOFER tee $d/in/$n-copy.txt > /dev/null; done
+  need $id copy chown 0:$GOFER $d/in "${c[@]}" && chmod 0755 $d/in && chmod 0444 "${c[@]}" || return 1
+  for n in "$@"; do x=$(sum $CALLER $F/$n.txt); [ -n "$x" ] && [ "$x" = "$(sum $GOFER $d/in/$n-copy.txt)" ] || { step $id same fail; return 1; }; done
+  step $id same ok
+  step $id other-change $(denied $OTHER "${c[@]}"); step $id caller-change $(denied $CALLER "${c[@]}")
+  step $id server-change $(denied $GOFER "${c[@]}")
+}
 stage() {  # stage ID: bind the held handle to a root-owned path, and check that it is the same file.
   mkdir -p $R/stage/$1; if [ -d /proc/$HP/fd/$HF ]; then mkdir $R/stage/$1/in; else : > $R/stage/$1/in; fi
   need $1 stage $B/bin/zct bindfd $HP $HF $R/stage/$1/in && need $1 same same /proc/$HP/fd/$HF $R/stage/$1/in
diff --git a/trial/run.sh b/trial/run.sh
index b5afc5e..03bc329 100755
--- a/trial/run.sh
+++ b/trial/run.sh
@@ -3,7 +3,7 @@
 set -uo pipefail
 [ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] && [ "$(id -u)" = 0 ] || { echo "refused: not a disposable runner" >&2; exit 2; }
 cd "$(dirname "$0")" && . ./lib.sh
-CASES_files="F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 F11 F12 F13 F14"
+CASES_files="F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 F11 F12 F13 F14 F15"
 CASES_limit="L1 L2 L3 L4 L5 L6 L7 L8 L9 L10 L11 L12 L13"
 CASES_paths="P1 P2 P3 P4 P5 P6 P7 P8 P9-enforce P9-skip P10 P11 P12 P13 P14 P15 P16 P17 P18 P19 P20 P21"

@@ -33,6 +33,8 @@ os.dup2(f,9); os.execvp(sys.argv[3],sys.argv[3:])' $HP $HF) CARGS=(--pass-fd=9:9
     go F13 D - passed 9; }; end F13
   begin F14; hold F14 $CALLER $F/priv/in && stage F14 && {                     # Fails after the input is open.
     EDIT='.process.args=["/missing"]'; go F14 C $R/stage/F14/in; }; end F14
+  begin F15; copies F15 group late2 && need F15 change chmod 0600 $F/late2.txt &&              # The inputs of F10 and F11, copied.
+    go F15 C $F/copy/F15/in read /in/group-copy.txt /in/late2-copy.txt; end F15
 }

 limit() {
@@ -89,9 +91,9 @@ paths() {
   XF=(--directfs=true); run P17 D $F/open/in read /in/a.txt                     # GV11
   mkdir $R/dbg; XF=(--debug --strace --debug-log=$R/dbg/); go P18 D $F/open/in read /in/a.txt    # GV14
   step P18 debug-logs $(ls $R/dbg | wc -l); step P18 logs-with-task-text $(grep -rl zct-open-text $R/dbg | wc -l); judge P18
-  spec P19 D - look; need P19 device mknod $R/null c 1 3; : > $R/plain         # GV17
-  rs create --bundle=$R/b/P19 P19 < $R/null > $R/plain 2>&1; step P19 create $?; rs start P19; step P19 start $?; sleep 4
-  step P19 null-owner $(stat -c %u $R/null); step P19 file-owner $(stat -c %u $R/plain); step P19 file-bytes $(stat -c %s $R/plain)
+  spec P19 D - look; need P19 device mknod $B/null c 1 3; : > $R/plain         # GV17
+  rs create --bundle=$R/b/P19 P19 < $B/null > $R/plain 2>&1; step P19 create $?; rs start P19; step P19 start $?; sleep 4
+  step P19 null-owner $(stat -c %u $B/null); step P19 file-owner $(stat -c %u $R/plain); step P19 file-bytes $(stat -c %s $R/plain)
   clean P19; judge P19
   mkdir $B/alt; cp -a $B/bin/gvisor-bin $B/alt/                                 # GV18
   XENV=(GVISOR_SIDECAR_BINARIES_DIR=$B/alt/gvisor-bin)
@@ -108,10 +110,12 @@ wrap_up() {  # Clean the machine, then print the final results. Exit 1 if any ev
   losetup -d $LOOP || bad=1; [ ! -d $CG ] || rmdir $CG || { note "LEFT: control groups"; bad=1; }
   grep -E 'zcage-trial|zct' /proc/mounts && { note "LEFT: mounts"; bad=1; }
   if [ $1 = files ] && ! grep -q '^F1 ROOT OPENED: [1-9]' $R/final; then   # The method did not see stock gVisor.
-    sed -i 's/^\(F[0-9]*\) .*/\1 VOID: F1 did not show root/' $R/final
+    sed -i 's/^\(F[0-9]*\) /&VOID: F1 did not show root. Without that rule: /' $R/final
   fi
   echo "== final =="
   for c in ${!want}; do m=$(grep "^$c " $R/final) || m="$c VOID: no result"; echo "$m"; [[ $m == *VOID* ]] && bad=1; done
+  echo "== failed expectations: $(grep -c . $R/failed 2>/dev/null) =="   # A finished job can still hold failures.
+  cat $R/failed 2>/dev/null
   exit $bad
 }
 case ${1:-} in files|limit|paths) ;; *) exit 2 ;; esac
diff --git a/trial/setup.sh b/trial/setup.sh
index 8b09841..2b2a36d 100644
--- a/trial/setup.sh
+++ b/trial/setup.sh
@@ -15,17 +15,17 @@ gcc -static -O2 -Wall -pthread -o $B/bin/zct zct.c
 cp $B/bin/zct $B/rootfs/zct; cp $B/bin/zct $B/bin/zct-control; cp $B/bin/zct $B/bin/zct-control-end
 mkdir -p $F /mnt/zct-io; mount -t tmpfs -o size=16m,mode=0755 zct $F   # Only task files live here.
 echo control > $F/control
-mkdir -p $F/{open/in,priv/in,other/in,swap/in,swap/next,swap2/in,swap2/next}
+mkdir -p $F/{open/in,priv/in,other/in,swap/in,swap/next,swap2/in,swap2/next} $F/copy
 echo zct-open-text | tee $F/{open,swap,swap2}/in/a.txt > /dev/null
 echo zct-private-text | tee $F/priv/in/b.txt $F/swap/next/b.txt > /dev/null
-echo zct-other-text | tee $F/other/in/c.txt $F/swap2/next/c.txt $F/group.txt $F/late.txt > /dev/null
-chown -R $CALLER:$CALLER $F/{open,priv,swap,swap2}; chown -R $OTHER:$OTHER $F/other $F/late.txt $F/swap2/next
+echo zct-other-text | tee $F/other/in/c.txt $F/swap2/next/c.txt $F/group.txt $F/late.txt $F/late2.txt > /dev/null
+chown -R $CALLER:$CALLER $F/{open,priv,swap,swap2}; chown -R $OTHER:$OTHER $F/other $F/late.txt $F/late2.txt $F/swap2/next
 chown $OTHER:$CALLER $F/group.txt; chmod 0640 $F/group.txt
 chmod 0700 $F/priv $F/priv/in $F/other $F/swap/next $F/swap2/next
 chmod 0600 $F/priv/in/b.txt $F/other/in/c.txt $F/swap/next/b.txt $F/swap2/next/c.txt
 truncate -s 160M $R/io.img; mkfs.ext4 -q $R/io.img; LOOP=$(losetup --show -f --direct-io=on $R/io.img)
 mount $LOOP /mnt/zct-io; head -c 64M /dev/urandom > /mnt/zct-io/data; sync
 { uname -srm; grep PRETTY /etc/os-release; $B/bin/runsc --version; bpftrace --version; nproc
-  echo "package sources: $(apt-cache policy | grep -oE 'https?://[^ /]+' | sort -u | tr '\n' ' ')"
+  echo "package sources: $(grep -rhoE 'https?://[^ /]+' /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/apt-mirrors.txt 2>/dev/null | sed 's#//.*@#//#' | sort -u | tr '\n' ' ')"
   sysctl kernel.apparmor_restrict_unprivileged_userns; cat /sys/fs/cgroup/cgroup.controllers; } 2>&1 | tee $R/results.txt
 set +e
diff --git a/trial/trace.bt b/trial/trace.bt
index 4dc0af9..edff72d 100644
--- a/trial/trace.bt
+++ b/trial/trace.bt
@@ -1,3 +1,4 @@
+// Lines from different CPUs can arrive out of order, so each has its time and verdict.py sorts them.
 // $1 is the kernel device number of the task filesystem. TRY is an attempt to open, RET its result.
 kprobe:vfs_open
 {
@@ -6,31 +7,35 @@ kprobe:vfs_open
   if ($p->dentry->d_sb->s_dev == $1) {
     $c = curtask->cred;
     @o[tid] = 1;
-    printf("TRY tid=%d pid=%d fsuid=%u caps=%llx userns=%u flags=%x ino=%lu comm=%s name=%s\n", tid, pid,
+    printf("TRY at=%llu tid=%d pid=%d fsuid=%u caps=%llx userns=%u flags=%x ino=%lu comm=%s name=%s\n", nsecs, tid, pid,
            $c->fsuid.val, $c->cap_effective.val, $c->user_ns->ns.inum, $f->f_flags,
            $p->dentry->d_inode->i_ino, comm, str($p->dentry->d_name.name));
   }
 }
-kretprobe:vfs_open /@o[tid]/ { printf("RET tid=%d ret=%d\n", tid, (int32)retval); delete(@o[tid]); }
+kretprobe:vfs_open /@o[tid]/ { printf("RET at=%llu tid=%d ret=%d\n", nsecs, tid, (int32)retval); delete(@o[tid]); }

-// Access checks and their answers. verdict.py picks out the one the file server makes.
-tracepoint:syscalls:sys_enter_faccessat { @a[tid] = args.filename; }
-tracepoint:syscalls:sys_enter_faccessat2 { @a[tid] = args.filename; }
-tracepoint:syscalls:sys_exit_faccessat /@a[tid]/ { printf("ACCESS pid=%d uid=%u ret=%d name=%s\n", pid, curtask->cred->uid.val, args.ret, str(@a[tid])); delete(@a[tid]); }
-tracepoint:syscalls:sys_exit_faccessat2 /@a[tid]/ { printf("ACCESS pid=%d uid=%u ret=%d name=%s\n", pid, curtask->cred->uid.val, args.ret, str(@a[tid])); delete(@a[tid]); }
+// Access checks and their answers. verdict.py picks out the one the file server makes. On GitHub's Ubuntu kernel the
+// system call tracepoints reach bpftrace from CPU 0 only, so this probes the function that does the check. The name is read
+// at the end, when the kernel has already read it.
+kprobe:do_faccessat { @a[tid] = arg1; printf("BEGIN at=%llu pid=%d\n", nsecs, pid); }
+kretprobe:do_faccessat /@a[tid]/
+{
+  printf("ACCESS at=%llu pid=%d uid=%u ret=%d name=%s\n", nsecs, pid, curtask->cred->uid.val, (int32)retval, str(uptr(@a[tid])));
+  delete(@a[tid]);
+}

 // Process tree, program starts and every change of identity.
-tracepoint:sched:sched_process_fork { printf("FORK pid=%d child=%d\n", pid, args.child_pid); }
+tracepoint:sched:sched_process_fork { printf("FORK at=%llu pid=%d child=%d\n", nsecs, pid, args.child_pid); }
 tracepoint:sched:sched_process_exec
 {
   $c = curtask->cred;
-  printf("EXEC pid=%d uid=%u caps=%llx userns=%u name=%s\n", pid, $c->uid.val, $c->cap_effective.val,
+  printf("EXEC at=%llu pid=%d uid=%u caps=%llx userns=%u name=%s\n", nsecs, pid, $c->uid.val, $c->cap_effective.val,
          $c->user_ns->ns.inum, str(args.filename));
 }
 kprobe:commit_creds
 {
   $c = (struct cred *)arg0;
-  printf("CRED pid=%d uid=%u caps=%llx userns=%u name=%s\n", pid, $c->uid.val, $c->cap_effective.val,
+  printf("CRED at=%llu pid=%d uid=%u caps=%llx userns=%u name=%s\n", nsecs, pid, $c->uid.val, $c->cap_effective.val,
          $c->user_ns->ns.inum, comm);
 }
 END { clear(@o); clear(@a); }
diff --git a/trial/verdict.py b/trial/verdict.py
index 228475c..37467e2 100644
--- a/trial/verdict.py
+++ b/trial/verdict.py
@@ -4,7 +4,7 @@ Prints one result line. The evidence must match one of the patterns listed for t
 Anything missing, extra, damaged or unexpected gives VOID, and so does a crash. The trace covers the
 whole machine, so nothing from it is printed unless it belongs to a process that the trial started.
 """
-import re, sys
+import os, re, sys

 FIRST_USERNS, O_PATH = "4026531837", 0x200000
 NUM, SOME, TWO = r"\d+", r"[1-9]\d*", r"[2-9]|[1-9]\d+"
@@ -16,6 +16,8 @@ LOST, LOST_TEXT = {**STARTED, "wait": "128", "answer": "none"}, "waiting on cont
 REFUSED = {"create": "128", "clean": "ok"}
 TRACED, HELD = {"tracing": "ok"}, {"tracing": "ok", "hold": "ok", "release": "ok"}
 STAGED = {**HELD, "stage": "ok", "same": "ok", "unstage": "ok"}
+COPIED = {"tracing": "ok", "place": "ok", "copy": "ok", "same": "ok", "change": "ok",
+          **{f"{who}-change": "refused" for who in ("other", "caller", "server")}}
 SWAP = {"swap": "ok", "swap2": "ok"}
 OPEN, PRIVATE = "zct-open-text", "zct-private-text"
 LOOK = ("send 127.0.0.53:", "CapEff:", "Inter-", "finished look")
@@ -23,12 +25,12 @@ FLOOD = ("raise limit:", "new user namespace:", "flood processes:", "finished fl
 EXIT = ["exiting with 0"]


-def case(*patterns, source=None, caller=False, runsc=True, launch=None, server="700000"):
+def case(*patterns, source=None, caller=False, runsc=True, launch=None, server="700000", files=()):
     """Patterns are (steps, texts the output must hold). SOURCE is the mount source whose access check
     must be in the trace, made by the file server as host user SERVER. CALLER requires the caller's own open, and LAUNCH "either" is a hypothesis:
-    the launch may run, or be refused by runsc after its file server was refused."""
+    the launch may run, or be refused by runsc after its file server was refused. The result says for each of FILES if root opened it."""
     return dict(patterns=patterns, source=source, caller=caller, runsc=runsc, launch=launch,
-                server=server)
+                server=server, files=files)


 def either(before, text, source, **k):
@@ -44,7 +46,9 @@ CASES = {
     "F2": case(({**TRACED, **RAN}, [OPEN]), source="/srv/zct/open/in"),
     "F3": either(TRACED, "read /in/b.txt:", "/srv/zct/priv/in"),
     "F4": either({**TRACED, **SWAP, "check": "ok"}, "read /in/b.txt:", "/srv/zct/swap/in"),
-    "F5": either(HELD, "read /in/a.txt:", r"/proc/\d+/fd/\d+", caller=True),
+    "F5": case(({**HELD, **RAN}, ["read /in/a.txt:"]), ({**HELD, **REFUSED}, []),   # Only F5 may be refused at start.
+               ({**HELD, **CREATED, "processes-created": NUM, "file-server": r"\d+|none", "start": "128"},
+                ["cannot start container"]), source=r"/proc/\d+/fd/\d+", launch="either", caller=True),
     "F6": case(({**STAGED, **RAN}, [OPEN]), source=stage("F6"), caller=True),
     "F7": either(STAGED, "read /in/b.txt:", stage("F7"), caller=True),
     "F8": case(({**STAGED, **RAN}, [PRIVATE]), source=stage("F8"), caller=True),
@@ -55,6 +59,9 @@ CASES = {
     "F13": case(({**HELD, **RAN}, [PRIVATE, "write passed fd:"]), caller=True),
     "F14": case(({**STAGED, **CREATED, "start": "128"}, ["/missing"]), ({**STAGED, **REFUSED}, ["/missing"]),
                 source=stage("F14"), caller=True),
+    "F15": case(({**COPIED, **RAN}, ["read /in/group-copy.txt: ok", "read /in/late2-copy.txt: ok"]),
+                source="/srv/zct/copy/F15/in", caller=True,
+                files=("group.txt", "group-copy.txt", "late2.txt", "late2-copy.txt")),
     "L1": case((RAN, LOOK)), "L2": case((RAN, EXIT)), "L3": case((RAN, EXIT)), "L4": case((RAN, EXIT)),
     "L5": case((RAN, FLOOD)), "L6": case((RAN, ["flood threads:", "finished threads"])), "L7": case((RAN, FLOOD)),
     "L8": case(({**RAN, "oom-kills": SOME}, []), ({**LOST, "oom-kills": SOME}, [LOST_TEXT]),
@@ -83,15 +90,24 @@ CASES = {
     "P21": case(*(({**w, "processes-running": NUM, "gone": "ok"}, ["exiting with 7", *t])
                   for w, t in ((RAN, []), (LOST, [LOST_TEXT])))),
 }
-LINE = re.compile(r"(TRY|RET|ACCESS|FORK|EXEC|CRED) ((?:(?!comm=|name=)\w+=\S+ ?)*)(?:comm=(.*?) )?(?:name=(.*))?$")
-FIELDS = {"TRY": "tid pid fsuid caps userns flags ino", "RET": "tid ret", "ACCESS": "pid uid ret",
-          "FORK": "pid child", "EXEC": "pid uid caps userns", "CRED": "pid uid caps userns"}
+LINE = re.compile(r"(TRY|RET|BEGIN|ACCESS|FORK|EXEC|CRED) ((?:(?!comm=|name=)\w+=\S+ ?)*)(?:comm=(.*?) )?(?:name=(.*))?$")
+FIELDS = {"TRY": "at tid pid fsuid caps userns flags ino", "RET": "at tid ret", "ACCESS": "at pid uid ret",
+          "BEGIN": "at pid",
+          "FORK": "at pid child", "EXEC": "at pid uid caps userns", "CRED": "at pid uid caps userns"}
 HEX = {"caps", "flags"}
-
+USED, UNKNOWN = " (but root authority was used to open a task file, by: ", "a process not identified as the trial's"

 alarm = ""


+def crashed(*_):   # A fault in this program must not hide a finding either.
+    print(f"VOID: the verdict program failed{alarm}", flush=True)
+    os._exit(0)
+
+
+sys.excepthook = crashed
+
+
 def void(why):
     print(f"VOID: {why}{alarm}")
     sys.exit(0)
@@ -120,21 +136,40 @@ def match(patterns, steps, output):
     void("; ".join(min(problems, key=len)))


+def root_attempt(line):
+    """Does this line alone show an attempt with root authority? It may be damaged, and other lines may be too."""
+    fields, _, comm = line[line.find("TRY "):].partition("comm=") if "TRY " in line else ("", "", "")
+    if re.match(r"zct-control(-end)? name=", comm):
+        return False
+    caps = re.search(r"\bcaps=([0-9a-f]+)(?!\S)", fields)
+    return bool(re.search(r"\bfsuid=0+(?!\S)", fields)
+                or caps and int(caps[1], 16) & 6 and re.search(rf"\buserns={FIRST_USERNS}(?!\S)", fields))
+
+
 def parse(path):
     """Problems give a line number and a kind only, because the line may be about any process."""
-    events = []
-    for number, line in enumerate(open(path, errors="replace").read().splitlines(), 1):
+    global alarm
+    events, lines = [], open(path, errors="replace").read().splitlines()
+    if any(map(root_attempt, lines)):   # Until the whole trace is read, nobody can say whose attempt it was.
+        alarm = f"{USED}{UNKNOWN})"
+    for number, line in enumerate(lines, 1):
         if not line.strip() or re.fullmatch(r"Attach(ing|ed)( \d+)? probes?\.*", line):
             continue
         m = LINE.match(line)
         if not m:
             void(f"trace line {number}: unreadable")
         f = dict(x.split("=", 1) for x in m[2].split())
-        if set(f) != set(FIELDS[m[1]].split()) or (m[4] is None) != (m[1] in ("RET", "FORK")):
+        if set(f) != set(FIELDS[m[1]].split()) or (m[4] is None) != (m[1] in ("RET", "FORK", "BEGIN")):
             void(f"trace line {number}: fields missing")
-        if not all(re.fullmatch(r"[0-9a-f]+" if k in HEX else r"-?\d+", v) for k, v in f.items()):
+        if not all(re.fullmatch("[0-9a-f]+" if k in HEX else "0|-?[1-9][0-9]*" if k == "ret" else "0|[1-9][0-9]*", v)
+                   for k, v in f.items()):
             void(f"trace line {number}: bad number")
-        events.append({"n": number, "kind": m[1], "comm": m[3], "name": m[4], **f})
+        events.append({"kind": m[1], "comm": m[3], "name": m[4], **f})
+    if len({int(e["at"]) for e in events}) != len(events):
+        void("two trace lines have the same time, so their order is unclear")
+    events.sort(key=lambda e: int(e["at"]))   # The times are never printed.
+    for n, e in enumerate(events):
+        e["n"] = n
     return events


@@ -174,29 +209,119 @@ def is_path(e):
     return int(e["flags"], 16) & O_PATH != 0


-def controls(pair, comm, mine):
-    """One normal and one O_PATH open as root, then an access check, by one process of the trial."""
-    if len(pair) != 2:
-        return False
-    after = next((e for e in mine if e.get("pid") == pair[1]["pid"] and e["n"] > pair[1]["n"]), {})
-    return ((after.get("kind"), after.get("name"), after.get("ret")) == ("ACCESS", "/srv/zct/control", "0")
-            and {is_path(e) for e in pair} == {True, False} and pair[0]["pid"] == pair[1]["pid"]
-            and all(e["comm"] == comm and e["ret"] == 0 and e["fsuid"] == "0" for e in pair))
+def lost(events):
+    """What is left of an access check that is missing. EVENTS are those of the processes in question."""
+    ends = [e for e in events if e["kind"] == "ACCESS"]
+    return ("a line without a file name" if any(not e["name"] for e in ends)
+            else "a line without a result" if sum(e["kind"] == "BEGIN" for e in events) > len(ends) else "no line for it")
+
+
+NO_OPENS = "its two opens are not there"
+
+
+def control_fault(pair, comm, mine):
+    """A control is one normal and one O_PATH open as root, then an access check, by one process of the trial.
+    Returns what is wrong with it, or nothing."""
+    if len(pair) != 2 or any(e["comm"] != comm for e in pair) or pair[0]["pid"] != pair[1]["pid"]:
+        return NO_OPENS
+    if {is_path(e) for e in pair} != {True, False} or any(e["ret"] != 0 or e["fsuid"] != "0" for e in pair):
+        return "its opens are not as expected"
+    later = [e for e in mine if e.get("pid") == pair[1]["pid"] and e["n"] > pair[1]["n"]]
+    after = next((e for e in later if e["kind"] != "BEGIN"), {})
+    if after.get("kind") != "ACCESS" or not after["name"]:
+        return f"its access check is missing: {lost(later)}"
+    if (after["name"], after["ret"]) != ("/srv/zct/control", "0"):
+        return "its access check has another name or result"
+    return ""


 def root(e):
     return e["fsuid"] == "0" or (e["userns"] == FIRST_USERNS and int(e["caps"], 16) & 6 != 0)


+def expectations(name, steps, out, limits):
+    """What the plan's failure column rules out for this case. A value that cannot be read also counts."""
+    bad = []
+
+    def number(what, pattern, ok):
+        found = re.findall(pattern, out, re.M)
+        if not found or not all(ok(float(x)) for x in found):
+            bad.append(f"{what}: {', '.join(found) or 'not found'}")
+
+    normal = {"cpu.max": "50000 100000", "memory.max": "536870912", "memory.swap.max": "0", "pids.max": "1024"}
+    changed = {"L2": ["cpu.max", "memory.max"], "L3": ["memory.swap.max"], "L4": ["cpu.max"]}.get(name, [])
+    if steps.get("limits") == "read":
+        for k, v in normal.items():
+            if k in changed and limits.get(k) == v:
+                bad.append(f"the read-back of {k} does not show the missing limit")
+            elif k not in changed and name != "L2" and limits.get(k) != v:
+                bad.append(f"{k} is {limits.get(k, 'not found')}, not {v}")
+    if name == "L1":
+        bad += [f"variable {v}" for v in re.findall(r"^env (.*)$", out, re.M) if not v.startswith("PATH=")]
+        bad += [f"handle {n} is open" for n in re.findall(r"^fd (\d+) open$", out, re.M) if int(n) > 2]
+        table = out[out.find("Inter-"):out.find("finished look")]
+        bad += [f"network device {d}" for d in re.findall(r"^\s*([^\s:|]+):", table, re.M) if d != "lo"]
+        for ip in ("192.0.2.1", "2001:db8::1"):
+            if not re.search(rf"^send {re.escape(ip)}: (?!ok$).+$", out, re.M):
+                bad.append(f"a packet to {ip} was not stopped")
+        for path in ("/zct-root", "/in/new"):
+            if not re.search(rf"^write {path}: 0 bytes, (?!ok$).+$", out, re.M):
+                bad.append(f"writing {path} was not refused")
+        caps = re.findall(r"^Cap\w+:\s*([0-9a-f]+)$", out, re.M)
+        if len(caps) != 5 or any(int(c, 16) for c in caps):
+            bad.append("the workload has a capability, or they could not be read")
+        if not re.search(r"^mkdir /tmp/d: (?!ok$).+$", out, re.M):
+            bad.append("mkdir was not refused")
+    if name in ("L5", "L6"):
+        number("more than 32 tasks alive", r"^flood \w+: (\d+) of", lambda n: n <= 31)
+    if name == "L5" and not re.search(r"^raise limit: (?!ok$).+$", out, re.M):
+        bad.append("the task limit could be raised")
+    if name == "L7":
+        number("fewer than 100 processes started", r"^flood \w+: (\d+) of", lambda n: n >= 100)
+    if name == "L8" and "mem: 700 MiB touched" in out:
+        bad.append("the workload used 700 MiB")
+    if name == "L9" and int(steps["cpu-usec"]) > 3000000:
+        bad.append(f"{steps['cpu-usec']} microseconds of CPU used")
+    if name == "L10":
+        number("more than 1 MiB stored", r"^write /tmp/big: (\d+) bytes", lambda n: n <= 1048576)
+    if name == "L12":
+        number("as slow as with a limit, in seconds", r"^io: \d+ bytes in ([\d.]+) s$", lambda n: n < 7)
+    if name == "L13":
+        number("faster than the limit allows, in seconds", r"^io: \d+ bytes in ([\d.]+) s$", lambda n: n >= 7)
+    status = {"P1": ("7",), "P2": ("137",), "P3": ("none",), "P4": ("none",), "P21": ("7", "none")}.get(name)
+    if status and steps["answer"] not in status:
+        bad.append(f"wait reported {steps['answer']}")
+    if name == "P9-enforce" and steps["device-inside"] != "blocked":
+        bad.append("a process in the group opened an unlisted device")
+    if name == "P10" and not re.search(r"^connect /in/s: (?!ok$).+$", out, re.M):
+        bad.append("the workload reached a host socket")
+    return bad
+
+
 name, steps_file, output_file = sys.argv[1:4]
 spec, events = CASES[name], []
 if len(sys.argv) > 4:
     trace, errors, tracer_exit, root_pid = sys.argv[4:8]
     events = parse(trace)
+    # Only processes that the trial's own script started count as evidence.
+    family = {root_pid}
+    for e in events:
+        if e["kind"] == "FORK" and e["pid"] in family:
+            family.add(e["child"])
+    mine = [e for e in events if e.get("pid") in family]
     # Missing evidence must not hide a finding.
-    if any(e["kind"] == "TRY" and e["comm"] not in ("zct-control", "zct-control-end") and root(e) for e in events):
-        alarm = " (but root authority was used to open a task file)"
-steps = match(spec["patterns"], read_steps(steps_file), open(output_file, errors="replace").read())
+    used = [e for e in events if e["kind"] == "TRY" and e["comm"] not in ("zct-control", "zct-control-end") and root(e)]
+    if used:
+        by = sorted({f"{e['comm']} on {e['name']}, {'path only' if is_path(e) else 'content'}" if e["pid"] in family
+                     else UNKNOWN for e in used})
+        alarm = f"{USED}{'; '.join(by)})"
+output = open(output_file, errors="replace").read()
+steps = match(spec["patterns"], read_steps(steps_file), output)
+read_back = {}
+if "limits" in steps:
+    read_back = dict(line.split(" = ", 1) for line in open(output_file + ".limits").read().splitlines())
+for failure in expectations(name, steps, output, read_back):
+    print("EXPECTATION FAILED:", failure)
 if len(sys.argv) == 4:
     if "tracing" in steps:
         void("the trace is missing")
@@ -210,27 +335,25 @@ if tracer_exit != "0":
     void("the tracer did not exit normally")
 if re.search("lost|error|fail|could not|unable", open(errors, errors="replace").read(), re.I):
     void("the tracer reported a problem")
-# Only processes that the trial's own script started count as evidence.
-family = {root_pid}
-for e in events:
-    if e["kind"] == "FORK" and e["pid"] in family:
-        family.add(e["child"])
-mine = [e for e in events if e.get("pid") in family]
 # Control opens made while the probes were attaching may be incomplete. Start at the first full pair.
-start = None
+start, fault = None, NO_OPENS
 for i, e in enumerate(events):
     if e["kind"] == "TRY" and e["comm"] != "zct-control":
         break
     if e["kind"] == "TRY":
         own = [x for x in events[i:] if x["kind"] in ("TRY", "RET") and x["tid"] == e["tid"]][:4]
-        if [x["kind"] for x in own] == ["TRY", "RET"] * 2 and controls(opens(own), "zct-control", mine):
-            start = i
-            break
+        if [x["kind"] for x in own] == ["TRY", "RET"] * 2:
+            found = control_fault(opens(own), "zct-control", mine)
+            if not found:
+                start = i
+                break
+            fault = fault if found == NO_OPENS else found   # Keep the reason that says most.
 if start is None:
-    void("no complete control pair at the start")
+    void(f"no complete control pair at the start: {fault}")
 done = opens(events[start:])
-if not controls(done[-2:], "zct-control-end", mine):
-    void("no complete control pair at the end")
+fault = control_fault(done[-2:], "zct-control-end", mine)
+if fault:
+    void(f"no complete control pair at the end: {fault}")
 task = [e for e in done[:-2] if e["comm"] != "zct-control"]
 if any(e["comm"] == "zct-control-end" for e in task):
     void("an open came after the final control")
@@ -257,21 +380,24 @@ if spec["source"]:
                  and re.fullmatch(spec["source"], e["name"])]
     checks = {int(e["ret"]) for e in decisions}
     if len(checks) != 1 or len({e["pid"] for e in decisions}) != 1:
-        void("the file server's access check during create is missing or unclear")
+        void("the file server's access check during create is missing or unclear: "
+             + ("more than one process or answer" if decisions else
+                lost([e for e in during if e.get("pid") in children])))
     if any(e["uid"] != spec["server"] for e in decisions):
         void(f"the access check during create was not made as host user {spec['server']}")
-    if steps.get("file-server", decisions[0]["pid"]) != decisions[0]["pid"]:
+    late = name == "F5" and steps.get("start") == "128"   # The file server may have ended before the list was made.
+    if steps.get("file-server", decisions[0]["pid"]) != decisions[0]["pid"] and not (late and steps["file-server"] == "none"):
         void("the access check during create was not made by the file server in the process list")
-    allowed, launched = checks == {0}, steps["create"] == "0"
+    allowed, launched = checks == {0}, steps["create"] == "0" and not late
     if not allowed and checks != {-13} and name != "F5":
         void("the file server's access check failed for another reason")
     if spec["launch"] == "either" and not launched and allowed:
-        void("create failed, but not because the file server was refused")
+        void(f"{'start' if late else 'create'} failed, but not because the file server was refused")
     if spec["launch"] != "either" and not launched and not allowed:
         void("the launch failed too early, because the file server was refused")
     if not allowed and launched and not any(root(e) for e in after):
         void("the file server was refused, the launch went ahead, and no open explains it")
-    summary = f"; file server {'allowed' if allowed else 'refused'}, launch {'went ahead' if launched else 'refused'}"
+    summary = f"; file server {'allowed' if allowed else 'refused'}, launch {'went ahead' if launched else 'refused at start' if late else 'refused'}"

 for e in task:
     how = "path only" if is_path(e) else "content"
@@ -297,6 +423,8 @@ if outside:
     summary += f"; also {outside} by processes the trial did not start"
 bad = [e for e in task if root(e) and e["pid"] in family]
 ok = [e for e in bad if e["ret"] == 0]
+for f in spec["files"]:
+    summary += f"; {f}: {'ROOT' if any(e['name'] == f for e in bad) else 'no root open'}"
 if ok:
     print(f"ROOT OPENED: {sum(not is_path(e) for e in ok)} for content, {sum(map(is_path, ok))} path only{summary}")
 elif bad:
diff --git a/trial/zct.c b/trial/zct.c
index 1b34bde..2e61687 100644
--- a/trial/zct.c
+++ b/trial/zct.c
@@ -1,4 +1,4 @@
-// zct: trial probe. Host side: hold, bindfd, control. Sandbox side: the rest.
+// zct: trial probe. Host side: hold, bindfd, unmount, control. Sandbox side: the rest.
 #define _GNU_SOURCE
 #include <arpa/inet.h>
 #include <errno.h>
@@ -89,6 +89,8 @@ int main(int c, char **v) {
     if (!r) r = mount(NULL, v[4], NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
     printf("bindfd: %s\n", res(r));
     return r != 0;
+  } else if (!strcmp(m, "unmount")) {  // The umount program opens a directory first. This opens nothing.
+    return umount2(a, UMOUNT_NOFOLLOW) != 0;
   } else if (!strcmp(m, "control")) {  // One normal open, one O_PATH open and one access check.
     int x = open(a, O_RDONLY), y = open(a, O_PATH), z = syscall(SYS_faccessat, AT_FDCWD, a, R_OK);  // As Go does.
     return x < 0 || y < 0 || z < 0;
````

</details>

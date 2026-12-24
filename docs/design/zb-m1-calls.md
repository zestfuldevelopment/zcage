# System calls of the profile `explorer`

**Status:** the first part of P11 (SEC-ISO-003). The list is in the unfinished helper, and the sandbox tests run with it. The requirement stays Pending until P13. The two other parts of P11 have [a page of their own](zb-m1-peers.md): isolation between tasks, and the network checks.

A task gets the calls on the list below. Every other call fails with an error that is chosen here. gVisor answers all calls itself, so this is a second line: it makes the part of gVisor smaller that a task can reach. It does not replace the [sandbox's own limits](zb-m1-plan.md#gvisor-settings).

## Where the list comes from

| Source | Version | What it gives |
| --- | --- | --- |
| gVisor's [table of calls](https://github.com/google/gvisor/blob/release-20261222.0/pkg/sentry/syscalls/linux/linux64.go) | `release-20261222.0`, Apache-2.0 | The names that `runsc` knows on each CPU, and which of them work: 295 on x86-64, 258 on ARM64 |
| Docker's [default list](https://github.com/moby/profiles/blob/seccomp/v0.3.0/seccomp/default.json) | `seccomp/v0.3.0`, Apache-2.0 | What containers may do without extra rights |
| Podman's [default list](https://github.com/containers/container-libs/blob/common/v0.70.0/common/pkg/seccomp/seccomp.json) | `common/v0.70.0`, Apache-2.0 | The same, with `ENOSYS` as the default |
| Our own measurement | 24 December 2026 | What ordinary read-only tools use |

**No list is copied.** Ours is written by hand, and each call has one of three reasons:

1. A tool used it in the measurement.
2. It is the older x86-64 form of such a call. ARM64 never had these, and C libraries on x86-64 still use some.
3. It does no more than a call that is on the list already, and common programs or C libraries use it.

Every call on our list is also on both runtimes' lists, and gVisor has it, some in part.

**The measurement:** `strace -f` on ARM64 with Ubuntu 24.04, without root, on made-up files: dash 0.5.12, bash 5.2, coreutils 9.4, grep, sed, awk, diff, find, tar, gzip, jq 1.7, perl 5.38, ripgrep 14.1, git 2.43, Python 3.12 and Node 26.14. They used 114 calls. With the tools of the test image it was the same, and `mremap` in some runs. Then the same commands ran with this list as a filter of the Linux kernel. All gave the same results, apart from times, disk use and the order of parallel output.

**What that does not show:** gVisor was not involved, and the list as a filter ran on ARM64 only. The [sandbox cases](#tests) show both.

## The list

There are 198 calls on x86-64 and 165 on ARM64, and four more that are limited by an argument. **Measured** means that a tool made the call on at least one of the two CPUs: 124 of them. Three of these, `dup`, `flock` and `setpriority`, come from the first run on ARM64 only, and not from `tools.sh`. Of the four with an argument, all were measured, but not every allowed value. The other 74 come from the runtimes' lists and gVisor's table, and no run has shown that a tool needs them.

| Group, and why a read-only task needs it | Measured | From a source only | Only on x86-64, measured | Only on x86-64, from a source only |
| --- | --- | --- | --- | --- |
| **Start and end.** Run a program and wait for it | `execve`, `exit`, `exit_group`, `wait4`, `restart_syscall` | `waitid` | `arch_prctl`, `vfork` | `fork` |
| **Memory.** Every program | `brk`, `mmap`, `munmap`, `mprotect`, `mremap`, `madvise` | `mincore`, `msync`, `membarrier` | – | – |
| **Find and read files.** The task itself | `openat`, `close`, `close_range`, `read`, `pread64`, `lseek`, `fstat`, `newfstatat`, `statx`, `faccessat`, `faccessat2`, `readlinkat`, `getdents64`, `getcwd`, `chdir`, `fchdir`, `statfs`, `fstatfs`, `fadvise64`, `lgetxattr`, `fgetxattr`, `listxattr`, `fcntl`, `flock`, `dup`, `dup3`, `sendfile`, `copy_file_range` | `openat2`, `readv`, `preadv`, `preadv2`, `readahead`, `getxattr`, `llistxattr`, `flistxattr` | `access`, `readlink`, `dup2` | `open`, `stat`, `lstat`, `getdents` |
| **Write files.** Temporary files in `/tmp` | `write`, `ftruncate`, `mkdirat`, `unlinkat`, `renameat`, `renameat2`, `linkat`, `symlinkat`, `fchmod`, `fchmodat`, `fchown`, `utimensat`, `fsync`, `umask`, `fsetxattr` | `writev`, `pwrite64`, `pwritev`, `pwritev2`, `truncate`, `fallocate`, `fchownat`, `fdatasync`, `setxattr`, `lsetxattr`, `removexattr`, `lremovexattr`, `fremovexattr` | `creat`, `mkdir`, `rmdir`, `unlink`, `rename`, `link`, `chmod` | `symlink`, `chown`, `lchown`, `utime`, `utimes`, `futimesat` |
| **Signals and timers.** Shells, `timeout`, and ending a child | `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `rt_sigsuspend`, `sigaltstack`, `kill`, `pidfd_open`, `timer_create`, `timer_settime` | `rt_sigpending`, `rt_sigtimedwait`, `tkill`, `tgkill`, `pidfd_send_signal`, `setitimer`, `getitimer`, `timer_gettime`, `timer_getoverrun`, `timer_delete` | – | `alarm`, `pause` |
| **Threads.** ripgrep, git and Node work in parallel. `nice` needs `setpriority` | `futex`, `set_robust_list`, `set_tid_address`, `rseq`, `gettid`, `sched_getaffinity`, `sched_getparam`, `sched_getscheduler`, `setpriority` | `get_robust_list`, `sched_yield`, `sched_get_priority_max`, `sched_get_priority_min`, `getcpu`, `getpriority` | – | – |
| **Pipes and waiting.** Pipelines, Python and Node | `pipe2`, `eventfd2`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `ppoll`, `clock_nanosleep` | `epoll_pwait2`, `pselect6`, `nanosleep` | `epoll_wait`, `poll` | `pipe`, `eventfd`, `epoll_create`, `select` |
| **Facts and limits.** The time, random numbers, who am I, own limits | `getpid`, `getppid`, `getuid`, `geteuid`, `getgid`, `getegid`, `getgroups`, `getpgid`, `setpgid`, `capget`, `prlimit64`, `sysinfo`, `uname`, `getrandom`, `setfsuid`, `setfsgid` | `getresuid`, `getresgid`, `getsid`, `setsid`, `getrlimit`, `setrlimit`, `getrusage`, `times`, `gettimeofday`, `clock_gettime`, `clock_getres` | `getpgrp` | `time` |
| **Sockets.** Python and Node talk to their children this way. Only `AF_UNIX`, see below | `socketpair`, `bind`, `listen`, `accept4`, `connect`, `getsockname`, `getpeername`, `getsockopt`, `setsockopt`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `shutdown` | `accept` | – | – |

The files are protected by the read-only mounts, not by this list. The writing calls are there because `/tmp` can be written.

### The measurement on x86-64

**No call was missing.** The same commands ran once with `strace` on GitHub's x86-64 machine, as the ordinary user and without a sandbox: [run 51500441709](https://github.com/zestfuldevelopment/zcage/actions/runs/51500441709) at `8c64cd9`, on 24 December 2026. The tools were those of the test image below. They used 121 calls. Three of them are not on this list, and all three are left out on purpose: `clone3`, `io_uring_setup` and `io_uring_enter`.

**Measured again with Ubuntu's security updates, on both CPUs, and no call was missing** (ZCAG-79): [run 51538765009](https://github.com/zestfuldevelopment/zcage/actions/runs/51538765009) at `63d7021`, on 24 December 2026, with the same commands and without root. Both machines had the kernel `7.0.0-1020-azure`. The one of the first measurement had `7.0.0-1018-aws`. The tools used 123 calls on x86-64 and 113 on ARM64. Compared with the first measurement, `sched_getparam` and `sched_getscheduler` are new on x86-64, and `mremap` and `restart_syscall` on ARM64. All four were on this list already. [`measured-calls.txt`](../../crates/zcage-sandbox-tests/tools/measured-calls.txt) has the count of each, because GitHub keeps a run's files for 90 days only.

**In the sandbox, the updated tools have passed on both x86-64 kernels.** All 105 cases passed on both CPUs in each of these runs of 24 December 2026:

| Run | x86-64 | ARM64 |
| --- | --- | --- |
| [51541319572](https://github.com/zestfuldevelopment/zcage/actions/runs/51541319572), the pull request of ZCAG-79 | `7.0.0-1020-azure`, Azure | `7.0.0-1020-azure`, Azure |
| [51544468502](https://github.com/zestfuldevelopment/zcage/actions/runs/51544468502), main at `b049732` | `7.0.0-1018-aws`, Amazon EC2 | `7.0.0-1020-azure`, Azure |

The older forms that no tool used stay on the list for programs with another C library. They can do nothing that the newer forms on the list can't.

**The sandbox can still show a missing call,** because a program may take another way in gVisor. Such a call gets a reason and goes through the review, like any later one. It is not added just to make the run pass. It shows as a failed case, because the tool fails or gives another result.

### Limited by an argument

| Call | Allowed | Otherwise |
| --- | --- | --- |
| `clone` | No flag that makes a namespace (`0x7e020080`) | `EPERM` |
| `socket` | `AF_UNIX` | `EAFNOSUPPORT` |
| `ioctl` | `TCGETS`, `TCGETS2`, `TIOCGWINSZ`, `TIOCGPGRP`, `FIONREAD`, `FIONBIO`, `FIOCLEX`, `FIONCLEX` | `ENOTTY` |
| `prctl` | Name, parent-death signal, and reading the state: `PR_SET_NAME`, `PR_GET_NAME`, `PR_SET_PDEATHSIG`, `PR_GET_PDEATHSIG`, `PR_GET_DUMPABLE`, `PR_GET_SECCOMP`, `PR_CAPBSET_READ`, `PR_GET_NO_NEW_PRIVS`. Also `PR_SET_NO_NEW_PRIVS`, which is on already | `EINVAL` |

- **`clone3` is left out and gets `ENOSYS`.** Its flags are in memory, where a filter cannot look. The C library then uses `clone`, as it does under Docker's list.
- **This closes a gap. With the short list before this one, a task really could make a user namespace,** with `clone` and `CLONE_NEWUSER`: seen on both CPUs in [run 51505470630](https://github.com/zestfuldevelopment/zcage/actions/runs/51505470630), which had that list once more. The list refused only `unshare`. Such a namespace is gVisor's own and stays inside the sandbox. In it a task has rights that it otherwise never gets, and so reaches more of gVisor's code.
- **`0x80` in the mask** is `CLONE_NEWTIME` for `unshare` and `clone3`. In `clone` this bit belongs to the signal at the child's end, and no signal has such a number. Refusing it costs nothing.
- **Measured values:** `clone` without a namespace, `socket` with `AF_UNIX`, `prctl` with `PR_SET_NAME`, and `ioctl` with `TCGETS`, `TIOCGWINSZ`, `TIOCGPGRP`, `FIONBIO` and `FIOCLEX`. `ioctl` with `FICLONE` was measured too and is refused: `cp` then copies in the ordinary way.
- **`socket` allows only what the tools used.** Without IPv4, IPv6 and netlink a task cannot reach most of gVisor's network code. A program that serves something on its own loopback does not work.
- **The order of the rules matters.** For each of these four calls, the rule that allows comes first, and one without a condition that refuses comes after it. This works because `runsc` takes the first rule that matches ([`syscallActions` and `buildProgram`](https://github.com/google/gvisor/blob/release-20261222.0/runsc/specutils/seccomp/seccomp.go)). In the other order the call would always be refused. Other runtimes may read the rules differently, so this holds for the pinned `runsc` only.
- **Only the lower 32 bits count** for `socket`, `ioctl` and `prctl`, because the kernel reads only those. A C library may fill the upper half with ones.
- **Each allowed value is a rule of its own.** `runsc` reads two conditions on the same argument in one rule as "one of them", not as "both".

### Left out on purpose

Docker's list allows most of these.

| Calls | Why |
| --- | --- |
| `io_uring_*` | A second way to do most file and network work, past this list. Docker and Podman leave them out too. Node tried them and went on without |
| `memfd_create`, `execveat` | Programs that are in no folder. The C library runs an open file through `/proc` instead |
| `ptrace`, `process_vm_*`, `kcmp`, `pidfd_getfd` | Looking into other processes. Debuggers belong in another profile |
| `mknod`, `mknodat` | Pipes and devices with a name. No tool here made one |
| `seccomp`, `landlock_*` | A task's own filters. They could only take rights away, but they are code in gVisor that nobody here needs |
| System V and POSIX shared memory, messages and semaphores, `io_setup` and its family | Old ways to share. No tool here used them |
| `inotify_*` | The inputs do not change. `tail -f` said so and looked again and again instead |
| `setuid`, `setgid`, `setgroups` and their family, `capset` | The user is fixed and has no rights to give up. `setfsuid` and `setfsgid` are allowed all the same, because tools here call them. Without rights they can change nothing |
| `mlock*`, `sched_set*`, `ioprio_*`, `signalfd*`, `timerfd_*`, `splice`, `tee`, `sync`, `syncfs`, `sync_file_range`, `personality` | No tool here needed them. `taskset` fails |

## The network is shown without the filter

The filter refuses IPv4 and IPv6 before gVisor looks at them. So a refused connection no longer shows that the sandbox has no network (SEC-NET-001). It is shown in other ways:

- Inside, `/proc/net/dev` lists only loopback.
- Outside, `/proc/<pid>/net/dev` of the Sentry lists only loopback too. The filter has no part in that.
- [Run 51487144024 on `main`](https://github.com/zestfuldevelopment/zcage/actions/runs/51487144024) had no such filter. There gVisor itself refused TCP and UDP to the outside, on both CPUs.

The case `run.no-network` then expects `EAFNOSUPPORT` for IPv4 and IPv6, and says that the filter refuses them.

**This is not enough for SEC-NET-001,** and the row stays Pending. It asks for receivers for IPv4, IPv6 and DNS on the machine that see nothing arrive. The run above tried one IPv4 address and had no receiver. The [network part of P11](zb-m1-peers.md#network-sec-net-001) (ZCAG-74) runs them twice:

1. With the real `explorer` sandbox.
2. With a filter that allows IPv4 and IPv6, in the tests only. It must never be a switch in the helper. So `--network=none` and the network namespace are tested by themselves too.

## What a refused call gets

- **By default `ENOSYS`,** "this system does not have it". Many programs try a new call first and use the older one only after exactly this error. With `EPERM` they would give up. Podman's list does the same.
- **`EPERM` for calls that are refused on purpose** and that programs know as forbidden: namespaces and mounts, looking into other processes, kernel modules and settings, keys, users and rights, the clock, restart. They are a second list, by name, [below](#refused-with-eperm). If a name is missing there, the call still fails, with `ENOSYS`.
- **The process is not ended.** A harmless attempt would end a good task, and the error already keeps the call out.

zcage does not record a refused call, so an owner does not learn of an attempt.

### Refused with `EPERM`

| On both CPUs | Only on x86-64 |
| --- | --- |
| `unshare`, `setns`, `mount`, `umount2`, `move_mount`, `open_tree`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`, `pivot_root`, `chroot`, `mknodat`, `ptrace`, `process_vm_readv`, `process_vm_writev`, `process_madvise`, `kcmp`, `pidfd_getfd`, `bpf`, `perf_event_open`, `userfaultfd`, `open_by_handle_at`, `add_key`, `request_key`, `keyctl`, `capset`, `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setgroups`, `sethostname`, `setdomainname`, `settimeofday`, `clock_settime`, `clock_adjtime`, `adjtimex`, `syslog`, `acct`, `quotactl`, `swapon`, `swapoff`, `reboot`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `vhangup` | `mknod`, `iopl`, `ioperm` |

`mknod` and `mknodat` make pipes and devices with a name. `io_uring_*` is not here on purpose: with `ENOSYS`, programs go on without it.

## Names that a CPU or `runsc` does not know

`runsc` skips such a name and only writes a warning. **An allowlist does not get looser by that:** the call is refused. But a program could break and nobody would know why. So:

1. The list says for each name which CPUs have it, and the helper sends only the names of its own CPU.
2. A file with gVisor's names and numbers for the pinned version lies in the tests. A test fails if an allowed name is not in it for that CPU, or if gVisor has no support for it there. The names that are refused with `EPERM` have to be in it too. The file names its version, and a test compares that with the pinned `runsc`.
3. The warning can't be read: `runsc` [drops its log](https://github.com/google/gvisor/blob/release-20261222.0/runsc/cli/cli.go) unless it gets a flag for debugging, and the helper gives it none (GV14). So the case `run.calls-every` makes each call that gVisor knows once, inside the sandbox, and compares the answer with the list. A skipped name would answer differently.
4. A new `runsc` needs a new file, and its difference shows in the review.

A call that a later Linux or gVisor adds is not on the list, so it gets `ENOSYS`.

## Who changes it

The list belongs to the profile `explorer`, not to the helper as a whole. The helper takes it by the name of the profile, and refuses a name that has none. No order, setting or repository file can change it.

**The list is treated like a proof file (SEC-GOV-004):** each verdict of cage-review on a change names it. A new call needs a reason from the three above and the program that needs it. A call that breaks no program is not added in advance. Letting in a group from "Left out" is a change of this design.

## Tests

**The list is in one place:** [`calls.rs`](../../crates/zcage-helper/src/calls.rs).

**Without root:** for each call that gVisor knows, a test asks the finished specification what the task would get, in the way that `runsc` reads it, and compares that with the list. Each rule and each name taken out, a default of "allow", a missing list and a swapped order of the rules for one call fail it. The tables of this page and the measured calls are compared with the list too.

**In the sandbox, on both CPUs.** The cases are in [`sandbox-cases.txt`](../../crates/zcage-helper/sandbox-cases.txt):

- **`run.calls-settings`:** `/proc/self/status` of the first process and of its child says `Seccomp: 2`, `NoNewPrivs: 1`, user 1000, no group and no capability. The values are kept with the run.
- **`run.calls-named`,** in the same two processes: calls on the list work. These fail with their own error: `mknodat` for a pipe and `clone` with each namespace (`EPERM`), `memfd_create` and `clone3` (`ENOSYS`), `socket` for IPv4, IPv6, netlink and packets (`EAFNOSUPPORT`), `ioctl` with `FIOASYNC` (`ENOTTY`) and `prctl` with `PR_SET_DUMPABLE` (`EINVAL`). gVisor would answer most of them otherwise, so the case shows the filter and not a missing call. With the upper 32 bits of the argument set, every answer stays the same.
- **`run.calls-every`:** each call that gVisor knows is made once, with arguments that can do nothing. An allowed one may fail in its own way, but not with `ENOSYS`.
- **One name can't be shown this way:** `rseq`. The filter lets it in, but gVisor [has it on other platforms only](https://github.com/google/gvisor/blob/release-20261222.0/pkg/sentry/kernel/rseq.go) and answers `ENOSYS` by itself. C libraries try it at the start and go on without.
- **`run.tools`:** each tool named above prints exactly its normal output.
- **`trace.tool`:** a launch of Python with its libraries has a trace of opens, like the [other traces](../decisions/0001-linux-backend.md#what-is-shown-so-far) (SEC-ISO-005).
- **`host.while-running`:** from outside, each process of the sandbox has a network with loopback only.

### What a run has shown

[Run 51509507629 on `main`](https://github.com/zestfuldevelopment/zcage/actions/runs/51509507629) at `182f75a` passed all 78 cases on both CPUs, those above among them. This is what the case tables of the two artifacts say. Nobody else has judged the run. Its case tables and traces are [kept in this repository](../evidence/zb-m1/README.md). The requirement stays Pending until P13.

### The image with the tools

**It is for these tests only, and is not the root image of the preview (P6).** The [root image](zb-m1-artifacts.md#5-the-root-image) has some of the same packages, in the same versions. The tools come as packages of Ubuntu 24.04 with its security updates, from the snapshot of 24 December 2026. Only Node comes from nodejs.org, and only the program `node`: Ubuntu's Node needs files at a fixed path, so it can't be measured outside a sandbox. [`packages.txt`](../../crates/zcage-sandbox-tests/tools/packages.txt) names each download with its version, CPU, address, SHA-256, source and licence. No program is in the repository. `git` has no network parts, and no Perl scripts.

**The image has no links.** The helper checks each file of a root image by its digest and refuses a link, so `fetch.sh` puts a copy in the place of each. The root image of the preview will need an answer to that too (P6).

The ordinary user downloads them, checks each digest and unpacks them, all with [`fetch.sh`](../../crates/zcage-sandbox-tests/tools/fetch.sh). A package that Ubuntu's snapshot server does not give comes from Launchpad, where Ubuntu builds it and keeps every version, under the same file name. There are these two fixed sources and no other. The digest decides, and if a file comes from neither, the run fails. No package is installed and no script of a package runs, and a wrong digest ends the run before root starts anything. Then root copies the checked files into a folder of their own, `/opt/zcage-tools`. That is the tests' folder and not part of zcage, so no uninstall removes it. It goes with GitHub's machine. The tools run only in the sandbox.

## Limits

- **Python's process pools don't work** (`multiprocessing.Pool` and its locks), and the list is not the reason. They need a file in `/dev/shm`. gVisor makes that folder for its root only, and zcage mounts nothing there: `Permission denied`, seen in [run 51504389468](https://github.com/zestfuldevelopment/zcage/actions/runs/51504389468). A second place that a task can write to is a decision about the mounts. Python's processes with pipes work.
- The list was measured with a few commands. Another tool, or another option of the same tool, may need a call that is not on it. It then fails with an error that names no reason.
- The filter sees numbers and arguments, not paths. What a path may reach is the mounts' matter.
- The helper's and `runsc`'s own calls on the host are not part of this.

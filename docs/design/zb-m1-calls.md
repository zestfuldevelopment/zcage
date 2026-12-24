# System calls of the profile `explorer`

**Status:** a design for the first part of P11 (SEC-ISO-003). Nothing of it is built. Today the helper allows every call but a short list, and says itself that this is no reviewed allowlist.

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

**The measurement:** `strace -f` on ARM64 with Ubuntu 24.04, without root, on made-up files: dash 0.5.12, bash 5.2, coreutils 9.4, grep, sed, awk, diff, find, tar, gzip, jq 1.7, perl 5.38, ripgrep 14.1, git 2.43, Python 3.12 and Node 26.14. They used 108 calls. Then the same commands ran with this list as a filter of the Linux kernel. All gave the same results, apart from times, disk use and the order of parallel output.

**What that does not show:** gVisor was not involved, and nothing ran on x86-64. The sandbox cases have to show both.

## The list

There are 200 calls on x86-64 and 167 on ARM64, and four more that are limited by an argument. **Measured** means that a tool made the call on ARM64: 101 of them. Of the four with an argument, all were measured, but not every allowed value. The other 99 come from the runtimes' lists and gVisor's table, and no run has shown that a tool needs them.

| Group, and why a read-only task needs it | Measured on ARM64 | From a source only | Only on x86-64, from a source only |
| --- | --- | --- | --- |
| **Start and end.** Run a program and wait for it | `execve`, `exit`, `exit_group`, `wait4` | `waitid`, `restart_syscall` | `arch_prctl`, `fork`, `vfork` |
| **Memory.** Every program | `brk`, `mmap`, `munmap`, `mprotect`, `madvise` | `mremap`, `mincore`, `msync`, `membarrier` | – |
| **Find and read files.** The task itself | `openat`, `close`, `close_range`, `read`, `pread64`, `lseek`, `fstat`, `newfstatat`, `statx`, `faccessat`, `faccessat2`, `readlinkat`, `getdents64`, `getcwd`, `chdir`, `fchdir`, `statfs`, `fstatfs`, `fadvise64`, `lgetxattr`, `fgetxattr`, `listxattr`, `fcntl`, `flock`, `dup`, `dup3`, `sendfile`, `copy_file_range` | `openat2`, `readv`, `preadv`, `preadv2`, `readahead`, `getxattr`, `llistxattr`, `flistxattr` | `open`, `stat`, `lstat`, `access`, `readlink`, `getdents`, `dup2` |
| **Write files.** Temporary files in `/tmp` | `write`, `ftruncate`, `mkdirat`, `unlinkat`, `renameat`, `renameat2`, `linkat`, `symlinkat`, `fchmod`, `fchmodat`, `fchown`, `utimensat`, `fsync`, `umask`, `fsetxattr` | `writev`, `pwrite64`, `pwritev`, `pwritev2`, `truncate`, `fallocate`, `fchownat`, `fdatasync`, `setxattr`, `lsetxattr`, `removexattr`, `lremovexattr`, `fremovexattr` | `creat`, `mkdir`, `rmdir`, `unlink`, `rename`, `link`, `symlink`, `chmod`, `chown`, `lchown`, `utime`, `utimes`, `futimesat` |
| **Signals and timers.** Shells, `timeout`, and ending a child | `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `rt_sigsuspend`, `sigaltstack`, `kill`, `pidfd_open`, `timer_create`, `timer_settime` | `rt_sigpending`, `rt_sigtimedwait`, `tkill`, `tgkill`, `pidfd_send_signal`, `setitimer`, `getitimer`, `timer_gettime`, `timer_getoverrun`, `timer_delete` | `alarm`, `pause` |
| **Threads.** ripgrep, git and Node work in parallel. `nice` needs `setpriority` | `futex`, `set_robust_list`, `set_tid_address`, `rseq`, `gettid`, `sched_getaffinity`, `sched_getparam`, `sched_getscheduler`, `setpriority` | `get_robust_list`, `sched_yield`, `sched_get_priority_max`, `sched_get_priority_min`, `getcpu`, `getpriority` | – |
| **Pipes and waiting.** Pipelines, Python and Node | `pipe2`, `eventfd2`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `ppoll`, `clock_nanosleep` | `epoll_pwait2`, `pselect6`, `nanosleep` | `pipe`, `eventfd`, `epoll_create`, `epoll_wait`, `poll`, `select` |
| **Facts and limits.** The time, random numbers, who am I, own limits | `getpid`, `getppid`, `getuid`, `geteuid`, `getgid`, `getegid`, `getgroups`, `getpgid`, `setpgid`, `capget`, `prlimit64`, `sysinfo`, `uname`, `getrandom`, `setfsuid`, `setfsgid` | `getresuid`, `getresgid`, `getsid`, `setsid`, `getrlimit`, `setrlimit`, `getrusage`, `times`, `gettimeofday`, `clock_gettime`, `clock_getres` | `getpgrp`, `time` |
| **Sockets.** Python and Node talk to their children this way. Which kind: see below | `socketpair`, `connect`, `getsockname`, `getpeername`, `setsockopt`, `sendto`, `recvfrom`, `shutdown` | `bind`, `listen`, `accept`, `accept4`, `getsockopt`, `sendmsg`, `recvmsg`, `sendmmsg`, `recvmmsg` | – |

The files are protected by the read-only mounts, not by this list. The writing calls are there because `/tmp` can be written.

### The first run on x86-64

**It will probably find calls that are missing.** The last column has the older forms of calls in the other two, and `arch_prctl`, with which each x86-64 program sets up its first thread. So the building starts with a run that looks for them:

1. The same commands run with `strace` on GitHub's x86-64 machine, as the ordinary user and without a sandbox. That gives the measured list for x86-64.
2. Each call that is missing gets a reason and goes through the review, like any later one. It is not added just to make the run pass.
3. Then the table says "measured" for x86-64 as well, and the sandbox cases run.

A tool that needs an unexpected call fails by its name and with the call's error, so a missing one shows as a failed case and not as a different result.

### Limited by an argument

| Call | Allowed | Otherwise |
| --- | --- | --- |
| `clone` | No flag that makes a namespace (`0x7e020000`) | `EPERM` |
| `socket` | `AF_UNIX`, `AF_INET`, `AF_INET6` | `EAFNOSUPPORT` |
| `ioctl` | `TCGETS`, `TCGETS2`, `TIOCGWINSZ`, `TIOCGPGRP`, `FIONREAD`, `FIONBIO`, `FIOCLEX`, `FIONCLEX` | `ENOTTY` |
| `prctl` | Name, parent-death signal, and reading the state: `PR_SET_NAME`, `PR_GET_NAME`, `PR_SET_PDEATHSIG`, `PR_GET_PDEATHSIG`, `PR_GET_DUMPABLE`, `PR_GET_SECCOMP`, `PR_CAPBSET_READ`, `PR_GET_NO_NEW_PRIVS`. Also `PR_SET_NO_NEW_PRIVS`, which is on already | `EINVAL` |

- **`clone3` is left out and gets `ENOSYS`.** Its flags are in memory, where a filter cannot look. The C library then uses `clone`, as it does under Docker's list.
- **This closes a gap.** Today's short list refuses `unshare`, but not `clone` with `CLONE_NEWUSER`. By its source, gVisor lets a task make a user namespace that way. It would stay inside the sandbox. We have not tried it there.
- **Measured values:** `clone` without a namespace, `socket` with `AF_UNIX`, `prctl` with `PR_SET_NAME`, and `ioctl` with `TCGETS`, `TIOCGWINSZ`, `TIOCGPGRP`, `FIONBIO` and `FIOCLEX`. `ioctl` with `FICLONE` was measured too and is refused: `cp` then copies in the ordinary way.
- **`socket` allows more than the tools used.** They used only `AF_UNIX`. The other two reach nothing but the task's own loopback, and the network check (SEC-NET-001) has to show that the sandbox has no network, not that the filter hides it.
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
| `setuid`, `setgid`, `setgroups` and their family, `capset` | The user is fixed and has no rights to give up |
| `mlock*`, `sched_set*`, `ioprio_*`, `signalfd*`, `timerfd_*`, `splice`, `tee`, `sync`, `syncfs`, `sync_file_range`, `personality` | No tool here needed them. `taskset` fails |

## What a refused call gets

- **By default `ENOSYS`,** "this system does not have it". Many programs try a new call first and use the older one only after exactly this error. With `EPERM` they would give up. Podman's list does the same.
- **`EPERM` for calls that are refused on purpose** and that programs know as forbidden: namespaces and mounts, looking into other processes, kernel modules and settings, keys, users and rights, the clock, restart. They are a second list, by name. If a name is missing there, the call still fails, with `ENOSYS`.
- **The process is not ended.** A harmless attempt would end a good task, and the error already keeps the call out.

zcage does not record a refused call, so an owner does not learn of an attempt.

## Names that a CPU or `runsc` does not know

`runsc` skips such a name and only writes a warning. **An allowlist does not get looser by that:** the call is refused. But a program could break and nobody would know why. So:

1. The list says for each name which CPUs have it, and the helper sends only the names of its own CPU.
2. A file with gVisor's names and numbers for the pinned version lies in the tests. A test fails if a name on the list is not in it for that CPU, or does not work there.
3. A new `runsc` needs a new file, and its difference shows in the review.

A call that a later Linux or gVisor adds is not on the list, so it gets `ENOSYS`.

## Who changes it

The list belongs to the profile `explorer`, not to the helper as a whole. The helper takes it by the name of the profile, and refuses a name that has none. No order, setting or repository file can change it.

A new call needs a reason from the three above, the program that needs it, and cage-review's approval of the change. A call that breaks no program is not added in advance. Letting in a group from "Left out" is a change of this design.

## Tests

**Without root:** the finished specification is compared with the list, both ways. Each rule taken out, a default of "allow" and a missing list fail a test.

**In the sandbox, on both CPUs, in the first process and in its child:**

- `/proc/self/status` says `Seccomp: 2`, `NoNewPrivs: 1` and no capability. The values are kept with the run.
- An allowed call works.
- These fail with their own error: `mknodat` for a pipe and `clone` with `CLONE_NEWUSER` (`EPERM`), `memfd_create` (`ENOSYS`), `socket` with `AF_NETLINK` (`EAFNOSUPPORT`), an `ioctl` and a `prctl` that are not allowed. gVisor would answer most of them otherwise, so the case shows the filter and not a missing call.
- Each tool named above gives its normal result.

## Limits

- The list was measured with a few commands. Another tool, or another option of the same tool, may need a call that is not on it. It then fails with an error that names no reason.
- The x86-64 forms come from the sources until the sandbox cases have run.
- The filter sees numbers and arguments, not paths. What a path may reach is the mounts' matter.
- The helper's and `runsc`'s own calls on the host are not part of this.

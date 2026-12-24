//! The system calls that a task may make, for each profile (SEC-ISO-003, GV10). The
//! reasons are in `docs/design/zb-m1-calls.md`.
//!
//! **This file is treated like a proof file (SEC-GOV-004).** Each call needs a reason
//! and cage-review's approval. A call that is not here is refused.
//!
//! gVisor answers every call itself and none reaches the host's kernel, so this is a
//! second line. It keeps a task away from code of gVisor that it does not need.

use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cpu {
    X86_64,
    Arm64,
}

impl Cpu {
    pub const ALL: [Cpu; 2] = [Cpu::X86_64, Cpu::Arm64];

    /// The CPU of this program. There is no list for any other.
    pub fn here() -> Option<Cpu> {
        match std::env::consts::ARCH {
            "x86_64" => Some(Cpu::X86_64),
            "aarch64" => Some(Cpu::Arm64),
            _ => None,
        }
    }
}

/// Calls with one reason. `runsc` skips a name that the CPU does not have, so the
/// names that ARM64 never had are apart.
#[derive(Debug)]
pub struct Group {
    pub what: &'static str,
    pub both: &'static [&'static str],
    pub x86_64: &'static [&'static str],
}

impl Group {
    pub fn on(&self, cpu: Cpu) -> impl Iterator<Item = &'static str> {
        let more = if cpu == Cpu::X86_64 { self.x86_64 } else { &[] };
        self.both.iter().chain(more).copied()
    }
}

/// A call that is allowed with some values of one argument only.
#[derive(Debug)]
pub struct Limited {
    pub call: &'static str,
    /// Which argument, counted from 0.
    pub argument: u32,
    /// The bits that count.
    pub mask: u64,
    pub values: &'static [u64],
    /// The error for every other value.
    pub otherwise: u32,
}

/// All that a profile says about system calls.
#[derive(Debug)]
pub struct Calls {
    pub allowed: &'static [Group],
    pub limited: &'static [Limited],
    /// Refused with [`EPERM`], which programs know as "forbidden". Without a name
    /// here, a call would still be refused, with [`ENOSYS`].
    pub refused: Group,
}

pub const EPERM: u32 = 1;
const EINVAL: u32 = 22;
const ENOTTY: u32 = 25;
/// Programs that try a new call first use the older one only after this error.
pub const ENOSYS: u32 = 38;
const EAFNOSUPPORT: u32 = 97;

/// The kernel reads only this half of these arguments, and a C library may fill
/// the other one.
const LOWER: u64 = 0xffff_ffff;
/// Every `CLONE_NEW*` flag. The last one, for time, is the 0x80.
const NAMESPACES: u64 = 0x7e02_0080;

/// The list of a profile. A profile without one cannot be enforced.
pub fn of(profile: &str) -> Option<&'static Calls> {
    (profile == "explorer").then_some(&EXPLORER)
}

static EXPLORER: Calls = Calls {
    allowed: &[
        Group {
            what: "Start and end",
            both: &[
                "execve",
                "exit",
                "exit_group",
                "wait4",
                "waitid",
                "restart_syscall",
            ],
            x86_64: &["arch_prctl", "fork", "vfork"],
        },
        Group {
            what: "Memory",
            both: &[
                "brk",
                "mmap",
                "munmap",
                "mprotect",
                "mremap",
                "madvise",
                "mincore",
                "msync",
                "membarrier",
            ],
            x86_64: &[],
        },
        Group {
            what: "Find and read files",
            both: &[
                "openat",
                "openat2",
                "close",
                "close_range",
                "read",
                "readv",
                "pread64",
                "preadv",
                "preadv2",
                "lseek",
                "fstat",
                "newfstatat",
                "statx",
                "faccessat",
                "faccessat2",
                "readlinkat",
                "getdents64",
                "getcwd",
                "chdir",
                "fchdir",
                "statfs",
                "fstatfs",
                "fadvise64",
                "readahead",
                "getxattr",
                "lgetxattr",
                "fgetxattr",
                "listxattr",
                "llistxattr",
                "flistxattr",
                "fcntl",
                "flock",
                "dup",
                "dup3",
                "sendfile",
                "copy_file_range",
            ],
            x86_64: &[
                "open", "stat", "lstat", "access", "readlink", "getdents", "dup2",
            ],
        },
        Group {
            what: "Write files",
            both: &[
                "write",
                "writev",
                "pwrite64",
                "pwritev",
                "pwritev2",
                "ftruncate",
                "truncate",
                "fallocate",
                "mkdirat",
                "unlinkat",
                "renameat",
                "renameat2",
                "linkat",
                "symlinkat",
                "fchmod",
                "fchmodat",
                "fchown",
                "fchownat",
                "utimensat",
                "fsync",
                "fdatasync",
                "umask",
                "setxattr",
                "lsetxattr",
                "fsetxattr",
                "removexattr",
                "lremovexattr",
                "fremovexattr",
            ],
            x86_64: &[
                "creat",
                "mkdir",
                "rmdir",
                "unlink",
                "rename",
                "link",
                "symlink",
                "chmod",
                "chown",
                "lchown",
                "utime",
                "utimes",
                "futimesat",
            ],
        },
        Group {
            what: "Signals and timers",
            both: &[
                "rt_sigaction",
                "rt_sigprocmask",
                "rt_sigreturn",
                "rt_sigsuspend",
                "rt_sigpending",
                "rt_sigtimedwait",
                "sigaltstack",
                "kill",
                "tkill",
                "tgkill",
                "pidfd_open",
                "pidfd_send_signal",
                "setitimer",
                "getitimer",
                "timer_create",
                "timer_settime",
                "timer_gettime",
                "timer_getoverrun",
                "timer_delete",
            ],
            x86_64: &["alarm", "pause"],
        },
        Group {
            what: "Threads",
            both: &[
                "futex",
                "set_robust_list",
                "get_robust_list",
                "set_tid_address",
                "rseq",
                "gettid",
                "sched_yield",
                "sched_getaffinity",
                "sched_getparam",
                "sched_getscheduler",
                "sched_get_priority_max",
                "sched_get_priority_min",
                "getcpu",
                "getpriority",
                "setpriority",
            ],
            x86_64: &[],
        },
        Group {
            what: "Pipes and waiting",
            both: &[
                "pipe2",
                "eventfd2",
                "epoll_create1",
                "epoll_ctl",
                "epoll_pwait",
                "epoll_pwait2",
                "ppoll",
                "pselect6",
                "nanosleep",
                "clock_nanosleep",
            ],
            x86_64: &[
                "pipe",
                "eventfd",
                "epoll_create",
                "epoll_wait",
                "poll",
                "select",
            ],
        },
        Group {
            what: "Facts and limits",
            both: &[
                "getpid",
                "getppid",
                "getuid",
                "geteuid",
                "getgid",
                "getegid",
                "getgroups",
                "getresuid",
                "getresgid",
                "getpgid",
                "setpgid",
                "getsid",
                "setsid",
                "capget",
                "prlimit64",
                "getrlimit",
                "setrlimit",
                "getrusage",
                "times",
                "sysinfo",
                "uname",
                "gettimeofday",
                "clock_gettime",
                "clock_getres",
                "getrandom",
                "setfsuid",
                "setfsgid",
            ],
            x86_64: &["getpgrp", "time"],
        },
        Group {
            what: "Sockets",
            both: &[
                "socketpair",
                "bind",
                "listen",
                "accept",
                "accept4",
                "connect",
                "getsockname",
                "getpeername",
                "getsockopt",
                "setsockopt",
                "sendto",
                "recvfrom",
                "sendmsg",
                "recvmsg",
                "shutdown",
            ],
            x86_64: &[],
        },
    ],
    limited: &[
        // No namespace. `clone3` has its flags in memory, where no filter can look.
        Limited {
            call: "clone",
            argument: 0,
            mask: NAMESPACES,
            values: &[0],
            otherwise: EPERM,
        },
        // AF_UNIX.
        Limited {
            call: "socket",
            argument: 0,
            mask: LOWER,
            values: &[1],
            otherwise: EAFNOSUPPORT,
        },
        // TCGETS, TCGETS2, TIOCGWINSZ, TIOCGPGRP, FIONREAD, FIONBIO, FIONCLEX, FIOCLEX.
        Limited {
            call: "ioctl",
            argument: 1,
            mask: LOWER,
            values: &[
                0x5401,
                0x802c_542a,
                0x5413,
                0x540f,
                0x541b,
                0x5421,
                0x5450,
                0x5451,
            ],
            otherwise: ENOTTY,
        },
        // PR_SET_PDEATHSIG, PR_GET_PDEATHSIG, PR_GET_DUMPABLE, PR_SET_NAME, PR_GET_NAME,
        // PR_GET_SECCOMP, PR_CAPBSET_READ, PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS.
        Limited {
            call: "prctl",
            argument: 0,
            mask: LOWER,
            values: &[1, 2, 3, 15, 16, 21, 23, 38, 39],
            otherwise: EINVAL,
        },
    ],
    refused: Group {
        what: "Refused on purpose",
        both: &[
            "unshare",
            "setns",
            "mount",
            "umount2",
            "move_mount",
            "open_tree",
            "fsopen",
            "fsconfig",
            "fsmount",
            "fspick",
            "mount_setattr",
            "pivot_root",
            "chroot",
            "mknodat",
            "ptrace",
            "process_vm_readv",
            "process_vm_writev",
            "process_madvise",
            "kcmp",
            "pidfd_getfd",
            "bpf",
            "perf_event_open",
            "userfaultfd",
            "open_by_handle_at",
            "add_key",
            "request_key",
            "keyctl",
            "capset",
            "setuid",
            "setgid",
            "setreuid",
            "setregid",
            "setresuid",
            "setresgid",
            "setgroups",
            "sethostname",
            "setdomainname",
            "settimeofday",
            "clock_settime",
            "clock_adjtime",
            "adjtimex",
            "syslog",
            "acct",
            "quotactl",
            "swapon",
            "swapoff",
            "reboot",
            "kexec_load",
            "kexec_file_load",
            "init_module",
            "finit_module",
            "delete_module",
            "vhangup",
        ],
        x86_64: &["mknod", "iopl", "ioperm"],
    },
};

impl Calls {
    pub fn allowed(&self, cpu: Cpu) -> Vec<&'static str> {
        self.allowed.iter().flat_map(|g| g.on(cpu)).collect()
    }

    /// The filter as `runsc` reads it.
    ///
    /// **The order matters.** `runsc` takes the first rule that matches, so the
    /// rules that allow a value come before the one that refuses the call. Each value
    /// has a rule of its own, because `runsc` reads two conditions on one argument as
    /// "one of them". Both are from `runsc/specutils/seccomp/seccomp.go` at the pinned
    /// release. Another runtime may read them differently.
    pub fn filter(&self, cpu: Cpu) -> Value {
        let mut rules = Vec::new();
        for l in self.limited {
            for value in l.values {
                let only = json!([{
                    "index": l.argument, "op": "SCMP_CMP_MASKED_EQ",
                    "value": l.mask, "valueTwo": value,
                }]);
                rules.push(json!({ "names": [l.call], "action": ALLOW, "args": only }));
            }
            rules.push(json!({ "names": [l.call], "action": REFUSE, "errnoRet": l.otherwise }));
        }
        let refused: Vec<_> = self.refused.on(cpu).collect();
        rules.push(json!({ "names": refused, "action": REFUSE, "errnoRet": EPERM }));
        rules.push(json!({ "names": self.allowed(cpu), "action": ALLOW }));
        json!({ "defaultAction": REFUSE, "defaultErrnoRet": ENOSYS, "syscalls": rules })
    }
}

const ALLOW: &str = "SCMP_ACT_ALLOW";
const REFUSE: &str = "SCMP_ACT_ERRNO";

/// The filter for a task with this profile, on this CPU. Without a list, every call
/// is refused and no program can start. [`check`](crate::order::check) refuses such
/// an order before that.
pub fn filter(profile: &str) -> Value {
    match (of(profile), Cpu::here()) {
        (Some(calls), Some(cpu)) => calls.filter(cpu),
        _ => json!({ "defaultAction": REFUSE, "defaultErrnoRet": ENOSYS, "syscalls": [] }),
    }
}

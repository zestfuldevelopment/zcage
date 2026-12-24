# Runs inside the sandbox and asks for system calls (SEC-ISO-003). It judges nothing:
# `src/calls.rs` knows what the list says and compares.
#
# calls.py <gvisor-calls.txt>
#
# `first` and `child` lines: what the first process and a child of it see. `every`
# lines: each call that gVisor knows, asked once with arguments that can do nothing.
import ctypes, os, platform, select, signal, sys

LIBC = ctypes.CDLL(None, use_errno=True)
UPPER = 0xFFFFFFFF00000000
COLUMN = {"x86_64": 1, "aarch64": 2}[platform.machine()]
CALLS = {}
for line in open(sys.argv[1]):
    words = line.split()
    if not line.startswith("#") and words[COLUMN] != "-":
        CALLS[words[0]] = int(words[COLUMN])


def ask(number, *arguments):
    """The error's number, or `ok`, and what the call gave."""
    ctypes.set_errno(0)
    LIBC.syscall.restype = ctypes.c_long
    # All 64 bits of each, also where a C library would cut them.
    whole = [a if isinstance(a, ctypes._Pointer) or a is None else ctypes.c_uint64(a) for a in arguments]
    gave = LIBC.syscall(ctypes.c_long(number), *whole)
    return ("ok" if gave != -1 else str(ctypes.get_errno())), gave


def named(who):
    def say(what, answer):
        print(who, what, answer, flush=True)

    for line in open("/proc/self/status"):
        name, value = line.split(":", 1)
        if name in ("Seccomp", "NoNewPrivs", "Uid", "Gid", "Groups") or name.startswith("Cap"):
            say(name, " ".join(value.split()) or "none")

    say("getpid", ask(CALLS["getpid"])[0])
    pipe = f"/tmp/pipe-{os.getpid()}".encode()
    path = ctypes.cast(ctypes.c_char_p(pipe), ctypes.POINTER(ctypes.c_char))
    say("mknodat-pipe", ask(CALLS["mknodat"], (1 << 64) - 100, path, 0o010600, 0)[0])
    say("memfd_create", ask(CALLS["memfd_create"], path, 0)[0])
    say("clone3", ask(CALLS["clone3"], 0, 0)[0])

    flags = {"plain": 0, "time": 0x80, "mount": 0x20000, "cgroup": 0x2000000, "uts": 0x4000000,
             "ipc": 0x8000000, "user": 0x10000000, "pid": 0x20000000, "network": 0x40000000}
    for name, flag in flags.items():
        answer, child = ask(CALLS["clone"], flag | signal.SIGCHLD, 0, 0, 0, 0)
        if child == 0:
            os._exit(0)
        if child > 0:
            # In `clone`, 0x80 belongs to the signal at the end, so also wait for a
            # child with another one (__WALL).
            os.waitpid(child, 0x40000000)
        say(f"clone-{name}", answer)

    families = {"unix": 1, "ipv4": 2, "ipv6": 10, "netlink": 16, "packet": 17}
    for name, family in families.items():
        for half, more in (("", 0), ("-upper", UPPER)):
            answer, handle = ask(CALLS["socket"], family | more, 3 if family in (16, 17) else 1, 0)
            if handle >= 0:
                os.close(handle)
            say(f"socket-{name}{half}", answer)

    # gVisor would do both on a pipe. The list has only the first.
    off = ctypes.pointer(ctypes.c_int(0))
    reader, writer = os.pipe()
    for name, request in (("FIONBIO", 0x5421), ("FIOASYNC", 0x5452)):
        for half, more in (("", 0), ("-upper", UPPER)):
            say(f"ioctl-{name}{half}", ask(CALLS["ioctl"], reader, request | more, off)[0])
    # The same for these two: the name of a thread, and whether it may be dumped.
    name = ctypes.cast(ctypes.c_char_p(b"asks"), ctypes.POINTER(ctypes.c_char))
    for half, more in (("", 0), ("-upper", UPPER)):
        say(f"prctl-PR_SET_NAME{half}", ask(CALLS["prctl"], 15 | more, name, 0, 0, 0)[0])
        say(f"prctl-PR_SET_DUMPABLE{half}", ask(CALLS["prctl"], 4 | more, 1, 0, 0, 0)[0])


def once(name, number):
    """Asks in a process of its own, because some calls end it or wait for ever."""
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        # A group of its own, so that what it starts ends with it.
        os.setpgid(0, 0)
        arguments = [(1 << 64) - 1] * 6
        if name == "futex":
            # Wake one. An operation that does not exist is answered with ENOSYS.
            arguments = [ctypes.pointer(ctypes.c_int(0)), 1, 1, 0, 0, 0]
        os.write(writer, f"{ask(number, *arguments)[0]}\n".encode())
        if name == "vfork":
            # This is the new process, on the stack of the other one, which goes on
            # only when this one ends. It would find its stack changed. So this one
            # stays until both are killed.
            signal.pause()
        os._exit(0)
    os.close(writer)
    if select.select([reader], [], [], 3)[0]:
        answer = os.read(reader, 100).decode().split("\n")[0] or "ended"
    else:
        answer = "waits"
    os.close(reader)
    try:
        os.killpg(child, signal.SIGKILL)
    except ProcessLookupError:
        pass
    os.waitpid(child, 0)
    return answer


named("first")
child = os.fork()
if child == 0:
    named("child")
    os._exit(0)
os.waitpid(child, 0)
for name, number in CALLS.items():
    print("every", name, once(name, number), flush=True)
# No call has this number.
print("every", "-", once("-", 1000), flush=True)

# Two tasks at once, the network and host-only markers

**Status:** a design for the rest of P11 (ZCAG-74). Nothing of it is built or run. It touches SEC-NET-001, SEC-ISO-004 and SEC-ISO-002, which stay Pending until P13. The first part of P11 is the [list of system calls](zb-m1-calls.md).

These are tests. The installed helper doesn't change, and neither does a store, an order or a message.

## A second program for the tests

Two of the questions below need something that the installed helper must never do: a filter that allows IPv4 and IPv6, and a helper that starts with a marker in an open handle. So the tests get a program of their own, `zcage-helper-for-tests`. It is a file of the crate `zcage-sandbox-tests`, uses the helper's library, and runs as root on GitHub's machines only, behind the same guard.

| Word | What is different from the helper |
| --- | --- |
| `sockets` | `socket` may also have `AF_INET` and `AF_INET6`. Nothing else in the filter changes |
| `marked` | It has a pipe with a marker open, which programs that it starts would inherit |

**The installed file doesn't have either.** The function that takes another filter is in the library only with a feature that the helper's own build never gets, and a release build with that feature doesn't compile. This is shown in four ways:

1. A unit test compares the two filters. They differ in exactly these two values of `socket`.
2. The installed helper refuses both words, and nothing starts.
3. A fixed text that only the second program holds is found in its file and not in the installed one.
4. In the same run, the installed helper's task gets `EAFNOSUPPORT` for IPv4 and IPv6.

It lies in a folder of its own, not in `/opt/zcage`, and the run writes down its digest.

## Network (SEC-NET-001)

**Receivers** are part of the test program and run as the ordinary user. For IPv4 and IPv6 each, they listen for TCP, for UDP and for DNS questions over both, on high ports that the system chooses. They use only addresses that the machine has already: loopback, and its own address on the network if there is one. For IPv6 this may be only `::1`. The run says which addresses it used.

**What is sent** is a random marker, a new one for each sender. A DNS question asks for a made-up name below `.invalid`, and the receiver answers it. No packet leaves the machine, because all addresses are its own.

The order, for each of the two filters:

1. A sender outside the sandbox reaches every receiver.
2. The task tries every receiver, and the IPv4 ones also through an IPv6 address (`::ffff:`).
3. The sender outside reaches every receiver again.

**The case passes if every receiver has both markers from outside and nothing else.** The receivers decide, and not the errors that the task sees. The sandbox has a loopback of its own, so a UDP packet to `127.0.0.1` can be sent without an error and still arrive nowhere.

**With `sockets` the task also has to show that its sockets work:** it listens on its own loopback, for both families, and reaches itself. Without that, a filter that still refuses everything would look like a good result.

**What it doesn't show:**
- Port 53 isn't used, because it needs root. The sandbox has no interface but loopback, so the port makes no difference. No system library looks up a name.
- gVisor's missing interface and the empty network namespace around it are tested together. That the namespace alone would be enough isn't shown. The case `host.while-running` reads that it has only loopback.

## Two tasks at once (SEC-ISO-004)

Two launches of one user run together, each with an input of its own. **Each has its own marker** in its input, its arguments, a file and a Unix socket in `/tmp`, and a Unix socket without a file.

Then each looks for markers in all of `/`, with `/proc`, `/dev` and `/tmp`, and tries the other's two sockets. It looks for a common beginning that it is given backwards, so that it doesn't find its own instruction. It does this again and again, and prints each round.

- **Each finds its own markers in every place.** This shows that the search works.
- **Neither finds anything of the other,** in a round that began after both had made theirs and ended while both still ran. The time is read outside.
- **On the host,** the two have different groups, copies, file-server users and process-number spaces.
- **One is cancelled.** The other goes on and ends with its own exit status.

### What an escaped Sentry could reach

The Sentry is the part of gVisor that answers the task's calls. **All Sentries run as host user 65534.** This is read from the source of the pinned gVisor and of Linux 6.14. **We don't test an escape.**

**If a task took over its Sentry,** it would still be in the Sentry's own namespaces and behind the filter that gVisor puts on it:

| Of another task | Reachable? | Why |
| --- | --- | --- |
| Memory and processes | **Only the process numbers prevent it.** The Sentry's filter allows `ptrace` and signals, because gVisor's own processes need them. [The kernel allows both](https://github.com/torvalds/linux/blob/v6.14/kernel/ptrace.c) between processes of one user | Each Sentry has [its own process-number space](https://github.com/google/gvisor/blob/release-20261222.0/runsc/sandbox/sandbox.go), so it can't name a process of another |
| Files and copies | No | Its root is an empty folder in memory, and it has no handle to anything of another task. All files come from its own file server, which has a user of its own for each task |
| Unix sockets and other IPC | No | Its own IPC and network namespaces |
| Control socket | No | It is a file on the host, and nothing of the host is in that empty root |
| Some of the kernel's counters | **Yes, they are shared** | The kernel counts watched files (`epoll`) and the memory of pipes per user. A Sentry that uses them up could make others fail. It can't read anything that way |

**If it took over the host's kernel, nothing separates the tasks,** or the tasks from the rest of the machine.

**A host user for each Sentry would add a second barrier, but each way to it has a price.** It is not part of ZB-M1:

- With `--directfs=true`, `runsc` takes the user from our specification. But then the Sentry opens the task's files itself instead of asking the file server (GV11), so a Sentry that was taken over could reach more.
- With `--directfs=false`, which we use, 65534 is fixed in gVisor's source. Another number needs a change there.
- `runsc` without root was [turned down](../decisions/0001-linux-backend.md#blocking-gap-runtime-and-gofer-privileges).

### Side channels

**Two tasks on one machine share its processors, caches and memory. zcage doesn't prevent that one of them learns something about the other that way** ([GAP-11](../threat-model.md#gap-11)). Tasks that must not share hardware must not run at the same time on one machine.

These settings of the host reduce it. They belong to its administrator. zcage doesn't change them, and the run writes down what they were:

| Setting | Better value | Where it can be read |
| --- | --- | --- |
| Two threads on one core | Off | `/sys/devices/system/cpu/smt/control` |
| The kernel's protection against known processor flaws | On, none `Vulnerable` | `/sys/devices/system/cpu/vulnerabilities/` |
| Merging equal memory pages (KSM) | 0 | `/sys/kernel/mm/ksm/run` |

## Host-only markers (SEC-ISO-002)

Made-up markers are put where a task must not see them. Then the search above runs in the task, and must find only the one in its input.

| Place | How the marker gets there |
| --- | --- |
| Environment | A variable of the launcher, and one of the helper |
| Open handles | A file that the launcher has open, and the pipe of `marked`. **The second is needed:** `sudo` closes all other handles, so the launcher's never reaches the helper, and the case would pass for the wrong reason |
| Devices | A file in the host's `/dev/shm`. A new device would need root. What is in `/dev` is compared with a fixed list, as `grant.nothing-else` does |
| Mounts | The name of the folder that holds the input, so that a path of the host would show it. The mounts are compared with the seven known ones |
| Files and sockets | Files in the host's `/tmp` and in the ordinary user's home folder. Two Unix sockets of the host, with and without a file, which the task tries to reach |

Before and after the task, a check outside finds each marker in its place.

## Cases

| Case | Shows |
| --- | --- |
| `net.explorer` | The real `explorer`: every receiver has only the markers from outside, before and after |
| `net.sockets-allowed` | The same with a filter that allows IPv4 and IPv6, whose sockets work inside |
| `net.not-in-the-helper` | The installed file refuses both words and doesn't have the fixed text |
| `peer.own-and-no-other` | Two tasks at once: each finds its own markers and nothing of the other |
| `peer.apart-on-host` | Different groups, copies, users and namespaces |
| `peer.one-is-cancelled` | The other ends with its own exit status |
| `marker.absent` | None of the host's markers is in the task, and the one in the input is |

Two tasks of two different users come later, with ZCAG-70.

## What changes

- `crates/zcage-sandbox-tests`: the second program, the receivers and the cases. Until now its functions expect one task at a time.
- `crates/zcage-probe`: three steps, `search`, `sockets` and `reach`.
- `crates/zcage-helper`: the function behind the feature.
- **Proof files:** `sandbox-cases.txt`, and `.github/workflows/sandbox.yml`, which builds and installs the second program.

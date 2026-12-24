# Two tasks at once, the network and host-only markers

**Status:** the rest of P11 (ZCAG-74), built. It touches SEC-NET-001, SEC-ISO-004 and SEC-ISO-002, which stay Pending until P13. The first part of P11 is the [list of system calls](zb-m1-calls.md).

These are tests. What the installed helper does is unchanged, and so are the stores, the order and the messages.

## A second program for the tests

Two of the questions below need something that the installed helper must never do: a filter that allows IPv4 and IPv6, and a helper that starts with a marker in an open handle. So the tests get a program of their own, `zcage-helper-for-tests`. It is a file of the crate `zcage-sandbox-tests`, uses the helper's library, and runs as root on GitHub's machines only, behind the same guard. A test changes the helper's unit to start it, and puts the unit back before the next one.

| Word | What is different from the helper |
| --- | --- |
| `more-calls` | `socket` may also have `AF_INET` and `AF_INET6`. Nothing else in the filter changes |
| `marked` | It has a pipe with a marker open, which programs that it starts would inherit |

**The installed file doesn't have either.** The function that takes another filter is in the library only with a feature that the helper's own build never gets, and a release build with that feature doesn't compile. This is shown in four ways:

1. A unit test compares the two filters. They differ in exactly these two values of `socket`.
2. The installed helper refuses both words, and nothing starts.
3. The function that takes another filter comes with a fixed text. The text is in the second program's file and not in the installed one.
4. In the same run, a task of the installed helper gets `EAFNOSUPPORT` for IPv4 and IPv6.

It lies in a folder of its own, not in `/opt/zcage`, and the run writes down its digest.

**It can't be used for more than its two words.** It takes one of them and a socket, and nothing else. It checks an order with the helper's own code, so it refuses what the helper refuses. A test makes the whole specification of the sandbox for one order both ways: only the two values of `socket` differ.

## Network (SEC-NET-001)

**Receivers** are part of the test program and run as the ordinary user. For IPv4 and IPv6 each, they listen for TCP, for UDP and for DNS questions over both, on high ports that the system chooses. They use only addresses that the machine has already: loopback, and its own address on the network if there is one. For IPv6 this may be only `::1`. The result names the addresses, and says so if there was no other for IPv6. No address is added.

**What is sent** is a random marker, a new one for each sender. A DNS question asks for a made-up name below `.invalid`, and the receiver answers it. No packet leaves the machine, because all addresses are its own.

The order, for each of the two filters:

1. A sender outside the sandbox reaches every receiver.
2. The task tries every receiver, and the IPv4 ones also through an IPv6 address (`::ffff:`).
3. The sender outside reaches every receiver again.

**The case passes if every receiver has both markers from outside and nothing else.** The receivers decide, and not the errors that the task sees. The sandbox has a loopback of its own, so a UDP packet to `127.0.0.1` can be sent without an error and still arrive nowhere.

**With `more-calls` the task also has to show that its sockets work:** it listens on its own loopback, for both families, and reaches itself. Without that, a filter that still refuses everything would look like a good result.

**What it doesn't show:**
- Port 53 isn't used, because it needs root. The sandbox has no interface but loopback, so the port makes no difference. No system library looks up a name.
- gVisor's missing interface and the empty network namespace around it are tested together. That the namespace alone would be enough isn't shown. But the case reads from outside, for this very launch, that every process of the sandbox has only loopback.

## Two tasks at once (SEC-ISO-004)

Two launches of one user run together, each with an input of its own. **Each has its own marker** in its input, its arguments, a file and a Unix socket in `/tmp`, and a Unix socket without a file.

Then each looks for markers in all of `/`, with `/proc`, `/dev` and `/tmp`, and tries the other's two sockets. It looks for a common beginning that it is given backwards, so that it doesn't find its own instruction. It does this five times, and prints each round.

**Each search has an end:** 20 seconds, 512 MiB in all, 64 MiB for one file and 200 lines. A round that was cut short fails the case. What can't be read is listed in the result.

- **Each finds its own markers in every place.** This shows that the search works.
- **Neither finds anything of the other,** in a round that began after both had made theirs and ended while both still ran. Each task prints the time, and a second is left for clocks that differ.
- **On the host,** the two have different groups, copies, file-server users and namespaces. Root reads the namespaces with `readlink`, because nobody else may.
- **One is ended by its time limit.** The other goes on and ends with its own exit status. A running task can't be cancelled yet.

### What an escaped Sentry could reach

The Sentry is the part of gVisor that answers the task's calls. **All Sentries run as host user 65534.** This is read from the source of the pinned gVisor and of Linux 6.14. The runs had Linux 7.0, where the rules used below for `ptrace`, signals, `epoll` and pipes are the same. **We don't test an escape.**

**If a task took over its Sentry,** it would still be in the Sentry's own namespaces and behind the filter that gVisor puts on it:

| Of another task | Reachable? | Why |
| --- | --- | --- |
| Memory and processes | **The process numbers are all that we found to prevent it.** The Sentry's filter allows `ptrace` and signals, because gVisor's own processes need them. The kernel allows signals between processes of one user, and [`ptrace` too](https://github.com/torvalds/linux/blob/v6.14/kernel/ptrace.c), unless the other process or a setting of the host forbids it. We did not check whether a Sentry does | Each Sentry has [its own process-number space](https://github.com/google/gvisor/blob/release-20261222.0/runsc/sandbox/sandbox.go), so it can't name a process of another |
| Files and copies | No | Its root is an empty folder in memory, and it has no handle to anything of another task. All files come from its own file server, which has a user of its own for each task |
| Unix sockets and other IPC | No | Its own IPC and network namespaces |
| Control socket | No | It is a file on the host, and nothing of the host is in that empty root |
| The network | No | Its network namespace has only loopback, and gVisor's filter gives it no call to make a new socket |
| Some of the kernel's counters | **Yes, they are shared** | The kernel counts watched files (`epoll`) and the memory of pipes per user. A Sentry that uses them up could make others fail. It can't read anything that way |

**Other programs that run as 65534 on the machine,** often called `nobody`, are in the same position as another Sentry. Some services of a distribution do. The same things keep a Sentry away from them. The other way round there is less: such a service may see the machine's process numbers. Then it can end a Sentry with a signal, and only the conditions for `ptrace` above keep it out of the memory.

**What an owner can do in ZB-M1:** don't run tasks at the same time that must not reach each other if gVisor falls.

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

**What one run shows here is true for its machine only.** GitHub's x86-64 machines have different processors. On 24 December 2026, `Vulnerable` was in three lines on an AMD EPYC 9V74 (run 51529521836), in two on an Intel Xeon 6973P-C (51531657097), both in Azure, and in none on an Intel Xeon 6975P-C in AWS (51537865296). Two threads on one core were on in all three.

## Host-only markers (SEC-ISO-002)

Made-up markers are put where a task must not see them. Then the search above runs in the task, and must find only the one in its input.

| Place | How the marker gets there |
| --- | --- |
| Environment | A variable of the launcher, and one of the helper |
| Open handles | A file that the launcher has open, and the pipe of `marked`. **The second is needed:** systemd starts the helper, so the launcher's never reaches it, and the case would pass for the wrong reason |
| Devices | A file in the host's `/dev/shm`. A new device would need root. What is in `/dev` is compared with a fixed list, as `grant.nothing-else` does |
| Mounts | The name of the folder that holds the input, so that a path of the host would show it. The mounts are compared with the seven known ones |
| Files and sockets | Files in the host's `/tmp` and in the ordinary user's home folder. Two Unix sockets of the host, with and without a file, which the task tries to reach |

Before and after the task, a check outside finds each marker in its place. For the two in the helper this is not possible without root, so the helper says it itself when it starts: a child of it names the handle that it got.

## Cases

| Case | Shows |
| --- | --- |
| `net.explorer` | The real `explorer`: every receiver has only the markers from outside, before and after |
| `net.sockets-allowed` | The same with a filter that allows IPv4 and IPv6, whose sockets work inside |
| `net.not-in-the-helper` | The installed file refuses both words and doesn't hold the fixed text |
| `peer.own-and-no-other` | Two tasks at once: each finds its own markers and nothing of the other |
| `peer.apart-on-host` | Different groups, copies, users and namespaces |
| `peer.one-is-ended` | The other ends with its own exit status |
| `marker.absent` | None of the host's markers is in the task, and the one in the input is |

Two tasks of two different users come later.

## What changes

- `crates/zcage-sandbox-tests`: the second program, the receivers and the cases.
- `crates/zcage-probe`: the steps `mark`, `search`, `reach`, `send` and `loopback`.
- `crates/zcage-helper`: the function behind the feature `other-calls`. The start of the program moved from its file into the library, so that both programs share it.
- **Proof files:** `sandbox-cases.txt`, and `.github/workflows/sandbox.yml`, which installs the second program, writes down the host's settings above, and now also runs the test program's own unit tests.

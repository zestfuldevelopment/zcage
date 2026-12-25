# 0001: Linux isolation backend for ZB-M1

**Status: accepted, with one blocking gap. Not verified.** · 22 December 2026, updated 23 December after the [trial](0001-trial-results.md) · [SEC-GOV-001](../requirements.md#sec-gov-001), informs [SEC-ISO-001](../requirements.md#sec-iso-001), [SEC-PLAT-002](../requirements.md#sec-plat-002) and [SEC-PLAT-003](../requirements.md#sec-plat-003)

[Requirements](../requirements.md) · [Verification matrix](../verification-matrix.md) · [Architecture](../architecture.md) · [Threat model](../threat-model.md)

**gVisor has run only in a [trial](0001-trial-results.md) on disposable machines, and no trial run was complete.** Everything else in this record rests on vendor documentation and source code read at the [pinned versions](#sources). A setting or mechanism named here is what zcage must use and test. None of it is enforcement evidence.

## Decision

**ZB-M1 is built on gVisor `runsc` with the `systrap` platform, started by a small privileged helper.** zcage may use root at run time for that helper.

| Option | When zcage may use root | Backend for ZB-M1 | Outcome |
| --- | --- | --- | --- |
| **A** | At run time, through a small helper | gVisor `runsc`, `systrap` platform, started by that helper | **[Chosen](#the-chosen-design-gvisor-with-a-privileged-helper)** |
| **B** | At installation only | Cloud Hypervisor under a service with its own user ID | [Rejected](#rejected-alternatives) |
| **C** | Never | Cloud Hypervisor running as the user who owns the task | [Rejected](#rejected-alternatives) |

### Project owner's answer on host root

The choice depended on whether zcage may require root on the host. On 22 December 2026 the project owner answered **A**: at run time, through a small helper, with ZB-M1 on gVisor.

The answer decides the design. **By itself it does not approve running anything as root on any host.** That took a [separate permission](#project-owners-permission-to-run-as-root). No configuration is [evaluated](#what-evaluated-means), and this record verifies no requirement.

On the same day the owner added a condition for `runsc`: **it may run as root only if it never opens task files as root, and a trial must prove that.** If the trial cannot, the choice returns to the owner.

The trial showed that `runsc` can open an original input as root. On 23 December the owner decided to **[give the sandbox copies of its inputs](#inputs-are-copies)** and kept the condition. The one trial case with copies showed no root open on either CPU. No trial run was complete, but the owner [accepted runs 3 and 4 together](0001-trial-results.md#the-owners-answer-on-the-void-cases) as enough to continue with gVisor and copies. The condition counts as met only for a helper that passes its own tests. The test-only helper has, within [named limits](#what-is-shown-so-far). The installed helper has not. The condition remains a [blocking gap](#blocking-gap-runtime-and-gofer-privileges) before any configuration can be evaluated.

The decision covers the Linux backend for ZB-M1. It does not choose a macOS or Windows backend.

### Project owner's permission to run as root

On 23 December 2026 the project owner gave a standing permission to run ZB-M1's tests as root, within these limits:

- Only on GitHub-hosted machines. Every other machine, a developer's own included, needs a new decision.
- No secrets, and a token that can only read.
- gVisor at its pinned release. Every digest is checked before root runs any of it.
- `bpftrace` from Ubuntu's packages, with its version recorded.
- Harmless programs and made-up files.

The number of runs has no limit. Anything beyond these limits goes to the owner first. The permission covers tests only. It evaluates no configuration and meets no requirement.

The owner has extended the permission since. The extensions are on the ticket ZCAG-47: installing zcage with its group, system account and services on those machines, and reading its records and its service log as root.

## Criteria

| ID | Criterion |
| --- | --- |
| K1 | What the workload can attack, and how much of the host kernel stays reachable |
| K2 | Privileged components that join the trusted base |
| K3 | Hardware needs, and whether CI can test enforcement on ARM64 and x86-64 |
| K4 | Architecture support and the artifacts to pin for each |
| K5 | Which trusted component enforces each resource limit, including guest process count |
| K6 | What the host can observe, including workload exit status |
| K7 | What an escape reaches, and whether other processes of the same user can interfere |
| K8 | How many silent downgrades and unsafe defaults zcage must close |

The two finalists compared as follows. The sections below give the detail and sources.

| | A: gVisor with helper (chosen) | B and C: Cloud Hypervisor (rejected) |
| --- | --- | --- |
| K1 | Sentry, then the host system calls it is allowed | KVM and emulated devices, then the VMM |
| K2 | Root helper at every launch. Stock `runsc` and gofer [also run as root](#blocking-gap-runtime-and-gofer-privileges) | B: installer and a service user. C: none |
| K3 | No KVM. `runsc` ran on hosted runners for both CPUs in the [trial](0001-trial-results.md). Tests of zcage's own enforcement do not exist yet | KVM. ARM64 likely needs real hardware |
| K4 | One binary set per CPU | Also a guest kernel, guest init and root image per CPU |
| K5 | Host cgroup, plus the Sentry for process count | Host cgroup and VMM limiter, plus the guest kernel for process count |
| K6 | Sentry reports exit status, also of a short task if asked as GV12 says. Optional lossy trace points | No host-side exit status |
| K7 | Sandbox can run under another user ID | B: another user ID. C: the user's own |
| K8 | [20 entries](#gvisor) | [11 entries](#cloud-hypervisor) |

Termination is the only revocation this record relies on. Revoking access from a running task is a [ZB-M3 obligation](../requirements.md#sec-auth-004) and was not assessed.

## Candidates

| Candidate | Assessment | Outcome |
| --- | --- | --- |
| gVisor `systrap`, rootful | Needs no `/dev/kvm` [[G1]](#sources). Takes a host directory as a root filesystem, so there is no guest kernel to build. The boundary is software. A root helper joins the trusted base and, as stock, so do `runsc` and its gofer running as root | Chosen for ZB-M1 |
| gVisor rootless | A gVisor maintainer calls it best-effort and generally less secure [[G2]](#sources). It has downgrade paths of its own, including a switch to host networking [[G3]](#sources) | Rejected as `--rootless`. Running `runsc` without root is still one way to close the [gap](#blocking-gap-runtime-and-gofer-privileges) |
| Cloud Hypervisor | Hardware virtualization. Needs `/dev/kvm` and a guest kernel and image per architecture. Built-in seccomp, optional Landlock and disk rate limits [[C1]](#sources) | Rejected. [Options B and C](#rejected-alternatives) |
| Firecracker with jailer | Strong design, and production use goes through its jailer or equal constraints [[F1]](#sources). Inputs must be packed into block images [[F2]](#sources). Validated host kernels are 5.10, 6.1 and 6.18 [[F3]](#sources), and tested Arm hardware is AWS Graviton [[F4]](#sources) | Not chosen |
| libkrun | A library that zcage would embed and have to confine itself. Its file export is not a sandbox, and its socket proxying uses the host's network [[L1]](#sources). Version 2.0.0 was released on 18 December 2026 | Not chosen for M1. Assess for M5 |

**Why gVisor over a microVM.** It avoids a guest kernel and image per CPU, serves selected directories without building disk images, and can be tested without KVM. Recent reports say GitHub's ARM64 hosted runners offer no KVM device [[R1]](#sources).

**Firecracker.** The project owner's answer names a small helper. It does not by itself permit Firecracker's jailer, which needs privilege of its own [[F1]](#sources). Firecracker also needs the same guest kernels and images as other microVMs, and its validated host kernels and tested Arm hardware are narrow [[F3]](#sources) [[F4]](#sources).

**The strongest case against this choice.** The workload attacks a user-space kernel and then the host kernel, with no hardware virtualization boundary. A flaw in any process running as root gives root.

**What would reopen this.** A trial showing that gVisor breaks required ARM64 workloads or cannot enforce the limits below. Option B would be the next candidate. It needs root only at installation. ARM64 CI with KVM would remove most of gVisor's testing advantage. Reopening is a new decision. It is never a run-time fallback.

## What "evaluated" means

[SEC-ISO-001](../requirements.md#sec-iso-001) allows an "evaluated gVisor sandbox". Evaluation belongs to one exact configuration, not to gVisor. zcage should apply the same rule to a microVM.

A **configuration** is the backend release and digest, platform, complete flag set, generated runtime spec, helper revision, host kernel range and facilities, CPU architecture and profile. A microVM adds the guest kernel, initial program and root image digests.

A configuration is **evaluated** when all of these hold:

1. Every [ZB-M1 check](../verification-matrix.md#zb-m1) has a reviewed Passed result for that configuration, run natively on that architecture.
2. Each [downgrade path](#silent-downgrade-paths-and-unsafe-defaults) has a test that forces it and expects refusal, or the helper offers no way to express it.
3. Its residual risks are published.
4. Preflight compares the running host and artifacts with the record and refuses a mismatch.
5. No known advisory that affects the configuration is unfixed in the pinned release. [SEC-GOV-005](../requirements.md#sec-gov-005) refuses versions recorded as withdrawn or below the minimum. No requirement says how soon an advisory must be recorded.
6. Every process runs under an approved host identity, confirmed by the [check for the blocking gap](#blocking-gap-runtime-and-gofer-privileges).

Changing any element makes the configuration unevaluated until the checks pass again. **No configuration is evaluated today.**

## Silent-downgrade paths and unsafe defaults

The helper must build the whole runtime configuration itself. It must accept no caller-supplied flag, runtime spec, annotation or environment.

### gVisor

| # | Default or path | Required setting or control |
| --- | --- | --- |
| GV1 | `--network` defaults to `sandbox`, not `none` [[G4]](#sources) | `--network=none`, which creates loopback only [[G5]](#sources) |
| GV2 | Bare `runsc --rootless do` warns and switches to host networking when `passt` is missing or too old [[G3]](#sources) [[G6]](#sources) | Never use `do` or `--rootless` |
| GV3 | `--ignore-cgroups` skips cgroup limits and device rules with a warning [[G7]](#sources) | Never set it |
| GV4 | `--device-cgroup=skip` omits the device filter. `best-effort` tries to apply it and starts anyway if that fails [[G8]](#sources) | `--device-cgroup=enforce` |
| GV5 | **With the default cgroup driver, if the cgroup already exists, `runsc` applies no limits to it except swap** [[G9]](#sources) | A new, unique cgroup path per task. Refuse if it exists. Read back every limit after `create` and before `start` |
| GV6 | CPU is uncapped by default until the application starts [[G10]](#sources), so a read-back before `start` would not show the limit. Steps before the cgroup is set up are never limited by the policy flags [[G4]](#sources) | `--sandbox-creation-cpu-policy=1x` and `--sandbox-lifecycle-cpu-policy=1x`, which apply only when the spec sets a CPU quota and `runsc` creates the cgroup. Bound the earlier steps by running `runsc` in a CPU-limited cgroup, and record that time separately. [SEC-RES-001](../requirements.md#sec-res-001) covers the task and its descendants, so its limits must be in force and read back before any workload instruction runs, and a test must show that. Setup is zcage's own work: the helper's unit limits it |
| GV7 | OCI annotations named `dev.gvisor.flag.*` override flags **without** `--allow-flag-override` for an allowed list that includes `host-uds`, `overlay2`, `debug` and `strace` [[G11]](#sources) | Generate the spec. Write no `dev.gvisor.*` annotation |
| GV8 | The root filesystem overlay defaults to a file in the host root filesystem [[G12]](#sources), and overlay mounts get no default size limit [[G13]](#sources) | `--overlay2=none`, a read-only root and explicit `size=` on every writable tmpfs |
| GV9 | An absent or empty `/tmp` gets a writable tmpfs automatically [[G14]](#sources), sized by default at half the sandbox memory | Declare `/tmp` explicitly with a size |
| GV10 | `--oci-seccomp=false` ignores the spec's seccomp profile with a warning, and a spec without a profile gets none [[G15]](#sources) | `--oci-seccomp=true`. Refuse to launch without the profile |
| GV11 | `--directfs` is on by default and runs the Sentry with more host file access [[G16]](#sources) | `--directfs=false`. Its performance cost is unmeasured |
| GV12 | If the wait call to the sandbox fails, a `runsc` process that created the sandbox itself, such as `runsc run`, reports the sandbox process's exit status as the workload's. A separate `runsc wait` returns an error instead, unless the sandbox was created with `--no-root-container`, when it reports 0 [[G17]](#sources). **A separate `wait` can also lose the status of a task that ends normally.** See [exit status](#observation-coverage) | Use separate `create` and `start` commands, and never `run`, `wait` or `--no-root-container`. The helper connects to the sandbox's control socket before the start and asks for the status on that connection. `--control-rpc-stop-timeout=15s`, set explicitly. Anything but a whole and valid answer to its question is `unknown`, never a success |
| GV13 | The guest process limit is unlimited unless the spec sets `RLIMIT_NPROC` [[G18]](#sources) | Set it. See [process count](#process-count) |
| GV14 | Profiling loosens the Sentry's host seccomp filter, and debug, strace and packet logs can copy task data to the host [[G4]](#sources) | None of these, and no `--TESTONLY-*` flag |
| GV15 | `--platform=auto` chooses by host. `--host-uds` and `--host-fifo` can open host endpoints [[G4]](#sources) | `--platform=systrap`, `--host-uds=none`, `--host-fifo=none`. Explicit even where it is the default |
| GV16 | A memory limit alone does not set a swap limit [[G9]](#sources) | Set the spec's `memory.swap` equal to `memory.limit`, which allows no swap |
| GV17 | Unless the spec sets `process.terminal` and a console socket is given, `runsc create` hands its own stdin, stdout and stderr to the workload. As root it also changes their owner to the sandbox user [[G26]](#sources). If one is the owner's terminal, the workload is connected to it | The helper gives `runsc` only pipes that the helper created, never a descriptor from the caller |
| GV18 | `runsc` runs companion binaries, the Sentry among them, from a directory that `GVISOR_SIDECAR_BINARIES_DIR` can override. Its release check compares version labels, not digests [[G27]](#sources) | Clear the environment. Verify the digest of `runsc` and of every companion binary before launch |
| GV19 | The file server and the Sentry keep the supplementary groups of the `runsc` that started them, so host group 0 when root starts it. [Seen in the trial](0001-trial-results.md#finding-the-sandbox-keeps-roots-supplementary-group). With an original folder, the sandbox could read a file that its caller cannot, which breaks [SEC-AUTH-001](../requirements.md#sec-auth-001) | The helper empties its supplementary groups just before it starts `runsc`. Keep `--host-uds=none`, although `open` or `all` would clear the file server's. Test with a file that only group 0 can read, and confirm an empty list for every process. Untested |
| GV20 | `runsc` adds `HOME` to the workload's environment when the spec does not set it. [Seen in the trial](0001-trial-results.md#limits-exit-status-and-downgrades) as `HOME=/` | Set `HOME` in the spec. Compare the environment that the workload sees with the allowlist |
| GV21 | `runsc create` mounts an empty network namespace at `null-netns` in its shared root, which defaults to `--root`, and starts every later file server of that folder in it. **It leaves the mount to its caller:** `runsc delete` does not remove it [[G30]](#sources). Seen in zcage's first sandbox run | A new `--root` for each task and no `--shared-root`, so that no two tasks share the namespace. The helper unmounts it, deletes the folder and then looks for mounts of the task. Cleanup after a crash has to find these mounts too |
| GV22 | `runsc create` can return before its processes have given up what they start with [[G23]](#sources) [[G24]](#sources) [[G25]](#sources). Seen in zcage's sandbox runs: the file server still with every capability in the task's own user namespace and no filter, and the Sentry (`gvisor_sentry`) still with four. The `exe` without any capability is the Sentry after it has started itself again | Before the start, wait for a limited time for the exact state, and refuse with `identity_differs` otherwise. File server: exactly the six capabilities that `runsc` leaves it, `NoNewPrivs` 1 and `Seccomp` 2. Sentry: no capability. Any other process beside the Sentry: none but the Sentry's first four. A listed zombie means not ready yet: Linux lists one only while other threads of it still run, and the Sentry looks like that for a moment while it starts itself again [[L2]](#sources). The Sentry filters its system calls only during the start, before the task's code runs [[G31]](#sources), so a test checks that while a task runs |
| GV23 | `runsc start` looks at six settings of the host under `/proc/sys` and `/sys`. `--host-settings` defaults to `check`, which writes nothing and fails only if `runsc` can't work with a setting. `adjust` and `enforce` change the host for everybody [[G4]](#sources) [[G34]](#sources) | `--host-settings=check`, by name, so that a later default can't change the host |

### Cloud Hypervisor

This list belongs to the rejected alternative. It is kept in case the decision is reopened.

| # | Default or path | Required setting or control |
| --- | --- | --- |
| CH1 | `--seccomp false`, `log` or `errno` weakens filtering. The default is `true` [[C2]](#sources) | `--seccomp true` |
| CH2 | Landlock is off unless `--landlock` is given [[C3]](#sources) | `--landlock` |
| CH3 | **Landlock does not block Unix sockets, and the project does not treat escapes from its sandbox as vulnerabilities until it does** [[C4]](#sources) | Its ruleset is Landlock ABI V3, which covers files only [[C9]](#sources). Do not count it as the host boundary. Confine the VMM by separate identity and namespaces |
| CH4 | The console defaults to the VMM's terminal [[C5]](#sources), so guest output reaches the host unbounded | `--console off`. Bound and label any serial output |
| CH5 | A qcow2 or VMDK image with `backing_files=on` is trusted and can name host paths [[C4]](#sources) | `image_type=raw`, `backing_files=off`, and `readonly=on` for inputs |
| CH6 | No protection against symlink attacks on file names given to the VMM [[C4]](#sources) | Paths only the supervisor can write, or file descriptors |
| CH7 | The management interface is trusted and can reach the VMM's own memory [[C4]](#sources) | No API socket. If one is needed, keep it private to the supervisor |
| CH8 | A vhost-user device gets complete control of the guest. Passed-through devices widen access [[C4]](#sources) | No virtio-fs, vhost-user, VFIO or vDPA |
| CH9 | Not hardened against denial of service from the guest [[C4]](#sources) | Host cgroup limits on the VMM |
| CH10 | A guest can connect through vsock to host sockets named after the VM's socket path [[C8]](#sources) | No `--net`. vsock only as a named mediation channel, in a private directory |
| CH11 | A guest reset reboots the VM by default, which would run the guest again [[C5]](#sources) | `--guest-reset-action exit-vmm` |

On any backend, a missing facility means refusal. zcage must never fall back to another backend, an ordinary container or a host process.

## ZB-M1 requirement map

"zcage" marks work the backend does not do. "Gap" marks something neither has been shown to do. No mechanism has been tested with the helper, and no row claims support. The [trial](0001-trial-results.md) exercised some of the gVisor ones.

| Requirement | A: gVisor mechanism (chosen) | B and C: Cloud Hypervisor mechanism (rejected) | zcage responsibility | Gap or caveat |
| --- | --- | --- | --- | --- |
| [SEC-GOV-004](../requirements.md#sec-gov-004) proof evidence | None | None | Repository settings that block a change to a proof file until the proof owner approves it | None backend-specific. [Not enforced yet](../threat-model.md#gap-09) |
| [SEC-GOV-005](../requirements.md#sec-gov-005) reviewed artifacts | None | None | Keep the reviewed list of digest, publisher and version. Verify the helper, `runsc` and every binary that `runsc` executes before any of them runs | No reviewed list exists. The [trial](0001-trial-results.md) ran the pinned `release-20261222.0`, but zcage has not verified a release itself. Verification has to finish before root executes a file. See GV18 |
| [SEC-GOV-006](../requirements.md#sec-gov-006) rebuild from the record | None | None | Record the source commit, toolchain, locked dependencies and target of the helper and every other released artifact, and rebuild each | None backend-specific for zcage's own artifacts. `runsc` is a third-party binary, checked under SEC-GOV-005. Nothing has been built |
| [SEC-POL-001](../requirements.md#sec-pol-001) valid policy | None | None | Refuse an invalid policy before asking the backend for anything | None backend-specific |
| [SEC-POL-004](../requirements.md#sec-pol-004) owner policy | None | None | Provide the owner's store, record the digest and let only the owner choose a profile | The store's location and host identity are not designed. A process sharing the owner's user ID can change a file that the owner can write |
| [SEC-CFG-001](../requirements.md#sec-cfg-001) settings | None | None | Apply settings in the documented order and report each source. The helper takes no setting from its caller | None backend-specific. Not designed |
| [SEC-CFG-002](../requirements.md#sec-cfg-002) stored formats | None | None | Check the format of the policy, settings and audit stores before asking the backend for anything. Keep `kill` and `delete` working when a store is refused | None backend-specific. Not designed |
| [SEC-AUTH-002](../requirements.md#sec-auth-002) session identity | None | None | Authenticate the caller and bind a host-issued identity | A user ID cannot tell a person from that person's agent |
| [SEC-AUTH-005](../requirements.md#sec-auth-005) grants | None | None | Build every helper instruction from a committed grant, and give no access without one | The helper is another process and [cannot receive a grant](../design/decision-contract.md#assumptions-and-unproved-callers), so the launcher stays trusted. Not designed or tested |
| [SEC-ISO-001](../requirements.md#sec-iso-001) isolation | One sandbox per task | One VM per task | Select, preflight, refuse. No fallback | No evaluated configuration yet. The [condition on `runsc` as root](#blocking-gap-runtime-and-gofer-privileges) is [met for the test-only helper only](#what-is-shown-so-far) |
| [SEC-ISO-002](../requirements.md#sec-iso-002) allowlist | Environment and mounts come from the spec | Only configured devices exist | Clear environment, close descriptors, choose every mount or image | Helper must open inputs with the caller's authority |
| [SEC-ISO-003](../requirements.md#sec-iso-003) privilege | Sentry applies user, capabilities, no-new-privileges and seccomp from the spec | Guest kernel and guest init apply them | Write and review the profile | B and C trust the guest kernel for these |
| [SEC-ISO-004](../requirements.md#sec-iso-004) peers | Separate Sentry, mounts and cgroup | Separate VM, images and cgroup | Unique state, paths and sockets per task | Hardware side channels remain |
| [SEC-ISO-005](../requirements.md#sec-iso-005) privileged component | None. The helper is zcage's own. Stock `runsc`, and its gofer without a user namespace, also run as root when the helper starts them | B needs root at installation only, but its service still holds authority the caller lacks. C needs none from zcage, but the host must already grant `/dev/kvm` | Fix the operations, authenticate callers, protect binaries and configuration, and open task files with the caller's authority | **Not met by the stock design**, as read from its source. Its gofer serves task files as host root, and this requirement forbids opening them with that privilege. A user namespace moves the gofer out of host root, but `runsc` [can still open a mount source as root](#blocking-gap-runtime-and-gofer-privileges). Part of the [blocking gap](#blocking-gap-runtime-and-gofer-privileges) |
| [SEC-FS-001](../requirements.md#sec-fs-001) files | Read-only mounts and sized tmpfs | Read-only raw disk and a sized scratch disk | Set GV8 and GV9, or build and size the images | B and C need a trusted image builder |
| [SEC-FS-002](../requirements.md#sec-fs-002) cleanup | Sandbox exit discards in-memory state | VM exit discards guest memory | Delete state, images and cgroups, and reconcile after restart | Swap and crash dumps need host settings |
| [SEC-NET-001](../requirements.md#sec-net-001) no network | `--network=none` | No network device | Test IPv4, IPv6 and DNS | None identified in documentation |
| [SEC-OUT-002](../requirements.md#sec-out-002) safe display | None | None | Take workload output as untrusted bytes, neutralize and attribute it, and never connect the workload to the owner's terminal directly | By default `runsc` passes on its own standard streams (GV17). Full-screen programs need a mediated display |
| [SEC-RES-001](../requirements.md#sec-res-001) limits | Host cgroup for CPU, memory and I/O. Sentry for process count | Host cgroup on the VMM, VM size, disk rate limiter. Guest kernel for process count | Set every value and verify it | See [process count](#process-count), [disk I/O](#disk-io) and, for CPU during setup, GV6 |
| [SEC-RES-002](../requirements.md#sec-res-002) time and output | Kill the sandbox | Kill the VMM | Watchdog and output caps outside the task | Not a backend feature |
| [SEC-RES-004](../requirements.md#sec-res-004) shared capacity | Per-task cgroup only | Per-task cgroup and VM size only | Cap concurrent tasks and their total reservation, input sizes and audit volume, and reserve audit space for containment | CPU used before the task's cgroup is set up is outside its limit (GV6) |
| [SEC-AUD-002](../requirements.md#sec-aud-002) enrichment | None | None | Collector adds trusted fields | None backend-specific |
| [SEC-AUD-003](../requirements.md#sec-aud-003) observation | Launch and termination. Optional trace points from the Sentry | Launch and termination of the VM | Label coverage. Record unknown outcomes | See [observation](#observation-coverage) |
| [SEC-AUD-004](../requirements.md#sec-aud-004) append-only store | None | None | Writer and store under another identity | C cannot create a second user ID |
| [SEC-AUD-005](../requirements.md#sec-aud-005) intent first | None | None | Admission controller records intent and gets the store's durable acknowledgement before `create` or boot. Without it, refuse the launch. During audit failure, block new effects and keep termination available | None backend-specific |
| [SEC-AUD-006](../requirements.md#sec-aud-006) sensitive data | None | None | Redaction, encryption, access and retention | Backend logs and dumps must be off or protected |
| [SEC-AUD-008](../requirements.md#sec-aud-008) missing records | None | None | Close each audit session, and report one without a confirmed end as incomplete | A producer that never restarts can [lose its last records unnoticed](../design/audit-schema.md#time-producers-and-gaps) until zcage adds a heartbeat or acknowledgement check |
| [SEC-PLAT-002](../requirements.md#sec-plat-002) preflight | A kernel that accepts `noswap` for the [copies](#inputs-are-copies), tested by trying the mount and not by the version (`runsc` itself needs 5.9 [[G1]](#sources)), cgroup controllers, helper | `/dev/kvm`, kernel 6.8 or newer [[C6]](#sources), Landlock | Name every unmet prerequisite and refuse | Not a backend feature |
| [SEC-PLAT-003](../requirements.md#sec-plat-003) both CPUs | Separate x86-64 and ARM64 binaries [[G1]](#sources) | Separate binaries, guest kernels and images [[C6]](#sources) | Pin digests and refuse mismatches | The [trial](0001-trial-results.md) ran on both. The helper has not |
| [SEC-PLAT-004](../requirements.md#sec-plat-004) resource identity, Linux checks | Mounts host directories, served by the gofer when `--directfs=false` | Inputs are packed into disk images before launch | Open each input once with the caller's authority, keep that handle and compare its identity with the grant | The spec names mounts by path, so a path could be replaced before it is opened. Giving the sandbox [copies](#inputs-are-copies) avoids that. `/proc/<pid>/fd/<n>` for a held handle does not work: [in the trial](0001-trial-results.md#did-root-open-a-task-file) the file server was refused, and `runsc` then opened the source as root |
| [SEC-PLAT-006](../requirements.md#sec-plat-006) launch reporting | For the exit status only: the Sentry says it on a [connection opened before the start](#observation-coverage) [[G33]](#sources) | None. [No device found](#observation-coverage) that carries a workload exit status | Report on zcage's own channel, never among the streams that `runsc` hands to the workload (GV17). Keep each outcome for later questions from the same user. Name unmet and unchecked prerequisites without starting a workload | The channel and the later query are not designed. A lost status is unknown. With B and C, an exit status is the guest's own statement |
| [SEC-PLAT-007](../requirements.md#sec-plat-007) list and stop launches | For the stop only: kill the sandbox, as for [SEC-RES-002](../requirements.md#sec-res-002) | For the stop only: kill the VMM, as for SEC-RES-002 | Keep a record of each launch, its user and its request ID that outlasts the program that started it. Check which user is asking before answering. Accept a stop first and report the end separately | Not designed or tested. A user ID cannot tell one user's programs apart, so another program running as the same user can also stop these launches. It cannot start anything or widen access that way |

## Process count

[SEC-RES-001](../requirements.md#sec-res-001) limits the workload's processes across all descendants. A host count of VMM or sandbox threads is not that number.

| Backend | Trusted enforcement point | Configured by | Status |
| --- | --- | --- | --- |
| A | The Sentry's `RLIMIT_NPROC` count, kept per real user ID and checked for every new task [[G19]](#sources) | The helper, through `process.rlimits` with equal soft and hard values | A flood stopped at the limit in the [trial](0001-trial-results.md#limits-exit-status-and-downgrades). Untested with the helper |
| B, C | The guest kernel's `pids` controller | zcage's guest init | Untested. No guest init exists |

For A, the count equals the task's count only if the workload runs as one non-root user ID, holds no capabilities and cannot change ID, with one sandbox per task. Tasks holding `CAP_SYS_ADMIN` or `CAP_SYS_RESOURCE` are exempt. The host `pids.max` also applies, and bounds the sandbox's own host tasks, not guest processes. gVisor has a `pids` controller inside the sandbox, but no code found in `runsc/boot` fills it from the OCI limit.

Until a test shows a fork and thread flood stopping at the limit, profiles that require this limit must be refused, as the [threat model](../threat-model.md#process-count-limit-by-backend) also requires.

## Disk I/O

- **A:** `runsc` writes OCI throttle values to `io.max` and refuses to start without the `io` controller [[G20]](#sources). The helper must name every block device behind inputs and storage. Scratch held in memory causes no disk writes as long as it cannot swap (GV16). We infer that reads served from the host's cache are not charged.
- **B, C:** the virtio-blk rate limiter bounds bytes and operations per disk. Its documented cool-down makes the real rate differ from the configured one [[C7]](#sources).

## Observation coverage

**Exit status.**

| Backend | Can the host learn it without trusting the workload's guest? |
| --- | --- |
| A | **Through the Sentry.** The Sentry is the kernel the workload runs on, and it runs as a host process. The status reaches the helper over the sandbox's control socket [[G29]](#sources) [[G33]](#sources). The workload chooses its exit code but cannot forge the report without compromising the Sentry. The host kernel sees only the sandbox process. GV12 applies |
| B, C | **No.** We found no Cloud Hypervisor device that carries a workload exit status. A guest program must report it. Record `not_observable` and keep the code as a workload statement |

The [audit schema](../design/audit-schema.md#who-said-it) defines `host_observed` as seen from outside the guest and leaves it to this record whether a backend can do that for exit status. **For gVisor it can, but not always.** The Sentry runs outside the workload and is part of the boundary zcage trusts. A status is `host_observed` only where zcage can show that the sandbox itself answered, and is `unknown` otherwise. From the source, a whole answer on the helper's own connection is that when the GV12 settings are used. The label is no proof against a compromised Sentry, and the event's backend field is what tells a reader that the Sentry was trusted.

**`runsc wait` can lose a short task's status.** This was read from the source, and the first point was seen in the [trial](0001-trial-results.md#limits-exit-status-and-downgrades):

- The Sentry exits when the workload does [[G29]](#sources). If that happens before `wait` connects, nothing is left to ask, and `wait` returns an error [[G17]](#sources).
- Starting `wait` before `start` does not help. The Sentry refuses the request because the workload has not started [[G29]](#sources). The command then waits up to two minutes for the sandbox to stop, and returns an error even if it does [[G17]](#sources).
- `runsc run` starts and then waits in the same way. When the wait fails it reports the sandbox process's status, which is why GV12 rejects it.

**So the helper asks on a connection of its own, opened before the start.** From the source [[G33]](#sources):

- When the task ends, the Sentry takes no new connection. It waits for clients that are already connected, and answers them, for as long as `--control-rpc-stop-timeout` says. It still knows the status then.
- The helper asks once before the start. The Sentry has to refuse, because nothing has started, and that shows that it serves this connection. After the start the helper asks again, also if `runsc start` failed, because the task may have run.
- The answer is Linux's wait status. So a task that ends with 137 and one that signal 9 ended are not the same any more, in the record and for the launcher.
- The helper closes the connection as soon as it has the answer. The sandbox gets five seconds to end by itself. What is left then is ended.

**Tests on 23 December 2026,** on a pull request, on GitHub's machines with both CPUs. They are not evidence for any requirement. Every task ended at once, and half of the counted launches ran while all processors were busy.

| Run | Open connection | `runsc wait`, to compare |
| --- | --- | --- |
| [First](https://github.com/zestfuldevelopment/zcage/actions/runs/51450049508) | Asked 0, 1 and 10 seconds late: no status lost in 15 launches on each CPU. Asked 20 seconds late: `unknown`, 3 of 3 | Asked 1 second late: `unknown`, 5 of 5 |
| [Second](https://github.com/zestfuldevelopment/zcage/actions/runs/51451871285) | 56 of 57 cases. The one that failed expected the wrong signal for `abort`: gVisor does not protect the first process from signals unless `--signal-unkillable-policy` says so | As before |
| [Third](https://github.com/zestfuldevelopment/zcage/actions/runs/51453053080) and [first count](https://github.com/zestfuldevelopment/zcage/actions/runs/51453048081) | No status lost in 50 counted launches on each CPU. **One launch of the third run was refused** on x86-64, and that run failed | No status in 50 of 50 on both CPUs. **On x86-64, 4 of them were refused before the start** |
| [Fourth](https://github.com/zestfuldevelopment/zcage/actions/runs/51454208915) and [second count](https://github.com/zestfuldevelopment/zcage/actions/runs/51454204892) | 57 of 57 cases. None lost or refused in 50 on each CPU | Lost in 49 of 50 on x86-64 and 50 of 50 on ARM |
| [Fifth](https://github.com/zestfuldevelopment/zcage/actions/runs/51454703124) and [third count](https://github.com/zestfuldevelopment/zcage/actions/runs/51454698351) | The same, with the wider rule for zombies | The same numbers |
| [1,000 launches](https://github.com/zestfuldevelopment/zcage/actions/runs/51455563001) | **None lost or refused in 1,000 on each CPU,** and nothing was left. The longest took 1.2 seconds as a whole | Lost in 49 of 50 on x86-64 and 50 of 50 on ARM |
| [Sixth](https://github.com/zestfuldevelopment/zcage/actions/runs/51455791203) | 57 of 57 cases, with a log of how often the helper looked again | Only 1 second late: `unknown`, 5 of 5 |

1,000 launches without a loss mean, with 95% confidence, that fewer than about 3 in 1,000 are lost on such a machine, if the launches do not influence each other.

**The five refused launches** came from the check before the start (GV22), not from the question. It took a Sentry that was starting itself again for a missing one. The helper then could not end four of the sandboxes within 10 seconds, and left a file behind. It now waits while any listed process is a zombie, and repeats `cgroup.kill`. In the sixth run, one launch on x86-64 met a zombie, looked again and started properly. That one kill can miss such a process is what the kernel's source says [[L2]](#sources). **No test has shown it.**

**What this costs.** The helper, as root, reads an answer from the Sentry, which `runsc wait` did before. It takes at most 64 KiB and no file handles, and waits no longer than the task's time limit. **gVisor does not promise this behaviour.** The form of the messages is its own, and a comment on the setting says that new requests are refused during the shutdown, which is not what the code does. The release is pinned by digest. A test asks 10 seconds late on purpose, so a release that behaves otherwise fails it every time.

**When the status is lost,** no answer does not show that the workload stopped. Until zcage has confirmed that the sandbox process is gone, the outcome is `unresolved`. After that it is `terminated` with `exit_status` `unknown`. This happens if the Sentry is ended from outside, or if the helper asks more than 15 seconds after the task's end. A reader must never take either as success. The cause is `unknown` too, unless the host stopped the task, because a sandbox that failed looks the same as a task that finished. The audit schema accepts both unknown values.

**Two other ways, not chosen.**

- **A second container under `--no-root-container`** keeps its status until it is deleted [[G29]](#sources). But `runsc` starts its file server only during `start`, right before the task [[G23]](#sources), so the check before the start (GV22) would have nothing to look at.
- **An idle first process and `runsc exec`** is the fallback if a later release closes the way above. `exec` hands the task's status on as its own exit code, and its own failures give 128 as well, so a task that ends with 128 could not be told from one.

**Executions inside the sandbox.** A has optional trace points that stream system calls from the Sentry to a host process [[G21]](#sources). The sender drops events when the receiver cannot keep up, and counts them, so it cannot be the only record where completeness is required. B and C offer nothing comparable without an agent inside the guest, and its reports would be workload statements.

## The chosen design: gVisor with a privileged helper

The helper is the most sensitive code this choice adds. [SEC-ISO-005](../requirements.md#sec-iso-005) covers it, and threat model [GAP-05](../threat-model.md#gap-05) states what remains. The helper needs at least:

- a fixed set of operations, with the peer authenticated by the kernel
- root-owned binaries and configuration
- a runtime spec that it generates itself, with a cleared environment
- input files opened with the caller's authority, never with root's, to avoid reading files the caller cannot
- standard streams for `runsc` that the helper created itself (GV17)
- a digest check of every binary that `runsc` executes, not only `runsc` (GV18)

The permission covers this helper, and `runsc` only under the [owner's condition](#blocking-gap-runtime-and-gofer-privileges). Do not read it as permission for other code to run as root.

### Host identity of each process

This is what the pinned source does when root invokes `runsc` with the flags above. In the trial, the users and capabilities of the lasting processes matched it. Their supplementary groups are a separate problem (GV19).

| Process | Host identity and privilege | Lifetime |
| --- | --- | --- |
| Helper | Root. zcage's design, not written | Launch and teardown, at least |
| `runsc` commands: `create`, `start`, `wait`, `kill`, `delete` | The caller's, so root when the helper invokes them [[G22]](#sources). During `create` it can also open mounts for the gofer on request [[G23]](#sources) | Each command. `wait` lasts as long as the task |
| Gofer, the file server for the sandbox | **Host root**, unless the spec defines a user namespace. Keeps `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`, `CAP_FSETID` and `CAP_SYS_CHROOT`, inside its own mount, PID and other namespaces, a chroot and a seccomp filter [[G23]](#sources) [[G24]](#sources). With a user namespace in the spec it joins that one, and the mapping sets its host identity | Whole task |
| Sentry, with `--directfs=false` | Host user 65534 in a new user namespace. Holds `CAP_SYS_ADMIN`, `CAP_SYS_CHROOT`, `CAP_SETPCAP` and, for systrap, `CAP_SYS_PTRACE` inside it while building an empty root, then drops all capabilities [[G25]](#sources). Filters its system calls during `start` [[G31]](#sources) | Whole task |
| Stubs of systrap, which run the task's code: two or more | As the Sentry, without any capability and with a filter of their own [[G32]](#sources) | Up to the whole task |

`runsc` also starts short-lived companion processes. One is the gofer's `/proc` unmounter, which starts with the gofer's identity [[G24]](#sources). The identity check has to cover every companion.

Sentries of different tasks share host user 65534, so [SEC-ISO-004](../requirements.md#sec-iso-004) needs a test of what an escaped one could reach.

### Blocking gap: runtime and gofer privileges

Started directly by the helper, `runsc` and, without a user namespace, its gofer run as root. That is much more code than a small helper. The owner allows `runsc` to run as root only if it never opens task files as root. That condition is [met for the test-only helper](#what-is-shown-so-far) and not yet for the installed one. There were two ways to close the gap. The owner chose the first, with [copies](#inputs-are-copies):

1. Keep `runsc` as root and meet the condition. A user namespace in the generated spec takes the gofer out of host root [[G23]](#sources). The helper must also stop `runsc` from opening task files, as described below.
2. The helper does only the privileged setup and starts `runsc` as an unprivileged user, with ID mappings in the spec. That uses `runsc`'s rootless code paths [[G3]](#sources), which a maintainer calls generally less secure [[G2]](#sources), and may add the `newuidmap` setuid programs to the trusted base.

**A user namespace does not settle file access.** When the namespace does not map every ID to itself, when a mount is ID-mapped or when a source is under `/proc/`, `runsc` offers to open mount sources for the gofer with its own identity [[G23]](#sources). The gofer uses the offer when a mount is ID-mapped or when it cannot read the source itself [[G28]](#sources). So root opens a source that the mapped user cannot read, where the launch should fail. File reads inside the mount still use the gofer's identity. We found no flag that turns this off. The helper can avoid it by using no ID-mapped mounts and refusing any source that the mapped user cannot read. The source could change between that check and its use. **The trial saw this happen:** in F11 the source changed after the check, and `runsc` opened it as root. Copies avoid it.

**`runsc` also opens EROFS images itself.** During `create` it opens the image with its own identity, for a mount of type `erofs` or a root filesystem annotation that asks for one [[G23]](#sources). A user namespace does not change this. The helper must emit neither.

#### Inputs are copies

**The project owner's decision,** 23 December 2026, after the trial: give the sandbox copies of its inputs. The condition on `runsc` does not change.

**How the copies are made is zcage's design,** not part of that decision.

1. The launcher opens and reads each input with the caller's own identity. A file the caller cannot read is refused there.
2. The copy goes on a filesystem in memory that cannot swap (`noswap`: if the kernel refuses it, nothing starts. Linux has had it since 6.4, which is only a hint), made for the task, inside a folder that only root and the file server's group can enter. A user ID from the task's own range writes it, so no two tasks share a writer. That ID is never the file server's, the sandbox's or the caller's. The copies are readable by all who can enter the folder. When the writer has gone, the helper makes the whole filesystem read-only, not only one mount of it, repeating `noswap`, so nobody but root can change the copies. Root does not take ownership of them, because changing their owner would make root open task folders.
3. The sandbox gets only the copies. The originals are never named in the spec, and neither is `/proc/<pid>/fd/<n>`.

In the [trial](0001-trial-results.md#f15-giving-the-sandbox-copies), one launch per CPU with two small files showed no root open. **That result does not cover this ownership.** The trial's copies were owned by root, and nothing was remounted, so the trial did not test the design above. The [ZB-M1 plan](../design/zb-m1-plan.md#1-how-copies-are-made) says how folders, links, special files, large inputs and inputs that change while they are copied are handled, and who deletes the copies.

**The first eight runs of the real helper,** on 23 December 2026, were tests of a pull request on GitHub's `ubuntu-24.04` and `ubuntu-24.04-arm` machines. They are not evidence for any requirement.

| Run | Cases passed | What failed |
| --- | --- | --- |
| [First](https://github.com/zestfuldevelopment/zcage/actions/runs/51434999565) | 31 of 42 | `runsc` left a mount that the helper did not know about ([GV21](#gvisor)), and the helper said that nothing was left. The other 10 failures were mistakes in the tests, so this run did not answer who opens task files |
| [Second](https://github.com/zestfuldevelopment/zcage/actions/runs/51435721590) | 39 of 42 | **Root opened the top folder of the copies' filesystem once in each traced launch.** It was the helper and not `runsc`. No trace showed `runsc` opening a task file with root's user, group or power |
| [Third](https://github.com/zestfuldevelopment/zcage/actions/runs/51436470965) | 42 of 42 on ARM, 41 of 42 on x86-64 | **No trace showed an open with root's authority.** On x86-64 the helper was ready before the file server had locked itself in ([GV22](#gvisor)). It is a matter of timing, and the helper's log shows it on ARM as well, in launches that no case looks at |
| [Fourth](https://github.com/zestfuldevelopment/zcage/actions/runs/51437250576) | 42 of 42 on both CPUs | Nothing. The helper waited up to 6 ms for the file server |
| [Fifth](https://github.com/zestfuldevelopment/zcage/actions/runs/51437994056) | 43 of 43 on both CPUs | Nothing. The new case read every process while a task ran: one file server, one Sentry and three stubs, each with the rights and the filter that the source says |
| [Sixth](https://github.com/zestfuldevelopment/zcage/actions/runs/51440512831) | 41 of 43 on ARM, 43 of 43 on x86-64 | One of the three traces on ARM could not be used: an open had no result. So this run does not say who opened the task's files in the refused launch. The likely cause is that `bpftrace` prints each CPU's lines together. The lines now carry the kernel's time and are sorted by it. An unusable trace still fails |
| [Seventh](https://github.com/zestfuldevelopment/zcage/actions/runs/51441577704) | 43 of 43 on ARM, 42 of 43 on x86-64 | The task had exactly `PATH` and `HOME`, but in the other order. `runsc` keeps them in a Go map, whose order is random (`ResolveEnvs`). The case was wrong and now accepts both orders. All traces could be used, and none shows an open by root |
| Eighth, three times: [1](https://github.com/zestfuldevelopment/zcage/actions/runs/51443236933/attempts/1), [2](https://github.com/zestfuldevelopment/zcage/actions/runs/51443236933/attempts/2), [3](https://github.com/zestfuldevelopment/zcage/actions/runs/51443236933/attempts/3) | 43 of 43 on both CPUs, each time | Nothing. All 18 traces could be used, and none shows an open by root. The cause of the sixth run's failure stays open |

The helper's own open came from `fsmount`, which returns a handle to the new filesystem. The filesystem was still empty. We did not make an exception for it in the trace, because one exception makes the next one easier to miss. **The helper now uses the older `mount` call, which returns no handle, so that root has nothing to open.** It asks for `noswap` separately first, on a filesystem that it never mounts, to keep that reason apart from other failures.

**Limit of the trace:** it sees only opens of files in memory (`tmpfs`). The tests put the originals there for that reason, and the copies are there by design. An open of a file on a disk would not show. The trace also does not see access checks or reading a link. The kernel can also skip a probe at the start of an open, for example inside another probe, and nothing would show it. The two opens by root on purpose show a tracer that does not work, not a single open that it missed.

**The trial must prove the condition.** Trace every open of a task file by every process, the helper included. Start before the helper first touches an input, and stop after teardown is complete. A trace that starts at `create` would miss files the helper had already opened. For each open, record the process, the resolved file and the effective authority. Where an open handle is passed on, record who first opened it and show that no privileged process reopens the file.

Cover a launch that succeeds, one that is refused and one that fails after the inputs are open. Include a source that the mapped user cannot read, and one swapped after the helper's check. If any open uses root's authority, the condition fails. The condition stays blocking until it is shown for the installed helper. This is also what the [SEC-ISO-005 check](../verification-matrix.md#zb-m1) requires of the helper.

**Check before evaluation:** the gap is closed, and a test reads the host user ID and capabilities of every process involved in a task, from the helper's first action to the end of teardown, and matches them against the approved list. It covers the supplementary groups as well.

Residual risk: a Sentry flaw exposes the host system calls the sandbox is allowed. A flaw in any root process exposes root.

#### What is shown so far

**The condition is met for the test-only helper at commit [`b975950`](https://github.com/zestfuldevelopment/zcage/commit/b9759505366e04f6174d30de54b53688df069b1e), on GitHub's `ubuntu-24.04` and `ubuntu-24.04-arm` machines.** cage-review judged this from the artifacts of [run 51487144024](https://github.com/zestfuldevelopment/zcage/actions/runs/51487144024), within the limits below ([verdict](https://github.com/zestfuldevelopment/zcage/pull/40#issuecomment-8017315311)). All 43 cases passed on both CPUs. The three traced launches on each CPU (one that succeeds, one that is refused and one that fails after the copies are made) have complete traces, and none shows an open of an original or a copy with root's authority.

A later run on `main`, [51487379898](https://github.com/zestfuldevelopment/zcage/actions/runs/51487379898) at [`1c55ae1`](https://github.com/zestfuldevelopment/zcage/commit/1c55ae11ba710b0d2fbc19552ef936303836a459), passed all 69 cases on both CPUs, and its six traces are complete and show no such open. cage-review judged this run as well and came to the same result ([verdict](https://github.com/zestfuldevelopment/zcage/pull/60#issuecomment-8018213589)). The limits below hold for it too, with two differences: a replaced folder (`input.folder-replaced`) was a case by then, which ran without a trace, and the helper asked for the exit status on a connection that it opened before the start, not with `runsc wait`. The helper still wrote its own records: no audit collector ran, although the code for one is in the tree at that commit.

A third run on `main`, [51499166015](https://github.com/zestfuldevelopment/zcage/actions/runs/51499166015) at [`4c06939`](https://github.com/zestfuldevelopment/zcage/commit/4c069392c3ab67e90f1f86b88226c2b594c4d832), passed all 73 cases on both CPUs. It traced seven launches on each CPU: one that succeeds with a subfolder, a symbolic link and a second name of a file in its input, one that is refused, one that fails after the copies are made, one with a file that the caller cannot read, one whose folder is replaced, one whose launcher goes away and one that reaches its time limit. All 14 traces are complete, with 148 opens of task files on each CPU and none with root's authority. cage-review judged it and came to the same result for the test-only helper ([verdict](https://github.com/zestfuldevelopment/zcage/pull/62#issuecomment-8019757466)), within these limits:

- The helper was not the installed one: the `test-only` build started with `sudo`, with no units, no check of zcage's group, no range of task user IDs from the host, no cleanup after a crash and no audit collector. Its own capabilities are not bounded.
- The trace hooks `vfs_open` for files in memory only (`tmpfs`). It does not see other filesystems, or calls such as `statx`, `mount`, `chown` or `unlinkat`, and the kernel can skip a probe hit without counting it. The uploaded files hold the lines that the check kept.
- The identity and capabilities of the processes were read at single moments. `main` had moved by one merge when the run was judged, which did not change the helper or these tests.

**It is not met for the installed helper,** which has to pass the same traces (P5 in the [ZB-M1 plan](../design/zb-m1-plan.md)). No configuration is evaluated, and [SEC-ISO-005](../requirements.md#sec-iso-005) stays Pending.

The limits of the first verdict, as of `b975950`:

- The helper was the `test-only` build, started once for each launch with `sudo`. There was no installed service, no check that the caller is in zcage's group, no mount namespace of its own, no range of task user IDs from the host, no cleanup after a crash and no separate audit collector. It kept all of root's capabilities.
- Only three launches were traced, each with one folder that held one file. A file that the caller cannot read (`deny.group0-file`), the launcher going away after `create` (`deny.launcher-gone`) and the time limit (`fail.time-limit`) ran without a trace. A replaced folder (`input.folder-replaced`) was not a case yet. No trace covers a crash of the helper, the launcher or the Sentry, or an input with subfolders, symbolic links or hard links.
- The trace sees opens of files in memory only (`tmpfs`). The uploaded files hold the lines that the check kept, not the tracer's whole output.
- The users, groups, capabilities, namespaces and filters of the processes were read at two moments, not from the helper's first action to the end of teardown.
- The stores for policies and resources were made up in memory, and the helper took a short task's exit status from `runsc wait`.

GitHub keeps the artifacts of these three runs until 24 March 2027. The run records, case tables and traces are [kept in this repository](../evidence/zb-m1/README.md).

## Rejected alternatives

Both use Cloud Hypervisor, which puts a hardware virtualization boundary between the workload and the host. That is their advantage over the chosen design.

Both also need a guest kernel, guest init and root image for each CPU, and a trusted image builder. ARM64 tests likely need real hardware, the host cannot learn the workload's exit status without the guest, and observing executions needs an agent inside the guest. What recommended them was avoiding root, and the project owner allowed root at run time.

**B, root at installation only. Rejected for the costs above.** Installation would create a dedicated user, grant it `/dev/kvm`, install a service and delegate cgroup controllers, including `io` if disk limits used it. Run time would need no root. An escaped VMM would land in the dedicated account, not the user's. The same caution about opening inputs would apply.

**C, never root. Rejected for those costs and for weaker separation.** The VMM would run as the user who owns the task, and these would follow:

- An escaped VMM has that user's files within Landlock's limits, and can reach their Unix sockets (CH3). A session bus or a container daemon socket can turn that into much more.
- Any process of that user can stop or alter the sandbox and, on the same user ID, the audit store.
- [SEC-AUD-004](../requirements.md#sec-aud-004) asks for a separate identity. Its ZB-M1 check requires that the owner's ordinary identity cannot alter the store, so C cannot meet it locally. See [GAP-07](../threat-model.md#gap-07).
- Disk limits could rely on the VMM limiter, but CPU, memory and process limits on the VMM need controllers the host has already delegated to the user.
- Extra namespace confinement of the VMM depends on unprivileged user namespaces, which some distributions restrict. The one Ubuntu 24.04 host checked has that AppArmor restriction on.

C would have to refuse any profile whose obligations it cannot meet. That may include all of ZB-M1.

**Why B and C used Cloud Hypervisor rather than Firecracker.** Firecracker's jailer creates device nodes, namespaces and cgroups before it drops privileges [[F1]](#sources), so we infer it needs privilege at each launch, which B and C rule out. Cloud Hypervisor without a jailer means zcage supplies that confinement itself (CH3).

## Testing and evidence

| | x86-64 | ARM64 |
| --- | --- | --- |
| A | Hosted runner with passwordless `sudo` [[R2]](#sources) | Same. `systrap` needs no KVM |
| B, C | Hosted runners expose nested KVM, which is not officially supported and has reported faults [[R1]](#sources) [[R3]](#sources) | Recent reports say no KVM [[R1]](#sources), though an older one saw it. Confirm with a one-step job. Without it: native runs on real hardware linked as evidence, and no regression CI |

gVisor starts on hosted runners for both CPUs, as the [trial](0001-trial-results.md) showed. Cloud Hypervisor has not been tried.

On one ARM64 Ubuntu 24.04 development host, read-only checks on 22 December 2026 showed kernel 7.0 with 4 KiB pages, `/dev/kvm` present, AppArmor restricting unprivileged user namespaces, and only `cpu`, `memory` and `pids` delegated to the user's service manager.

## macOS and Windows

Neither gVisor nor Cloud Hypervisor runs natively on macOS or Windows: gVisor needs a Linux host [[G1]](#sources), and Cloud Hypervisor runs on KVM or Microsoft Hypervisor [[C6]](#sources). Until ZB-M5 these hosts run policy and refusal checks only, as the [matrix](../verification-matrix.md#native-targets) states.

- [SEC-ISO-001](../requirements.md#sec-iso-001) stays in force. Process sandboxes built into either system cannot replace a microVM or evaluated gVisor, though they may add a layer around a virtual machine.
- A Linux guest on those hosts would establish Linux guest guarantees only. Native macOS or Windows toolchains would need a guest of that system, which this record does not provide.
- Virtualization.framework, Hyper-V and libkrun are candidates to assess at ZB-M5. None is assessed here.

## What remains before this is verified

1. Build and test the [copies](#inputs-are-copies), as the [plan](../design/zb-m1-plan.md#1-how-copies-are-made) describes them.
2. Test what the trial did not: GV2, an empty list of supplementary groups (GV19) and an explicit `HOME` (GV20).
3. Build the launcher and the helper and run every ZB-M1 check against each configuration. Record the results in the verification matrix after review. This record does not change the matrix.

## Sources

Source code was read at gVisor `release-20261222.0`, Cloud Hypervisor `v55.0`, Firecracker `v1.19.0` and libkrun `v2.0.0` on 22 December 2026.

| Key | Source |
| --- | --- |
| G1 | gVisor [installation](https://github.com/gvisor/gvisor/blob/release-20261222.0/g3doc/user_guide/install.md) and [platforms](https://github.com/gvisor/gvisor/blob/release-20261222.0/g3doc/architecture_guide/platforms.md) |
| G2 | [Maintainer comment, issue 18165](https://github.com/gvisor/gvisor/issues/18165#issuecomment-7368661896) |
| G3 | [Rootless guide](https://github.com/gvisor/gvisor/blob/release-20261222.0/g3doc/user_guide/rootless.md) |
| G4 | [`runsc/config/flags.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/config/flags.go) |
| G5 | [`runsc/sandbox/network.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/sandbox/network.go), `NetworkNone` |
| G6 | [`runsc/cmd/do.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/do.go), `fallbackToHost` |
| G7 | [`runsc/container/container.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/container/container.go), `createRoot` |
| G8 | [`runsc/container/devices.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/container/devices.go), `allowDevices` |
| G9 | [`runsc/cgroup/cgroup_v2.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cgroup/cgroup_v2.go), `Install` |
| G10 | [`runsc/config/config.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/config/config.go), `DefaultSandboxCreationCPUPolicy`, and `cgroupResources` in G7's file |
| G11 | `overrideAllowlist` in G4 and annotation handling in [`runsc/specutils/specutils.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/specutils/specutils.go) |
| G12 | `defaultOverlay2` in G10's file and the [filesystem guide](https://github.com/gvisor/gvisor/blob/release-20261222.0/g3doc/user_guide/filesystem.md) |
| G13 | [`runsc/boot/vfs.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/boot/vfs.go), `DisableDefaultSizeLimit` |
| G14 | `mountTmp` in G13's file |
| G15 | [`runsc/boot/seccomp.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/boot/seccomp.go), `buildOCISeccompFilter` |
| G16 | `directfs` in G4 and the filesystem guide in G12 |
| G17 | [`runsc/sandbox/sandbox.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/sandbox/sandbox.go#L1951), `Sandbox.Wait` and `waitForStopped` |
| G18 | [`runsc/boot/limits.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/boot/limits.go), `initDefaults` |
| G19 | [`kernel.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/pkg/sentry/kernel/kernel.go) `incRLimitNProc` and [`task_start.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/pkg/sentry/kernel/task_start.go) |
| G20 | `controllers2`, `Update` and `setThrottle2` in G9's file |
| G21 | [Runtime monitoring](https://github.com/gvisor/gvisor/blob/release-20261222.0/g3doc/user_guide/runtime_monitoring.md) and the [remote sink](https://github.com/gvisor/gvisor/blob/release-20261222.0/pkg/sentry/seccheck/sinks/remote/remote.go) |
| G22 | [OCI quick start](https://github.com/gvisor/gvisor/blob/release-20261222.0/g3doc/user_guide/quick_start/oci.md), which runs `runsc` under `sudo` |
| G23 | [`runsc/container/container.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/container/container.go), `createGoferProcess` and `goferWillNeedHostRPC` |
| G24 | [`runsc/cmd/gofer.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/gofer.go), `caps` and the chroot and filter setup |
| G25 | [`runsc/sandbox/sandbox.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/sandbox/sandbox.go), `createSandboxProcess`, and [`sandboxsetup/process.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/sandboxsetup/process.go), `CallSelfAsNobody` |
| G26 | [`runsc/sandbox/sandbox.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/sandbox/sandbox.go), `createSandboxProcess`, `configureStdios` and `chownStdios` |
| G27 | [`runsc/gvisorbinaries/gvisorbinaries.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/gvisorbinaries/gvisorbinaries.go), `DirForExecutable` and `VerifyMatchingRelease` |
| G28 | [`runsc/cmd/sandboxsetup/gofer_mount.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/sandboxsetup/gofer_mount.go), `SetupMounts` |
| G29 | `runsc/boot/loader.go`, [`waitContainer`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/boot/loader.go#L2250), [`WaitExit`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/boot/loader.go#L2475) and [`noRootContainer`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/boot/loader.go#L414) |
| G30 | [`runsc/container/null_netns.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/container/null_netns.go), `pinNullNetNS`, and [`runsc/specutils/namespace.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/specutils/namespace.go), `UnmountNullNetNS`, which says that the caller must unmount it |
| G31 | [`runsc/boot/loader.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/boot/loader.go), `run` and `installSeccompFilters`, [`runsc/cmd/sentry/sentrycmd/boot.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/cmd/sentry/sentrycmd/boot.go), `PreSeccompCallback`, and gVisor's own test of a running sandbox, [`pkg/test/sandboxposture/expected.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/pkg/test/sandboxposture/expected.go), `Expected` |
| G32 | [`pkg/sentry/platform/systrap/subprocess_linux.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/pkg/sentry/platform/systrap/subprocess_linux.go), `forkStub`, and [`systrap_unsafe.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/pkg/sentry/platform/systrap/systrap_unsafe.go), `clone` |
| G33 | [`pkg/control/server/server.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/pkg/control/server/server.go), `Stop`, [`pkg/urpc/urpc.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/pkg/urpc/urpc.go), `Server.Stop` and `clientBeginRequest`, [`runsc/boot/controller.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/boot/controller.go), `Wait`, and [`runsc/config/config.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/config/config.go), `ControlRPCStopTimeout`, with the comment that says otherwise |
| G34 | [`runsc/hostsettings/hostsettings.go`](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/hostsettings/hostsettings.go), `Handle` and `check`, and `StartRoot` in G25's first file |
| C1 | Cloud Hypervisor [README](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/README.md), [seccomp](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/seccomp.md), [Landlock](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/landlock.md) |
| C2 | [Seccomp](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/seccomp.md) |
| C3 | [Landlock](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/landlock.md) |
| C4 | [Cloud Hypervisor threat model](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/threat-model.md) |
| C5 | [`cloud-hypervisor/src/main.rs`](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/cloud-hypervisor/src/main.rs), option defaults |
| C6 | [README](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/README.md), supported architectures and host kernel |
| C7 | [I/O throttling](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/io_throttling.md) |
| C8 | [vsock](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/vsock.md) |
| C9 | [`vmm/src/landlock.rs`](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/landlock.rs), `ABI::V3` |
| F1 | Firecracker [production host setup](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/prod-host-setup.md) and [jailer](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/jailer.md) |
| F2 | [Design](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/design.md) |
| F3 | [Kernel support policy](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/kernel-policy.md) |
| F4 | [README, tested platforms](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/README.md#tested-platforms) |
| L1 | libkrun [security model](https://github.com/libkrun/libkrun/blob/v2.0.0/docs/security-model.md) |
| L2 | Linux 7.0: [`kernel/cgroup/cgroup.c`](https://github.com/torvalds/linux/blob/v7.0/kernel/cgroup/cgroup.c#L5113), `css_task_iter_advance`, and [`__cgroup_kill`](https://github.com/torvalds/linux/blob/v7.0/kernel/cgroup/cgroup.c#L4197), which skips a task that a kill already waits for. [`fs/exec.c`](https://github.com/torvalds/linux/blob/v7.0/fs/exec.c#L909), `de_thread`, and [`kernel/signal.c`](https://github.com/torvalds/linux/blob/v7.0/kernel/signal.c#L1351), `zap_other_threads`, which leaves such a kill on the first thread |
| R1 | runner-images [issue 14062](https://github.com/actions/runner-images/issues/14062), contributor comment of 20 August 2026, and [issue 14549](https://github.com/actions/runner-images/issues/14549), whose reports disagree across dates |
| R2 | [GitHub-hosted runners, administrative privileges](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#administrative-privileges) |
| R3 | runner-images [issue 15441](https://github.com/actions/runner-images/issues/15441), open, and [issue 15497](https://github.com/actions/runner-images/issues/15497), closed as not planned |

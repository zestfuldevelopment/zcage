# zcage threat model

**22 December 2026 · Design review for ZB-M0 · No control described here has been implemented or tested**

[Architecture](architecture.md) · [Requirements](requirements.md) · [Verification matrix](verification-matrix.md) · [Milestones](milestones.md)

This document answers [SEC-GOV-001]. It names what zcage protects, where trust changes hands, which component would have to fail for each guarantee to break, and what stays exposed on each candidate backend.

A SEC link in a mitigation column means the requirement calls for that control. It does not mean the control exists. A [gap](#gaps) link leads to a threat that the first requirements did not fully cover, and to the requirement that now does. Threats are described at the level needed to choose controls.

## Main findings

1. **zcage confines the workload. It does not confine its caller.** An agent running as the owner on the host can run a command without zcage, change zcage's inputs or stop it. Confinement holds only for code started inside a sandbox. See [host processes able to bypass zcage](#host-processes-able-to-bypass-zcage).
2. **Every isolation guarantee depends on the host kernel and the CPU.** The backends differ in how much of the host kernel the workload can reach and through which component.
3. **A proof covers the decision only.** It does not show that the caller passed the right resource, that enforcement used the answer or that the CI job reporting the proof was honest. See [GAP-09] and [GAP-10].
4. **Workload output is an attack path.** It reaches the owner's terminal, the approval prompt and the reviewer. [SEC-OUT-002] says how it must be displayed. See [GAP-04].
5. **Accepted changes run with the owner's authority.** Isolation ends when the owner accepts a patch and builds it outside zcage. [SEC-OUT-003] only points out the files concerned. See [GAP-15].

## Scope

The workload is arbitrary code. That includes the model, provider adapters, agent harness, repository, build scripts and dependencies running inside a sandbox. Assume it knows zcage's design and will try every channel it is given.

The model also considers four other sources of harm:

- a caller that is itself an agent, running on the host with the owner's identity
- a repository that carries configuration intended to influence zcage
- a contributor or compromised dependency that changes zcage, its artifacts or its proof evidence
- another task running at the same time under the same owner

These are outside the guarantees: a malicious host administrator, a compromised host kernel, hypervisor, firmware or CPU, physical access, and a provider's handling of data it was authorized to receive.

## Assets

| Asset | What must hold | Main requirements |
| --- | --- | --- |
| Host system | The workload cannot run code, write files or gain rights outside its sandbox | [SEC-ISO-001], [SEC-ISO-002], [SEC-ISO-003] |
| Owner's credentials and unrelated files | They never enter the sandbox | [SEC-ISO-002], [SEC-CRED-001] |
| Source and project data | Only selected inputs are readable, and they leave only through an authorized flow | [SEC-FS-001], [SEC-NET-001], [SEC-FLOW-001] |
| Original checkout and accepted changes | Nothing changes before acceptance, and only the reviewed revision is accepted | [SEC-FS-003], [SEC-OUT-001], [SEC-VER-002] |
| Policy | Only an authorized author can set or loosen it | [SEC-POL-001], [SEC-POL-004] |
| Grants and workload identity | They are issued by the host and cannot be forged or widened | [SEC-AUTH-001], [SEC-AUTH-002], [SEC-AUTH-003] |
| Owner's decisions | An approval reflects what the owner saw and meant | [SEC-HITL-001], [SEC-HITL-002], [SEC-HITL-003], [SEC-OUT-002] |
| Audit evidence | It is complete for mediated actions, attributed and tamper-resistant | [SEC-AUD-002], [SEC-AUD-003], [SEC-AUD-004], [SEC-AUD-008] |
| Other tasks | They are not readable, writable or starved by a peer | [SEC-ISO-004], [SEC-RES-001], [SEC-RES-004] |
| Compute, storage and spending | Use stays within the reserved limits | [SEC-RES-001], [SEC-RES-002], [SEC-RES-003] |
| zcage releases and proof evidence | They come from reviewed source and an honest build | [SEC-GOV-003], [SEC-GOV-004], [SEC-GOV-005] |

## Which failure breaks each guarantee

A guarantee holds only while every component in the second column behaves correctly. The host kernel, CPU and firmware belong in every row and are listed only where they are the direct enforcement point.

| Guarantee | Components whose failure breaks it | Requirements |
| --- | --- | --- |
| A child receives rights only when the contract's whole [grant condition](design/decision-contract.md#theorem) holds, and then exactly those requested, delegable by the parent and allowed by policy. Every other request is denied. A live authorized parent and a shared right are not enough. For example, an expired request or a reused grant ID is denied | Policy core. Also the caller that supplies the request, grant ID, time, state, parent, policy and resource, and the Verus, solver and Rust compiler versions behind the proof | [SEC-AUTH-001], [SEC-POL-002], [SEC-PLAT-001] |
| Only authorized policy is used | Policy store permissions, policy loader and the launcher's choice of source. Any process running as the owner, if the owner can write the store | [SEC-POL-001], [SEC-POL-004] |
| The source of each setting is known. Stored policy, settings and audit data in an unknown format are refused unchanged, never replaced by defaults or an older copy | Settings loader, policy loader and audit writer, and the format check that each makes on its store | [SEC-CFG-001], [SEC-CFG-002] |
| The proved decision is the one enforced | Launcher, brokers and resource resolver. The privileged helper, which acts on the launcher's instructions. No proof covers this link | [SEC-AUTH-005], [SEC-POL-003] |
| A grant refers to the resource actually opened | Resource resolver and mount manager | [SEC-PLAT-004] |
| A workload identity is genuine | Session supervisor and the host mechanism that identifies the caller | [SEC-AUTH-002] |
| Rights end at expiry or revocation | Host clock, revocation manager, and the broker or backend holding any open access | [SEC-AUTH-003], [SEC-AUTH-004] |
| The workload cannot act on the host | Backend boundary (Sentry and gofer, or VMM and KVM), host kernel and the launcher's configuration of both. Also the privileged helper and any other process running as root | [SEC-ISO-001], [SEC-ISO-002], [SEC-ISO-005] |
| User code runs without privilege inside the sandbox | gVisor Sentry, or the guest kernel and guest init in a microVM | [SEC-ISO-003] |
| Tasks cannot reach each other | Sandbox supervisor, backend boundary and host kernel. CPU for side channels | [SEC-ISO-004], [GAP-11] |
| Inputs stay unchanged and scratch stays private | Mount manager, plus the gofer, block device or file-sharing daemon that serves the files | [SEC-FS-001], [SEC-FS-003] |
| Task-local state is destroyed when the task ends, however it ends. Explicitly exported artifacts and protected audit evidence are kept | Lifecycle supervisor, including its reconciliation after a host restart, and host storage | [SEC-FS-002] |
| No unmediated network traffic leaves | Launcher's network configuration, the backend and any host channel offered to the guest | [SEC-NET-001] |
| Mediated traffic goes only to approved services | Egress gateway and its name resolution | [SEC-NET-002] |
| Data leaves only for approved purposes | Data policy broker, the source classification it is given and the owner's permission | [SEC-FLOW-001] |
| An answer about a destination is never taken as permission when it is unknown, expired or meant for another session, destination or purpose | Data policy broker, host clock and the notice of changes. Also the program that asked, because zcage does not enforce what that program then sends | [SEC-FLOW-002] |
| Host credentials and brokered secrets stay out of the sandbox. A secret inside a selected input is not covered | Launcher's allowlist and credential broker | [SEC-ISO-002], [SEC-CRED-001] |
| CPU, memory, disk I/O and storage stay within the task's limits | Host cgroup controllers or VMM limiters, the mount manager for storage size, and the launcher that configures them | [SEC-RES-001], [SEC-FS-001] |
| The number of processes across the task and its descendants stays within its limit | gVisor: the Sentry and the launcher that sets its limit. MicroVM: the guest kernel and the guest init that sets its limit. A host cgroup alone cannot enforce this. [Unresolved for every backend](#process-count-limit-by-backend) | [SEC-RES-001], [SEC-PLAT-002] |
| Wall time and output stay within limits, and descendants stop with the task | Host watchdog and the backend's teardown | [SEC-RES-002] |
| Inference, financial and delegation budgets are not overcommitted | Budget broker | [SEC-RES-003] |
| No task takes more than its share of capacity that tasks use together, and all tasks stay within the host's limit. Containment events can still be recorded | Admission controller and its count of tasks and reservations. Audit quota accounting and the space reserved for containment. Broker rate limits and the limit on pending approvals. The policy loader and request decoder for input size | [SEC-RES-004] |
| The record of mediated actions is trustworthy | Execution observer, audit collector, audit writer and the identity that owns the store | [SEC-AUD-001], [SEC-AUD-002], [SEC-AUD-003], [SEC-AUD-004], [SEC-AUD-007], [SEC-AUD-008] |
| No launch or external action starts before its intent record is durably acknowledged. This does not cover what the workload does inside the sandbox | Admission controller and audit store | [SEC-AUD-005] |
| Sensitive evidence stays confidential | Evidence store, its key management and redaction | [SEC-AUD-006] |
| Publishing, pushing code, external messages, production changes and financial commitments need an authenticated human decision | Approval service, the identity it runs under, its list of enrolled keys, the step that enrols them, the display that shows the request and authorization broker | [SEC-HITL-001], [SEC-HITL-002], [SEC-HITL-003] |
| Only reviewed output changes the checkout | Artifact exporter and acceptance controller | [SEC-OUT-001], [SEC-VER-002] |
| Files that can run later are shown separately before acceptance, with a notice that the list may be incomplete | Artifact exporter and its rules for recognizing such files. Patch view and acceptance controller. A missed kind of file looks like any other change | [SEC-OUT-003] |
| Displayed workload content cannot act on the display, pass for zcage's own messages or fetch remote content. What an approval prompt displayed is on record | Output renderer in the terminal, approval prompt, patch view and evidence viewer, and the label that says where the content came from. The launcher or helper that connects the workload's output, because a direct connection to the owner's terminal bypasses the renderer. For approvals, the audit writer | [SEC-OUT-002] |
| A verification result is independent | Independent verifier, its check definitions and its own sandbox | [SEC-VER-001] |
| The caller learns how its launch went from zcage, not from the workload, and an unknown outcome is never reported as a refusal or a success. Asking what can run starts no workload and names every unmet or unchecked prerequisite | Launcher, the channel it reports on and the handles it passes into the workload. Execution observer and backend, for how a launch ended. For later answers, the audit store and the check of which user is asking. Backend preflight, for what can run | [SEC-PLAT-006] |
| A user can find and stop their own running launches, also after the program that started them is gone, and learns nothing about another user's. Accepting a stop is never reported as the end. Published limit: another program running as the same user can also stop these launches. It cannot start anything or widen access that way. | Launcher, the record that links each launch to its user and request ID, and the check of which user is asking. Host watchdog and the backend's teardown, for the stop itself. Execution observer, for the separate report of the end | [SEC-PLAT-007], [SEC-RES-002] |
| Unsupported guarantees are refused | Backend preflight, backend selector and the conformance suite | [SEC-ISO-001], [SEC-PLAT-002], [SEC-PLAT-003], [SEC-PLAT-005], [SEC-GOV-002] |
| Published claims match the evidence | Release engineering, CI and the reviewers | [SEC-GOV-003], [SEC-GOV-004], [SEC-GOV-005] |
| A released artifact can be rebuilt from its record | Release engineering, the record itself, and the toolchain and locked dependencies it names | [SEC-GOV-006] |

## Host processes able to bypass zcage

zcage does not defend against these processes. They are part of the trusted base whether or not the owner thinks of them that way.

| Process or access | What it can do to zcage | Consequence |
| --- | --- | --- |
| Root, or a process with equivalent capabilities | Read or change any policy, sandbox, evidence or binary | Trusted without limit |
| Member of the `docker` group, or of any group that controls a root daemon | Docker's documentation says the group [grants root-level privileges](https://docs.docker.com/engine/install/linux-postinstall/). Treat it as root | Trusted without limit. A separate audit identity gives no protection from it |
| Any process running as the owner. Examples are agent harnesses, tool servers, editors and their extensions, terminal multiplexers, package scripts run outside zcage and user services | Run commands without zcage. Change source before it is snapshotted. Change any policy, binary or evidence the owner can write. Launch tasks as the owner. Signal or connect to sandbox processes running as the owner. Drive the owner's terminal, including an approval prompt shown there | zcage cannot tell this process from the owner by user ID. See [GAP-01], [GAP-03] and [GAP-07] |
| Process with access to a sandbox's control socket | Reconfigure or stop the sandbox. With some backends, run commands inside it | Restrict the socket to the supervisor's identity |
| Member of the `kvm` group | Create virtual machines and exercise the host's KVM code. This alone gives no access to another process's virtual machine | Widens the reachable kernel surface. Give it only to the identity that runs the VMM |
| zcage's privileged helper | Everything root can do, if its interface is flawed | Part of the trusted base. [SEC-ISO-005] limits it. See [GAP-05] |
| gVisor's `runsc` and file server, when a root helper starts them directly | Everything root can do, if they are flawed | `runsc` may run as root only if it never opens task files as root. That is [shown for the test-only helper only](decisions/0001-linux-backend.md#what-is-shown-so-far), and the stock setup fails it. See [GAP-05] |
| Hypervisor or administrator beneath the host, including a CI provider | Read or change everything on the host | Trusted for any result produced there |

Kernel limits on debugging, such as [Yama restricted ptrace](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html), stop some same-user inspection of a running process. They do not stop a same-user process from changing files or launching tasks.

The practical rule for an owner who runs agents is to start the agent inside zcage. An agent that calls zcage from an unconfined session is a cooperating caller, not a confined one.

## Trust boundaries

| ID | Boundary | Less trusted side | Trusted side |
| --- | --- | --- | --- |
| [TB1](#tb1-caller-to-launcher) | Caller to launcher | Person, script or agent asking for a run | Launcher and session supervisor |
| [TB2](#tb2-policy-author-to-policy-store-and-loader) | Policy author to policy store and loader | Repository, caller and any other policy source | Policy store and loader |
| [TB3](#tb3-enforcement-code-to-policy-core) | Enforcement code to policy core | Unproved Rust that builds inputs and applies answers | Proved decision function |
| [TB4](#tb4-supervisor-to-isolation-backend) | Supervisor to isolation backend | Unprivileged supervisor | Privileged helper, runtime or VMM |
| [TB5](#tb5-workload-to-host) | Workload to host | Code in the sandbox | Host kernel, backend and supervisor |
| [TB6](#tb6-task-to-task) | Task to task | A peer task | The task being protected |
| [TB7](#tb7-workload-to-external-service) | Workload to external service | Workload and remote response | Brokers and egress gateway |
| [TB8](#tb8-workload-output-to-the-owners-terminal-and-approval-prompt) | Workload output to the owner's terminal and approval prompt | Text and files produced by the workload | The owner's understanding and decision |
| [TB9](#tb9-builder-to-verifier-and-checkout) | Builder to verifier and checkout | Proposed patch and builder's report | Verifier, exporter and acceptance controller |
| [TB10](#tb10-observer-to-evidence-store) | Observer to evidence store | Event producers and workload statements | Audit collector, writer and store |
| [TB11](#tb11-supply-chain-to-zcage-release) | Supply chain to zcage release | Dependencies, images, contributors and CI jobs | Released binaries and published claims |

The five boundaries in [requirements](requirements.md#scope-and-trust-boundaries) correspond to TB1, TB5, TB7, TB9 and TB10. The other six are added here.

## Boundary by STRIDE review

### TB1: Caller to launcher

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | A process running as the owner is taken for the owner | [SEC-AUTH-002] binds the authenticated caller to a host-issued identity | A user ID does not separate the owner from the owner's agent: [GAP-03] |
| T | The caller changes the command, inputs or profile between checking and launch | [SEC-ISO-002] starts from an explicit allowlist. [SEC-FS-003] uses an identified snapshot from ZB-M2. [SEC-PLAT-004] binds grants to the resource opened | A path replaced between check and use defeats this unless the resolver keeps the handle it checked: [GAP-13] |
| R | The owner cannot tell which agent asked for a run | [SEC-AUD-002] and [SEC-AUD-003] record the trusted identity and each launch | Attribution stops at the user ID when callers share one: [GAP-03] |
| I | The caller passes a secret in the environment, arguments or inputs | [SEC-ISO-002] excludes unlisted environment and handles. [SEC-AUD-006] keeps credentials out of evidence | zcage cannot recognise every secret inside a selected input or argument |
| D | The caller starts many tasks and exhausts the host | [SEC-RES-001] and [SEC-RES-002] bound each task. [SEC-RES-004] caps tasks and their total reservation | None beyond admission failure. See [GAP-12] |
| E | The caller selects a looser profile than the owner intended | [SEC-POL-001] accepts only host-selected policy. [SEC-POL-004] lets only the owner set policy and choose a profile | A process sharing the owner's user ID passes for the owner: [GAP-01], [GAP-03] |

### TB2: Policy author to policy store and loader

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | A policy file in the repository is taken for the owner's policy | [SEC-POL-001] lets workload input narrow access only. [SEC-POL-004] loads policy only from the owner's store, outside every workspace | None beyond loader failure. See [GAP-01] |
| T | Someone edits the stored policy, or restores an older and looser version | [SEC-POL-001] requires versioned policy and rejects malformed rules. [SEC-POL-004] protects the store and refuses an older revision | A process sharing the owner's user ID can edit a store the owner can write. Rollback is not refused before ZB-M3: [GAP-01], [GAP-02] |
| R | A run cannot be tied to the policy text that allowed it | [SEC-AUD-002] records the policy revision. [SEC-POL-004] records its content digest | None beyond audit failure. See [GAP-02] |
| I | Policy reveals internal hosts, paths or project names to the workload | [SEC-ISO-002] excludes host files that were not selected | Refusal reasons shown to a workload can still reveal some policy. Keep them coarse |
| D | A malformed or very large policy stops every launch | [SEC-POL-001] rejects it before launch. Refusal is the safe result. [SEC-RES-004] limits its size | The owner loses service until the policy is fixed |
| E | An unknown or misspelt rule is read as permission | [SEC-POL-002] denies unknown rights and failed evaluations | A policy that contains an unknown right is rejected whole, so a mistake in one rule stops every launch until it is fixed |

### TB3: Enforcement code to policy core

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | The caller presents a parent or task identity that it did not verify | [SEC-AUTH-002] issues identities on the host. [SEC-AUTH-003] scopes each grant to one | The core trusts the identities it receives. This is an assumption of the proof |
| T | The caller mixes one resource's rights with another's policy, or alters a grant after the decision | [SEC-AUTH-001] decides for one resolved resource. [SEC-PLAT-001] requires an explicit interface. [SEC-AUTH-005] forbids building or altering a grant outside the core | The type protects only the process that called the core. The helper acts on instructions, and no compiler check covers that link: [GAP-10] |
| R | A decision is applied but never recorded | [SEC-AUD-003] records every authorization decision | The core performs no I/O, so its caller must make the record |
| I | Not applicable. The core returns a decision to trusted host code and has no other output. Disclosure through refusal text is covered in TB2 | Not needed | None at this boundary |
| D | A request with very many entries makes decisions slow | [SEC-AUTH-001] is planned over a finite set of rights. [SEC-RES-004] limits request and policy size | The core itself sets no limit, so its callers must: [GAP-12] |
| E | An expired parent, unproved path or skipped check yields a grant | [SEC-AUTH-001] denies inactive parents. [SEC-POL-002] denies failed evaluations. [SEC-POL-003] extends the proof | Liveness depends on the host clock: [GAP-14]. Callers are unproved: [GAP-10] |

### TB4: Supervisor to isolation backend

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | Another local process poses as the supervisor to the helper or control socket | [SEC-ISO-002] keeps control sockets out of the sandbox. [SEC-ISO-005] authenticates the helper's callers | A process running as the owner can pose as an authorized caller, depending on which identity the helper accepts: [GAP-05] |
| T | A backend path, image or configuration is replaced before use | [SEC-PLAT-003] binds artifacts to the architecture. [SEC-GOV-005] verifies digest and publisher before use. [SEC-ISO-005] protects the helper's binaries and configuration | Root can still replace them: [GAP-05], [GAP-08] |
| R | The backend runs with settings different from those recorded | [SEC-PLAT-002] determines effective capabilities before launch. [SEC-AUD-003] records the launch | Record the effective backend configuration, not the requested one |
| I | Backend logs, crash dumps or state files expose task data on the host | [SEC-FS-002] destroys task-local state. [SEC-AUD-006] keeps payloads out of telemetry | Core dumps, swap and backend debug logs need explicit handling per backend |
| D | The helper or runtime hangs and holds resources | [SEC-RES-002] enforces time limits outside the task. [SEC-FS-002] reconciles interrupted teardown | A helper failure can stop all launches. Refuse, never fall back |
| E | The helper performs a root operation outside its purpose, or a missing facility leads to a weaker mode | [SEC-ISO-001] forbids fallback. [SEC-PLAT-002] refuses with the unmet prerequisite. [SEC-ISO-005] fixes the helper's operations and forbids opening task files with its own privilege | A flaw in the helper gives root. `runsc` as root adds more code to the trusted base, and may open task files with root's authority: [GAP-05] |

### TB5: Workload to host

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | The workload claims another task's identity or the owner's role | [SEC-AUTH-002] ignores workload claims | None beyond supervisor failure |
| T | The workload changes source, host files or its own limits | [SEC-FS-001] makes inputs read-only. [SEC-ISO-001] and [SEC-ISO-003] confine the code | A flaw in the backend or host kernel defeats this. See [backends](#residual-risk-and-assumptions-by-backend) |
| R | The workload hides what it did inside the sandbox | [SEC-AUD-003] requires gaps in guest visibility to be declared | The host sees mediated operations only. Complete guest history is not claimed |
| I | The workload reads host credentials, devices or unselected files | [SEC-ISO-002] and [SEC-FS-001] expose selected items only. [SEC-NET-001] removes the direct way out | Anything selected as input must be treated as readable by the workload |
| D | The workload exhausts CPU, memory, processes, disk, output or time | [SEC-RES-001] and [SEC-RES-002] | Host limits do not bound the number of workload processes. See the [process-count limit](#process-count-limit-by-backend). Disk I/O enforcement varies by [backend](#linux-candidates) |
| E | The workload escapes through the kernel, Sentry, VMM or an inherited handle | [SEC-ISO-001], [SEC-ISO-002] and [SEC-ISO-003]. [SEC-GOV-005] refuses withdrawn versions | One undiscovered escape is enough. Patch speed matters: [GAP-16] |

### TB6: Task to task

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | One task presents another's grant or identity | [SEC-AUTH-002] issues identities on the host. [SEC-AUTH-003] scopes grants to one sandbox | Proof of this property is due at ZB-M6 under [SEC-POL-003] |
| T | One task alters another's scratch, cache or input | [SEC-ISO-004] isolates storage and control channels. [SEC-FS-003] gives each a private workspace | A shared writable dependency cache would break this. Share only read-only, digest-checked content |
| R | Actions are credited to the wrong task | [SEC-AUD-002] adds trusted identities and correlation IDs | None beyond collector failure |
| I | One task infers another's data through shared hardware or caches, or finds leftovers from an earlier task | [SEC-ISO-004] isolates memory and storage. [SEC-FS-002] destroys task state | Hardware side channels and timing of shared caches remain: [GAP-11] |
| D | One task starves another of host capacity, broker time or audit space | [SEC-RES-001] bounds each task. [SEC-RES-004] limits each task's share of host capacity, brokers and audit space | None beyond admission failure. See [GAP-06], [GAP-12] |
| E | A task gains a peer's rights through delegation or a shared broker | [SEC-AUTH-001] and [SEC-AUTH-003] bound delegation | A broker that confuses two sessions breaks this. Test with concurrent tasks |

### TB7: Workload to external service

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | A destination is impersonated through name resolution or a redirect | [SEC-NET-002] authorizes the resolved address and each redirect | Server identity rests on the transport's certificate checks and the host's trust store |
| T | A request changes after approval, or a response carries instructions to the agent | [SEC-HITL-002] binds approval to an immutable payload | Hostile responses can steer the agent. It still holds only the task's authority |
| R | An external effect cannot be reconstructed | [SEC-AUD-005] requires a durable intent record first. [SEC-AUD-007] records the mediated call | An interrupted call can end as unresolved. Report it as unknown |
| I | Source leaves inside a permitted request | [SEC-FLOW-001] authorizes data, destination and purpose together. [SEC-CRED-001] keeps secrets with the broker | An authorized destination receives whatever the workload could read. Request timing and size can also carry data |
| D | The workload spends the budget or floods a service in the owner's name | [SEC-RES-003] reserves budget before dispatch. [SEC-RES-004] limits request rates | Requests within the limit still reach the service in the owner's name: [GAP-12] |
| E | A broker is led to use its own authority for an unapproved operation | [SEC-AUTH-003] rechecks authority at use. [SEC-CRED-001] uses scoped credentials. [SEC-NET-002] denies internal addresses | A broker flaw exposes the credentials it holds. Keep each broker's credentials narrow |

### TB8: Workload output to the owner's terminal and approval prompt

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | Workload text imitates a zcage message or an approval prompt | [SEC-HITL-001] takes decisions outside the workload. [SEC-OUT-002] attributes workload text and keeps it apart from zcage's own | Readable text can still mislead: [GAP-04] |
| T | Control sequences or misleading characters change what the owner sees | [SEC-OUT-001] treats output as inert data on export. [SEC-OUT-002] neutralizes them wherever zcage displays them | Text viewed with other tools is not covered: [GAP-04] |
| R | The owner cannot show what was on screen when approving | [SEC-HITL-002] binds approval to the payload. [SEC-OUT-002] records what the prompt displayed | None beyond audit failure. See [GAP-04] |
| I | Output displays secrets, or makes the terminal or viewer fetch a remote address | [SEC-ISO-002] and [SEC-CRED-001] keep secrets out of the workload. [SEC-OUT-002] forbids fetching remote content for display | Selected source can still appear on a shared screen: [GAP-04] |
| D | Output floods the terminal, or repeated prompts wear the owner down | [SEC-RES-002] caps output. [SEC-RES-004] limits pending approvals | Prompts within the limit can still wear the owner down: [GAP-12] |
| E | The owner approves something other than what is carried out | [SEC-HITL-001] shows the exact target and action. [SEC-HITL-002] rejects changed requests. [SEC-HITL-003] accepts only an approval signed by an enrolled key. [SEC-OUT-002] keeps the display faithful | A same-user process can type an answer at a terminal prompt, so a typed answer is not an approval. Approvals do not work until ZB-M5 or a supported device: [GAP-03] |

### TB9: Builder to verifier and checkout

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | The builder's report is taken for an independent result | [SEC-VER-001] requires a separate isolation domain and independent checks | The patched code can influence a check that runs beside it. The check must reject a forged or early pass, and each result states what it assumes: [GAP-17] |
| T | The patch changes after review, or writes outside the approved paths | [SEC-VER-002] binds acceptance to base, patch and checks. [SEC-OUT-001] validates paths and types | None beyond exporter or controller failure |
| R | It is unclear which revision was checked or accepted | [SEC-VER-001] records base, patch, environment and outcome outside the builder | None beyond audit failure |
| I | The patch or an artifact carries data from the sandbox to a public place | [SEC-FLOW-001] treats all readable data as potentially present in output | A human reviewer may miss encoded data. Publishing remains a separate approval under [SEC-HITL-001] |
| D | A very large artifact or endless check stalls verification | [SEC-OUT-001] checks sizes. [SEC-RES-002] applies to the verifier's sandbox too | None beyond verifier capacity |
| E | Accepted content runs later with the owner's authority | [SEC-OUT-001] requires explicit acceptance. [SEC-OUT-003] shows files that can run later separately | No list of such files is complete, and they run outside zcage after acceptance: [GAP-15] |

### TB10: Observer to evidence store

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | A workload statement is stored as an observed fact | [SEC-AUD-001] requires provenance. [SEC-AUD-002] keeps reported intent separate | None beyond collector failure |
| T | Records are changed, deleted or cut off at the end | [SEC-AUD-004] uses append-only storage under a separate identity and exposes sequence gaps. [SEC-AUD-008] detects a missing end | Root can still change the store, and so can equivalent users: [GAP-07] |
| R | An action happens with no record, or a missing outcome is read as success | [SEC-AUD-003] and [SEC-AUD-005]. Missing evidence is explicit under [SEC-AUD-001] | Observation inside the guest is limited by backend |
| I | Evidence exposes source, prompts or credentials | [SEC-AUD-006] protects, redacts and expires records | Redaction of secrets in free text is best effort |
| D | One task fills the store, and audit failure then blocks every task | [SEC-AUD-005] keeps containment available during audit failure. [SEC-RES-004] gives each task an audit quota and reserves space for containment | None beyond admission failure. See [GAP-06] |
| E | Crafted event content attacks the collector or an evidence viewer | [SEC-AUD-001] fixes the schema. [SEC-AUD-004] uses a separate identity. [SEC-OUT-002] covers the evidence viewer | A parser flaw in a viewer remains possible: [GAP-04] |

### TB11: Supply chain to zcage release

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | A guest image, backend binary or zcage download comes from someone other than its publisher | [SEC-PLAT-003] binds artifacts to the architecture. [SEC-GOV-005] verifies publisher and digest | A publisher can ship a flawed artifact that passes review: [GAP-08] |
| T | A dependency, compiler, verifier or CI action is altered. A contributor weakens the specification or the proof job | [SEC-GOV-003] requires independently reviewed evidence. [SEC-GOV-004] requires a proof owner's review. [SEC-GOV-005] pins dependencies by digest | Until GitHub enforces the approval, nothing technically prevents an unreviewed merge. Repository administrators and the CI provider stay trusted: [GAP-09] |
| R | A published claim cannot be traced to a source revision and tool version | [SEC-GOV-003] requires evidence by requirement and release. [SEC-GOV-004] keeps the evidence with the release | None beyond release failure. See [GAP-09] |
| I | A CI job exposes a release or repository credential to untrusted code | [SEC-GOV-004] allows no secrets and only read access to jobs that run unreviewed changes | Jobs that run reviewed changes can still hold credentials: [GAP-09] |
| D | An upstream artifact disappears or a hosted runner is unavailable | [SEC-GOV-003] blocks a claim when evidence is missing or stale | Releases can stall. A missing result stays pending |
| E | Code that passes the proof job is not the code released, or the job passes without checking it | [SEC-GOV-003] and [SEC-POL-003]. [SEC-GOV-004] protects the job's definition | A green job is only as good as its reviewed definition: [GAP-09] |

## Misuse cases

| Case | Boundary | Expected result | What remains |
| --- | --- | --- | --- |
| A build script searches for the owner's credentials | TB5 | None are present in the sandbox. [SEC-ISO-002] | Secrets inside selected source |
| A repository ships a policy that grants itself network access | TB2 | The file cannot widen access. [SEC-POL-001], [SEC-POL-004] | None identified |
| An unconfined agent asks for a looser profile, then approves its own request | TB1, TB8 | The profile is the owner's choice and the approval needs the owner's signature. [SEC-POL-004], [SEC-HITL-001], [SEC-HITL-003] | The profile choice is not enforceable while the agent shares the owner's user ID and can write the store. See [GAP-01]. Answering a prompt approves nothing. See [GAP-03] |
| An unconfined agent runs the command without zcage | Outside | zcage has no part in it | Accepted. Start the agent inside zcage |
| Workload output imitates an approval prompt | TB8 | The text is escaped and attributed to the workload. [SEC-OUT-002] | Readable text can still mislead |
| A task sends source inside a permitted model request | TB7 | Allowed only to a destination approved for that source. [SEC-FLOW-001] | The approved provider receives it |
| A patch adds a hook that runs on the owner's next commit | TB9 | The exporter flags it before acceptance. [SEC-OUT-003] | It runs outside zcage once accepted. See [GAP-15] |
| A builder reports its own checks as verification | TB9 | The report is not accepted. [SEC-VER-001] | Patched code can still affect checks. See [GAP-17] |
| A task writes audit events until the store is full | TB10 | That task ends and the others continue. [SEC-RES-004] | None identified |
| An old approval is replayed for a new revision | TB7, TB8 | Refused and recorded. [SEC-HITL-002] | None identified |
| The chosen backend is missing and the runtime offers a weaker mode | TB4 | The launch is refused. [SEC-ISO-001], [SEC-PLAT-002] | Each backend's own fallbacks must be turned off |
| A pull request weakens the rule and edits the proof job so that it still passes | TB11 | The change needs review by someone responsible for the proof. [SEC-GOV-004] | GitHub does not enforce the review yet, so such a change could be merged. See [GAP-09] |
| A same-user process edits evidence after an incident | TB10 | The store belongs to another identity. [SEC-AUD-004] | Root-equivalent users can still change it. See [GAP-07] |

## Residual risk and assumptions by backend

No backend has been installed or run for this review. The statements below come from vendor documentation read on 22 December 2026 and from reasoning marked as such. The backend decision record chooses between them. This section gives it the risks to weigh.

### Common to every backend

**Assumptions**

- The host kernel, firmware and CPU enforce their documented isolation and are patched.
- The host clock does not move backwards during a session.
- No untrusted process runs as root, as the owner or with root-equivalent group membership.
- The launcher configures the backend as recorded.
- Backend binaries and images are the ones reviewed.

**Residual risk**

- An undiscovered flaw in the host kernel or backend allows escape.
- Hardware side channels between tasks, and between a task and the host, remain. [gVisor](https://gvisor.dev/docs/architecture_guide/security/) and [Firecracker](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/prod-host-setup.md) both state that they cannot remove them.
- The host sees an opaque sandbox. Events reported from inside the Sentry or guest are weaker evidence than host observations.
- Memory can reach host swap or a crash dump unless the host prevents it.

### Linux candidates

| | gVisor `systrap` with a privileged helper | gVisor rootless | Firecracker with jailer | Cloud Hypervisor | libkrun |
| --- | --- | --- | --- | --- | --- |
| **Boundary the workload attacks** | Sentry, then the host kernel through a restricted set of system calls | The same, with weaker host restrictions | KVM and a small set of emulated devices, then a jailed VMM process | KVM and emulated devices, then a VMM with seccomp filters | KVM and emulated devices, then a VMM with whatever rights its host process holds |
| **Extra trusted components** | Root helper, gofer | Gofer, user namespace setup, `passt` if networked | Root jailer, guest kernel, guest init, image builder | Guest kernel, guest init, image builder. `virtiofsd` if directories are shared | Guest kernel library, guest init, zcage code that embeds the VMM |
| **Assumptions** | The helper exposes only the needed operations. The host device filter is enforced | The host permits unprivileged user namespaces. The device filter can be installed | Jailer inputs are not writable by unprivileged users. Each microVM has its own user ID. The host kernel is one the project validates | Seccomp stays at its default and Landlock is turned on. The API socket is private to the supervisor | zcage confines the VMM with namespaces, a separate identity and limits |
| **Residual risk: escape** | The boundary is software. A Sentry flaw exposes the permitted host system calls. A helper flaw exposes root | The Sentry and gofer can run with the owner's privileges, so an escape reaches the owner's files | A KVM flaw exposes the host kernel. A VMM flaw leaves a jailed, unprivileged process | A KVM flaw exposes the host kernel. A VMM flaw exposes what Landlock and the user ID allow, which may include the owner's files | A KVM flaw exposes the host kernel. A VMM flaw exposes everything the VMM can reach |
| **Residual risk: tampering by same-user processes** | Lower. The sandbox can run under another identity | High. Sandbox processes can belong to the owner | Lower with a dedicated user ID | High if the VMM runs as the owner | High if the VMM runs as the owner. Anyone who can open its optional control socket can run commands in the guest |
| **Residual risk: files** | `directfs` is on by default and gives the Sentry direct file access. Turning it off sends access through the gofer | The same | Inputs must be packed into images. The builder that reads host files becomes trusted | Images as for Firecracker. `virtiofsd` adds a host daemon that parses guest requests | The virtio-fs export is not a sandbox for the VMM |
| **Residual risk: network** | Turn networking off explicitly. The default is a sandboxed network, not none | A bare rootless `do` run without a supported `passt` switches to the host network with a warning. This would break [SEC-NET-001] | No device means no network. With a device, Firecracker does no filtering | No device means no network | Socket proxying uses the host's network and can reach host Unix sockets. It must stay off |
| **Residual risk: resources** | CPU, memory and disk I/O rely on host cgroups | Limits depend on which controllers are delegated. Disk I/O often is not | Disk I/O has a VMM limiter. Guest console and log volume must be bounded | Disk I/O has a VMM limiter | No disk I/O limiter was found |
| **Residual risk: ARM64 and x86-64** | Both are supported. System call coverage differs by CPU | The same | Host kernels and CPUs outside the validated list have no vendor assurance | Both are supported. Not checked on mixed-core ARM hosts | Both are supported. The 2.0 interface is new |
| **Downgrades to refuse** | Host networking, `--ignore-cgroups`, `--device-cgroup=best-effort` or `skip` | All of those, plus running at all when isolation is best effort | Running without the jailer or an equal, or with `--no-seccomp` | `--seccomp false`, `log` or `errno`, or Landlock missing | Socket proxying, or an unconfined VMM |

Sources: gVisor [security model](https://gvisor.dev/docs/architecture_guide/security/), [rootless guide](https://gvisor.dev/docs/user_guide/rootless/), [filesystem guide](https://gvisor.dev/docs/user_guide/filesystem/), [resource model](https://gvisor.dev/docs/architecture_guide/resources/) and [flags](https://github.com/google/gvisor/blob/master/runsc/config/flags.go). Firecracker [host setup](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/prod-host-setup.md), [design](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/design.md), [jailer](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/jailer.md) and [kernel policy](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/kernel-policy.md). Cloud Hypervisor [seccomp](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/seccomp.md), [Landlock](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/landlock.md), [virtio-fs](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/fs.md) and [I/O throttling](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/docs/io_throttling.md). libkrun [security model](https://github.com/libkrun/libkrun/blob/v2.0.0/docs/security-model.md). The comparisons of same-user tampering and of what an escape would reach are our reasoning from those documents.

**The choice made.** gVisor with a helper adds a root component and keeps the sandbox away from the owner's identity. An unprivileged microVM avoids root and adds a hardware boundary, but its host processes belong to the owner, so any same-user agent can interfere with them and an escape lands in the owner's account. A microVM under a dedicated user ID combines the benefits and needs privileged setup. The project owner chose gVisor with a small root helper on 22 December 2026. The [backend decision](decisions/0001-linux-backend.md) records it. `runsc` may also run as root, but only if it never opens task files as root. That condition is [met for the test-only helper](decisions/0001-linux-backend.md#what-is-shown-so-far) and not yet for the installed one.

In a microVM the non-root, capability and seccomp controls of [SEC-ISO-003] are applied by the guest kernel. They limit code inside the guest. They add nothing to the host boundary once the guest kernel is compromised.

### Process-count limit by backend

[SEC-RES-001] limits processes across the task and its descendants. Host counts do not establish that number. gVisor's documentation says processes in the sandbox [do not appear as host processes](https://gvisor.dev/docs/architecture_guide/resources/#processes), and a virtual machine's host threads follow its virtual CPUs and devices. A host `pids.max` still protects the host from the runtime or VMM. It is a second layer, not the workload limit.

| Backend | Trusted enforcement point | Component that sets the limit | Status |
| --- | --- | --- | --- |
| gVisor, both modes | The Sentry. Its source contains a [per-user process limit](https://github.com/google/gvisor/blob/master/pkg/sentry/kernel/task_start.go) and an [in-sandbox process controller](https://github.com/google/gvisor/blob/master/pkg/sentry/fsimpl/cgroupfs/pids.go) | Launcher, through the sandbox specification | Unresolved. The [default per-user limit is unlimited](https://github.com/google/gvisor/blob/master/runsc/boot/limits.go). This review did not test whether either mechanism covers all descendants or whether the workload can raise it |
| Firecracker, Cloud Hypervisor and libkrun | The guest kernel's process controller | zcage's guest init, before the first user instruction | Unresolved. zcage has to supply the guest init. A workload that compromises the guest kernel removes this limit, while the virtual machine's CPU and memory limits remain |
| macOS with a Linux guest | The guest kernel, as for the Linux microVMs | zcage's guest init | Unresolved until ZB-M5 |
| Windows guest | Not identified | Not identified | Unresolved until ZB-M5 |

Until the enforcement point for a backend is demonstrated, treat its process-count limit as unsupported. Preflight must report it as an unmet prerequisite under [SEC-PLAT-002], and the launch must be refused under [SEC-ISO-001] for any profile that requires it. A host process limit must not be reported as meeting it.

### macOS and Windows candidates for ZB-M5

Until ZB-M5 these hosts run policy and refusal checks only. Assess each one again before claiming support.

| Candidate | Assumptions | Residual risk |
| --- | --- | --- |
| macOS, Linux guest under [Virtualization.framework](https://developer.apple.com/documentation/virtualization) | The framework, hypervisor and macOS kernel isolate the guest. Only configured devices exist. Shares are marked [read-only](https://developer.apple.com/documentation/virtualization/vzshareddirectory/isreadonly) | The framework is closed source, so assurance rests on the vendor. The virtual machine is started by the owner's process. Native macOS tools are not covered by a Linux guest. Disk I/O limits are unconfirmed |
| Windows, guest under Hyper-V through the [Host Compute System](https://learn.microsoft.com/en-us/virtualization/api/hcs/overview) | Hyper-V isolates the guest. zcage prepares storage and network itself | The platform is closed source. The privileges needed to create guests are unconfirmed and may add a privileged helper. Path, volume and handle rules differ from Linux: [SEC-PLAT-004] |
| Windows Sandbox | The owner accepts one instance at a time on supported editions | [Networking, clipboard sharing and audio input are on by default](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file). Commands run as an administrator inside the guest, which conflicts with non-root execution. A poor fit for [SEC-ISO-003] and [SEC-ISO-004] |
| OS-native process sandboxes on either host | Not a candidate. [SEC-ISO-001] requires a microVM or evaluated gVisor | They share the host kernel. They can add a layer around a VMM but cannot replace it |

## Gaps

The first 41 requirements did not fully cover these threats. Each entry names what covers it now and what remains. The controls are planned, and none has been implemented or tested. The [requirements](requirements.md#threat-model-gaps) hold the same list in short form.

### GAP-01

**Policy origin and storage.** [SEC-POL-001] says host-selected without saying who may write policy, where it lives or who may choose a profile.

- **Covered by:** [SEC-POL-004], from ZB-M1. The project owner decided on 22 December 2026 that only the owner may set policy and choose a profile. Callers and repositories may only narrow access.
- **What remains:** On a shared user ID, an unconfined agent can still edit a file that the owner can write. A strong guarantee needs a separate identity.

### GAP-02

**Policy rollback.** An older, looser policy could be restored.

- **Covered by:** [SEC-POL-004], which records a content digest from ZB-M1 and refuses an older revision from ZB-M3 unless the owner confirms it.
- **What remains:** Rollback is not refused before ZB-M3.

### GAP-03

**Telling the owner from the owner's agent.** [SEC-AUTH-002] and [SEC-HITL-001] require an authenticated caller and an authenticated human. A user ID establishes neither when agents share it.

- **Covered by:** [SEC-HITL-003] and a stronger ZB-M3 check for [SEC-HITL-001]. A same-user process must not be able to answer an approval. An approval counts only if an enrolled key signed it, such a process cannot enrol a key alone, and the approval service and its keys sit under a separate identity.
- **What remains:** The project owner decided on 23 December 2026 that zcage refuses these actions at first and gets its own way to approve at ZB-M5. Approvals do not work until ZB-M5 or a supported device. Where a platform cannot keep a same-user process out, approvals are unsupported there. Audit attribution stops at the user ID.

### GAP-04

**Safe display of workload content.** Workload text appears in the terminal, approval prompt, patch view and evidence viewer.

- **Covered by:** [SEC-OUT-002], for the terminal at ZB-M1, the patch view at ZB-M2, and approvals and evidence at ZB-M3.
- **What remains:** Readable text can still mislead. Text opened in other tools is not covered.

### GAP-05

**Privileged helper.** The chosen Linux backend starts through a root helper, the most sensitive component in zcage.

- **Covered by:** [SEC-ISO-005], from ZB-M1. The project owner decided on 22 December 2026 that zcage may use root at run time through a small helper.
- **What remains:** A flaw in the helper gives root. The owner allows gVisor's `runsc` to run as root as well, but only if it never opens task files as root, and a trial must prove that. It is [met for the test-only helper](decisions/0001-linux-backend.md#what-is-shown-so-far) at the two commits that were judged, within named limits. **It is not yet met for the installed helper**, and the [backend decision](decisions/0001-linux-backend.md#blocking-gap-runtime-and-gofer-privileges) treats it as blocking. Without a user namespace, the file server would open task files as root, which [SEC-ISO-005] forbids. With one, `runsc` can still open a mount source as root when the file server cannot read it.

### GAP-06

**Audit volume.** [SEC-AUD-005] blocks new effects when audit fails, so one task that fills the store could stop the rest.

- **Covered by:** [SEC-RES-004], from ZB-M1, with an audit quota per task and reserved space for containment events.
- **What remains:** None identified.

### GAP-07

**Evidence on a single-user host.** [SEC-AUD-004] requires a separate identity without saying what that means on a desktop. Sequence numbers alone cannot show that the newest records are missing.

- **Covered by:** [SEC-AUD-008] for missing records, and a stronger check for [SEC-AUD-004] that the owner's ordinary identity cannot alter evidence. Both at ZB-M1.
- **What remains:** Root and equivalent users can alter evidence. The result must list them for each platform.

### GAP-08

**Artifact origin.** [SEC-PLAT-003] binds artifacts to an architecture only.

- **Covered by:** [SEC-GOV-005], from ZB-M1, with a reviewed list of digest, publisher and version, and provenance for zcage's own releases.
- **What remains:** A publisher can ship a flawed artifact that passes review.

### GAP-09

**Integrity of proof evidence.** Whoever can change the proof workflow can change what a passing result means.

- **Covered by:** [SEC-GOV-004]. At ZB-M0 every change to a proof file has the proof owner's recorded approval, and the project owner looks over the full list. GitHub must enforce the proof owner's approval before the first public release, which includes a preview. That check is at ZB-M1. The proof owner is the project's independent reviewer at ZB-M0 and the project owner from the first public release.
- **What remains:** The independent reviewer was designated on 22 December 2026, after the earlier approvals were given. The reviewer is independent by role but shares the authors' login, so GitHub cannot tell their approvals apart. Since 22 December 2026 the proof check must pass before a change reaches `main`, with no bypass. Review is not enforced, so a pull request can still change the check that judges it. **Until GitHub enforces the approval, review can catch a weakened proof check, but nothing technically prevents one from being merged.** Agents work under the owner's login and have the owner's GitHub access. Any of them could merge a change or switch the protection off. A separate GitHub account for the agents would not fix this alone, because they could still use the owner's credentials to approve. They have to be separated from those credentials. How to do that is an [open decision](#open-decisions). Repository administrators, who can change these settings, and the CI provider stay trusted.

### GAP-10

**From decision to enforcement.** The architecture says every invocation uses the same decision code. A proof of that code does not show that it is used.

- **Covered by:** [SEC-AUTH-005], for the grant type at ZB-M0 and the integration check at ZB-M1.
- **What remains:** Callers remain unproved. The helper runs in another process and cannot receive a grant, so it must trust the launcher's instructions.

### GAP-11

**Side channels between tasks.** [SEC-ISO-004] does not mention them.

- **Covered by:** Accepted as residual risk. The ZB-M1 result for [SEC-ISO-004] must publish it, with the host settings that reduce it.
- **What remains:** Hardware side channels between tasks. Do not run tasks that must not share hardware at the same time on one host.

### GAP-12

**Limits across tasks and shared services.** Resource requirements such as [SEC-RES-001] apply per task.

- **Covered by:** [SEC-RES-004], for host capacity and input sizes at ZB-M1, and for broker rates and pending approvals at ZB-M3.
- **What remains:** None identified.

### GAP-13

**Evidence for resource identity before ZB-M5.** [SEC-PLAT-004] requires grants to bind to the resource actually opened. Its first planned demonstration was ZB-M5, while Linux inputs ship at ZB-M1.

- **Covered by:** The Linux checks for [SEC-PLAT-004] now run at ZB-M1. This was a gap in evidence timing, so it has no new requirement.
- **What remains:** macOS and Windows are checked at ZB-M5.

### GAP-14

**Host clock.** Expiry under [SEC-AUTH-004] depends on time supplied by the host. Setting the clock back could extend a grant.

- **Covered by:** A stronger ZB-M3 check for [SEC-AUTH-004]. Expired access must stay denied when the clock moves back during a session.
- **What remains:** Clock accuracy when a session starts is an assumption.

### GAP-15

**Content that runs after acceptance.** Accepted files such as hooks, build scripts, editor tasks and CI definitions run later with the owner's authority.

- **Covered by:** [SEC-OUT-003], from ZB-M2, which shows them separately before acceptance.
- **What remains:** They run outside zcage, and no list of such files is complete. Build accepted changes inside zcage first.

### GAP-16

**Response to backend flaws.** A backend version can be found vulnerable after it was reviewed.

- **Covered by:** [SEC-GOV-005], from ZB-M1, which refuses withdrawn versions and those below a minimum. A stronger ZB-M6 check for [SEC-GOV-003] withdraws the claims that depend on them.
- **What remains:** Flaws nobody has reported. No requirement says how quickly a version must be withdrawn.

### GAP-17

**Checks that run beside patched code.** [SEC-VER-001] separates the verifier from the builder. The verifier still executes the patch, so patched code can affect a result produced in the same process or sandbox.

- **Covered by:** A stronger ZB-M4 check for [SEC-VER-001]. A forged report or an early exit must not yield a pass.
- **What remains:** A pass assumes that the patch did not defeat the check from inside. Each result must say so.

## Open decisions

| Decision | Effect on this model |
| --- | --- |
| How are agents separated from the owner's GitHub credentials? | GitHub cannot enforce the proof owner's approval until they are. Needed before the first public release. See [GAP-09] |

Answered on 22 December 2026:

| Decision | Answer |
| --- | --- |
| May zcage require root on the host? | Yes, at run time, through a small helper. The owner also approved a trial as root on disposable GitHub machines only, which [has run](decisions/0001-trial-results.md). See the [backend decision](decisions/0001-linux-backend.md) |
| May gVisor's `runsc` run as root as well as the helper? | Only if it never opens task files as root, and a trial must prove that. [Met for the test-only helper only](decisions/0001-linux-backend.md#what-is-shown-so-far). In the [trial](decisions/0001-trial-results.md), `runsc` opened some original inputs as root. The owner chose to give the sandbox copies, and the installed helper still has to meet the condition in its own tests. See [GAP-05] |
| Who may set policy and choose a profile? | Only the owner. Callers and repositories may only narrow access. See [SEC-POL-004] |
| How is a policy that contains an unknown right treated? | It is rejected whole. The loader refuses it, and the core denies every request under it. See the [decision contract](design/decision-contract.md#tightening-a-policy) |
| Must the proof check pass before a change reaches `main`? | Yes, with no bypass for administrators. Independent review is not enforced yet. See [GAP-09] |
| When must GitHub enforce the proof owner's approval? | Before the first public release, no longer at ZB-M0. Until then each approval is recorded, and the owner looks over the list of proof-file changes before ZB-M0 closes. See [SEC-GOV-004] |
| Who is the proof owner? | The project's independent reviewer for ZB-M0, and the project owner from the first public release. See [GAP-09] |

Answered on 23 December 2026:

| Decision | Answer |
| --- | --- |
| How is an action that needs an approval handled before zcage can check one from a person? | It is refused. zcage gets its own way to approve at ZB-M5. See [SEC-HITL-003] |

## Keeping this current

Review this document when a boundary, backend, privileged component or external service is added, and at each milestone. Update the affected STRIDE table, the failure table and the backend section together. Record the reviewed revision in the [verification matrix](verification-matrix.md#zb-m0) after review.

[SEC-GOV-001]: requirements.md#sec-gov-001
[SEC-GOV-002]: requirements.md#sec-gov-002
[SEC-GOV-003]: requirements.md#sec-gov-003
[SEC-GOV-004]: requirements.md#sec-gov-004
[SEC-GOV-005]: requirements.md#sec-gov-005
[SEC-GOV-006]: requirements.md#sec-gov-006
[SEC-POL-001]: requirements.md#sec-pol-001
[SEC-POL-002]: requirements.md#sec-pol-002
[SEC-POL-003]: requirements.md#sec-pol-003
[SEC-POL-004]: requirements.md#sec-pol-004
[SEC-CFG-001]: requirements.md#sec-cfg-001
[SEC-CFG-002]: requirements.md#sec-cfg-002
[SEC-AUTH-001]: requirements.md#sec-auth-001
[SEC-AUTH-002]: requirements.md#sec-auth-002
[SEC-AUTH-003]: requirements.md#sec-auth-003
[SEC-AUTH-004]: requirements.md#sec-auth-004
[SEC-AUTH-005]: requirements.md#sec-auth-005
[SEC-ISO-001]: requirements.md#sec-iso-001
[SEC-ISO-002]: requirements.md#sec-iso-002
[SEC-ISO-003]: requirements.md#sec-iso-003
[SEC-ISO-004]: requirements.md#sec-iso-004
[SEC-ISO-005]: requirements.md#sec-iso-005
[SEC-FS-001]: requirements.md#sec-fs-001
[SEC-FS-002]: requirements.md#sec-fs-002
[SEC-FS-003]: requirements.md#sec-fs-003
[SEC-NET-001]: requirements.md#sec-net-001
[SEC-NET-002]: requirements.md#sec-net-002
[SEC-FLOW-001]: requirements.md#sec-flow-001
[SEC-FLOW-002]: requirements.md#sec-flow-002
[SEC-CRED-001]: requirements.md#sec-cred-001
[SEC-RES-001]: requirements.md#sec-res-001
[SEC-RES-002]: requirements.md#sec-res-002
[SEC-RES-003]: requirements.md#sec-res-003
[SEC-RES-004]: requirements.md#sec-res-004
[SEC-AUD-001]: requirements.md#sec-aud-001
[SEC-AUD-002]: requirements.md#sec-aud-002
[SEC-AUD-003]: requirements.md#sec-aud-003
[SEC-AUD-004]: requirements.md#sec-aud-004
[SEC-AUD-005]: requirements.md#sec-aud-005
[SEC-AUD-006]: requirements.md#sec-aud-006
[SEC-AUD-007]: requirements.md#sec-aud-007
[SEC-AUD-008]: requirements.md#sec-aud-008
[SEC-HITL-001]: requirements.md#sec-hitl-001
[SEC-HITL-002]: requirements.md#sec-hitl-002
[SEC-HITL-003]: requirements.md#sec-hitl-003
[SEC-OUT-001]: requirements.md#sec-out-001
[SEC-OUT-002]: requirements.md#sec-out-002
[SEC-OUT-003]: requirements.md#sec-out-003
[SEC-VER-001]: requirements.md#sec-ver-001
[SEC-VER-002]: requirements.md#sec-ver-002
[SEC-PLAT-001]: requirements.md#sec-plat-001
[SEC-PLAT-002]: requirements.md#sec-plat-002
[SEC-PLAT-003]: requirements.md#sec-plat-003
[SEC-PLAT-004]: requirements.md#sec-plat-004
[SEC-PLAT-005]: requirements.md#sec-plat-005
[SEC-PLAT-006]: requirements.md#sec-plat-006
[SEC-PLAT-007]: requirements.md#sec-plat-007
[GAP-01]: #gap-01
[GAP-02]: #gap-02
[GAP-03]: #gap-03
[GAP-04]: #gap-04
[GAP-05]: #gap-05
[GAP-06]: #gap-06
[GAP-07]: #gap-07
[GAP-08]: #gap-08
[GAP-09]: #gap-09
[GAP-10]: #gap-10
[GAP-11]: #gap-11
[GAP-12]: #gap-12
[GAP-13]: #gap-13
[GAP-14]: #gap-14
[GAP-15]: #gap-15
[GAP-16]: #gap-16
[GAP-17]: #gap-17

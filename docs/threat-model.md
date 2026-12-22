# zcage threat model

**22 December 2026 · Design review for ZB-M0 · No control described here has been implemented or tested**

[Architecture](architecture.md) · [Requirements](requirements.md) · [Verification matrix](verification-matrix.md) · [Milestones](milestones.md)

This document answers [SEC-GOV-001]. It names what zcage protects, where trust changes hands, which component would have to fail for each guarantee to break, and what stays exposed on each candidate backend.

A SEC link in a mitigation column means the requirement calls for that control. It does not mean the control exists. Where no requirement covers a threat, the entry links to a [gap](#gaps). Threats are described at the level needed to choose controls.

## Main findings

1. **zcage confines the workload. It does not confine its caller.** An agent running as the owner on the host can run a command without zcage, change zcage's inputs or stop it. Confinement holds only for code started inside a sandbox. See [host processes able to bypass zcage](#host-processes-able-to-bypass-zcage).
2. **Every isolation guarantee depends on the host kernel and the CPU.** The backends differ in how much of the host kernel the workload can reach and through which component.
3. **A proof covers the decision only.** It does not show that the caller passed the right resource, that enforcement used the answer or that the CI job reporting the proof was honest. See [GAP-09] and [GAP-10].
4. **Workload output is an attack path.** It reaches the owner's terminal, the approval prompt and the reviewer. No current requirement covers how it is displayed. See [GAP-04].
5. **Accepted changes run with the owner's authority.** Isolation ends when the owner accepts a patch and builds it outside zcage. See [GAP-15].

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
| Policy | Only an authorized author can set or loosen it | [SEC-POL-001], [GAP-01], [GAP-02] |
| Grants and workload identity | They are issued by the host and cannot be forged or widened | [SEC-AUTH-001], [SEC-AUTH-002], [SEC-AUTH-003] |
| Owner's decisions | An approval reflects what the owner saw and meant | [SEC-HITL-001], [SEC-HITL-002], [GAP-03], [GAP-04] |
| Audit evidence | It is complete for mediated actions, attributed and tamper-resistant | [SEC-AUD-002], [SEC-AUD-003], [SEC-AUD-004] |
| Other tasks | They are not readable, writable or starved by a peer | [SEC-ISO-004], [SEC-RES-001], [GAP-12] |
| Compute, storage and spending | Use stays within the reserved limits | [SEC-RES-001], [SEC-RES-002], [SEC-RES-003] |
| zcage releases and proof evidence | They come from reviewed source and an honest build | [SEC-GOV-003], [GAP-08], [GAP-09] |

## Which failure breaks each guarantee

A guarantee holds only while every component in the second column behaves correctly. The host kernel, CPU and firmware belong in every row and are listed only where they are the direct enforcement point.

| Guarantee | Components whose failure breaks it | Requirements |
| --- | --- | --- |
| For a live authorized parent and a resolved resource, a child receives exactly the rights that are requested, delegable by the parent and allowed by policy. An inactive parent yields no grant | Policy core. Also the caller that supplies the request, parent, liveness inputs, policy and resource, and the Verus, solver and Rust compiler versions behind the proof | [SEC-AUTH-001], [SEC-POL-002], [SEC-PLAT-001] |
| Only authorized policy is used | Policy store permissions, policy loader and the launcher's choice of source | [SEC-POL-001] |
| The proved decision is the one enforced | Launcher, brokers and resource resolver. No proof covers this link | [GAP-10], [SEC-POL-003] |
| A grant refers to the resource actually opened | Resource resolver and mount manager | [SEC-PLAT-004], [GAP-13] |
| A workload identity is genuine | Session supervisor and the host mechanism that identifies the caller | [SEC-AUTH-002] |
| Rights end at expiry or revocation | Host clock, revocation manager, and the broker or backend holding any open access | [SEC-AUTH-003], [SEC-AUTH-004], [GAP-14] |
| The workload cannot act on the host | Backend boundary (Sentry and gofer, or VMM and KVM), host kernel and the launcher's configuration of both. Also the privileged helper where one is used | [SEC-ISO-001], [SEC-ISO-002] |
| User code runs without privilege inside the sandbox | gVisor Sentry, or the guest kernel and guest init in a microVM | [SEC-ISO-003] |
| Tasks cannot reach each other | Sandbox supervisor, backend boundary and host kernel. CPU for side channels | [SEC-ISO-004], [GAP-11] |
| Inputs stay unchanged and scratch stays private | Mount manager, plus the gofer, block device or file-sharing daemon that serves the files | [SEC-FS-001], [SEC-FS-003] |
| Task-local state is destroyed when the task ends, however it ends. Explicitly exported artifacts and protected audit evidence are kept | Lifecycle supervisor, including its reconciliation after a host restart, and host storage | [SEC-FS-002] |
| No unmediated network traffic leaves | Launcher's network configuration, the backend and any host channel offered to the guest | [SEC-NET-001] |
| Mediated traffic goes only to approved services | Egress gateway and its name resolution | [SEC-NET-002] |
| Data leaves only for approved purposes | Data policy broker, the source classification it is given and the owner's permission | [SEC-FLOW-001] |
| Host credentials and brokered secrets stay out of the sandbox. A secret inside a selected input is not covered | Launcher's allowlist and credential broker | [SEC-ISO-002], [SEC-CRED-001] |
| CPU, memory, disk I/O and storage stay within the task's limits | Host cgroup controllers or VMM limiters, the mount manager for storage size, and the launcher that configures them | [SEC-RES-001], [SEC-FS-001] |
| The number of processes across the task and its descendants stays within its limit | gVisor: the Sentry and the launcher that sets its limit. MicroVM: the guest kernel and the guest init that sets its limit. A host cgroup alone cannot enforce this. [Unresolved for every backend](#process-count-limit-by-backend) | [SEC-RES-001], [SEC-PLAT-002] |
| Wall time and output stay within limits, and descendants stop with the task | Host watchdog and the backend's teardown | [SEC-RES-002] |
| Inference, financial and delegation budgets are not overcommitted | Budget broker | [SEC-RES-003] |
| The record of mediated actions is trustworthy | Execution observer, audit collector, audit writer and the identity that owns the store | [SEC-AUD-001], [SEC-AUD-002], [SEC-AUD-003], [SEC-AUD-004], [SEC-AUD-007] |
| No launch or external action starts before its intent record is durably acknowledged. This does not cover what the workload does inside the sandbox | Admission controller and audit store | [SEC-AUD-005] |
| Sensitive evidence stays confidential | Evidence store, its key management and redaction | [SEC-AUD-006] |
| Publishing, pushing code, external messages, production changes and financial commitments need an authenticated human decision | Approval service, the display that shows the request and authorization broker | [SEC-HITL-001], [SEC-HITL-002] |
| Only reviewed output changes the checkout | Artifact exporter and acceptance controller | [SEC-OUT-001], [SEC-VER-002] |
| A verification result is independent | Independent verifier, its check definitions and its own sandbox | [SEC-VER-001] |
| Unsupported guarantees are refused | Backend preflight, backend selector and the conformance suite | [SEC-ISO-001], [SEC-PLAT-002], [SEC-PLAT-003], [SEC-PLAT-005], [SEC-GOV-002] |
| Published claims match the evidence | Release engineering, CI and the reviewers | [SEC-GOV-003], [GAP-09] |

## Host processes able to bypass zcage

zcage does not defend against these processes. They are part of the trusted base whether or not the owner thinks of them that way.

| Process or access | What it can do to zcage | Consequence |
| --- | --- | --- |
| Root, or a process with equivalent capabilities | Read or change any policy, sandbox, evidence or binary | Trusted without limit |
| Member of the `docker` group, or of any group that controls a root daemon | Docker's documentation says the group [grants root-level privileges](https://docs.docker.com/engine/install/linux-postinstall/). Treat it as root | Trusted without limit. A separate audit identity gives no protection from it |
| Any process running as the owner. Examples are agent harnesses, tool servers, editors and their extensions, terminal multiplexers, package scripts run outside zcage and user services | Run commands without zcage. Change source before it is snapshotted. Change any policy, binary or evidence the owner can write. Launch tasks as the owner. Signal or connect to sandbox processes running as the owner. Drive the owner's terminal, including an approval prompt shown there | zcage cannot tell this process from the owner by user ID. See [GAP-01], [GAP-03] and [GAP-07] |
| Process with access to a sandbox's control socket | Reconfigure or stop the sandbox. With some backends, run commands inside it | Restrict the socket to the supervisor's identity |
| Member of the `kvm` group | Create virtual machines and exercise the host's KVM code. This alone gives no access to another process's virtual machine | Widens the reachable kernel surface. Give it only to the identity that runs the VMM |
| zcage's privileged helper, where the backend needs one | Everything root can do, if its interface is flawed | Part of the trusted base. See [GAP-05] |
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
| T | The caller changes the command, inputs or profile between checking and launch | [SEC-ISO-002] starts from an explicit allowlist. [SEC-FS-003] uses an identified snapshot from ZB-M2 | Until the resolver holds what it checked, inputs can change underneath it: [GAP-13] |
| R | The owner cannot tell which agent asked for a run | [SEC-AUD-002] and [SEC-AUD-003] record the trusted identity and each launch | Attribution stops at the user ID when callers share one: [GAP-03] |
| I | The caller passes a secret in the environment, arguments or inputs | [SEC-ISO-002] excludes unlisted environment and handles. [SEC-AUD-006] keeps credentials out of evidence | zcage cannot recognise every secret inside a selected input or argument |
| D | The caller starts many tasks and exhausts the host | [SEC-RES-001] and [SEC-RES-002] bound each task | No limit covers all tasks together: [GAP-12] |
| E | The caller selects a looser profile than the owner intended | [SEC-POL-001] accepts only host-selected policy | Who counts as the host is undecided: [GAP-01] |

### TB2: Policy author to policy store and loader

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | A policy file in the repository is taken for the owner's policy | [SEC-POL-001] lets workload input narrow access only | No text says where policy lives or how its origin is established: [GAP-01] |
| T | Someone edits the stored policy, or restores an older and looser version | [SEC-POL-001] requires versioned policy and rejects malformed rules | Store permissions and rollback are uncovered: [GAP-01], [GAP-02] |
| R | A run cannot be tied to the policy text that allowed it | [SEC-AUD-002] records the policy revision | The revision identifies the text only if it is a content digest: [GAP-02] |
| I | Policy reveals internal hosts, paths or project names to the workload | [SEC-ISO-002] excludes host files that were not selected | Refusal reasons shown to a workload can still reveal some policy. Keep them coarse |
| D | A malformed or very large policy stops every launch | [SEC-POL-001] rejects it before launch. Refusal is the safe result | The owner loses service until the policy is fixed. No size limit is specified: [GAP-12] |
| E | An unknown or misspelt rule is read as permission | [SEC-POL-002] denies unknown rights and failed evaluations | Handling of a whole policy that contains an unknown right awaits an owner decision. Both options deny the unknown right |

### TB3: Enforcement code to policy core

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | The caller presents a parent or task identity that it did not verify | [SEC-AUTH-002] issues identities on the host. [SEC-AUTH-003] scopes each grant to one | The core trusts the identities it receives. This is an assumption of the proof |
| T | The caller mixes one resource's rights with another's policy, or alters a grant after the decision | [SEC-AUTH-001] decides for one resolved resource. [SEC-PLAT-001] requires an explicit interface | No requirement stops enforcement code from building its own grant: [GAP-10] |
| R | A decision is applied but never recorded | [SEC-AUD-003] records every authorization decision | The core performs no I/O, so its caller must make the record |
| I | Not applicable. The core returns a decision to trusted host code and has no other output. Disclosure through refusal text is covered in TB2 | Not needed | None at this boundary |
| D | A request with very many entries makes decisions slow | [SEC-AUTH-001] is planned over a finite set of rights | Input size limits belong to the caller and are unspecified: [GAP-12] |
| E | An expired parent, unproved path or skipped check yields a grant | [SEC-AUTH-001] denies inactive parents. [SEC-POL-002] denies failed evaluations. [SEC-POL-003] extends the proof | Liveness depends on the host clock: [GAP-14]. Callers are unproved: [GAP-10] |

### TB4: Supervisor to isolation backend

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | Another local process poses as the supervisor to the helper or control socket | [SEC-ISO-002] keeps control sockets out of the sandbox | No requirement authenticates host-side callers of the helper: [GAP-05] |
| T | A backend path, image or configuration is replaced before use | [SEC-PLAT-003] binds artifacts to the architecture | Binding to a digest and publisher is uncovered: [GAP-08]. So is write access to the helper's inputs: [GAP-05] |
| R | The backend runs with settings different from those recorded | [SEC-PLAT-002] determines effective capabilities before launch. [SEC-AUD-003] records the launch | Record the effective backend configuration, not the requested one |
| I | Backend logs, crash dumps or state files expose task data on the host | [SEC-FS-002] destroys task-local state. [SEC-AUD-006] keeps payloads out of telemetry | Core dumps, swap and backend debug logs need explicit handling per backend |
| D | The helper or runtime hangs and holds resources | [SEC-RES-002] enforces time limits outside the task. [SEC-FS-002] reconciles interrupted teardown | A helper failure can stop all launches. Refuse, never fall back |
| E | The helper performs a root operation outside its purpose, or a missing facility leads to a weaker mode | [SEC-ISO-001] forbids fallback. [SEC-PLAT-002] refuses with the unmet prerequisite | The helper's interface has no requirement: [GAP-05] |

### TB5: Workload to host

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | The workload claims another task's identity or the owner's role | [SEC-AUTH-002] ignores workload claims | None beyond supervisor failure |
| T | The workload changes source, host files or its own limits | [SEC-FS-001] makes inputs read-only. [SEC-ISO-001] and [SEC-ISO-003] confine the code | A flaw in the backend or host kernel defeats this. See [backends](#residual-risk-and-assumptions-by-backend) |
| R | The workload hides what it did inside the sandbox | [SEC-AUD-003] requires gaps in guest visibility to be declared | The host sees mediated operations only. Complete guest history is not claimed |
| I | The workload reads host credentials, devices or unselected files | [SEC-ISO-002] and [SEC-FS-001] expose selected items only. [SEC-NET-001] removes the direct way out | Anything selected as input must be treated as readable by the workload |
| D | The workload exhausts CPU, memory, processes, disk, output or time | [SEC-RES-001] and [SEC-RES-002] | Host limits do not bound the number of workload processes. See the [process-count limit](#process-count-limit-by-backend). Disk I/O enforcement varies by [backend](#linux-candidates) |
| E | The workload escapes through the kernel, Sentry, VMM or an inherited handle | [SEC-ISO-001], [SEC-ISO-002] and [SEC-ISO-003] | One undiscovered escape is enough. Patch speed matters: [GAP-16] |

### TB6: Task to task

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | One task presents another's grant or identity | [SEC-AUTH-002] issues identities on the host. [SEC-AUTH-003] scopes grants to one sandbox | Proof of this property is due at ZB-M6 under [SEC-POL-003] |
| T | One task alters another's scratch, cache or input | [SEC-ISO-004] isolates storage and control channels. [SEC-FS-003] gives each a private workspace | A shared writable dependency cache would break this. Share only read-only, digest-checked content |
| R | Actions are credited to the wrong task | [SEC-AUD-002] adds trusted identities and correlation IDs | None beyond collector failure |
| I | One task infers another's data through shared hardware or caches, or finds leftovers from an earlier task | [SEC-ISO-004] isolates memory and storage. [SEC-FS-002] destroys task state | Hardware side channels and timing of shared caches remain: [GAP-11] |
| D | One task starves another of host capacity, broker time or audit space | [SEC-RES-001] bounds each task | Shared services have no fair-share limit: [GAP-06], [GAP-12] |
| E | A task gains a peer's rights through delegation or a shared broker | [SEC-AUTH-001] and [SEC-AUTH-003] bound delegation | A broker that confuses two sessions breaks this. Test with concurrent tasks |

### TB7: Workload to external service

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | A destination is impersonated through name resolution or a redirect | [SEC-NET-002] authorizes the resolved address and each redirect | Server identity rests on the transport's certificate checks and the host's trust store |
| T | A request changes after approval, or a response carries instructions to the agent | [SEC-HITL-002] binds approval to an immutable payload | Hostile responses can steer the agent. It still holds only the task's authority |
| R | An external effect cannot be reconstructed | [SEC-AUD-005] requires a durable intent record first. [SEC-AUD-007] records the mediated call | An interrupted call can end as unresolved. Report it as unknown |
| I | Source leaves inside a permitted request | [SEC-FLOW-001] authorizes data, destination and purpose together. [SEC-CRED-001] keeps secrets with the broker | An authorized destination receives whatever the workload could read. Request timing and size can also carry data |
| D | The workload spends the budget or floods a service in the owner's name | [SEC-RES-003] reserves budget before dispatch | Request rate across tasks is uncovered: [GAP-12] |
| E | A broker is led to use its own authority for an unapproved operation | [SEC-AUTH-003] rechecks authority at use. [SEC-CRED-001] uses scoped credentials. [SEC-NET-002] denies internal addresses | A broker flaw exposes the credentials it holds. Keep each broker's credentials narrow |

### TB8: Workload output to the owner's terminal and approval prompt

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | Workload text imitates a zcage message or an approval prompt | [SEC-HITL-001] takes decisions outside the workload | Nothing separates workload text from zcage text on screen: [GAP-04] |
| T | Control sequences or misleading characters change what the owner sees | [SEC-OUT-001] treats output as inert data on export | Display is not export: [GAP-04]. The same risk applies to audit and patch viewers |
| R | The owner cannot show what was on screen when approving | [SEC-HITL-002] binds approval to the payload | Record the rendered request with the approval: [GAP-04] |
| I | Output displays secrets, or makes the terminal or viewer fetch a remote address | [SEC-ISO-002] and [SEC-CRED-001] keep secrets out of the workload | Links and embedded content are uncovered: [GAP-04]. Selected source can still appear on a shared screen |
| D | Output floods the terminal, or repeated prompts wear the owner down | [SEC-RES-002] caps output | No limit on approval requests: [GAP-12] |
| E | The owner approves something other than what is carried out | [SEC-HITL-001] shows the exact target and action. [SEC-HITL-002] rejects changed requests | Depends on a faithful display: [GAP-04]. A same-user process can answer a terminal prompt: [GAP-03] |

### TB9: Builder to verifier and checkout

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | The builder's report is taken for an independent result | [SEC-VER-001] requires a separate isolation domain and independent checks | The patched code can influence a check that runs beside it: [GAP-17] |
| T | The patch changes after review, or writes outside the approved paths | [SEC-VER-002] binds acceptance to base, patch and checks. [SEC-OUT-001] validates paths and types | None beyond exporter or controller failure |
| R | It is unclear which revision was checked or accepted | [SEC-VER-001] records base, patch, environment and outcome outside the builder | None beyond audit failure |
| I | The patch or an artifact carries data from the sandbox to a public place | [SEC-FLOW-001] treats all readable data as potentially present in output | A human reviewer may miss encoded data. Publishing remains a separate approval under [SEC-HITL-001] |
| D | A very large artifact or endless check stalls verification | [SEC-OUT-001] checks sizes. [SEC-RES-002] applies to the verifier's sandbox too | None beyond verifier capacity |
| E | Accepted content runs later with the owner's authority | [SEC-OUT-001] requires explicit acceptance | Hooks, build scripts, editor tasks and CI definitions run outside zcage after acceptance: [GAP-15] |

### TB10: Observer to evidence store

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | A workload statement is stored as an observed fact | [SEC-AUD-001] requires provenance. [SEC-AUD-002] keeps reported intent separate | None beyond collector failure |
| T | Records are changed, deleted or cut off at the end | [SEC-AUD-004] uses append-only storage under a separate identity and exposes sequence gaps | A missing tail shows no gap: [GAP-07]. Root can still change the store |
| R | An action happens with no record, or a missing outcome is read as success | [SEC-AUD-003] and [SEC-AUD-005]. Missing evidence is explicit under [SEC-AUD-001] | Observation inside the guest is limited by backend |
| I | Evidence exposes source, prompts or credentials | [SEC-AUD-006] protects, redacts and expires records | Redaction of secrets in free text is best effort |
| D | One task fills the store, and audit failure then blocks every task | [SEC-AUD-005] keeps containment available during audit failure | The fail-closed rule becomes a way to stop other tasks: [GAP-06] |
| E | Crafted event content attacks the collector or an evidence viewer | [SEC-AUD-001] fixes the schema. [SEC-AUD-004] uses a separate identity | Viewers need the same safe display as terminals: [GAP-04] |

### TB11: Supply chain to zcage release

| STRIDE | Threat | Mitigation | Gap or residual risk |
| --- | --- | --- | --- |
| S | A guest image, backend binary or zcage download comes from someone other than its publisher | [SEC-PLAT-003] binds artifacts to the architecture | Publisher and digest are uncovered: [GAP-08] |
| T | A dependency, compiler, verifier or CI action is altered. A contributor weakens the specification or the proof job | [SEC-GOV-003] requires independently reviewed evidence | The proof workflow, required-proof list and assumption list need protected review: [GAP-09] |
| R | A published claim cannot be traced to a source revision and tool version | [SEC-GOV-003] requires evidence by requirement and release | CI logs expire. Keep the evidence with the release: [GAP-09] |
| I | A CI job exposes a release or repository credential to untrusted code | None. No requirement covers it | Job permissions and secret access: [GAP-09] |
| D | An upstream artifact disappears or a hosted runner is unavailable | [SEC-GOV-003] blocks a claim when evidence is missing or stale | Releases can stall. A missing result stays pending |
| E | Code that passes the proof job is not the code released, or the job passes without checking it | [SEC-GOV-003] and [SEC-POL-003] | A green job is only as good as its definition: [GAP-09] |

## Misuse cases

| Case | Boundary | Expected result | What remains |
| --- | --- | --- | --- |
| A build script searches for the owner's credentials | TB5 | None are present in the sandbox. [SEC-ISO-002] | Secrets inside selected source |
| A repository ships a policy that grants itself network access | TB2 | The file cannot widen access. [SEC-POL-001] | Needs the origin rule in [GAP-01] |
| An unconfined agent asks for a looser profile, then approves its own request | TB1, TB8 | The profile stays under the owner's ceiling and the approval needs the owner | Not enforceable on a shared user ID until [GAP-01] and [GAP-03] close |
| An unconfined agent runs the command without zcage | Outside | zcage has no part in it | Accepted. Start the agent inside zcage |
| Workload output imitates an approval prompt | TB8 | The text is escaped and attributed to the workload | Needs [GAP-04] |
| A task sends source inside a permitted model request | TB7 | Allowed only to a destination approved for that source. [SEC-FLOW-001] | The approved provider receives it |
| A patch adds a hook that runs on the owner's next commit | TB9 | The exporter flags it before acceptance | Needs [GAP-15] |
| A builder reports its own checks as verification | TB9 | The report is not accepted. [SEC-VER-001] | Patched code can still affect checks. See [GAP-17] |
| A task writes audit events until the store is full | TB10 | That task ends and the others continue | Needs [GAP-06] |
| An old approval is replayed for a new revision | TB7, TB8 | Refused and recorded. [SEC-HITL-002] | None identified |
| The chosen backend is missing and the runtime offers a weaker mode | TB4 | The launch is refused. [SEC-ISO-001], [SEC-PLAT-002] | Each backend's own fallbacks must be turned off |
| A pull request weakens the rule and edits the proof job so that it still passes | TB11 | The change needs review by someone responsible for the proof | Needs [GAP-09] |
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

**The choice this leaves.** gVisor with a helper adds a root component and keeps the sandbox away from the owner's identity. An unprivileged microVM avoids root and adds a hardware boundary, but its host processes belong to the owner, so any same-user agent can interfere with them and an escape lands in the owner's account. A microVM under a dedicated user ID combines the benefits and needs privileged setup. Whether zcage may require root on the host is an open owner decision.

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

These threats have no requirement that fully covers them. The exception is [GAP-13], where the requirement exists and its evidence is planned too late. Each entry proposes a resolution for review. New or materially changed obligations need new SEC IDs, which this document does not allocate. A gap stays open until a requirement or an accepted residual risk replaces it.

### GAP-01

**Policy origin and storage.** [SEC-POL-001] says host-selected without saying who may write policy, where it lives or who may choose a profile. Proposed: the owner sets a ceiling stored outside every workspace and writable only by the owner or a dedicated identity. Callers and repositories may only narrow it. On a shared user ID, an unconfined agent can still edit an owner-writable file, so a strong guarantee needs a separate identity. *Owner decision pending. Needed before ZB-M1.*

### GAP-02

**Policy rollback.** Nothing prevents an older, looser policy from being restored. Proposed: identify policy by content digest, record it with each run and refuse a revision older than the last one accepted unless the owner confirms. *Needed by ZB-M3.*

### GAP-03

**Telling the owner from the owner's agent.** [SEC-AUTH-002] and [SEC-HITL-001] require an authenticated caller and an authenticated human. A user ID establishes neither when agents share it. Proposed: collect approvals through a channel a same-user process cannot drive, such as a separate device or an operating system prompt that needs the owner's presence. Until then, publish that approvals do not defend against unconfined same-user processes. *Needed by ZB-M3.*

### GAP-04

**Safe display of workload content.** No requirement covers how workload text appears in the terminal, approval prompt, patch view or evidence viewer. Proposed: escape control sequences and misleading characters, attribute workload text visibly, never place it where zcage's own words appear, avoid fetching remote content and record what the approval prompt showed. *Terminal output needed at ZB-M1, approvals at ZB-M3.*

### GAP-05

**Privileged helper.** If the backend needs root, the helper is the most sensitive component in zcage and no requirement mentions it. Proposed: a fixed set of operations, authenticated callers, no caller-supplied paths or options passed through, root-owned inputs and a separate review. *Depends on the owner's decision on host root. Needed at ZB-M1.*

### GAP-06

**Audit volume.** [SEC-AUD-005] blocks new effects when audit fails, so one task that fills the store can stop the rest. Proposed: an audit quota per task that ends the task when exceeded, and reserved space for containment events. *Needed at ZB-M1.*

### GAP-07

**Evidence on a single-user host.** [SEC-AUD-004] requires a separate identity without saying what that means on a desktop. Its sequence numbers also cannot show that the newest records are missing. Proposed: state per platform which processes can alter evidence, and close each session with a record that lets a missing end be detected. *Needed at ZB-M1.*

### GAP-08

**Artifact origin.** [SEC-PLAT-003] binds artifacts to an architecture only. Proposed: pin backend binaries, guest images and build dependencies by digest, record their publisher, verify them before use and publish provenance for zcage's own releases. *Pinning needed at ZB-M1, release provenance before the first release.*

### GAP-09

**Integrity of proof evidence.** Whoever can change the proof workflow can change what a passing result means. Proposed: require review by a proof owner for the workflow, specification, required-proof list, assumption list and toolchain pins. Give jobs read-only permissions and no secrets on untrusted changes. Keep the evidence with the release. Repository protection settings are an owner decision. *Needed at ZB-M0.*

### GAP-10

**From decision to enforcement.** The architecture says every invocation uses the same decision code. No requirement or check establishes it. Proposed: make a grant constructible only by the core, accept only that type in enforcement code and test at ZB-M1 that launch rights come from it. Until then, state that caller integration is unproved. *Type at ZB-M0, integration check at ZB-M1.*

### GAP-11

**Side channels between tasks.** [SEC-ISO-004] does not mention them. Proposed: accept as residual risk, publish it, and document host settings that reduce it. Tasks that must not share hardware should not run at the same time on one host. *Statement needed at ZB-M1.*

### GAP-12

**Limits across tasks and shared services.** Resource requirements apply per task. Proposed: a host-wide ceiling on concurrent tasks and their total reservation, input size limits, per-task request rates for brokers and a limit on pending approval requests. *Host ceiling at ZB-M1, brokers at ZB-M3.*

### GAP-13

**Evidence for resource identity before ZB-M5.** [SEC-PLAT-004] already requires grants to bind to the resource actually opened. Its first planned demonstration is ZB-M5, while Linux inputs ship at ZB-M1. This is a gap in evidence timing, so it needs no new SEC ID. Proposed: bring the Linux checks for symbolic links, aliases and replacement of a checked path forward to ZB-M1 under the same ID. *Needed at ZB-M1.*

### GAP-14

**Host clock.** Expiry under [SEC-AUTH-004] depends on time supplied by the host. Setting the clock back would extend a grant. Proposed: use elapsed time from a clock that cannot be set within a session, deny when time appears to move backwards and list clock accuracy as an assumption. *Assumption at ZB-M0, control at ZB-M3.*

### GAP-15

**Content that runs after acceptance.** [SEC-OUT-001] treats output as inert, but accepted files such as hooks, build scripts, editor tasks and CI definitions run later with the owner's authority. Proposed: flag these files for separate attention during review and advise owners to build accepted changes inside zcage first. *Needed at ZB-M2.*

### GAP-16

**Response to backend flaws.** No requirement says what happens when a backend version is found vulnerable. Proposed: record a minimum version per backend, refuse older ones and withdraw affected claims. *Needed before the first release.*

### GAP-17

**Checks that run beside patched code.** [SEC-VER-001] separates the verifier from the builder. The verifier still executes the patch, so patched code can affect a result produced in the same process or sandbox. Proposed: treat the verifier's sandbox as a workload, take the verdict from outside it and state that a passing check depends on the patch not defeating that check. *Needed at ZB-M4.*

## Open decisions

| Decision | Effect on this model |
| --- | --- |
| May zcage require root on the host? | Decides whether [GAP-05] applies, and which identity sandboxes and evidence can use |
| Who may set policy and choose a profile? | Closes or reshapes [GAP-01] |
| How is a policy that contains an unknown right treated? | Either option denies the unknown right. It affects availability and the wording of the monotonicity guarantee in [SEC-POL-002] |
| Which repository protections apply to the proof workflow? | Decides how far [GAP-09] can close at ZB-M0 |

## Keeping this current

Review this document when a boundary, backend, privileged component or external service is added, and at each milestone. Update the affected STRIDE table, the failure table and the backend section together. Record the reviewed revision in the [verification matrix](verification-matrix.md#zb-m0) after review.

[SEC-GOV-001]: requirements.md#sec-gov-001
[SEC-GOV-002]: requirements.md#sec-gov-002
[SEC-GOV-003]: requirements.md#sec-gov-003
[SEC-POL-001]: requirements.md#sec-pol-001
[SEC-POL-002]: requirements.md#sec-pol-002
[SEC-POL-003]: requirements.md#sec-pol-003
[SEC-AUTH-001]: requirements.md#sec-auth-001
[SEC-AUTH-002]: requirements.md#sec-auth-002
[SEC-AUTH-003]: requirements.md#sec-auth-003
[SEC-AUTH-004]: requirements.md#sec-auth-004
[SEC-ISO-001]: requirements.md#sec-iso-001
[SEC-ISO-002]: requirements.md#sec-iso-002
[SEC-ISO-003]: requirements.md#sec-iso-003
[SEC-ISO-004]: requirements.md#sec-iso-004
[SEC-FS-001]: requirements.md#sec-fs-001
[SEC-FS-002]: requirements.md#sec-fs-002
[SEC-FS-003]: requirements.md#sec-fs-003
[SEC-NET-001]: requirements.md#sec-net-001
[SEC-NET-002]: requirements.md#sec-net-002
[SEC-FLOW-001]: requirements.md#sec-flow-001
[SEC-CRED-001]: requirements.md#sec-cred-001
[SEC-RES-001]: requirements.md#sec-res-001
[SEC-RES-002]: requirements.md#sec-res-002
[SEC-RES-003]: requirements.md#sec-res-003
[SEC-AUD-001]: requirements.md#sec-aud-001
[SEC-AUD-002]: requirements.md#sec-aud-002
[SEC-AUD-003]: requirements.md#sec-aud-003
[SEC-AUD-004]: requirements.md#sec-aud-004
[SEC-AUD-005]: requirements.md#sec-aud-005
[SEC-AUD-006]: requirements.md#sec-aud-006
[SEC-AUD-007]: requirements.md#sec-aud-007
[SEC-HITL-001]: requirements.md#sec-hitl-001
[SEC-HITL-002]: requirements.md#sec-hitl-002
[SEC-OUT-001]: requirements.md#sec-out-001
[SEC-VER-001]: requirements.md#sec-ver-001
[SEC-VER-002]: requirements.md#sec-ver-002
[SEC-PLAT-001]: requirements.md#sec-plat-001
[SEC-PLAT-002]: requirements.md#sec-plat-002
[SEC-PLAT-003]: requirements.md#sec-plat-003
[SEC-PLAT-004]: requirements.md#sec-plat-004
[SEC-PLAT-005]: requirements.md#sec-plat-005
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

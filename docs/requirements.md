# zcage security requirements

**23 December 2026 · Proposed specification · No implementation claims**

[Architecture](architecture.md#security-model) · [Threat model](threat-model.md) · [Verification matrix](verification-matrix.md)

zcage runs a task on the assumption that its code, model, agent and tools can behave arbitrarily. The central question for each guarantee is which code would have to behave correctly for that guarantee to hold. Minimize that code and identify it explicitly.

## Scope and trust boundaries

Protect the host, other tasks, project data, identities, credentials, budgets, audit evidence and the integrity of accepted changes. A task receives scoped inputs and returns proposed outputs. It cannot authorize its own external effects.

| Boundary | Trusted decision or observation | Outside the guarantee |
| --- | --- | --- |
| Owner to launcher | Authenticate the caller, select the profile, bind inputs and reserve limits before starting user code | The truth of a model's stated intent |
| Workload to host | The supervisor controls isolation, resource limits and teardown. Treat guest output as untrusted | A compromised host administrator, kernel or hypervisor |
| Workload to external service | The broker authorizes each operation and data flow. The approval service binds human decisions to the action | A provider's subsequent handling of data it was authorized to receive |
| Builder to verifier | An independent verifier runs controlled checks on the proposed revision | Correctness beyond the checks performed |
| Observer to evidence store | Trusted observers record operations they mediate. The collector attributes and persists them | Complete visibility into arbitrary guest computation |

The [threat model](threat-model.md#trust-boundaries) reviews these five boundaries and six more against every STRIDE category.

A process outside the sandbox with ambient host authority can bypass its controls. Record which components run inside each profile and enumerate every external component with authority. A sandboxed tool call alone cannot establish confinement of its caller. Until a capability is implemented, keep it unavailable in profiles that depend on it.

## Requirement identifiers and STRIDE

Each **SEC** identifier denotes one durable obligation. Keep the identifier when changing ownership, milestone or wording without changing intent. Allocate a fresh number for a new obligation. Retain retired identifiers with a reason and successor. Never renumber on sorting or reuse an ID. The matrix links every ID to its first acceptance milestone, responsible component and verification method. Where checks are staged, the entry lists each milestone and the matrix has a row in each.

| Code | Threat | Example question |
| --- | --- | --- |
| S | Spoofing | Who established the caller's identity? |
| T | Tampering | Who can change the policy, output or evidence? |
| R | Repudiation | Can the operator reconstruct an action independently? |
| I | Information disclosure | Which data may leave the task, and to whom? |
| D | Denial of service | Can the task consume resources beyond its allocation? |
| E | Elevation of privilege | Can a child or approved action exceed its authority? |

Tags identify relevant threats. STRIDE denotes all six. The following obligations apply to the profiles offering each capability.

## Definitions

These terms fix how the requirements are read. The linked design records give the exact rules.

| Term | Meaning |
| --- | --- |
| Resource | An opaque identity that the host issues, tagged by kind and compared only for equality. A file tree is one resource |
| Right | A named operation from a [versioned vocabulary](design/decision-contract.md#rights). Quantities such as CPU time and money are budgets |
| Live parent | Its recorded state is active and the time is strictly before its expiry. An inactive parent is unknown, terminated, revoked or expired |
| Authorized parent | The requester holds it, and it covers the requested resource |
| Grant | The policy core's answer if and only if the contract's whole [grant condition](design/decision-contract.md#theorem) holds. A live authorized parent and a right common to all three sets are necessary but not enough. The policy and the parent's record must also be valid, the time and resource known, every named right known, the grant ID unused and the requested expiry still ahead. The grant holds exactly the rights that are requested, delegable by the parent and allowed by policy, and reports any requested right it withholds |
| Denial | The answer to every other input, with the first reason that applies from a [closed list](design/decision-contract.md#denial-reasons). One unknown right denies the whole request |
| Committed grant | A grant that the host has recorded against unchanged state. Only a [committed grant](design/decision-contract.md#committing-a-grant) may be enforced or used as a parent |
| Root authority | The launcher's own authority over one resource for one session. No proof covers its creation |
| Tightening | A policy change after which nothing is allowed that was not allowed before. The guarantee in SEC-POL-002 starts from a valid policy |
| Missing evidence | An audit fact recorded as [absent, with a reason](design/audit-schema.md#present-or-absent-with-a-reason) from a closed list |
| Evaluated sandbox | One exact backend configuration that meets every condition in the [backend decision](decisions/0001-linux-backend.md#what-evaluated-means). None does today |

*Project decision, 22 December 2026: a policy that contains an unknown right is rejected whole. Such a policy is not valid, so nothing is allowed under it.*

## Assurance and backend coverage

### SEC-GOV-001

Document assets, trust boundaries, misuse cases, assumptions and residual risk per backend, including any host process able to bypass the broker.

[Security design · ZB-M0](verification-matrix.md#zb-m0) · All STRIDE categories

### SEC-GOV-002

Publish a per-platform guarantee matrix for Linux, macOS and Windows. Refuse profiles whose required properties lack backend support.

[Backend maintainers · ZB-M5](verification-matrix.md#zb-m5) · All STRIDE categories

### SEC-GOV-003

Publish independently reviewed evidence, trusted assumptions, unverified gaps and backend limitations by requirement and release. Block a claimed guarantee if required evidence is missing or stale.

[Release engineering · ZB-M6](verification-matrix.md#zb-m6) · All STRIDE categories

### SEC-GOV-004

Require independent review by a designated proof owner before merging any change to the proof workflow, specifications, required-proof list, assumption list, negative tests or toolchain pins. Give jobs that run unreviewed changes read-only access and no secrets. Keep proof evidence with the release it supports.

*Project decision, 22 December 2026: GitHub must enforce the proof owner's approval before the first public release, no longer at ZB-M0. Any build offered to people outside the project counts as a public release, including a preview. Until then the approval is recorded, but nothing technically prevents an unreviewed merge.*

*Project decision, 22 December 2026: for ZB-M0 the proof owner is the project's independent reviewer. This was decided after the earlier approvals were given. The reviewer is independent by role but shares the authors' login. From the first public release the project owner is the proof owner, and GitHub enforces that approval.*

*Project decision, 23 December 2026: "specifications" means the formal specifications and the decision contract. It does not include the text of these requirements or of the verification matrix.*

[CI and repository administration · ZB-M0, ZB-M1](verification-matrix.md#zb-m0) · STRIDE `TRIE`

### SEC-GOV-005

Run only backend binaries and guest images whose digest, publisher and version are on a reviewed list. Verify them before use and refuse withdrawn versions or versions below the recorded minimum. Pin build dependencies by digest. Publish provenance with each zcage release.

[Release engineering · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `STE`

### SEC-GOV-006

Every released artifact can be rebuilt from its recorded source commit, toolchain, locked dependencies and target.

*This is due before the first public release, as defined under SEC-GOV-004. A rebuild need not be byte-identical.*

[Release engineering · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `TR`

## Policy integrity and formal verification

### SEC-POL-001

Accept only host-selected, versioned policy. Reject malformed, unknown or unsupported rules before launch. Workload input may narrow requested access only.

[Policy loader · ZB-M0, ZB-M1](verification-matrix.md#zb-m0) · STRIDE `TE`

### SEC-POL-002

Deny unknown rights, resources and failed evaluations. Tightening policy must never add rights.

[zcage-policy · ZB-M0](verification-matrix.md#zb-m0) · STRIDE `E`

### SEC-POL-003

Extend machine-checked proofs to resource isolation, revocation, single-use approval, budget arithmetic and terminal lifecycle states. Keep external assumptions explicit.

[zcage-policy · ZB-M3, ZB-M6](verification-matrix.md#zb-m3) · STRIDE `TE`

### SEC-POL-004

Load policy only from an owner-controlled store outside every workspace. Treat the owner's policy as a ceiling that callers and repositories may only narrow. Record the content digest of the policy used, and refuse a revision older than the last one accepted unless the owner confirms it.

*Project decision, 22 December 2026: only the owner may set policy and choose a profile. Callers and repositories may only narrow access.*

[Policy store and loader · ZB-M1, ZB-M3](verification-matrix.md#zb-m1) · STRIDE `STE`

## Configuration

### SEC-CFG-001

Document the order in which zcage's own settings apply and report which source set each value.

[Settings loader · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `TRI`

### SEC-CFG-002

Give stored policy, settings and audit data a format version. Refuse to read or write a store in an unknown format, without changing it. Never fall back to defaults or an older copy.

[Policy, settings and audit stores · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `TRE`

## Identity and delegated authority

### SEC-AUTH-001

For a live authorized parent and resolved resource, grant exactly the intersection of requested, parent-delegable and policy rights. Deny grants from inactive parents. [Definitions](#definitions) says when a grant is due.

[zcage-policy · ZB-M0](verification-matrix.md#zb-m0) · STRIDE `SE`

### SEC-AUTH-002

Bind the authenticated caller to a host-issued workload identity, project, session and parent. Ignore workload claims of identity or role.

[Session supervisor · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `S`

### SEC-AUTH-003

Scope grants to one principal, sandbox, resource, operation and lifetime. Recheck current authority at use, including across nested delegation.

[Capability broker · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `SE`

### SEC-AUTH-004

Deny new uses after expiry or committed revocation. Invalidate descendant grants and close active access or terminate the workload if the backend cannot revoke it.

[Revocation manager · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `TE`

### SEC-AUTH-005

Enforce only grants issued by the policy core for the current request. Code outside the core must not construct, widen or alter a grant, or give a workload access to a host resource that no grant covers.

[Policy core and launcher · ZB-M0, ZB-M1](verification-matrix.md#zb-m0) · STRIDE `TE`

## Isolation and execution privileges

### SEC-ISO-001

Run each untrusted task in its own microVM or evaluated gVisor sandbox. Refuse startup if requested guarantees cannot be met. Never automatically fall back to a host process or ordinary container.

[Backend selector · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `TE`

### SEC-ISO-002

Start with an explicit environment and handle allowlist. Exclude host credentials, unrelated descriptors, control sockets, devices and host mounts.

[Launcher · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `IE`

### SEC-ISO-003

Run user code as non-root with no Linux capabilities, no-new-privileges and a reviewed seccomp allowlist for its profile. Apply controls before the first user instruction.

[Linux launcher · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `TE`

### SEC-ISO-004

Isolate task memory, processes, IPC, storage and control channels from peers. Give each task only its assigned inputs.

[Sandbox supervisor · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `IT`

### SEC-ISO-005

Where a backend needs a privileged component on the host, limit it to a fixed set of operations. Authenticate its callers, reject caller-supplied paths and options, and read its own binaries and configuration only from locations that unprivileged users cannot write. Never open task files with its own privilege. Review it separately.

*Project decision, 22 December 2026: zcage may use root on the host at run time through a small helper.*

[Privileged helper · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `STE`

## Filesystem and lifecycle

### SEC-FS-001

Expose a read-only root and scoped read-only inputs. Confine writes to private, size-capped ephemeral storage.

[Mount manager · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `TI`

### SEC-FS-002

Destroy task-local state on completion, timeout, failure or cancellation. Reconcile interrupted teardown after host restart before reuse. Retain only explicitly exported artifacts and protected audit evidence.

[Lifecycle supervisor · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `I`

### SEC-FS-003

Create a private writable workspace from an identified snapshot. Bind dependencies to approved inputs and exclude unselected files and credentials.

[Workspace manager · ZB-M2](verification-matrix.md#zb-m2) · STRIDE `TI`

## Network egress

### SEC-NET-001

Default to no external connectivity for the workload, including DNS, IPv4 and IPv6. Permit only explicitly provisioned host mediation channels.

[Network controller · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `I`

### SEC-NET-002

Mediate every permitted outbound call. Authorize the destination, API operation and resolved address at connection time and on each redirect. Deny metadata, loopback, private and link-local destinations including IPv6 equivalents.

[Egress gateway · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `IE`

## Information flow

### SEC-FLOW-001

Authorize the combination of source classification, destination, purpose and operation. Treat all data readable by a workload as potentially present in its output. Deny external transfer when classification is unknown.

[Data policy broker · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `I`

### SEC-FLOW-002

Answer from outside the sandbox whether a destination is permitted for a session and purpose: permitted, denied or unknown. Include the policy revision, how long the answer holds and a reason code without names, and report when the answer changes. Unknown never means permitted.

*The answer is information for the program that asked. zcage does not enforce what a program outside the sandbox then sends.*

[Data policy broker · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `SI`

## Credential brokering

### SEC-CRED-001

Keep secrets outside the workload. Attach scoped short-lived credentials only to approved upstream requests. Never return credentials in responses, errors or logs. Reject incompatible integrations.

[Credential broker · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `IS`

## Resource and spending limits

### SEC-RES-001

Enforce aggregate CPU, memory, process-count and disk I/O limits across the task and descendants. Use cgroup v2 or documented backend equivalents. Bound storage separately.

[Linux resource controller · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `D`

### SEC-RES-002

Enforce wall time and output limits outside the task. Stop all descendants and reclaim resources on timeout or cancellation.

[Host watchdog · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `D`

### SEC-RES-003

Reserve inference, financial and delegation budgets before dispatch. Prevent concurrent overcommit, double charging on retry and arithmetic overflow. Deny operations whose maximum cost cannot be bounded under a hard cap.

[Budget broker · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `D`

### SEC-RES-004

Limit each task's use of shared capacity and the total used by all tasks. Cover concurrent tasks and their combined reservations, policy and request size, audit volume, broker request rates and pending approvals. When a task exceeds its share, refuse the request or end that task. Keep other tasks running and reserve audit space for containment events.

[Host admission controller · ZB-M1, ZB-M3](verification-matrix.md#zb-m1) · STRIDE `D`

## Audit and forensic evidence

### SEC-AUD-001

Define a versioned event envelope for the five Ws, host enrichment, provenance and outcome. Represent missing evidence explicitly.

[Audit schema · ZB-M0](verification-matrix.md#zb-m0) · STRIDE `SR`

### SEC-AUD-002

Enrich events at ingestion with trusted identities, host time, policy revision, correlation IDs and observation source. Keep agent-supplied intent separate.

[Audit collector · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `SR`

### SEC-AUD-003

Record every launch, authorization decision, mediated operation and termination with exact executable and argument boundaries when observed, plus exit code, signal or unknown outcome. Declare gaps in guest visibility.

[Execution observer · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `R`

### SEC-AUD-004

Send mandatory events outside the sandbox to append-only storage under a separate identity. Prevent workloads from altering, deleting or disabling records. Deduplicate retries and expose sequence gaps.

[Audit writer · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `TR`

### SEC-AUD-005

Require durable acknowledgement of a mandatory intent record before launch or external action. Block new effects during audit failure. Keep cancellation and containment available and reconcile pending outcomes after recovery.

[Admission controller · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `RD`

### SEC-AUD-006

Keep sensitive payloads out of routine telemetry. Protect authorized forensic records with encryption, scoped read access, access logging and explicit retention. Exclude credentials from both stores.

[Evidence store · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `I`

### SEC-AUD-007

Capture mediated prompt and tool inputs, model identity, operation, provider response status and usage in the protected evidence path subject to capture policy. Record omissions and reasons.

[Tool and inference broker · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `RI`

### SEC-AUD-008

Detect loss of the newest audit records. Give each audit session a verifiable end, and report a session whose end is missing or unconfirmed as incomplete.

[Audit collector · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `TR`

## Human approval

### SEC-HITL-001

Require an authenticated human decision outside the workload for publishing, pushing code, external messages, production changes and financial commitments. Show the exact target, action, data or revision and maximum cost before consent.

[Approval service · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `STE`

### SEC-HITL-002

Bind approval to the actor, task, operation, immutable payload, destination, policy revision and expiry. Consume once atomically, recheck policy and reject stale or changed requests.

[Authorization broker · ZB-M3](verification-matrix.md#zb-m3) · STRIDE `TE`

### SEC-HITL-003

Accept an approval only if it is signed by a key enrolled with zcage. Enrol keys through a step that a program running as the owner cannot complete alone. Run the approval service and keep its keys under an identity separate from the owner's. Refuse a revoked key at once and tell enrolled devices about every enrolment.

*Project decision, 23 December 2026: zcage refuses every action that needs an approval at first, and gets its own way to approve at ZB-M5. Approvals do not work until ZB-M5 or a supported device.*

[Approval service · ZB-M3, ZB-M5](verification-matrix.md#zb-m3) · STRIDE `STE`

## Artifact handling

### SEC-OUT-001

Treat outputs as inert data. Validate paths, file types, sizes and destinations before export. Prevent writes beyond the approved scope and require explicit acceptance before modifying the checkout.

[Artifact exporter · ZB-M2](verification-matrix.md#zb-m2) · STRIDE `TE`

### SEC-OUT-002

When displaying workload content, neutralize control sequences and misleading characters, attribute the content visibly and keep it apart from zcage's own messages. Never fetch remote content in order to display it. Apply this to the terminal, approval prompt, patch view and evidence viewer. Record what each approval prompt displayed.

[Output renderer · ZB-M1, ZB-M2, ZB-M3](verification-matrix.md#zb-m1) · STRIDE `STRI`

### SEC-OUT-003

Before acceptance, identify proposed files that can later run with the owner's authority, including hooks, build scripts, editor tasks and CI definitions. Show them separately from other changes and state that the list may be incomplete.

[Artifact exporter · ZB-M2](verification-matrix.md#zb-m2) · STRIDE `TE`

## Independent verification

### SEC-VER-001

Apply the exact proposed changes to a clean base in a separate isolation domain. Use independently controlled checks. Record base, patch identity, toolchain, environment, checks and outcome outside the builder.

[Independent verifier · ZB-M4](verification-matrix.md#zb-m4) · STRIDE `TR`

### SEC-VER-002

Bind acceptance to the verified base, patch and check set. Invalidate the decision when any binding changes and require fresh verification.

[Acceptance controller · ZB-M4](verification-matrix.md#zb-m4) · STRIDE `TE`

## Cross-platform requirements

See the [native targets and evidence rules](verification-matrix.md#native-targets).

### SEC-PLAT-001

Keep delegation decisions independent of the host OS and CPU. Pass resolved identities into the policy core through an explicit interface.

[Rust policy core · ZB-M0](verification-matrix.md#zb-m0) · STRIDE `TE`

### SEC-PLAT-002

Determine effective capabilities for the current user, host, guest, backend and profile before starting a workload. Identify every unmet prerequisite in a structured refusal.

[Backend preflight · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `DE`

### SEC-PLAT-003

Enforce the Linux preview independently on ARM64 and x86-64. Bind backend and guest artifacts to the selected architecture.

[Isolation supervisor · ZB-M1](verification-matrix.md#zb-m1) · All STRIDE categories

### SEC-PLAT-004

Bind grants to the resource actually opened across native path, volume and handle conventions. Refuse ambiguous or unrepresentable bindings.

[Resource resolver · ZB-M1, ZB-M5](verification-matrix.md#zb-m1) · STRIDE `TIE`

### SEC-PLAT-005

Distinguish host support, guest OS and native execution. Require equivalent observable enforcement for each advertised profile across backends.

[Backend conformance suite · ZB-M5](verification-matrix.md#zb-m5) · All STRIDE categories

### SEC-PLAT-006

Report each launch to its caller on a channel that the workload cannot write to: refused, going ahead, and how it ended. Later, tell the same user how a launch ended, by zcage's own request ID, and say so when that is unknown. Never report an unknown outcome or exit status as a refusal or a success. Answer which profiles this computer can run without starting a workload, and name every unmet or unchecked prerequisite.

[Launcher · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `STRI`

### SEC-PLAT-007

Let a user list their own running launches and stop any of them by zcage's own request ID, also after the program that started it is gone. Stopping a launch is a cancellation under SEC-RES-002. Confirm only that the request was accepted, and report the end separately. Asking again changes nothing. For another user's launch, or an ID without a record, answer unknown and nothing more.

[Launcher · ZB-M1](verification-matrix.md#zb-m1) · STRIDE `SID`

## Threat-model gaps

The [threat model](threat-model.md#gaps) lists 17 threats that the first 41 requirements did not fully cover. Each one is addressed by a new requirement, a stronger check under an existing ID or an accepted residual risk.

| Gap | Planned response | What remains |
| --- | --- | --- |
| [GAP-01](threat-model.md#gap-01) | [SEC-POL-004](#sec-pol-004) | An agent sharing the owner's user ID can edit any policy file the owner can write |
| [GAP-02](threat-model.md#gap-02) | [SEC-POL-004](#sec-pol-004), checked at ZB-M3 | Rollback is not refused before ZB-M3 |
| [GAP-03](threat-model.md#gap-03) | Stronger check for [SEC-HITL-001](#sec-hitl-001), and [SEC-HITL-003](#sec-hitl-003) | Approvals do not work until ZB-M5 or a supported device. Audit attribution stops at the user ID when programs share one |
| [GAP-04](threat-model.md#gap-04) | [SEC-OUT-002](#sec-out-002) | Readable text can still mislead a reviewer |
| [GAP-05](threat-model.md#gap-05) | [SEC-ISO-005](#sec-iso-005) | A flaw in the privileged component exposes the host |
| [GAP-06](threat-model.md#gap-06) | [SEC-RES-004](#sec-res-004) | None identified |
| [GAP-07](threat-model.md#gap-07) | [SEC-AUD-008](#sec-aud-008) and a stronger check for [SEC-AUD-004](#sec-aud-004) | Root and equivalent users can alter evidence |
| [GAP-08](threat-model.md#gap-08) | [SEC-GOV-005](#sec-gov-005) | A publisher can ship a flawed artifact that passes review |
| [GAP-09](threat-model.md#gap-09) | [SEC-GOV-004](#sec-gov-004), enforced by GitHub before the first public release | Until then nothing technically prevents an unreviewed merge. Repository administrators and the CI provider stay trusted |
| [GAP-10](threat-model.md#gap-10) | [SEC-AUTH-005](#sec-auth-005) | The integration check is planned for ZB-M1. Callers remain unproved |
| [GAP-11](threat-model.md#gap-11) | Accepted residual risk, published with [SEC-ISO-004](#sec-iso-004) results | Hardware side channels between tasks. Do not run tasks that must not share hardware at the same time on one host |
| [GAP-12](threat-model.md#gap-12) | [SEC-RES-004](#sec-res-004) | None identified |
| [GAP-13](threat-model.md#gap-13) | Linux checks for [SEC-PLAT-004](#sec-plat-004) move to ZB-M1 | macOS and Windows stay at ZB-M5 |
| [GAP-14](threat-model.md#gap-14) | Stronger check for [SEC-AUTH-004](#sec-auth-004) | Clock accuracy when a session starts is an assumption |
| [GAP-15](threat-model.md#gap-15) | [SEC-OUT-003](#sec-out-003) | Accepted content runs with the owner's authority, and no list of such files is complete. Build accepted changes inside zcage first |
| [GAP-16](threat-model.md#gap-16) | [SEC-GOV-005](#sec-gov-005) and a stronger check for [SEC-GOV-003](#sec-gov-003) | Flaws nobody has reported |
| [GAP-17](threat-model.md#gap-17) | Stronger check for [SEC-VER-001](#sec-ver-001) | A pass assumes the patch did not defeat the check from inside |

## Audit field contract

Use a stable event ID, schema version, per-producer sequence and correlation chain from initiating request through decision, dispatch and outcome. Distinguish host-observed facts, broker-observed facts and workload statements. Store event time and ingestion time separately.

| Dimension | Enrichment and evidence |
| --- | --- |
| Who | Authenticated human or service, agent, parent, workload, model and provider when known |
| What | Operation, executable and argument vector, tool and prompt evidence references, resource, outcome and exit status |
| When | Request, decision, start, end and ingestion timestamps, plus elapsed time |
| Where | Host, backend, sandbox, repository snapshot, working directory and destination |
| Why | Task, delegation chain, policy version, rule and approval ID. Label agent rationale as reported |
| Cost | Resource counters, token usage and spend where measured |

Preserve argument boundaries. A shell launch record describes the shell invocation. It does not establish every subsequent guest command. Label coverage per backend and reject a profile requiring unavailable observation. For missing or redacted fields, record the reason. Never infer success from a missing completion event.

**Example.** A builder asks to publish a patch. The broker checks the current policy and asks the owner to approve the exact destination and revision. If the patch changes before dispatch, refuse the request, record the mismatch and request new verification and approval. A replacement approval cannot override the project policy.

## Design references

- [gVisor security model](https://gvisor.dev/docs/architecture_guide/security/) and [Firecracker production host guidance](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md)
- [Linux cgroup v2 controllers](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- OWASP guidance on [logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html), [destination validation](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) and [transaction authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html)

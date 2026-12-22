# zcage verification matrix

**22 December 2026 · 41 planned requirements · No results recorded**

[Security requirements](requirements.md) · [Architecture and delivery plan](milestones.md)

Each section names the first milestone responsible for demonstrating its requirements. The named components are proposed implementation boundaries. Include the corresponding SEC IDs in implementation issues and tests. A requirement can have multiple tickets. Its ID stays fixed when ownership changes.

## Recording evidence

Replace **Pending** with a link to a reviewed result for a specific revision, backend and profile. Record the implementation path and symbol, proof or test name, source revision, configuration, toolchain, expected and observed results, reviewer and date. Do not store sensitive payloads in public evidence. Distinguish **Passed**, **Failed**, **Blocked** and **Unsupported**. A missing result stays pending. Repeat affected checks after changes.

A proof covers the stated model and assumptions. Exercise enforcement on each supported backend separately. A passing control test must demonstrate the authorized path as well as rejection where applicable. Keep required actions disabled when their prerequisites are unavailable.

## Native targets

At ZB-M0 run the portable policy fixtures on all four hosts. At ZB-M1 use both Linux targets for the restricted workload. Until ZB-M5, macOS and Windows target policy and refusal checks only. At ZB-M5 evaluate every backend separately. Record host and guest OS and CPU, backend version, profile, required facilities and effective grants. A Linux guest on a desktop host establishes only the tested guest guarantees. Keep SEC-ISO-001 in force on every platform.

| Host | CPU | Native execution evidence |
| --- | --- | --- |
| Linux | ARM64 | Pending |
| Linux | x86-64 | Pending |
| macOS | ARM64 | Pending |
| Windows | x86-64 | Pending |

Record results separately for each applicable requirement, release revision, OS version, CPU and configuration. Link the native run, fixture, expected and observed outcomes, date and reviewer. Cross-compilation and emulation are useful build checks. Only native runs count toward host support. A missing runner is Blocked, an untested cell is Pending and an unavailable capability is Unsupported. A successful refusal can pass its own test while the requested capability remains Unsupported. Add a row and repeat the same checks before claiming another target.

## ZB-M0

**Security contract and first proof**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-GOV-001](requirements.md#sec-gov-001) | Security design | Review each STRIDE category against a data flow and identify the authority that could violate each guarantee. | Pending |
| [SEC-POL-001](requirements.md#sec-pol-001) | Policy loader | Use valid, unknown and malformed policy fixtures. Confirm only the valid policy starts and its revision is recorded. | Pending |
| [SEC-POL-002](requirements.md#sec-pol-002) | zcage-policy | Verus proof of denial and monotonicity on normalized inputs plus parser tests for invalid values. | Pending |
| [SEC-AUTH-001](requirements.md#sec-auth-001) | zcage-policy | Prove equality in Verus, exercise one allowed read and one denied write, and require a deliberately weakened test variant to fail verification. | Pending |
| [SEC-AUD-001](requirements.md#sec-aud-001) | Audit schema | Validate example launch, denial, cancellation and completion records against the schema, including unknown values. | Pending |
| [SEC-PLAT-001](requirements.md#sec-plat-001) | Rust policy core | Run the same allowed, excessive and expired grant vectors on each native host. Compare decision and reason codes with the reviewed oracle. Run the Verus proof separately on its pinned toolchain. | Pending |

## ZB-M1

**Isolated Linux preview**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-AUTH-002](requirements.md#sec-auth-002) | Session supervisor | Run two fixture sessions and confirm attribution follows the host binding even when both report the same name. | Pending |
| [SEC-ISO-001](requirements.md#sec-iso-001) | Backend selector | Check backend identity externally. Disable the selected backend and confirm no workload process starts. | Pending |
| [SEC-ISO-002](requirements.md#sec-iso-002) | Launcher | Seed synthetic host-only markers and inspect the launched process environment, open handles, devices and mounts. | Pending |
| [SEC-ISO-003](requirements.md#sec-iso-003) | Linux launcher | Inspect effective process settings for parent and child. Confirm a permitted operation succeeds and a disallowed operation fails. | Pending |
| [SEC-ISO-004](requirements.md#sec-iso-004) | Sandbox supervisor | Run two concurrent tasks with distinct fixtures. Confirm each sees its own markers and no peer resources. | Pending |
| [SEC-FS-001](requirements.md#sec-fs-001) | Mount manager | Confirm source writes fail, scratch writes succeed up to the cap and host fixtures remain identical. | Pending |
| [SEC-FS-002](requirements.md#sec-fs-002) | Lifecycle supervisor | Exercise every exit path and restart. Confirm the next task cannot recover prior files or handles. | Pending |
| [SEC-NET-001](requirements.md#sec-net-001) | Network controller | Check synthetic local network and DNS fixtures on both address families. No outbound traffic should reach a sink. | Pending |
| [SEC-RES-001](requirements.md#sec-res-001) | Linux resource controller | Run bounded quota fixtures and compare external counters and enforcement outcomes to each configured ceiling. | Pending |
| [SEC-RES-002](requirements.md#sec-res-002) | Host watchdog | Use a timed fixture with children and bounded output. Check completion reason, empty process group and released resources. | Pending |
| [SEC-AUD-002](requirements.md#sec-aud-002) | Audit collector | Submit conflicting fixture metadata and confirm the trusted fields survive and reported intent stays labelled. | Pending |
| [SEC-AUD-003](requirements.md#sec-aud-003) | Execution observer | Replay successful, denied, signalled and interrupted commands. Compare protected records with the external observer and check coverage labels. | Pending |
| [SEC-AUD-004](requirements.md#sec-aud-004) | Audit writer | Verify workload access is denied, duplicate delivery preserves one event and a missing sequence produces a gap report. | Pending |
| [SEC-AUD-005](requirements.md#sec-aud-005) | Admission controller | Interrupt the audit sink before dispatch and after dispatch. Confirm zero unaudited starts, available shutdown and explicit unresolved outcomes. | Pending |
| [SEC-AUD-006](requirements.md#sec-aud-006) | Evidence store | Use synthetic secrets and source text. Verify redaction, denied and allowed reads, read auditing and expiry under the retention policy. | Pending |
| [SEC-PLAT-002](requirements.md#sec-plat-002) | Backend preflight | On both Linux CPUs exercise a permitted profile, then remove access to a required facility such as KVM or a delegated controller. Expect a refusal naming the gap, no workload marker and no host fallback. | Pending |
| [SEC-PLAT-003](requirements.md#sec-plat-003) | Isolation supervisor | Repeat ZB-M1 isolation, network, quota, audit and cleanup checks on each CPU with matching images. Supply a mismatched image and require refusal before guest code runs. | Pending |

## ZB-M2

**Disposable workspaces**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-FS-003](requirements.md#sec-fs-003) | Workspace manager | Build against a pinned fixture. Confirm edits stay private and the original checkout remains unchanged. | Pending |
| [SEC-OUT-001](requirements.md#sec-out-001) | Artifact exporter | Exercise accepted and rejected artifact fixtures. Confirm no checkout changes before acceptance and only reviewed paths change afterward. | Pending |

## ZB-M3

**Mediated agent execution**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-AUTH-003](requirements.md#sec-auth-003) | Capability broker | Exercise two projects and a child grant. Only the authorized subject, operation and object may succeed. | Pending |
| [SEC-AUTH-004](requirements.md#sec-auth-004) | Revocation manager | Use a controlled clock and active stream. Verify subsequent calls fail, descendants lose access and the stream closes. | Pending |
| [SEC-NET-002](requirements.md#sec-net-002) | Egress gateway | Use controlled resolver and redirect fixtures with permitted and restricted addresses. Confirm only the intended service receives a request. | Pending |
| [SEC-FLOW-001](requirements.md#sec-flow-001) | Data policy broker | Grant read and destination permissions separately. Verify export still requires a matching data-flow rule, including inference and messaging. | Pending |
| [SEC-CRED-001](requirements.md#sec-cred-001) | Credential broker | Use synthetic credentials and a mock upstream. Inspect workload-visible channels and audit records on success, rejection and expiry. | Pending |
| [SEC-RES-003](requirements.md#sec-res-003) | Budget broker | Run concurrent reservations, duplicate requests and boundary values. Compare the final ledger and number of upstream calls with expected totals. | Pending |
| [SEC-AUD-007](requirements.md#sec-aud-007) | Tool and inference broker | Compare a mock invocation to the correlated evidence and telemetry. Verify prohibited fields are absent and omissions are visible. | Pending |
| [SEC-HITL-001](requirements.md#sec-hitl-001) | Approval service | For each action class, exercise denial, timeout and approval with a mock service. Only the approved action may reach it. | Pending |
| [SEC-HITL-002](requirements.md#sec-hitl-002) | Authorization broker | Race terminal and mobile responses. Change one field at a time and revoke authority. Confirm at most one matching effect and no expanded privileges. | Pending |

## ZB-M4

**Independent verification**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-VER-001](requirements.md#sec-ver-001) | Independent verifier | Compare a clean run with a builder-supplied report. Only the independent result may satisfy the verification gate. | Pending |
| [SEC-VER-002](requirements.md#sec-ver-002) | Acceptance controller | Substitute a different fixture revision after review and confirm that acceptance waits for new evidence. | Pending |

## ZB-M5

**Backend conformance**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-GOV-002](requirements.md#sec-gov-002) | Backend maintainers | Run the shared conformance suite per backend and demonstrate explicit refusal for each unsupported profile. | Pending |
| [SEC-PLAT-004](requirements.md#sec-plat-004) | Resource resolver | Check an allowed file and an out-of-scope alias on each filesystem. Include case variants, symbolic links and Windows junctions. Compare resolved identity with the broker record and require denial outside scope. | Pending |
| [SEC-PLAT-005](requirements.md#sec-plat-005) | Backend conformance suite | Replay the Linux control suite per claimed backend, including descendant teardown and audit completion. Request a native workload from a Linux-only guest backend and verify explicit refusal. Record unsupported cells under SEC-GOV-002. | Pending |

## ZB-M6

**Assurance review**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-GOV-003](requirements.md#sec-gov-003) | Release engineering | Review a sample release manifest and confirm a missing proof, stale integration result or unsupported claim blocks that claim. | Pending |
| [SEC-POL-003](requirements.md#sec-pol-003) | zcage-policy | Run pinned Verus checks on release code and negative fixtures. Review the relationship between modeled transitions and actual broker transactions. | Pending |

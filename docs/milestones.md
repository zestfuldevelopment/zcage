# Initiative ZB — zcage

Use the [verification matrix](verification-matrix.md) to derive acceptance checks for each milestone. Keep the corresponding SEC identifiers on tickets and test results.

**Outcome.** Run untrusted workloads under independently enforced and documented limits.

**Scope**

- **Security architecture** — Protected assets, threat model and trusted components
- **Formal verification** — Verus specifications, proofs and regression checks
- **Execution isolation** — Filesystems, processes, networks and resource ceilings
- **Capability management** — Delegation, authorization, revocation and approvals
- **Credential isolation** — Brokered access to permitted external services
- **Workspace isolation** — Snapshots, disposable environments and artifact extraction
- **Platform backends** — Linux, macOS, Windows and microVM options
- **Assurance** — Audit records, reproducibility and published guarantees

| Milestone | Demonstration required |
| --- | --- |
| ZB-M0 · First proof | Document the [STRIDE threat model](threat-model.md), trust boundaries, audit schema and backend choices. Prove the production Rust delegation rule in CI. Show that removing any check in the delegation rule breaks the proof. Record the proof owner's approval of every change to the proof files and keep the proof evidence. The project owner looks over the full list of those changes before the milestone closes. [SEC-GOV-004](requirements.md#sec-gov-004) [SEC-AUTH-005](requirements.md#sec-auth-005) [SEC-PLAT-001](requirements.md#sec-plat-001) |
| ZB-M1 · Linux preview | Run a restricted, non-root workload in a dedicated microVM or evaluated gVisor sandbox. Demonstrate immutable inputs, private scratch, default-deny networking, no inherited credentials, enforced quotas, external append-only audit that reveals missing records, and cleanup. Use owner-controlled policy, reviewed artifacts, safe display of workload output and limits across tasks. Before the first public release, have GitHub block any change to a proof file that the proof owner has not approved, and rebuild each released artifact from its record. Report where each setting came from and refuse stored data in an unknown format. [SEC-GOV-004](requirements.md#sec-gov-004) [SEC-GOV-005](requirements.md#sec-gov-005) [SEC-GOV-006](requirements.md#sec-gov-006) [SEC-CFG-001](requirements.md#sec-cfg-001) [SEC-CFG-002](requirements.md#sec-cfg-002) [SEC-POL-004](requirements.md#sec-pol-004) [SEC-AUTH-005](requirements.md#sec-auth-005) [SEC-ISO-005](requirements.md#sec-iso-005) [SEC-RES-004](requirements.md#sec-res-004) [SEC-OUT-002](requirements.md#sec-out-002) [SEC-AUD-008](requirements.md#sec-aud-008) [SEC-PLAT-002](requirements.md#sec-plat-002) [SEC-PLAT-003](requirements.md#sec-plat-003) [SEC-PLAT-004](requirements.md#sec-plat-004) [SEC-PLAT-006](requirements.md#sec-plat-006) [SEC-PLAT-007](requirements.md#sec-plat-007) |
| ZB-M2 · Disposable workspaces | Build in a snapshot with controlled dependencies. Extract changes and artifacts, discard the workspace and confirm the original checkout stays unchanged until explicit acceptance. Point out files that can run later with the owner's authority. [SEC-OUT-002](requirements.md#sec-out-002) [SEC-OUT-003](requirements.md#sec-out-003) |
| ZB-M3 · Agent execution | Exercise supported coding agents with data-flow controls, brokered egress and credentials, spending limits, revocation and protected audit evidence. Build the checking of signed approvals and test it with a test key that no released build accepts. Report approvals as Unsupported and refuse every action that needs one. Refuse policy rollback. Answer whether a destination is permitted for a session and purpose. Complete the revocation, approval and budget proofs. The milestone is not done until they pass. Document incompatibilities and review security before general release. [SEC-POL-003](requirements.md#sec-pol-003) [SEC-POL-004](requirements.md#sec-pol-004) [SEC-HITL-003](requirements.md#sec-hitl-003) [SEC-FLOW-002](requirements.md#sec-flow-002) [SEC-RES-004](requirements.md#sec-res-004) [SEC-OUT-002](requirements.md#sec-out-002) |
| ZB-M4 · Independent verification | Apply the exact patch to a clean base, run independent checks and bind the report to the inputs. Reject a changed revision or builder-issued certification. |
| ZB-M5 · Platform coverage | Evaluate additional isolation backends and native toolchains. Run common policy fixtures on macOS and Windows alongside Linux. Publish the capability matrix and refuse unsupported guarantees. Deliver a way to approve without zrig on at least one platform. [SEC-HITL-003](requirements.md#sec-hitl-003) [SEC-PLAT-004](requirements.md#sec-plat-004) [SEC-PLAT-005](requirements.md#sec-plat-005) |
| ZB-M6 · Assurance review | Complete the planned isolation and lifecycle proofs. Independently review enforcement and publish proof coverage, assumptions and gaps per backend. |

Continue verification at each milestone. Track zero undocumented trust assumptions, zero silent downgrades and a passing result for every required proof. Aim for fewer than 3,000 lines of executable policy code, excluding proofs. Keep local isolation independent of external services.

These are planned acceptance criteria. Link implementation work to its milestone and [requirement IDs](requirements.md). Record the result in the [verification matrix](verification-matrix.md) before claiming support.

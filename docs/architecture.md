# zcage architecture

**Proposed design** · [Requirements](requirements.md) · [Threat model](threat-model.md) · [Verification](verification-matrix.md) · [Milestones](milestones.md)

## Execution path

The proposed Rust launcher resolves the requested profile and establishes a task identity. A separate policy module decides which rights may be granted. The supervisor configures the isolation backend before running the workload. Only the broker can exercise authorized external operations. The caller can use zcage directly without installing an agent.

For a read-only task, a successful launch grants read access to the chosen snapshot, a bounded scratch volume and no general network access. The observer records the decision and exit independently. If required isolation or audit setup fails, the supervisor rejects the launch.

## Security model

[zcage security requirements](requirements.md) · [Threat model](threat-model.md) · [Verification matrix](verification-matrix.md)

The threat model names the trust boundaries, the components each guarantee depends on and the residual risk per backend. The requirements define the security contract. The matrix assigns each stable SEC identifier to a component, a verification method and an acceptance milestone. Only reviewed evidence establishes a guarantee for a specific backend and release.

Assume arbitrary behaviour by the model, provider adapters, agent harness, repository and build scripts. For each protected asset, identify the component that could still violate its security requirement. Document the trusted launcher, host OS or hypervisor, brokers and output consumer for each backend.

| Profile | Inputs and authority | Output |
| --- | --- | --- |
| Explorer | Selected read-only source, private scratch, bounded compute | Bounded findings and citations |
| Builder | Disposable writable copy of an identified base | Proposed patch and diagnostics |
| Verifier | Clean base plus the exact proposed change, independently supplied checks | Result bound to revision, check definition and environment |

For isolated execution, start zcage outside the workload. The trusted side owns policy and resource ceilings. Exclude inherited credentials, host control sockets, unrelated home directories and general network access. A provider call needs a separate authorized channel. A broker can protect credentials while still disclosing source to a model provider. Require explicit project permission for that destination or use local inference. If a vendor runtime needs broader authority, report the limitation and refuse incompatible profiles.

Treat a patch as untrusted input. Review it outside the builder, bind acceptance to the exact revision and require fresh verification after changes. Passing checks establish only what those checks covered. Keep host modification, publishing and signing outside all three profiles.

The sandbox command must refuse any profile it cannot enforce. A read-only menu of tools alone provides no OS isolation.

## Formal verification of zcage

**Decision.** Use [Verus](https://verus-lang.github.io/verus/guide/) for the security decisions zcage makes in Rust. Keep the verifier and solver in development and CI. Neither the standalone zcage package nor the optional bundle needs proof tooling at runtime. The obligations below are planned work. Record a property as verified only after the proof passes for the implementation and configuration being released.

### Proof boundary

Keep the decision logic in a small, deterministic Rust module. Pass in explicit policy, resolved resource identities, authority, request and current state. Return a denial or a grant with its next state. Keep parsing, path resolution, clocks, process management, OS calls and provider integrations outside this module. All invocations must use the same executable decision code. [SEC-AUTH-005](requirements.md#sec-auth-005) covers the link from decision to enforcement. Until its checks pass, state that caller integration is unproved. The accuracy of the host clock is an assumption of every decision that depends on time.

### First proof and follow-up obligations

Start with delegation over a finite set of permissions for a single resolved resource. Specify the rule independently of its implementation. For valid inputs and a live parent, grant exactly the intersection below. This also catches an implementation that always denies.

```text
child grant = requested rights ∩ parent delegable rights ∩ policy allowance
```

Prove that every granted right belongs to all three inputs, that tightening policy cannot add rights, and that unknown resources, invalid requests and evaluation errors yield no grant. Test a permitted read alongside a denied write. Then extend the proof to multiple resources and sandbox identities.

| Next obligation | Property to check |
| --- | --- |
| Isolation and revocation | A grant for one sandbox or resource cannot authorize another. Decisions after committed revocation reject that grant. |
| Approval binding | An approval applies once to the matching operation and revision, within the current policy. |
| Budget accounting | Allocations never exceed available capacity or wrap on arithmetic overflow. |
| Lifecycle | A terminated instance cannot grant rights or return to running under the same identity. |

### Verification and release checks

- Pin the verifier, solver and Rust toolchain. Run proofs against the same core and feature configuration used by the release. Fail CI on failed or skipped required proofs. Check that deliberately weakening the delegation rule causes verification to fail in a separate negative test.
- Review specifications and any changes to assumptions independently. List trusted external functions and unproved assumptions alongside each claim. Retain the source revision, tool versions and verification results with the release.
- Test the launcher and each backend separately for resource resolution, inherited handles, enforcement, concurrent requests and cleanup. A proof about a decision on a resolved resource cannot establish that the OS opened that resource or revoked an already-open handle.
- Publish coverage by property and backend. Distinguish machine-checked claims, integration test results, trusted dependencies and remaining gaps. The compiler, verifier, solver, broker, kernel and hypervisor where used remain explicit trust dependencies.

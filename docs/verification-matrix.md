# zcage verification matrix

**23 December 2026 · 57 planned requirements · ZB-M0 results recorded**

[Security requirements](requirements.md) · [Threat model](threat-model.md) · [Architecture and delivery plan](milestones.md)

Each section names the first milestone responsible for demonstrating its requirements. A requirement with staged checks has a row in each milestone concerned. The first row is its first acceptance milestone, and each row keeps its own evidence. The named components are proposed implementation boundaries. Include the corresponding SEC IDs in implementation issues and tests. A requirement can have multiple tickets. Its ID stays fixed when ownership changes.

## Recording evidence

Replace **Pending** with a link to a reviewed result for a specific revision, backend and profile. Record the implementation path and symbol, proof or test name, source revision, configuration, toolchain, expected and observed results, reviewer and date. Do not store sensitive payloads in public evidence. Distinguish **Passed**, **Failed**, **Blocked** and **Unsupported**. A missing result stays pending. Repeat affected checks after changes.

A proof covers the stated model and assumptions. Exercise enforcement on each supported backend separately. A passing control test must demonstrate the authorized path as well as rejection where applicable. Keep required actions disabled when their prerequisites are unavailable.

## Native targets

At ZB-M0 run the portable policy fixtures on all four hosts. At ZB-M1 use both Linux targets for the restricted workload. Until ZB-M5, macOS and Windows target policy and refusal checks only. At ZB-M5 evaluate every backend separately. Record host and guest OS and CPU, backend version, profile, required facilities and effective grants. A Linux guest on a desktop host establishes only the tested guest guarantees. Keep SEC-ISO-001 in force on every platform.

| Host | CPU | Native execution evidence |
| --- | --- | --- |
| Linux | ARM64 | Decision vectors at ZB-M0: **Passed** · [Result](#sec-plat-001-portable-core) · [Run record](evidence/zb-m0/record-native-ubuntu-24.04-arm-1.json). Everything else: Pending |
| Linux | x86-64 | Decision vectors at ZB-M0: **Passed** · [Result](#sec-plat-001-portable-core) · [Run record](evidence/zb-m0/record-native-ubuntu-24.04-1.json). Everything else: Pending |
| macOS | ARM64 | Decision vectors at ZB-M0: **Passed** · [Result](#sec-plat-001-portable-core) · [Run record](evidence/zb-m0/record-native-macos-15-1.json). Everything else: Pending |
| Windows | x86-64 | Decision vectors at ZB-M0: **Passed** · [Result](#sec-plat-001-portable-core) · [Run record](evidence/zb-m0/record-native-windows-2025-1.json). Everything else: Pending |

At ZB-M0 only the decision vectors and the tests of the core, loader and decoder ran on these hosts. No restricted workload ran, so this does not show that any host supports isolation.

Record results separately for each applicable requirement, release revision, OS version, CPU and configuration. Link the native run, fixture, expected and observed outcomes, date and reviewer. Cross-compilation and emulation are useful build checks. Only native runs count toward host support. A missing runner is Blocked, an untested cell is Pending and an unavailable capability is Unsupported. A successful refusal can pass its own test while the requested capability remains Unsupported. Add a row and repeat the same checks before claiming another target.

## ZB-M0

**Security contract and first proof**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-GOV-001](requirements.md#sec-gov-001) | Security design | Review every trust boundary against every STRIDE category, with a reason where one does not apply. Identify the authority that could violate each guarantee. Confirm that assets, misuse cases, assumptions and residual risk are stated, the last two for each candidate backend. For the chosen backend, confirm that its decision record states the criteria, the rejected alternatives, a required setting for each downgrade path, the conditions for an evaluated configuration and the unresolved gaps. Confirm that it maps each ZB-M1 requirement to a mechanism, a zcage responsibility or a gap. | **Passed** · [Design review](#sec-gov-001-design-review) |
| [SEC-GOV-004](requirements.md#sec-gov-004) | CI and repository administration | From the repository history, list every change merged to a proof file: the proof workflow, specifications, required-proof list, assumption list, negative tests and toolchain pins. For each change, link an approval by the designated proof owner, who must be independent of the author. It must be recorded before the merge and name the exact head reviewed. A request for changes does not count. Link that head to the resulting commit on `main`, and confirm that the proof files merged are the ones approved. Proof content that changed after approval needs a new one. A change that lacks any of this fails the check. The proof owner at ZB-M0 is the project's independent reviewer, designated on 22 December 2026. Mark each approval given before that designation. As a separate step before ZB-M0 closes, the project owner looks over the complete list. Record the date and the last revision it covers. Inspect job permissions and confirm that jobs running unreviewed changes have read-only access and that no secret is available. Retrieve the evidence for a past run without its CI log. | **Passed** · [Approved proof changes](#sec-gov-004-approved-proof-changes) |
| [SEC-POL-001](requirements.md#sec-pol-001) | Policy loader | Load valid, malformed, unknown-rule and unsupported-version fixtures, and a policy whose origin is the workload. Confirm that the valid policy returns its normalized rules, format version and content digest, and that each of the others is rejected for its own reason. Confirm that a workload request for more than the policy allows gains no right outside the policy. Where part of the request is granted, confirm that each excess right is reported as withheld. | **Passed** · [Policy loader](#sec-pol-001-policy-loader) |
| [SEC-POL-002](requirements.md#sec-pol-002) | zcage-policy | Prove in Verus that unknown rights and resources and a missing policy, time or resource are denied, and that tightening a valid policy never adds a right. Include rule evaluation in the proof as well as the final intersection. Require a version that accepts an unknown right to fail verification. Test that the loader and request decoder flag invalid and unknown values and never drop them. | **Passed** · [Policy rules and unknown values](#sec-pol-002-policy-rules-and-unknown-values) |
| [SEC-AUTH-001](requirements.md#sec-auth-001) | zcage-policy | Prove in Verus, for every input and with no precondition on the exported function, that the core grants exactly the intersection if and only if the contract's [grant condition](design/decision-contract.md#theorem) holds, and otherwise denies with the first reason that applies. Exercise one allowed read, one denied write and one denied request for each inactive parent state. With a live authorized parent and a nonempty intersection, confirm that an expired request and a grant ID already in use are denied. Patch the production source to drop the request, parent, policy, liveness and resource checks one at a time, to use held rights in place of delegable rights, and to always deny. Require each patch to fail on its expected obligation and the unpatched source to verify. | **Passed** · [Delegation rule](#sec-auth-001-delegation-rule) |
| [SEC-AUTH-005](requirements.md#sec-auth-005) | Policy core | Compile test code outside the core that tries to construct, deserialize, widen or alter a grant. Confirm each attempt is rejected for that reason, and that code using a grant returned by the core compiles. | **Passed** · [Sealed grants](#sec-auth-005-sealed-grants) |
| [SEC-AUD-001](requirements.md#sec-aud-001) | Audit schema | Accept example launch, denial, cancellation and completion records, including unknown values. Reject a missing fact, an absence without a reason, a completion without an exit status, a workload statement labelled as host-observed and an unknown schema version. Confirm each rejection comes from the rule under test. | **Passed** · [Audit schema](#sec-aud-001-audit-schema) |
| [SEC-PLAT-001](requirements.md#sec-plat-001) | Rust policy core | Run one reviewed vector file on each native host. Cover every combination of rights for one resource, and excessive, boundary-time, expired, inactive-parent, unknown-right and mismatched-resource requests. Write the expected decisions and reason codes from the contract, never from the implementation. Confirm that a wrong expected value fails the run and that the core contains no platform-dependent code. Run the Verus proof separately on its pinned toolchain. | **Passed** · [Portable core](#sec-plat-001-portable-core) |

## ZB-M1

**Isolated Linux preview**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-GOV-004](requirements.md#sec-gov-004) | CI and repository administration | Complete this check before the first public release, which means any build offered to people outside the project, including a preview. Open a separate test pull request for each protected surface: edit the workflow, weaken the specification, drop a required proof, add an assumption, remove a negative test and change a toolchain pin. Confirm none can merge without the approval of the proof owner, who from this release is the project owner, even when the proof job passes. Then use test identities authorized for this check, one with a contributor's permissions and one with an agent's. As the author of a change, each tries to approve it, to change the ruleset and the branch protection, and to merge it without approval. Confirm that every attempt fails. Never use anyone's personal credentials for this. From permission records, without using any credential, show that neither contributors nor agents can reach one that would allow these actions. Bring the ZB-M0 list up to date and repeat its approval check. | Pending |
| [SEC-GOV-005](requirements.md#sec-gov-005) | Release engineering | Start with a listed backend binary and guest image on both Linux CPUs. For each of the two, supply an altered file, an unlisted publisher, a withdrawn version and one below the minimum. Require refusal before the backend binary executes or the image is loaded. Replace each file after verification and confirm the replacement never runs. Build with a dependency whose digest differs from its pin and confirm the build fails. Before any release, trace the candidate to its source revision and toolchain through its published provenance. | Pending |
| [SEC-GOV-006](requirements.md#sec-gov-006) | Release engineering | Complete this check before the first public release. For each artifact to be released, start on a clean builder with only its record: source commit, toolchain, locked dependencies and target. Rebuild it and compare the result with the artifact. Leave the signature and store packaging out of the comparison, and list and explain every other difference. An unexplained difference fails. Remove each recorded input in turn and confirm the record is reported as incomplete. As a negative control, change one byte of the compared content without explaining it, and confirm that the comparison fails. | Pending |
| [SEC-POL-001](requirements.md#sec-pol-001) | Policy loader | Launch with the valid policy fixture and with each rejected one. Confirm that only the valid policy starts a workload and that its revision is recorded. | Pending |
| [SEC-POL-004](requirements.md#sec-pol-004) | Policy store and loader | Narrow the owner's ceiling from a repository file and confirm the narrower access applies. Then request wider access from a repository file and from a caller, including a wider profile, and confirm none takes effect. As a caller other than the owner, select a different profile that grants no extra rights, and confirm that is refused too. Attempt to write the store from the workload and from each host identity not permitted to set policy. Compare the recorded digest with the policy used. | Pending |
| [SEC-CFG-001](requirements.md#sec-cfg-001) | Settings loader | Set one ordinary setting to a different value in every supported source. Confirm that the documented order decides the value and that the report names its source. Remove the sources one at a time and compare both again, down to the built-in default. Set a tighter and a looser limit than the owner's policy in other sources, and confirm that the tighter one applies and the looser one does not, as [SEC-POL-004](requirements.md#sec-pol-004) requires. Put a marker in a settings file outside the caller's grant and confirm that the report shows nothing from it. | Pending |
| [SEC-CFG-002](requirements.md#sec-cfg-002) | Policy, settings and audit stores | For each of the three stores, confirm that a store in a known format has a version, loads and allows a launch. Then give it a newer version, and separately an unreadable one, with a valid older copy beside it. Try to read it, write to it and start a workload. Confirm that each is refused, that the store's bytes are unchanged, that no workload starts and that neither defaults nor the older copy is used. For the refused launch, confirm that preflight names the store as the unmet prerequisite, as [SEC-PLAT-002](requirements.md#sec-plat-002) requires. Make each store's format unknown while a task runs, and confirm that the task can still be cancelled and stopped, as [SEC-AUD-005](requirements.md#sec-aud-005) and [SEC-RES-002](requirements.md#sec-res-002) require. | Pending |
| [SEC-AUTH-002](requirements.md#sec-auth-002) | Session supervisor | Run two fixture sessions and confirm attribution follows the host binding even when both report the same name. | Pending |
| [SEC-AUTH-005](requirements.md#sec-auth-005) | Launcher | Compare every mount, handle, device and channel of a launched workload with its grant. Remove one right and confirm that access disappears. Force a denial and confirm no workload starts. Present a grant issued for an earlier request and one that was never committed, and confirm refusal of both. | Pending |
| [SEC-ISO-001](requirements.md#sec-iso-001) | Backend selector | Check backend identity externally. Disable the selected backend and confirm no workload process starts. | Pending |
| [SEC-ISO-002](requirements.md#sec-iso-002) | Launcher | Seed synthetic host-only markers and inspect the launched process environment, open handles, devices and mounts. | Pending |
| [SEC-ISO-003](requirements.md#sec-iso-003) | Linux launcher | Inspect effective process settings for parent and child. Confirm a permitted operation succeeds and a disallowed operation fails. | Pending |
| [SEC-ISO-004](requirements.md#sec-iso-004) | Sandbox supervisor | Run two concurrent tasks with distinct fixtures. Confirm each sees its own markers and no peer resources. Publish the hardware side-channel limitation with the result, and the host settings that reduce it. | Pending |
| [SEC-ISO-005](requirements.md#sec-iso-005) | Privileged helper | Call each operation from the workload and from an unauthorized host identity, and confirm refusal. From an authorized caller send an unknown operation, a path and an extra option, and confirm none has a privileged effect. Confirm that unprivileged users cannot write the component's binaries or configuration. Launch with a task file that the caller can read and confirm the workload receives it. Launch with one that the caller cannot read, and confirm refusal and that it never reaches the workload. In both runs, and in a launch that fails later, trace every open of a task file by any process. Record the resolved file and the effective authority, and confirm none used elevated authority. Where an open handle is passed instead, show who opened it and that no privileged component reopens the file. Link the separate review. For a backend with no privileged component, record evidence that no launch step runs with elevated rights. | Pending |
| [SEC-FS-001](requirements.md#sec-fs-001) | Mount manager | Confirm source writes fail, scratch writes succeed up to the cap and host fixtures remain identical. | Pending |
| [SEC-FS-002](requirements.md#sec-fs-002) | Lifecycle supervisor | Exercise every exit path and restart. Confirm the next task cannot recover prior files or handles. | Pending |
| [SEC-NET-001](requirements.md#sec-net-001) | Network controller | Check synthetic local network and DNS fixtures on both address families. No outbound traffic should reach a sink. | Pending |
| [SEC-OUT-002](requirements.md#sec-out-002) | Output renderer | Print cursor, title, clipboard and hyperlink sequences, bidirectional and invisible characters, and a forged zcage message. Capture the bytes sent to the terminal. Confirm no active sequence reaches it and the forged message is attributed to the workload. Confirm ordinary text in several scripts stays readable. | Pending |
| [SEC-RES-001](requirements.md#sec-res-001) | Linux resource controller | Run bounded quota fixtures and compare external counters and enforcement outcomes to each configured ceiling. | Pending |
| [SEC-RES-002](requirements.md#sec-res-002) | Host watchdog | Use a timed fixture with children and bounded output. Check completion reason, empty process group and released resources. | Pending |
| [SEC-RES-004](requirements.md#sec-res-004) | Host admission controller | Run two tasks and have one exceed its audit quota. Confirm that it ends, the other finishes and containment events are still recorded. Exceed the host ceiling once by task count and once by combined reservation, and confirm refusal without reducing running tasks' reservations. Submit an oversized policy and an oversized request and confirm refusal before evaluation. | Pending |
| [SEC-AUD-002](requirements.md#sec-aud-002) | Audit collector | Submit conflicting fixture metadata and confirm the trusted fields survive and reported intent stays labelled. | Pending |
| [SEC-AUD-003](requirements.md#sec-aud-003) | Execution observer | Replay successful, denied, signalled and interrupted commands. Compare protected records with the external observer and check coverage labels. | Pending |
| [SEC-AUD-004](requirements.md#sec-aud-004) | Audit writer | Verify workload access is denied, duplicate delivery preserves one event and a missing sequence produces a gap report. Attempt to alter the store under the owner's ordinary identity and confirm it fails. List the identities on each platform that can still alter it. | Pending |
| [SEC-AUD-005](requirements.md#sec-aud-005) | Admission controller | Interrupt the audit sink before dispatch and after dispatch. Confirm zero unaudited starts, available shutdown and explicit unresolved outcomes. | Pending |
| [SEC-AUD-006](requirements.md#sec-aud-006) | Evidence store | Use synthetic secrets and source text. Verify redaction, denied and allowed reads, read auditing and expiry under the retention policy. | Pending |
| [SEC-AUD-008](requirements.md#sec-aud-008) | Audit collector | Confirm an intact finished session is reported as complete. From copies, remove the closing record alone, then the last several records with it. Stop a producer without a clean close. Confirm each session is reported as incomplete although its remaining sequence has no gap. | Pending |
| [SEC-PLAT-002](requirements.md#sec-plat-002) | Backend preflight | On both Linux CPUs exercise a permitted profile, then remove access to a required facility such as KVM or a delegated controller. Expect a refusal naming the gap, no workload marker and no host fallback. | Pending |
| [SEC-PLAT-003](requirements.md#sec-plat-003) | Isolation supervisor | Repeat ZB-M1 isolation, network, quota, audit and cleanup checks on each CPU with matching images. Supply a mismatched image and require refusal before guest code runs. | Pending |
| [SEC-PLAT-004](requirements.md#sec-plat-004) | Resource resolver | On both Linux CPUs open an allowed file, then try to reach an out-of-scope file through a symbolic link and another alias. Replace a path between the check and the open. Compare resolved identity with the grant and require denial outside scope. | Pending |
| [SEC-PLAT-006](requirements.md#sec-plat-006) | Launcher | On both Linux CPUs, run a workload that exits with zcage's own refusal code and prints a perfect copy of a refusal. Confirm the caller's result does not change and the channel is not open inside the workload. Remove a required backend and expect refused, with the missing item named and no workload marker. Kill zcage before it sends any message, and again after it reports the launch going ahead. Confirm both are unresolved, neither a refusal nor a success. Close the channel before that report and confirm nothing starts. Close it after and confirm the audit still holds the outcome. Lose an exit status and confirm it is reported as unknown, neither as a refusal nor as a success. As the same user, ask later by request ID and confirm the answer matches the audit. As another user, and with an ID that has no record, expect unknown and nothing more. With one prerequisite removed and another that cannot be checked, ask which profiles can run. Confirm that no workload starts, that the answer names both prerequisites, and that a profile needing the unchecked one is reported as unknown, never as available. | Pending |
| [SEC-PLAT-007](requirements.md#sec-plat-007) | Launcher | On both Linux CPUs, start two launches as one user and one as a second user. As the first user, list the running launches and confirm that exactly their own two appear, by request ID. As the second user, list launches and confirm that none of the first user's appear. Then try to stop one of them, and an ID that has no record. Confirm that both answers are unknown, that they do not differ or reveal that the launch exists, and that it keeps running. As the first user, stop one of their launches by its ID and confirm that the other two keep running. Kill the program that started the first user's other launch, confirm that the launch is still listed, then stop it by its ID. For each stop, confirm the result that [SEC-RES-002](requirements.md#sec-res-002) requires: completion reason, empty process group and released resources. Delay the end of a stopped launch. Confirm that the answer to the stop says only that the request was accepted, and that the end is reported separately once it happens. Repeat the stop before and after the end, and confirm that neither changes the launch's reported or recorded outcome. | Pending |

## ZB-M2

**Disposable workspaces**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-FS-003](requirements.md#sec-fs-003) | Workspace manager | Build against a pinned fixture. Confirm edits stay private and the original checkout remains unchanged. | Pending |
| [SEC-OUT-001](requirements.md#sec-out-001) | Artifact exporter | Exercise accepted and rejected artifact fixtures. Confirm no checkout changes before acceptance and only reviewed paths change afterward. | Pending |
| [SEC-OUT-002](requirements.md#sec-out-002) | Output renderer | Repeat the ZB-M1 fixtures in the patch view, in file names as well as content. Add a remote image link and confirm nothing is fetched. | Pending |
| [SEC-OUT-003](requirements.md#sec-out-003) | Artifact exporter | Propose a patch that adds a hook, a build script, an editor task and a CI definition, changes an existing one of each, and edits an ordinary source file. Confirm every one except the source file is listed separately before acceptance, with the notice that the list may be incomplete. | Pending |

## ZB-M3

**Mediated agent execution**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-POL-003](requirements.md#sec-pol-003) | zcage-policy | Run the pinned Verus checks on release code for revocation, single-use approval and budget arithmetic, with negative fixtures for each. Review the relationship between modeled transitions and actual broker transactions. ZB-M3 is complete only when these proofs pass. | Pending |
| [SEC-POL-004](requirements.md#sec-pol-004) | Policy store and loader | Accept a policy revision, restore an older and looser one, and confirm refusal. Confirm that the owner can deliberately accept it and that this decision is recorded. | Pending |
| [SEC-AUTH-003](requirements.md#sec-auth-003) | Capability broker | Exercise two projects and a child grant. Only the authorized subject, operation and object may succeed. | Pending |
| [SEC-AUTH-004](requirements.md#sec-auth-004) | Revocation manager | Use a controlled clock and active stream. Verify subsequent calls fail, descendants lose access and the stream closes. Set the host clock back during a session and confirm that expired access stays denied. | Pending |
| [SEC-NET-002](requirements.md#sec-net-002) | Egress gateway | Use controlled resolver and redirect fixtures with permitted and restricted addresses. Confirm only the intended service receives a request. | Pending |
| [SEC-FLOW-001](requirements.md#sec-flow-001) | Data policy broker | Grant read and destination permissions separately. Verify export still requires a matching data-flow rule, including inference and messaging. | Pending |
| [SEC-FLOW-002](requirements.md#sec-flow-002) | Data policy broker | Ask from outside the sandbox about a permitted destination, a denied one, and one for a session the broker does not know. Expect permitted, denied and unknown. Ask about a session with unclassified data and expect denied, as [SEC-FLOW-001](requirements.md#sec-flow-001) requires. Confirm that each answer gives the policy revision, how long it holds and a reason code. Put markers in file, project and session names and confirm that none appears. With a test client, present an answer for a different session, destination or purpose and confirm it is not accepted. Let an answer expire and confirm it counts as unknown. Change the policy so that a permitted destination becomes denied, then change it back. Do the same by changing the session's access. After each of the four changes, confirm that the new answer is reported and the earlier one no longer holds. From inside the sandbox, have the workload claim what it has read, and separately send a message that poses as zcage's answer. Confirm that neither changes the answer and that the program asking never receives either as one. | Pending |
| [SEC-CRED-001](requirements.md#sec-cred-001) | Credential broker | Use synthetic credentials and a mock upstream. Inspect workload-visible channels and audit records on success, rejection and expiry. | Pending |
| [SEC-RES-003](requirements.md#sec-res-003) | Budget broker | Run concurrent reservations, duplicate requests and boundary values. Compare the final ledger and number of upstream calls with expected totals. | Pending |
| [SEC-RES-004](requirements.md#sec-res-004) | Host admission controller | From one task exceed the broker request rate and the pending approval limit. Confirm the excess is refused and a second task's calls and approval requests still proceed. | Pending |
| [SEC-AUD-007](requirements.md#sec-aud-007) | Tool and inference broker | Compare a mock invocation to the correlated evidence and telemetry. Verify prohibited fields are absent and omissions are visible. | Pending |
| [SEC-HITL-001](requirements.md#sec-hitl-001) | Approval service | For each action class, exercise denial, timeout and approval with a mock service. Only the approved action may reach it. From an unconfined process sharing the owner's user ID, try to answer the prompt and confirm no approval is accepted. Where a platform cannot prevent this, record the capability as Unsupported there. | Pending |
| [SEC-HITL-002](requirements.md#sec-hitl-002) | Authorization broker | Race terminal and mobile responses. Change one field at a time and revoke authority. Confirm at most one matching effect and no expanded privileges. | Pending |
| [SEC-HITL-003](requirements.md#sec-hitl-003) | Approval service | With a test build, sign a valid approval with an enrolled test key and confirm it causes one action. Confirm refusal of an unenrolled key, of a revoked key from the moment it is revoked, and of the test key by a released build. From a program running as the owner, try to enrol a key, read or change the key list and stop the notice to enrolled devices, and confirm none succeeds. Enrol another test key and confirm every enrolled device is told. In a released build, confirm that every action that needs an approval is refused and that the capability report says Unsupported. | Pending |
| [SEC-OUT-002](requirements.md#sec-out-002) | Output renderer | Repeat the ZB-M1 fixtures in the approval prompt and evidence viewer. Add forged approval text and a remote image link to the payload. Confirm the real target stays visible, nothing is fetched and the stored record matches what was displayed. | Pending |

## ZB-M4

**Independent verification**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-VER-001](requirements.md#sec-ver-001) | Independent verifier | Compare a clean run with a builder-supplied report. Only the independent result may satisfy the verification gate. Include a patch that writes a forged pass report and one that ends the check early with a success code. Confirm neither yields a pass. State with each result that a pass assumes the patch did not defeat the check from inside. | Pending |
| [SEC-VER-002](requirements.md#sec-ver-002) | Acceptance controller | Substitute a different fixture revision after review and confirm that acceptance waits for new evidence. | Pending |

## ZB-M5

**Backend conformance**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-GOV-002](requirements.md#sec-gov-002) | Backend maintainers | Run the shared conformance suite per backend and demonstrate explicit refusal for each unsupported profile. | Pending |
| [SEC-PLAT-004](requirements.md#sec-plat-004) | Resource resolver | Repeat the ZB-M1 checks on each native host. Check an allowed file and an out-of-scope alias on each filesystem. Include case variants, symbolic links and Windows junctions. Compare resolved identity with the broker record and require denial outside scope. | Pending |
| [SEC-PLAT-005](requirements.md#sec-plat-005) | Backend conformance suite | Replay the Linux control suite per claimed backend, including descendant teardown and audit completion. Request a native workload from a Linux-only guest backend and verify explicit refusal. Record unsupported cells under SEC-GOV-002. | Pending |
| [SEC-HITL-003](requirements.md#sec-hitl-003) | Approval service | On at least one platform, without zrig, enrol a key, approve an action and confirm it happens once. Repeat the ZB-M3 refusals, enrolment attempts and notices with that way of approving. Confirm that a platform without one reports approvals as Unsupported and refuses the action. | Pending |

## ZB-M6

**Assurance review**

| Requirement | Responsible component | Verification method and expected result | Evidence |
| --- | --- | --- | --- |
| [SEC-GOV-003](requirements.md#sec-gov-003) | Release engineering | Review a sample release manifest and confirm a missing proof, stale integration result or unsupported claim blocks that claim. Withdraw a backend version and confirm that claims depending on it are withdrawn. | Pending |
| [SEC-POL-003](requirements.md#sec-pol-003) | zcage-policy | Run pinned Verus checks on release code and negative fixtures for resource isolation and terminal lifecycle states, and repeat the ZB-M3 proofs. Review the relationship between modeled transitions and actual broker transactions. | Pending |

## Recorded results

### SEC-GOV-001 design review

| Field | Record |
| --- | --- |
| Result | **Passed** as a design review. It demonstrates no control |
| Subject | [Threat model](https://github.com/zestfuldevelopment/zcage/blob/69f011de87b739c0edaeeac92a650c0a6b306cdf/docs/threat-model.md) and [Linux backend decision](https://github.com/zestfuldevelopment/zcage/blob/69f011de87b739c0edaeeac92a650c0a6b306cdf/docs/decisions/0001-linux-backend.md) at `69f011d` |
| Revision reviewed | `278392e2e90231de74c82cf3e468d0ddbac2fb76`, merged as `69f011de87b739c0edaeeac92a650c0a6b306cdf` with identical text in both documents |
| Verification method | The SEC-GOV-001 row above at `278392e2e90231de74c82cf3e468d0ddbac2fb76` |
| Backend and profile | gVisor is chosen for ZB-M1, and Cloud Hypervisor was compared. gVisor was assessed from documentation, source and an incomplete [trial](decisions/0001-trial-results.md) on GitHub machines. Cloud Hypervisor was assessed from documentation and source, and was not installed or run. No profile exists yet |
| Configuration and toolchain | `git diff --check` and automated checks of the Markdown links, anchors, tables, requirement map and source keys |
| Expected | The result that the SEC-GOV-001 row describes |
| Observed | Eleven boundaries have all six STRIDE entries, with a reason for the one marked not applicable. The failure table names what breaks each guarantee. All 17 gaps have a disposition. The backend decision maps all 31 ZB-M1 requirements and gives a setting or control for 20 gVisor and 11 Cloud Hypervisor downgrade paths |
| Limits | The reviewer did not re-read vendor sources that had not changed. No configuration is evaluated. The condition that `runsc` never opens task files as root is not yet met and still blocks [SEC-ISO-005](requirements.md#sec-iso-005). [SEC-PLAT-007](requirements.md#sec-plat-007) was added after this review, which does not cover it |
| Reviewer and date | cage-review, 23 December 2026, [verdict on pull request 36](https://github.com/zestfuldevelopment/zcage/pull/36#issuecomment-8005344535), which builds on the [full review](https://github.com/zestfuldevelopment/zcage/pull/35#issuecomment-8003104341) on pull request 35 |

Since that review, [the test-only helper has met the condition on `runsc`](decisions/0001-linux-backend.md#what-is-shown-so-far) within named limits. The installed helper has not, no configuration is evaluated, and SEC-ISO-005 stays Pending.

Repeat this review when the backend decision or a boundary changes. Of three earlier reviews, [the first](https://github.com/zestfuldevelopment/zcage/pull/1#issuecomment-7966234339) covered the threat model at `7cd059d`, before the backend was chosen. [The second](https://github.com/zestfuldevelopment/zcage/pull/13#issuecomment-7969749003) covered both documents, merged as `ef3967c`, before the trial. [The third](https://github.com/zestfuldevelopment/zcage/pull/35#issuecomment-8004170248) covered both, merged as `4f627c2`, after the trial.

### ZB-M0 runs

| Field | Record |
| --- | --- |
| Used by | Every ZB-M0 record below. Each adds its own tests, results and limits |
| Source revision | `8c479841dcc05017126b2059708c6081838873b3` on `main`, tree `51913c9e3b8d01c7f8765d40c02d8ac2e69e6b5c` |
| Toolchain | Rust 1.100.1 (`20ddd0171`). For the proof, also Verus 0.2026.12.20.7c69201 with its bundled Z3 4.16.0, and `vstd` 0.0.0-2026-12-20-0236 |
| Configuration | The committed workflows and lock files. No backend or profile is involved, because nothing is sandboxed |
| CI runs | [Proof](https://github.com/zestfuldevelopment/zcage/actions/runs/51206634810) on Linux x86-64. [Audit](https://github.com/zestfuldevelopment/zcage/actions/runs/51206634726) on Linux x86-64, macOS ARM64 and Windows x86-64. [Native](https://github.com/zestfuldevelopment/zcage/actions/runs/51206634681) and [standalone](https://github.com/zestfuldevelopment/zcage/actions/runs/51206634702) on those three and Linux ARM64. All four succeeded |
| Kept records | [Run records and their digests](evidence/zb-m0/README.md). GitHub deletes the originals on 23 March 2027 |
| Rerun | On Linux ARM64 on 23 December 2026, from a clean clone at this commit, with the commands below. All passed: 44 workspace tests, the 12 documentation tests again with error codes checked, 16 runner tests, 1,135 of 1,135 vectors in debug and release builds, the audit checker with 0 failures, and the whole proof gate. The gate gave the same outcome as CI for each required function, break and self-test |
| Limits | Nothing calls the core, the loader or the decoder yet, so no result here shows enforcement. No isolation exists. The loader and the decoder are tested and not proved. The proof rests on Verus, Z3, `vstd`, the Rust compiler and the [stated assumptions](design/decision-contract.md#assumptions-and-unproved-callers) |
| Reviewer and date | cage-review, on [pull request 30](https://github.com/zestfuldevelopment/zcage/pull/30). The verdict there names the approved head. Evidence gathered by cage-evidence, who wrote none of the code, on 22 and 23 December 2026 |

To repeat the checks at that revision, from the repository root:

```sh
cargo test --locked --workspace
RUSTC_BOOTSTRAP=1 cargo test --locked --doc -p zcage-policy
cargo test --locked --manifest-path fixtures/decision-vectors/runner/Cargo.toml
cargo run --locked --manifest-path fixtures/decision-vectors/runner/Cargo.toml
cargo run --locked --release --manifest-path fixtures/decision-vectors/runner/Cargo.toml
cargo run --locked --manifest-path schemas/audit/check/Cargo.toml
bin=$(ci/install-verus.sh "$(mktemp -d)")
VERUS="$bin/verus" ci/proof-gate.sh
```

### SEC-GOV-004 approved proof changes

| Field | Record |
| --- | --- |
| Result | **Passed** for ZB-M0. Approvals are recorded. Nothing technically enforces them yet |
| Changes and approvals | [All 30 commits on `main`](evidence/zb-m0/proof-file-changes.md) through `8c479841dcc05017126b2059708c6081838873b3`, taken from the Git history and the review comments on GitHub |
| Expected | The result that the SEC-GOV-004 row describes |
| Observed: approvals | Fifteen merged pull requests change proof files. The proof owner approved each one at the exact head that was merged, before the merge, and the proof files merged are the ones approved. Seven of those approvals, and the one for PR 14, came before the proof owner was designated. The list marks them |
| Observed: project owner | The project owner looked over the complete list on 23 December 2026. It covers every commit through `8c479841dcc05017126b2059708c6081838873b3`. The project owner also decided that "specifications" does not include the text of the requirements or of this matrix. Commits `eeea48b` and `17dab8e` changed only such text and other documents, and have no approval |
| Observed: job permissions | [`proof.yml`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/.github/workflows/proof.yml), [`audit.yml`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/.github/workflows/audit.yml) and [`native.yml`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/.github/workflows/native.yml) grant only `contents: read`, and [`standalone.yml`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/.github/workflows/standalone.yml) grants nothing. These are all the workflows, and all of them run on pull requests. None names a secret or uses `pull_request_target`. The default workflow permission is read. The repository has no Actions, organization or Dependabot secret, no variable and no environment |
| Observed: past evidence | The records of three finished pull request runs were downloaded and read without their logs: [proof 51198794423](https://github.com/zestfuldevelopment/zcage/actions/runs/51198794423), [audit 51198794559](https://github.com/zestfuldevelopment/zcage/actions/runs/51198794559) and [native 51197761882](https://github.com/zestfuldevelopment/zcage/actions/runs/51197761882). They give the commit, tools, expected and observed results. [The ZB-M0 records](evidence/zb-m0/README.md) were retrieved the same way |
| Limits | Authors and reviewer share one GitHub login, so GitHub does not show who wrote an approval. Comments can be edited later. None of these showed an edit on 23 December 2026. Nothing technically blocks an unreviewed merge until GitHub enforces the approval, which is due before the first public release. Read-only access holds for the workflows inspected. GitHub documents that someone who can push a branch can add a workflow there that asks for more, and this was not tested |
| Reviewer and date | cage-review, on [pull request 30](https://github.com/zestfuldevelopment/zcage/pull/30). The verdict there names the approved head. Evidence gathered by cage-evidence, who wrote none of the code, on 22 and 23 December 2026 |

### SEC-POL-001 policy loader

| Field | Record |
| --- | --- |
| Result | **Passed** as a test of the loader. No component loads a policy at run time yet |
| Implementation | `load` in [`crates/zcage-policy-loader/src/lib.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy-loader/src/lib.rs), for the [policy format](design/policy-format.md) |
| Tests | [`crates/zcage-policy-loader/tests/policies.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy-loader/tests/policies.rs): `sec_pol_001_valid_policies_load_with_their_format_and_digest`, `sec_pol_001_other_policies_are_rejected_for_the_expected_reason`, `sec_pol_001_only_the_owner_sets_policy`, `sec_pol_001_a_workload_cannot_widen_access`. Expected results are in [`fixtures/policy/cases.json`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/fixtures/policy/cases.json) |
| Runs | [ZB-M0 runs](#zb-m0-runs): native and local |
| Expected | The result that the SEC-POL-001 row describes |
| Observed | Five valid policies gave the listed rules, format version and SHA-256 digest. All 28 others were rejected with the listed code and place, among them `malformed`, `unknown_right`, `unknown_resource`, `unsupported_format` and, for a policy from the workload, `origin_not_owner`. A request for `read` and `write` under a policy that allows `read` was granted `read`, with `write` reported as withheld. A request for `write` alone was denied |
| Limits | The caller states where a policy came from, and nothing checks that yet. The test builds its request directly, without the request decoder |
| Reviewer and date | cage-review, on [pull request 30](https://github.com/zestfuldevelopment/zcage/pull/30). The verdict there names the approved head. Evidence gathered by cage-evidence, who wrote none of the code, on 22 and 23 December 2026 |

### SEC-POL-002 policy rules and unknown values

| Field | Record |
| --- | --- |
| Result | **Passed**. The rules are proved. Reading policies and requests is tested |
| Implementation | `decide` and `judge` in [`crates/zcage-policy/src/decision.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/src/decision.rs), `Policy::is_valid` and `Policy::allowance` in [`crates/zcage-policy/src/model.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/src/model.rs), `load` in [`crates/zcage-policy-loader/src/lib.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy-loader/src/lib.rs), `decode` in [`crates/zcage-request-decoder/src/lib.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-request-decoder/src/lib.rs) |
| Proofs | `decide` ensures `correct`, defined in [`crates/zcage-policy/src/contract.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/src/contract.rs). It covers unknown rights, and a missing policy, time or resource. `tightening_adds_nothing` and `edits_that_tighten` in [`crates/zcage-policy/src/consequences.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/src/consequences.rs) cover tightening. Rule evaluation is inside the proof: `Policy::allowance` ensures that a right is in its result exactly when some rule allows it |
| Deliberate breaks | In [`ci/proofs/zcage-policy/mutants`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/ci/proofs/zcage-policy/mutants): `drop-unknown-right`, `drop-unknown-requested`, `drop-unknown-delegable`, `missing-policy-as-empty`, `missing-time-as-zero`, `missing-resource-as-default`, `drop-policy-validity`, `first-rule-only`, `other-subject-rules`, `other-resource-rules`, `no-rules-allows-all`, `tightening-adds-a-right` and `tightening-changes-nothing` |
| Tests | [`crates/zcage-policy/tests/decisions.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/tests/decisions.rs): `sec_pol_002_*`. [`crates/zcage-policy-loader/tests/policies.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy-loader/tests/policies.rs): `sec_pol_002_an_unknown_right_is_never_dropped`. [`crates/zcage-request-decoder/tests/requests.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-request-decoder/tests/requests.rs): `sec_pol_002_*`, with expected results in [`fixtures/request/cases.json`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/fixtures/request/cases.json) |
| Runs | [ZB-M0 runs](#zb-m0-runs): proof, native and local |
| Expected | The result that the SEC-POL-002 row describes |
| Observed | The unpatched source verified. Each break failed on its expected obligation. Without the unknown-right check, `judge` failed its postcondition. The loader refused a policy with an unknown right wherever it stood in the list. The decoder kept the unknown flag on the set that named it, so the core denied the request with `RightUnknown`. All 56 invalid requests were refused with the listed code and place |
| Limits | The core treats a resource as unknown when the host reports none. The host must resolve names correctly. Tightening is proved for a valid earlier policy and the same authorities and request |
| Reviewer and date | cage-review, on [pull request 30](https://github.com/zestfuldevelopment/zcage/pull/30). The verdict there names the approved head. Evidence gathered by cage-evidence, who wrote none of the code, on 22 and 23 December 2026 |

### SEC-AUTH-001 delegation rule

| Field | Record |
| --- | --- |
| Result | **Passed**. The rule is proved for every input, for the core alone |
| Implementation | `decide` and `judge` in [`crates/zcage-policy/src/decision.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/src/decision.rs) |
| Proof | `decide` ensures `correct`: a grant exactly when `grantable` holds, with the exact intersection, and otherwise the first reason that applies. Its definitions are in [`crates/zcage-policy/src/contract.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/src/contract.rs). `one_outcome` shows that this allows one outcome for each input. `decide` has no `requires`, and the gate refuses one on any exported function (`lint.requires-exported`) |
| Deliberate breaks | In [`ci/proofs/zcage-policy/mutants`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/ci/proofs/zcage-policy/mutants): `drop-request`, `drop-parent`, `drop-policy`, `drop-liveness`, `drop-resource-match`, `held-for-delegable` and `always-deny`. Each has an `.expect` file that names the function, the diagnostic and the failed clause. Beyond what the row asks, every other check in `judge` has a break too. The four that handle a missing value cannot just be deleted, as [`ci/README.md`](../ci/README.md#checks-that-cannot-just-be-deleted) explains |
| Tests | [`crates/zcage-policy/tests/decisions.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/tests/decisions.rs): `sec_auth_001_allowed_read_is_granted`, `sec_auth_001_write_outside_policy_is_denied`, `sec_auth_001_inactive_parent_is_denied`, `sec_auth_001_expiry_is_exact`. [`fixtures/decision-vectors/vectors.json`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/fixtures/decision-vectors/vectors.json): `grant ID: the parent's`, `grant ID: another record's`, `grant ID: a revoked record's` |
| Runs | [ZB-M0 runs](#zb-m0-runs): proof, native and local |
| Expected | The result that the SEC-AUTH-001 row describes |
| Observed | All 39 required functions verified, with no assumption found in the source. All 45 breaks failed as listed. Each of the seven above failed the postcondition `correct` in `judge`. The read was granted. The write was denied. Revoked, terminated and expired parents were each denied for that reason. With a live parent and a right in common, an expired request and a grant ID in use were denied |
| Limits | The core cannot tell whether an ancestor beyond the parent has been revoked. The vectors include a case that shows this. Callers must supply true identities, state and time, and commit a grant before using it. Nothing checks that yet |
| Reviewer and date | cage-review, on [pull request 30](https://github.com/zestfuldevelopment/zcage/pull/30). The verdict there names the approved head. Evidence gathered by cage-evidence, who wrote none of the code, on 22 and 23 December 2026 |

### SEC-AUTH-005 sealed grants

| Field | Record |
| --- | --- |
| Result | **Passed** for safe Rust code outside the core |
| Implementation | `Grant` in [`crates/zcage-policy/src/decision.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/src/decision.rs) |
| Tests | The 12 documentation tests in [`crates/zcage-policy/src/seal.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/src/seal.rs). Each attempt that must not compile has a twin that does and differs only in the type |
| Runs | [ZB-M0 runs](#zb-m0-runs): native and local. **CI does not check the reason for a rejection**, because stable Rust ignores the error codes in these tests. The local run with `RUSTC_BOOTSTRAP=1` checks them |
| Expected | Constructing fails with `E0451`, widening and altering with `E0616`, and deserializing with `E0277`. Code that uses a returned grant compiles |
| Observed | All 12 passed on the four native hosts. They passed again locally with the error codes checked: nine attempts that must not compile, and three examples that must |
| Limits | Unsafe code in the same process could still forge a grant. A change that made an attempt fail for another reason would pass CI, so repeat the local run after any change to `Grant` or its tests |
| Reviewer and date | cage-review, on [pull request 30](https://github.com/zestfuldevelopment/zcage/pull/30). The verdict there names the approved head. Evidence gathered by cage-evidence, who wrote none of the code, on 22 and 23 December 2026 |

### SEC-AUD-001 audit schema

| Field | Record |
| --- | --- |
| Result | **Passed** for the schema and its examples. Nothing writes audit records yet |
| Implementation | [`schemas/audit/event.schema.json`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/schemas/audit/event.schema.json) and [`schemas/audit/envelope.schema.json`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/schemas/audit/envelope.schema.json), for the [audit schema](design/audit-schema.md) |
| Tests | The checker in [`schemas/audit/check/src/main.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/schemas/audit/check/src/main.rs), with the records in [`fixtures/audit/accept`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/fixtures/audit/accept) and the cases in [`fixtures/audit/reject.json`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/fixtures/audit/reject.json). The five faults in the row are the cases `field-missing`, `absent-without-reason`, `completion-without-exit-status`, `workload-rationale-labelled-host-observed` and `unknown-schema-version` |
| Runs | [ZB-M0 runs](#zb-m0-runs): audit and local |
| Expected | The result that the SEC-AUD-001 row describes |
| Observed | All 28 example records were accepted, including those with unknown values. All 298 faulty records were rejected with the expected fault. Each of the five cases above gave exactly one fault, the expected one. Of all 298, 276 gave one fault and 22 gave others as well |
| Limits | The committed checker requires the expected fault to be reported, but not to be the only one. The counts came from a copy with one added line that prints the number of faults for each case, so CI does not repeat them |
| Reviewer and date | cage-review, on [pull request 30](https://github.com/zestfuldevelopment/zcage/pull/30). The verdict there names the approved head. Evidence gathered by cage-evidence, who wrote none of the code, on 22 and 23 December 2026 |

The added line, placed after `verdict` is set for each case in `reject.json`:

```rust
if let Verdict::Rejected(f) = &verdict { println!("COUNT {} {} {:?}", f.len(), case.name, f); }
```

### SEC-PLAT-001 portable core

| Field | Record |
| --- | --- |
| Result | **Passed** for the decision core on the four native hosts. It says nothing about running a workload on them |
| Implementation | [`crates/zcage-policy/src`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/crates/zcage-policy/src) |
| Vectors | [`fixtures/decision-vectors/vectors.json`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/fixtures/decision-vectors/vectors.json), SHA-256 `72bc6604f218e5586b61940eafcbb112ce556071befd6fdd4fb6e7dd73d30d4f`: 111 named cases and all 1,024 combinations of requested, held, delegable and allowed rights and requested delegation for one file tree. The names of the cases show the excessive, boundary-time, expired, inactive-parent, unknown-right and mismatched-resource requests |
| Hosts | Native: [Linux ARM64](evidence/zb-m0/record-native-ubuntu-24.04-arm-1.json), [Linux x86-64](evidence/zb-m0/record-native-ubuntu-24.04-1.json), [macOS ARM64](evidence/zb-m0/record-native-macos-15-1.json), [Windows x86-64](evidence/zb-m0/record-native-windows-2025-1.json). The [proof](evidence/zb-m0/proof-evidence-1.json) ran separately on Linux x86-64 |
| Expected | The result that the SEC-PLAT-001 row describes |
| Observed | On each host all 1,135 vectors matched, in debug and release builds. A wrong reason, a wrong grant and a wrong row each failed the run, and a file with a case removed was refused. cage-evidence wrote a separate model from the [decision contract](design/decision-contract.md), without using the core or the runner. It gave the committed answer for every case and combination |
| Platform-dependent code | None found. The gate refuses conditional compilation, `usize`, `isize`, casts to number types, raw pointers and any library name outside a short list ([`ci/gate/src/lint.rs`](https://github.com/zestfuldevelopment/zcage/blob/8c479841dcc05017126b2059708c6081838873b3/ci/gate/src/lint.rs)). cage-evidence also read all seven source files at this revision. The code that runs uses booleans, enums, `u64`, `u128` and `[u8; 32]`, and goes through each `Vec` with an iterator. It never uses a length, an index, a clock, a path or the environment |
| Limits | The gate would still accept a comparison of `Vec::len()`, which is a `usize`. The standard library and `vstd` were not inspected. The separate model is not committed. The vector file states that its answers were written from the contract, and the model supports that, but neither proves how they were written |
| Reviewer and date | cage-review, on [pull request 30](https://github.com/zestfuldevelopment/zcage/pull/30). The verdict there names the approved head. Evidence gathered by cage-evidence, who wrote none of the code, on 22 and 23 December 2026 |

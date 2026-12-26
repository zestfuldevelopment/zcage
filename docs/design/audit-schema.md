# Audit event schema

**Design for [SEC-AUD-001](../requirements.md#sec-aud-001) · ZB-M0 · Version `zcage.audit/v1`**

This defines what one stored audit record must contain and which records a reader must refuse. Collection, storage and admission are SEC-AUD-002 to SEC-AUD-006 at ZB-M1, and their rows in the [verification matrix](../verification-matrix.md) are Pending. The [collector's page](../../crates/zcage-audit-collector/README.md) says what of it is unfinished.

| File | Purpose |
| --- | --- |
| [`envelope.schema.json`](../../schemas/audit/envelope.schema.json) | What a reader can check without knowing the event type |
| [`event.schema.json`](../../schemas/audit/event.schema.json) | The full rules for known event types |
| [`evidence.schema.json`](../../schemas/audit/evidence.schema.json) | The protected evidence that a record refers to |
| [`schemas/audit/check`](../../schemas/audit/check) | The checker, a development tool |
| [`fixtures/audit`](../../fixtures/audit) | Accepted, unrecognised, rejected and malformed records, all synthetic |

Run every fixture, or judge your own records:

```sh
cargo run --locked --manifest-path schemas/audit/check/Cargo.toml
cargo run --locked --manifest-path schemas/audit/check/Cargo.toml -- record.json
```

## Present, or absent with a reason

Every fact is an object. It is either `present` with a `value` and a `source`, or `absent` with a `reason`. A missing member, a `null`, or an absence without a reason is rejected.

| Reason | Meaning |
| --- | --- |
| `not_applicable` | The field has no meaning for this event |
| `not_yet_known` | The value did not exist when the event happened |
| `not_supplied` | The caller or workload gave no value |
| `not_observed` | It could have been observed, but was not |
| `not_observable` | This backend gives the host no view of it |
| `capture_policy` | Policy says not to record it |
| `redacted` | It was observed and removed as sensitive |
| `unknown` | The producer cannot say which of these applies |

Each field allows only some reasons. For example, a terminated workload's exit status may be `unknown`, but never `not_applicable`.

## Who said it

| Source | Meaning |
| --- | --- |
| `host_observed` | The launcher, supervisor or collector saw it from outside the guest |
| `broker_observed` | The broker saw it while mediating an operation |
| `workload_statement` | The running workload said it, or anything else inside the guest did |
| `caller_statement` | Whoever asked for the launch or the cancellation said it, from outside the sandbox it concerns. The host does not vouch for it |

Workload statements appear only under `workload_statements`, and caller statements only under `caller_statements`. The schema fixes the allowed sources for each field, so a relabelled statement is rejected. A workload can never be a `producer`.

`rationale` and `claimed_identity` belong to whoever made the request:

| Request | Where they are recorded |
| --- | --- |
| Launch | `caller_statements` of `authorization.decision` or `launch.refused`. The new workload has not started, so it cannot have said anything |
| Operation by a running workload | `workload_statements` of `authorization.decision` |
| Explicit cancellation | `caller_statements` of `cancellation.request` |
| Cancellation the host triggered, such as a time limit | `not_applicable`, because nobody asked |

`launch.intent` does not repeat them. Its `authorization_event_ids` name the decisions that have them. `request_id` is not enough, because one request may have several decisions.

A host-triggered cancellation has no `requested_by` either. If the trigger is unknown, these fields may be unknown too.

Two triggers name a process that is gone. With `launcher_gone` it is zcage's own launcher. With `caller_gone` it is the program that asked for the launch: from ZB-M3 on, zcage stops a program that has a budget or credentials when that happens. Nothing writes `caller_gone` before ZB-M3.

`input_tokens` in the cost of an outcome counts all input: new, read from a cache and written to a cache.

**Exit status depends on the backend.** If the host learns the exit code only from a process inside the guest, that code is a workload statement. Record `exit_status` as `not_observable` and put the code in `reported_exit_status`. The `completion-guest-reported-exit` fixture shows this. Whether a backend can observe exit status from outside belongs in the backend decision.

**What a task could use, and what ended it.** `root_image` is the name and version of the image from the reviewed list, and `limits` gives each limit of the task by its name, such as `memory_bytes`. `detail` is the helper's reason in a refusal, and in an outcome why the task did not start or the name of the limit that ended it, as `limits` has it. The names are not closed lists, so a new limit or reason needs no new version. They are zcage's own, from the lists in the code. No text from the caller, the task or the machine goes there: a message holds numbers and codes, and no name. Names in `detail`, `limits` and `unmet` can be added without a new version, so a reader that doesn't know a name relies on `reason`, `cause` and `result` alone. **`detail` is for the audit and is not given to the caller.** What a caller is told about a refusal stays the request ID, one reason and the names of unmet prerequisites. **No writer knows the root image yet,** so `root_image` is `not_observed`. So is `detail` where the reason did not reach the writer. A backend without a root image says `not_applicable`.

**Which records have a `detail`.** A refusal has none where no helper was asked: `caller_not_authenticated`, `invalid_request` and `input_not_granted`. After `input_refused` or `order_refused` it is the helper's reason or `not_observed`. An outcome of `workload_exit` has none. After `setup_failed`, `resource_limit_kill` or `host_failure`, and without a cause, it is named or `not_observed`.

## Event types and mandatory fields

Every record carries `schema_version`, `event_id`, `event_type`, `phase`, `producer`, `event_time`, `ingestion` and `body`. Every workload event also carries `request_id`, `caused_by`, `who`, `where` and `why`. No listed field is optional. "Must be present" means that an absence with a reason is also refused.

| Event type | Phase | Must be present | May be absent with a reason |
| --- | --- | --- | --- |
| `authorization.decision` | standalone | Operation, decision, committed, grant ID, parent, requester, recipient, rights vocabulary, requested rights, generation, requested expiry | Input, request time, decision time, prompt and tool input references, resource, reason, held, delegable and withheld rights, expiry |
| `launch.refused` | standalone | Reason | Request time, the helper's reason (`detail`), unmet prerequisites, profile, authorization event, caller, workload, sandbox |
| `launch.intent` | intent | Authorization events, profile, guest visibility | Root image, limits, command, working directory |
| `execution.started` | progress | Intent link | Start time |
| `cancellation.request` | progress | Intent link | Trigger, requester |
| `execution.outcome` | outcome | Intent link, result | Exit status, cause, `detail`, cancellation link, start, end, elapsed time, guest visibility, each cost |
| `producer.epoch_started` | standalone | Sequence 1 | Previous epoch and its last sequence |
| `producer.epoch_closed` | standalone | | Reason |
| `audit.read` | standalone | Requester, operation, decision | Target, for `check` only. Content, unless it is an allowed `read` |
| `requests.counted` | standalone | Requester, since, counts | |
| `evidence.expired` | standalone | Evidence, referring event, retention days | |
| `clock.read` | standalone | Boot ID, time since the boot | |
| `store.began` | standalone | Previous store, its last position and that record's digest, each or why it is absent | |

Workload events must always have the host and task present. All except `launch.refused` must also have the caller, workload and sandbox. From `launch.intent` onward they must also have the backend and policy revision.

**The start of a supervisor's session also has `ingestion.caller`,** present, or absent as `not_observed`, and no other record has it. It is the user whose launch the session is, as far as the collector knows: the one it set room aside for. The session's records name nobody before the intent. Being in `ingestion`, it is the collector's and not part of what was sent, so a start that is sent again is the same record.

See [Launch requests](#launch-requests), [Decisions](#decisions) and [Reads of the store](#reads-of-the-store) for the conditions on each. The last seven types are not workload events.

The contract's dimensions map to the record as follows.

| Dimension | Where it lives |
| --- | --- |
| Who | `who`, plus `claimed_identity` as a statement |
| What | `event_type` and `body`, including `payloads` in `authorization.decision` |
| When | Request: `requested_at` in `authorization.decision` and `launch.refused`. Decision: `decided_at_unix_ms` in the same record. Start, end and elapsed time: the outcome. Ingestion: `ingestion.ingested_at` |
| Where | `where`, plus `working_directory` in `launch.intent` |
| Why | `why`, plus `rationale` as a statement |
| Cost | `body.cost` in `execution.outcome` |

**Cost is part of SEC-AUD-001.** The audit field contract lists it, so every outcome must state each cost or say why it is missing. Measuring cost stays with SEC-RES-001, SEC-RES-003 and SEC-AUD-007.

## Launch requests

A refused launch does not always produce an `authorization.decision`. The policy core has no reason for an unsupported platform, and the host may refuse before asking it. Every launch request therefore ends in one of these:

| What happened | Record |
| --- | --- |
| No input was granted | A last `authorization.decision` with `denied` for each input that was decided, and nothing more |
| A required input was not granted in full, and some input was granted | `launch.refused` with `input_not_granted` |
| The host refused it for another reason, before or after a grant | `launch.refused` |
| The host went ahead | `launch.intent`, then an outcome. Setup failure is `not_started` |

**One request can have several decisions.** There is one for each input of a launch, which its `input` names. And if the state changes before a grant is committed, the host decides again, and SEC-AUD-003 records both. All of them share a `request_id`, and each has its own `event_id`.

- A `granted` record does not show that a launch happened. A later decision for the same input, even a denial, can replace it. A grant followed by another decision is not a gap.
- `launch.intent` names the decision it acted on for each input in `authorization_event_ids`. The list is not empty and names no decision twice.
- **Each decision can have a parent of its own**, because a root authority covers one resource. A record of a launch (the intent and what follows it) names a parent, in `who.parent`, only if every decision the launch acts on names that one. If they differ, `who.parent` and `why.delegation_chain` are both absent with `not_applicable`. **Here that does not mean that no authority was needed. It means that the decisions name different ones: see each of them**, through the intent's `authorization_event_ids`. An intent without a parent therefore names two decisions at least. Later events of the launch say what their intent says.
- A decision does not say that it was replaced. If a grant is the last record of its request, a reader cannot tell a lost record from a launch that never went ahead, and must treat it as a gap.

`launch.refused` gives one reason: `caller_not_authenticated`, `invalid_request`, `platform_unsupported`, `profile_unsupported`, `prerequisite_unmet`, `audit_unavailable`, `input_not_granted`, `input_refused` or `order_refused`. A later name needs no new version, and a reader that doesn't know one relies on the type of the event. zcage writes only these. With the launcher's commands (P8), which aren't built yet, it also writes `cancelled`, for a launch that was stopped before the start. `input_not_granted`, `input_refused` and `order_refused` come after a decision, which `authorization_event_id` must name. `input_not_granted` says that a required input was not granted in full, and names the decision about that input. `input_refused` says that the files of an input were refused, or that a repository file left out an input that nothing starts without. It names the decision about that input. `order_refused` says that the order to the helper was refused, and names the last decision of the request. `request_id` finds the others. For `platform_unsupported`, `profile_unsupported` and `prerequisite_unmet`, `unmet` must name every missing item, as SEC-PLAT-002 requires. The names are not a closed list until preflight exists at ZB-M1. For the inputs of a launch, `prerequisite_unmet` has four: `input_outside_zcage` and `input_without_other_resource` ([the owner's stores](zb-m1-stores.md#a-resource-that-touches-a-store)), and `inputs_within_limit` and `rules_within_limit` ([their design](zb-m1-inputs.md#one-limit-for-the-rules)).

Two limits apply. While the audit store is down, a refusal can be recorded only after recovery, and only if the launcher still holds it. Neither a denial nor a refusal records the command that was asked for.

### Caller correlation ID

`caller_statements.correlation_id` lets a caller join its own log to this one (INT-007). It is a lowercase UUID that the caller generates for one launch attempt.

- It appears on `authorization.decision` and `launch.refused`, because either may be the only record of a request. Later events reach it through `request_id`.
- It is a claim. It is never used for identity, authorization, deduplication or gap detection, and it never replaces `request_id`.
- For a launch it is present, or `not_supplied`, `redacted` or `unknown`. For a mediated operation inside a running workload it is `not_applicable`.
- A malformed ID is refused as `invalid_request` before anything starts. The record says `redacted` and never repeats the value, because free text could carry a credential into an append-only log.
- It is protected, because the host cannot tell what the caller encoded in it.

### Snapshot digest

`where.snapshot` holds a `digest` and the `rule` that produced it. **No rule is defined yet**, so what a digest covers is undefined until ZB-M2. Until then a launch may say `not_observed`. The name in the fixtures is a placeholder.

zcage runs the files, so a rule must cover paths, contents, file types, the executable bit and symlink targets. It must also state how it treats submodules, ignored files and uncommitted files. A digest that leaves out modes and symlinks cannot identify what ran. Digests are comparable only when their rules match, including digests from other tools.

## Decisions

`authorization.decision` records what the policy core was given and what it returned. The [decision contract](decision-contract.md) defines those inputs and results, the [denial reasons](decision-contract.md#denial-reasons) and their order. A policy with an unknown right is rejected whole, and the record gives the reason for what the core was given. If the loader rejects the document and the host supplies no accepted policy, the reason is `policy_unavailable`, with no policy revision. If the core receives a policy that holds an unknown right, the reason is `policy_invalid`, with that policy's revision.

Version `zcage.audit/v1` is fixed. [Versions and unknown types](#versions-and-unknown-types) lists what may be added to it. **So version 1 forbids only what can't be true,** because a rule can't be loosened later.

| Contract field | In the record |
| --- | --- |
| `decision`, `reason`, `grant_id`, `requester`, `recipient`, `resource`, `rights_vocabulary`, `requested`, `requested_delegable`, `held`, `delegable`, `withheld`, `generation` | `body`, under the same name |
| `decided_at`, `requested_expires_at`, `expires_at` | `body`, with `_unix_ms` added to the name |
| `parent_id` | `who.parent` |
| `policy_revision` | `why.policy_revision` |

`operation`, `input` and `committed` are in `body` but are not contract fields. The host records them, and the policy core does not see them. A decision about a launch names its `input`, and no other decision has one.

`committed` says whether the host added the granted authority to its state. A denial never is. zcage uses an input only with every right it asked for, so it does not commit a grant with a right withheld. A reader says access was given only for a committed grant that an intent names.

- **A grant** has at least one held right, plus `delegable`, `withheld` and an expiry. It has no reason. A narrowed request is a grant with a non-empty `withheld`.
- **A denial** has exactly one reason and none of those four fields.
- **Rights** in a grant under vocabulary 1 are `read` and `write`, on a `file_tree`. `rights_vocabulary` says which vocabulary a record used, and a later one has its own rights and kinds, without a new version of the records. Requested names are kept exactly as received, including unknown and repeated ones. A grant, and a denial for a reason after `right_unknown`, asked only for rights of its vocabulary, so there each is a name. They are requester text, so they are protected and must be escaped when shown.
- **Large integers** are decimal strings, because JSON readers round them. Times stay in the milliseconds the core was given.
- **Policy rules** come from the host, because the core does not report them. `why.policy_rules` lists every rule that matches the recipient's subject and the resource. It is empty when none does.

**`resource_unresolved` says that the host gave the core no resource.** It could not identify the folder: for example, it is missing, or another one is in its place. Then no rule matches, and `why.policy_rules` is empty. A folder that must not be an input at all is no such case. It refuses the launch before any decision, with `prerequisite_unmet` ([the owner's stores](zb-m1-stores.md#a-resource-that-touches-a-store)).

Some contradictions are visible in one record, because the contract fixes what a grant contains and the order of the reasons. They are refused:

| Record says | Must also hold |
| --- | --- |
| A denial | `committed` is false |
| `policy_unavailable` | No policy revision. Every other decision has one |
| `time_unavailable` | No decision time. Every later reason, and every grant, has one |
| `resource_unresolved` | No resource. Every later reason, and every grant, has one |
| `right_unknown` | A requested right that vocabulary 1 does not define for that kind of resource. Every later reason, and every grant, has none. Under any vocabulary at least one right was asked for |
| `request_expired` | A decision time at or after the requested expiry. For `no_common_rights` and every grant, it is before |
| A grant | `held` is within `requested`, `withheld` is the rest of `requested`, and `delegable` is what `requested_delegable` and `held` share |
| A grant, or a reason after `parent_unknown` | `grant_id` differs from `who.parent`. The parent exists, so its ID is in use |
| A grant | Its expiry is after the decision time and no later than the requested expiry |

Only `file_tree` has rights in vocabulary 1, so any right requested on another kind is unknown. A reason hides the ones after it. A record with `grant_id_in_use`, for example, may also hold an unknown right or a past expiry.

**The reasons are not a closed list.** A later name needs no new version and stands only beside `denied`: a reader that doesn't know it relies on `decision`. zcage writes only the names of the decision contract. The rows above hold for those names, and what is said of vocabulary 1 holds for records that name it.

The checker enforces the last four rows and the per-kind part of `right_unknown`, because they compare fields. A schema-only validator does not.

## Counted requests

A request that is refused because its user's [allowance](zb-m1-users.md#4-the-allowance) has no room gets no record of its own. The collector counts it, and once a day writes `requests.counted` for each user with a count. `requester` is the user, protected. `since` is when the first of them was refused. `counts` has `launches`, `results` and `reads`, each of which means at least that many: a crash can lose the counts of its last seconds.

`clock.read` records the collector's two clocks: the time of day, which is the record's event time, and the time since the computer started, on a clock that nobody sets and that also runs while the computer sleeps. `boot_id` says which start of the computer it is. The collector writes one at each of its starts, before it serves anybody, and one when the first clock moved by more than an hour against the second. While a start is behind the latest time in the log, it also writes one each hour. [Retention](zb-m1-evidence.md#6-retention) says how ages are corrected by them.

## Reads of the store

`audit.read` records a request to read the audit store or protected evidence. The collector writes it, so its producer's role is `collector`. So far the collector writes one for each `result` that it refuses, and there is no `read` yet. A user's own result and a `check` of the user's own sessions are not protected evidence, and are not recorded.

| Field | What it holds |
| --- | --- |
| `requester` | The user the kernel named. Protected |
| `operation` | `result`, `check` or `read` |
| `target` | What was asked for: `request_id` for `result` and `read`, and nothing for `check`. It need not exist. A `read` that gave content names the evidence too, in `store` and `object`. One of a single piece may name it when it gave nothing. A read of several pieces makes one record for each. zcage's collector names evidence only with `given` |
| `decision` | `allowed` or `denied` |
| `content` | What an allowed `read` gave: `given`, `expired`, `unavailable` or `nothing_recorded`. Otherwise `not_applicable` |

There is no reason for a denial, so a request for something that does not exist looks like one for another user's record. An administrator can still tell them apart, by looking for the target in the store.

## Intent and outcome

`launch.intent` is written before anything runs. Later events name it in `intent_event_id`. An `execution.outcome` closes it with one of three results:

- `terminated`: the workload ran and stopped. Exit status is present, or absent with a reason.
- `not_started`: nothing ran, so there is no exit status or time.
- `unresolved`: the host cannot say what happened. An exit status, cause or end time is refused.

An intent with no outcome is open. Readers show it as unresolved and never as success. After recovery, the supervisor writes an explicit `unresolved` outcome. If the true outcome is learned later, it may follow the `unresolved` one. The reverse is not allowed.

`cancelled` as a cause covers every host-requested stop, including time limits. The `cancellation.request` record holds the trigger. If that record was lost, the link is absent with a reason, and it cannot be `not_applicable`.

## Time, producers and gaps

`event_time` is the producer's clock. `ingested_at` is the collector's clock. They can disagree, and that disagreement is evidence, so the schema does not compare them. In a decision, `event_time` is when the record was made, and `decided_at_unix_ms` is the time the core used. `requested_at` is when the host received the initiating request. `authorization.decision` and `launch.refused` record it. A launch reaches its decisions through `authorization_event_ids`. Use `elapsed_us`, from a monotonic clock, for duration.

A producer has an `id`, a new random `epoch` each time it starts, and a `sequence` that begins at 1 in each epoch. A restart therefore looks like neither a gap nor a duplicate. `log_position` is the collector's own sequence across all producers.

Loss of the newest records leaves no gap in the sequence. It is detected in three ways:

1. An epoch without `producer.epoch_closed` has an unconfirmed end. The close gives its reason: `shutdown`, `upgrade`, or `new_store`, where an administrator began a new store and the record is the old one's last. Nothing writes `new_store` before ZCAG-84.
2. The next `producer.epoch_started` states the last sequence the producer had assigned, if it still knows.
3. An intent without an outcome stays open.

A producer that never restarts and has no open intent can still lose its last records unnoticed. ZB-M1 needs a heartbeat or an acknowledgement check to close that.

## Arguments and paths

**No record holds an argument.** `launch.intent` names the command in `body.command`, a [reference to evidence](#protected-evidence), and the evidence holds `executable` and `arguments`. The forms below are those of the evidence and of `working_directory`.

| Convention | Authoritative form | Encodings |
| --- | --- | --- |
| `posix` | The argument vector, including argument zero | `utf8`, or `base64` of the raw bytes |
| `windows` | The command line, as segments that concatenate to the exact string | `utf8`, or `utf16le_base64` for unpaired surrogates |

A Windows process receives one string, so its vector is always derived. `method` says whether the launcher held the vector and quoted it, or which parser split the string. `utf8` is required whenever the text is well formed, so equal arguments are written the same way and readable text cannot hide behind base64.

The schema checks base64 syntax only. The checker also decodes each argument and path. It refuses a NUL, half a UTF-16 code unit, base64 that is not canonical, and text that should have been `utf8`. Any other reader or collector must do the same.

A sensitive argument is replaced in place by `{"encoding": "withheld", "withheld_reason": …}`. Position and count survive, and its length and digest are not recorded. The reasons are `suspected_credential`, `declared_sensitive`, `capture_policy` and `exceeds_limit`. On Windows, an argument withheld from the vector must also be withheld from the command line, and the reverse.

Detecting credentials in arguments is best effort. An undetected one will be kept, so arguments are only ever in protected evidence.

## Sensitivity

Each field has an `x-sensitivity` class in the schema, not in the record, so a producer cannot downgrade it. `fixtures/audit/protected-fields.json` lists the protected fields, and the checker fails if the schema differs.

- `routine` fields may go to telemetry.
- `protected` fields stay in the evidence store: caller (also in the `ingestion` of a supervisor's session start, where it is the collector's knowledge of whose launch the session is), requester (of a decision, a cancellation or a read), snapshot digest, destination, working directory, command, prompt and tool input references, requested rights, and all caller and workload statements.

Credentials belong in neither class.

## Protected evidence

`body.command` of `launch.intent` is present with `store`, `object`, `digest`, `size_bytes` and `omissions`, or absent with `capture_policy` where capture is switched off. The digest and size are of the stored, encrypted file, so a check of them needs no key and the digest confirms no guess about the content. The collector writes the file before the record and takes no intent without it. The helper's own log, which it writes while nothing connects it to the collector, keeps no evidence and says `capture_policy`.

The file's content is the document of `evidence.schema.json`: `schema_version`, `executable` and `arguments`, the last two in one convention. [The design](zb-m1-evidence.md) says how it is encrypted, bound to its record and expired. `evidence.expired` names the evidence, the event whose record refers to it and the retention time. For a command that record is the intent.

## Prompts and tool inputs

Prompts, tool inputs and rationale text never appear in a record. The record holds a reference to the evidence store: `store`, `object`, `digest`, `size_bytes` and `omissions`. The digest is protected too, because it would let a reader confirm a guess at short content.

`authorization.decision` has a `payloads` member with `prompt` and `tool_input`. Their source is the host or the broker that passed the bytes on. That establishes what was sent, not that it is true. Rationale is always a statement, never an observation.

Omissions are recorded at two levels:

- **Whole payload missing:** the reference is absent with a reason, such as `capture_policy` or `not_observable`. A launch with no prompt or tool input says `not_applicable`.
- **Part of it missing:** `omissions` lists why, using the same reasons as withheld arguments. An empty list means the stored copy is whole. The digest and size describe the stored copy.

The record's `producer` is the one asserting any omission. The `decision-mediated-operation` fixture shows both levels. Capturing the payloads is SEC-AUD-007 at ZB-M3, and event types added there for mediated operations use the same form.

## Versions and unknown types

A reader refuses a record whose `schema_version` it does not know, reports it, and keeps the original bytes.

A writer refuses as well. It adds nothing to a store whose format it does not know, and leaves its bytes unchanged. It never starts a new store or uses an older copy instead ([SEC-CFG-002](../requirements.md#sec-cfg-002)). Without a usable store no workload starts, and preflight names the store as the unmet prerequisite ([SEC-PLAT-002](../requirements.md#sec-plat-002)). Running work can still be cancelled and stopped ([SEC-AUD-005](../requirements.md#sec-aud-005)). No writer exists before ZB-M1.

**What may be added to a version without a new one:** event types, reasons of a refusal or of a denial, names in `detail`, `limits` and `unmet`, and rights vocabularies, with their rights and resource kinds. Everything else needs a new version: any other change to the envelope or to an existing type, and any other new enum value. A new type must not change the meaning of an existing record.

A reader that doesn't know a reason relies on `decision` for a denial, and on the type of the event for a refusal. **A reader that doesn't know a record's vocabulary shows its rights as unknown and relies only on `decision` and `committed`.** It never reads them as no access, or as the rights of vocabulary 1.

When the version is known and the type is not, the reader checks the envelope only and gives a third verdict, `Unrecognised`. It then keeps the record, counts its sequence, treats its contents as protected and draws no conclusion from it. An unrecognised record never closes an intent. The collector must refuse unrecognised types from its own producers, because a misspelt type looks the same as a new one.

## What this does not check

The schema judges one record at a time. A valid record can still be false. These rules need the stored log or the producer:

| Rule | Owner |
| --- | --- |
| A host-labelled value really came from the host | SEC-AUD-002 |
| `event_id` is stable across retries. The same ID with different content is a conflict, and both are kept | SEC-AUD-004 |
| Sequences have no gaps, and links name records that exist and belong to the same request | SEC-AUD-004 |
| Each intent has one final outcome | SEC-AUD-005 |
| Each decision an intent names is a committed grant for the same request, from the same user, to the workload and sandbox it names, under the same policy revision, and not expired. No two are for one input. The intent names the parent they share, or none if they differ | SEC-AUD-002 |
| The decision matches what the core returned, including anything that depends on the parent or the policy | SEC-AUD-003 |
| `policy_rules` lists every matching rule | SEC-AUD-002 |
| `unmet` lists every missing item | SEC-PLAT-002 |
| Every launch request ends in one of the records under [Launch requests](#launch-requests), and all its decisions and any refusal have the same correlation ID | SEC-AUD-003 |
| Withheld Windows segments and arguments cover the same text | SEC-AUD-003 |
| Stored records were not altered or removed. There is no hash chain in the record | SEC-AUD-004 |

The checker also refuses an event that links to itself, also as one of a list.

Readers must also refuse duplicate member names, because JSON parsers resolve them differently. The checker does. Viewers must escape workload text before showing it.

The checker enforces `format`, which rejects dates such as 30 February. A validator that ignores `format` will accept them.

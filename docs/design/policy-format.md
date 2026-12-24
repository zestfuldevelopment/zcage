# Policy format and loader

**22 December 2026 · Proposed for ZB-M0** · [Requirements](../requirements.md) · [Decision contract](decision-contract.md) · [Verification matrix](../verification-matrix.md)

This defines the policy document an owner writes, and which documents the loader refuses. It covers [SEC-POL-001](../requirements.md#sec-pol-001) and the parser tests for [SEC-POL-002](../requirements.md#sec-pol-002). The loader is [`crates/zcage-policy-loader`](../../crates/zcage-policy-loader). It returns the `Policy` that the [policy core](decision-contract.md#state) reads, or one typed rejection.

**The loader is not covered by the proof.** It parses untrusted text. The proof holds for whatever rules the core is given, so it says nothing about whether they are the rules the owner wrote. The evidence for that is this crate's tests.

## Document

```json
{
  "format": "zcage.policy/v1alpha1",
  "rules": [
    {
      "id": "builder-reads-source",
      "subject": "builder",
      "resource": { "kind": "file_tree", "name": "source" },
      "allow": ["read"]
    }
  ]
}
```

| Member | Meaning |
| --- | --- |
| `format` | The version of this format |
| `rules` | What is allowed. An empty list allows nothing |
| `id` | The owner's name for the rule, unique in the document. Audit records list matching rules by it |
| `subject` | Who the rule is for |
| `resource` | One resource, by kind and name. Kinds are `file_tree`, `network_destination`, `credential` and `artifact` |
| `allow` | Rights from the [vocabulary](decision-contract.md#rights). An empty list allows nothing |

- Every member is required, and no other member is allowed.
- Rules only allow. There are no deny rules, defaults, wildcards or inheritance, so removing a rule or a right from a policy that loads can never add access. Removing the fault from a rejected document can, because the document may then load.
- The order of rules and any repeats make no difference.
- A rule ID, subject or resource name has 1 to 128 ASCII letters, digits, `.`, `_`, `:` or `-`, and starts with a letter or digit. Audit IDs use the same characters.
- The document holds no paths. The host decides which directory `source` is.
- A document is at most 256 KiB and 1,024 rules, because each decision reads every rule ([GAP-12](../threat-model.md#gap-12)).

JSON was chosen because the audit schema already uses it and the loader can refuse repeated member names. It has no comments, so use rule IDs to say what a rule is for.

## Loading

```rust
pub fn load(origin: Origin, document: &[u8], bindings: &Bindings) -> Result<LoadedPolicy, Rejection>
```

| Input | Supplied by the host |
| --- | --- |
| `origin` | Where the document came from: `Owner`, `Caller`, `Repository` or `Workload` |
| `document` | The exact bytes. The loader opens no file, so it cannot pick up a policy from the workspace. The host must limit how much it reads, because the loader checks the size only after that |
| `bindings` | The ID issued for each subject and resource name. A name has one ID, and a second one is refused |

`LoadedPolicy` holds the format version, the core's `Policy` and the rule IDs in the same order as the rules. The policy's `revision` is the SHA-256 digest of the bytes that were parsed, so any edit changes it, including one that only moves whitespace.

### Origin

Only the owner may set policy. A document from any other origin is refused before it is read. Callers, repositories and workloads narrow access by [asking for less](decision-contract.md#launch-requests), not by supplying a policy. If they ask for more, the core withholds what the owner's policy does not allow.

`origin` is an explicit input because the loader cannot check it. The host must set it from the channel it read, never from the document. The owner-controlled store and the rollback check are later work under [SEC-POL-004](../requirements.md#sec-pol-004).

### Unknown rights

A right is unknown if the vocabulary does not define it for that kind of resource. Names are case-sensitive. No kind except `file_tree` has any rights yet, so a rule on another kind is accepted only with an empty `allow`.

One unknown right rejects the whole policy, so a policy written for a newer version is never applied in part. The core would also [deny every request](decision-contract.md#denial-reasons) under such a policy.

*Project decision, 22 December 2026: reject a policy that contains an unknown right.*

### What may be added

**Nothing, without a new version.** A new member, a new right and a new kind of resource each need one. An older loader refuses such a policy as a whole, because the part that it doesn't know could be a restriction. Only the rejection codes may grow: a reader of them that doesn't know one treats the policy as refused.

## Rejections

The loader accepts the whole document or none of it. It reports the first fault it finds, in this order:

1. The origin, then the size.
2. JSON syntax and repeated member names, anywhere in the document.
3. `format`: that it is there, then that its version is supported.
4. The other top-level members: unknown ones, then a missing `rules`, then the number of rules.
5. Each rule in document order. In any object, unknown members are reported before missing ones. The values are then checked in the order `id`, `subject`, `resource`, `allow`.

| Code | Applies when |
| --- | --- |
| `origin_not_owner` | The document did not come from the owner |
| `too_large` | It is over 256 KiB |
| `malformed` | It is not UTF-8 JSON, repeats a member name, lacks a member, or has a value of the wrong type or an invalid name |
| `unsupported_format` | `format` names a version this loader does not support. The rest is not interpreted, because another version may have another shape |
| `unknown_member` | An object has a member that this version does not define, such as `effect`. Ignoring it could drop a restriction |
| `too_many_rules` | There are more than 1,024 rules |
| `duplicate_rule_id` | Two rules have the same ID |
| `unknown_subject` | The host has no subject with that name |
| `unknown_resource_kind` | The kind is not one of the four |
| `unknown_resource` | The host has no resource with that name and kind |
| `unknown_right` | See [Unknown rights](#unknown-rights) |

Most rejections give the place as a JSON Pointer, such as `/rules/1/allow/0`. Text copied from the document is shortened to 64 characters, and messages escape it.

A policy that names a subject or resource the host has not bound is refused, so the host must bind every name in the policy before it loads it. That catches misspelt names.

When a policy is refused, the host has no policy to give the core. It passes `None`, and every request is denied with `policy_unavailable`.

## Fixtures

[`fixtures/policy/cases.json`](../../fixtures/policy/cases.json) lists the expected result of every file in `accept` and `reject`: the rules, IDs and digest, or the rejection code and place. The tests fail if a file is not listed. Limits are tested with generated documents.

```sh
cargo test --locked -p zcage-policy-loader
```

## What this does not show

| Limit | Where it is covered |
| --- | --- |
| Nothing starts at ZB-M0, so the tests do not show that only a valid policy starts a workload | SEC-POL-001 at ZB-M1 |
| No audit writer exists. The loader returns the revision, and nothing records it | SEC-POL-001 at ZB-M1 |
| The host states the true origin, and the bindings are right | Assumptions about the launcher and the resource resolver |
| The owner's store is protected, and an older policy is refused | [SEC-POL-004](../requirements.md#sec-pol-004) at ZB-M1 and ZB-M3 |
| The rules are what the owner intended | Nothing checks this. A valid policy can still allow too much |

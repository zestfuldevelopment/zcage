# Request format and decoder

**22 December 2026 · Proposed for ZB-M0** · [Requirements](../requirements.md) · [Decision contract](decision-contract.md) · [Verification matrix](../verification-matrix.md)

This defines the text in which someone asks for rights, and which texts the decoder refuses. It covers the request decoder's tests for [SEC-POL-002](../requirements.md#sec-pol-002). The decoder is [`crates/zcage-request-decoder`](../../crates/zcage-request-decoder). It returns the `Request` that the [policy core](decision-contract.md#request) reads, or one typed refusal.

**The decoder is not covered by the proof.** It parses untrusted text. The proof holds for whatever request the core is given, so it says nothing about whether that is the request that was made. The evidence for that is this crate's tests.

## Request text

```json
{
  "format": "zcage.request/v1alpha1",
  "parent": "10",
  "rights": ["read", "write"],
  "delegable": ["read"],
  "expires_at_unix_ms": "1790000000000"
}
```

| Member | Meaning |
| --- | --- |
| `format` | The version of this format |
| `parent` | The ID of the authority to delegate from, as a 128-bit decimal string |
| `rights` | The rights asked for |
| `delegable` | The rights the recipient should be able to pass on. The decoder never fills it from `rights`, or the reverse |
| `expires_at_unix_ms` | The first instant at which the grant is no longer live, in milliseconds since the Unix epoch, as a 64-bit decimal string |

- Every member is required, and no other member is allowed. Nothing has a default.
- Numbers are strings, because JSON readers round large numbers. Only digits are allowed, with no sign, space or leading zero.
- Each list has at most 32 names, counting repeats. Each name has at most 64 bytes of UTF-8. The text is at most 32 KiB. Records keep these names as received, so they need a limit ([GAP-12](../threat-model.md#gap-12)).
- JSON escapes are undone first. Member names and rights are compared after that, and the 64-byte limit counts the result. `"re\u0061d"` is `read`.

## What the host supplies

```rust
pub fn decode(document: &[u8], host: HostFacts) -> Result<DecodedRequest, Refusal>
```

A workload may influence only the parent, the two lists and the expiry. The host supplies the rest as `HostFacts`, and the decoder copies it unchanged. Text that has a member such as `resource`, `requester` or `now` is refused.

| Host fact | Who must have established it |
| --- | --- |
| `now` | The host clock, or `None` if it cannot be trusted |
| `requester`, `recipient` | The session supervisor, which authenticated the sender (SEC-AUTH-002) |
| `grant_id` | The ID issuer |
| `resource` | The resource resolver, or `None` if it could not identify the resource (SEC-PLAT-004) |

**The decoder does not resolve a resource.** A workload names the object it wants through a separate input to the resolver, which is ZB-M1 work. The host must pair the resolver's answer with this same request. The decoder cannot detect an answer that belongs to another request.

The host must also limit how much it reads, because the decoder checks the size only after that.

## Unknown rights

An unknown right is not a refusal. The decoder flags it in the set that named it, and the core denies the whole request with [`right_unknown`](decision-contract.md#denial-reasons). Names are case-sensitive.

`DecodedRequest` also holds both lists of names as received, in order, with unknown and repeated names. The [audit record](audit-schema.md#decisions) needs them, and the core keeps only the flag. They are the requester's text, so escape them when showing them.

A known right that is not defined for the resource's kind, such as `read` on a credential, is passed on as asked. The core denies that too.

## What may be added

**Nothing, without a new version.** The decoder refuses a member that it doesn't know, because it could narrow the request. A new right needs a new version too: here a name that isn't known denies the whole request. Only the refusal codes may grow: a reader of them that doesn't know one treats the request as refused.

## Refusals

The decoder accepts the whole text or none of it. It reports the first fault it finds, in this order:

1. The size.
2. JSON syntax, anywhere in the text, and that it is exactly one object.
3. Repeated member names.
4. `format`: that it is there, then that it is a string, then its version.
5. Unknown members.
6. Missing members, in the order `parent`, `rights`, `delegable`, `expires_at_unix_ms`.
7. The values, in the same order. For a number, its form and then its range. For a list, its type, then its length, then each name's type and length in turn.

| Code | Applies when |
| --- | --- |
| `too_large` | The text is over 32 KiB |
| `malformed` | It is not exactly one UTF-8 JSON object, or a value has the wrong type or form |
| `duplicate_member` | A member name is repeated, even with the same value or a different spelling of the escapes |
| `unsupported_format` | `format` names another version. The rest is not interpreted |
| `unknown_member` | There is a member that this version does not define |
| `missing_member` | A member is absent |
| `parent_out_of_range` | `parent` does not fit in 128 bits |
| `time_out_of_range` | The expiry does not fit in 64 bits |
| `too_many_rights` | A list has more than 32 names |
| `right_name_too_long` | A name is over 64 bytes |

A refusal never contains text from the request. It gives only a code, a place such as `/rights/3`, and counts.

An expiry in the past is not refused here. The core denies it with `request_expired`.

**A refused request never reaches the core, so it has no `authorization.decision` record.** The caller must record the refusal itself (ZB-M1). For a launch, the audit schema has [`launch.refused`](audit-schema.md#launch-requests) with the reason `invalid_request`.

## Fixtures

[`fixtures/request/cases.json`](../../fixtures/request/cases.json) lists the expected result of every file in `accept` and `reject`. For an accepted request that is each decoded field and the core's answer to it. For a refusal it is the code and place. The tests fail if a file is not listed. Limits, nesting and the order of refusals are tested with generated text.

```sh
cargo test --locked -p zcage-request-decoder
```

## What this does not show

| Limit | Where it is covered |
| --- | --- |
| Nothing calls the decoder yet, so nothing shows that every request goes through it | SEC-AUTH-005 at ZB-M1 |
| The host facts are true, and the resource belongs to this request | [Assumptions](decision-contract.md#assumptions-and-unproved-callers) about the supervisor, clock, ID issuer and resource resolver |
| No audit writer exists, so neither the names nor a refusal is recorded | SEC-AUD-003 at ZB-M1 |
| The caller limits how much it reads and how often it is asked | [SEC-RES-004](../requirements.md#sec-res-004) at ZB-M1 and ZB-M3 |

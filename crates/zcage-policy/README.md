# zcage-policy

The function that decides whether an authority may pass rights to a child.

```rust
pub fn decide(state: State, request: &Request) -> Outcome
```

**Claim.** For every state and request, the outcome meets `correct` in
[`src/contract.rs`](src/contract.rs). Those definitions are copied from the
[decision contract](../../docs/design/decision-contract.md). It covers the
decision rules in SEC-AUTH-001 and SEC-POL-002 and the interface in
SEC-PLAT-001. Only
[`zcage-authorize`](../zcage-authorize/README.md) calls `decide`, and nothing
enforces its orders yet, so it protects nothing yet.

A policy that names an unknown right is refused whole, with `policy_invalid`.

## Check it

```sh
cargo test --locked                # from the repository root, needs no Verus
VERUS=<path> ci/proof-gate.sh      # the proof, and each deliberate break
```

To run the proof alone, from this directory:

```sh
verus --crate-type=lib --crate-name=zcage_policy --edition=2021 --no-cheating src/lib.rs
```

## What the claim depends on

The source contains no `assume`, `admit`, `external` or `unsafe`. The claim still
rests on these, which are not proved here:

- Verus 0.2026.12.20.7c69201, its bundled Z3 4.16.0 and its bundled `vstd`,
  which includes trusted specifications for `Vec`, slice iterators and `Option`.
- Rust 1.100.1, and the `verus!` macro from `verus_builtin_macros`. In a cargo
  build that macro removes the proofs, and it must leave the verified code
  behaving the same.
- That `vstd` 0.0.0-2026-12-20-0236 from crates.io, which cargo builds against,
  matches the bundled one. Nothing compares them.
- That the contract says the right thing. It needs review, not only a green run.
- Every caller. The host must supply true identities, time, policy and state,
  and must commit a grant before using it. The contract lists each
  [assumption](../../docs/design/decision-contract.md#assumptions-and-unproved-callers)
  and what fails if it is wrong.
- That no unsafe code elsewhere in the process forges a `Grant`.

The run time grows with the number of rules and authorities. The core sets no
limit, so its callers must.

# Decision vectors

[`vectors.json`](vectors.json) is one list of inputs to `decide` and the result
each must give, for every host to agree on (SEC-PLAT-001, SEC-AUTH-001,
SEC-POL-002). [`runner/`](runner/) feeds them to the compiled
`crates/zcage-policy`.

```sh
cargo run --locked --manifest-path fixtures/decision-vectors/runner/Cargo.toml
cargo test --locked --manifest-path fixtures/decision-vectors/runner/Cargo.toml
```

The runner exits 0 if every vector matches, 1 if any differs, and 2 if the file
cannot be read or no longer covers what is listed below. Pass a path to run
another file. CI runs it on Linux x86-64 and ARM64, macOS ARM64 and Windows
x86-64: see [`native.yml`](../../.github/workflows/native.yml).

[`runner/required-cases.txt`](runner/required-cases.txt) names every case, and
the file must hold exactly those. Adding, renaming or removing a case therefore
changes both. This catches a case that goes missing, not one whose inputs are
weakened under the same name. Review has to catch that.

## Where the expected results come from

They are written from the
[decision contract](../../docs/design/decision-contract.md), never from the
core's output or its tests. **If the core and a vector disagree, decide which is
right from the contract.** Do not copy the core's answer into the file.

The cases were written by hand. The combination rows were written once by a
short script that applied the contract's formula, not by running the core:

```text
granted   = requested ∩ delegable by the parent ∩ allowed by policy
delegable = requested delegable ∩ granted
withheld  = requested − granted
```

A parent whose delegable set is not within its held set is not well formed, so
its rows expect `parent_invalid`.

The script is not committed, and the runner never works out an expected result.

## What it covers

- **Cases.** The contract's 13 examples, then excessive requests, boundary
  times, inactive and invalid parents, unknown rights, invalid policies,
  mismatched resources, holders, 128-bit IDs, grant IDs, missing facts and the
  order of the reasons. Every denial reason appears.
- **Combination rows.** One file tree, every requested set, parent held set,
  parent delegable set, policy set and requested delegable set: 4⁵ = 1024. In
  448 of them the parent may delegate a right it does not hold, so it is
  `parent_invalid`.

For each vector the runner compares the decision, the reason or the held,
delegable and withheld rights and expiry, and that the state came back unchanged.
A grant's ID, parent, holder, resource, standing, policy revision and generation
must be the ones the inputs give, as the contract's `exact` requires.

## Run record

Each `native` job uploads a `record.json` as
`record-native-<runner>-<attempt>`, so that a past run can be checked without its
log. It names the commit, PR head and tree, the runner and Rust host, the test
counts, the vector file's SHA-256 and counts in both builds, and the exit status
of each deliberate wrong answer. The digest matches the file in the named commit:

```sh
git show <commit>:fixtures/decision-vectors/vectors.json | sha256sum
```

A job that succeeded without a complete record fails. A job that failed still
uploads one, with `result` set to `fail` and `null` for what never ran, unless the
runner itself did not build. GitHub deletes these after its retention period,
90 days by default, so evidence that must last longer has to be kept elsewhere.

## Format

`base` holds one state and request. A case changes only what it names:

| Field | Effect |
| --- | --- |
| `request` | Replaces those request fields |
| `authorities` | Replaces the list. Each entry is the base root with the named fields changed |
| `policy_rules` | Replaces the rules. Each entry is the base rule with the named fields changed |
| `policy` | Replaces the policy. `null` takes it away |
| `generation` | Replaces the generation |

In the rows, `-`, `r`, `w` and `rw` are sets of rights, and a grant is written
`held/delegable/withheld`. 128-bit IDs and 64-bit values are strings, as in the
audit records. A right name other than `read` or `write` reaches the core as
unrecognised. An unknown or repeated field is an error.

## What it does not show

- The proof. These run the ordinary cargo build against the crates.io `vstd`;
  [`proof.yml`](../../.github/workflows/proof.yml) runs Verus on one host.
- Every input. The vectors are examples, and the proof is what covers the rest.
- Anything about callers. Nothing here resolves a resource, reads a clock, loads
  a policy, commits a grant or enforces one.

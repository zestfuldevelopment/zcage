# Proof gate

There are two targets: the production core, `crates/zcage-policy`, and a stub
fixture that the self-tests tamper with. Only the first says anything about
zcage, and only what [its README](../crates/zcage-policy/README.md) claims,
under the assumptions listed there. The gate fails if no target covers the core.

Relates to SEC-AUTH-001 and SEC-POL-002. A green run is evidence for review;
the verification matrix stays pending until that review.

## Run it

```sh
bin=$(ci/install-verus.sh "$(mktemp -d)")   # Linux x86-64 or ARM64
VERUS="$bin/verus" ci/proof-gate.sh [evidence directory]
```

## What a green result means

For each target under `ci/proofs/`:

1. Cargo's own view of the manifest shows one library under `src/`, no
   features, no build script, no other shipped target, and no dependency except
   `vstd` at the pinned version from crates.io. A production core must have it;
   only the stub, which cargo never builds, may omit it.
2. The source has nothing outside `verus!` except `use`, `mod x;` and
   attributes. It has no `cfg`, `assume`, `admit`, `external*`, `unsafe`,
   `usize`, `isize`, traits or macros, and no exported exec function with
   `requires`. Attributes and derives come from an allowlist in
   `ci/gate/src/lint.rs`.
   The core may call, or name in a path, only what it declares itself and the
   few names in `CALLABLE` there. It may import only from itself and
   `vstd::prelude`, cast only to the ghost types `int` and `nat`, and use no raw
   pointer. This keeps out type sizes and layouts, addresses, byte order and a
   `usize` that is never named (SEC-PLAT-001).
3. The pinned Verus verifies the entire crate with `--no-cheating`, and every
   function in `required-functions.txt` appears in the results as checked.
4. Each break patch in `mutants/`, applied to a copy of that source, fails exactly the
   listed set of (function, diagnostic, clause). A failure that is missing, or
   one that is not listed, turns the gate red, as does a patch that does not
   apply, does not compile or still verifies. The gate finds the function from
   where each error points and refuses a name that two functions share. Every
   entry in `mutants/` must be a regular file (no links) that is a break's
   `.patch`, `.expect` or `.control.patch` under its exact name.

The self-tests under `ci/selftest/` then tamper with a copy of the stub and
require the gate to fail for exactly the codes listed in each case's `expect`,
or to pass where it says `pass`.

## Evidence

Each run of `proof.yml` and `audit.yml` uploads an artifact, also when it fails:
`proof-evidence-<attempt>`, or `audit-evidence-<os>-<attempt>` for each platform.
`record.json` holds:

| Field | Content |
| --- | --- |
| `result`, `findings` | `pass`, `fail` or `incomplete`, and every reason for a failure |
| `source` | Commit and tree. A pull request run tests a merge commit, so `ci.pull_request_head` names the reviewed head. `uncommitted` is empty in CI |
| `ci` | Repository, workflow, run, attempt and runner image |
| `tools` | Versions of Rust and Verus, and the SHA-256 digest of each of their main files, with the solver and `vstd` |
| `targets` | For each core: every required proof with its result, every break with the expected and observed failures, and the assumptions found in the source |
| `selftests` | For each case, the expected and observed finding codes |
| `checks` | Audit runs only: each check with its result |

`verifier/` holds what Verus printed for the clean source and each break.
`checker.*.txt` is the audit checker's output. Local paths are replaced by
`<repo>`, `<tmp>` and `<home>`. The self-tests' Verus output is not kept.

A run that stops before the gate finishes leaves `incomplete`, which is not a
pass. A run that cannot write or upload its record fails.

**GitHub deletes an artifact after 90 days**, the longest it allows for a public
repository, and only signed-in users can download it. So an artifact is not
lasting evidence. Proposed for ZB-M0, not yet decided: before the milestone
closes, download the artifacts of the `main` runs at the milestone commit and
commit each `record.json` under `docs/evidence/zb-m0/`, with the run's URL and
the artifact's SHA-256 digest, in a reviewed pull request. From the first release
on, attach the whole artifacts to the release (SEC-GOV-004).

## Breaks that need a proof edit

Some breaks fail at an `assert` or a loop invariant inside the function, before
they reach the contract. Listing that step as the obligation is allowed. To show
that the contract itself rejects the broken rule, the proof step has to be
weakened as well, and a failure then proves something only if the same edit is
harmless to the correct code. Removing an `assert` that the correct code needs
fails with or without the break.

Put every proof edit in `<id>.control.patch`. The gate applies it first and
requires the result to pass the source rules and verify completely. `<id>.patch`
is then a diff against that result and should change behaviour only. The gate
does not check that it leaves proof steps alone, so review does.

## Checks that cannot just be deleted

Every check in `judge` has a break that removes it (SEC-AUTH-001). Four of them
handle a missing value: the policy, the time, the resource and the parent. Rust
does not compile `judge` with one of those deleted, so each of these breaks puts
a value in its place: an empty policy, time zero, a default resource, and a root
authority held by the requester.

## Add a target

```
ci/proofs/<name>/core                     path of the crate, e.g. crates/zcage-policy
ci/proofs/<name>/required-functions.txt   `exec <path>` or `proof <path>` per line
ci/proofs/<name>/mutants/<id>.patch       paths relative to the crate (a/src/...)
ci/proofs/<name>/mutants/<id>.control.patch   optional, see below
ci/proofs/<name>/mutants/<id>.expect      `function | diagnostic | failed clause`, the full set
```

Every target needs the breaks named in `REQUIRED_BREAKS` in
`ci/gate/src/check.rs`. It may add more. The production core also needs those in
`PRODUCTION_BREAKS`. They target the two lemmas about tightening a policy
(SEC-POL-002). Those lemmas follow from the contract alone, so no edit to the
production code can make them fail. The breaks edit the definition of a tighter
policy instead.

## What it does not establish

- That the contracts say the right thing. A break shows that the proof is
  sensitive to one edit. It can also fail because the prover could not show an
  equivalent form, such as reordered operands of `&`. Specifications need
  review.
- That a lemma still claims anything. A lemma reduced to `ensures true` passes
  unless a break targets it, as `empty-policy-allows-all` does in the stub.
- That a break does what its name says. The gate requires the names; review
  checks the patches.
- That no platform difference is left. `Vec::len` returns a `usize`, and the core
  may still compare one. A core function that shares its name with a library
  method also hides that method from the name rule. Review covers both. The
  native vectors check the compiled code.
- That the record is genuine. The run writes it, so it is only as good as the
  reviewed workflow and gate.
- That callers use the proved function, or that enforcement follows it.
- Anything about build settings outside the crate, such as `.cargo/config.toml`,
  a workspace `[patch]` or release profile flags.
- That the gate cannot be edited. A pull request can change the workflow, the
  gate, the required list or the breaks, so those changes need review. `main`
  requires the `proof-gate` check before merging, so renaming that job blocks
  every merge. Review of a change is not enforced (SEC-GOV-004).

Trusted: the Verus release with its bundled `vstd` and Z3, Rust 1.100.1, the
gate's source and locked dependencies, the checkout action and the hosted runner.
The proof uses the release's bundled `vstd`; a cargo build uses the pinned
crates.io `vstd`, and the two are not compared here.

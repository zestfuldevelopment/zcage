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
VERUS="$bin/verus" ci/proof-gate.sh
```

## What a green result means

For each target under `ci/proofs/`:

1. Cargo's own view of the manifest shows one library under `src/`, no
   features, no build script, no other shipped target, and no dependency except
   `vstd` at the pinned version from crates.io. A production core must have it;
   only the stub, which cargo never builds, may omit it.
2. The source has nothing outside `verus!` except `use`, `mod x;` and
   attributes. It has no `cfg`, `assume`, `admit`, `external*`, `unsafe`,
   `usize`, traits or macros, and no exported exec function with `requires`.
   Attributes and derives come from an allowlist in `ci/gate/src/lint.rs`.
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
or to pass where it says `pass`. Their output in the CI log shows each result.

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

## Add a target

```
ci/proofs/<name>/core                     path of the crate, e.g. crates/zcage-policy
ci/proofs/<name>/required-functions.txt   `exec <path>` or `proof <path>` per line
ci/proofs/<name>/mutants/<id>.patch       paths relative to the crate (a/src/...)
ci/proofs/<name>/mutants/<id>.control.patch   optional, see below
ci/proofs/<name>/mutants/<id>.expect      `function | diagnostic | failed clause`, the full set
```

Every target needs the breaks named in `REQUIRED_BREAKS` in
`ci/gate/src/check.rs`. It may add more.

## What it does not establish

- That the contracts say the right thing. A break shows that the proof is
  sensitive to one edit. It can also fail because the prover could not show an
  equivalent form, such as reordered operands of `&`. Specifications need
  review.
- That a lemma still claims anything. A lemma reduced to `ensures true` passes
  unless a break targets it, as `empty-policy-allows-all` does in the stub.
- That a break does what its name says. The gate requires the names; review
  checks the patches.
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

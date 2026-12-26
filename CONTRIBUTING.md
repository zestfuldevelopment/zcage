# Contributing to zcage

Read the [architecture](docs/architecture.md) and [milestones](docs/milestones.md). Early contributions can improve the contracts, example fixtures and acceptance tests. Start with the delegation rule in SEC-AUTH-001. Check the assumptions about resolved resource identity before adding OS-specific enforcement.

For a behaviour change, describe the use case, identify the milestone and relevant SEC IDs, and explain how a reviewer can reproduce the result. Include a representative failure case. Use synthetic fixtures or data you have permission to share. Keep security reports private as described in [SECURITY.md](SECURITY.md).

Keep IDs stable. When changing an obligation materially, allocate a new ID, retain the old entry with a successor link and update both documents in the same pull request. Report unknown or unsupported results explicitly.

## Development

You need Git, a C toolchain and [rustup](https://rustup.rs), which installs the Rust version that [`rust-toolchain.toml`](rust-toolchain.toml) pins. The first build of each workspace downloads its dependencies. Lint needs two components that the pinned profile leaves out:

```sh
rustup component add clippy rustfmt
```

Design decisions and proposed plans are in [`docs/decisions`](docs/decisions).

### Crates

The zcage maintainers own every crate. Changes to proof files also need the proof owner's review ([SEC-GOV-004](docs/requirements.md#sec-gov-004)). No crate is published yet.

| Crate | Path | Purpose | Ships in zcage |
| --- | --- | --- | --- |
| [`zcage-policy`](crates/zcage-policy/README.md) | `crates/zcage-policy` | Decides whether an authority may pass rights to a child. Proved in Verus | Yes |
| `zcage-policy-loader` | `crates/zcage-policy-loader` | Turns the owner's [policy document](docs/design/policy-format.md) into rules, or rejects it | Yes |
| `zcage-request-decoder` | `crates/zcage-request-decoder` | Turns untrusted [request text](docs/design/request-format.md) into a request, or refuses it | Yes |
| [`zcage-authorize`](crates/zcage-authorize/README.md) | `crates/zcage-authorize` | Loads a policy, asks the core and returns the only thing that can start a workload | Yes |
| `zcage-audit-collector` | `crates/zcage-audit-collector` | Takes what producers say, builds audit records and writes the store. Nothing installs its program yet | Yes, once finished |
| [`zcage-audit-store`](crates/zcage-audit-store/README.md) | `crates/zcage-audit-store` | Keeps audit records and says what is missing from them | Yes, once there is a collector |
| `zcage-protocol` | `crates/zcage-protocol` | What the launcher and the root helper say to each other, and the stream of input files | Yes |
| `zcage-artifacts` | `crates/zcage-artifacts` | The reviewed [list of files](docs/design/zb-m1-artifacts.md#3-the-list-of-files) from others that zcage runs | Yes |
| `zcage-helper` | `crates/zcage-helper` | Makes one gVisor sandbox for one launch order. Linux only, and unfinished: its root part is built with the feature `test-only` and runs only on GitHub-hosted machines | Yes, once finished |
| `zcage-image` | `crates/zcage-image` | Makes the [root image](docs/design/zb-m1-artifacts.md#how-the-image-is-made) from the listed downloads, without root. Linux only | Never |
| `zcage-install` | `crates/zcage-install` | The [list of everything](docs/design/zb-m1-artifacts.md#the-installations-own-list) that an installation adds, and the program that installs and removes it. Unfinished: until it is reviewed, it runs only on GitHub-hosted machines | Yes, once finished |
| `zcage-launcher` | `crates/zcage-launcher` | Reads the inputs of a launch as the caller and sends them. Linux only, and unfinished | Yes, once finished |
| `zcage-sandbox-tests` | `crates/zcage-sandbox-tests` | Runs the [listed sandbox cases](crates/zcage-helper/sandbox-cases.txt) in the `sandbox` workflow, and reads the trace of opens | Never |
| `zcage-probe` | `crates/zcage-probe` | Runs inside a sandbox under test and says what it could do there | Never |
| [`zcage-display`](crates/zcage-display/README.md) | `crates/zcage-display` | Shows a task's output without letting it act on the terminal or pass for zcage | Yes |
| [`zcage-decision-vectors`](fixtures/decision-vectors/README.md) | `fixtures/decision-vectors/runner` | Runs the shared decision vectors against the compiled core | Never |
| [`zcage-audit-check`](docs/design/audit-schema.md) | `schemas/audit/check` | Checks audit records and fixtures against the audit schema | Never |
| [`proof-gate`](ci/README.md) | `ci/gate` | Runs the proof gate and records CI evidence | Never |
| `stub-core` | `ci/stub-core` | Fixture that the proof gate's self-tests tamper with. Cargo never builds it | Never |

### Build, test and lint

The crates in `crates/` form the root workspace:

```sh
cargo build --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
```

`ci/gate`, the vector runner and the audit checker are each their own workspace. Run these for each, with its `Cargo.toml` as `<manifest>`:

```sh
cargo build --locked --manifest-path <manifest>
cargo test --locked --manifest-path <manifest>
cargo clippy --all-targets --locked --manifest-path <manifest> -- -D warnings
cargo fmt --check --manifest-path <manifest>
```

The audit checker has no tests of its own: running it is the audit schema check. `stub-core` has no build, test or lint command.

```sh
cargo run --locked --manifest-path schemas/audit/check/Cargo.toml       # audit schema check
cargo run --locked --manifest-path fixtures/decision-vectors/runner/Cargo.toml  # decision vectors
```

Only the proof gate needs Verus. [Run it](ci/README.md#run-it) on Linux x86-64 or ARM64. [`standalone.toml`](standalone.toml) lists the build and test commands that CI runs from an anonymous clone.

### Where these have run

As of 23 December 2026. "CI" is a GitHub-hosted runner. "Local" is one developer machine.

| Commands | Linux x86-64 | Linux ARM64 | macOS ARM64 | Windows x86-64 |
| --- | --- | --- | --- | --- |
| Build and test | CI | CI, local | CI | CI |
| Audit schema check and decision vectors | CI | CI, local | CI | CI |
| Proof gate | CI | Local | No pinned Verus | No pinned Verus |
| Lint | Not run | Local | Not run | Not run |

CI does not run clippy or rustfmt.

## Licence

Contributions are accepted under the [Apache License 2.0](LICENSE).

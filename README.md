# zcage

**Run a command against a disposable workspace and review the changes before accepting them.**

The first target is a Linux sandbox that can read selected inputs, write to private scratch space and finish without modifying the original files. A small Rust authorization core will use Verus to check delegation rules.

> **Design stage.** This repository contains specifications and acceptance criteria. There is no runnable release yet. Never rely on this design alone to run untrusted code. The authorization core is proved against its contract, but nothing calls it yet, so it protects nothing. No isolation backend has been delivered.

## Proposed usage

```sh
zcage run --profile readonly -- rg "parse_config"
```

## Build and test

This builds and tests zcage's policy core and its tools. **zcage does not isolate anything yet**, and there is no program to install. The unfinished `zcage` can only ask an audit collector, which nothing installs, for the command of a launch, and show which settings would apply.

Install Git, a C toolchain and [rustup](https://rustup.rs). rustup installs the Rust version in [`rust-toolchain.toml`](rust-toolchain.toml) the first time you run Cargo. You do not need Verus or any other Zestful product.

Get the code and download the dependencies:

```sh
git clone https://github.com/zestfuldevelopment/zcage
cd zcage
cargo fetch --locked --manifest-path Cargo.toml
cargo fetch --locked --manifest-path ci/gate/Cargo.toml
cargo fetch --locked --manifest-path fixtures/decision-vectors/runner/Cargo.toml
cargo fetch --locked --manifest-path schemas/audit/check/Cargo.toml
```

Then build and test. These commands need no network:

```sh
cargo build --workspace --locked
cargo test --workspace --locked
cargo test --locked --manifest-path fixtures/decision-vectors/runner/Cargo.toml
cargo run --locked --manifest-path fixtures/decision-vectors/runner/Cargo.toml
cargo test --locked --manifest-path ci/gate/Cargo.toml
cargo run --locked --manifest-path schemas/audit/check/Cargo.toml
```

A run succeeds when:

- every command exits with status 0;
- every `test result:` line says `ok` and `0 failed`;
- the decision vector run ends with `N of N vectors match`, with the same number twice;
- the audit check ends with `0 failures`.

This does not run the proof, so a pass says nothing about whether the core is proved. [CONTRIBUTING.md](CONTRIBUTING.md#development) covers the crates, lint, the proof gate and the hosts each command has run on.

## Review the design

| Document | What to look for |
| --- | --- |
| [Architecture](docs/architecture.md) | Component boundaries and design choices |
| [Threat model](docs/threat-model.md) | Trust boundaries, misuse cases, gaps and residual risk per backend |
| [Requirements](docs/requirements.md) | Observable behaviour and stable SEC identifiers |
| [Verification matrix](docs/verification-matrix.md) | Planned checks, responsible components and evidence |
| [Milestones](docs/milestones.md) | Acceptance criteria from ZB-M0 onward |
| [Decisions](docs/decisions) | Recorded decisions and proposed plans |

Start with the delegation rule in SEC-AUTH-001. Check the assumptions about resolved resource identity before adding OS-specific enforcement.

[Contribute](CONTRIBUTING.md) · [Report a security concern](SECURITY.md) · [Apache-2.0](LICENSE)

Part of **Zestful Agents**. The other standalone tools are [zexplore](https://github.com/zestfuldevelopment/zexplore) and [zrig](https://github.com/zestfuldevelopment/zrig).

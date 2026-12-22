# zcage

**Run a command against a disposable workspace and review the changes before accepting them.**

The first target is a Linux sandbox that can read selected inputs, write to private scratch space and finish without modifying the original files. A small Rust authorization core will use Verus to check delegation rules.

> **Design stage.** This repository contains specifications and acceptance criteria. There is no runnable release yet. Never rely on this design alone to run untrusted code. The authorization core is proved against its contract, but nothing calls it yet, so it protects nothing. No isolation backend has been delivered.

## Proposed usage

```sh
zcage run --profile readonly -- rg "parse_config"
```

## Review the design

| Document | What to look for |
| --- | --- |
| [Architecture](docs/architecture.md) | Component boundaries and design choices |
| [Threat model](docs/threat-model.md) | Trust boundaries, misuse cases, gaps and residual risk per backend |
| [Requirements](docs/requirements.md) | Observable behaviour and stable SEC identifiers |
| [Verification matrix](docs/verification-matrix.md) | Planned checks, responsible components and evidence |
| [Milestones](docs/milestones.md) | Acceptance criteria from ZB-M0 onward |

Start with the delegation rule in SEC-AUTH-001. Check the assumptions about resolved resource identity before adding OS-specific enforcement.

[Contribute](CONTRIBUTING.md) · [Report a security concern](SECURITY.md) · [Apache-2.0](LICENSE)

Part of **Zestful Agents**. The other standalone tools are [zexplore](https://github.com/zestfuldevelopment/zexplore) and [zrig](https://github.com/zestfuldevelopment/zrig).

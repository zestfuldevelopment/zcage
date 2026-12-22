# Contributing to zcage

Read the [architecture](docs/architecture.md) and [milestones](docs/milestones.md). Early contributions can improve the contracts, example fixtures and acceptance tests. Start with the delegation rule in SEC-AUTH-001. Check the assumptions about resolved resource identity before adding OS-specific enforcement.

For a behaviour change, describe the use case, identify the milestone and relevant SEC IDs, and explain how a reviewer can reproduce the result. Include a representative failure case. Use synthetic fixtures or data you have permission to share. Keep security reports private as described in [SECURITY.md](SECURITY.md).

Keep IDs stable. When changing an obligation materially, allocate a new ID, retain the old entry with a successor link and update both documents in the same pull request. Report unknown or unsupported results explicitly.

Contributions are accepted under the [Apache License 2.0](LICENSE).

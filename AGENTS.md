# Working on zcage

Read [the design](docs/architecture.md), [milestones](docs/milestones.md) and [verification matrix](docs/verification-matrix.md) before changing behaviour. Use Rust for host code by default. Keep standalone operation independent of sibling checkouts.

Start with the delegation rule in SEC-AUTH-001. Check the assumptions about resolved resource identity before adding OS-specific enforcement.

Use the SEC IDs in tests and change descriptions. Report commands actually run and limitations. Never weaken a requirement to make a check pass. Keep verification pending until evidence is available for review. Keep real credentials and private transcripts out of fixtures.

#!/usr/bin/env bash
# The whole proof gate, the same locally as in CI. Needs `verus` on PATH (or in
# $VERUS) from ci/install-verus.sh.
# Usage: ci/proof-gate.sh [evidence directory]
# Without a directory the evidence goes to a new temporary one.
set -euo pipefail
evidence=${1:-$(mktemp -d)}
mkdir -p "$evidence"
evidence=$(cd "$evidence" && pwd)
cd "$(dirname "$0")/.."

# A failure here must still reach the record.
unit_tests=pass
cargo test --locked --manifest-path ci/gate/Cargo.toml || unit_tests=fail
cargo run --quiet --locked --manifest-path ci/gate/Cargo.toml -- \
  run . "$evidence" "$unit_tests"

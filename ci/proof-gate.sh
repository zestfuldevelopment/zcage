#!/usr/bin/env bash
# The whole proof gate, the same locally as in CI. Needs `verus` on PATH (or in
# $VERUS) from ci/install-verus.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

gate=(cargo run --quiet --locked --manifest-path ci/gate/Cargo.toml --)

cargo test --locked --manifest-path ci/gate/Cargo.toml
# The clean source must pass before any red result means anything.
"${gate[@]}" check .
"${gate[@]}" selftest .

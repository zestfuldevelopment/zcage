#!/usr/bin/env bash
# Start the evidence record of a CI run, before anything can fail.
# Usage: ci/start-record.sh <empty directory>
# The gate replaces this file when it finishes. A run that stops earlier leaves
# it, and `incomplete` is not a pass.
set -euo pipefail

dest=${1:?usage: ci/start-record.sh <empty directory>}
mkdir -p "$dest"
if [ -n "$(ls -A "$dest")" ]; then
  echo "$dest is not empty" >&2
  exit 1
fi
printf '{\n  "schema": "zcage-evidence/1",\n  "result": "incomplete",\n  "source": { "commit": "%s", "tree": "%s" }\n}\n' \
  "$(git rev-parse HEAD)" "$(git rev-parse 'HEAD^{tree}')" > "$dest/record.json"

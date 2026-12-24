#!/usr/bin/env bash
# Runs the documentation tests of every crate that has a `compile_fail` test, with
# RUSTC_BOOTSTRAP=1. That makes the pinned compiler check that each such test fails
# with the error code it names. Stable Rust checks only that it fails. A test that
# names no code is refused, because it may fail for any reason.
#
# The crates are found, not listed. A crate fails if fewer of these tests ran than
# its sources hold, so none is left out without a word.
#
# Usage: ci/strict-compile-tests.sh DIRECTORY
# The directory takes what is built. Nothing else may use it.
set -euo pipefail

[ $# = 1 ] || { echo "usage: $0 directory" >&2; exit 2; }
built=$(realpath -m "$1")
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# The first line of such a test in a documentation comment.
opening='^[[:space:]]*(//[/!]|/?\*+)[[:space:]]*(```|~~~).*compile_fail'

# Finding none would mean that the search is wrong, and ends this here.
files=$(git grep --untracked -lE "$opening" -- '*.rs')

unnamed=$(git grep --untracked -nE "$opening" -- '*.rs' | grep -vE 'E[0-9]{4}' || true)
if [ -n "$unnamed" ]; then
  printf 'a compile_fail test names no error code:\n%s\n' "$unnamed" >&2
  exit 1
fi

declare -A written
while IFS= read -r file; do
  crate=$(dirname "$file")
  until [ -f "$crate/Cargo.toml" ]; do crate=$(dirname "$crate"); done
  written[$crate]=$((${written[$crate]:-0} + $(grep -cE "$opening" "$file")))
done <<<"$files"

mkdir -p "$built"
status=0
while IFS= read -r crate; do
  log=$built/$(basename "$crate").log
  RUSTC_BOOTSTRAP=1 cargo test --locked --doc --manifest-path "$crate/Cargo.toml" \
    --target-dir "$built" 2>&1 | tee "$log" || status=1
  ran=$(grep -cE -- ' - compile fail \.\.\. ok$' "$log" || true)
  echo "$crate: $ran of ${written[$crate]} compile_fail tests passed in their strict form"
  [ "$ran" = "${written[$crate]}" ] || status=1
done < <(printf '%s\n' "${!written[@]}" | sort)
exit "$status"

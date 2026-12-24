#!/bin/bash
# SEC-GOV-005, on Linux: two people who build the same commit get the same bytes, and
# a dependency with another digest than `Cargo.lock` has fails the build.
#
# It builds zcage's programs twice, each time from a new copy of the last commit, in
# a folder and with a home folder for Cargo of another name and length. It needs the
# network once for each. `zcage-helper` is left out: it has no release build yet.
#
# packaging/build-check.sh <new folder>
set -euo pipefail
work=$(mkdir "$1" && cd "$1" && pwd)
cd "$(dirname "$0")/.."

fail() { echo "build-check: $1" >&2; exit 1; }

for name in a another-name; do
    mkdir -p "$work/$name/source"
    git archive HEAD | tar -x -C "$work/$name/source"
    (
        cd "$work/$name/source"
        export CARGO_HOME="$work/$name/home" CARGO_TARGET_DIR="$work/$name/target"
        # Otherwise the programs hold the names of these two folders.
        export RUSTFLAGS="--remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$PWD=/zcage"
        cargo fetch --quiet --locked
        cargo build --quiet --release --locked --offline -p zcage -p zcage-audit-collector -p zcage-helper
        cd "$CARGO_TARGET_DIR/release"
        find . -maxdepth 1 -type f -perm -u+x | sort | xargs sha256sum > "$work/$name/sums"
        while read -r _ program; do
            if grep -q "$work" "$program"; then fail "$program holds the name of its folder"; fi
        done < "$work/$name/sums"
    ) &
    jobs+=($!)
done
for job in "${jobs[@]}"; do wait "$job"; done

[ "$(wc -l < "$work/a/sums")" = 3 ] || fail 'not three programs'
cat "$work/a/sums"
cmp "$work/a/sums" "$work/another-name/sums" || fail 'two builds differ'
echo 'both builds gave the same bytes'

# The same folder, whose build has just worked, with one digit of a digest changed.
cd "$work/a/source"
export CARGO_HOME="$work/a/home" CARGO_TARGET_DIR="$work/a/wrong"
digest=$(grep -A3 '^name = "sha2"$' Cargo.lock | sed -n 's/^checksum = "\(.*\)"$/\1/p')
[ ${#digest} = 64 ] || fail 'Cargo.lock has no digest for sha2'
case $digest in 0*) wrong=1${digest:1} ;; *) wrong=0${digest:1} ;; esac
sed -i "s/$digest/$wrong/" Cargo.lock
if cargo build --release --locked --offline -p zcage-helper 2> "$work/refusal"; then
    fail 'a wrong digest was accepted'
fi
grep -q 'checksum for `sha2 ' "$work/refusal" || { cat "$work/refusal" >&2; fail 'it failed for another reason'; }
echo 'a dependency with a wrong digest fails the build'

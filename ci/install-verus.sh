#!/usr/bin/env bash
# Install the pinned Verus release and Rust toolchain.
# Usage: ci/install-verus.sh <empty directory>
# Prints the directory holding `verus`, and adds it to PATH in GitHub Actions.
set -euo pipefail

version=0.2026.12.20.7c69201
rust=1.100.1

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    platform=x86-linux
    sha256=eadaef1792343e7bb8c220d63411d228d898085f5a66bca79e15754cf443b365
    ;;
  Linux-aarch64)
    platform=arm64-linux
    sha256=56a7e8e065e86b8fb0532f5543c7290061f8c86b0788d15df8b6a8b1f22bb8aa
    ;;
  *)
    echo "no pinned Verus for $(uname -s)-$(uname -m)" >&2
    exit 1
    ;;
esac

dest=${1:?usage: ci/install-verus.sh <empty directory>}
mkdir -p "$dest"
if [ -n "$(ls -A "$dest")" ]; then
  echo "$dest is not empty" >&2
  exit 1
fi
dest=$(cd "$dest" && pwd)

# The upstream release is not immutable, so the digest is what pins it.
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --output "$dest/verus.zip" \
  "https://github.com/verus-lang/verus/releases/download/release/$version/verus-$version-$platform.zip"
echo "$sha256  $dest/verus.zip" | sha256sum --check --strict >&2
unzip -q "$dest/verus.zip" -d "$dest"

rustup toolchain install "$rust" --profile minimal >&2
"$dest/verus-$platform/verus" --version >&2

if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$dest/verus-$platform" >> "$GITHUB_PATH"
fi
echo "$dest/verus-$platform"

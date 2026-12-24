#!/bin/sh
# Fetches the tools for the tests of the call list, checks every digest and only then
# unpacks them into one folder (SEC-ISO-003). It runs as an ordinary user and
# installs nothing. No script of a package runs. If a source does not answer or a
# digest is wrong, it fails. It never takes another source.
#
# fetch.sh <amd64|arm64> <folder for the downloads> <new folder for the image>
set -eu
cpu=$1 from=$2 image=$3
here=$(CDPATH='' cd "$(dirname "$0")" && pwd)

fail() { echo "fetch.sh: $1" >&2; exit 1; }
[ "$(id -u)" != 0 ] || fail 'not as root'
[ ! -e "$image" ] || fail "$image is there already"
mkdir -p "$from"
grep "^$cpu " "$here/packages.txt" > "$from/list" || fail "no tools for $cpu"

# Four at a time, three tries for each.
while read -r _ name _ _ _ _ address; do
    printf 'url = "%s"\noutput = "%s/%s"\n' "$address" "$from" "$name"
done < "$from/list" > "$from/addresses"
curl --config "$from/addresses" --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --parallel --parallel-max 4 \
    --retry 2 --connect-timeout 20 --max-time 300 --fail-early \
    || fail 'a download failed, see the address above'

while read -r _ name _ digest _; do
    echo "$digest  $from/$name"
done < "$from/list" > "$from/sums"
sha256sum --check --strict --quiet "$from/sums" || fail 'a digest is wrong'
echo "checked: $(wc -l < "$from/sums") downloads"

mkdir -p "$image/usr/bin" "$image/usr/lib"
# The packages expect these links. Ubuntu makes them when it is installed.
ln -s usr/bin "$image/bin"
ln -s usr/lib "$image/lib"
[ "$cpu" != amd64 ] || { mkdir "$image/usr/lib64"; ln -s usr/lib64 "$image/lib64"; }
while read -r _ name _; do
    case $name in
    node) tar -xJf "$from/node" -C "$image/usr" --strip-components=1 --wildcards '*/bin/node' ;;
    *) dpkg-deb --fsys-tarfile "$from/$name" | tar -x -C "$image" --keep-directory-symlink --no-same-owner --no-same-permissions ;;
    esac
done < "$from/list"
ln -s mawk "$image/usr/bin/awk"
mkdir "$image/proc" "$image/dev" "$image/sys" "$image/tmp" "$image/in"

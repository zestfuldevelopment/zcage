#!/bin/sh
# Fetches the tools for the tests of the call list, checks every digest and only then
# unpacks them into one folder (SEC-ISO-003). It runs as an ordinary user and
# installs nothing. No script of a package runs.
#
# A package comes from its address in packages.txt. What Ubuntu's snapshot server
# does not give comes from Launchpad, under the same file name. There are these two
# fixed sources and no other, and the digest decides. If a file comes from neither,
# or a digest is wrong, it fails.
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

snapshot=https://snapshot.ubuntu.com/
launchpad=https://launchpad.net/ubuntu/+archive/primary/+files

# Fetches what a curl config file names, four at a time, and stops at the first failure.
fetch() {
    config=$1
    shift
    curl --config "$config" --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' --parallel --parallel-max 4 \
        --connect-timeout 20 --max-time 300 --fail-early "$@"
}
wanted() { printf 'url = "%s"\noutput = "%s/%s"\n' "$1" "$from" "$2"; }

: > "$from/first"
: > "$from/others"
while read -r _ name _ _ _ _ address; do
    case $address in
    "$snapshot"*) wanted "$address" "$name" >> "$from/first" ;;
    *) wanted "$address" "$name" >> "$from/others" ;;
    esac
done < "$from/list"
[ ! -s "$from/others" ] || fetch "$from/others" --retry 2 \
    || fail 'a download failed, see the address above'
# One try, and a server that hardly answers is left at once.
[ ! -s "$from/first" ] || fetch "$from/first" --connect-timeout 10 --speed-limit 1000 --speed-time 15 \
    || echo 'fetch.sh: the snapshot server failed, the rest comes from Launchpad' >&2

# A file is taken only whole. What does not have its digest, such as one that was
# cut short, goes and comes from the second source.
: > "$from/second"
first=0 second=0
while read -r _ name _ digest _ _ address; do
    case $address in
    "$snapshot"*) ;;
    *) continue ;;
    esac
    if [ -f "$from/$name" ] && echo "$digest  $from/$name" | sha256sum --check --status; then
        first=$((first + 1))
    else
        rm -f "$from/$name"
        wanted "$launchpad/${address##*/}" "$name" >> "$from/second"
        second=$((second + 1))
    fi
done < "$from/list"
[ ! -s "$from/second" ] || fetch "$from/second" --retry 2 \
    || fail 'a download failed, see the address above'

while read -r _ name _ digest _; do
    echo "$digest  $from/$name"
done < "$from/list" > "$from/sums"
sha256sum --check --strict --quiet "$from/sums" || fail 'a digest is wrong'
echo "checked: $(wc -l < "$from/sums") downloads"
others=$(($(wc -l < "$from/sums") - first - second))
echo "sources: $first from snapshot.ubuntu.com, $second from launchpad.net, $others from nodejs.org"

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

# The helper checks each file of a root image by its digest and refuses a link. So a
# copy takes the place of each link, and what no tool here needs goes: documents,
# settings, and the 139 more names of git.
rm -r "$image/bin" "$image/lib" "$image/usr/share" "$image/usr/sbin" "$image/etc" "$image/var"
find "$image/usr/lib/git-core" -type l -delete
find "$image" -xtype l ! -path "$image/lib64" -delete
find "$image/usr" -type l | while read -r link; do
    cp -L "$link" "$image/copy"
    mv -f "$image/copy" "$link"
done
# Programs name these two by a fixed path: the shell, and what loads the libraries.
mkdir "$image/bin" "$image/lib"
cp "$image/usr/bin/sh" "$image/bin/sh"
case $cpu in
arm64) cp "$image/usr/lib/ld-linux-aarch64.so.1" "$image/lib/" ;;
amd64) rm "$image/lib64"; mkdir "$image/lib64"; cp "$image/usr/lib64/ld-linux-x86-64.so.2" "$image/lib64/" ;;
esac
[ -z "$(find "$image" -type l)" ] || fail 'a link is left in the image'
mkdir "$image/proc" "$image/dev" "$image/sys" "$image/tmp" "$image/in"
echo "image: $(find "$image" -type f | wc -l) files, $(du -sm "$image" | cut -f1) MB"

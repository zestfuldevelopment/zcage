# sh THIS COMMAND...: becomes COMMAND as root of a new user namespace that has all of
# the machine's users. The kernel refuses `noswap` there. Only the test of that refusal
# uses this. The process stays the same, because systemd listens only to that one.
set -e
go=/run/zcage-tests/go
mkfifo "$go"
(
  while [ "$(readlink "/proc/$$/ns/user")" = "$(readlink /proc/self/ns/user)" ]; do
    kill -0 "$$"
    sleep 0.05
  done
  # Written directly: `unshare` would ask a program that knows only listed users.
  echo '0 0 4294967295' > "/proc/$$/uid_map"
  echo '0 0 4294967295' > "/proc/$$/gid_map"
  echo go > "$go"
  rm "$go"
) < /dev/null &
exec unshare --user --mount sh -c 'read -r _ < "$0"; exec "$@"' "$go" "$@"

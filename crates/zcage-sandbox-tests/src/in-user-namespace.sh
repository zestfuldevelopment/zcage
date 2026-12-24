# sh -c THIS WAIT COMMAND...: runs COMMAND as root of a new user namespace that
# has all of the machine's users. The kernel refuses `noswap` there. WAIT is a
# path for a pipe. Only the test of that refusal uses this.
set -e
mkfifo "$0"
unshare --user --mount sh -c 'read -r _ < "$0"; exec "$@"' "$0" "$@" &
child=$!
while [ "$(readlink "/proc/$child/ns/user")" = "$(readlink /proc/self/ns/user)" ]; do
  kill -0 "$child"
  sleep 0.05
done
# Written directly: `unshare` would ask a program that knows only listed users.
echo '0 0 4294967295' > "/proc/$child/uid_map"
echo '0 0 4294967295' > "/proc/$child/gid_map"
echo go > "$0"
rm "$0"
wait "$child"

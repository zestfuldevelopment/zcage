"""Measures what listing.py takes on a hosted runner, and what changes there on its own.

Run as root on a GitHub-hosted runner, and nowhere else. It installs nothing but its own
made-up folder, file and accounts. It prints times, sizes and counts, and for what changed,
which of the writers below the place belongs to. No name of a file, account or unit is
printed, and no part of one: what no rule knows is counted under a top folder from a fixed
list. It never prints a digest, a file's contents, a link's target or an account's line,
and it writes no listing.

A: two listings with nothing between them.
C: an installation of one made-up folder, file and system account, and its removal: listings
   before it, after it, after a check that runs `true` as an ordinary user, before the
   teardown and after it.
B: the same with an installation that does nothing.
"""
import collections
import errno
import importlib.util
import os
import re
import resource
import shutil
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True  # as root it would write a compiled copy into the checkout
spec = importlib.util.spec_from_file_location(
    "listing", os.path.join(os.path.dirname(os.path.abspath(__file__)), "listing.py"))
listing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(listing)

SPARE = 2 << 30  # memory to leave free beside the listings
USER, ACCOUNT = "trial-run", "trial-made"
FOLDER = "/opt/trial-made"

# The folders that a count may be given under. All are in any stock Ubuntu image.
TOPS = ("/boot", "/dev", "/etc", "/home", "/opt", "/root", "/run", "/snap", "/srv", "/tmp",
        "/usr/bin", "/usr/include", "/usr/lib", "/usr/lib32", "/usr/lib64", "/usr/libexec",
        "/usr/local", "/usr/sbin", "/usr/share", "/usr/src", "/usr", "/var/backups",
        "/var/cache", "/var/lib", "/var/log", "/var/opt", "/var/spool", "/var/tmp", "/var/www",
        "/var")

# Why something could not be read is printed only if it is one of these.
REASONS = frozenset(os.strerror(number) for number in errno.errorcode) | {
    "it stopped being a file while the listing was taken",
    "an access list in an unknown form", "an access list with an unknown entry"}

# Places that one writer is publicly known to write on a stock Ubuntu runner, from that
# writer's documentation or its package's files. A rule names a folder or a file of its
# writer, never a tree that several share. The first rule that matches counts.
_ = "[^/]+"
RULES = tuple((name, re.compile(pattern)) for name, pattern in (
    ("systemd-journald's journal", rf"/(var|run)/log/journal/{_}(/{_})?"),
    ("rsyslog's logs", r"/var/log/(syslog|messages|debug|(auth|cron|daemon|kern|lpr|user)\.log"
                       r"|mail\.(log|info|warn|err))"),
    ("login records", r"/var/log/(wtmp|btmp|lastlog)|/run/utmp"),
    ("the Azure agent's state", r"/var/lib/waagent/.+"),
    ("the Azure agent's log", r"/var/log/waagent\.log"),
    ("Azure extensions' logs", r"/var/log/azure/.+"),
    ("cloud-init's logs", r"/var/log/cloud-init(-output)?\.log"),
    ("the runner's diagnostic logs", rf"/home/runner/({_}/){{0,4}}_diag/.+"),
    ("the runner's own work folders",
     r"/home/runner/work/_(temp|actions|tool|PipelineMapping)(/.*)?"),
    ("systemd's timer stamps", rf"/var/lib/systemd/timers/stamp-{_}\.timer"),
    ("systemd's private temporary folders", rf"/(var/)?tmp/systemd-private-{_}(/.*)?"),
    ("systemd's random seed", r"/var/lib/systemd/random-seed"),
    ("systemd's unit marks", rf"/run/systemd/units/{_}"),
    ("systemd's transient units", rf"/run/systemd/transient/{_}(/{_})?"),
    ("systemd-logind's sessions", rf"/run/systemd/(sessions|users|seats)/{_}"),
    ("systemd-resolved's files", rf"/run/systemd/resolve/{_}"),
    ("systemd-networkd's state", rf"/run/systemd/netif/(state|links/{_}|leases/{_})"),
    ("systemd-timesyncd's clock", r"/var/lib/systemd/timesync/clock"),
    ("chrony's files", rf"/var/lib/chrony/drift|/var/log/chrony/{_}"),
    ("apt's daily stamps", rf"/var/lib/apt/periodic/{_}"),
    ("apt's package lists", r"/var/lib/apt/lists/.+"),
    ("apt's caches", rf"/var/cache/apt/{_}\.bin"),
    ("apt's logs", rf"/var/log/apt/{_}"),
    ("unattended-upgrades' logs", rf"/var/log/unattended-upgrades/{_}"),
    ("dpkg's log", r"/var/log/dpkg\.log"),
    ("snapd's state", r"/var/lib/snapd/state\.json"),
    ("snapd's caches", r"/var/cache/snapd/.+"),
    ("logrotate's state", r"/var/lib/logrotate/status"),
    ("man-db's index", rf"/var/cache/man/.+|/var/lib/man-db/{_}"),
    ("sysstat's records", rf"/var/log/sysstat/{_}"),
    ("sudo's time stamps", rf"/run/sudo/ts/{_}|/var/lib/sudo/lectured/{_}"),
    ("docker's network store", r"/var/lib/docker/network/files/local-kv\.db"),
    ("containerd's database",
     r"/var/lib/containerd/io\.containerd\.metadata\.v1\.bolt/meta\.db"),
    ("the account tools' files",
     r"/etc/(passwd|shadow|group|gshadow|subuid|subgid)-?|/etc/\.pwd\.lock")))


def hosted(env):
    return env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"


def folder_of(path):
    """The folder from TOPS that a path is counted under, or `/` for every other one."""
    return next((top for top in TOPS if path.startswith(top + "/") or path == top), "/")


def kinds(files):
    return collections.Counter((folder_of(path), one["type"]) for path, one in files.items())


def changes(before, after):
    """{(part, how, folder, kind): how many} of what differs. No name of a file is in it."""
    out = collections.Counter()
    for part in ("files", "accounts", "groups", "uids", "units"):
        for name in set(before[part]) | set(after[part]):
            was, now = before[part].get(name), after[part].get(name)
            if was == now:
                continue
            how = "added" if was is None else "removed" if now is None else "changed"
            of = (folder_of(name), (now or was)["type"]) if part == "files" else ("-", "-")
            out[(part, how, *of)] += 1
    for how, one, other in (("removed", before, after), ("added", after, before)):
        count = sum((collections.Counter(one["subids"])
                     - collections.Counter(other["subids"])).values())
        if count:
            out[("subids", how, "-", "-")] += count
    return out


def sessions(before, after):
    """How many login sessions were added."""
    return sum(name.startswith("session-") and name.endswith(".scope")
               for name in set(after["units"]) - set(before["units"]))


def writer(path):
    """The name of the first rule that knows the place, or None."""
    return next((name for name, pattern in RULES if pattern.fullmatch(path)), None)


def writers(before, after):
    """What differs: ({(rule, how): n} of files that a rule knows, {(how, folder): n} of the
    other files, {(part, how): n} of everything that is no file). No name is in any of them."""
    known, unknown, other = collections.Counter(), collections.Counter(), collections.Counter()
    for part in ("files", "accounts", "groups", "uids", "units"):
        for name in set(before[part]) | set(after[part]):
            was, now = before[part].get(name), after[part].get(name)
            if was == now:
                continue
            how = "added" if was is None else "removed" if now is None else "changed"
            if part != "files":
                other[(part, how)] += 1
            elif rule := writer(name):
                known[(rule, how)] += 1
            else:
                unknown[(how, folder_of(name))] += 1
    for how, one, two in (("removed", before, after), ("added", after, before)):
        count = sum((collections.Counter(one["subids"])
                     - collections.Counter(two["subids"])).values())
        if count:
            other[("subids", how)] += count
    return known, unknown, other


def compare(say, title, before, after):
    total = sum(changes(before, after).values())
    say(f"{title}: {total} differ, {sessions(before, after)} login sessions added")
    known, unknown, other = writers(before, after)
    for name, _pattern in RULES:
        counts = [known[(name, how)] for how in ("added", "removed", "changed")]
        if any(counts):
            say(f"  {sum(counts):7}  {name}: {counts[0]} added, {counts[1]} removed, "
                f"{counts[2]} changed")
    for (how, folder), count in sorted(unknown.items()):
        say(f"  {count:7}  no rule: files {how} {folder}")
    for (part, how), count in sorted(other.items()):
        say(f"  {count:7}  {part} {how}")
    summed = sum((known + collections.Counter()).values()) + sum(unknown.values()) + sum(other.values())
    if summed != total:
        say(f"  THE COUNTS ARE WRONG: they add up to {summed}, not {total}")


def resident():
    """The memory that this process holds now, in bytes."""
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")


def available():
    """The memory that the machine can still give, in bytes."""
    with open("/proc/meminfo") as f:
        return next(int(line.split()[1]) * 1024 for line in f if line.startswith("MemAvailable:"))


def reason(why):
    """`why`, if it is a text that cannot hold a name."""
    return why if why in REASONS else "another reason"


def unreadable(say, unread):
    """What a listing left out, counted by folder."""
    if not unread:
        return
    say(f"  {len(unread)} could not be read, so this listing is not whole")
    for (folder, why), count in sorted(collections.Counter(
            (folder_of(path), reason(why)) for path, why in unread).items()):
        say(f"  {count:7}  unread {folder}: {why}")


def sizes(say, top):
    """The number and bytes of regular files by folder, from a walk of its own."""
    count, size = collections.Counter(), collections.Counter()
    # the listings name what cannot be read
    for path, st in listing.walk(top.rstrip("/"), lambda stage, path: None,
                                 lambda path, error: None):
        if listing.KINDS.get(st.st_mode & 0o170000) == "file":
            count[folder_of(path)] += 1
            size[folder_of(path)] += st.st_size
    say(f"regular files: {sum(count.values())}, {sum(size.values())} bytes")
    for folder, total in size.most_common():
        say(f"  {total:15} bytes {count[folder]:8} files  {folder}")


class Machine:
    """What the trial does to the machine. Its programs' output is not printed."""

    def __init__(self, top="/"):
        self.top = top.rstrip("/")

    def run(self, argv, **more):
        subprocess.run(argv, check=True, capture_output=True, **more)

    def add_account(self, name):
        self.run(["useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", name])

    def remove_account(self, name):
        self.run(["userdel", name])

    def check(self):
        """`true` as the ordinary user, without a login."""
        self.run(["/usr/bin/true"], user=USER, group=USER, extra_groups=[], env={}, cwd="/")

    def install(self):
        os.mkdir(self.top + FOLDER, 0o755)
        with open(self.top + FOLDER + "/file", "x") as f:
            f.write("made up\n")
        self.add_account(ACCOUNT)

    def teardown(self):
        self.remove_account(ACCOUNT)
        shutil.rmtree(self.top + FOLDER)


def trial(say, machine, look, close, room=available):
    def timed(name, like):
        start, unread = time.monotonic(), []
        found = look(unread, like)
        say(f"listing {name}: {time.monotonic() - start:.1f} s, {len(found['files'])} entries, "
            f"{len(found['units'])} units, peak memory "
            f"{resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} MB")
        unreadable(say, unread)
        return found

    machine.add_account(USER)
    closed, blocked = close([FOLDER + "/file"])
    opened = sum(one["before"] != one["after"] for one in closed.values())
    say(f"folders above the made-up path: {len(closed)}, {opened} were closed to others, "
        f"{len(blocked)} are not root's")

    one = timed("A1", None)
    held_once = resident()
    for (folder, kind), count in sorted(kinds(one["files"]).items()):
        say(f"  {count:8}  {folder} {kind}")
    two = timed("A2", one)
    # What one more listing takes: at least its own table of names.
    each = max(resident() - held_once, 100 * len(two["files"]))
    compare(say, "A, nothing between", one, two)
    del one  # a run holds five listings of one installation, and no sixth
    free = room()
    if free < 4 * each + SPARE:
        say(f"memory is short: {free >> 20} MB are free, and C holds four more listings of "
            f"about {each >> 20} MB each, so C and B are skipped")
        return

    def whole(letter, before, install, teardown):
        """The five listings of one installation, all held at once, as a run holds them."""
        install()
        installed = timed(f"{letter} installed", before)
        machine.check()
        checked = timed(f"{letter} after the check", installed)
        held = timed(f"{letter} before the teardown", checked)
        teardown()
        after = timed(f"{letter} after the teardown", held)
        for title, was, now in (("installation", before, installed), ("check", installed, checked),
                                ("waiting", checked, held), ("teardown", held, after),
                                ("all of it", before, after)):
            compare(say, f"{letter}, {title}", was, now)
        return after

    # C before B: should the job's time run out, what C shows is the more wanted.
    after = whole("C", two, machine.install, machine.teardown)
    del two
    whole("B", after, lambda: None, lambda: None)


def main(env):
    def say(line):
        print(line, flush=True)

    if not hosted(env) or os.geteuid() != 0:
        say("refused: this runs as root on a GitHub-hosted runner and nowhere else")
        return 2
    key = os.urandom(32)
    try:
        sizes(say, "/")
        trial(say, Machine(), lambda unread, like: listing.look(key, unread=unread, like=like),
              listing.close_folders)
    except BaseException as e:  # an interrupt too: a message or a traceback could name a file
        at = traceback.extract_tb(e.__traceback__)[-1]
        why = reason(str(e).rsplit(": ", 1)[-1]) if isinstance(e, listing.Unreadable) else ""
        say(f"failed: {type(e).__name__} {why} at line {at.lineno} of "
            f"{os.path.basename(at.filename)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(os.environ))

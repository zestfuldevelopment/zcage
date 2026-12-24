"""Measures what listing.py takes on a hosted runner, and what changes there on its own.

Run as root on a GitHub-hosted runner, and nowhere else. It installs nothing but its own
made-up folder, file and accounts. It prints times, sizes and counts by folder and kind,
those of what a listing could not read included. With --paths it also prints which paths
changed or could not be read, under a few system folders. It never prints a
digest, a file's contents, a link's target or an account's line, and it writes no listing.

A: two listings with nothing between them.
B: an installation that does nothing: listings before it, after it, after a check that runs
   `true` as an ordinary user, before the teardown and after it.
C: the same, installing one made-up folder, file and system account, and removing them.
"""
import collections
import importlib.util
import os
import resource
import shutil
import subprocess
import sys
import time
import traceback

spec = importlib.util.spec_from_file_location(
    "listing", os.path.join(os.path.dirname(os.path.abspath(__file__)), "listing.py"))
listing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(listing)

# Paths are printed only below these, and never where a part of one names the runner.
SHOWN = ("/boot", "/dev", "/etc", "/run", "/usr", "/var")
HIDDEN = ("actions", "runner")
MOST = 400  # lines of paths for one comparison
SPARE = 2 << 30  # memory to leave free beside the listings
USER, ACCOUNT = "trial-run", "trial-made"
FOLDER = "/opt/trial-made"


def hosted(env):
    return env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"


def folder_of(path):
    """The folder that a path is counted under: one name, or two below /usr and /var."""
    parts = path.split("/")
    deep = 3 if parts[1] in ("usr", "var") and len(parts) > 2 else 2
    return "/".join(parts[:deep]) or "/"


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


def may_print(path):
    """Whether a path may be printed."""
    return (any(path.startswith(top + "/") for top in SHOWN)
            and not any(word in path.lower() for word in HIDDEN))


def compare(say, title, before, after, paths):
    found = changes(before, after)
    say(f"{title}: {sum(found.values())} differ, {sessions(before, after)} login sessions added")
    for (part, how, folder, kind), count in sorted(found.items()):
        say(f"  {count:7}  {part} {how} {folder} {kind}")
    if paths:
        kept = [{**look, "files": {path: one for path, one in look["files"].items()
                                   if may_print(path)}} for look in (before, after)]
        lines = listing.differences(*kept)
        for line in lines[:MOST]:
            say("    " + line)
        say(f"  {len(listing.differences(before, after)) - len(lines[:MOST])} lines not printed")


def resident():
    """The memory that this process holds now, in bytes."""
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")


def available():
    """The memory that the machine can still give, in bytes."""
    with open("/proc/meminfo") as f:
        return next(int(line.split()[1]) * 1024 for line in f if line.startswith("MemAvailable:"))


def unreadable(say, unread, paths):
    """What a listing left out: counts by folder, and with `paths` the paths that may be printed."""
    if not unread:
        return
    say(f"  {len(unread)} could not be read, so this listing is not whole")
    for (folder, why), count in sorted(collections.Counter(
            (folder_of(path), why) for path, why in unread).items()):
        say(f"  {count:7}  unread {folder}: {why}")
    if paths:
        for path, why in sorted(one for one in unread if may_print(one[0]))[:MOST]:
            say(f"    unread {ascii(path)}: {why}")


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


def trial(say, machine, look, close, paths, room=available):
    def timed(name, like):
        start, unread = time.monotonic(), []
        found = look(unread, like)
        say(f"listing {name}: {time.monotonic() - start:.1f} s, {len(found['files'])} entries, "
            f"{len(found['units'])} units, peak memory "
            f"{resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} MB")
        unreadable(say, unread, paths)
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
    compare(say, "A, nothing between", one, two, paths)
    del one  # a run holds five listings of one installation, and no sixth
    free = room()
    if free < 4 * each + SPARE:
        say(f"memory is short: {free >> 20} MB are free, and B holds four more listings of "
            f"about {each >> 20} MB each, so B and C are skipped")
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
            compare(say, f"{letter}, {title}", was, now, paths)
        return after

    after = whole("B", two, lambda: None, lambda: None)
    del two
    whole("C", after, machine.install, machine.teardown)


def main(argv, env):
    def say(line):
        print(line, flush=True)

    if not hosted(env) or os.geteuid() != 0:
        say("refused: this runs as root on a GitHub-hosted runner and nowhere else")
        return 2
    key = os.urandom(32)
    try:
        sizes(say, "/")
        trial(say, Machine(), lambda unread, like: listing.look(key, unread=unread, like=like),
              listing.close_folders, argv == ["--paths"])
    except BaseException as e:  # an interrupt too: a message or a traceback could name a file
        at = traceback.extract_tb(e.__traceback__)[-1]
        why = str(e).rsplit(": ", 1)[-1] if isinstance(e, listing.Unreadable) else ""
        say(f"failed: {type(e).__name__} {why} at line {at.lineno} of "
            f"{os.path.basename(at.filename)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ))

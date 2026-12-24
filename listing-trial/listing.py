"""A listing of a machine, to see what an installation adds, changes and leaves.

`look()` lists the file system, accounts, groups, ID ranges and unit files. `close_folders()`
closes to others the folders above the paths that will be installed, before the first listing.
Standard library only, so that it can run as one file on a machine made for one run.

Known limits: of the extended attributes only the access lists and a file's capabilities are
listed, so a change to any other (`user.*`, `trusted.*`, `security.*`) is not seen. A listing
takes minutes and so is not one moment: a change made during it may show only in the next.

What `look()` returns holds digests of files that only root may read. It stays in the run's
memory. `differences()` gives the lines that may be printed.
"""
import collections
import concurrent.futures
import errno
import hashlib
import hmac
import os
import posixpath
import stat
import struct
import subprocess
import sys

KERNEL = ("/proc", "/sys")  # they hold no files of an installation
PROGRAM_STARTS = (b"#!", b"\x7fELF")
BLOCK = 1 << 20
TRIES = 3  # to read a file that changes while it is read
WORKERS = 4
ACCESS, DEFAULT = "system.posix_acl_access", "system.posix_acl_default"
# tag: (what getfacl calls it, whether it names a user or group)
ACL_TAGS = {0x01: ("user", False), 0x02: ("user", True), 0x04: ("group", False),
            0x08: ("group", True), 0x10: ("mask", False), 0x20: ("other", False)}
OWNER_TAG = 0x01
KINDS = {stat.S_IFREG: "file", stat.S_IFDIR: "folder", stat.S_IFLNK: "link",
         stat.S_IFSOCK: "socket"}


class Unreadable(Exception):
    """Something could not be read, so the listing would not be whole."""


def lines(top, name):
    """The lines of one of the machine's files, none if it is not there."""
    try:
        with open(top + name, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        return []
    except OSError as e:
        raise Unreadable(f"{name}: {e.strerror}")
    return [line for line in data.decode("utf-8", "surrogateescape").split("\n") if line]


def numbered(top, name):
    """{number: name} from /etc/passwd or /etc/group; the first name of a number counts."""
    found = {}
    for line in lines(top, name):
        fields = line.split(":")
        if len(fields) > 2 and fields[2].isdigit():
            found.setdefault(int(fields[2]), fields[0])
    return found


def accounts(top, key):
    """The accounts, groups, user numbers and ID ranges.

    An account's or group's lines are given as a digest under `key`. The run makes the key,
    keeps it and records it nowhere, so that nobody can try out what a password line says.
    """
    def digested(*files):
        found = {}
        for file in files:
            for line in lines(top, file):
                found.setdefault(line.split(":")[0], []).append(f"{file}:{line}")
        return {name: hmac.new(key, "\n".join(its).encode("utf-8", "surrogateescape"),
                               "sha256").hexdigest() for name, its in found.items()}

    return {"accounts": digested("/etc/passwd", "/etc/shadow"),
            "groups": digested("/etc/group", "/etc/gshadow"),
            "uids": {name: number for number, name in
                     reversed(list(numbered(top, "/etc/passwd").items()))},
            "subids": [f"{kind}:{line}" for kind in ("subuid", "subgid")
                       for line in lines(top, f"/etc/{kind}")]}


def attribute(target, name, getxattr=os.getxattr):
    """An extended attribute of an open file or of a path, or None if it has none."""
    try:
        if isinstance(target, int):
            return getxattr(target, name)
        return getxattr(target, name, follow_symlinks=False)
    except OSError as e:
        if e.errno in (errno.ENODATA, errno.ENOTSUP):
            return None
        raise


def acl_entries(raw):
    """[(tag, rights, number)] of an access list as the kernel stores it."""
    if len(raw) < 4 or (len(raw) - 4) % 8 or struct.unpack_from("<I", raw)[0] != 2:
        raise Unreadable("an access list in an unknown form")
    entries = list(struct.iter_unpack("<HHI", raw[4:]))
    if any(tag not in ACL_TAGS for tag, _, _ in entries):
        raise Unreadable("an access list with an unknown entry")
    return entries


def acl_lines(raw, users, groups, prefix=""):
    """An access list as getfacl writes its entries, "user:name:rwx"."""
    out = []
    for tag, rights, number in acl_entries(raw):
        kind, named = ACL_TAGS[tag]
        name = (users if kind == "user" else groups).get(number, str(number)) if named else ""
        out.append(f"{prefix}{kind}:{name}:" + "".join(
            letter if rights & bit else "-" for letter, bit in (("r", 4), ("w", 2), ("x", 1))))
    return out


def access_list(target, folder, users, groups, getxattr):
    """The access list of a file or folder, a folder's default entries included."""
    out = []
    for name, prefix in ((ACCESS, ""), *([(DEFAULT, "default:")] if folder else [])):
        raw = attribute(target, name, getxattr)
        if raw is not None:
            out += acl_lines(raw, users, groups, prefix)
    return out


def read_file(real, path, users, groups, getxattr, hook):
    """(stat, SHA-256, first bytes, capabilities, access list), all from one opened file.

    A file that changes each time it is read gets a digest that equals no other, so that it
    shows as changed in every comparison and matches nothing that was declared.
    """
    for _ in range(TRIES):
        hook("open", path)
        fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            first = os.fstat(fd)
            if not stat.S_ISREG(first.st_mode):
                raise Unreadable(f"{path}: it stopped being a file while the listing was taken")
            digest, start, size = hashlib.sha256(), b"", 0
            # Stop where a file has grown by more than a block, or reading might never end.
            while size <= first.st_size + BLOCK and (block := os.read(fd, BLOCK)):
                start = start or block[:4]
                size += len(block)
                digest.update(block)
                hook("read", path)
            whole = size <= first.st_size + BLOCK
            last = os.fstat(fd)
            capabilities = attribute(fd, "security.capability", getxattr)
            acl = access_list(fd, False, users, groups, getxattr)
        finally:
            os.close(fd)
        if whole and ((first.st_size, first.st_mtime_ns, first.st_ctime_ns)
                      == (last.st_size, last.st_mtime_ns, last.st_ctime_ns)):
            return last, digest.hexdigest(), start, capabilities, acl
    return last, hashlib.sha256(os.urandom(32)).hexdigest(), start, capabilities, acl


def record(real, path, st, users, groups, getxattr, hook):
    """What the listing says of one thing, or None if it went away meanwhile."""
    kind, more = KINDS.get(stat.S_IFMT(st.st_mode), "other"), {}
    try:
        if kind == "file":
            st, sha, start, capabilities, acl = read_file(real, path, users, groups,
                                                          getxattr, hook)
            more = {"sha256": sha,
                    "program": bool(st.st_mode & 0o111) or start.startswith(PROGRAM_STARTS),
                    "capabilities": capabilities.hex() if capabilities else ""}
        elif kind == "link":
            acl, more = [], {"target": os.readlink(real)}
        else:
            acl = access_list(real, kind == "folder", users, groups, getxattr)
            if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
                more = {"device": f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"}
    except FileNotFoundError:
        return None
    return {"type": kind, "owner": users.get(st.st_uid, str(st.st_uid)),
            "group": groups.get(st.st_gid, str(st.st_gid)), "mode": stat.S_IMODE(st.st_mode),
            "acl": acl, **more}


def walk(top, hook, failed):
    """(path, lstat) of all on the machine but /proc and /sys. Links are not followed.

    `failed(path, error)` is told of what cannot be read, and may raise it.
    """
    yield "/", os.lstat(top or "/")
    folders = ["/"]
    while folders:
        folder = folders.pop()
        hook("enter", folder)
        try:
            with os.scandir(top + folder) as found:
                names = [entry.name for entry in found]
        except (FileNotFoundError, NotADirectoryError):
            continue  # gone since it was listed
        except OSError as e:
            failed(folder, e)
            continue
        for name in names:
            path = posixpath.join(folder, name)
            if path in KERNEL:
                continue
            hook("found", path)
            try:
                st = os.lstat(top + path)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as e:
                failed(path, e)
                continue
            yield path, st
            if stat.S_ISDIR(st.st_mode):
                folders.append(path)


def systemd(argv):
    return subprocess.run(argv, check=True, capture_output=True, text=True,
                          errors="surrogateescape").stdout


def unit_files(top, ask):
    """{unit: the unit file that systemd finds for it}.

    systemd is asked for each unit but a template, which it does not answer for: for a
    template, and where it names no file, the first folder of its search path counts.
    """
    listed = ask(["systemctl", "list-unit-files", "--no-legend", "--plain", "--no-pager"])
    names = [line.split()[0] for line in listed.splitlines() if line.split()]
    folders = [folder for folder in ask(["systemd-analyze", "unit-paths"]).splitlines() if folder]
    plain = [name for name in names if "@." not in name]
    found = {}
    if plain:
        answer = ask(["systemctl", "show", "--no-pager", "-p", "Id", "-p", "FragmentPath",
                      "--", *plain])
        blocks = [dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
                  for block in answer.strip("\n").split("\n\n")]
        if len(blocks) != len(plain):
            raise Unreadable(f"systemd answered for {len(blocks)} of {len(plain)} units")
        found = {name: block.get("FragmentPath", "") for name, block in zip(plain, blocks)}
    for name in names:
        if not found.get(name):
            found[name] = next((f"{folder}/{name}" for folder in folders
                                if os.path.lexists(f"{top}{folder}/{name}")), "")
    return {name: file for name, file in found.items() if file}


def look(key, top="/", ask=systemd, getxattr=os.getxattr, hook=lambda stage, path: None,
         unread=None, like=None):
    """One listing of the machine, or of the tree at `top` for a test.

    `key` is the run's own, the same for each of its listings. Raises Unreadable. With `unread`,
    a list, what cannot be read is left out and added to it as (path, why) instead, to measure
    with: such a listing is not whole and must not be judged.

    A run holds several listings of millions of files at once. Give the one before as `like`,
    and what has not changed is held once for both. So no record of a listing may be altered.
    `hook` is for the tests: it is called with "enter", "found", "open" or "read" and a path.
    """
    top = top.rstrip("/")
    users, groups = numbered(top, "/etc/passwd"), numbered(top, "/etc/group")
    files, waiting = {}, collections.deque()
    previous = like["files"] if like else {}

    def failed(path, error):
        why = str(error) if isinstance(error, Unreadable) else error.strerror
        why = why.removeprefix(f"{path}: ")
        if unread is None:
            raise Unreadable(f"{path!a}: {why}")
        unread.append((path, why))

    def take():
        path, job = waiting.popleft()
        try:
            found = job.result()
        except (OSError, Unreadable) as e:
            return failed(path, e)
        if found:
            was = previous.get(path)
            files[sys.intern(path)] = was if was == found else found

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        for path, st in walk(top, hook, failed):
            real = top + path
            waiting.append((path, pool.submit(record, real, path, st, users, groups,
                                              getxattr, hook)))
            if len(waiting) > 64 * WORKERS:
                take()
        while waiting:
            take()
    return {"files": files, **accounts(top, key), "units": unit_files(top, ask)}


def differences(before, after):
    """What differs between two listings, in lines that may be printed where all can read.

    A line has names and rights. It has no digest, no link's target and no account's line.
    """
    out = []
    for part in ("files", "accounts", "groups", "uids", "units"):
        for name in sorted(set(before[part]) | set(after[part])):
            was, now = before[part].get(name), after[part].get(name)
            if was == now:
                continue
            how = "added" if was is None else "removed" if now is None else "changed"
            line = f"{part}: {how} {name!a}"
            if part == "files":
                one = now or was
                line += f" ({one['type']} {one['mode']:o} {one['owner']}:{one['group']})"
                if was and now:
                    line += ": " + ", ".join(sorted(
                        k for k in set(was) | set(now) if was.get(k) != now.get(k)))
            out.append(line)
    was, now = collections.Counter(before["subids"]), collections.Counter(after["subids"])
    out += [f"subids: removed {line!a}" for line in sorted((was - now).elements())]
    out += [f"subids: added {line!a}" for line in sorted((now - was).elements())]
    return out


def close_folders(paths, top="/", root=0):
    """Take the right to write from all but the owner on each folder above a listed path.

    The run does this before its first listing and changes nothing else. A folder with the
    sticky bit is left as it is. One that is not root's is left too, and makes the check
    Blocked. Returns ({folder: {"before": .., "after": ..}}, [why it is Blocked]), each state
    as [mode, access list]. `root` is the owner's number that counts, for a test.
    """
    top = top.rstrip("/")
    users, groups = numbered(top, "/etc/passwd"), numbered(top, "/etc/group")
    seen, done, blocked = set(), {}, []

    def state(fd):
        return [stat.S_IMODE(os.fstat(fd).st_mode),
                access_list(fd, True, users, groups, os.getxattr)]

    for path in sorted(paths):
        parts = [part for part in path.split("/") if part][:-1]
        for end in range(len(parts) + 1):
            folder = "/" + "/".join(parts[:end])
            try:
                st = os.lstat(top + folder if folder != "/" else top or "/")
            except FileNotFoundError:
                break  # nothing below it was there before
            if not stat.S_ISDIR(st.st_mode):
                break  # a link: the listing holds nothing below it
            if folder in seen:
                continue
            seen.add(folder)
            fd = os.open(top + folder if folder != "/" else top or "/",
                         os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                before = state(fd)
                if st.st_uid != root:
                    blocked.append(f"{folder} was there before and does not belong to root")
                elif not st.st_mode & stat.S_ISVTX:
                    raw = attribute(fd, ACCESS)
                    if raw is not None:  # or a named entry would still allow it, under a mask
                        os.setxattr(fd, ACCESS, raw[:4] + b"".join(
                            struct.pack("<HHI", tag, rights if tag == OWNER_TAG else rights & ~2,
                                        number) for tag, rights, number in acl_entries(raw)))
                    mode = stat.S_IMODE(os.fstat(fd).st_mode)
                    if mode & 0o022:
                        os.fchmod(fd, mode & ~0o022)
                done[folder] = {"before": before, "after": state(fd)}
            finally:
                os.close(fd)
    return done, blocked

#!/usr/bin/env python3
"""Names our packages of Ubuntu that have a newer version (SEC-GOV-005).

    crates/zcage-image/updates.py [packages.txt]

It compares crates/zcage-sandbox-tests/tools/packages.txt, which holds the packages of
the root image too, with Ubuntu's release and its security updates of this moment. It
believes only lists that match a release file with the signature of Ubuntu's archive
key. It needs no root and changes nothing.

It ends with 0 if nothing is newer, with 1 if something is, and with 2 if it can't
tell. What an update fixes has to be looked up. It is no required check, because it
fails without a change of ours.
"""
import datetime, email.utils, hashlib, lzma, os, re, subprocess, sys, tempfile, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGES = os.path.join(HERE, "../zcage-sandbox-tests/tools/packages.txt")
IMAGE = os.path.join(HERE, "../zcage-artifacts/src/image.rs")
KEYS = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
KEY = "F6ECB3762474EDA9D21B7022871920D1991BC93C"
UPDATES = "noble-security"
# Ubuntu signs new security updates almost every day. An older list may hide some.
OLDEST = datetime.timedelta(days=14)


def fail(why):
    print(f"updates.py: {why}", file=sys.stderr)
    sys.exit(2)


def get(address):
    with urllib.request.urlopen(address, timeout=60) as answer:
        return answer.read()


def signed(text):
    """What the release file says, if the signature is Ubuntu's."""
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "InRelease")
        with open(path, "wb") as file:
            file.write(text)
        ran = subprocess.run(["gpgv", "--status-fd", "2", "--keyring", KEYS, "--output", "-", path],
                             capture_output=True)
    if ran.returncode != 0 or f"VALIDSIG {KEY}" not in ran.stderr.decode():
        fail("a release file has no signature of Ubuntu's archive key")
    return ran.stdout.decode()


def newer(one, other):
    # Debian's versions have rules of their own, for example for `~`.
    return subprocess.run(["dpkg", "--compare-versions", one, "gt", other]).returncode == 0


def newest(wanted, base):
    """The newest version of each wanted (CPU, name)."""
    found = {}
    for suite in ("noble", UPDATES):
        release = signed(get(f"{base}/dists/{suite}/InRelease"))
        date = email.utils.parsedate_to_datetime(re.search(r"^Date: (.*)$", release, re.M)[1])
        print(f"{suite}: signed list of {date:%d %B %Y}")
        if suite == UPDATES and datetime.datetime.now(datetime.timezone.utc) - date > OLDEST:
            fail(f"the list of {suite} is too old")
        digests = release[release.index("\nSHA256:"):]
        for part in ("main", "universe"):
            for cpu in ("amd64", "arm64"):
                path = f"{part}/binary-{cpu}/Packages.xz"
                packed = get(f"{base}/dists/{suite}/{path}")
                digest = hashlib.sha256(packed).hexdigest()
                if not re.search(rf"^ {digest} +\d+ {re.escape(path)}$", digests, re.M):
                    fail(f"{suite}/{path} is not the signed one")
                for entry in lzma.decompress(packed).decode().split("\n\n"):
                    fields = dict(re.findall(r"^(Package|Version): (.*)$", entry, re.M))
                    key = (cpu, fields.get("Package"))
                    if key in wanted and (key not in found or newer(fields["Version"], found[key])):
                        found[key] = fields["Version"]
    return found


def main():
    with open(sys.argv[1] if len(sys.argv) > 1 else PACKAGES) as file:
        rows = [line.split() for line in file if line.strip() and not line.startswith("#")]
    ours = {(row[0], row[1]): row[2] for row in rows if "ubuntu.com" in row[6]}
    with open(IMAGE) as file:
        image = set(re.findall(r'^ +name: "([^"]+)"', file.read(), re.M))
    now = datetime.datetime.now(datetime.timezone.utc)
    found = newest(ours, f"https://snapshot.ubuntu.com/ubuntu/{now:%Y%m%dT%H%M%SZ}")
    gone = sorted(set(ours) - set(found))
    if not ours or gone:
        fail(f"not in Ubuntu's lists: {gone}")
    behind = {key: version for key, version in found.items() if newer(version, ours[key])}
    for cpu, name in sorted(behind):
        where = "root image" if name in image else "tests only"
        print(f"newer: {name} on {cpu}, {ours[cpu, name]} -> {behind[cpu, name]} ({where})")
    print(f"{len(behind)} of {len(ours)} packages have a newer version")
    print("not compared: " + ", ".join(sorted({row[1] for row in rows if "ubuntu.com" not in row[6]})))
    return 1 if behind else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    # Whatever went wrong, 1 would say that something is newer.
    except Exception as why:
        fail(f"{type(why).__name__}: {why}")

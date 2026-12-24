# Runs inside the sandbox, with bash: every tool of the call list's design, on made-up
# files (SEC-ISO-003). `tools-expected.txt` is what it has to print, all of it.
# Nothing here depends on the time, the machine or the order of parallel work.
umask 022
export PATH=/usr/bin LC_ALL=C TERM=dumb TZ=UTC0 TMPDIR=/tmp
export GIT_CONFIG_NOSYSTEM=1 GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@b.invalid
export GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@b.invalid
export GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000'

t() {
    echo "== $1"
    shift
    "$@" 2>&1 < /dev/null
    echo "-- $?"
}

mkdir /tmp/work && cd /tmp/work && mkdir src || exit 1
for n in 1 2 3; do printf 'line %s\nTODO fix\n' "$n" > "src/f$n.txt"; done
printf 'import json\nprint(json.dumps({"a": 1}))\n' > src/a.py
printf '{"a":[1,2]}\n' > src/a.json
ln -s f1.txt src/l

t dash dash -c 'for f in src/*; do echo "$f"; done; (exit 3); echo $?; read x < src/f1.txt; echo "$x"'
t bash bash -c 'a=(src/*); echo ${#a[@]}; diff <(cat src/f1.txt) <(cat src/f2.txt); sleep 0.1 & wait; cat <<< hi; trap "echo t" TERM; kill -TERM $$; ulimit -n > /dev/null'
t look bash -c 'ls -1 src; ls -la src > /dev/null; head -1 src/f1.txt; tail -1 src/f1.txt; wc -l src/f1.txt; stat -c "%s %F" src/f1.txt; readlink -f src/l; realpath src/l; du -b src/f1.txt; df /tmp > /dev/null; find . -name "*.txt" | sort; test -f src/l; pwd; basename a/b; dirname a/b'
t change-text bash -c 'sort -r src/f1.txt; uniq src/f1.txt; cut -c1 src/f1.txt; tr a-z A-Z < src/f1.txt; od -c src/f1.txt; tac src/f1.txt; nl src/f1.txt; comm src/f1.txt src/f2.txt; join src/f1.txt src/f2.txt; paste src/f1.txt src/f2.txt; sort -S1M --parallel=2 src/f2.txt; sha256sum src/f1.txt; md5sum src/f1.txt'
t small bash -c 'date -u -d @0 +%F; id -u; uname -s; env | grep ^TZ; seq 3; expr 1 + 1; nproc > /dev/null; dd if=src/f1.txt bs=1 count=4 status=none; echo; xargs -a src/f1.txt echo; cmp src/f1.txt src/f2.txt; tee < src/f1.txt; timeout 5 true; echo $?; timeout 0.2 sleep 9; echo $?; nice -n 5 true'
t write bash -c 'd=$(mktemp -d); cp -r src "$d/s"; mv "$d/s/f1.txt" "$d/x"; mkdir "$d/m"; touch "$d/y"; ln -s x "$d/z"; ln "$d/x" "$d/h"; chmod 600 "$d/x"; truncate -s 10 "$d/y"; sed -i s/line/row/ "$d/x"; echo a >> "$d/x"; cat "$d/x"; sync "$d/x"; stat -c "%s %a" "$d/x" "$d/y"; rmdir "$d/m"; rm -r "$d"; ls "$d"  2> /dev/null; echo $?'
t pack bash -c 'tar cf /tmp/t.tar src; tar tf /tmp/t.tar | sort; gzip -k /tmp/t.tar; zcat /tmp/t.tar.gz | cmp - /tmp/t.tar; mkdir /tmp/out; tar xzf /tmp/t.tar.gz -C /tmp/out; diff -r src /tmp/out/src; echo $?'
t text bash -c 'grep -rn TODO src | sort; grep -P "T.D" src/f1.txt; awk "{print \$2}" src/f1.txt; sed -n 1p src/f1.txt; diff -u --label a --label b src/f1.txt src/f2.txt; perl -ne "print if /TODO/" src/f1.txt; less -FX src/f1.txt'
t jq jq -c .a src/a.json
t rg bash -c 'rg --sort path TODO src; rg --files -j4 --hidden src | sort; rg --mmap TODO src/f1.txt'
t git bash -c 'git init -q -b main --template= .; git add -A; git commit -qm one; git log --format=%s; git rev-parse HEAD; echo more >> src/f1.txt; git status --short; git diff; git blame -s src/f2.txt; git grep TODO; git ls-files; git cat-file -p HEAD^{tree}; git archive HEAD | tar t | wc -l; git fsck; git rev-list --count --all; git -c core.preloadIndex=true -c index.threads=4 status --short'
t python python3 -c '
import asyncio, hashlib, json, mmap, os, pathlib, random, shutil, sqlite3, subprocess, tempfile, threading, time
print(len(list(pathlib.Path("src").rglob("*"))), len([e.stat() for e in os.scandir("src")]))
print(subprocess.run(["cat", "src/f2.txt"], capture_output=True).stdout)
print(subprocess.run("echo $((1 + 1)); exit 3", shell=True, capture_output=True))
t = threading.Thread(target=lambda: time.sleep(0.01)); t.start(); t.join()
f = tempfile.TemporaryFile(); f.write(b"a"); f.flush(); os.urandom(4); random.random()
async def m():
    await asyncio.sleep(0.01)
    p = await asyncio.create_subprocess_exec("true")
    print(await p.wait())
asyncio.run(m())
print(sqlite3.connect(":memory:").execute("select 1").fetchall())
g = open("src/f2.txt", "rb"); print(mmap.mmap(g.fileno(), 0, access=mmap.ACCESS_READ)[:4])
shutil.disk_usage("."); print(hashlib.sha256(b"a").hexdigest()[:8], json.loads("[1]"))'
t python-file python3 src/a.py
# Without a pool: that needs /dev/shm, which no task can write to.
cat > processes.py <<'P'
import multiprocessing

def square(to, n):
    to.send(n * n)

if __name__ == "__main__":
    for how in ("fork", "spawn", "forkserver"):
        context = multiprocessing.get_context(how)
        ours, theirs = context.Pipe()
        all = [context.Process(target=square, args=(theirs, n)) for n in (1, 2, 3)]
        for each in all:
            each.start()
        print(how, sorted(ours.recv() for each in all))
        for each in all:
            each.join()
P
t python-processes python3 processes.py
t node node -e '
const fs = require("fs"), cp = require("child_process"), os = require("os"), { Worker } = require("worker_threads");
(async () => {
  console.log(fs.readdirSync("src").length, fs.readFileSync("src/f2.txt").length);
  console.log((await fs.promises.readFile("src/a.json")).length);
  console.log(cp.execFileSync("cat", ["src/f2.txt"]).toString());
  console.log(await new Promise((done) => cp.spawn("false").on("exit", done)));
  os.totalmem(); fs.mkdtempSync(os.tmpdir() + "/n"); require("crypto").randomBytes(4);
  console.log(await new Promise((done) => new Worker("require(\"worker_threads\").parentPort.postMessage(7)", { eval: true }).on("message", done)));
  let read = 0;
  for await (const part of fs.createReadStream("src/f3.txt")) read += part.length;
  console.log(read);
})();'

#!/bin/bash
# Which system calls the tools make, without a sandbox and without root. For one
# measurement only (ZCAG-68, again for ZCAG-79), not part of any pull request.
# measure.sh <new folder> <image of fetch.sh>
set -u; mkdir -p "$1"/{work/src,home,tr,tmp}
T=$1; cd $T/work
I=$2; L=$(ls -d $I/usr/lib/*-linux-gnu); E="env -i HOME=$T/home PATH=$I/usr/bin LD_LIBRARY_PATH=$L PYTHONHOME=$I/usr GIT_EXEC_PATH=$I/usr/lib/git-core GIT_TEMPLATE_DIR=$I/usr/share/git-core/templates LANG=C.UTF-8 GIT_CONFIG_NOSYSTEM=1 TERM=xterm TMPDIR=$T/tmp"
if [ ! -d .git ]; then
 for i in 1 2 3 4 5; do printf 'line one %s\nTODO fix\n' $i > src/f$i.txt; done
 printf 'import json\nprint(json.dumps({"a":1}))\n' > src/a.py; printf '{"a":[1,2]}\n' > src/a.json; ln -sf f1.txt src/l
 $E git init -q . ; $E git -c user.name=a -c user.email=a@b.invalid add -A; $E git -c user.name=a -c user.email=a@b.invalid commit -qm one
 echo more >> src/f1.txt
fi
t(){ n=$1; shift; timeout 20 $E $I/usr/bin/strace -f -qq -o $T/tr/$n.txt "$@" >/dev/null 2>$T/tr/$n.err </dev/null; echo "$n rc=$?"; }
t dash $I/usr/bin/dash -c 'for f in src/*; do echo $f; done; cat src/f1.txt | wc -l; (exit 3); test -r src/f1.txt; read x < src/f1.txt' &
t bash $I/usr/bin/bash -c 'shopt -s nullglob; a=(src/*); echo ${#a[@]}; diff <(cat src/f1.txt) <(cat src/f2.txt); ulimit -a; sleep 0.1 & wait; cat <<< hi; trap "echo t" TERM; kill -TERM $$; timeout 1 true' &
t core $I/usr/bin/bash -c 'ls -laR .; cat src/f1.txt; head -1 src/f1.txt; tail -1 src/f1.txt; wc src/*; sort src/f1.txt; uniq src/f1.txt; cut -c1 src/f1.txt; tr a b < src/f1.txt; stat src/f1.txt; readlink -f src/l; realpath src/l; du -s .; df .; find . -name "*.txt" -newer src/a.py; sha256sum src/*; md5sum src/f1.txt; date; id; uname -a; env; pwd; basename a/b; dirname a/b; seq 3; od -c src/f1.txt; tac src/f1.txt; nl src/f1.txt; comm src/f1.txt src/f2.txt; join src/f1.txt src/f2.txt; paste src/f1.txt src/f2.txt; split --help; expr 1 + 1; printf x; nproc; sleep 0; tty; test -f src/l; dd if=src/f1.txt bs=1 count=2; xargs -a src/f1.txt echo; cmp src/f1.txt src/f2.txt; whoami; tee < src/f1.txt; tree .; file src/f1.txt; sort -S1M --parallel=2 src/f1.txt' &
t scratch $I/usr/bin/bash -c 'd=$(mktemp -d); cp -r src $d/s; mv $d/s/f1.txt $d/x; mkdir $d/m; touch $d/y; ln -s x $d/z; ln $d/x $d/h; chmod 600 $d/x; truncate -s 10 $d/y; sed -i s/a/b/ $d/x; echo a >> $d/x; tar cf $d/t.tar src; tar tf $d/t.tar; gzip $d/t.tar; zcat $d/t.tar.gz; sync $d/x; flock $d/x true; rm -r $d' &
t text $I/usr/bin/bash -c 'grep -rn TODO .; grep -P "T.D" src/f1.txt; awk "{print \$1}" src/f1.txt; sed -n 1p src/f1.txt; diff -ru src/f1.txt src/f2.txt; jq .a src/a.json; perl -ne "print if /TODO/" src/f1.txt; less -FX src/f1.txt; printf "a\n" | patch --help' &
wait
t rg $I/usr/bin/rg TODO . & t rg2 $I/usr/bin/rg --files -j4 --hidden . & t rg3 $I/usr/bin/rg --mmap TODO src &
t git $I/usr/bin/bash -c 'git status; git log --stat; git diff; git show; git blame src/f1.txt; git grep TODO; git ls-files; git rev-parse HEAD; git branch -a; git cat-file -p HEAD; git -c core.pager=cat log -p; git archive HEAD | wc -c; git fsck; git stash list; git rev-list --all; git -c core.preloadIndex=true -c index.threads=4 status' &
wait
t py $I/usr/bin/python3 -c 'import json,os,re,subprocess,threading,tempfile,hashlib,pathlib,multiprocessing,asyncio,random,time,select,signal,sqlite3
for p in pathlib.Path("src").rglob("*"): p.stat()
print(subprocess.run(["cat","src/f1.txt"],capture_output=True).stdout); os.listdir("."); [e.stat() for e in os.scandir("src")]
t=threading.Thread(target=lambda: time.sleep(0.01)); t.start(); t.join()
f=tempfile.TemporaryFile(); f.write(b"a"); f.flush(); os.urandom(4); random.random(); print(os.cpu_count(), os.getloadavg() if 0 else "")
async def m():
  await asyncio.sleep(0.01); p=await asyncio.create_subprocess_exec("true"); await p.wait()
asyncio.run(m())
c=sqlite3.connect(":memory:"); c.execute("select 1").fetchall()
import mmap; g=open("src/f1.txt","rb"); mmap.mmap(g.fileno(),0,access=mmap.ACCESS_READ)[:3]; import shutil; shutil.disk_usage("."); shutil.copy("src/f1.txt", tempfile.mkdtemp()+"/x")' &
t pymp $I/usr/bin/python3 -c 'import multiprocessing as m
if __name__=="__main__":
  c=m.get_context("fork")
  with c.Pool(2) as p: print(p.map(abs,[-1,2]))' &
t pyfile $I/usr/bin/python3 src/a.py &
wait
N=$I/usr/bin/node
t node $N -e 'const fs=require("fs"),cp=require("child_process"),os=require("os"),w=require("worker_threads");fs.readdirSync(".");fs.readFileSync("src/f1.txt");fs.promises.readFile("src/a.json").then(x=>console.log(x.length));cp.execFileSync("cat",["src/f1.txt"]);cp.spawn("true").on("exit",()=>{});os.cpus();os.totalmem();fs.mkdtempSync(os.tmpdir()+"/n");require("crypto").randomBytes(4);setTimeout(()=>{},20);new w.Worker("1",{eval:true});const s=fs.createReadStream("src/f2.txt");s.on("data",()=>{});' &
wait
cat > $T/work/src/fs.py <<'P'
import multiprocessing as m
def f(x): return x*x
if __name__=="__main__":
    for how in ("forkserver","spawn"):
        with m.get_context(how).Pool(2) as p: print(how,p.map(f,[1,2,3]))
P
t pyfs $I/usr/bin/python3 src/fs.py
cd "$T"
cat tr/*.txt | sed -E 's/^\[?[a-z]* *[0-9]+\]? +//' | grep -oE '^[a-z_0-9]+\(' | tr -d '(' | sort | uniq -c | awk '{print $2, $1}' > calls.txt
for c in socket clone ioctl prctl arch_prctl; do
  grep -ohE "(^|[ ])$c\(.*" tr/*.txt | sed 's/^ //' | case $c in
    socket) grep -oE '^socket\([^)]*\)' ;; clone) grep -oE 'flags=[A-Z_|0-9a-fx]*' | sed 's/^/clone /' ;;
    ioctl) grep -oE '^ioctl\([0-9]+, [A-Z0-9_]+' | sed -E 's/\([0-9]+, /(/' ;; *) grep -oE "^$c\([A-Z0-9_]+" ;; esac | sort | uniq -c
done > arguments.txt

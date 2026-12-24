//! What the owner's files, a repository file and the caller change for a real task
//! (SEC-POL-001, SEC-POL-004, SEC-CFG-001, SEC-CFG-002, SEC-AUTH-005). The home is
//! made up, as in `several.rs`.

use crate::cases::{All, outcome};
use crate::inputs::{lines, of_step, wrote};
use crate::machine::{Host, LIMITS, Outcome, Ran, at, host, snapshot, want};
use crate::several::{ALL, ENTRIES, Owner, STORE, asked, not_sent, whole};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zcage_authorize::{
    Asked as Wanted, Fault, Refusal, SomeLimits, StoreError, Why as NoOrder, authorize_as,
};
use zcage_launcher::helper::End;
use zcage_launcher::inputs::Why;
use zcage_protocol::message::{Ending, Launch, Rights};

const FILES: [&str; 4] = [
    "policy.json",
    "resources.json",
    "profiles.json",
    "settings.json",
];
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/policy");

/// The mounts of every task. `/dev`, `/dev/pts` and `/sys` are gVisor's own
/// (`compileMounts` in `runsc/boot/vfs.go`), and the specification has the others.
const MOUNTS: [&str; 7] = ["/", "/dev", "/dev/pts", "/in", "/proc", "/sys", "/tmp"];
/// All that gVisor's own `/dev` can hold here (`registerFilesystems` in the same file).
/// The Sentry makes up each of them, and none is a device of the host.
const DEVICES: [&str; 9] = [
    "full", "fuse", "net/tun", "null", "pts/ptmx", "random", "tty", "urandom", "zero",
];

const REPOSITORY: &str = ".zcage.json";
const EVERY: Wanted = Wanted {
    inputs: &ALL,
    profile: None,
    limits: NO_LIMITS,
    messages: None,
};
/// The fixtures' own input.
const ONLY_SOURCE: Wanted = Wanted {
    inputs: &["source"],
    ..EVERY
};
const NO_LIMITS: SomeLimits = SomeLimits {
    cpu_thousandths: None,
    memory_bytes: None,
    processes: None,
    scratch_bytes: None,
    wall_ms: None,
    input_bytes: None,
    input_entries: None,
};

impl Owner {
    fn path(&self, name: &str) -> PathBuf {
        self.root.join(STORE).join(name)
    }

    /// Changes one of the four files.
    fn edit(&self, name: &str, edit: impl FnOnce(&mut Value)) -> Outcome<()> {
        let bytes = at("a store", fs::read(self.path(name)))?;
        let mut content = at("a store", serde_json::from_slice(&bytes))?;
        edit(&mut content);
        self.put(name, content.to_string())
    }

    /// Puts a repository file into `input`.
    fn repository(&self, input: &str, mut content: Value) -> Outcome<()> {
        content["format"] = json!("zcage.repository/v1alpha1");
        let path = self.folder(input)?.join(REPOSITORY);
        at("a repository file", fs::write(path, content.to_string()))
    }

    /// Names as the policy fixtures have them.
    fn like_the_fixtures(&self) -> Outcome<()> {
        self.edit("resources.json", |all| {
            for one in all["resources"].as_array_mut().into_iter().flatten() {
                if one["name"] == "data" {
                    one["name"] = json!("output");
                }
            }
        })?;
        self.edit("profiles.json", |all| {
            all["use"] = json!("builder");
            all["profiles"][0]["name"] = json!("builder");
        })
    }

    /// Why there is no order for `wanted`. Without one, nothing can ask the helper.
    fn refused(&self, wanted: &Wanted) -> Outcome<Refusal> {
        let store = self.load().map_err(|why| format!("{why:?}"))?;
        match authorize_as(&store, wanted).0 {
            Ok(_) => Err("there is an order".to_owned()),
            Err(no) => Ok(no),
        }
    }

    /// The four files as good ones that allow every input.
    fn good(&self) -> Outcome<()> {
        self.store(&ALL, &["source"], ENTRIES).map(drop)
    }

    /// The same file in a version that nobody knows yet.
    fn newer(&self, name: &str) -> Outcome<()> {
        let old = at("a store", fs::read_to_string(self.path(name)))?;
        want(old.contains("/v1alpha1"), format!("{name}: {old}"))?;
        self.put(name, old.replace("/v1alpha1", "/v2"))
    }

    /// The bytes of the four files and of every copy.
    fn bytes(&self) -> Outcome<BTreeMap<PathBuf, Vec<u8>>> {
        let mut all = BTreeMap::new();
        for entry in at("the stores", fs::read_dir(self.root.join(STORE)))? {
            let path = at("a store", entry)?.path();
            all.insert(path.clone(), at("a store", fs::read(path))?);
        }
        Ok(all)
    }

    /// `name` is refused for `fault`, and everything stays as it is. The policy's own
    /// loader reads the policy's version.
    fn unusable(&self, name: &str, fault: Fault) -> Outcome<()> {
        let before = snapshot(&self.root)?;
        let (right, seen) = match self.load() {
            Err(no) => {
                // A path of the made-up machine.
                let path = Path::new("/").join(STORE).join(name);
                let right = no.path == path && no.why == fault;
                (right, format!("{no:?}"))
            }
            Ok(_) => {
                let no = self.refused(&EVERY)?;
                let version = matches!(no.why(), NoOrder::Store(StoreError::Policy(why))
                    if why.code() == "unsupported_format");
                let right = name == "policy.json" && fault == Fault::UnknownFormat && version;
                (right && no.decisions().is_empty(), format!("{no:?}"))
            }
        };
        want(right, format!("{name}: {seen}, not {fault:?}"))?;
        let after = snapshot(&self.root)?;
        want(before == after, format!("{before:?} became {after:?}"))
    }

    /// Each store in a later version, and as a file that its owner may not read, with a
    /// good older copy beside it.
    fn each_unusable(&self) -> Outcome<String> {
        for name in FILES {
            self.good()?;
            let good = at("a store", fs::read(self.path(name)))?;
            for copy in ["old", "bak", "v1alpha1"] {
                self.put(&format!("{name}.{copy}"), &good)?;
            }
            self.newer(name)?;
            let bytes = self.bytes()?;
            self.unusable(name, Fault::UnknownFormat)?;
            want(self.bytes()? == bytes, format!("{name} or a copy changed"))?;
            let mode = |mode| {
                let mode = Permissions::from_mode(mode);
                at("a mode", fs::set_permissions(self.path(name), mode))
            };
            mode(0o000)?;
            let denied = Fault::Unreadable(ErrorKind::PermissionDenied);
            self.unusable(name, denied)?;
            mode(0o600)?;
            want(self.bytes()? == bytes, format!("{name} or a copy changed"))?;
            // The older copy would have allowed it, so nobody used it.
            let older = at("a copy", fs::read(self.path(&format!("{name}.old"))))?;
            self.put(name, older)?;
            let store = self.load().map_err(|why| format!("{why:?}"))?;
            let order = authorize_as(&store, &EVERY).0;
            order.map_err(|no| format!("the older {name}: {no:?}"))?;
        }
        Ok(format!(
            "{FILES:?}: refused in a later version and unreadable. All bytes are the same, \
             and each older copy gives an order once it has the store's name"
        ))
    }

    /// Every policy fixture that must be rejected, each for its own reason.
    fn each_rejected(&self) -> Outcome<String> {
        let mut count = 0;
        for case in fixtures("reject")? {
            // The others are about who wrote it. This is always the owner's store.
            if case["origin"] != "owner" {
                continue;
            }
            let file = case["file"].as_str().ok_or("no file")?;
            self.put("policy.json", fixture(file)?)?;
            let no = self.refused(&ONLY_SOURCE)?;
            let NoOrder::Store(StoreError::Policy(why)) = no.why() else {
                return Err(format!("{file}: {no:?}"));
            };
            // This one is about a credential. The owner's store has folders only, so it is
            // refused for the resource, before anybody looks at the right.
            let (code, place) = match file {
                "reject/unknown-right-for-kind.json" => {
                    (&json!("unknown_resource"), &json!("/rules/0/resource"))
                }
                _ => (&case["code"], &case["at"]),
            };
            let same = *code == why.code() && *place == json!(why.at());
            want(same && no.decisions().is_empty(), format!("{file}: {no:?}"))?;
            count += 1;
        }
        want(count == 25, format!("{count} fixtures"))?;
        Ok(format!(
            "no order for any of {count}, each with its own reason"
        ))
    }

    /// Everything that asks for more than the profile that the owner chose. `other` is
    /// another profile in the owner's file, with the same rights and higher limits.
    fn each_wider(&self) -> Outcome<String> {
        self.good()?;
        self.edit("profiles.json", |all| {
            let mut other = all["profiles"][0].clone();
            other["name"] = json!("other");
            other["limits"]["memory_bytes"] = json!(LIMITS.memory_bytes * 2);
            if let Some(all) = all["profiles"].as_array_mut() {
                all.push(other);
            }
        })?;
        let mut seen = Vec::new();
        let other = Wanted {
            profile: Some("other"),
            ..EVERY
        };
        let no = self.refused(&other)?;
        want(*no.why() == NoOrder::Profile, format!("{no:?}"))?;
        seen.push("a caller's other profile".to_owned());
        for (content, place) in [
            (json!({ "profile": "other" }), "/profile"),
            (json!({ "rights": ["read", "write"] }), ""),
            (json!({ "rules": [] }), ""),
            (json!({ "required": [] }), ""),
            (json!({ "grant_ms": 900_000 }), ""),
        ] {
            let said = content.to_string();
            self.repository("source", content)?;
            let no = self.refused(&EVERY)?;
            let named = matches!(no.why(), NoOrder::Repository { input, why: Fault::Wrong { at, .. } }
                if input == "source" && at == place);
            want(named, format!("{said}: {no:?}"))?;
            seen.push(said);
        }
        // A whole policy in the workspace is no repository file.
        let path = self.folder("source")?.join(REPOSITORY);
        at(
            "a repository file",
            fs::write(&path, fixture("accept/read-write-source.json")?),
        )?;
        let no = self.refused(&EVERY)?;
        let named = matches!(
            no.why(),
            NoOrder::Repository {
                why: Fault::UnknownFormat,
                ..
            }
        );
        want(named, format!("{no:?}"))?;
        at("a repository file", fs::remove_file(path))?;
        Ok(format!(
            "no order for {}, or a policy as a repository file",
            seen.join(", ")
        ))
    }
}

fn fixture(file: &str) -> Outcome<Vec<u8>> {
    at(file, fs::read(Path::new(FIXTURES).join(file)))
}

/// What `cases.json` says about the fixtures of one kind.
fn fixtures(kind: &str) -> Outcome<Vec<Value>> {
    let all: Value = at(
        "the fixtures",
        serde_json::from_slice(&fixture("cases.json")?),
    )?;
    Ok(all[kind].as_array().ok_or("no fixtures")?.clone())
}

/// It ran and ended with 0.
fn ran_well(ran: &Ran) -> Outcome<()> {
    let ended = matches!(ran.end, End::Ended(Ending::Exited(0)));
    want(ended, format!("{:?}", ran.end))
}

/// The policy digest in every record of the task that has one. There are some.
fn recorded(ran: &Ran, digest: &str) -> Outcome<()> {
    let wanted = format!("sha256:{digest}");
    let named = ran.records.iter().map(|r| &r["why"]["policy_revision"]);
    let named: Vec<&Value> = named.filter(|v| v["status"] == "present").collect();
    let of = |kind: &str| ran.records.iter().any(|r| r["event_type"] == kind);
    let kinds = of("authorization.decision") && of("launch.intent");
    let same = named.iter().all(|v| v["value"] == json!(wanted));
    want(
        kinds && named.len() >= 2 && same,
        format!("{named:?}, not {wanted}"),
    )
}

/// One tighter value and one looser value from each source, and what must apply.
struct Trial {
    settings: Value,
    repository: Value,
    caller: SomeLimits,
    /// In the order of [`NAMES`], each with its source.
    wanted: [(u64, Value); 7],
}

fn trials() -> [Trial; 2] {
    let of = |input: &str| json!({ "kind": "repository", "input": input });
    let from = |kind: &str| json!({ "kind": kind });
    let (settings, caller, profile) = (from("settings"), from("caller"), from("profile"));
    [
        Trial {
            settings: json!({ "memory_bytes": 200 << 20, "processes": 64, "input_bytes": 2 << 20 }),
            repository: json!({ "processes": 16, "scratch_bytes": 4 << 20, "input_entries": 60 }),
            caller: SomeLimits {
                cpu_thousandths: Some(500),
                scratch_bytes: Some(512 << 10),
                memory_bytes: Some(512 << 20),
                input_bytes: Some(512 << 10),
                ..NO_LIMITS
            },
            wanted: [
                (500, caller.clone()),
                (200 << 20, settings.clone()),
                (16, of("source")),
                (512 << 10, caller.clone()),
                (LIMITS.wall_ms.into(), profile),
                (512 << 10, caller.clone()),
                (60, of("source")),
            ],
        },
        Trial {
            settings: json!({ "cpu_thousandths": 600, "scratch_bytes": 256 << 10, "wall_ms": 200_000, "input_bytes": 256 << 10 }),
            repository: json!({ "memory_bytes": 208 << 20, "cpu_thousandths": 2000, "wall_ms": 15_000 }),
            caller: SomeLimits {
                processes: Some(12),
                memory_bytes: Some(1 << 30),
                input_entries: Some(50),
                ..NO_LIMITS
            },
            wanted: [
                (600, settings.clone()),
                (208 << 20, of("source")),
                (12, caller.clone()),
                (256 << 10, settings.clone()),
                (15_000, of("source")),
                (256 << 10, settings),
                (50, caller),
            ],
        },
    ]
}

impl Owner {
    /// The files for `trial`. Gives what `zcage settings` then reports for a caller's
    /// limits, after a look at the source of each value.
    fn tries(&self, trial: &Trial) -> Outcome<[u64; 7]> {
        self.good()?;
        self.edit("settings.json", |all| {
            all["limits"] = trial.settings.clone()
        })?;
        self.repository("source", json!({ "limits": trial.repository }))?;
        let mut words = vec!["settings --messages json".to_owned()];
        words.extend(ALL.map(|input| format!("--input {input}")));
        for (name, value) in NAMES.iter().zip(each(&trial.caller)) {
            words.extend(value.map(|value| format!("--limit {name}={value}")));
        }
        let words = words.join(" ");
        let words: Vec<OsString> = words.split(' ').map(OsString::from).collect();
        let said = zcage::run(&words, &|| self.load());
        want(said.code == 0, format!("{said:?}"))?;
        let said: Value = at("the report", serde_json::from_str(&said.out))?;
        let mut reported = [0; 7];
        for (n, (value, from)) in trial.wanted.iter().enumerate() {
            let one = &said["settings"][NAMES[n]];
            let same = one["value"] == *value && one["source"] == *from;
            want(
                same,
                format!("{}: {one}, not {value} from {from}", NAMES[n]),
            )?;
            reported[n] = one["value"].as_u64().ok_or("no number")?;
        }
        Ok(reported)
    }
}

/// The limits by the names that the files use.
const NAMES: [&str; 7] = [
    "cpu_thousandths",
    "memory_bytes",
    "processes",
    "scratch_bytes",
    "wall_ms",
    "input_bytes",
    "input_entries",
];

fn each(limits: &SomeLimits) -> [Option<u64>; 7] {
    [
        limits.cpu_thousandths.map(u64::from),
        limits.memory_bytes,
        limits.processes.map(u64::from),
        limits.scratch_bytes,
        limits.wall_ms.map(u64::from),
        limits.input_bytes,
        limits.input_entries.map(u64::from),
    ]
}

impl All {
    pub fn stores(&mut self) -> Outcome<()> {
        let seen = self.valid_policies();
        self.case("store.valid-policy", seen);
        let owner = Owner::new(&self.machine.base, "refused")?;
        let seen = owner.good().and_then(|()| owner.like_the_fixtures());
        let seen = seen.and_then(|()| owner.each_rejected());
        self.case("store.rejected-policies", seen);
        self.case("store.newer-or-unreadable", owner.each_unusable());
        self.case("store.wider-refused", owner.each_wider());
        let seen = self.newer_while_running();
        self.case("store.newer-while-running", seen);
        let seen = self.narrowed();
        self.case("store.repository-narrows", seen);
        let seen = self.not_writable();
        self.case("store.task-cannot-write", seen);
        let seen = self.limits_reported();
        self.case("store.limits-as-reported", seen);
        let seen = self.input_limits();
        self.case("store.input-limits", seen);
        let seen = self.as_granted();
        self.case("grant.nothing-else", seen);
        Ok(())
    }

    /// A launch for each policy fixture that lets `builder` read `source`.
    fn valid_policies(&mut self) -> Outcome<String> {
        let owner = Owner::new(&self.machine.base, "fixtures")?;
        owner.good()?;
        owner.like_the_fixtures()?;
        let valid = fixtures("accept")?;
        for file in [
            "accept/read-source.json",
            "accept/read-source-compact.json",
            "accept/read-write-source.json",
        ] {
            let case = valid.iter().find(|c| c["file"] == file).ok_or(file)?;
            owner.put("policy.json", fixture(file)?)?;
            let store = owner.load().map_err(|why| format!("{why:?}"))?;
            let command = ["/probe", "read=/in"];
            let mut asked = asked(&owner, &store, &command);
            asked.several = Some((&store, ONLY_SOURCE));
            let ran = self.launch(&asked, || ())?;
            let arrived = whole("fixtures", &["source"]);
            let arrived: Vec<&str> = arrived.iter().map(String::as_str).collect();
            wrote(&ran, "read", &arrived)?;
            recorded(&ran, case["sha256"].as_str().ok_or("no digest")?)?;
        }
        Ok("three valid ones start a task each, and its records have the listed digest".to_owned())
    }

    /// Every store becomes unusable while a task runs. Its time limit still ends it.
    fn newer_while_running(&mut self) -> Outcome<String> {
        let owner = Owner::new(&self.machine.base, "running")?;
        let store = owner.store(&ALL, &["source"], ENTRIES)?;
        let command = ["/probe", "read=/in", "wait=60"];
        let mut asked = asked(&owner, &store, &command);
        // The start counts as well, as in `fail.time-limit`.
        let limits = SomeLimits {
            wall_ms: Some(15_000),
            ..NO_LIMITS
        };
        asked.several = Some((&store, Wanted { limits, ..EVERY }));
        let changed = Mutex::new(Err("the task wrote nothing".to_owned()));
        let change = || {
            let all = FILES.into_iter().try_for_each(|name| owner.newer(name));
            *changed.lock().unwrap() = all;
        };
        let ran = self.machine.launch_and_watch(&asked, || (), change)?;
        self.after(&ran.records, ran.helper)?;
        changed.into_inner().map_err(|e| e.to_string())??;
        want(owner.load().is_err(), "the changed stores can be used")?;
        let limit = matches!(ran.end, End::Ended(Ending::TimeLimit));
        want(limit, format!("{:?}", ran.end))?;
        let last = outcome(&ran.records).ok_or("no outcome")?;
        want(last["body"]["cause"]["value"] == "cancelled", &last["body"])?;
        Ok("ended by its time limit, with a record that says so".to_owned())
    }

    /// One input's file leaves out another input.
    fn narrowed(&mut self) -> Outcome<String> {
        let owner = Owner::new(&self.machine.base, "narrow")?;
        let store = owner.store(&ALL, &["source"], ENTRIES)?;
        let command = ["/probe", "read=/in"];
        let before = self.launch(&asked(&owner, &store, &command), || ())?;
        let arrived = whole("narrow", &["data", "notes", "source"]);
        let arrived: Vec<&str> = arrived.iter().map(String::as_str).collect();
        wrote(&before, "read", &arrived)?;
        owner.repository("source", json!({ "leave_out": ["notes"] }))?;
        let ran = self.launch(&asked(&owner, &store, &command), || ())?;
        ran_well(&ran)?;
        let mut seen = lines(&ran, "read");
        // The file itself is one of the input's.
        seen.retain(|l| !l.starts_with("/in/source/.zcage.json "));
        let arrived = whole("narrow", &["data", "source"]);
        want(seen == arrived, format!("{seen:?}"))?;
        Ok("without `notes`, which was there before".to_owned())
    }

    /// The task tries the owner's folder by its path, and through a link in an input.
    fn not_writable(&mut self) -> Outcome<String> {
        let owner = Owner::new(&self.machine.base, "write")?;
        let store = owner.store(&ALL, &["source"], ENTRIES)?;
        let folder = owner.root.join(STORE);
        let link = owner.folder("source")?.join("store");
        at("a link", symlink(&folder, &link))?;
        // On the host it leads there.
        let there = at("a link", fs::read(link.join("policy.json")))?;
        want(there.starts_with(b"{"), "the link leads elsewhere")?;
        let before = snapshot(&owner.root)?;
        let mut command = vec!["/probe".to_owned()];
        for place in [folder.display().to_string(), "/in/source/store".to_owned()] {
            command.push(format!("open={place}/policy.json"));
            command.push(format!("make={place}"));
            command.push(format!("change={place}/"));
        }
        let command: Vec<&str> = command.iter().map(String::as_str).collect();
        let ran = self.launch(&asked(&owner, &store, &command), || ())?;
        ran_well(&ran)?;
        let all: Vec<&str> = ran.stdout.lines().collect();
        let refused = all.iter().all(|l| l.contains(" refused: "));
        // One line for `open`, two for `make`, and one for the list of `change`.
        want(refused && all.len() == 8, format!("{all:?}"))?;
        let after = snapshot(&owner.root)?;
        want(before == after, format!("{before:?} became {after:?}"))?;
        Ok(format!(
            "{} tries refused, and nothing in the folder changed",
            all.len()
        ))
    }

    fn limits_reported(&mut self) -> Outcome<String> {
        let owner = Owner::new(&self.machine.base, "limits")?;
        let mut all = Vec::new();
        for trial in trials() {
            let reported = owner.tries(&trial)?;
            let store = owner.load().map_err(|why| format!("{why:?}"))?;
            let [cpu, memory, processes, scratch, wall, bytes, entries] = reported;
            let ends = wall < LIMITS.wall_ms.into();
            let wait = if ends { "wait=60" } else { "wait=0" };
            let command = ["/probe", "forks=64", "fill=/tmp:4194304", wait];
            let mut asked = asked(&owner, &store, &command);
            let limits = trial.caller;
            asked.several = Some((&store, Wanted { limits, ..EVERY }));
            let seen = RefCell::new(Err("nobody looked".to_owned()));
            let root = self.machine.another();
            let look = || *seen.borrow_mut() = host(&root, "sandbox");
            let ran = self.launch(&asked, look)?;
            let Host {
                limits: seen,
                mount,
                ..
            } = seen.into_inner()?;
            let quota = format!("{} 100000", cpu * 100);
            let same = seen.get("cpu.max") == Some(&quota)
                && seen.get("memory.max") == Some(&memory.to_string());
            want(same, format!("{seen:?}, not {quota} and {memory}"))?;
            // The mount of the copies, with a page of 4 KiB for each entry and one entry
            // for the top folder.
            let size = format!("size={}k", (bytes + entries * 4096) / 1024);
            let count = format!("nr_inodes={}", entries + 1);
            let options: Vec<&str> = mount.split([' ', ',']).collect();
            let same = [&size, &count]
                .iter()
                .all(|o| options.contains(&o.as_str()));
            want(same, format!("{mount}, not {size} and {count}"))?;
            let number = |step: &str, word: usize| -> Option<u64> {
                lines(&ran, step)
                    .first()?
                    .split(' ')
                    .nth(word)?
                    .parse()
                    .ok()
            };
            // The probe itself is one of them.
            let started = number("forks", 0).ok_or("no processes")?;
            want(
                started + 1 == processes,
                format!("{started}, not one less than {processes}"),
            )?;
            // All of it can be used but for part of a page, as in `run.tmp-size`.
            let written = number("fill", 1).ok_or("nothing in /tmp")?;
            let full = written <= scratch && scratch - written < 4096;
            want(full, format!("{written} of {scratch}"))?;
            let right = match ran.end {
                End::Ended(Ending::TimeLimit) => ends,
                End::Ended(Ending::Exited(0)) => !ends,
                _ => false,
            };
            want(right, format!("{:?} with {wall} ms", ran.end))?;
            all.push(format!(
                "cpu.max {quota}, memory.max {memory}, copies {size} and {count}, {processes} processes, {written} bytes in /tmp, {:?}",
                ran.end
            ));
        }
        Ok(all.join("; "))
    }

    /// What goes in is counted against the tighter limit of a repository file and of the
    /// caller. Both let exactly all of it in, and nothing with one less.
    fn input_limits(&mut self) -> Outcome<String> {
        let owner = Owner::new(&self.machine.base, "room")?;
        let store = owner.store(&ALL, &["source"], ENTRIES)?;
        // A folder with a file for each, and the repository file.
        let entries = 7;
        let mut bytes = 0;
        for room in [entries, entries - 1] {
            owner.repository("source", json!({ "limits": { "input_entries": room } }))?;
            bytes = 0;
            for input in ALL {
                for file in at("a folder", fs::read_dir(owner.folder(input)?))?.flatten() {
                    bytes += at("a file", file.metadata())?.len();
                }
            }
            let ran = self.launch(&asked(&owner, &store, &["/probe"]), || ())?;
            if room == entries {
                ran_well(&ran)?;
            } else {
                not_sent(&ran, "data", "", &Why::TooManyEntries)?;
            }
        }
        owner.repository("source", json!({ "limits": { "input_entries": entries } }))?;
        for room in [bytes, bytes - 1] {
            let limits = SomeLimits {
                input_bytes: Some(room),
                ..NO_LIMITS
            };
            let mut asked = asked(&owner, &store, &["/probe"]);
            asked.several = Some((&store, Wanted { limits, ..EVERY }));
            let ran = self.launch(&asked, || ())?;
            if room == bytes {
                ran_well(&ran)?;
            } else {
                not_sent(&ran, "data", "only-room-data.txt", &Why::TooLarge)?;
            }
        }
        Ok(format!(
            "{entries} entries and {bytes} bytes go in, and not with room for one less"
        ))
    }

    /// Every input, mount, device and handle that a task has, for one and for three.
    fn as_granted(&mut self) -> Outcome<String> {
        let owner = Owner::new(&self.machine.base, "whole")?;
        let mut seen = Vec::new();
        for allowed in [&["source"][..], &ALL] {
            let store = owner.store(allowed, &["source"], ENTRIES)?;
            let command = ["/probe", "read=/in", "mounts", "devices", "handles", "net"];
            let ran = self.launch(&asked(&owner, &store, &command), || ())?;
            ran_well(&ran)?;
            want(
                ran.order.granted.len() == allowed.len(),
                "not as many grants",
            )?;
            seen.push(as_ordered(&ran.order, &ran.stdout)?);
        }
        Ok(seen.join("; "))
    }
}

/// Whether the task had what `order` grants and nothing else, from what it printed.
fn as_ordered(order: &Launch, stdout: &str) -> Outcome<String> {
    let mut granted: Vec<&str> = order.granted.iter().map(|g| g.input.as_str()).collect();
    granted.sort_unstable();
    let read = of_step(stdout, "read");
    want(read.first() == Some(&"list /in ok"), format!("{read:?}"))?;
    let mut inputs = Vec::new();
    for line in &read[1..] {
        let inside = line.strip_prefix("/in/").ok_or("another place")?;
        let (path, kind) = inside.split_once(' ').ok_or("no kind")?;
        match path.split_once('/') {
            Some((input, _)) => want(inputs.contains(&input), format!("{read:?}"))?,
            None => {
                want(kind.starts_with("folder "), format!("{read:?}"))?;
                inputs.push(path);
            }
        }
    }
    want(inputs == granted, format!("{inputs:?}, not {granted:?}"))?;
    let only_read = Rights {
        read: true,
        write: false,
    };
    let rights = order.granted.iter().all(|g| g.held == only_read);
    want(rights, format!("{:?}", order.granted))?;

    let mounts = of_step(stdout, "mounts");
    let mut places = Vec::new();
    for mount in &mounts {
        let words: Vec<&str> = mount.split(' ').collect();
        let [place, kind, options] = words[..] else {
            return Err(format!("{mounts:?}"));
        };
        places.push(place);
        // Only these two come from the host, through gVisor's file server.
        let of_host = ["/", "/in"].contains(&place);
        let read_only = options.split(',').any(|o| o == "ro");
        let right = (kind == "9p") == of_host && (read_only || !of_host);
        want(right, format!("{mounts:?}"))?;
    }
    places.sort_unstable();
    want(places == MOUNTS, format!("{mounts:?}"))?;

    let devices = of_step(stdout, "devices");
    want(devices.first() == Some(&"list ok"), format!("{devices:?}"))?;
    let mut count = 0;
    for line in &devices[1..] {
        let (name, kind) = line.split_once(' ').ok_or("a device")?;
        let name = name.strip_prefix("/dev/").ok_or("a device")?;
        let is_device = kind.starts_with("device ") && DEVICES.contains(&name);
        let known = is_device || ["folder", "link"].contains(&kind);
        want(known, format!("{devices:?}"))?;
        count += usize::from(is_device);
    }
    want(count > 0, format!("{devices:?}"))?;

    // Its three streams, and nothing that zcage or `runsc` had open.
    let handles = of_step(stdout, "handles");
    let streams = handles == ["0 pipe", "1 pipe", "2 pipe"];
    want(streams, format!("{handles:?}"))?;
    let network = of_step(stdout, "net");
    let refused = |l: &&str| l.contains(" refused: ");
    let nothing = match &network[..] {
        [first, others @ ..] => *first == "interfaces lo" && others.iter().all(refused),
        [] => false,
    };
    want(nothing, format!("{network:?}"))?;
    Ok(format!(
        "{inputs:?}, {mounts:?}, {count} emulated devices, {handles:?}, {network:?}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Machine;
    use zcage_authorize::LaunchOrder;

    /// What needs neither root nor a sandbox.
    #[test]
    fn the_files_of_the_cases_give_or_refuse_an_order_as_they_say() {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let base = base.join(format!("zcage-stores-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let owner = Owner::new(&base, "here").unwrap();
        owner.each_unusable().unwrap();
        owner.each_wider().unwrap();
        for trial in trials() {
            owner.tries(&trial).unwrap();
        }
        fs::remove_file(owner.folder("source").unwrap().join(REPOSITORY)).unwrap();
        owner.good().unwrap();
        owner.like_the_fixtures().unwrap();
        owner.each_rejected().unwrap();
        owner
            .put("policy.json", fixture("accept/read-source.json").unwrap())
            .unwrap();
        let store = owner.load().unwrap();
        authorize_as(&store, &ONLY_SOURCE).0.unwrap();
        fs::remove_dir_all(&base).unwrap();
    }

    /// The real message for one and for three inputs, and what a task with exactly that
    /// would print. Any difference between the two is noticed.
    #[test]
    fn a_task_with_more_or_less_than_its_order_is_noticed() {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let base = base.join(format!("zcage-granted-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let owner = Owner::new(&base, "here").unwrap();
        let rest = "mounts: / 9p ro\nmounts: /dev dev rw\nmounts: /dev/pts devpts rw\n\
            mounts: /sys sysfs rw\nmounts: /proc proc rw\nmounts: /tmp tmpfs rw,noexec\n\
            mounts: /in 9p ro,nosuid\ndevices: list ok\ndevices: /dev/null device 1:3\n\
            devices: /dev/shm folder\ndevices: /dev/fd link\nhandles: 0 pipe\n\
            handles: 1 pipe\nhandles: 2 pipe\nnet: interfaces lo\nnet: tcp refused: no\n";
        for allowed in [&["source"][..], &["data", "notes", "source"]] {
            let store = owner.store(allowed, &["source"], ENTRIES).unwrap();
            let asked = asked(&owner, &store, &["/probe"]);
            // There is no collector here, so the IDs are made up.
            let ids = |order: &LaunchOrder| Ok((1..).take(order.decisions().len()).collect());
            let (order, _) = Machine::order_after(&asked, ids).unwrap();
            let read = whole("here", allowed);
            let read: String = read.iter().map(|l| format!("read: {l}\n")).collect();
            let stdout = read + rest;
            as_ordered(&order, &stdout).unwrap();
            for n in 0..order.granted.len() {
                let mut less = order.clone();
                less.granted.remove(n);
                assert!(as_ordered(&less, &stdout).is_err(), "{n}");
                let mut more = order.clone();
                more.granted[n].held.write = true;
                assert!(as_ordered(&more, &stdout).is_err(), "{n}");
            }
            for (old, new) in [
                ("read: /in/source folder 755\n", ""),
                ("read: list", "read: /in/more folder 755\nread: list"),
                ("mounts: / 9p ro", "mounts: / 9p rw"),
                ("/in 9p ro,nosuid", "/in 9p rw,nosuid"),
                ("mounts: /tmp tmpfs", "mounts: /tmp 9p"),
                ("mounts: /in", "mounts: /more tmpfs rw\nmounts: /in"),
                ("mounts: /sys sysfs rw\n", ""),
                (
                    "/dev/null device 1:3",
                    "/dev/null device 1:3\ndevices: /dev/sda disk 8:0",
                ),
                ("/dev/null device 1:3", "/dev/kvm device 10:232"),
                ("handles: 2 pipe", "handles: 2 pipe\nhandles: 3 socket"),
                ("handles: 0 pipe", "handles: 0 socket"),
                ("interfaces lo", "interfaces lo eth0"),
                ("tcp refused: no", "tcp ok"),
            ] {
                assert!(stdout.contains(old), "{old}");
                let other = stdout.replace(old, new);
                assert!(as_ordered(&order, &other).is_err(), "{old} to {new}");
            }
        }
        fs::remove_dir_all(&base).unwrap();
    }
}

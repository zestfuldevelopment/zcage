//! Launches with more than one input, from store files as an owner has them
//! (SEC-CFG-001, SEC-AUTH-005, SEC-AUD-002). The files are in a made-up home, and no
//! person's own are read or written.

use crate::cases::{All, nothing_started};
use crate::inputs::{lines, wrote};
use crate::machine::{Asked, LIMITS, Mark, Outcome, Ran, at, made, want};
use rustix::process::getuid;
use serde_json::{Value, json};
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zcage_authorize::{Asked as Wanted, Store, Unusable, Why as NoOrder, authorize};
use zcage_launcher::helper::End;
use zcage_launcher::inputs::Why;
use zcage_protocol::message::Ending;
use zcage_sandbox_tests::trace::Seen;

/// In the order asked for, which is not the order of the store.
pub const ALL: [&str; 3] = ["notes", "source", "data"];

/// A made-up home with the four files, and three folders with one file each.
pub struct Owner {
    pub root: PathBuf,
    folders: Vec<(&'static str, PathBuf)>,
}

impl Owner {
    pub fn new(base: &Path, name: &str) -> Outcome<Owner> {
        let root = base.join(format!("owner-{name}"));
        let mut folders = Vec::new();
        for input in ["data", "notes", "source"] {
            let folder = base.join(format!("{name}-{input}"));
            at("a folder", fs::create_dir(&folder))?;
            let file = folder.join(format!("only-{name}-{input}.txt"));
            at("a file", fs::write(file, input))?;
            folders.push((input, folder));
        }
        // Whatever the umask: one that others can write to is refused.
        let mut home = root.clone();
        for part in std::iter::once("").chain(STORE.split('/')) {
            home.push(part);
            at("a folder", fs::create_dir(&home))?;
            let own = Permissions::from_mode(0o755);
            at("a mode", fs::set_permissions(&home, own))?;
        }
        Ok(Owner { root, folders })
    }

    pub fn put(&self, name: &str, content: impl AsRef<[u8]>) -> Outcome<()> {
        let path = self.root.join(STORE).join(name);
        at("a store", fs::write(&path, content))?;
        let own = Permissions::from_mode(0o600);
        at("a mode", fs::set_permissions(path, own))
    }

    /// The store as `zcage` reads it. The policy allows reading `allowed`.
    pub fn store(&self, allowed: &[&str], required: &[&str], entries: u32) -> Outcome<Store> {
        let mut resources = Vec::new();
        for (name, folder) in &self.folders {
            let facts = at("a folder", fs::metadata(folder))?;
            resources.push(json!({
                "name": name, "directory": folder, "device": facts.dev(),
                "inode": facts.ino(), "created": made(&facts)?,
            }));
        }
        let rule = |name: &&str| {
            json!({
                "id": format!("read-{name}"), "subject": "explorer", "allow": ["read"],
                "resource": { "kind": "file_tree", "name": name },
            })
        };
        let rules: Vec<Value> = allowed.iter().map(rule).collect();
        let l = LIMITS;
        let profile = json!({
            "name": "explorer", "rights": ["read"], "required": required, "grant_ms": 300_000,
            "limits": {
                "cpu_thousandths": l.cpu_thousandths, "memory_bytes": l.memory_bytes,
                "processes": l.processes, "scratch_bytes": l.scratch_bytes,
                "wall_ms": l.wall_ms, "input_bytes": l.input_bytes, "input_entries": entries,
            },
        });
        let policy = json!({ "format": "zcage.policy/v1alpha1", "rules": rules });
        self.put("policy.json", policy.to_string())?;
        let resources = json!({ "format": "zcage.resources/v1alpha1", "resources": resources });
        self.put("resources.json", resources.to_string())?;
        let profiles = json!({
            "format": "zcage.profiles/v1alpha1", "use": "explorer", "profiles": [profile],
        });
        self.put("profiles.json", profiles.to_string())?;
        let settings = json!({ "format": "zcage.settings/v1alpha1" });
        self.put("settings.json", settings.to_string())?;
        self.load().map_err(|why| format!("the stores: {why:?}"))
    }

    /// The four files as they are now.
    pub fn load(&self) -> Result<Store, Unusable> {
        let user = getuid().as_raw();
        let passwd = format!("ada:x:{user}:{user}::/home/ada:/bin/sh\n");
        Store::load_in(&self.root, user, &passwd)
    }

    pub fn folder(&self, input: &str) -> Outcome<&Path> {
        let found = self.folders.iter().find(|(name, _)| *name == input);
        Ok(&found.ok_or("no such input")?.1)
    }
}

pub const STORE: &str = "home/ada/.config/zcage";
pub const ENTRIES: u32 = LIMITS.input_entries;

pub fn asked<'a>(owner: &'a Owner, store: &'a Store, command: &'a [&'a str]) -> Asked<'a> {
    let wanted = Wanted {
        inputs: &ALL,
        ..Wanted::default()
    };
    Asked {
        several: Some((store, wanted)),
        ..Asked::new(&owner.root, command)
    }
}

/// What the probe reads in /in, if it holds `inputs` of the owner `name`.
pub fn whole(name: &str, inputs: &[&str]) -> Vec<String> {
    let mut wanted = vec!["list /in ok".to_owned()];
    for input in inputs {
        wanted.push(format!("/in/{input} folder 755"));
        let file = format!("/in/{input}/only-{name}-{input}.txt");
        wanted.push(format!("{file} file 444 {} {input}", input.len()));
    }
    wanted
}

/// Nothing was started, and the launcher named `input`, `entry` and `why`.
pub fn not_sent(ran: &Ran, input: &str, entry: &str, why: &Why) -> Outcome<String> {
    let End::InputNotSent(unsent) = &ran.end else {
        return Err(format!("{:?}", ran.end));
    };
    let named = unsent.input == input && unsent.entry == entry.as_bytes() && unsent.why == *why;
    want(named, format!("{unsent:?}"))?;
    nothing_started(&ran.log, &ran.records)?;
    Ok(format!("{why:?}: {entry:?} in {input}"))
}

impl All {
    pub fn several(&mut self) -> Outcome<()> {
        let owner = Owner::new(&self.machine.base, "three")?;
        let store = owner.store(&ALL, &["source"], ENTRIES)?;
        let command = [
            "/probe",
            "read=/in",
            "change=/in",
            "make=/in",
            "make=/in/data",
            "make=/in/notes",
            "make=/in/source",
        ];
        let ran = self.launch(&asked(&owner, &store, &command), || ())?;
        let wanted = whole("three", &["data", "notes", "source"]);
        let wanted: Vec<&str> = wanted.iter().map(String::as_str).collect();
        self.case("several.all-arrive", wrote(&ran, "read", &wanted));
        // `make` tries a file and a folder in each of the four.
        let made = lines(&ran, "make");
        let changed = lines(&ran, "change");
        let changed: Vec<_> = changed.iter().filter(|l| !l.starts_with("list ")).collect();
        let all = made.iter().chain(changed.iter().copied());
        let refused = all.clone().all(|l| l.contains(" refused: "));
        let each = ALL.iter().all(|input| {
            let inside = format!("/in/{input}");
            changed.iter().any(|l| l.contains(&inside))
        });
        let sealed = want(
            refused && each && made.len() == 8,
            format!("{made:?}, {changed:?}"),
        );
        let sealed = sealed.map(|()| format!("{} tries refused", all.count()));
        self.case("several.read-only", sealed);
        // The launcher's decisions were in the store before the helper started.
        let stored = self.machine.since(&Mark::beginning());
        let seen = stored.and_then(|stored| recorded(&ran.records, &stored));
        self.case("several.recorded", seen);

        let store = owner.store(&["data", "source"], &["source"], ENTRIES)?;
        let ran = self.launch(&asked(&owner, &store, &["/probe", "read=/in"]), || ())?;
        let wanted = whole("three", &["data", "source"]);
        let wanted: Vec<&str> = wanted.iter().map(String::as_str).collect();
        self.case("several.optional-denied", wrote(&ran, "read", &wanted));

        let store = owner.store(&["data", "source"], &["notes"], ENTRIES)?;
        let denied = match authorize(&store, &ALL) {
            Err(no) if *no.why() == NoOrder::Denied("notes".into()) => {
                Ok(format!("no order: {:?}", no.why()))
            }
            Err(no) => Err(format!("{:?}", no.why())),
            Ok(_) => Err("there is an order".to_owned()),
        };
        self.case("several.required-denied", denied);

        let together = self.several_together(&owner);
        self.case("several.limit-together", together);
        // The last one asked for, so that the others are copied already.
        let store = owner.store(&ALL, &["source"], ENTRIES)?;
        let closed = owner.folder("data")?.join("only-three-data.txt");
        let none = Permissions::from_mode(0o000);
        at("a mode", fs::set_permissions(&closed, none))?;
        let ran = self.launch(&asked(&owner, &store, &["/probe"]), || ())?;
        let unread = not_sent(&ran, "data", "only-three-data.txt", &Why::Unreadable);
        self.case("several.one-unreadable", unread);
        Ok(())
    }

    /// Three folders with a file each are six entries.
    fn several_together(&mut self, owner: &Owner) -> Outcome<String> {
        let store = owner.store(&ALL, &["source"], 6)?;
        let ran = self.launch(&asked(owner, &store, &["/probe"]), || ())?;
        let ended = matches!(ran.end, End::Ended(Ending::Exited(0)));
        want(ended, format!("six of six: {:?}", ran.end))?;
        let store = owner.store(&ALL, &["source"], 5)?;
        let ran = self.launch(&asked(owner, &store, &["/probe"]), || ())?;
        // The list of its folder is one too long already, so no file in it is named.
        let seen = not_sent(&ran, "data", "", &Why::TooManyEntries)?;
        Ok(format!("six of six go in. With room for five, {seen}"))
    }

    pub fn trace_several(&mut self) -> Outcome<Seen> {
        let owner = Owner::new(&self.machine.base, "traced")?;
        let store = owner.store(&ALL, &["source"], ENTRIES)?;
        let [first, others @ ..] = ALL;
        let others = others.map(|input| owner.folder(input));
        let others = others.into_iter().collect::<Outcome<Vec<_>>>()?;
        self.traced_in("several", owner.folder(first)?, &others, |all, _, look| {
            let ran = all.launch(&asked(&owner, &store, &["/probe", "read=/in"]), look)?;
            let wanted = whole("traced", &["data", "notes", "source"]);
            let wanted: Vec<&str> = wanted.iter().map(String::as_str).collect();
            wrote(&ran, "read", &wanted).map(drop)
        })
    }
}

/// One decision for each input, and one intent that names them all, in the order asked
/// for. `records` are the helper's, and `stored` is all that the collector has.
fn recorded(records: &[Value], stored: &[Value]) -> Outcome<String> {
    let mut intents = records
        .iter()
        .filter(|r| r["event_type"] == "launch.intent");
    let (Some(intent), None) = (intents.next(), intents.next()) else {
        return Err("not one intent".to_owned());
    };
    let decisions: Vec<&Value> = stored
        .iter()
        .filter(|r| r["event_type"] == "authorization.decision")
        .filter(|r| r["request_id"] == intent["request_id"])
        .collect();
    let inputs: Vec<&Value> = decisions
        .iter()
        .map(|d| &d["body"]["input"]["value"])
        .collect();
    want(inputs == ALL, format!("{inputs:?}"))?;
    let ids: Vec<Value> = decisions.iter().map(|d| d["event_id"].clone()).collect();
    let named = &intent["body"]["authorization_event_ids"]["value"];
    want(*named == json!(ids), format!("{named}, not {ids:?}"))?;
    let rules = &intent["why"]["policy_rules"]["value"];
    let wanted = json!(ALL.map(|input| format!("read-{input}")));
    want(*rules == wanted, format!("{rules}"))?;
    let parent = &intent["who"]["parent"];
    let none = parent["status"] == "absent" && parent["reason"] == "not_applicable";
    want(none, format!("{parent}"))?;
    Ok(format!("one intent for {} decisions, {rules}", ids.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cases rest on this, and it needs neither root nor a sandbox.
    #[test]
    fn the_made_up_home_loads_and_gives_the_orders_of_the_cases() {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let base = base.join(format!("zcage-several-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let owner = Owner::new(&base, "here").unwrap();
        for (allowed, wanted) in [
            (&ALL[..], &ALL[..]),
            (&["data", "source"], &["source", "data"]),
        ] {
            let store = owner.store(allowed, &["source"], ENTRIES).unwrap();
            assert_eq!(store.limits(), LIMITS);
            let order = authorize(&store, &ALL).unwrap();
            let inputs: Vec<_> = order.inputs().iter().map(|i| i.name().to_owned()).collect();
            assert_eq!(inputs, wanted);
        }
        let store = owner
            .store(&["data", "source"], &["notes"], ENTRIES)
            .unwrap();
        let refusal = authorize(&store, &ALL).unwrap_err();
        assert_eq!(*refusal.why(), NoOrder::Denied("notes".into()));
        fs::remove_dir_all(&base).unwrap();
    }
}

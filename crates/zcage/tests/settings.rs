//! What `zcage settings` says about real files (SEC-CFG-001, SEC-POL-004).
#![cfg(target_os = "linux")]

use rustix::process::getuid;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use zcage::Said;
use zcage_authorize::Store;

const STORE: &str = "home/ada/.config/zcage";
const MARKER: &str = "zq-marker-9023";
const LIMITS: &str = r#""limits":{"cpu_thousandths":1000,"memory_bytes":2000,"processes":3000,"scratch_bytes":4000,"wall_ms":5000,"input_bytes":6000,"input_entries":7000}"#;

/// A made-up machine with the resources `source`, `notes` and `secret`. The policy
/// grants the first two, and `source` is required.
struct World(PathBuf);

impl World {
    fn new(test: &str) -> World {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let w = World(base.join(format!("zcage-command-{}-{test}", std::process::id())));
        for folder in ["", "home", "home/ada", "home/ada/.config", STORE] {
            fs::create_dir(w.0.join(folder)).unwrap();
            fs::set_permissions(w.0.join(folder), Permissions::from_mode(0o755)).unwrap();
        }
        let mut resources = Vec::new();
        for name in ["source", "notes", "secret"] {
            let path = w.0.join("work").join(name);
            fs::create_dir_all(&path).unwrap();
            let facts = fs::metadata(&path).unwrap();
            let made = facts
                .created()
                .map_or(0, |at| at.duration_since(UNIX_EPOCH).unwrap().as_secs());
            resources.push(json!({
                "name": name, "directory": path, "device": facts.dev(),
                "inode": facts.ino(), "created": made,
            }));
        }
        let rule = |name: &str| {
            json!({
                "id": name, "subject": "explorer", "allow": ["read"],
                "resource": { "kind": "file_tree", "name": name },
            })
        };
        let rules = [rule("source"), rule("notes")];
        let policy = json!({ "format": "zcage.policy/v1alpha1", "rules": rules });
        w.put("policy.json", &policy.to_string());
        let all = json!({ "format": "zcage.resources/v1alpha1", "resources": resources });
        w.put("resources.json", &all.to_string());
        w.profile("explorer", r#""read""#);
        w
    }

    fn profile(&self, name: &str, rights: &str) {
        self.put(
            "profiles.json",
            &format!(
                r#"{{"format":"zcage.profiles/v1alpha1","use":"{name}","profiles":[{{"name":"{name}","rights":[{rights}],"required":["source"],"grant_ms":60000,{LIMITS}}}]}}"#
            ),
        );
    }

    fn put(&self, name: &str, text: &str) {
        let path = self.0.join(STORE).join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    }

    fn repository(&self, input: &str, members: &str) {
        let text = format!(r#"{{"format":"zcage.repository/v1alpha1"{members}}}"#);
        fs::write(self.0.join("work").join(input).join(".zcage.json"), text).unwrap();
    }

    fn run(&self, options: &str) -> Said {
        let words = format!("settings {options}");
        let arguments: Vec<_> = words.split_whitespace().map(OsString::from).collect();
        let user = getuid().as_raw();
        let passwd = format!("ada:x:{user}:{user}::/home/ada:/bin/sh\n");
        let around = zcage::Around {
            connect: &|| panic!("the settings take no collector"),
            columns: 80,
            style: zcage::Style::Plain,
        };
        let load = || Store::load_in(&self.0, user, &passwd);
        let said = zcage::run(&arguments, &load, &around);
        assert!(!format!("{said:?}").contains(MARKER), "{said:?}");
        said
    }

    fn json(&self, options: &str) -> (Value, u8) {
        let said = self.run(&format!("--messages json {options}"));
        assert_eq!(said.err, "");
        (serde_json::from_str(&said.out).unwrap(), said.code)
    }

    /// Every file and folder of this machine, with its bytes and its last change.
    fn picture(&self) -> BTreeMap<PathBuf, (Vec<u8>, SystemTime)> {
        let mut all = BTreeMap::new();
        let mut folders = vec![self.0.clone()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                let facts = fs::metadata(&path).unwrap();
                if facts.is_dir() {
                    folders.push(path.clone());
                }
                let bytes = fs::read(&path).unwrap_or_default();
                all.insert(path, (bytes, facts.modified().unwrap()));
            }
        }
        all
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn without_an_input_it_names_the_stores_and_every_value() {
    let w = World::new("plain");
    let settings =
        r#"{"format":"zcage.settings/v1alpha1","limits":{"wall_ms":9000,"processes":30}}"#;
    w.put("settings.json", settings);
    let before = w.picture();
    let said = w.run("--limit wall_ms=100");
    assert_eq!((said.code, &*said.err), (0, ""));
    let digest = {
        use std::process::Command;
        let file = w.0.join(STORE).join("policy.json");
        let sum = Command::new("sha256sum").arg(file).output().unwrap();
        String::from_utf8(sum.stdout).unwrap()[..64].to_owned()
    };
    let expected = format!(
        r#"The settings of a launch. Nothing was started or recorded.

The owner's stores:
  "/{STORE}/policy.json"  zcage.policy/v1alpha1
  "/{STORE}/resources.json"  zcage.resources/v1alpha1
  "/{STORE}/profiles.json"  zcage.profiles/v1alpha1
  "/{STORE}/settings.json"  zcage.settings/v1alpha1
  SHA-256 of the policy: {digest}

Profile: "explorer"

What applies:
  messages        text          from zcage's default
  cpu_thousandths 1000          from the profile
  memory_bytes    2000          from the profile
  processes       30            from settings.json
    no effect: 3000 from the profile
  scratch_bytes   4000          from the profile
  wall_ms         100           from the caller
    no effect: 9000 from settings.json
    no effect: 5000 from the profile
  input_bytes     6000          from the profile
  input_entries   7000          from the profile
  No file .zcage.json was read. If an input may be read, its file can lower these limits and leave out inputs.
"#
    );
    assert_eq!(said.out, expected);
    let (json, code) = w.json("--limit wall_ms=100");
    assert_eq!(code, 0);
    assert_eq!(json["format"], "zcage.settings-report/v1alpha1");
    assert_eq!(json["policy_sha256"], digest);
    assert_eq!(json["profile"], "explorer");
    let wall = json!({
        "value": 100,
        "source": { "kind": "caller" },
        "without_effect": [
            { "value": 9000, "source": { "kind": "settings" } },
            { "value": 5000, "source": { "kind": "profile" } },
        ],
    });
    assert_eq!(json["settings"]["wall_ms"], wall);
    assert_eq!(json["settings"].as_object().unwrap().len(), 8);
    assert_eq!(
        (&json["refused"], &json["inputs"]),
        (&Value::Null, &json!([]))
    );
    let store =
        json!({ "file": format!("/{STORE}/policy.json"), "format": "zcage.policy/v1alpha1" });
    assert_eq!(json["stores"][0], store);
    fs::remove_file(w.0.join(STORE).join("settings.json")).unwrap();
    assert_eq!(w.json("").0["stores"][3]["format"], Value::Null);
    w.put("settings.json", settings);
    let after = w.picture();
    let same = |(path, (bytes, _)): (&PathBuf, &(Vec<u8>, SystemTime))| after[path].0 == *bytes;
    assert!(before.len() == after.len() && before.iter().all(same));
}

/// Each `--limit` reaches the setting of its own name, and no other.
#[test]
fn each_limit_of_the_caller_changes_only_itself() {
    let w = World::new("each");
    let names = [
        "cpu_thousandths",
        "memory_bytes",
        "processes",
        "scratch_bytes",
        "wall_ms",
        "input_bytes",
        "input_entries",
    ];
    for changed in names {
        let (json, code) = w.json(&format!("--limit {changed}=5"));
        assert_eq!(code, 0);
        for name in names {
            let by_caller = json["settings"][name]["source"]["kind"] == "caller";
            assert_eq!(by_caller, name == changed, "{name}");
            assert_eq!(json["settings"][name]["value"] == 5, name == changed);
        }
    }
}

#[test]
fn the_first_source_of_messages_decides_how_it_is_written() {
    let w = World::new("messages");
    w.put(
        "settings.json",
        r#"{"format":"zcage.settings/v1alpha1","messages":"json"}"#,
    );
    let from = |said: Said| {
        let json: Value = serde_json::from_str(&said.out).unwrap();
        json["settings"]["messages"]["source"]["kind"].clone()
    };
    assert_eq!(from(w.run("")), "settings");
    assert_eq!(from(w.run("--messages json")), "caller");
    let text = w.run("--messages text").out;
    assert!(text.contains(
        "  messages        text          from the caller\n    no effect: json from settings.json\n"
    ));
    let json: Value = serde_json::from_str(&w.run("--messages json").out).unwrap();
    let others = json!([
        { "value": "json", "source": { "kind": "settings" } },
        { "value": "text", "source": { "kind": "default" } },
    ]);
    assert_eq!(json["settings"]["messages"]["without_effect"], others);
    // Also for a refusal that has no report.
    let said = w.run("--profile other");
    let json: Value = serde_json::from_str(&said.out).unwrap();
    assert_eq!(
        (said.code, &json["refused"]["reason"]),
        (1, &json!("other_profile"))
    );
}

#[test]
fn with_inputs_it_says_what_each_gets_and_what_a_repository_file_changed() {
    let w = World::new("inputs");
    w.repository(
        "source",
        &format!(r#","limits":{{"wall_ms":7}},"leave_out":["{MARKER}","notes"]"#),
    );
    // Nobody opens this one, because the policy denies its folder.
    w.repository("secret", &format!(r#","{MARKER}":1"#));
    let before = w.picture();
    let options = "--input source --input notes --input secret";
    let said = w.run(options);
    assert_eq!((said.code, &*said.err), (0, ""));
    let end = r#"
Inputs:
  "source" granted
  "notes" granted
    left out by the file .zcage.json of input "source"
  "secret" not granted: the policy does not allow it
  no effect: /leave_out/0 in the file .zcage.json of input "source" names no input

zcage would make a launch order for this.
"#;
    assert!(said.out.ends_with(end), "{}", said.out);
    let wall = "wall_ms         7             from the file .zcage.json of input \"source\"";
    assert!(said.out.contains(wall));
    let (json, code) = w.json(options);
    let inputs = json!([
        { "name": "source", "granted": true, "reason": null, "message": null, "left_out_by": [] },
        { "name": "notes", "granted": true, "reason": null, "message": null, "left_out_by": ["source"] },
        { "name": "secret", "granted": false, "reason": "no_common_rights",
          "message": "the policy does not allow it", "left_out_by": [] },
    ]);
    assert_eq!((code, &json["inputs"]), (0, &inputs));
    assert_eq!(json["refused"], Value::Null);
    assert_eq!(json["repository_files_counted"], true);
    let place = json!([{ "input": "source", "place": "/leave_out/0" }]);
    assert_eq!(json["leave_out_without_effect"], place);
    let source = json!({ "kind": "repository", "input": "source" });
    assert_eq!(json["settings"]["wall_ms"]["source"], source);
    // The same for one input.
    let said = w.run("--input source");
    assert_eq!((said.code, &*said.err), (0, ""));
    let end = "\n\nzcage would make a launch order for this.\n";
    assert!(said.out.ends_with(end), "{}", said.out);
    assert!(!said.out.contains("No file .zcage.json was read"));
    let (json, code) = w.json("--input source");
    assert_eq!((code, &json["refused"]), (0, &Value::Null));
    assert!(w.picture() == before);
}

#[test]
fn a_launch_that_would_be_refused_is_reported_with_the_reason() {
    let w = World::new("refused");
    let check = |options: &str, reason: &str, message: &str| {
        let (json, code) = w.json(options);
        let refused = json!({ "reason": reason, "message": message });
        assert_eq!((code, &json["refused"]), (1, &refused), "{options}");
        let said = w.run(options);
        assert_eq!(said.code, 1);
        let line = format!("{}{}", said.out, said.err);
        assert!(line.ends_with(&format!(": {message}\n")), "{line}");
    };
    let missing = r#"the profile requires input "source""#;
    check("--input notes", "required_input_missing", missing);
    let twice = r#"input "source" was asked for twice"#;
    check("--input source --input source", "input_repeated", twice);
    let other = "the owner chose another profile";
    check("--input source --profile wide", "other_profile", other);
    let zero = "the limit wall_ms is 0";
    check("--limit wall_ms=0", "limit_is_zero", zero);
    check("--input source --limit wall_ms=0", "limit_is_zero", zero);

    w.repository("notes", r#","leave_out":["source"]"#);
    let out = r#"the file .zcage.json of input "notes" leaves out input "source", and nothing starts without it"#;
    check("--input source --input notes", "input_left_out", out);
    w.repository("source", &format!(r#","{MARKER}":1"#));
    let file =
        r#"the file .zcage.json of input "source": has a member that this format does not have"#;
    check("--input source", "repository_file_refused", file);
    w.repository("source", "");

    // Another folder at the path of the required one.
    fs::rename(w.0.join("work/source"), w.0.join("work/old")).unwrap();
    fs::create_dir(w.0.join("work/source")).unwrap();
    let denied = r#"input "source" was not granted"#;
    check("--input source", "input_not_granted", denied);
    let json = w.json("--input source").0;
    let input = &json["inputs"][0];
    assert_eq!(input["reason"], "replaced");
    // The limits shown are not the last word, because no repository file was read.
    assert_eq!(json["repository_files_counted"], false);
    let said = w.run("--input source").out;
    assert!(said.contains("No file .zcage.json was read"), "{said}");
    // Whoever copies the numbers approves the folder, so the warning comes first.
    let message = input["message"].as_str().unwrap();
    let warning = message.find("Only if it is the one you mean").unwrap();
    assert!(warning < message.find("stat -c '%d %i %W'").unwrap());
    assert!(
        w.run("--input source")
            .out
            .contains("not granted: another folder is at its path")
    );
    fs::remove_dir(w.0.join("work/source")).unwrap();
    fs::rename(w.0.join("work/old"), w.0.join("work/source")).unwrap();

    // One that this version cannot enforce, with and without an input.
    w.profile("explorer", r#""read","write""#);
    let cannot = "this version of zcage cannot enforce the profile";
    check("", "profile_unsupported", cannot);
    assert_eq!(w.json("").0["unsupported"], json!(["read_only_inputs"]));
    assert!(
        w.run("")
            .out
            .contains("this version of zcage needs: read_only_inputs")
    );

    // The first reason is given, and what is missing all the same.
    check("--input notes", "required_input_missing", missing);
    let unmet = &w.json("--input notes").0["unsupported"];
    assert_eq!(*unmet, json!(["read_only_inputs"]));

    w.put("policy.json", "{}");
    let (json, code) = w.json("");
    assert_eq!(
        (code, &json["refused"]["reason"]),
        (1, &json!("store_refused"))
    );
    assert!(w.run("").err.starts_with("zcage: policy.json: "));
    let (json, _) = w.json("--input source");
    assert_eq!(json["policy_sha256"], Value::Null);
    assert_eq!(json["stores"][0]["format"], Value::Null);
    assert_eq!(
        json["stores"][1]["format"],
        json!("zcage.resources/v1alpha1")
    );
    let text = w.run("--input source").out;
    assert!(
        text.contains("policy.json\"  was not found valid"),
        "{text}"
    );
    assert!(text.contains("settings.json\"  is not there"), "{text}");
}

/// SEC-ISO-001: the person sees which name is wrong, with and without an input.
#[test]
fn another_backend_is_named_in_the_refusal() {
    let w = World::new("backend");
    let path = w.0.join(STORE).join("profiles.json");
    let good = fs::read_to_string(path).unwrap();
    let named = good.replacen(r#""rights":"#, r#""backend":"runc","rights":"#, 1);
    assert_ne!(good, named);
    w.put("profiles.json", &named);
    for arguments in ["", "--input source"] {
        let (json, code) = w.json(arguments);
        assert_eq!(code, 1);
        assert_eq!(json["refused"]["reason"], "backend_unsupported");
        let text = json["refused"]["message"].as_str().unwrap();
        assert!(text.contains(r#""runc""#), "{text}");
        assert_eq!(json["unsupported"], json!(["gvisor_backend"]));
        assert_eq!(json["inputs"], json!([]));
        assert!(w.run(arguments).out.contains(text));
    }
}

/// The file would refuse the launch if anybody opened it.
#[test]
fn the_file_of_an_input_that_may_only_be_written_is_not_counted() {
    let w = World::new("write-only");
    w.repository("source", r#","unknown":1"#);
    assert_eq!(
        w.json("--input source").0["refused"]["reason"],
        "repository_file_refused"
    );
    let policy = fs::read_to_string(w.0.join(STORE).join("policy.json")).unwrap();
    let write = policy.replace(r#""allow":["read"]"#, r#""allow":["write"]"#);
    assert_ne!(policy, write);
    w.put("policy.json", &write);
    w.profile("explorer", r#""write""#);
    let (json, code) = w.json("--input source");
    assert_eq!(
        (code, &json["refused"]["reason"]),
        (1, &json!("profile_unsupported"))
    );
    assert_eq!(json["inputs"][0]["granted"], true);
    assert_eq!(json["repository_files_counted"], false);
    assert!(
        w.run("--input source")
            .out
            .contains("No file .zcage.json was read")
    );
}

/// The refusal names both, so that the owner knows which entry to change.
#[test]
fn an_input_that_contains_another_resource_is_named_with_it() {
    let w = World::new("holds");
    let file = w.0.join(STORE).join("resources.json");
    let mut all: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let source = all["resources"][0]["directory"]
        .as_str()
        .unwrap()
        .to_owned();
    all["resources"][1]["directory"] = json!(format!("{source}/notes"));
    w.put("resources.json", &all.to_string());
    // Also if a launch could do without it. Nothing is decided then.
    for options in ["--input source", "--input notes --input source"] {
        let (json, code) = w.json(options);
        assert_eq!((code, &json["inputs"]), (1, &json!([])));
        let refused = json!({
            "reason": "input_forbidden",
            "message": r#"resources.json: the folder of input "source" contains the resource "notes""#,
        });
        assert_eq!(json["refused"], refused);
    }
    assert!(
        w.run("--input source")
            .out
            .contains(r#"contains the resource "notes""#)
    );

    // Every mistake is named, so that the owner can correct them together.
    let own = w.0.join("opt/zcage");
    fs::create_dir_all(&own).unwrap();
    let facts = fs::metadata(&own).unwrap();
    let made = facts
        .created()
        .map_or(0, |at| at.duration_since(UNIX_EPOCH).unwrap().as_secs());
    all["resources"][2] = json!({
        "name": "secret", "directory": own, "device": facts.dev(),
        "inode": facts.ino(), "created": made,
    });
    w.put("resources.json", &all.to_string());
    let (json, _) = w.json("--input source --input secret");
    let two = r#"resources.json: the folder of input "source" contains the resource "notes", and the folder of input "secret" touches one of zcage's own"#;
    assert_eq!(json["refused"]["message"], two);
}

/// SEC-AUD-002: a launch with more could not be recorded, so nobody is promised one.
#[test]
fn the_limits_of_a_launch_are_those_of_the_report() {
    let w = World::new("many");
    let rules = |counts: [usize; 2]| {
        let of = |name: &str, count| {
            let one = |n| {
                json!({
                    "id": format!("{name}-{n}"), "subject": "explorer", "allow": ["read"],
                    "resource": { "kind": "file_tree", "name": name },
                })
            };
            (0..count).map(one).collect::<Vec<_>>()
        };
        let rules = [of("source", counts[0]), of("notes", counts[1])].concat();
        let policy = json!({ "format": "zcage.policy/v1alpha1", "rules": rules });
        w.put("policy.json", &policy.to_string());
    };
    let both = "--input source --input notes";
    for (counts, inputs, count) in [
        ([64, 1], "--input source", None),
        ([65, 1], "--input source", Some(65)),
        ([32, 32], both, None),
        ([32, 33], both, Some(65)),
        // Rules for what is not asked for don't count.
        ([1, 1000], "--input source", None),
    ] {
        rules(counts);
        let (json, code) = w.json(inputs);
        let refused = count.map(|count| {
            json!({
                "reason": "too_many_rules",
                "message": format!("policy.json: {count} rules match these inputs, and a launch takes 64 at most"),
            })
        });
        assert_eq!(json["refused"], json!(refused), "{counts:?}");
        assert_eq!(code, u8::from(refused.is_some()), "{counts:?}");
    }
    rules([1, 1]);
    let names = |count| {
        (0..count)
            .map(|n| format!("--input i{n} "))
            .collect::<String>()
    };
    let (json, _) = w.json(&format!("--input source {}", names(15)));
    assert_eq!(json["refused"], Value::Null);
    let (json, _) = w.json(&format!("--input source {}", names(16)));
    let message = "17 inputs were asked for, and a launch takes 16 at most";
    let refused = json!({ "reason": "too_many_inputs", "message": message });
    assert_eq!(json["refused"], refused);

    // A profile that nothing could launch with is named without an input too.
    let profiles = fs::read_to_string(w.0.join(STORE).join("profiles.json")).unwrap();
    for (count, wanted) in [(16, None), (17, Some("too_many_required_inputs"))] {
        let required: Vec<_> = (0..count).map(|n| format!("i{n}")).collect();
        let required = format!(r#""required":{}"#, json!(required));
        let changed = profiles.replace(r#""required":["source"]"#, &required);
        assert_ne!(changed, profiles);
        w.put("profiles.json", &changed);
        let (json, code) = w.json("");
        assert_eq!(json["refused"]["reason"], json!(wanted), "{count}");
        assert_eq!(code, u8::from(wanted.is_some()), "{count}");
        if let Some(reason) = wanted {
            assert_eq!(w.json("--input source").0["refused"]["reason"], reason);
        }
    }
}

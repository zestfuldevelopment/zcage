//! SEC-POL-001 and the parser half of SEC-POL-002. `fixtures/policy/cases.json`
//! gives the expected result of every fixture. It was written from
//! `docs/design/policy-format.md`, and its digests came from `sha256sum`.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;
use zcage_policy::*;
use zcage_policy_loader::*;

const RIGHTS: [(&str, Right); 2] = [("read", Right::Read), ("write", Right::Write)];

fn path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/policy")
        .join(file)
}

fn fixture(file: &str) -> Vec<u8> {
    std::fs::read(path(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
}

fn cases() -> Value {
    serde_json::from_slice(&fixture("cases.json")).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn list(value: &Value) -> &Vec<Value> {
    value.as_array().unwrap()
}

fn kind(name: &Value) -> ResourceKind {
    match text(name) {
        "file_tree" => ResourceKind::FileTree,
        "credential" => ResourceKind::Credential,
        other => panic!("no fixture uses {other}"),
    }
}

fn resource(kind_name: &Value, key: &Value) -> ResourceId {
    ResourceId {
        kind: kind(kind_name),
        key: ResourceKey::new(text(key).parse().unwrap()),
    }
}

fn subject(id: &Value) -> SubjectId {
    SubjectId::new(text(id).parse().unwrap())
}

fn origin(name: &Value) -> Origin {
    match text(name) {
        "owner" => Origin::Owner,
        "caller" => Origin::Caller,
        "repository" => Origin::Repository,
        "workload" => Origin::Workload,
        other => panic!("unknown origin {other}"),
    }
}

fn bindings() -> Bindings {
    let cases = cases();
    let mut bindings = Bindings::new();
    for (name, id) in cases["subjects"].as_object().unwrap() {
        bindings.bind_subject(name, subject(id)).unwrap();
    }
    for (name, id) in cases["resources"].as_object().unwrap() {
        bindings
            .bind_resource(name, resource(&id["kind"], &id["key"]))
            .unwrap();
    }
    bindings
}

fn owner(document: &[u8]) -> Result<LoadedPolicy, Rejection> {
    load(Origin::Owner, document, &bindings())
}

fn rejection(document: &[u8]) -> Rejection {
    owner(document).err().expect("the policy was accepted")
}

/// A document whose rules are `rules`, given as JSON.
fn document(rules: &str) -> Vec<u8> {
    format!(r#"{{"format":"zcage.policy/v1alpha1","rules":[{rules}]}}"#).into_bytes()
}

fn rule(id: &str, allow: &str) -> String {
    format!(
        r#"{{"id":"{id}","subject":"builder","resource":{{"kind":"file_tree","name":"source"}},"allow":{allow}}}"#
    )
}

#[test]
fn sec_pol_001_valid_policies_load_with_their_format_and_digest() {
    for case in list(&cases()["accept"]) {
        let file = text(&case["file"]);
        let loaded = load(origin(&case["origin"]), &fixture(file), &bindings())
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(loaded.format().name(), "zcage.policy/v1alpha1", "{file}");
        let digest: String = (loaded.policy().revision.get().iter())
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, text(&case["sha256"]), "{file}");

        let expected = list(&case["rules"]);
        assert_eq!(loaded.policy().rules.len(), expected.len(), "{file}");
        assert_eq!(loaded.rule_ids().len(), expected.len(), "{file}");
        for ((rule, id), want) in (loaded.policy().rules.iter())
            .zip(loaded.rule_ids())
            .zip(expected)
        {
            assert_eq!(id, text(&want["id"]), "{file}");
            assert!(rule.subject == subject(&want["subject"]), "{file} {id}");
            let want_resource = resource(&want["kind"], &want["resource"]);
            assert!(rule.resource == want_resource, "{file} {id}");
            assert!(!rule.allow.0.unknown_for(rule.resource.kind), "{file} {id}");
            for (name, right) in RIGHTS {
                let wanted = list(&want["allow"]).iter().any(|r| r == name);
                assert_eq!(rule.allow.0.contains(right), wanted, "{file} {id} {name}");
            }
        }
    }
}

#[test]
fn sec_pol_001_other_policies_are_rejected_for_the_expected_reason() {
    for case in list(&cases()["reject"]) {
        let file = text(&case["file"]);
        match load(origin(&case["origin"]), &fixture(file), &bindings()) {
            Ok(_) => panic!("{file} was accepted"),
            Err(e) => {
                assert_eq!(e.code(), text(&case["code"]), "{file}: {e}");
                assert_eq!(e.at(), case["at"].as_str(), "{file}: {e}");
            }
        }
    }
}

/// A fixture nobody lists would never run.
#[test]
fn every_fixture_is_listed() {
    let cases = cases();
    let listed: BTreeSet<String> = ["accept", "reject"]
        .iter()
        .flat_map(|group| list(&cases[*group]))
        .map(|case| text(&case["file"]).to_owned())
        .collect();
    let mut present = BTreeSet::new();
    for group in ["accept", "reject"] {
        for entry in std::fs::read_dir(path(group)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            present.insert(format!("{group}/{name}"));
        }
    }
    assert_eq!(listed, present);
}

/// The document is not read at all, so nothing in it can matter.
#[test]
fn sec_pol_001_only_the_owner_sets_policy() {
    for from in [Origin::Caller, Origin::Repository, Origin::Workload] {
        for document in [
            document(""),
            document(&rule("a", r#"["read"]"#)),
            b"{".to_vec(),
        ] {
            let result = load(from, &document, &bindings()).err();
            assert_eq!(result, Some(Rejection::OriginNotOwner { origin: from }));
        }
    }
}

/// The owner allows `read`. The workload sends a policy that adds `write`, which is
/// refused. Asking for more than the owner's policy allows gains nothing either.
#[test]
fn sec_pol_001_a_workload_cannot_widen_access() {
    let wider = fixture("accept/read-write-source.json");
    let refused = load(Origin::Workload, &wider, &bindings()).err();
    assert_eq!(refused.map(|e| e.code()), Some("origin_not_owner"));

    let none = RightSet::none();
    let (read, write) = (none.with(Right::Read), none.with(Right::Write));
    let both = read.with(Right::Write);
    // Part of the request is allowed. The rest is reported as withheld.
    let narrowed = ask("accept/read-source.json", both);
    assert!(narrowed == Ok((read, write)));
    let denied = ask("accept/read-source.json", write);
    assert!(denied == Err(Reason::NoCommonRights));
    // The same document from the owner does give `write`, so origin is what stopped it.
    let allowed = ask("accept/read-write-source.json", both);
    assert!(allowed == Ok((both, none)));
}

/// What the builder holds, and what is withheld, when it asks for these rights on
/// the source tree under this policy.
fn ask(file: &str, rights: RightSet) -> Result<(RightSet, RightSet), Reason> {
    let policy = owner(&fixture(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
    let holder = |n| Holder {
        subject: SubjectId::new(n),
        sandbox: SandboxId::new(n),
    };
    let source = ResourceId {
        kind: ResourceKind::FileTree,
        key: ResourceKey::new(101),
    };
    let state = State {
        generation: Generation(1),
        policy: Some(policy.into_policy()),
        authorities: vec![Authority::root(
            AuthorityId::new(10),
            holder(9),
            source,
            Timestamp(200),
        )],
    };
    let request = Request {
        now: Some(Timestamp(100)),
        requester: holder(9),
        parent: AuthorityId::new(10),
        recipient: holder(1),
        grant_id: AuthorityId::new(11),
        resource: Some(source),
        rights: RequestedRights(rights),
        delegable: RequestedDelegable(RightSet::none()),
        expires_at: Timestamp(150),
    };
    match decide(state, &request).decision {
        Decision::Granted { grant, withheld } => Ok((grant.get_authority().held.0, withheld.0)),
        Decision::Denied(reason) => Err(reason),
    }
}

/// One unknown right anywhere refuses the policy, wherever it is in the list.
#[test]
fn sec_pol_002_an_unknown_right_is_never_dropped() {
    for allow in [
        r#"["execute","read"]"#,
        r#"["read","execute"]"#,
        r#"[""]"#,
        r#"["read "]"#,
    ] {
        let good = rule("a", r#"["read"]"#);
        let bad = rule("b", allow);
        for rules in [format!("{good},{bad}"), format!("{bad},{good}")] {
            assert_eq!(
                rejection(&document(&rules)).code(),
                "unknown_right",
                "{rules}"
            );
        }
    }
}

#[test]
fn repeated_rights_and_rules_mean_the_same_as_one() {
    let twice = [rule("a", r#"["read","read"]"#), rule("b", r#"["read"]"#)].join(",");
    let loaded = owner(&document(&twice)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(loaded.rule_ids(), ["a", "b"]);
    let read = RightSet::none().with(Right::Read);
    assert!(loaded.policy().rules.iter().all(|r| r.allow.0 == read));
}

#[test]
fn size_limits_apply_at_the_boundary() {
    let mut document_of = document("");
    document_of.resize(MAX_BYTES, b' ');
    assert!(owner(&document_of).is_ok());
    document_of.push(b' ');
    let bytes = MAX_BYTES + 1;
    assert_eq!(rejection(&document_of), Rejection::TooLarge { bytes });

    let many = |n: usize| {
        let rules: Vec<_> = (0..n)
            .map(|i| rule(&format!("r{i}"), r#"["read"]"#))
            .collect();
        document(&rules.join(","))
    };
    assert!(many(MAX_RULES + 1).len() <= MAX_BYTES);
    let loaded = owner(&many(MAX_RULES)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(loaded.policy().rules.len(), MAX_RULES);
    let rules = MAX_RULES + 1;
    assert_eq!(rejection(&many(rules)), Rejection::TooManyRules { rules });

    let longest = "a".repeat(MAX_NAME);
    assert!(owner(&document(&rule(&longest, "[]"))).is_ok());
    let longer = rejection(&document(&rule(&format!("{longest}a"), "[]")));
    assert_eq!(
        (longer.code(), longer.at()),
        ("malformed", Some("/rules/0/id"))
    );
}

#[test]
fn names_are_plain_ascii() {
    for name in [
        "",
        "a b",
        "a/b",
        r"a\u0000",
        r"a\u001b[2J",
        "a\u{e9}",
        "a\u{202e}",
        "-a",
    ] {
        let e = rejection(&document(&rule(name, "[]")));
        assert_eq!(
            (e.code(), e.at()),
            ("malformed", Some("/rules/0/id")),
            "{name:?}"
        );
    }
    assert!(owner(&document(&rule("A1._:-", "[]"))).is_ok());
}

#[test]
fn deep_nesting_is_refused_without_exhausting_the_stack() {
    assert_eq!(rejection(&[b'['; MAX_BYTES]).code(), "malformed");
}

/// The document chooses this text, and an operator reads it in a terminal.
#[test]
fn reported_text_is_escaped_and_short() {
    let long = "x".repeat(10_000);
    for name in [r"\u001b[2J\n", r"\u202e", long.as_str()] {
        let in_right = document(&rule("a", &format!(r#"["{name}"]"#)));
        let in_member = format!(r#"{{"format":"zcage.policy/v1alpha1","rules":[],"{name}":1}}"#);
        let in_format = format!(r#"{{"format":"{name}","rules":[]}}"#);
        for bytes in [in_right, in_member.into_bytes(), in_format.into_bytes()] {
            let shown = rejection(&bytes).to_string();
            assert!(shown.len() < 200, "{shown:?}");
            assert!(!shown.contains(['\u{1b}', '\n', '\u{202e}']), "{shown:?}");
        }
    }
}

#[test]
fn a_name_cannot_be_bound_twice() {
    let mut bindings = Bindings::new();
    let tree = |key| ResourceId {
        kind: ResourceKind::FileTree,
        key: ResourceKey::new(key),
    };
    assert_eq!(bindings.bind_subject("a", SubjectId::new(1)), Ok(()));
    assert!(bindings.bind_subject("a", SubjectId::new(2)).is_err());
    assert_eq!(bindings.bind_resource("a", tree(1)), Ok(()));
    assert!(bindings.bind_resource("a", tree(2)).is_err());
}

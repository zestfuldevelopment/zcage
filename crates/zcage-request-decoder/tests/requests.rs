//! The request decoder's half of SEC-POL-002. `fixtures/request/cases.json` gives
//! the expected result of every fixture, written from
//! `docs/design/request-format.md` and the decision contract.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;
use zcage_policy::*;
use zcage_request_decoder::*;

const NOW: Timestamp = Timestamp(100);
const SOURCE: u128 = 101;

fn path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/request")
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

fn list(value: &Value) -> Vec<&str> {
    value.as_array().unwrap().iter().map(text).collect()
}

fn holder(subject: u128, sandbox: u128) -> Holder {
    Holder {
        subject: SubjectId::new(subject),
        sandbox: SandboxId::new(sandbox),
    }
}

fn resource(kind: ResourceKind, key: u128) -> ResourceId {
    ResourceId {
        kind,
        key: ResourceKey::new(key),
    }
}

/// Every value differs, so a mix-up between two of them shows.
fn host() -> HostFacts {
    HostFacts {
        now: Some(NOW),
        requester: holder(9, 8),
        recipient: holder(1, 2),
        grant_id: AuthorityId::new(11),
        resource: Some(resource(ResourceKind::FileTree, SOURCE)),
    }
}

/// Two roots the requester holds on the source tree, and a policy that lets the
/// recipient read and write it.
fn state() -> State {
    let source = resource(ResourceKind::FileTree, SOURCE);
    let root = |id| Authority::root(AuthorityId::new(id), holder(9, 8), source, Timestamp(200));
    State {
        generation: Generation(1),
        policy: Some(Policy {
            revision: PolicyRevision::new([7; 32]),
            rules: vec![Rule {
                subject: SubjectId::new(1),
                resource: source,
                allow: AllowedRights(set(&["read", "write"])),
            }],
        }),
        authorities: vec![root(10), root(u128::MAX)],
    }
}

/// The known names in the list, as a set. Unknown names are left out.
fn set(names: &[&str]) -> RightSet {
    names
        .iter()
        .fold(RightSet::none(), |set, name| match *name {
            "read" => set.with(Right::Read),
            "write" => set.with(Right::Write),
            _ => set,
        })
}

fn accepted(document: &[u8], host: HostFacts) -> DecodedRequest {
    decode(document, host).unwrap_or_else(|e| panic!("refused: {e}"))
}

fn refusal(document: &[u8]) -> Refusal {
    decode(document, host())
        .err()
        .expect("the request was accepted")
}

/// A request with these lists, given as JSON.
fn document(rights: &str, delegable: &str) -> Vec<u8> {
    format!(
        r#"{{"format":"{FORMAT}","parent":"10","rights":{rights},"delegable":{delegable},"expires_at_unix_ms":"150"}}"#
    )
    .into_bytes()
}

fn reason(request: &Request) -> Reason {
    match decide(state(), request).decision {
        Decision::Denied(reason) => reason,
        Decision::Granted { .. } => panic!("granted"),
    }
}

#[test]
fn sec_pol_002_a_request_is_carried_exactly_as_asked() {
    for case in cases()["accept"].as_array().unwrap() {
        let file = text(&case["file"]);
        let decoded = accepted(&fixture(file), host());
        let request = decoded.request();
        let parent = AuthorityId::new(text(&case["parent"]).parse().unwrap());
        assert!(request.parent == parent, "{file}");
        let expiry: u64 = text(&case["expires_at"]).parse().unwrap();
        assert_eq!(request.expires_at.0, expiry, "{file}");

        let unknown_in = case.get("unknown_in").map(list).unwrap_or_default();
        for (member, names, got) in [
            ("rights", decoded.requested(), request.rights.0),
            (
                "delegable",
                decoded.requested_delegable(),
                request.delegable.0,
            ),
        ] {
            // In order, with repeats and unknown names.
            assert_eq!(names, list(&case[member]), "{file} {member}");
            let mut want = set(&list(&case[member]));
            if unknown_in.contains(&member) {
                want = want.with_unrecognised();
            }
            assert!(got == want, "{file} {member}");
        }
    }
}

/// Each accepted fixture is put to the core, which must give the listed answer.
#[test]
fn sec_pol_002_the_core_answers_the_request_that_was_made() {
    for case in cases()["accept"].as_array().unwrap() {
        let file = text(&case["file"]);
        let decoded = accepted(&fixture(file), host());
        let want = &case["core"];
        match decide(state(), decoded.request()).decision {
            Decision::Granted { grant, withheld } => {
                let child = grant.get_authority();
                assert!(want.is_object(), "{file} was granted");
                assert!(child.held.0 == set(&list(&want["held"])), "{file}");
                let delegable = set(&list(&want["delegable"]));
                assert!(child.delegable.0 == delegable, "{file}");
                assert!(withheld.0 == set(&list(&want["withheld"])), "{file}");
                assert_eq!(child.expires_at.0.to_string(), text(&want["expires_at"]));
                assert!(child.parent == Some(decoded.request().parent), "{file}");
                assert!(child.id == AuthorityId::new(11), "{file}");
                assert!(child.holder == holder(1, 2), "{file}");
                assert!(Some(child.resource) == host().resource, "{file}");
            }
            Decision::Denied(reason) => {
                let code = match reason {
                    Reason::NoCommonRights => "no_common_rights",
                    Reason::RightUnknown => "right_unknown",
                    Reason::RequestExpired => "request_expired",
                    Reason::ParentUnknown => "parent_unknown",
                    other => panic!("{file}: {other:?}"),
                };
                assert_eq!(want.as_str(), Some(code), "{file}");
            }
        }
    }
}

#[test]
fn sec_pol_002_other_requests_are_refused_for_their_own_reason() {
    for case in cases()["reject"].as_array().unwrap() {
        let file = text(&case["file"]);
        let at = case.get("at").map(text);
        match decode(&fixture(file), host()) {
            Ok(_) => panic!("{file} was accepted"),
            Err(e) => assert_eq!((e.code(), e.at()), (text(&case["code"]), at), "{file}: {e}"),
        }
    }
}

/// A fixture nobody lists would never run.
#[test]
fn every_fixture_is_listed() {
    let cases = cases();
    let mut listed = BTreeSet::new();
    let mut present = BTreeSet::new();
    for group in ["accept", "reject"] {
        for case in cases[group].as_array().unwrap() {
            assert!(listed.insert(text(&case["file"]).to_owned()), "{case}");
        }
        for entry in std::fs::read_dir(path(group)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            present.insert(format!("{group}/{name}"));
        }
    }
    assert_eq!(listed, present);
}

/// One unknown name anywhere in either list denies the request, though every other
/// name could be granted.
#[test]
fn sec_pol_002_an_unknown_right_is_never_dropped() {
    let plain = accepted(&document(r#"["read"]"#, r#"["read"]"#), host());
    let answer = decide(state(), plain.request()).decision;
    assert!(matches!(answer, Decision::Granted { .. }));

    for list in [
        r#"["execute"]"#,
        r#"["execute","read"]"#,
        r#"["read","execute"]"#,
        r#"["read","execute","read"]"#,
    ] {
        for (rights, delegable) in [(list, r#"["read"]"#), (r#"["read"]"#, list)] {
            let decoded = accepted(&document(rights, delegable), host());
            let kind = ResourceKind::FileTree;
            let request = decoded.request();
            // The flag stays with the set that named it.
            assert_eq!(request.rights.0.unknown_for(kind), rights == list);
            assert_eq!(request.delegable.0.unknown_for(kind), delegable == list);
            assert_eq!(reason(request), Reason::RightUnknown, "{rights}");
        }
    }
}

/// `read` is a known name, but no kind except a file tree defines it.
#[test]
fn sec_pol_002_a_right_of_another_kind_is_passed_on_and_denied() {
    for kind in [
        ResourceKind::NetworkDestination,
        ResourceKind::Credential,
        ResourceKind::Artifact,
    ] {
        let facts = HostFacts {
            resource: Some(resource(kind, SOURCE)),
            ..host()
        };
        let decoded = accepted(&document(r#"["read"]"#, "[]"), facts);
        assert!(decoded.request().rights.0 == set(&["read"]));
        assert_eq!(reason(decoded.request()), Reason::RightUnknown);
    }
}

#[test]
fn sec_pol_002_host_facts_are_copied_unchanged() {
    let same = |facts: HostFacts| {
        let decoded = accepted(&document(r#"["read"]"#, "[]"), facts);
        let request = decoded.request();
        assert!(request.now == facts.now);
        assert!(request.requester == facts.requester);
        assert!(request.recipient == facts.recipient);
        assert!(request.grant_id == facts.grant_id);
        assert!(request.resource == facts.resource);
        decoded
    };
    same(host());
    // What the host does not know stays unknown, and the core denies it.
    let no_resource = same(HostFacts {
        resource: None,
        ..host()
    });
    assert_eq!(reason(no_resource.request()), Reason::ResourceUnresolved);
    let no_time = same(HostFacts {
        now: None,
        ..host()
    });
    assert_eq!(reason(no_time.request()), Reason::TimeUnavailable);
}

#[test]
fn size_limits_apply_at_the_boundary() {
    let mut padded = document(r#"["read"]"#, "[]");
    padded.resize(MAX_BYTES, b' ');
    accepted(&padded, host());
    padded.push(b' ');
    let bytes = MAX_BYTES + 1;
    assert_eq!(refusal(&padded), Refusal::TooLarge { bytes });

    let names = |n: usize, name: &str| format!("[{}]", vec![format!("\"{name}\""); n].join(","));
    let full = names(MAX_RIGHTS, "read");
    let decoded = accepted(&document(&full, &full), host());
    assert_eq!(decoded.requested().len(), MAX_RIGHTS);
    assert_eq!(decoded.requested_delegable().len(), MAX_RIGHTS);

    // The limit counts bytes after escapes are undone, not characters or source text.
    let longest = "\u{e9}".repeat(MAX_NAME / 2);
    accepted(&document(&names(1, &longest), "[]"), host());
    let at = "/rights/0".to_owned();
    let bytes = MAX_NAME + 1;
    let longer = refusal(&document(&names(1, &format!("{longest}a")), "[]"));
    assert_eq!(longer, Refusal::RightNameTooLong { at, bytes });

    // Escaping every character of the largest lists still fits in the size limit.
    let escaped = names(MAX_RIGHTS, &r"\u0061".repeat(MAX_NAME));
    let decoded = accepted(&document(&escaped, &escaped), host());
    assert!(
        decoded
            .requested()
            .iter()
            .all(|n| *n == "a".repeat(MAX_NAME))
    );
}

#[test]
fn deep_nesting_is_refused_without_exhausting_the_stack() {
    assert_eq!(refusal(&[b'['; MAX_BYTES]).code(), "malformed");
    let mut nested = br#"{"format":"#.to_vec();
    nested.resize(MAX_BYTES, b'[');
    assert_eq!(refusal(&nested).code(), "malformed");
}

/// With several faults, the first in the documented order is reported.
#[test]
fn faults_are_reported_in_a_fixed_order() {
    // Each step mends one more fault.
    let steps = [
        (
            r#"{"format":"v0","format":"v0","x":1,"parent":"-"#,
            "malformed",
        ),
        (
            r#"{"format":"v0","format":"v0","x":1,"parent":"-"}"#,
            "duplicate_member",
        ),
        (r#"{"x":1,"parent":"-"}"#, "missing_member"),
        (
            r#"{"format":"v0","x":1,"parent":"-"}"#,
            "unsupported_format",
        ),
        (
            r#"{"format":"zcage.request/v1alpha1","x":1,"parent":"-"}"#,
            "unknown_member",
        ),
        (
            r#"{"format":"zcage.request/v1alpha1","parent":"-"}"#,
            "missing_member",
        ),
    ];
    for (document, code) in steps {
        assert_eq!(refusal(document.as_bytes()).code(), code, "{document}");
    }

    let long = "x".repeat(MAX_NAME + 1);
    let many = format!("[{}0]", "0,".repeat(MAX_RIGHTS));
    let big = "9".repeat(40);
    let values = |parent: &str, rights: &str, delegable: &str, expiry: &str| {
        let document = format!(
            r#"{{"expires_at_unix_ms":{expiry},"delegable":{delegable},"rights":{rights},"parent":{parent},"format":"{FORMAT}"}}"#
        );
        let e = refusal(document.as_bytes());
        (e.code(), e.at().unwrap_or("").to_owned())
    };
    let big = format!("\"{big}\"");
    let two = format!(r#"["{long}",0]"#);
    let at = |code: &'static str, at: &str| (code, at.to_owned());
    assert_eq!(values("0", "0", "0", "0"), at("malformed", "/parent"));
    assert_eq!(values(&big, "0", "0", "0"), at("parent_out_of_range", ""));
    assert_eq!(
        values(r#""1""#, &many, "0", "0"),
        at("too_many_rights", "/rights")
    );
    assert_eq!(
        values(r#""1""#, &two, "0", "0"),
        at("right_name_too_long", "/rights/0")
    );
    assert_eq!(
        values(r#""1""#, "[]", &two, "0"),
        at("right_name_too_long", "/delegable/0")
    );
    assert_eq!(
        values(r#""1""#, "[]", "[]", &big),
        at("time_out_of_range", "")
    );
}

/// The requester chooses the text, so a refusal must not repeat any of it.
#[test]
fn a_refusal_never_contains_the_request_text() {
    let d = |parent: &str, rights: &str, extra: &str| {
        format!(
            r#"{{"format":"{FORMAT}","parent":{parent},"rights":{rights},"delegable":[],"expires_at_unix_ms":"150"{extra}}}"#
        )
    };
    let long = "SECRET".repeat(20);
    for document in [
        r#""SECRET""#.to_owned(),
        r#"{"SECRET""#.to_owned(),
        r#"{"format":"SECRET"}"#.to_owned(),
        r#"{"format":"a","SECRET":1,"SECRET":2}"#.to_owned(),
        d(r#""SECRET""#, "[]", ""),
        d(r#""1""#, r#""SECRET""#, ""),
        d(r#""1""#, r#"[{"SECRET":1}]"#, ""),
        d(r#""1""#, &format!(r#"["{long}"]"#), ""),
        d(r#""1""#, "[]", r#","SECRET":1"#),
    ] {
        let e = refusal(document.as_bytes());
        for shown in [e.to_string(), format!("{e:?}")] {
            assert!(!shown.contains("SECRET"), "{shown}");
        }
    }
}

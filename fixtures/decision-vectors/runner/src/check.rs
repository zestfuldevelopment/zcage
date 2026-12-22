//! Builds each vector's inputs, calls the core and compares. Nothing here works
//! out a decision: every expected decision, reason and right set is read from the
//! file. What a grant copies from its inputs is compared with those inputs, as
//! `exact` in the contract requires.

use std::collections::BTreeSet;

use zcage_policy as core;

use crate::file::*;

pub const FORMAT: &str = "zcage.decision-vectors/v1";

/// Every reason in vocabulary 1, in the contract's order.
const REASONS: [&str; 15] = [
    "policy_unavailable",
    "policy_invalid",
    "time_unavailable",
    "grant_id_in_use",
    "resource_unresolved",
    "right_unknown",
    "parent_unknown",
    "parent_not_held",
    "parent_resource_mismatch",
    "parent_invalid",
    "parent_terminated",
    "parent_revoked",
    "parent_expired",
    "request_expired",
    "no_common_rights",
];

/// The cases the file must hold, no more and no fewer. It is kept apart from the
/// file, so that a case cannot leave the file unnoticed.
const REQUIRED_CASES: &str = include_str!("../required-cases.txt");

/// The notation the combination rows use for a set of defined rights.
const SETS: [&str; 4] = ["-", "r", "w", "rw"];

/// Exhaustive, so a reason added to the core stops this from compiling.
fn code(reason: core::Reason) -> &'static str {
    use core::Reason::*;
    match reason {
        PolicyUnavailable => "policy_unavailable",
        PolicyInvalid => "policy_invalid",
        TimeUnavailable => "time_unavailable",
        GrantIdInUse => "grant_id_in_use",
        ResourceUnresolved => "resource_unresolved",
        RightUnknown => "right_unknown",
        ParentUnknown => "parent_unknown",
        ParentNotHeld => "parent_not_held",
        ParentResourceMismatch => "parent_resource_mismatch",
        ParentInvalid => "parent_invalid",
        ParentTerminated => "parent_terminated",
        ParentRevoked => "parent_revoked",
        ParentExpired => "parent_expired",
        RequestExpired => "request_expired",
        NoCommonRights => "no_common_rights",
    }
}

/// One set of inputs and the result the file expects for it.
#[derive(Clone, Debug)]
pub struct Vector {
    pub name: String,
    pub state: State,
    pub request: Request,
    pub expect: Expect,
}

fn set<T>(target: &mut T, change: &Option<T>)
where
    T: Clone,
{
    if let Some(value) = change {
        target.clone_from(value);
    }
}

fn patched_authority(base: &Authority, patch: &AuthorityPatch) -> Authority {
    let mut authority = base.clone();
    set(&mut authority.id, &patch.id);
    set(&mut authority.parent, &patch.parent);
    set(&mut authority.holder, &patch.holder);
    set(&mut authority.resource, &patch.resource);
    set(&mut authority.held, &patch.held);
    set(&mut authority.delegable, &patch.delegable);
    set(&mut authority.expires_at, &patch.expires_at);
    set(&mut authority.standing, &patch.standing);
    authority
}

fn patched_rule(base: &Rule, patch: &RulePatch) -> Rule {
    let mut rule = base.clone();
    set(&mut rule.subject, &patch.subject);
    set(&mut rule.resource, &patch.resource);
    set(&mut rule.allow, &patch.allow);
    rule
}

fn patched_request(base: &Request, patch: &RequestPatch) -> Request {
    let mut request = base.clone();
    set(&mut request.now, &patch.now);
    set(&mut request.requester, &patch.requester);
    set(&mut request.parent, &patch.parent);
    set(&mut request.recipient, &patch.recipient);
    set(&mut request.grant_id, &patch.grant_id);
    set(&mut request.resource, &patch.resource);
    set(&mut request.rights, &patch.rights);
    set(&mut request.delegable, &patch.delegable);
    set(&mut request.expires_at, &patch.expires_at);
    request
}

/// The names of a row's set, or an error if it is not in the notation.
fn row_set(notation: &str) -> Result<Vec<String>, String> {
    let names: &[&str] = match notation {
        "-" => &[],
        "r" => &["read"],
        "w" => &["write"],
        "rw" => &["read", "write"],
        other => return Err(format!("not a set of rights: {other:?}")),
    };
    Ok(names.iter().map(|name| name.to_string()).collect())
}

/// An expected result must be written one way only, so that equal means equal.
fn check_expect(name: &str, expect: &Expect) -> Result<(), String> {
    match expect {
        Expect::Denied { reason } if REASONS.contains(&reason.as_str()) => Ok(()),
        Expect::Denied { reason } => Err(format!("{name}: unknown reason {reason:?}")),
        Expect::Granted {
            held,
            delegable,
            withheld,
            ..
        } => {
            let canonical = |names: &Vec<String>| {
                SETS.iter()
                    .any(|set| row_set(set).is_ok_and(|set| set == *names))
            };
            if [held, delegable, withheld].into_iter().all(canonical) {
                Ok(())
            } else {
                Err(format!(
                    "{name}: expected rights must be a list of read then write"
                ))
            }
        }
    }
}

fn case_vector(base: &Base, case: &Case) -> Result<Vector, String> {
    let name = case.name.clone();
    let mut state = base.state.clone();
    set(&mut state.generation, &case.generation);

    if case.policy.is_some() && case.policy_rules.is_some() {
        return Err(format!("{name}: both policy and policy_rules"));
    }
    set(&mut state.policy, &case.policy);
    if let Some(patches) = &case.policy_rules {
        let policy = state.policy.as_mut().ok_or("the base has no policy")?;
        let rule = policy.rules.first().ok_or("the base has no rule")?.clone();
        policy.rules = patches.iter().map(|p| patched_rule(&rule, p)).collect();
    }
    if let Some(patches) = &case.authorities {
        let root = base
            .state
            .authorities
            .first()
            .ok_or("the base has no root")?;
        state.authorities = patches.iter().map(|p| patched_authority(root, p)).collect();
    }

    check_expect(&name, &case.expect)?;
    Ok(Vector {
        request: patched_request(&base.request, &case.request),
        expect: case.expect.clone(),
        name,
        state,
    })
}

fn row_vector(
    base: &Base,
    combinations: &Combinations,
    row: &[String; 6],
) -> Result<Vector, String> {
    let [requested, held, delegable, allows, requested_delegable, want] = row;
    let name = format!(
        "row requested={requested} held={held} delegable={delegable} \
         allows={allows} requested_delegable={requested_delegable}"
    );

    let root = base
        .state
        .authorities
        .first()
        .ok_or("the base has no root")?;
    let mut parent = patched_authority(root, &combinations.parent);
    parent.held = row_set(held)?;
    parent.delegable = row_set(delegable)?;

    let mut state = base.state.clone();
    let policy = state.policy.as_mut().ok_or("the base has no policy")?;
    let rule = policy.rules.first_mut().ok_or("the base has no rule")?;
    rule.allow = row_set(allows)?;
    policy.rules.truncate(1);

    let mut request = base.request.clone();
    request.requester = parent.holder;
    request.parent = parent.id;
    request.rights = row_set(requested)?;
    request.delegable = row_set(requested_delegable)?;
    state.authorities = vec![root.clone(), parent];

    let expect = match want.split('/').collect::<Vec<_>>()[..] {
        [reason] => Expect::Denied {
            reason: reason.to_string(),
        },
        [held, delegable, withheld] => Expect::Granted {
            held: row_set(held)?,
            delegable: row_set(delegable)?,
            withheld: row_set(withheld)?,
            expires_at: combinations.expires_at,
        },
        _ => return Err(format!("{name}: cannot read the expected result {want:?}")),
    };
    check_expect(&name, &expect)?;
    Ok(Vector {
        name,
        state,
        request,
        expect,
    })
}

/// Every vector in the file, after checking that the file still covers what it
/// claims to. A file with rows or cases missing must not pass.
pub fn vectors(file: &File) -> Result<Vec<Vector>, String> {
    if file.format != FORMAT {
        return Err(format!("format is {:?}, not {FORMAT:?}", file.format));
    }
    if file.rights_vocabulary != 1 {
        return Err("this runner knows rights vocabulary 1 only".into());
    }
    let columns = [
        "requested",
        "parent_held",
        "parent_delegable",
        "policy_allows",
        "requested_delegable",
        "expect",
    ];
    if file.combinations.columns != columns {
        return Err(format!("the columns must be {columns:?}"));
    }

    let mut names = BTreeSet::new();
    let mut reasons = BTreeSet::new();
    let mut all = Vec::new();
    for case in &file.cases {
        if case.name.is_empty() || !names.insert(case.name.as_str()) {
            return Err(format!("empty or repeated case name: {:?}", case.name));
        }
        if let Expect::Denied { reason } = &case.expect {
            reasons.insert(reason.as_str());
        }
        all.push(case_vector(&file.base, case)?);
    }
    if let Some(missing) = REASONS.iter().find(|reason| !reasons.contains(*reason)) {
        return Err(format!("no case expects {missing}"));
    }
    // Losing a case can leave every reason and combination in place.
    let required: BTreeSet<&str> = REQUIRED_CASES.lines().collect();
    let missing: Vec<_> = required.difference(&names).collect();
    if let Some(first) = missing.first() {
        return Err(format!(
            "{} required cases are missing, such as {first:?}",
            missing.len()
        ));
    }
    if let Some(name) = names.difference(&required).next() {
        return Err(format!("case {name:?} is not in required-cases.txt"));
    }

    // Every requested set, against every parent record, whether or not it holds
    // what it may delegate, every policy set and every requested delegable set.
    let mut wanted = BTreeSet::new();
    for requested in SETS {
        for held in SETS {
            for delegable in SETS {
                for allows in SETS {
                    for requested_delegable in SETS {
                        wanted.insert([requested, held, delegable, allows, requested_delegable]);
                    }
                }
            }
        }
    }
    for row in &file.combinations.rows {
        let [a, b, c, d, e, _] = row.each_ref().map(String::as_str);
        if !wanted.remove(&[a, b, c, d, e]) {
            return Err(format!("repeated or unreadable row: {row:?}"));
        }
        all.push(row_vector(&file.base, &file.combinations, row)?);
    }
    if let Some(missing) = wanted.first() {
        return Err(format!(
            "{} combinations have no row, such as {missing:?}",
            wanted.len()
        ));
    }
    Ok(all)
}

fn rights(names: &[String]) -> core::RightSet {
    names
        .iter()
        .fold(core::RightSet::none(), |set, name| match name.as_str() {
            "read" => set.with(core::Right::Read),
            "write" => set.with(core::Right::Write),
            _ => set.with_unrecognised(),
        })
}

fn resource(resource: &Resource) -> core::ResourceId {
    core::ResourceId {
        kind: match resource.kind {
            Kind::FileTree => core::ResourceKind::FileTree,
            Kind::NetworkDestination => core::ResourceKind::NetworkDestination,
            Kind::Credential => core::ResourceKind::Credential,
            Kind::Artifact => core::ResourceKind::Artifact,
        },
        key: core::ResourceKey::new(resource.key.0),
    }
}

fn holder(holder: &Holder) -> core::Holder {
    core::Holder {
        subject: core::SubjectId::new(holder.subject.0),
        sandbox: core::SandboxId::new(holder.sandbox.0),
    }
}

fn revision(hex: &str) -> Result<[u8; 32], String> {
    let bad = || format!("not a SHA-256 digest in hex: {hex:?}");
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(digest)
}

fn state(state: &State) -> Result<core::State, String> {
    let policy = match &state.policy {
        None => None,
        Some(policy) => Some(core::Policy {
            revision: core::PolicyRevision::new(revision(&policy.revision)?),
            rules: policy
                .rules
                .iter()
                .map(|rule| core::Rule {
                    subject: core::SubjectId::new(rule.subject.0),
                    resource: resource(&rule.resource),
                    allow: core::AllowedRights(rights(&rule.allow)),
                })
                .collect(),
        }),
    };
    let authorities = state.authorities.iter().map(|a| core::Authority {
        id: core::AuthorityId::new(a.id.0),
        parent: a.parent.map(|id| core::AuthorityId::new(id.0)),
        holder: holder(&a.holder),
        resource: resource(&a.resource),
        held: core::HeldRights(rights(&a.held)),
        delegable: core::DelegableRights(rights(&a.delegable)),
        expires_at: core::Timestamp(a.expires_at.0),
        standing: match a.standing {
            Standing::Active => core::Standing::Active,
            Standing::Revoked => core::Standing::Revoked,
            Standing::Terminated => core::Standing::Terminated,
        },
    });
    Ok(core::State {
        generation: core::Generation(state.generation.0),
        policy,
        authorities: authorities.collect(),
    })
}

fn request(request: &Request) -> core::Request {
    core::Request {
        now: request.now.map(|now| core::Timestamp(now.0)),
        requester: holder(&request.requester),
        parent: core::AuthorityId::new(request.parent.0),
        recipient: holder(&request.recipient),
        grant_id: core::AuthorityId::new(request.grant_id.0),
        resource: request.resource.as_ref().map(resource),
        rights: core::RequestedRights(rights(&request.rights)),
        delegable: core::RequestedDelegable(rights(&request.delegable)),
        expires_at: core::Timestamp(request.expires_at.0),
    }
}

/// Field by field, because the core's state types do not implement `==`.
fn same_state(a: &core::State, b: &core::State) -> bool {
    let same_policy = match (&a.policy, &b.policy) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.revision.get() == b.revision.get()
                && a.rules.len() == b.rules.len()
                && a.rules.iter().zip(&b.rules).all(|(a, b)| {
                    a.subject == b.subject && a.resource == b.resource && a.allow == b.allow
                })
        }
        _ => false,
    };
    a.generation == b.generation
        && same_policy
        && a.authorities.len() == b.authorities.len()
        && a.authorities.iter().zip(&b.authorities).all(|(a, b)| {
            a.id == b.id
                && a.parent == b.parent
                && a.holder == b.holder
                && a.resource == b.resource
                && a.held == b.held
                && a.delegable == b.delegable
                && a.expires_at == b.expires_at
                && a.standing == b.standing
        })
}

/// The names in a set the core returned. A grant must never carry the mark for
/// an unknown right, so that shows as a name no expected list can hold.
fn names(set: core::RightSet) -> Vec<String> {
    let mut names = Vec::new();
    if set.contains(core::Right::Read) {
        names.push("read".to_string());
    }
    if set.contains(core::Right::Write) {
        names.push("write".to_string());
    }
    // A file tree defines every named right, so only the mark is unknown to it.
    if set.unknown_for(core::ResourceKind::FileTree) {
        names.push("unrecognised".to_string());
    }
    names
}

/// Runs one vector. Returns what differs, or nothing if the core agrees.
pub fn run(vector: &Vector) -> Result<Vec<String>, String> {
    let before = state(&vector.state)?;
    let asked = request(&vector.request);
    let outcome = core::decide(state(&vector.state)?, &asked);

    let mut wrong = Vec::new();
    if !same_state(&outcome.next, &before) {
        wrong.push("the state changed".to_string());
    }
    let got = match outcome.decision {
        core::Decision::Denied(reason) => Expect::Denied {
            reason: code(reason).to_string(),
        },
        core::Decision::Granted { grant, withheld } => {
            let child = grant.get_authority();
            let policy = before.policy.as_ref();
            let bindings = [
                ("grant ID", child.id == asked.grant_id),
                ("parent", child.parent == Some(asked.parent)),
                ("holder", child.holder == asked.recipient),
                ("resource", Some(child.resource) == asked.resource),
                ("standing", child.standing == core::Standing::Active),
                (
                    "policy revision",
                    policy.is_some_and(|p| p.revision.get() == grant.get_policy_revision().get()),
                ),
                ("generation", grant.get_generation() == before.generation),
            ];
            for (what, holds) in bindings {
                if !holds {
                    wrong.push(format!("the grant has the wrong {what}"));
                }
            }
            Expect::Granted {
                held: names(child.held.0),
                delegable: names(child.delegable.0),
                withheld: names(withheld.0),
                expires_at: Digits(child.expires_at.0),
            }
        }
    };
    if got != vector.expect {
        wrong.push(format!("expected {}", show(&vector.expect)));
        wrong.push(format!("got      {}", show(&got)));
    }
    Ok(wrong)
}

fn show(result: &Expect) -> String {
    match result {
        Expect::Denied { reason } => format!("denied {reason}"),
        Expect::Granted {
            held,
            delegable,
            withheld,
            expires_at,
        } => format!(
            "granted held={held:?} delegable={delegable:?} withheld={withheld:?} expires_at={}",
            expires_at.0
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMITTED: &str = include_str!("../../vectors.json");

    fn file() -> File {
        serde_json::from_str(COMMITTED).unwrap()
    }

    fn failures(file: &File) -> usize {
        let all = vectors(file).unwrap();
        all.iter().filter(|v| !run(v).unwrap().is_empty()).count()
    }

    fn case<'a>(file: &'a mut File, name: &str) -> &'a mut Case {
        file.cases.iter_mut().find(|c| c.name == name).unwrap()
    }

    /// Changes one expected value in the first example, which is a grant.
    fn wrong_grant(change: impl FnOnce(&mut Expect)) {
        let mut file = file();
        change(&mut case(&mut file, "example 1: the base request").expect);
        assert_eq!(failures(&file), 1);
    }

    #[test]
    fn the_committed_vectors_match() {
        assert_eq!(failures(&file()), 0);
    }

    #[test]
    fn a_wrong_expected_value_fails() {
        wrong_grant(|e| {
            if let Expect::Granted { held, .. } = e {
                held.push("write".into());
            }
        });
        wrong_grant(|e| {
            if let Expect::Granted { delegable, .. } = e {
                delegable.push("read".into());
            }
        });
        wrong_grant(|e| {
            if let Expect::Granted { withheld, .. } = e {
                withheld.push("write".into());
            }
        });
        wrong_grant(|e| {
            if let Expect::Granted { expires_at, .. } = e {
                expires_at.0 += 1;
            }
        });
        wrong_grant(|e| {
            *e = Expect::Denied {
                reason: "no_common_rights".into(),
            }
        });
    }

    #[test]
    fn a_wrong_expected_reason_fails() {
        let mut file = file();
        case(&mut file, "example 6: time 200, ask until 500").expect = Expect::Denied {
            reason: "request_expired".into(),
        };
        assert_eq!(failures(&file), 1);
    }

    #[test]
    fn a_wrong_expected_row_fails() {
        let mut file = file();
        let row = &mut file.combinations.rows[0];
        assert_eq!(row[5], "no_common_rights");
        row[5] = "r/-/-".into();
        assert_eq!(failures(&file), 1);
    }

    #[test]
    fn a_missing_invalid_parent_row_is_refused() {
        let mut file = file();
        let rows = &mut file.combinations.rows;
        let i = rows.iter().position(|row| row[5] == "parent_invalid");
        rows.remove(i.unwrap());
        assert!(vectors(&file).unwrap_err().contains("have no row"));
    }

    #[test]
    fn a_missing_row_is_refused() {
        let mut file = file();
        file.combinations.rows.pop();
        assert!(vectors(&file).unwrap_err().contains("have no row"));
    }

    #[test]
    fn a_repeated_row_is_refused() {
        let mut file = file();
        let row = file.combinations.rows[0].clone();
        file.combinations.rows.push(row);
        assert!(vectors(&file).unwrap_err().contains("repeated"));
    }

    #[test]
    fn a_missing_reason_is_refused() {
        let mut file = file();
        file.cases.retain(
            |c| !matches!(&c.expect, Expect::Denied { reason } if reason == "parent_terminated"),
        );
        assert!(vectors(&file)
            .unwrap_err()
            .contains("no case expects parent_terminated"));
    }

    #[test]
    fn removing_any_one_case_is_refused() {
        for i in 0..file().cases.len() {
            let mut file = file();
            let name = file.cases.remove(i).name;
            assert!(vectors(&file).is_err(), "not missed: {name}");
        }
    }

    /// Every reason, a grant and every combination survive, so only the list of
    /// names can notice.
    #[test]
    fn keeping_one_case_for_each_result_is_refused() {
        let mut file = file();
        let all = file.cases.len();
        let mut seen = BTreeSet::new();
        file.cases.retain(|c| {
            seen.insert(match &c.expect {
                Expect::Denied { reason } => reason.clone(),
                Expect::Granted { .. } => "granted".into(),
            })
        });
        assert_eq!(file.cases.len(), REASONS.len() + 1);
        let want = format!("{} required cases are missing", all - file.cases.len());
        assert!(vectors(&file).unwrap_err().contains(&want));
    }

    #[test]
    fn an_unlisted_case_is_refused() {
        let mut file = file();
        let extra =
            r#"{"name": "extra", "expect": {"decision": "denied", "reason": "parent_revoked"}}"#;
        file.cases.push(serde_json::from_str(extra).unwrap());
        assert!(vectors(&file)
            .unwrap_err()
            .contains("not in required-cases.txt"));
    }

    #[test]
    fn a_misspelt_or_repeated_field_is_refused() {
        let denied = r#""expect": {"decision": "denied", "reason": "parent_revoked"}"#;
        let read = |body: &str| serde_json::from_str::<Case>(&format!("{{{body}}}"));
        assert!(read(&format!(r#""name": "a", {denied}"#)).is_ok());
        for body in [
            format!(r#""name": "a", "reqest": {{}}, {denied}"#),
            format!(r#""name": "a", "request": {{"nwo": "1"}}, {denied}"#),
            format!(r#""name": "a", "request": {{"now": "1", "now": "2"}}, {denied}"#),
            format!(r#""name": "a", "request": {{"rights": null}}, {denied}"#),
            format!(r#""name": "a", "request": {{"now": "+1"}}, {denied}"#),
            format!(r#""name": "a", "request": {{"now": 1}}, {denied}"#),
            format!(r#""name": "a", {denied}, {denied}"#),
            r#""name": "a", "expect": {"decision": "denied", "reason": "x", "held": []}"#.into(),
            r#""name": "a", "expect": {"decision": "denied", "reason": "x", "reason": "y"}"#.into(),
        ] {
            assert!(read(&body).is_err(), "accepted: {body}");
        }
    }
}

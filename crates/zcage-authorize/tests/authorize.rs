//! `authorize` against real directories (SEC-AUTH-005, SEC-POL-001,
//! SEC-PLAT-004). Other hosts than Linux refuse to launch.

#[cfg(not(target_os = "linux"))]
#[test]
fn another_host_refuses_to_launch() {
    use std::time::Duration;
    use zcage_authorize::{BACKEND, Profile, Store, Why, authorize};
    let profile = Profile {
        name: "explorer".into(),
        subject: zcage_policy::SubjectId::new(1),
        lifetime: Duration::from_secs(60),
        rights: zcage_policy::RightSet::none(),
        required: Vec::new(),
        backend: BACKEND.to_owned(),
        limits: zcage_protocol::message::Limits {
            cpu_thousandths: 1,
            memory_bytes: 1,
            processes: 1,
            scratch_bytes: 1,
            wall_ms: 1,
            input_bytes: 1,
            input_entries: 1,
        },
    };
    let store = Store::fixture(Vec::new(), profile, Vec::new());
    let refusal = authorize(&store, &["project"]).unwrap_err();
    assert_eq!(refusal.why(), &Why::Unsupported);
}

#[cfg(target_os = "linux")]
mod linux {
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, UNIX_EPOCH};
    use zcage_authorize::*;
    use zcage_policy::{Reason, ResourceKey, Right, RightSet, SubjectId};
    use zcage_protocol::message::Limits;

    /// A fresh folder holding `project/marker` and `notes/marker`, removed
    /// afterwards.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Scratch {
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let path = base.join(format!("zcage-authorize-{}-{test}", std::process::id()));
            fs::create_dir(&path).unwrap();
            for (folder, text) in [("project", "chosen"), ("notes", "noted")] {
                fs::create_dir(path.join(folder)).unwrap();
                fs::write(path.join(folder).join("marker"), text).unwrap();
            }
            Scratch(path)
        }

        fn project(&self) -> PathBuf {
            self.0.join("project")
        }

        fn notes(&self) -> PathBuf {
            self.0.join("notes")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn document(rules: &[String]) -> Vec<u8> {
        let rules = rules.join(",");
        format!(r#"{{"format":"zcage.policy/v1alpha1","rules":[{rules}]}}"#).into_bytes()
    }

    fn rule(id: &str, name: &str, allow: &str) -> String {
        format!(
            r#"{{"id":"{id}","subject":"explorer","resource":{{"kind":"file_tree","name":"{name}"}},"allow":[{allow}]}}"#
        )
    }

    fn resource(name: &str, key: u128, path: &Path) -> Resource {
        let found = fs::metadata(path).unwrap();
        Resource {
            name: name.into(),
            key: ResourceKey::new(key),
            path: path.to_owned(),
            device: found.dev(),
            inode: found.ino(),
            created: made(&found),
        }
    }

    fn made(found: &fs::Metadata) -> u64 {
        let made = found.created().ok();
        made.map_or(0, |at| at.duration_since(UNIX_EPOCH).unwrap().as_secs())
    }

    fn read() -> RightSet {
        RightSet::none().with(Right::Read)
    }

    /// The parts of a store, so that a test can change one.
    struct Parts {
        policy: Vec<u8>,
        profile: Profile,
        resources: Vec<Resource>,
    }

    impl Parts {
        fn store(self) -> Store {
            Store::fixture(self.policy, self.profile, self.resources)
        }
    }

    /// `project` alone, required, with a policy that allows reading it.
    fn one(scratch: &Scratch) -> Parts {
        Parts {
            policy: document(&[rule("read-project", "project", r#""read""#)]),
            profile: Profile {
                name: "explorer".into(),
                subject: SubjectId::new(1),
                lifetime: Duration::from_secs(60),
                rights: read(),
                required: vec!["project".into()],
                backend: BACKEND.to_owned(),
                limits: Limits {
                    cpu_thousandths: 1000,
                    memory_bytes: 1 << 28,
                    processes: 16,
                    scratch_bytes: 1 << 20,
                    wall_ms: 60_000,
                    input_bytes: 1 << 20,
                    input_entries: 100,
                },
            },
            resources: vec![resource("project", 7, &scratch.project())],
        }
    }

    /// `project`, which is required, and `notes`, which is not. The policy
    /// allows each what is given here.
    fn two(scratch: &Scratch, project_allow: &str, notes_allow: &str) -> Parts {
        let mut parts = one(scratch);
        parts.resources.push(resource("notes", 8, &scratch.notes()));
        parts.policy = document(&[
            rule("project", "project", project_allow),
            rule("notes", "notes", notes_allow),
        ]);
        parts
    }

    fn refused(store: &Store, inputs: &[&str]) -> Refusal {
        match authorize(store, inputs) {
            Err(refusal) => refusal,
            Ok(order) => panic!("not refused: {order:?}"),
        }
    }

    /// The reason the core gave for the one input asked for.
    fn denied(store: &Store, name: &str) -> (Reason, Option<Unresolved>) {
        let refusal = refused(store, &[name]);
        assert_eq!(refusal.why(), &Why::Denied(name.into()));
        let [decided] = refusal.decisions() else {
            panic!("one decision")
        };
        match decided.answer {
            Answer::Denied(reason) => (reason, decided.unresolved),
            Answer::Granted { .. } => panic!("granted"),
        }
    }

    fn unresolved(store: &Store, name: &str) -> Unresolved {
        let (reason, why) = denied(store, name);
        assert_eq!(reason, Reason::ResourceUnresolved);
        why.unwrap()
    }

    fn names(order: &LaunchOrder) -> Vec<&str> {
        order.inputs().iter().map(Input::name).collect()
    }

    fn marker(input: &Input) -> String {
        let open = format!("/proc/self/fd/{}/marker", input.directory().as_raw_fd());
        fs::read_to_string(open).unwrap()
    }

    #[test]
    fn an_allowing_policy_gives_an_order_for_exactly_what_the_profile_needs() {
        let scratch = Scratch::new("allow");
        let mut parts = one(&scratch);
        // Policy allows more than the profile needs.
        parts.policy = document(&[rule("both", "project", r#""read","write""#)]);
        let digest: [u8; 32] = Sha256::digest(&parts.policy).into();
        let store = parts.store();
        let order = authorize(&store, &["project"]).unwrap();

        assert_eq!(names(&order), ["project"]);
        assert_eq!(order.left_out().count(), 0);
        assert_eq!(order.profile(), "explorer");
        assert_eq!(order.policy_revision().get(), digest);
        let input = &order.inputs()[0];
        assert_eq!(marker(input), "chosen");
        let authority = input.authority();
        assert!(authority.resource.key == ResourceKey::new(7));
        assert!(authority.holder.subject == SubjectId::new(1));
        assert!(authority.held.0 == read());
        assert!(authority.delegable.0 == RightSet::none());
        assert!(order.expires_at() == authority.expires_at);

        let other = authorize(&store, &["project"]).unwrap();
        assert!(other.request_id() != order.request_id());
        let other = other.inputs()[0].authority();
        assert!(other.id != authority.id);
        assert!(other.holder.sandbox != authority.holder.sandbox);
    }

    #[test]
    fn a_decision_holds_what_the_core_was_given_and_answered() {
        let scratch = Scratch::new("record");
        let order = authorize(&one(&scratch).store(), &["project"]).unwrap();
        let [decided] = order.decisions() else {
            panic!("one decision")
        };
        let authority = order.inputs()[0].authority();
        assert_eq!(decided.input, "project");
        assert!(decided.grant_id == authority.id);
        assert!(Some(decided.parent) == authority.parent);
        assert!(decided.recipient == authority.holder);
        assert!(decided.requester != decided.recipient);
        assert!(decided.resource == Some(authority.resource));
        assert!(decided.requested == read());
        assert!(decided.requested_delegable == RightSet::none());
        assert!(decided.requested_expires_at == authority.expires_at);
        assert!(
            decided
                .decided_at
                .is_some_and(|t| t.0 < authority.expires_at.0)
        );
        assert_eq!(decided.generation.0, 1);
        assert!(decided.policy_revision.get() == order.policy_revision().get());
        assert_eq!(decided.rules, ["read-project"]);
        let Answer::Granted {
            held,
            delegable,
            withheld,
            expires_at,
        } = decided.answer
        else {
            panic!("granted")
        };
        assert!(held == read() && delegable == RightSet::none() && withheld == RightSet::none());
        assert!(expires_at == authority.expires_at);
    }

    #[test]
    fn each_input_has_its_own_grant_to_one_workload() {
        let scratch = Scratch::new("two");
        let store = two(&scratch, r#""read""#, r#""read""#).store();
        let order = authorize(&store, &["project", "notes"]).unwrap();
        assert_eq!(names(&order), ["project", "notes"]);
        let [project, notes] = order.inputs() else {
            panic!("two inputs")
        };
        assert_eq!(
            (marker(project), marker(notes)),
            ("chosen".into(), "noted".into())
        );
        let (project, notes) = (project.authority(), notes.authority());
        assert!(project.id != notes.id);
        assert!(project.parent != notes.parent);
        assert!(project.holder == notes.holder);
        assert!(project.resource.key == ResourceKey::new(7));
        assert!(notes.resource.key == ResourceKey::new(8));
    }

    #[test]
    fn with_read_removed_from_an_optional_input_the_order_does_not_hold_it() {
        let scratch = Scratch::new("removed");
        let store = two(&scratch, r#""read""#, r#""write""#).store();
        let order = authorize(&store, &["notes", "project"]).unwrap();
        assert_eq!(names(&order), ["project"]);
        assert_eq!(order.decisions().len(), 2);
        let [left_out] = order.left_out().collect::<Vec<_>>()[..] else {
            panic!("one left out")
        };
        assert_eq!(left_out.input, "notes");
        assert_eq!(left_out.rules, ["notes"]);
        assert!(matches!(
            left_out.answer,
            Answer::Denied(Reason::NoCommonRights)
        ));
    }

    #[test]
    fn a_denied_required_input_means_no_order_wherever_it_is_asked() {
        let scratch = Scratch::new("required");
        let mut parts = two(&scratch, r#""read""#, r#""write""#);
        parts.profile.required.push("notes".into());
        let store = parts.store();
        for inputs in [["project", "notes"], ["notes", "project"]] {
            let refusal = refused(&store, &inputs);
            assert_eq!(refusal.why(), &Why::Denied("notes".into()));
            assert_eq!(refusal.decisions().len(), 2);
            assert!(refusal.request_id().is_some());
        }
    }

    /// The profile needs `read` and `write`, and the policy gives `notes` only
    /// `read`.
    fn withheld_from_notes(scratch: &Scratch) -> Parts {
        let mut parts = two(scratch, r#""read","write""#, r#""read""#);
        parts.profile.rights = read().with(Right::Write);
        parts
    }

    fn is_write_withheld(decided: &Decided) -> bool {
        let write = RightSet::none().with(Right::Write);
        matches!(decided.answer, Answer::Granted { held, withheld, .. }
            if held == read() && withheld == write)
    }

    #[test]
    fn an_optional_input_with_a_right_withheld_is_left_out() {
        let scratch = Scratch::new("withheld-optional");
        let store = withheld_from_notes(&scratch).store();
        let order = authorize(&store, &["project", "notes"]).unwrap();
        assert_eq!(names(&order), ["project"]);
        let left_out: Vec<_> = order.left_out().collect();
        assert_eq!(left_out[0].input, "notes");
        assert!(is_write_withheld(left_out[0]));
        let authority = order.inputs()[0].authority();
        assert!(authority.held.0 == read().with(Right::Write));
        assert!(authority.delegable.0 == RightSet::none());
    }

    #[test]
    fn a_required_input_with_a_right_withheld_means_no_order() {
        let scratch = Scratch::new("withheld-required");
        let mut parts = withheld_from_notes(&scratch);
        parts.profile.required = vec!["notes".into()];
        let refusal = refused(&parts.store(), &["project", "notes"]);
        assert_eq!(refusal.why(), &Why::Denied("notes".into()));
        assert!(is_write_withheld(&refusal.decisions()[1]));
    }

    #[test]
    fn an_optional_input_the_host_cannot_identify_is_left_out() {
        let scratch = Scratch::new("optional");
        let store = two(&scratch, r#""read""#, r#""read""#).store();
        fs::rename(scratch.notes(), scratch.0.join("moved")).unwrap();
        fs::create_dir(scratch.notes()).unwrap();
        let order = authorize(&store, &["project", "notes"]).unwrap();
        assert_eq!(names(&order), ["project"]);
        let left_out: Vec<_> = order.left_out().collect();
        assert_eq!(left_out[0].unresolved, Some(Unresolved::Replaced));
        assert!(left_out[0].resource.is_none());
        // The policy has a rule for `notes`, but not for a folder nobody knows.
        assert!(left_out[0].rules.is_empty());
    }

    #[test]
    fn a_launch_must_ask_for_its_inputs() {
        let scratch = Scratch::new("asking");
        let store = two(&scratch, r#""read""#, r#""read""#).store();
        for (inputs, why) in [
            (&[][..], Why::NoInput),
            (&["notes"][..], Why::Missing("project".into())),
            (&["project", "project"][..], Why::Repeated("project".into())),
        ] {
            let refusal = refused(&store, inputs);
            assert_eq!(refusal.why(), &why);
            assert!(refusal.decisions().is_empty());
        }
    }

    /// SEC-AUTH-005: every order of the same inputs gets the same answers.
    #[test]
    fn the_order_of_the_inputs_does_not_matter_for_the_answer() {
        let scratch = Scratch::new("turned");
        let orders = [
            ["project", "notes", "absent"],
            ["project", "absent", "notes"],
            ["notes", "project", "absent"],
            ["notes", "absent", "project"],
            ["absent", "project", "notes"],
            ["absent", "notes", "project"],
        ];
        // What `notes` may do, and what nothing starts without.
        for (notes, required) in [
            (r#""read""#, "project"),
            ("", "project"),
            ("", "notes"),
            (r#""read""#, "absent"),
        ] {
            let mut parts = two(&scratch, r#""read""#, notes);
            parts.profile.required = vec![required.into()];
            let store = parts.store();
            let answers = orders.map(|inputs| {
                let of = |decisions: &[Decided]| {
                    let each = decisions.iter();
                    let each = each.map(|d| (d.input.clone(), d.in_full(), d.rules.clone()));
                    let mut each: Vec<_> = each.collect();
                    each.sort();
                    each
                };
                match authorize(&store, &inputs) {
                    Ok(order) => (None, of(order.decisions())),
                    Err(no) => (Some(format!("{:?}", no.why())), of(no.decisions())),
                }
            });
            assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
            assert_eq!(answers[0].1.len(), 3);
        }
    }

    #[test]
    fn optional_inputs_that_are_all_denied_give_no_order() {
        let scratch = Scratch::new("all-optional");
        let mut parts = two(&scratch, "", "");
        parts.profile.required.clear();
        let refusal = refused(&parts.store(), &["notes", "project"]);
        assert_eq!(refusal.why(), &Why::Denied("notes".into()));
        assert_eq!(refusal.decisions().len(), 2);
    }

    #[test]
    fn changing_a_copy_does_not_change_the_order() {
        let scratch = Scratch::new("copy");
        let order = authorize(&one(&scratch).store(), &["project"]).unwrap();
        let mut copy = order.inputs()[0].authority();
        copy.expires_at = zcage_policy::Timestamp(u64::MAX);
        assert!(order.inputs()[0].authority().expires_at != copy.expires_at);
    }

    #[test]
    fn a_denying_policy_gives_no_order() {
        let scratch = Scratch::new("deny");
        for rules in [
            vec![],
            vec![rule("write-only", "project", r#""write""#)],
            vec![rule("nothing", "project", "")],
        ] {
            let mut parts = one(&scratch);
            parts.policy = document(&rules);
            let denial = denied(&parts.store(), "project");
            assert_eq!(denial, (Reason::NoCommonRights, None));
        }
    }

    #[test]
    fn a_rejected_policy_gives_no_order() {
        let scratch = Scratch::new("rejected");
        for policy in [
            b"{".to_vec(),
            br#"{"format":"zcage.policy/v9","rules":[]}"#.to_vec(),
            document(&[rule("other", "project", r#""read""#).replace("explorer", "someone")]),
        ] {
            let mut parts = one(&scratch);
            parts.policy = policy;
            let refusal = refused(&parts.store(), &["project"]);
            assert!(matches!(refusal.why(), Why::Store(StoreError::Policy(_))));
        }
    }

    #[test]
    fn a_grant_that_has_no_time_left_gives_no_order() {
        let scratch = Scratch::new("expired");
        let mut parts = one(&scratch);
        parts.profile.lifetime = Duration::ZERO;
        let denial = denied(&parts.store(), "project");
        assert_eq!(denial, (Reason::ParentExpired, None));
    }

    #[test]
    fn a_replaced_directory_gives_no_order() {
        let scratch = Scratch::new("replaced");
        let store = one(&scratch).store();
        // Kept, so the new directory cannot get the old inode. `stores.rs` tests one
        // that does get it.
        fs::rename(scratch.project(), scratch.0.join("moved")).unwrap();
        fs::create_dir(scratch.project()).unwrap();
        assert_eq!(unresolved(&store, "project"), Unresolved::Replaced);
    }

    #[test]
    fn an_order_keeps_the_directory_that_was_checked() {
        let scratch = Scratch::new("kept");
        let order = authorize(&one(&scratch).store(), &["project"]).unwrap();
        fs::rename(scratch.project(), scratch.0.join("moved")).unwrap();
        fs::create_dir(scratch.project()).unwrap();
        fs::write(scratch.project().join("marker"), "another").unwrap();
        assert_eq!(marker(&order.inputs()[0]), "chosen");
    }

    #[test]
    fn a_link_anywhere_on_the_path_is_refused_even_to_the_chosen_directory() {
        let scratch = Scratch::new("link");
        symlink(scratch.project(), scratch.0.join("last")).unwrap();
        symlink(&scratch.0, scratch.0.join("middle")).unwrap();
        for path in [scratch.0.join("last"), scratch.0.join("middle/project")] {
            let mut parts = one(&scratch);
            parts.resources[0].path = path;
            assert_eq!(unresolved(&parts.store(), "project"), Unresolved::Link);
        }
    }

    #[test]
    fn what_the_host_cannot_identify_gives_no_order() {
        let scratch = Scratch::new("unknown");
        let mut parts = one(&scratch);
        parts.profile.required.clear();
        assert_eq!(unresolved(&parts.store(), "another"), Unresolved::NotNamed);
        for (path, why) in [
            (scratch.project().join("marker"), Unresolved::NotADirectory),
            (scratch.0.join("missing"), Unresolved::Unavailable),
            (PathBuf::from("project"), Unresolved::NotAbsolute),
        ] {
            let mut parts = one(&scratch);
            parts.resources[0].path = path;
            assert_eq!(unresolved(&parts.store(), "project"), why);
        }
    }

    #[test]
    fn one_id_or_directory_cannot_stand_for_two_resources() {
        let scratch = Scratch::new("duplicate");
        for (second, why) in [
            (
                resource("second", 7, &scratch.notes()),
                StoreError::DuplicateKey("second".into()),
            ),
            (
                resource("second", 8, &scratch.project()),
                StoreError::SameDirectory("second".into()),
            ),
        ] {
            let mut parts = one(&scratch);
            parts.resources.push(second);
            let refusal = refused(&parts.store(), &["project"]);
            assert_eq!(refusal.why(), &Why::Store(why));
        }
        let mut parts = one(&scratch);
        parts
            .resources
            .push(resource("project", 8, &scratch.notes()));
        assert!(matches!(
            refused(&parts.store(), &["project"]).why(),
            Why::Store(StoreError::DuplicateName(_))
        ));
    }
}

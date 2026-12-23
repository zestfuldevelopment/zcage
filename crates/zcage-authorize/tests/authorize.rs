//! `authorize` against real directories (SEC-AUTH-005, SEC-POL-001,
//! SEC-PLAT-004). Other hosts than Linux refuse to launch.

#[cfg(not(target_os = "linux"))]
#[test]
fn another_host_refuses_to_launch() {
    use std::time::Duration;
    use zcage_authorize::{Profile, Refusal, Store, authorize};
    let store = Store {
        policy: Vec::new(),
        profile: Profile {
            name: "explorer".into(),
            subject: zcage_policy::SubjectId::new(1),
            lifetime: Duration::from_secs(60),
            required: Vec::new(),
        },
        resources: Vec::new(),
    };
    assert_eq!(
        authorize(&store, &["project"]).err(),
        Some(Refusal::Unsupported)
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use zcage_authorize::*;
    use zcage_policy::{Reason, ResourceKey, Right, SubjectId};

    /// A fresh folder holding `project/marker` and `notes/marker`, removed
    /// afterwards.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Scratch {
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let path = base.join(format!("zcage-authorize-{}-{test}", std::process::id()));
            fs::create_dir(&path).unwrap();
            fs::create_dir(path.join("project")).unwrap();
            fs::write(path.join("project/marker"), "chosen").unwrap();
            fs::create_dir(path.join("notes")).unwrap();
            fs::write(path.join("notes/marker"), "noted").unwrap();
            Scratch(path)
        }

        fn project(&self) -> PathBuf {
            self.0.join("project")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn document(rules: &str) -> Vec<u8> {
        format!(r#"{{"format":"zcage.policy/v1alpha1","rules":[{rules}]}}"#).into_bytes()
    }

    fn rule(id: &str, subject: &str, name: &str, allow: &str) -> String {
        format!(
            r#"{{"id":"{id}","subject":"{subject}","resource":{{"kind":"file_tree","name":"{name}"}},"allow":[{allow}]}}"#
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
        }
    }

    /// The store as the owner would record it for the directory now at `path`.
    fn store(path: &Path) -> Store {
        Store {
            policy: document(&rule("read-project", "explorer", "project", r#""read""#)),
            profile: Profile {
                name: "explorer".into(),
                subject: SubjectId::new(1),
                lifetime: Duration::from_secs(60),
                required: vec!["project".into()],
            },
            resources: vec![resource("project", 7, path)],
        }
    }

    /// `project`, which is required, and `notes`, which is not. Policy allows
    /// reading `project`, and `notes` as `notes_allow` says.
    fn two_inputs(scratch: &Scratch, notes_allow: &str) -> Store {
        let mut store = store(&scratch.project());
        store
            .resources
            .push(resource("notes", 8, &scratch.0.join("notes")));
        let rules = [
            rule("read-project", "explorer", "project", r#""read""#),
            rule("notes", "explorer", "notes", notes_allow),
        ];
        store.policy = document(&rules.join(","));
        store
    }

    fn denied(store: &Store, inputs: &[&str]) -> (String, Reason, Option<Unresolved>) {
        match authorize(store, inputs) {
            Err(Refusal::Denied {
                input,
                reason,
                unresolved,
            }) => (input, reason, unresolved),
            other => panic!("not denied: {other:?}"),
        }
    }

    fn unresolved(store: &Store, name: &str) -> Unresolved {
        let (input, reason, why) = denied(store, &[name]);
        assert_eq!((input.as_str(), reason), (name, Reason::ResourceUnresolved));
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
    fn an_allowing_policy_gives_an_order_for_exactly_read() {
        let scratch = Scratch::new("allow");
        let mut store = store(&scratch.project());
        // Policy allows more than a launch asks for.
        store.policy = document(&rule("both", "explorer", "project", r#""read","write""#));
        store.profile.required.clear();
        let order = authorize(&store, &["project"]).unwrap();

        assert_eq!(names(&order), ["project"]);
        assert!(order.left_out().is_empty());
        assert_eq!(order.profile(), "explorer");
        let digest: [u8; 32] = Sha256::digest(&store.policy).into();
        assert_eq!(order.policy_revision().get(), digest);
        let input = &order.inputs()[0];
        assert_eq!(marker(input), "chosen");
        let authority = input.authority();
        assert!(authority.resource.key == ResourceKey::new(7));
        assert!(authority.holder.subject == SubjectId::new(1));
        assert!(authority.held.0.contains(Right::Read));
        assert!(!authority.held.0.contains(Right::Write));
        assert!(!authority.delegable.0.contains(Right::Read));
        assert!(!authority.delegable.0.contains(Right::Write));

        let other = authorize(&store, &["project"]).unwrap().inputs()[0].authority();
        assert!(other.id != authority.id);
        assert!(other.holder.sandbox != authority.holder.sandbox);
    }

    #[test]
    fn each_input_has_its_own_grant_to_one_workload() {
        let scratch = Scratch::new("two");
        let store = two_inputs(&scratch, r#""read""#);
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
        let store = two_inputs(&scratch, r#""write""#);
        let order = authorize(&store, &["notes", "project"]).unwrap();
        assert_eq!(names(&order), ["project"]);
        assert_eq!(
            order.left_out(),
            [LeftOut {
                name: "notes".into(),
                reason: Reason::NoCommonRights,
                unresolved: None,
            }]
        );
    }

    #[test]
    fn a_denied_required_input_means_no_order_wherever_it_is_asked() {
        let scratch = Scratch::new("required");
        let mut store = two_inputs(&scratch, r#""write""#);
        store.profile.required.push("notes".into());
        for inputs in [["project", "notes"], ["notes", "project"]] {
            assert_eq!(
                denied(&store, &inputs),
                ("notes".into(), Reason::NoCommonRights, None)
            );
        }
    }

    #[test]
    fn an_optional_input_the_host_cannot_identify_is_left_out() {
        let scratch = Scratch::new("optional");
        let store = two_inputs(&scratch, r#""read""#);
        fs::rename(scratch.0.join("notes"), scratch.0.join("moved")).unwrap();
        fs::create_dir(scratch.0.join("notes")).unwrap();
        let order = authorize(&store, &["project", "notes"]).unwrap();
        assert_eq!(names(&order), ["project"]);
        assert_eq!(order.left_out()[0].unresolved, Some(Unresolved::Replaced));
    }

    #[test]
    fn a_launch_must_ask_for_its_inputs() {
        let scratch = Scratch::new("asking");
        let store = two_inputs(&scratch, r#""read""#);
        for (inputs, why) in [
            (&[][..], Refusal::NoInput),
            (&["notes"][..], Refusal::Missing("project".into())),
            (
                &["project", "project"][..],
                Refusal::Repeated("project".into()),
            ),
        ] {
            assert_eq!(authorize(&store, inputs).err(), Some(why));
        }
    }

    #[test]
    fn changing_a_copy_does_not_change_the_order() {
        let scratch = Scratch::new("copy");
        let order = authorize(&store(&scratch.project()), &["project"]).unwrap();
        let mut copy = order.inputs()[0].authority();
        copy.expires_at = zcage_policy::Timestamp(u64::MAX);
        assert!(order.inputs()[0].authority().expires_at != copy.expires_at);
    }

    #[test]
    fn a_denying_policy_gives_no_order() {
        let scratch = Scratch::new("deny");
        let mut store = store(&scratch.project());
        for required in [vec!["project".to_owned()], Vec::new()] {
            store.profile.required = required;
            for rules in [
                String::new(),
                rule("write-only", "explorer", "project", r#""write""#),
                rule("nothing", "explorer", "project", ""),
            ] {
                store.policy = document(&rules);
                assert_eq!(
                    denied(&store, &["project"]),
                    ("project".into(), Reason::NoCommonRights, None)
                );
            }
        }
    }

    #[test]
    fn a_rejected_policy_gives_no_order() {
        let scratch = Scratch::new("rejected");
        let mut store = store(&scratch.project());
        for policy in [
            b"{".to_vec(),
            br#"{"format":"zcage.policy/v9","rules":[]}"#.to_vec(),
            document(&rule("other", "someone-else", "project", r#""read""#)),
        ] {
            store.policy = policy;
            let refused = authorize(&store, &["project"]).err();
            assert!(matches!(
                refused,
                Some(Refusal::Store(StoreError::Policy(_)))
            ));
        }
    }

    #[test]
    fn a_grant_that_has_no_time_left_gives_no_order() {
        let scratch = Scratch::new("expired");
        let mut store = store(&scratch.project());
        store.profile.lifetime = Duration::ZERO;
        assert_eq!(
            denied(&store, &["project"]),
            ("project".into(), Reason::ParentExpired, None)
        );
    }

    #[test]
    fn a_replaced_directory_gives_no_order() {
        let scratch = Scratch::new("replaced");
        let store = store(&scratch.project());
        // Kept, so the new directory cannot get the old inode.
        fs::rename(scratch.project(), scratch.0.join("moved")).unwrap();
        fs::create_dir(scratch.project()).unwrap();
        assert_eq!(unresolved(&store, "project"), Unresolved::Replaced);
    }

    #[test]
    fn an_order_keeps_the_directory_that_was_checked() {
        let scratch = Scratch::new("kept");
        let store = store(&scratch.project());
        let order = authorize(&store, &["project"]).unwrap();
        fs::rename(scratch.project(), scratch.0.join("moved")).unwrap();
        fs::create_dir(scratch.project()).unwrap();
        fs::write(scratch.project().join("marker"), "another").unwrap();
        assert_eq!(marker(&order.inputs()[0]), "chosen");
    }

    #[test]
    fn a_link_anywhere_on_the_path_is_refused_even_to_the_chosen_directory() {
        let scratch = Scratch::new("link");
        let mut store = store(&scratch.project());
        symlink(scratch.project(), scratch.0.join("last")).unwrap();
        symlink(&scratch.0, scratch.0.join("middle")).unwrap();
        for path in [scratch.0.join("last"), scratch.0.join("middle/project")] {
            store.resources[0].path = path;
            assert_eq!(unresolved(&store, "project"), Unresolved::Link);
        }
    }

    #[test]
    fn what_the_host_cannot_identify_gives_no_order() {
        let scratch = Scratch::new("unknown");
        let mut store = store(&scratch.project());
        assert_eq!(unresolved(&store, "another"), Unresolved::NotNamed);
        for (path, why) in [
            (scratch.project().join("marker"), Unresolved::NotADirectory),
            (scratch.0.join("missing"), Unresolved::Unavailable),
            (PathBuf::from("project"), Unresolved::NotAbsolute),
        ] {
            store.resources[0].path = path;
            assert_eq!(unresolved(&store, "project"), why);
        }
    }

    #[test]
    fn one_id_cannot_mean_two_resources() {
        let scratch = Scratch::new("duplicate");
        let mut store = store(&scratch.project());
        store
            .resources
            .push(resource("second", 7, &scratch.0.join("notes")));
        assert_eq!(
            authorize(&store, &["project"]).err(),
            Some(Refusal::Store(StoreError::DuplicateKey("second".into())))
        );
        store.resources[1] = resource("project", 8, &scratch.0.join("notes"));
        assert!(matches!(
            authorize(&store, &["project"]).err(),
            Some(Refusal::Store(StoreError::DuplicateName(_)))
        ));
    }
}

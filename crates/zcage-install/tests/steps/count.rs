//! SEC-GOV-005, SEC-AUD-004: what an uninstall says about the stores, and that nobody can
//! start a launch between its question and the end of the units.

use super::old_stores::size;
use super::*;

const IN_USE: &str = "/var/lib/zcage/store";
const COLLECTOR: &str = "/opt/zcage/zcage-audit-collector";
const HELPER: &str = "zcage-sockets.service";

/// Installed, with records in the store in use and in an old one.
fn used(name: &str, fetched: &Fetched) -> (Machine, BTreeMap<String, String>) {
    let (machine, _) = Machine::new(name);
    let before = machine.picture();
    let installer = machine.installer(&fetched.list);
    installer.install(&fetched.sources()).unwrap();
    use_it(&machine);
    (machine, before)
}

/// Another old store, with one record and no evidence.
fn older(machine: &Machine, name: &str) -> String {
    let id = |kind| machine.number(kind, ACCOUNTS[0]).unwrap().unwrap();
    let collector = (id(Id::User), id(Id::Group));
    let store = format!("/var/lib/zcage/old/{name}");
    machine.make_folder(&store, (0, 0), 0o755);
    machine.make_folder(&format!("{store}/audit"), collector, 0o700);
    machine.make_folder(&format!("{store}/evidence"), collector, 0o700);
    fs::write(machine.at(&format!("{store}/audit/store")), "0123456789").unwrap();
    store
}

fn counted(left: &Left) -> &Counted {
    left.records.as_ref().expect("a count")
}

fn told(machine: &Machine) -> Vec<String> {
    let told = machine.read("told");
    let lines = told.lines().filter(|line| !line.is_empty());
    lines.map(str::to_owned).collect()
}

#[test]
fn a_removal_says_what_all_stores_held_and_says_it_first() {
    let fetched = fetched("count-all");
    let (machine, before) = used("count-all", &fetched);
    // What `stores` says that each takes.
    let stores = machine.installer(&fetched.list).stores().unwrap();
    let takes: Vec<u64> = stores.iter().map(|s| s.bytes.clone().unwrap()).collect();
    assert_eq!(takes[1], size(&machine.at(EARLIER)));
    let left = machine
        .installer(&fetched.list)
        .uninstall(true, false)
        .unwrap();
    // The format and the records of the store in use, and the old one's records.
    let counted = counted(&left);
    assert_eq!(
        (counted.records, counted.evidence, counted.stores),
        (3, 2, 2)
    );
    assert_eq!(counted.not_counted, Vec::<String>::new());
    let told = told(&machine);
    assert_eq!(told.len(), 2, "{told:?}");
    // Each store with its place, and the same size.
    for (store, bytes) in [IN_USE, EARLIER].into_iter().zip(takes) {
        let named = format!("{store} ({bytes} bytes)");
        assert!(told[0].contains(&named), "{named}: {told:?}");
    }
    assert!(told[0].ends_with("once the units have stopped"), "{told:?}");
    assert!(
        told[1].starts_with("Records to be removed: 3. Pieces of evidence to be removed: 2."),
        "{told:?}"
    );
    // The first before any unit stopped, and the second after all did and before anything
    // was removed.
    assert_eq!(machine.read("when"), "running there\nstopped there\n");
    assert_eq!(machine.picture(), before);
}

#[test]
fn an_uninstall_that_keeps_the_data_counts_it_and_announces_nothing() {
    let fetched = fetched("count-kept");
    let (machine, _) = used("count-kept", &fetched);
    let left = machine
        .installer(&fetched.list)
        .uninstall(false, false)
        .unwrap();
    let counted = counted(&left);
    assert_eq!(
        (counted.records, counted.evidence, counted.stores),
        (3, 2, 2)
    );
    assert_eq!(told(&machine), Vec::<String>::new());
}

/// It doesn't stop the removal, and it never counts as empty.
#[test]
fn a_store_that_nobody_can_count_is_named_with_its_size() {
    let fetched = fetched("count-odd");
    for odd in ["one", "fails", "changed", "number"] {
        let (machine, before) = used(&format!("count-{odd}"), &fetched);
        match odd {
            "one" => machine.set("uncountable", &format!("{}/audit", &EARLIER[1..])),
            "fails" => machine.set("fails", "count"),
            "changed" => fs::write(machine.at(COLLECTOR), "changed").unwrap(),
            _ => {
                let groups = machine.read("group");
                machine.set("group", &groups.replace("zcage-audit 9", "zcage-audit 8"));
            }
        }
        let old = format!("{EARLIER} ({} bytes): ", size(&machine.at(EARLIER)));
        let left = machine
            .installer(&fetched.list)
            .uninstall(true, false)
            .unwrap();
        let counted = counted(&left);
        let said = counted.said("removed");
        let why = match odd {
            "one" => "can't be read",
            "fails" => "made up",
            "changed" => COLLECTOR,
            _ => "another number",
        };
        let not = &counted.not_counted;
        assert!(not.iter().all(|line| line.contains(why)), "{odd}: {not:?}");
        assert!(not.iter().any(|line| line.starts_with(&old)), "{not:?}");
        if odd == "one" {
            assert_eq!((counted.stores, not.len()), (1, 1), "{not:?}");
            assert!(said.starts_with("Records removed: at least 2. "), "{said}");
        } else {
            assert_eq!((counted.stores, not.len()), (0, 2), "{not:?}");
            assert!(said.contains("is not known"), "{said}");
            assert!(!said.contains("removed: 0"), "{said}");
        }
        // It was said before the first removal.
        assert!(
            told(&machine).iter().any(|line| line.contains(why)),
            "{odd}"
        );
        // What stays of a changed program is its own story.
        if ["one", "fails"].contains(&odd) {
            assert_eq!(machine.picture(), before, "{odd}");
        }
        assert!(!machine.at(EARLIER).exists(), "{odd}");
    }
    // What is kept and can't be counted is said too.
    let (machine, _) = used("count-kept-odd", &fetched);
    machine.set("fails", "count");
    let installer = machine.installer(&fetched.list);
    let left = installer.uninstall(false, false).unwrap();
    assert_eq!(counted(&left).stores, 0);
    let told = told(&machine);
    assert!(
        told.iter().any(|line| line.starts_with("Not counted: ")),
        "{told:?}"
    );
}

/// The collector follows what it is given, so it is given folders only.
#[test]
fn counting_follows_no_link_out_of_the_old_stores() {
    let fetched = fetched("count-link");
    for what in ["store", "audit", "evidence", "file"] {
        let (machine, _) = used(&format!("count-link-{what}"), &fetched);
        let elsewhere = machine.state.join("elsewhere");
        fs::create_dir_all(elsewhere.join("audit")).unwrap();
        fs::create_dir_all(elsewhere.join("evidence")).unwrap();
        fs::write(elsewhere.join("audit/theirs"), "a stranger's").unwrap();
        let strange = match what {
            "store" => older(&machine, "ff"),
            _ => EARLIER.to_owned(),
        };
        let (at, target) = match what {
            "store" => (strange.clone(), elsewhere.clone()),
            "file" => (strange.clone(), elsewhere.join("audit/theirs")),
            folder => (format!("{strange}/{folder}"), elsewhere.join(folder)),
        };
        fs::remove_dir_all(machine.at(&at)).unwrap();
        match what {
            "file" => fs::write(machine.at(&at), "no store").unwrap(),
            _ => symlink(&target, machine.at(&at)).unwrap(),
        }
        let left = machine
            .installer(&fetched.list)
            .uninstall(true, false)
            .unwrap();
        let not = &counted(&left).not_counted;
        assert!(
            not.len() == 1 && not[0].starts_with(&format!("{strange} (")),
            "{what}: {not:?}"
        );
        // The size is of the link, not of what it leads to.
        if what == "store" {
            let link = target.as_os_str().len();
            let named = format!("{strange} ({link} bytes): ");
            assert!(not[0].starts_with(&named), "{not:?}");
        }
        let asked = machine.read("counted");
        assert!(!asked.contains(strange.trim_start_matches('/')), "{asked}");
        let theirs = fs::read_to_string(elsewhere.join("audit/theirs")).unwrap();
        assert_eq!(theirs, "a stranger's", "{what}");
    }
}

#[test]
fn where_nothing_ran_nothing_is_counted() {
    let fetched = fetched("count-never");
    // Killed before the links for the boot: the stores are begun, and nothing ran.
    let (machine, at) = Machine::new("count-never");
    let step = first_with(&fetched, WANTS) - 1;
    assert!(killed(&at, &fetched, "install", step));
    let installer = machine.installer(&fetched.list);
    installer.uninstall(false, false).unwrap();
    let left = installer.uninstall(true, false).unwrap();
    assert_eq!(left.records, None);
    assert_eq!(machine.read("counted"), "");
    let told = told(&machine);
    assert!(
        told.len() == 1 && told[0].ends_with("Nothing ran on them"),
        "{told:?}"
    );
}

#[test]
fn a_stop_that_fails_counts_nothing_as_gone_and_removes_nothing() {
    let fetched = fetched("count-stop");
    let (machine, before) = used("count-stop", &fetched);
    let installer = machine.installer(&fetched.list);
    let stores = bytes_of_stores(&machine, &machine.state.join("away"));
    machine.set("fails", "stop");
    let seen = installer.uninstall(true, false);
    let Err(Stop::Stuck(why)) = &seen else {
        panic!("{seen:?}");
    };
    assert!(why.contains("the units"), "{why}");
    assert_eq!(
        bytes_of_stores(&machine, &machine.state.join("away")),
        stores
    );
    assert_eq!(machine.read("counted"), "");
    // The same command goes on.
    machine.set("fails", "");
    let left = installer.uninstall(true, false).unwrap();
    assert_eq!(counted(&left).records, 3);
    assert_eq!(machine.picture(), before);
}

/// An installation that was killed between the start of its units and its end.
fn killed_while_units_run(name: &str, fetched: &Fetched) -> Machine {
    for step in first_with(fetched, WANTS).. {
        let (machine, at) = Machine::new(name);
        machine.set("members", "1000\n");
        assert!(killed(&at, fetched, "install", step), "it never happens");
        if machine.read("active").contains(HELPER) && machine.at(BEGUN).exists() {
            return machine;
        }
    }
    unreachable!()
}

/// Between the first question and the end of the units somebody can ask for a launch.
#[test]
fn a_launch_that_starts_late_is_not_ended() {
    let fetched = fetched("late-launch");
    let (machine, _) = Machine::new("late-launch");
    let before = machine.picture();
    machine.set("members", "1000\n");
    let installer = machine.installer(&fetched.list);
    let open = |machine: &Machine| {
        let active = machine.read("active");
        let socket = member_socket("1000");
        active.lines().any(|unit| unit == HELPER) && active.lines().any(|unit| unit == socket)
    };
    let shut = |machine: &Machine| {
        let active = machine.read("active");
        let left = active
            .lines()
            .filter(|unit| *unit != HELPER && !is_member_socket(unit));
        let left: Vec<&str> = left.collect();
        machine.set("active", &left.join("\n"));
    };
    let refuses = |machine: &Machine| {
        let now = machine.picture();
        machine.set("late", "1000-9\n");
        for data in [false, true] {
            let seen = machine.installer(&fetched.list).uninstall(data, false);
            let why = vec!["the launch 1000-9 is running".into()];
            assert_eq!(seen, Err(Stop::Refused(why)));
            assert_eq!(machine.picture(), now);
            // It goes on, and others can start.
            assert!(open(machine));
            machine.set("running", "");
        }
        // An administrator closed it before, so it stays closed.
        shut(machine);
        let seen = machine.installer(&fetched.list).uninstall(true, false);
        assert!(matches!(seen, Err(Stop::Refused(_))), "{seen:?}");
        assert!(!open(machine));
        machine.set("running", "");
        // Nobody knows whether it is open, or it can't be opened again. The answer says how
        // to open it, and the command that goes on.
        for what in ["close", "open"] {
            if what == "open" {
                let mut active = machine.read("active");
                active += &format!("\n{HELPER}\n{}", member_socket("1000"));
                machine.set("active", &active);
            }
            machine.set("fails", what);
            let seen = machine.installer(&fetched.list).uninstall(true, false);
            let Err(Stop::Stuck(why)) = &seen else {
                panic!("{what}: {seen:?}");
            };
            assert!(
                why.contains("systemctl start zcage-sockets.service"),
                "{why}"
            );
            assert_eq!(why.contains("1000-9"), what == "open", "{why}");
            assert_eq!(machine.picture(), now);
            machine.set("running", "");
        }
        machine.set("fails", "");
    };
    installer.install(&fetched.sources()).unwrap();
    refuses(&machine);
    // Told to end them, it does, and needs no second question: a socket that can't be
    // closed for one doesn't stand in the way.
    machine.set("fails", "close");
    installer.uninstall(true, true).unwrap();
    machine.set("fails", "");
    assert_eq!(machine.picture(), before);
    refuses(&killed_while_units_run("late-killed", &fetched));
}

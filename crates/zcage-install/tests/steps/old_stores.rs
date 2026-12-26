//! SEC-AUD-005, SEC-GOV-005: old stores are listed without changing anything, and only the
//! one that was named is removed, for good.
//!
//! The collector's program is made up, as for a new store.

use super::new_store::{FORMAT, PLACE_OF, RECORDS, all_run, format, nothing_half_made, used};
use super::*;

/// The one that is removed here.
fn earlier() -> &'static str {
    EARLIER.rsplit('/').next().unwrap()
}

/// Another old store, which has to stay.
const OTHER: &str = "/var/lib/zcage/old/ffffffffffffffffffffffffffffffff";

/// What `remove-store` has moved away and not yet deleted to the end.
fn part(machine: &Machine) -> Option<PathBuf> {
    let begun = fs::read(machine.at(BEGUN)).ok()?;
    let random = Record::parse(&begun).ok()?.random;
    let at = machine.at(&format!("{PLACE}/.zcage-{random}"));
    at.exists().then_some(at)
}

/// What an uninstall says of it.
fn not_counted() -> String {
    format!(
        "not counted: the old store {}. remove-store had begun to remove it, and what is \
         left of it goes now",
        earlier()
    )
}

/// An installation that was used, with two old stores.
fn old_ones(name: &str, fetched: &Fetched) -> (Machine, PathBuf) {
    let (machine, at) = used(name, fetched);
    let ids = [Id::User, Id::Group].map(|k| machine.number(k, ACCOUNTS[0]).unwrap());
    let ids = (ids[0].unwrap(), ids[1].unwrap());
    machine.make_folder(OTHER, (0, 0), 0o755);
    for folder in ["audit", "evidence"] {
        machine.make_folder(&format!("{OTHER}/{folder}"), ids, 0o700);
    }
    fs::write(machine.at(&format!("{OTHER}/audit/store")), "one\ntwo\n").unwrap();
    fs::write(machine.at(&format!("{OTHER}/audit/format")), format('f')).unwrap();
    fs::write(machine.at(&format!("{EARLIER}/audit/format")), format('e')).unwrap();
    (machine, at)
}

fn is_below(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// What a removal may change, besides the store itself.
fn is_ours(path: &str) -> bool {
    path.contains("/.zcage-") || path == BEGUN || path.ends_with("/.begun")
}

impl Commands<'_> {
    /// The list, if nothing speaks against its being whole.
    pub fn stores(&self) -> Result<Vec<Stored>, String> {
        let all = self.all_stores()?;
        assert_eq!(all.more, None);
        Ok(all.stores)
    }

    pub fn all_stores(&self) -> Result<Stores, String> {
        let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        let machine = self.0.system;
        let (before, marks) = (machine.picture(), machine.marks());
        let seen = self.0.stores();
        assert_eq!(machine.picture(), before);
        assert_eq!(machine.marks(), marks);
        assert!(!machine.works.get());
        seen
    }

    /// **The rule for every case here.** Whatever comes of it, nothing but this store is
    /// different, and the units run on. If it isn't removed, it is there as before.
    pub fn remove_store(&self, name: &str) -> Result<Removed, Stop> {
        let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
        let machine = self.0.system;
        if machine.at(BEGUN).is_file() {
            machine.is_synced(&File::open(machine.at(BEGUN)).unwrap());
        }
        let (before, marks) = (machine.picture(), machine.marks());
        let active = machine.read("active");
        let seen = self.0.remove_store(name);
        assert_eq!(machine.read("active"), active);
        let store = format!("{}/{name}", PLACE_OF[1]);
        let others = |picture: &BTreeMap<String, String>| -> BTreeMap<String, String> {
            let swapped = |path: &str| machine.swap.is_some_and(|(_, at)| is_below(path, at));
            let others = picture.iter();
            let others = others
                .filter(|(path, _)| !is_below(path, &store) && !is_ours(path) && !swapped(path));
            others.map(|(a, b)| (a.clone(), b.clone())).collect()
        };
        let after = machine.picture();
        match &seen {
            Err(Stop::Refused(why)) => {
                assert_eq!(after, before, "refused: {why:?}");
                assert_eq!(machine.marks(), marks, "refused: {why:?}");
            }
            Err(Stop::Failed(why, left)) => {
                assert_eq!(*left, Left::default(), "{why}");
                assert!(why.contains("is still there"), "{why}");
                assert_eq!(others(&after), others(&before), "{why}");
                nothing_half_made(machine);
                if machine.swap.is_none() {
                    let there = |all: &BTreeMap<String, String>| -> Vec<String> {
                        let all = all.iter().filter(|(path, _)| is_below(path, &store));
                        all.map(|(path, is)| format!("{path} {is}")).collect()
                    };
                    assert_eq!(there(&after), there(&before), "{why}");
                }
            }
            Err(Stop::Stuck(why)) => {
                let over = machine.bad.is_some() || machine.swap.is_some();
                assert!(over || machine.at(BEGUN).exists(), "stuck: {why}");
                assert!(
                    why.contains(&format!("run remove-store {name} again")),
                    "{why}"
                );
                assert_eq!(others(&after), others(&before), "{why}");
            }
            Ok(_) => {
                assert_eq!(others(&after), others(&before));
                assert!(machine.swap.is_some() || !machine.at(&store).exists());
                nothing_half_made(machine);
            }
        }
        seen
    }
}

fn why(seen: Result<Removed, Stop>) -> String {
    match seen {
        Err(Stop::Refused(why)) => format!("refused: {}", why.join(". ")),
        Err(Stop::Failed(why, _)) => format!("failed: {why}"),
        Err(Stop::Stuck(why)) => format!("stuck: {why}"),
        Ok(done) => format!("done: {}", done.notes.join(". ")),
    }
}

/// What the kernel says that a folder takes, by paths and with links as they are.
pub fn size(at: &Path) -> u64 {
    let facts = fs::symlink_metadata(at).unwrap();
    let mut size = facts.blocks() * 512;
    if facts.is_dir() {
        let inside = fs::read_dir(at).unwrap();
        size += inside
            .map(|entry| self::size(&entry.unwrap().path()))
            .sum::<u64>();
    }
    size
}

#[test]
fn stores_are_listed_and_the_named_one_goes() {
    let fetched = fetched("old");
    let (machine, _) = old_ones("old", &fetched);
    let installer = machine.installer(&fetched.list);
    fs::write(
        machine.at(&format!("{EARLIER}/evidence/2")),
        vec![b'x'; 1 << 20],
    )
    .unwrap();
    // Neither of these counts, and neither is a store.
    fs::write(machine.state.join("large"), vec![b'x'; 1 << 21]).unwrap();
    symlink(
        machine.state.join("large"),
        machine.at(&format!("{EARLIER}/audit/link")),
    )
    .unwrap();
    fs::write(machine.at("/var/lib/zcage/old/notes"), "an administrator's").unwrap();
    let stores = installer.stores().unwrap();
    let said: Vec<String> = stores.iter().map(|store| store.to_string()).collect();
    let line = |path: &str, name: &str, what: &str| {
        let days = "from 2026-12-01 to 2026-12-24";
        let (records, evidence) = what.split_once(' ').unwrap();
        let bytes = size(&machine.at(path));
        format!("{name}: {bytes} bytes, {records} records {days}, {evidence} pieces of evidence")
    };
    let expected = [
        line(PLACE_OF[0], "in use", "1 1"),
        line(EARLIER, earlier(), "1 2"),
        line(OTHER, OTHER.rsplit('/').next().unwrap(), "2 0"),
    ];
    assert_eq!(said, expected);
    assert!((1 << 20..1 << 21).contains(stores[1].bytes.as_ref().unwrap()));
    let done = installer.remove_store(earlier()).unwrap();
    assert_eq!(done.notes, Vec::<String>::new());
    // Before it began, it said what would be gone.
    assert_eq!(
        machine.read("told"),
        format!("this removes {}\n", expected[1])
    );
    assert_eq!(
        fs::metadata(machine.state.join("large")).unwrap().len(),
        1 << 21
    );
    let said: Vec<String> = installer
        .stores()
        .unwrap()
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(said, [expected[0].clone(), expected[2].clone()]);
    all_run(&machine);
    assert_eq!(installer.check().unwrap(), Vec::<String>::new());
    assert!(why(installer.remove_store(earlier())).contains("there is no old store"));
    // Without an installation nobody can say what is in them.
    installer.uninstall(false, false).unwrap();
    assert_eq!(installer.stores(), Err("zcage is not installed".to_owned()));
    assert!(why(installer.remove_store(earlier())).contains("not installed"));
}

/// A part of a store can't be counted, and it never counts as empty.
#[test]
fn an_uninstall_names_a_store_that_is_removed_in_part() {
    let fetched = fetched("old-part");
    let clean = Machine::new("old-part").0.picture();
    for data in [false, true] {
        let (machine, _) = moved("old-part", &fetched, "remove-store");
        fs::remove_dir_all(part(&machine).unwrap().join("audit")).unwrap();
        let installer = machine.installer(&fetched.list);
        let left = installer.uninstall(data, false).unwrap();
        let told = machine.read("told");
        let told: Vec<&str> = told.lines().filter(|line| !line.is_empty()).collect();
        // Before it, only the killed command spoke.
        assert_eq!(told[1], not_counted(), "{told:?}");
        assert_eq!(told.len(), if data { 4 } else { 2 }, "{told:?}");
        // The store in use and the other old one.
        let counted = left.records.expect("a count");
        assert_eq!(counted.stores, 2, "{counted:?}");
        assert_eq!(counted.not_counted, Vec::<String>::new());
        assert!(part(&machine).is_none() && !machine.at(EARLIER).exists());
        installer.uninstall(true, false).unwrap();
        assert_eq!(machine.picture(), clean, "{data}");
    }
}

#[test]
fn a_removal_can_be_killed_at_any_step() {
    let fetched = fetched("old-kill");
    let clean = Machine::new("old-kill").0.picture();
    std::thread::scope(|s| {
        for after in ["remove-store", "uninstall"] {
            let (fetched, clean) = (&fetched, &clean);
            spawn(s, move || {
                let gone = AtomicUsize::new(0);
                let steps = each_step(|step| {
                    let name = format!("old-kill-{after}-{step}");
                    let (machine, at) = old_ones(&name, fetched);
                    let before = machine.picture();
                    let there = killed(&at, fetched, "remove-store", step);
                    let moved = !machine.at(EARLIER).exists();
                    // Other threads are past the last step by then.
                    gone.fetch_add(usize::from(there && moved), Ordering::Relaxed);
                    goes_on(&machine, fetched, after, moved, &before, &name);
                    machine
                        .installer(&fetched.list)
                        .uninstall(true, false)
                        .unwrap();
                    assert_eq!(machine.picture(), *clean, "{name}");
                    fs::remove_dir_all(at).unwrap();
                    there
                });
                let gone = gone.into_inner();
                assert!(gone > 5 && steps - gone > 2, "{gone} of {steps}");
            });
        }
    });
}

fn goes_on(
    machine: &Machine,
    fetched: &Fetched,
    after: &str,
    moved: bool,
    before: &BTreeMap<String, String>,
    about: &str,
) {
    let installer = machine.installer(&fetched.list);
    // Until it is moved it is whole, and the others always are.
    let now = machine.picture();
    for (path, was) in before {
        if !moved || !is_below(path, EARLIER) {
            assert_eq!(now.get(path), Some(was), "{about}: {path}");
        }
    }
    if machine.at(BEGUN).exists() {
        let next = format!("Run remove-store {} again", earlier());
        let other = OTHER.rsplit('/').next().unwrap();
        for seen in [
            installer.install(&fetched.sources()).map(drop),
            installer.new_store(false, false).map(drop),
            installer.remove_store(other).map(drop),
        ] {
            let Err(Stop::Refused(why)) = seen else {
                panic!("{about}: {seen:?}");
            };
            assert!(why.concat().contains(&next), "{about}: {why:?}");
        }
        assert!(installer.stores().is_ok(), "{about}");
        if after == "remove-store" {
            installer.remove_store(earlier()).unwrap();
        }
    }
    if after == "uninstall" {
        // Only a part that is still there is named.
        let is_part = part(machine).is_some();
        let left = installer.uninstall(false, false).unwrap();
        let told = machine.read("told");
        assert_eq!(told.contains(&not_counted()), is_part, "{about}: {told}");
        assert_eq!(left.other, Vec::<String>::new(), "{about}");
        nothing_half_made(machine);
        // It finishes what was moved. What still has its name is kept data.
        assert_eq!(machine.at(EARLIER).exists(), !moved, "{about}");
        let now = machine.picture();
        for (path, was) in before.iter().filter(|(path, _)| is_below(path, OTHER)) {
            assert_eq!(now.get(path), Some(was), "{about}: {path}");
        }
        assert!(!moved || !now.keys().any(|path| is_below(path, EARLIER)));
    }
}

#[test]
fn after_a_failed_sync_the_removal_goes_on() {
    let fetched = fetched("old-bad");
    let ends = std::sync::Mutex::new(BTreeSet::new());
    let syncs = each_step(|bad| {
        let name = format!("old-bad-{bad}");
        let (made, at) = old_ones(&name, &fetched);
        let machine = Machine {
            bad: Some(bad),
            ..Machine::open(&at, None)
        };
        let how = why(machine.installer(&fetched.list).remove_store(earlier()));
        let there = machine.syncs.get() > bad;
        assert_eq!(how.contains("a bad disk"), there, "{name}: {how}");
        ends.lock()
            .unwrap()
            .insert(how.split(':').next().unwrap().to_owned());
        // If it is still there, the answer says so, and otherwise never.
        assert_eq!(
            how.contains("is still there"),
            made.at(EARLIER).exists(),
            "{name}: {how}"
        );
        let installer = made.installer(&fetched.list);
        if made.at(BEGUN).exists() {
            assert!(how.starts_with("stuck"), "{name}: {how}");
            installer.remove_store(earlier()).unwrap();
        } else if !made.at(EARLIER).exists() {
            // Nothing is left to do, so it says that it is done.
            assert!(how.starts_with("done"), "{name}: {how}");
        }
        installer.uninstall(true, false).unwrap();
        fs::remove_dir_all(at).unwrap();
        there
    });
    assert!(syncs > 5, "{syncs}");
    let ends = ends.into_inner().unwrap();
    assert_eq!(ends, ["done", "failed", "stuck"].map(str::to_owned).into());
}

/// The kill can come between the new name and its sync. If a power cut came later, a store
/// that is gone in part would have its old name again.
#[test]
fn the_new_name_is_synced_before_anything_of_the_store_goes() {
    let fetched = fetched("old-sync");
    for (command, bad) in [
        ("remove-store", 0),
        ("remove-store", 1),
        ("uninstall", 0),
        ("uninstall", 1),
    ] {
        for step in 0.. {
            let (made, at) = old_ones("old-sync", &fetched);
            assert!(killed(&at, &fetched, "remove-store", step));
            if made.at(EARLIER).exists() {
                continue;
            }
            let begun = Record::parse(&fs::read(made.at(BEGUN)).unwrap()).unwrap();
            let half = made.at(&format!("{PLACE}/.zcage-{}", begun.random));
            let before = size(&half);
            let machine = Machine {
                bad: Some(bad),
                ..Machine::open(&at, None)
            };
            let installer = machine.installer(&fetched.list);
            let stuck = match command {
                "uninstall" => matches!(installer.uninstall(false, false), Err(Stop::Stuck(_))),
                _ => matches!(installer.remove_store(earlier()), Err(Stop::Stuck(_))),
            };
            assert!(stuck && made.at(BEGUN).exists(), "{command} {bad}");
            assert_eq!(size(&half), before, "{command} {bad}");
            made.installer(&fetched.list)
                .remove_store(earlier())
                .unwrap();
            break;
        }
    }
}

/// Nothing behind a link changes, whenever somebody puts it there.
#[test]
fn a_swapped_folder_or_record_is_not_followed_in_a_removal() {
    let fetched = fetched("old-swap");
    std::thread::scope(|s| {
        for path in [PLACE_OF[1], EARLIER, BEGUN, INSTALLED] {
            let fetched = &fetched;
            spawn(s, move || {
                let swapped = AtomicUsize::new(0);
                each_step(|step| {
                    let last = path.rsplit('/').next().unwrap();
                    let about = format!("old-swap-{last}-{step}");
                    let (made, at) = old_ones(&about, fetched);
                    let strange = made.state.join("strange");
                    // It looks like the folder with the old stores, or like one of them.
                    for folder in ["", earlier()] {
                        fs::create_dir_all(strange.join(folder).join("audit")).unwrap();
                        fs::write(strange.join(folder).join("audit/store"), "strange").unwrap();
                    }
                    let machine = Machine {
                        swap: Some((step, path)),
                        ..Machine::open(&at, None)
                    };
                    let look = |at: &Path| Machine {
                        root: at.to_owned(),
                        ..Machine::open(at, None)
                    };
                    let before = look(&strange).marks();
                    let seen = machine.installer(&fetched.list).remove_store(earlier());
                    assert_eq!(look(&strange).marks(), before, "{about}: {seen:?}");
                    let away = machine.state.join("away");
                    if away.exists() {
                        swapped.fetch_add(1, Ordering::Relaxed);
                        // Right before it is moved, the link itself goes.
                        let _ = fs::remove_file(made.at(path));
                        fs::rename(away, made.at(path)).unwrap();
                    }
                    let installer = made.installer(&fetched.list);
                    if made.at(BEGUN).exists() {
                        installer.remove_store(earlier()).unwrap();
                    }
                    assert!(made.at(OTHER).exists(), "{about}");
                    installer.uninstall(true, false).unwrap();
                    let there = machine.step.get() > step;
                    fs::remove_dir_all(at).unwrap();
                    there
                });
                assert!(swapped.into_inner() > 1, "{path}");
            });
        }
    });
}

/// SEC-AUD-005: `install` begins no store beside a removal that did not finish, and names
/// the command that finishes it.
#[test]
fn install_begins_no_store_beside_an_unfinished_removal() {
    let fetched = fetched("old-install");
    let refused = |machine: &Machine| {
        // A call of `begin_store` would fail, and that is no refusal.
        machine.set("fails", "store");
        let before = machine.picture();
        let seen = machine.installer(&fetched.list).install(&fetched.sources());
        let Err(Stop::Refused(why)) = seen else {
            panic!("{seen:?}");
        };
        let next = format!("Run remove-store {} again", earlier());
        assert!(why.concat().contains(&next), "{why:?}");
        assert_eq!(machine.picture(), before, "{why:?}");
    };
    for step in 0.. {
        let (made, at) = old_ones("old-install", &fetched);
        assert!(killed(&at, &fetched, "remove-store", step));
        if !made.at(BEGUN).exists() {
            continue;
        }
        refused(&made);
        // With nothing but this beginning, the machine looks like a new one.
        let (bare, _) = Machine::new("old-install-bare");
        bare.make_folder(PLACE, (0, 0), 0o755);
        bare.put_right(BEGUN, &fs::read_to_string(made.at(BEGUN)).unwrap());
        refused(&bare);
        return;
    }
}

#[test]
fn only_the_name_of_an_old_store_is_taken() {
    let fetched = fetched("old-names");
    let (machine, _) = old_ones("old-names", &fetched);
    let installer = machine.installer(&fetched.list);
    let long = format!("{}0", earlier());
    let path = format!("../old/{}", earlier());
    let upper = earlier().to_uppercase();
    for name in [
        "",
        ".",
        "..",
        "/",
        "store",
        "in use",
        "../store",
        EARLIER,
        &path,
        &long,
        &upper,
        &earlier()[1..],
        "00112233445566778899aabbccddeef/",
        "notes",
    ] {
        let seen = why(installer.remove_store(name));
        assert!(
            seen.starts_with("refused") && seen.contains("no name of an old"),
            "{seen}"
        );
    }
    // It has the right form, and is nothing of ours.
    let name = "0123456789abcdef0123456789abcdef";
    let at = format!("{}/{name}", PLACE_OF[1]);
    assert!(why(installer.remove_store(name)).contains("there is no old store"));
    symlink(machine.at(PLACE_OF[0]), machine.at(&at)).unwrap();
    assert!(why(installer.remove_store(name)).contains("is something else"));
    fs::remove_file(machine.at(&at)).unwrap();
    fs::write(machine.at(&at), "a stranger's").unwrap();
    assert!(why(installer.remove_store(name)).contains("is something else"));
    fs::remove_file(machine.at(&at)).unwrap();
    machine.make_folder(&at, (7, 7), 0o755);
    assert!(why(installer.remove_store(name)).contains("has another owner"));
    machine.dress(&at, (0, 0), 0o777);
    assert!(why(installer.remove_store(name)).contains("has another mode"));
    // While another command works, nothing goes.
    let lock = File::open(machine.at(PLACE)).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    assert!(why(installer.remove_store(earlier())).contains("another command is working"));
    // A look needs no lock.
    assert_eq!(installer.stores().unwrap().len(), 4);
    drop(lock);
    let (machine, ..) = unfinished("old-names", &fetched, "uninstall");
    let seen = why(machine.installer(&fetched.list).remove_store(earlier()));
    assert!(seen.contains("Run uninstall first"), "{seen}");
}

/// A store that nobody can read can still be removed, and its size is known.
#[test]
fn a_store_that_cannot_be_read_is_named_and_can_go() {
    let fetched = fetched("old-broken");
    let audit = format!("{EARLIER}/audit");
    type Break<'a> = &'a dyn Fn(&Machine);
    let evidence = format!("{EARLIER}/evidence");
    let cases: [(&str, Break); 9] = [
        ("evidence is missing", &|m| {
            fs::remove_dir_all(m.at(&evidence)).unwrap();
        }),
        ("evidence has another mode", &|m| {
            let facts = fs::symlink_metadata(m.at(&evidence)).unwrap();
            let ids = m.owner(&m.at(&evidence), &facts);
            m.dress(&evidence, ids, 0o755);
        }),
        ("evidence is something else", &|m| {
            fs::remove_dir_all(m.at(&evidence)).unwrap();
            symlink(m.at("/var/lib/zcage/store/evidence"), m.at(&evidence)).unwrap();
        }),
        ("can't read it: 3", &|m| {
            fs::write(m.at(&format!("{audit}/store")), "damaged").unwrap();
        }),
        ("audit is missing", &|m| {
            fs::remove_dir_all(m.at(&audit)).unwrap()
        }),
        ("audit has another owner", &|m| {
            m.dress(&audit, (7, 7), 0o700)
        }),
        ("audit is something else", &|m| {
            fs::remove_dir_all(m.at(&audit)).unwrap();
            symlink(m.at("/var/lib/zcage/store/audit"), m.at(&audit)).unwrap();
        }),
        ("made up", &|m| m.set("fails", "ask about")),
        ("too long", &|m| m.set("says about", "nothing in time")),
    ];
    for (says, break_it) in cases {
        let (machine, _) = old_ones("old-broken", &fetched);
        break_it(&machine);
        let installer = machine.installer(&fetched.list);
        let bytes = size(&machine.at(EARLIER));
        let stores = installer.stores().unwrap();
        assert_eq!(stores[1].bytes, Ok(bytes), "{says}");
        let said = stores[1].to_string();
        assert!(
            said.contains("nobody can say") && said.contains(says),
            "{said}"
        );
        installer.remove_store(earlier()).unwrap();
        assert!(machine.read("told").contains(says));
        assert!(machine.at(FORMAT).exists() && machine.at(RECORDS).exists());
    }
    // A store in use that is broken doesn't hide the others.
    let (machine, _) = old_ones("old-broken", &fetched);
    fs::write(machine.at(RECORDS), "damaged").unwrap();
    let stores = machine.installer(&fetched.list).stores().unwrap();
    assert!(stores[0].inside.is_err() && stores[1].inside.is_ok());
}

/// The list is needed most when something is wrong.
#[test]
fn one_odd_store_does_not_hide_the_others() {
    let fetched = fetched("old-odd");
    let odd = "0123456789abcdef0123456789abcdef";
    let at = format!("{}/{odd}", PLACE_OF[1]);
    for what in INSTEAD {
        let (machine, _) = old_ones("old-odd", &fetched);
        put_instead(what, &machine.at(&at), &machine.at(PLACE_OF[0]));
        let installer = machine.installer(&fetched.list);
        let stores = installer.stores().unwrap();
        assert_eq!(stores.len(), 4, "{what}");
        for store in &stores {
            let is_odd = store.name.as_deref() == Some(odd);
            assert_eq!(store.bytes.is_err(), is_odd, "{what}: {store}");
            assert_eq!(store.inside.is_err(), is_odd, "{what}: {store}");
            assert_eq!(store.to_string().contains("its size is not known"), is_odd);
        }
        assert!(
            why(installer.remove_store(odd)).contains("is something else"),
            "{what}"
        );
    }
    // The one in use, and then the folder with the others.
    for (path, there) in [(PLACE_OF[0], 3), (PLACE_OF[1], 1)] {
        for what in ["missing", "a link", "a file"] {
            let (machine, _) = old_ones("old-odd", &fetched);
            let real = machine.state.join("real");
            fs::rename(machine.at(path), &real).unwrap();
            if what != "missing" {
                put_instead(what, &machine.at(path), &real);
            }
            let all = machine.installer(&fetched.list).all_stores().unwrap();
            assert_eq!(all.stores.len(), there, "{path} {what}: {all:?}");
            let old = path == PLACE_OF[1];
            assert_eq!(all.stores[0].bytes.is_ok(), old, "{path} {what}: {all:?}");
            assert!(all.stores[1..].iter().all(|store| store.inside.is_ok()));
            assert_eq!(
                all.more.is_some_and(|why| why.contains(path)),
                old,
                "{path} {what}"
            );
        }
    }
}

/// What nobody can look into would stop the removal in the middle.
#[test]
fn a_store_without_a_known_size_is_not_removed() {
    let fetched = fetched("old-closed");
    let (machine, _) = old_ones("old-closed", &fetched);
    let closed = machine.at(&format!("{EARLIER}/evidence/closed"));
    fs::create_dir(&closed).unwrap();
    fs::set_permissions(&closed, Permissions::from_mode(0o0)).unwrap();
    let installer = machine.installer(&fetched.list);
    if fs::read_dir(&closed).is_ok() {
        eprintln!("not checked: root can look into it all the same");
        return;
    }
    // Not by the rule for every case, because a picture can't look into it either.
    let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
    let stores = installer.0.stores().unwrap().stores;
    let known: Vec<bool> = stores.iter().map(|store| store.bytes.is_ok()).collect();
    assert_eq!(known, [true, false, true]);
    let seen = why(installer.0.remove_store(earlier()));
    assert!(seen.starts_with("refused"), "{seen}");
    assert!(closed.exists() && !machine.at(BEGUN).exists());
    fs::set_permissions(&closed, Permissions::from_mode(0o700)).unwrap();
    installer.0.remove_store(earlier()).unwrap();
}

/// An administrator removes `old` by hand after a kill. Everything still gets to its end.
#[test]
fn without_the_folder_of_old_stores_a_killed_command_is_finished() {
    let fetched = fetched("old-away");
    let clean = Machine::new("old-away").0.picture();
    for killed_one in ["remove-store", "new-store"] {
        for command in ["the same", "uninstall", "remove"] {
            let about = format!("{killed_one} {command}");
            let (machine, _) = moved("old-away", &fetched, killed_one);
            fs::remove_dir_all(machine.at(PLACE_OF[1])).unwrap();
            let commands = machine.installer(&fetched.list);
            match (command, killed_one) {
                ("the same", "remove-store") => drop(commands.remove_store(earlier()).unwrap()),
                // Then nobody knows where the old one is, and the answer says so.
                ("the same", _) => {
                    let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
                    machine.is_synced(&File::open(machine.at(BEGUN)).unwrap());
                    let done = commands.0.new_store(false, false).unwrap();
                    assert!(done.notes.concat().contains("is missing"), "{done:?}");
                    all_run(&machine);
                }
                _ => assert_eq!(
                    commands
                        .uninstall(command == "remove", false)
                        .unwrap()
                        .other,
                    [""; 0]
                ),
            }
            nothing_half_made(&machine);
            commands.uninstall(true, false).unwrap();
            assert_eq!(machine.picture(), clean, "{about}");
        }
        // Something else in its place stops it, and is named.
        for what in ["a link", "a file"] {
            let (machine, _) = moved("old-away", &fetched, killed_one);
            let real = machine.state.join("real");
            fs::rename(machine.at(PLACE_OF[1]), &real).unwrap();
            put_instead(what, &machine.at(PLACE_OF[1]), &real);
            let commands = machine.installer(&fetched.list);
            let Err(Stop::Stuck(why)) = commands.uninstall(true, false) else {
                panic!("{killed_one} {what}");
            };
            assert!(why.contains(PLACE_OF[1]), "{why}");
            fs::remove_file(machine.at(PLACE_OF[1])).unwrap();
            fs::rename(real, machine.at(PLACE_OF[1])).unwrap();
            commands.uninstall(true, false).unwrap();
            assert_eq!(machine.picture(), clean, "{killed_one} {what}");
        }
    }
}

/// Killed right after the old store got its new name.
fn moved(name: &str, fetched: &Fetched, command: &str) -> (Machine, PathBuf) {
    for step in 0.. {
        let (machine, at) = old_ones(name, fetched);
        assert!(killed(&at, fetched, command, step), "{command}");
        let new = fs::read_to_string(machine.at(FORMAT)).unwrap() == format('b');
        if new || !machine.at(EARLIER).exists() {
            return (machine, at);
        }
    }
    unreachable!()
}

#[test]
fn another_answer_about_a_store_is_not_understood() {
    let fetched = fetched("old-answers");
    let (machine, _) = old_ones("old-answers", &fetched);
    let installer = machine.installer(&fetched.list);
    for good in [
        "0 - - 0\n",
        "7 2026-01-31 2026-01-31 12\n",
        "1 2025-12-31 2026-01-01 0\n",
    ] {
        machine.set("says about", good);
        let stores = installer.stores().unwrap();
        assert!(stores[0].inside.is_ok(), "{good:?}: {stores:?}");
    }
    for bad in [
        "0 - - 0",
        "\n",
        "0 - -\n",
        "0 - - 0 0\n",
        "1 - - 0\n",
        "0 2026-01-01 2026-01-01 0\n",
        "1 2026-01-02 2026-01-01 0\n",
        "1 2026-13-01 2026-13-02 0\n",
        "1 2026-00-01 2026-01-01 0\n",
        "1 2026-01-32 2026-02-01 0\n",
        "1 2026-1-1 2026-1-2 0\n",
        "1 2026-01-01T 2026-01-02 0\n",
        "01 2026-01-01 2026-01-01 0\n",
        "+1 2026-01-01 2026-01-01 0\n",
        "-1 - - 0\n",
        "1 2026-01-01 2026-01-01 -\n",
        "1  2026-01-01 2026-01-01 0\n",
        "bytes",
        "more",
        "a signal",
    ] {
        machine.set("says about", bad);
        let stores = installer.stores().unwrap();
        assert!(
            stores.iter().all(|store| store.inside.is_err()),
            "{bad:?}: {stores:?}"
        );
    }
}

/// Until the swap, what is in `old` is the new store, and nobody should remove it by its
/// name.
#[test]
fn a_new_store_that_is_not_in_use_yet_is_not_listed() {
    let fetched = fetched("old-new");
    let seen = std::sync::Mutex::new(BTreeSet::new());
    each_step(|step| {
        let (machine, at) = old_ones(&format!("old-new-{step}"), &fetched);
        let there = killed(&at, &fetched, "new-store", step);
        let new = fs::read_to_string(machine.at(FORMAT)).unwrap() == format('b');
        let folders = fs::read_dir(machine.at(PLACE_OF[1])).unwrap().count();
        let stores = machine.installer(&fetched.list).stores().unwrap();
        assert_eq!(stores.len(), 3 + usize::from(new), "{step}: {stores:?}");
        seen.lock().unwrap().insert((new, folders));
        fs::remove_dir_all(at).unwrap();
        there
    });
    // Before it was there, with the new one, and with the old one in its place.
    assert_eq!(
        seen.into_inner().unwrap(),
        [(false, 2), (false, 3), (true, 3)].into()
    );
}

/// A `new-store` writes its new ID before it puts anything in `old`.
#[test]
fn a_folder_of_that_name_is_not_listed_before_there_is_a_new_id() {
    let fetched = fetched("old-early");
    for step in 5.. {
        let (machine, at) = old_ones("old-early", &fetched);
        assert!(killed(&at, &fetched, "new-store", step));
        let begun = fs::read(machine.at(BEGUN)).ok();
        let Some(begun) = begun.and_then(|text| Record::parse(&text).ok()) else {
            continue;
        };
        assert_eq!(begun.new, None);
        let path = format!("{}/{}", PLACE_OF[1], begun.random);
        machine.make_folder(&path, (0, 0), 0o755);
        // With an ID of its own, so that only the missing one in `begun` speaks for it.
        fs::create_dir(machine.at(&format!("{path}/audit"))).unwrap();
        fs::write(machine.at(&format!("{path}/audit/format")), format('c')).unwrap();
        let stores = machine.installer(&fetched.list).stores().unwrap();
        assert_eq!(stores.len(), 3, "{stores:?}");
        break;
    }
}

/// The store can't be moved, so the command is taken back and nothing is missing.
#[test]
fn a_store_that_cannot_be_moved_stays() {
    let fetched = fetched("old-fixed");
    let (machine, _) = old_ones("old-fixed", &fetched);
    let before = machine.picture();
    // After the command's own look, nobody can write in `old` any more.
    machine.set("fails", "to move");
    let _works = STARTING.read().unwrap_or_else(|e| e.into_inner());
    let seen = why(machine.installer(&fetched.list).0.remove_store(earlier()));
    let old = machine.at(PLACE_OF[1]);
    let root = fs::write(old.join("probe"), "").is_ok();
    fs::set_permissions(&old, Permissions::from_mode(0o755)).unwrap();
    if root {
        eprintln!("not checked: root can write there all the same");
        return;
    }
    assert!(
        seen.starts_with("failed") && seen.contains("is still there"),
        "{seen}"
    );
    assert_eq!(machine.picture(), before);
}

/// If both names are there, nobody can say which of them was meant.
#[test]
fn a_store_that_is_there_again_stays() {
    let fetched = fetched("old-again");
    for step in 0.. {
        let (machine, at) = old_ones("old-again", &fetched);
        assert!(killed(&at, &fetched, "remove-store", step));
        if machine.at(EARLIER).exists() {
            continue;
        }
        fs::create_dir(machine.at(EARLIER)).unwrap();
        fs::write(machine.at(&format!("{EARLIER}/copy")), "put back").unwrap();
        let installer = machine.installer(&fetched.list);
        let seen = why(installer.remove_store(earlier()));
        assert!(
            seen.starts_with("stuck") && machine.at(BEGUN).exists(),
            "{seen}"
        );
        let copy = machine.at(&format!("{EARLIER}/copy"));
        assert_eq!(fs::read_to_string(copy).unwrap(), "put back");
        fs::rename(machine.at(EARLIER), machine.state.join("copy")).unwrap();
        installer.remove_store(earlier()).unwrap();
        return;
    }
}

#[test]
fn the_record_of_a_removal_has_only_the_name() {
    let first = format!(
        "zcage-install 2 remove-store {NUMBER} {} {} {}",
        "0".repeat(32),
        "1".repeat(64),
        "2".repeat(64)
    );
    let old = format!("old {}", earlier());
    let good = format!("{first}\n{old}\n");
    let record = Record::parse(good.as_bytes()).unwrap();
    assert_eq!(record.old.as_deref(), Some(earlier()));
    assert_eq!(record.text(), good);
    for bad in [
        format!("{first}\n"),
        // The last line was cut short.
        format!("{first}\n{old}"),
        format!("{first}\n{old}\n{old}\n"),
        format!("{first}\nold ../store\n"),
        format!("{first}\nnew {}\n", earlier()),
        format!("{first}\n{old}\nmake path /etc/zcage\n"),
        format!(
            "{}\n{old}\n",
            first.replacen("remove-store", "new-store", 1)
        ),
        format!("{}\n{old}\n", first.replacen("remove-store", "remove", 1)),
        format!("{}\n{old}\n", first.replacen(&"2".repeat(64), "none", 1)),
    ] {
        assert!(Record::parse(bad.as_bytes()).is_err(), "{bad}");
    }
}

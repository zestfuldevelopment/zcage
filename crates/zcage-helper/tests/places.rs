//! SEC-RES-002, SEC-RES-004: each member has an equal part of the launches and of the
//! memory, whatever the others do, and helpers that ask at the same time never give away
//! more than there is. The folders here are ordinary ones, and nothing needs root.
#![cfg(target_os = "linux")]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Barrier;
use std::thread::{scope, sleep};
use std::time::{Duration, Instant};
use zcage_helper::launch_file::Name;
use zcage_helper::order::CAPS;
use zcage_helper::places::{Held, OF_ONE, Places, SLOTS, Shares, needs};
use zcage_protocol::message::{Limits, Reason};
use zcage_protocol::setting;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

fn shares(members: u32) -> Shares {
    Shares {
        members,
        launches: 64,
        memory: 8 * GIB,
        largest: needs(&CAPS, 4096),
    }
}

fn example() -> Limits {
    Limits {
        cpu_thousandths: 1000,
        memory_bytes: 512 * MIB,
        processes: 64,
        scratch_bytes: 64 * MIB,
        wall_ms: 60_000,
        input_bytes: 16 * MIB,
        input_entries: 1000,
    }
}

fn name(user: u32, request_id: u128) -> Name {
    Name { user, request_id }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// SEC-CFG-002: the settings of the machine give the same parts as the page.
#[test]
fn the_settings_say_how_much_there_is() {
    let normal = setting::Limits::NORMAL;
    assert_eq!(Shares::of(&normal, 3, 16 * GIB, 4096), shares(3));
    let own = setting::Limits {
        launches: 5,
        memory_bytes: Some(3 * GIB),
        ..normal
    };
    let of = |own: &setting::Limits, page| Shares::of(own, 2, 16 * GIB, page);
    assert_eq!(
        (of(&own, 4096).launches, of(&own, 4096).memory),
        (5, 3 * GIB)
    );
    assert_eq!(of(&own, 65536).largest, needs(&CAPS, 65536));
    // Never more than the machine has, whatever the setting says.
    let more = setting::Limits {
        memory_bytes: Some(17 * GIB),
        ..normal
    };
    assert_eq!(of(&more, 4096).memory, 16 * GIB);
}

/// SEC-CFG-002: without settings that can be used, nobody knows how much there is.
#[test]
fn no_default_takes_the_place_of_a_bad_setting() {
    let folder = common::folder("places-settings");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    let (file, proc) = (folder.join("limits.json"), folder.join("proc"));
    let us = rustix::process::geteuid().as_raw();
    let read = |owner| Shares::read(&file, owner, &proc, 3);
    let refused = |what: &str| {
        let why = read(us).unwrap_err();
        assert!(why.contains(what), "{why}");
    };
    fs::create_dir(&proc).unwrap();
    fs::write(proc.join("meminfo"), "MemTotal: 16777216 kB\n").unwrap();
    refused("limits.json: not there");

    let normal = setting::Limits::NORMAL;
    fs::write(&file, normal.text()).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let page = rustix::param::page_size() as u64;
    assert_eq!(read(us), Ok(Shares::of(&normal, 3, 16 * GIB, page)));
    // It has to be root's, or here the test's own.
    assert!(read(us + 1).is_err());

    for bad in ["", "{}", "{\"format\": 1, \"launches\": 64}"] {
        fs::write(&file, bad).unwrap();
        refused("limits.json: not understood");
    }
    fs::write(&file, normal.text()).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
    refused("limits.json: somebody else could change it");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

    // Also with a setting for the memory, which could promise more than there is.
    let own = setting::Limits {
        memory_bytes: Some(GIB),
        ..normal
    };
    for limits in [normal, own] {
        fs::write(&file, limits.text()).unwrap();
        fs::write(proc.join("meminfo"), "MemFree: 1 kB\n").unwrap();
        refused("the machine's memory cannot be read");
    }
}

/// The numbers of the design's page.
#[test]
fn the_parts_are_as_published() {
    for (members, most) in [(0, 16), (1, 16), (4, 16), (5, 12), (8, 8), (64, 1), (65, 1)] {
        assert_eq!(shares(members).launches_of_one(), most, "{members}");
    }
    // Half of 16 GiB, less 64 MiB for the questions of each member.
    assert_eq!(shares(1).memory_of_one(), 8 * GIB - 64 * MIB);
    assert_eq!(shares(4).memory_of_one(), (8 * GIB - 256 * MIB) / 4);
    // Questions never get more than a quarter.
    assert_eq!(shares(64).memory_of_one(), 6 * GIB / 64);

    let needs = needs(&example(), 4096);
    assert!((585 * MIB..600 * MIB).contains(&needs), "{needs}");
    for (members, wanted) in [(1, 13), (4, 3)] {
        assert_eq!(fill(&shares(members), needs, &mut World::new(), 1), wanted);
    }
}

/// What is set aside is never less than what the groups of a launch may use.
#[test]
fn nothing_that_an_order_may_ask_for_is_left_out() {
    let most = needs(&CAPS, 4096);
    assert!(most > CAPS.memory_bytes + CAPS.input_bytes + u64::from(CAPS.input_entries) * 4096);
    let mut one_more = example();
    one_more.input_entries += 1;
    assert!(needs(&one_more, 4096) >= needs(&example(), 4096) + 2 * 4096);
    one_more.input_bytes += 4096;
    assert!(needs(&one_more, 4096) >= needs(&example(), 4096) + 3 * 4096);
}

type World = BTreeMap<u32, Held>;

fn all(world: &World) -> Held {
    let sum = |sum: Held, one: &Held| Held {
        launches: sum.launches + one.launches,
        memory: sum.memory + one.memory,
    };
    world.values().fold(Held::default(), sum)
}

fn start(shares: &Shares, needs: u64, world: &mut World, user: u32) -> Result<(), Reason> {
    let theirs = world.get(&user).copied().unwrap_or_default();
    shares.allow(needs, theirs, all(world))?;
    let held = world.entry(user).or_default();
    held.launches += 1;
    held.memory += needs;
    Ok(())
}

/// Starts as much as `user` can, and says how many that were.
fn fill(shares: &Shares, needs: u64, world: &mut World, user: u32) -> u32 {
    (0..)
        .find(|_| start(shares, needs, world, user).is_err())
        .unwrap()
}

/// **The promise:** all others start all they can, and the last one still gets their whole
/// part. For every size of a group whose parts add up, and for launches of any size.
#[test]
fn nobody_can_take_what_belongs_to_another() {
    let mut tried = 0;
    for (members, memory) in (1..=64).flat_map(|m| [8, 32, 128].map(|g| (m, g * GIB))) {
        let shares = Shares {
            memory,
            ..shares(members)
        };
        if !shares.add_up() {
            continue;
        }
        for needs in [1, 60 * MIB, 90 * MIB, 700 * MIB, shares.largest] {
            let alone = fill(&shares, needs, &mut World::new(), 1);
            assert!((1..=OF_ONE).contains(&alone));
            let mut world = World::new();
            for other in 2..=members {
                // The large ones first, and also some that no order can ask for.
                for size in [7 * GIB, shares.largest, 700 * MIB, 90 * MIB, needs, 1] {
                    fill(&shares, size, &mut world, other);
                }
            }
            let last = fill(&shares, needs, &mut world, 1);
            assert_eq!(last, alone, "{members}, {memory}, {needs}");
            let all = all(&world);
            assert!(all.launches <= shares.launches && all.memory <= shares.memory);
            tried += 1;
        }
    }
    assert!(tried > 300, "{tried}");
}

/// Where it ends: `check` has to say so there.
#[test]
fn small_parts_are_known_as_such() {
    let of = |members, memory| Shares {
        memory,
        ..shares(members)
    };
    assert!(of(1, 2 * GIB).add_up() && of(5, 8 * GIB).add_up());
    assert!(!of(8, 8 * GIB).add_up() && of(8, 12 * GIB).add_up());
    assert!(of(64, 128 * GIB).add_up() && !of(65, 1 << 40).add_up());
    // As published: 2.5 GiB of the machine's memory for each, and half of it is shared.
    for members in 1..=64 {
        let half = u64::from(members) * 5 * GIB / 4;
        assert!(!of(members, half - half / 20).add_up() && of(members, half + half / 100).add_up());
    }
    // And it is not said for nothing: here the eighth finds no room.
    let (eight, mut world) = (of(8, 8 * GIB), World::new());
    let started = (1..=8).filter(|u| start(&eight, eight.largest, &mut world, *u).is_ok());
    assert!(started.count() < 8);
}

/// Where the parts are smaller than a launch, each may still have one while there is room.
/// The totals hold there too.
#[test]
fn small_parts_still_let_one_launch_start_and_never_pass_the_total() {
    let shares = shares(100);
    let mut full = World::new();
    let mut started = 0;
    for user in 1..=100 {
        match start(&shares, 500 * MIB, &mut full, user) {
            Ok(()) => started += 1,
            Err(why) => assert_eq!(why, Reason::Busy, "others are in the way"),
        }
    }
    assert_eq!(started, 6 * GIB / (500 * MIB));
    // Only one, even if there is room for more.
    let two = Shares {
        members: 2,
        memory: 2 * GIB,
        ..shares
    };
    let mut world = World::new();
    assert_eq!(start(&two, 1000 * MIB, &mut world, 1), Ok(()));
    let more = start(&two, 100 * MIB, &mut world, 1);
    assert_eq!(more, Err(Reason::NoMemoryLeft));
    assert_eq!(start(&two, 800 * MIB, &mut world, 2), Ok(()));
    assert_eq!(
        start(&shares, 1, &mut full, 1),
        Err(Reason::TooManyLaunches)
    );
    // More than there is for anybody is no question of others.
    let huge = start(&shares, 7 * GIB, &mut World::new(), 1);
    assert_eq!(huge, Err(Reason::NoMemoryLeft));
    let more = start(&shares, u64::MAX, &mut full, 200);
    assert_eq!(more, Err(Reason::NoMemoryLeft));
}

/// Somebody joins, so the parts get smaller than what others have already.
#[test]
fn after_the_group_changed_nothing_new_goes_over_the_new_part() {
    let mut world = World::new();
    assert_eq!(fill(&shares(1), 100 * MIB, &mut world, 1), OF_ONE);
    let eight = shares(8);
    assert_eq!(
        start(&eight, 1, &mut world, 1),
        Err(Reason::TooManyLaunches)
    );
    assert_eq!(fill(&eight, 100 * MIB, &mut world, 2), 8);
    for user in 3..=8 {
        fill(&eight, 100 * MIB, &mut world, user);
    }
    let all = all(&world);
    assert!(all.launches <= 64 && all.memory <= 8 * GIB, "{all:?}");
    let last = start(&eight, 100 * MIB, &mut world, 9);
    assert_eq!(last, Err(Reason::Busy), "a ninth finds others in the way");
}

#[test]
fn a_slot_counts_until_its_own_launch_gives_it_back() {
    let folder = common::folder("places-one");
    let mut places = Places::open(&folder).unwrap();
    let one = Shares {
        members: 1,
        launches: 1,
        memory: GIB,
        largest: MIB,
    };
    let first = name(1000, 7);
    let free = places.find(first, MIB, &one, soon()).unwrap();
    // Nothing is there before the launch's file has the number.
    assert_eq!((free.number(), count(&folder)), (7, 0));
    drop(free);
    let slot = places
        .find(first, MIB, &one, soon())
        .unwrap()
        .take()
        .unwrap();
    let target = fs::read_link(folder.join("7")).unwrap();
    let wanted = format!("{}:{MIB}", first.text());
    assert_eq!(target.to_str(), Some(wanted.as_str()));

    // The first helper lives on with its folder open, and holds up nobody.
    let mut others = Places::open(&folder).unwrap();
    let full = others.find(name(1000, 8), MIB, &one, soon()).unwrap_err();
    assert_eq!(full, Reason::TooManyLaunches);

    let second = name(1000, 7 + u128::from(SLOTS));
    let full = places.find(second, MIB, &one, soon()).unwrap_err();
    assert_eq!(full, Reason::TooManyLaunches);
    for other in [second, name(1001, 7)] {
        places.give_back(slot, other).unwrap();
        assert_eq!(count(&folder), 1, "it was not theirs");
    }
    places.give_back(slot, first).unwrap();
    // Again, as after a crash.
    places.give_back(slot, first).unwrap();
    assert_eq!(count(&folder), 0);

    // Its number is taken by somebody else now, so the next one gets another.
    let two = Shares {
        launches: 2,
        members: 2,
        ..one
    };
    let slot = places.find(first, MIB, &two, soon()).unwrap().take();
    assert_eq!(slot.unwrap(), 7);
    let theirs = name(1001, 7);
    let slot = places.find(theirs, MIB, &two, soon()).unwrap().take();
    assert_eq!(slot.unwrap(), 8);
    places.give_back(7, theirs).unwrap();
    assert_eq!(count(&folder), 2);
}

fn count(folder: &Path) -> usize {
    fs::read_dir(folder).unwrap().count()
}

#[test]
fn what_cannot_be_read_could_be_a_launch_so_nothing_starts() {
    let find = |folder: &Path| {
        let mut places = Places::open(folder).unwrap();
        let found = places.find(name(1, 1), 1, &shares(1), soon());
        found.map(|free| free.number())
    };
    let good = format!("{}:5", name(2, 2).text());
    for (slot, target) in [
        ("5", "nonsense"),
        ("5", name(2, 2).text().as_str()),
        ("5", format!("{good}x").as_str()),
        ("5", format!("0{good}").as_str()),
        ("05", &good),
        ("1024", &good),
        ("x", &good),
    ] {
        let folder = common::folder("places-odd");
        symlink(target, folder.join(slot)).unwrap();
        assert_eq!(find(&folder), Err(Reason::HostFailure), "{slot}: {target}");
        fs::remove_file(folder.join(slot)).unwrap();
        symlink(&good, folder.join("5")).unwrap();
        assert_eq!(find(&folder), Ok(1));
        // A file is no slot.
        fs::write(folder.join("6"), "").unwrap();
        assert_eq!(find(&folder), Err(Reason::HostFailure));
    }

    // Every number is taken, although the parts would allow more.
    let folder = common::folder("places-full");
    for slot in 0..SLOTS {
        let theirs = name(u32::from(slot) + 10, 1).text();
        symlink(format!("{theirs}:0"), folder.join(slot.to_string())).unwrap();
    }
    let many = Shares {
        launches: 5000,
        ..shares(1)
    };
    let mut places = Places::open(&folder).unwrap();
    let none = places.find(name(1, 1), 1, &many, soon()).unwrap_err();
    assert_eq!(none, Reason::NoIdentity);
}

/// 100 at once, of 5 members, for 64 places with 12 for each.
#[test]
fn a_hundred_at_once_never_get_more_than_there_is() {
    let folder = common::folder("places-many");
    let begin = Barrier::new(100);
    let answers: Vec<Result<u16, Reason>> = scope(|scope| {
        let one = |n: u32| {
            let (folder, begin) = (&folder, &begin);
            move || {
                // A folder of its own, as a helper has.
                let mut places = Places::open(folder).unwrap();
                let name = name(n % 5, (n * 7).into());
                begin.wait();
                let free = places.find(name, 10 * MIB, &shares(5), soon())?;
                // As if the launch's file were written now.
                sleep(Duration::from_millis(1));
                Ok(free.take().unwrap())
            }
        };
        let all: Vec<_> = (0..100).map(|n| scope.spawn(one(n))).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let mut slots: Vec<u16> = answers.iter().filter_map(|a| a.ok()).collect();
    let why = answers.iter().filter_map(|a| a.err());
    assert!(why.into_iter().all(|why| why == Reason::TooManyLaunches));
    assert_eq!(slots.len(), 60);
    slots.sort_unstable();
    slots.dedup();
    assert_eq!((slots.len(), count(&folder)), (60, 60));
    for user in 0..5 {
        let links = fs::read_dir(&folder).unwrap().flatten();
        let targets = links.map(|e| fs::read_link(e.path()).unwrap());
        let theirs = format!("{user}-");
        let held = targets.filter(|t| t.to_str().unwrap().starts_with(&theirs));
        assert_eq!(held.count(), 12, "{user}");
    }
}

/// A helper that dies between the lock and the slot holds up nobody.
#[test]
fn the_lock_of_a_killed_helper_is_free() {
    if let Some(folder) = std::env::var_os("ZCAGE_HOLD") {
        let mut places = Places::open(Path::new(&folder)).unwrap();
        let _free = places.find(name(1, 1), 1, &shares(1), soon()).unwrap();
        println!("it has the lock");
        sleep(Duration::from_secs(60));
        return;
    }
    let folder = common::folder("places-killed");
    let mut other = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "the_lock_of_a_killed_helper_is_free",
            "--nocapture",
        ])
        .env("ZCAGE_HOLD", &folder)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(other.stdout.take().unwrap()).lines();
    assert!(
        lines
            .map_while(Result::ok)
            .any(|l| l.contains("it has the lock"))
    );

    let mut places = Places::open(&folder).unwrap();
    let short = Duration::from_millis(100);
    let since = Instant::now();
    let busy = places.find(name(2, 2), 1, &shares(1), since + short);
    assert_eq!(busy.unwrap_err(), Reason::Busy);
    assert!(since.elapsed() >= short && since.elapsed() < short * 20);
    // A slot can be given back meanwhile.
    places.give_back(1, name(1, 1)).unwrap();

    other.kill().unwrap();
    other.wait().unwrap();
    let free = places.find(name(2, 2), 1, &shares(1), soon()).unwrap();
    assert_eq!(free.take().unwrap(), 2);
}

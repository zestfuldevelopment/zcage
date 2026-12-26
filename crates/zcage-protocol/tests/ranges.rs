//! SEC-ISO-005, SEC-AUTH-002: which numbers tasks may run as, and which numbers may
//! never ask. All lists here are made up.

use zcage_protocol::members::{Accounts, Caller, Refused, may_ask};
use zcage_protocol::ranges::{Block, IDS, Lists, Wrong};

const USERS: &str = "root:x:0:0::/:/bin/sh\nann:x:1000:1000::/:/bin/sh\n\
    zcage-audit:x:990:990::/:/bin/sh\nzcage-tasks:x:989:988::/:/bin/sh\n\
    nobody:x:65534:65534::/:/bin/sh\n";
const GROUPS: &str = "root:x:0:\nzcage:x:985:ann\nnogroup:x:65534:\n";

/// Good lists: a range for the tasks between those of two users.
fn good() -> Lists {
    Lists {
        users: USERS.to_owned(),
        groups: GROUPS.to_owned(),
        subuid: "ann:100000:65536\nzcage-tasks:165536:3072\nbob:168608:65536\n".to_owned(),
        subgid: "zcage-tasks:300000:3072\n".to_owned(),
    }
}

/// The range of user IDs, if the tasks' lines in `subuid` are `ranges`.
fn users(ranges: &str) -> Result<Block, Wrong> {
    let lists = Lists {
        subuid: ranges.to_owned(),
        ..good()
    };
    lists.user_range()
}

#[test]
fn each_kind_of_range_has_its_own_numbers() {
    assert_eq!(IDS, 3072);
    let lists = good();
    let (users, groups) = (lists.user_range().unwrap(), lists.group_range().unwrap());
    assert_eq!(users.slot(0), Some([165_536, 165_537, 165_538]));
    assert_eq!(groups.slot(0), Some([300_000, 300_001, 300_002]));
    // The last slot ends with the last number of the range, and there is no other.
    assert_eq!(users.slot(1023), Some([168_605, 168_606, 168_607]));
    assert_eq!(users.slot(1024), None);
    assert_eq!(users.slot(u16::MAX), None);
    // By the account's number too, and with lines that say nothing.
    let by_number = "# zcage-tasks:1:1\n\n989:165536:3072\n";
    assert_eq!(self::users(by_number), Ok(users));
}

/// The highest range there can be: its last number is the last one that is anybody's.
#[test]
fn no_slot_goes_past_the_last_number() {
    let last = u32::MAX - IDS;
    let block = users(&format!("zcage-tasks:{last}:3072\n")).unwrap();
    assert_eq!(block.slot(1023).map(|s| s[2]), Some(u32::MAX - 1));
    // One further and it has the number that stands for nobody.
    let one_more = format!("zcage-tasks:{}:3072\n", last + 1);
    assert_eq!(users(&one_more), Err(Wrong::Overlapping));
    // Two further and it ends past the last number.
    let two_more = format!("zcage-tasks:{}:3072\n", last + 2);
    assert_eq!(users(&two_more), Err(Wrong::Unclear));
}

#[test]
fn a_range_that_is_not_there_is_of_another_size_or_is_there_twice_is_refused() {
    for (ranges, wrong) in [
        ("", Wrong::Missing),
        ("ann:100000:65536\n", Wrong::Missing),
        // Another account whose name only begins or ends like it, and another number.
        (
            "zcage-tasks2:1:3072\nmy-zcage-tasks:5000:3072\n988:10000:3072\n",
            Wrong::Missing,
        ),
        ("zcage-tasks:165536:3071\n", Wrong::WrongSize),
        ("zcage-tasks:165536:3073\n", Wrong::WrongSize),
        ("zcage-tasks:165536:0\n", Wrong::WrongSize),
        (
            "zcage-tasks:165536:3072\nzcage-tasks:300000:3072\n",
            Wrong::Doubled,
        ),
        // Once by name and once by number, and one of none.
        ("zcage-tasks:165536:3072\n989:300000:3072\n", Wrong::Doubled),
        (
            "zcage-tasks:165536:3072\nzcage-tasks:300000:0\n",
            Wrong::Doubled,
        ),
    ] {
        assert_eq!(users(ranges), Err(wrong), "{ranges:?}");
    }
}

/// Also a line about somebody else: what it gives is not known.
#[test]
fn a_line_that_is_not_understood_refuses() {
    let good = "zcage-tasks:165536:3072\n";
    for line in [
        "zcage-tasks:165536:",
        "zcage-tasks:x",
        "zcage-tasks::3072",
        "zcage-tasks:-1:3072",
        "zcage-tasks:4294967295:3072",
        "zcage-tasks:400000:3072:1",
        "ann:100000",
        "ann:100000:x",
        "ann:4294967295:2",
    ] {
        assert_eq!(
            users(&format!("{good}{line}\n")),
            Err(Wrong::Unclear),
            "{line:?}"
        );
    }
}

#[test]
fn a_range_with_a_number_of_somebody_else_is_refused() {
    let tasks = "zcage-tasks:165536:3072\n";
    // Ranges that share one number at either end, lie inside or lie around.
    for other in [
        "bob:162465:3072",
        "bob:168607:3072",
        "bob:166000:1",
        "bob:100000:100000",
    ] {
        let got = users(&format!("{tasks}{other}\n"));
        assert_eq!(got, Err(Wrong::Overlapping), "{other}");
    }
    // Next to it on both sides, and a range of none inside it.
    let beside = "bob:162464:3072\ncat:168608:3072\ndan:166000:0\n";
    assert!(users(&format!("{tasks}{beside}")).is_ok());

    // A user's number, their first group, or a group, at either end of the range.
    for number in [165_536, 168_607] {
        for (users, groups) in [
            (format!("eve:x:{number}:1000::/:/bin/sh\n"), String::new()),
            (format!("eve:x:1002:{number}::/:/bin/sh\n"), String::new()),
            (String::new(), format!("big:x:{number}:\n")),
            // A line that the system reads although it is short.
            (format!("eve:x:{number}:1000\n"), String::new()),
        ] {
            let mut lists = good();
            lists.users += &users;
            lists.groups += &groups;
            let both = (lists.user_range(), lists.group_range());
            assert_eq!(both.0, Err(Wrong::Overlapping), "{users:?} {groups:?}");
            // The range of group IDs is elsewhere.
            assert!(both.1.is_ok(), "{users:?} {groups:?}");
            lists.subgid = tasks.to_owned();
            assert_eq!(lists.group_range(), Err(Wrong::Overlapping));
        }
    }
}

/// Numbers that a hand could give although nobody may have them.
#[test]
fn a_range_with_root_nobody_or_an_account_of_zcage_is_refused() {
    // Without any account, so that only the numbers themselves are in the way.
    let bare = |ranges: &str| {
        let lists = Lists {
            subuid: ranges.to_owned(),
            ..Lists::default()
        };
        lists.user_range().map(|_| ())
    };
    for first in [0, 65534 - 3071, 65535, u32::MAX - 3071] {
        let ranges = format!("zcage-tasks:{first}:3072\n");
        assert_eq!(bare(&ranges), Err(Wrong::Overlapping), "{first}");
    }
    assert_eq!(bare("zcage-tasks:1:3072\n"), Ok(()));
    assert_eq!(bare("zcage-tasks:65536:3072\n"), Ok(()));
    // The collector's account and the tasks' own are accounts like any other.
    for first in [990, 989] {
        let ranges = format!("zcage-tasks:{first}:3072\n");
        assert_eq!(users(&ranges), Err(Wrong::Overlapping), "{first}");
    }
}

/// Whoever has a number that any line of the tasks' account gives, never asks. That is
/// so also if no launch may use the range.
#[test]
fn every_number_that_the_tasks_have_is_refused_by_number() {
    let lists = Lists {
        // Two, one by number and one too long, and one that ends past the last number.
        subuid: "zcage-tasks:165536:3072\n989:200000:2\nzcage-tasks:4294967000:3072\n".to_owned(),
        subgid: "zcage-tasks:300000:10:junk\n".to_owned(),
        ..good()
    };
    assert!(lists.user_range().is_err() && lists.group_range().is_err());
    let reserved = lists.reserved();
    let held = |number: u32| reserved.iter().any(|range| range.contains(&number));
    for number in [
        165_536,
        168_607,
        200_000,
        200_001,
        300_000,
        300_009,
        u32::MAX,
        // zcage's own accounts, user and group.
        990,
        989,
        988,
    ] {
        assert!(held(number), "{number}");
    }
    for number in [1000, 165_535, 168_608, 200_002, 300_010] {
        assert!(!held(number), "{number}");
    }

    let accounts: Accounts = lists.accounts(&reserved);
    let asks = |user, group| may_ask(Caller { user, group }, &accounts);
    assert_eq!(asks(1000, 1000), Ok(()));
    assert_eq!(asks(200_001, 1000), Err(Refused::Reserved));
    assert_eq!(asks(1000, 300_005), Err(Refused::Reserved));
    assert_eq!(asks(989, 1000), Err(Refused::Reserved));
}

#[cfg(unix)]
mod read {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;

    fn folder(name: &str) -> (PathBuf, u32) {
        let folder = std::env::temp_dir().join(format!("zc-lists-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
        let owner = fs::metadata(&folder).unwrap().uid();
        (folder, owner)
    }

    fn write(file: &std::path::Path, text: &str) {
        fs::write(file, text).unwrap();
        fs::set_permissions(file, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn four_files_are_read_and_the_two_of_ranges_may_be_absent() {
        let (etc, owner) = folder("there");
        let all = good();
        write(&etc.join("passwd"), &all.users);
        write(&etc.join("group"), &all.groups);
        let without = Lists::read(&etc, owner).unwrap();
        assert_eq!(without.user_range(), Err(Wrong::Missing));
        write(&etc.join("subuid"), &all.subuid);
        write(&etc.join("subgid"), &all.subgid);
        assert_eq!(Lists::read(&etc, owner).unwrap(), all);
        // Without a list of accounts nobody is anybody.
        for name in ["passwd", "group"] {
            let file = etc.join(name);
            fs::rename(&file, etc.join("away")).unwrap();
            assert!(Lists::read(&etc, owner).is_err(), "{name}");
            fs::rename(etc.join("away"), &file).unwrap();
        }
        fs::remove_dir_all(&etc).unwrap();
    }

    /// SEC-AUTH-002: nothing that somebody else could have written decides anything.
    #[test]
    fn what_somebody_else_could_change_is_not_read() {
        let (etc, owner) = folder("others");
        let all = good();
        let names = ["passwd", "group", "subuid", "subgid"];
        let fresh = || {
            for name in names {
                let _ = fs::remove_file(etc.join(name));
                let _ = fs::remove_dir(etc.join(name));
                write(&etc.join(name), &all.users);
            }
        };
        let refused = || Lists::read(&etc, owner).unwrap_err().to_string();
        for name in names {
            fresh();
            assert!(Lists::read(&etc, owner).is_ok());
            let file = etc.join(name);
            for mode in [0o664, 0o646] {
                fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
                assert!(refused().contains(name), "{name} {mode:o}: {}", refused());
            }
            fs::remove_file(&file).unwrap();
            write(&etc.join("other"), "");
            symlink(etc.join("other"), &file).unwrap();
            assert!(refused().contains(name), "{name} as a link");
            fs::remove_file(&file).unwrap();
            fs::create_dir(&file).unwrap();
            assert!(refused().contains(name), "{name} as a folder");
        }
        fresh();
        fs::set_permissions(&etc, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(refused().contains("folder"), "{}", refused());
        fs::set_permissions(&etc, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Lists::read(&etc, owner + 1).is_err(), "somebody else's");
        fs::remove_dir_all(&etc).unwrap();
    }
}

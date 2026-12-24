//! SEC-AUTH-002: who may ask the helper. Every identity here is made up.
#![cfg(target_os = "linux")]

use std::os::unix::net::UnixStream;
use zcage_helper::caller::{self, Accounts, Caller, Refused, may_ask, may_ask_at};
use zcage_helper::caller::{members, numbers_of};

const USERS: &str = "\
root:x:0:0:root:/root:/bin/bash
second-root:x:0:0::/root:/bin/bash
nobody:x:65534:65534::/:/usr/sbin/nologin
zcage-audit:x:990:990::/:/usr/sbin/nologin
ann:x:1000:1000:Ann,,,:/home/ann:/bin/bash
bob:x:1001:1001::/home/bob:/bin/bash
carl:x:1002:985::/home/carl:/bin/bash
twin-a:x:1003:1003::/:/bin/sh
twin-b:x:1003:1003::/:/bin/sh
short:x:1004:1004
+far:x:1005:1005:::
annette:x:1006:1006::/:/bin/sh
task:x:200001:200001::/:/bin/sh
";
const GROUPS: &str = "\
root:x:0:root,ann
zcage:x:985:root,second-root,nobody,zcage-audit,ann,twin-a,twin-b,short,far,task,gone
zcage-old:x:986:bob
bob:x:1001:
";

fn asks(user: u32, group: u32, users: &str, groups: &str) -> &'static str {
    let accounts = Accounts {
        users,
        groups,
        reserved: &[990..=990, 200_000..=203_071],
    };
    may_ask(Caller { user, group }, &accounts).map_or_else(|refused| refused.name(), |()| "yes")
}

/// The collector's own numbers are looked up, because the system hands them out.
#[test]
fn the_numbers_of_an_account_are_its_user_and_its_group() {
    let users = USERS.replace("zcage-audit:x:990:990", "zcage-audit:x:990:991");
    assert_eq!(numbers_of("zcage-audit", &users), [990..=990, 991..=991]);
    assert_eq!(numbers_of("zcage-aud", &users), []);
    assert_eq!(numbers_of("short", &users), []);
}

/// One name that this computer cannot resolve takes the socket away from nobody else.
#[test]
fn a_member_who_cannot_be_resolved_is_left_out_by_name() {
    let accounts = Accounts {
        users: USERS,
        groups: GROUPS,
        reserved: &[990..=990, 200_000..=203_071],
    };
    let all = members(&accounts).unwrap();
    assert_eq!(all.users, [1000]);
    let left_out = all.left_out.iter();
    let left_out: Vec<_> = left_out
        .map(|(name, why)| (&name[..], why.name()))
        .collect();
    assert_eq!(
        left_out,
        [
            ("root", "caller_is_root"),
            ("second-root", "caller_is_root"),
            ("nobody", "caller_is_reserved"),
            ("zcage-audit", "caller_is_reserved"),
            ("twin-a", "caller_unknown"),
            ("twin-b", "caller_unknown"),
            ("short", "caller_unknown"),
            ("far", "caller_unknown"),
            ("task", "caller_is_reserved"),
            ("gone", "caller_unknown"),
        ]
    );
}

/// The access list of the socket names these.
#[test]
fn the_members_are_those_that_may_ask() {
    let of = |users: &str, groups: &str| {
        let all = members(&Accounts {
            users,
            groups,
            reserved: &[990..=990, 200_000..=203_071],
        });
        all.map(|all| all.users)
    };
    assert_eq!(of(USERS, GROUPS), Ok(vec![1000]));
    let more = GROUPS.replace("ann,twin-a", "carl,bob,ann,twin-a");
    assert_eq!(of(USERS, &more), Ok(vec![1000, 1001, 1002]));
    let turned = USERS.lines().rev().collect::<Vec<_>>().join("\n");
    assert_eq!(of(&turned, &more), Ok(vec![1000, 1001, 1002]));
    assert_eq!(of(USERS, "bob:x:1001:\n"), Err(Refused::UnknownGroup));
    assert_eq!(of("", GROUPS), Ok(Vec::new()));
}

#[test]
fn only_a_listed_member_may_ask() {
    for (user, wanted) in [
        (1000, "yes"),
        // In another group with a similar name, and in none.
        (1001, "caller_not_a_member"),
        // It is this user's first group, but the list does not name them.
        (1002, "caller_not_a_member"),
        // The start of the name is a member's.
        (1006, "caller_not_a_member"),
        // These are on the list, and it makes no difference.
        (0, "caller_is_root"),
        (65534, "caller_is_reserved"),
        (u32::MAX, "caller_is_reserved"),
        (990, "caller_is_reserved"),
        (200_001, "caller_is_reserved"),
        (200_000, "caller_is_reserved"),
        (203_071, "caller_is_reserved"),
        // Not here, twice, cut short, and from a directory service.
        (203_072, "caller_unknown"),
        (1003, "caller_unknown"),
        (1004, "caller_unknown"),
        (1005, "caller_unknown"),
    ] {
        assert_eq!(asks(user, user, USERS, GROUPS), wanted, "{user}");
    }
}

#[test]
fn a_reserved_user_or_group_is_enough() {
    assert_eq!(asks(990, 1000, USERS, GROUPS), "caller_is_reserved");
    assert_eq!(asks(1000, 200_002, USERS, GROUPS), "caller_is_reserved");
    assert_eq!(asks(1000, 65534, USERS, GROUPS), "caller_is_reserved");
}

#[test]
fn without_a_clear_group_nobody_may_ask() {
    let twice = format!("{GROUPS}zcage:x:987:ann\n");
    let short = "zcage:x:985\n";
    let none = "other:x:985:ann\n";
    for groups in [&twice, short, none, ""] {
        assert_eq!(asks(1000, 1000, USERS, groups), "group_unknown", "{groups}");
    }
    let empty = "zcage:x:985:\n";
    assert_eq!(asks(1000, 1000, USERS, empty), "caller_not_a_member");
    assert_eq!(asks(1000, 1000, "", GROUPS), "caller_unknown");
}

#[test]
fn the_kernel_says_who_connected() {
    let (ours, _theirs) = UnixStream::pair().unwrap();
    let wanted = Caller {
        user: rustix::process::geteuid().as_raw(),
        group: rustix::process::getegid().as_raw(),
    };
    assert_eq!(caller::of(&ours).unwrap(), wanted);
}

/// The name of a socket gives nobody a right. A removed member's own is still there until
/// the sockets follow the group.
#[test]
fn a_socket_lets_only_its_own_member_ask() {
    let ask = |owner, user, group, groups| {
        let accounts = Accounts {
            users: USERS,
            groups,
            reserved: &[990..=990, 200_000..=203_071],
        };
        may_ask_at(owner, Caller { user, group }, &accounts)
    };
    let both = &GROUPS.replace("zcage-audit,ann", "zcage-audit,ann,bob");
    assert_eq!(ask(1000, 1000, 1000, both), Ok(()));
    assert_eq!(ask(1001, 1001, 1001, both), Ok(()));
    let another = Err("socket_of_another_user");
    assert_eq!(ask(1001, 1000, 1000, both), another);
    assert_eq!(ask(0, 1000, 1000, both), another);
    // Whoever may not ask at all hears that reason, on their own socket and on any other.
    for owner in [1000, 1001] {
        let left = Err(Refused::NotAMember.name());
        assert_eq!(ask(owner, 1001, 1001, GROUPS), left);
        assert_eq!(ask(owner, 0, 0, both), Err(Refused::Root.name()));
    }
}

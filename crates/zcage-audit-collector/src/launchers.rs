//! Which users may connect as launchers (SEC-AUTH-002, SEC-AUD-004).
//!
//! The kernel lets in whoever has the group, and a session that is older than its user's
//! removal still has it. So each new connection is held against the list of members as it
//! is now, with the same rule as the helper's.
//!
//! **Nobody who is refused here is recorded or logged,** or they could fill the disk. Only
//! lists that cannot be used are logged, once until they can be used again.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use zcage_protocol::members::{Caller, may_ask, members};
use zcage_protocol::ranges::Lists;

/// The lists of this computer, and who runs the collector.
pub struct Launchers {
    /// `/etc`, with the lists of accounts and of the ranges that tasks run as.
    pub etc: PathBuf,
    /// Who the folder and the lists have to belong to: 0, and a test its own user.
    pub owner: u32,
    /// It writes the store itself, so it may say what it likes here too.
    pub own: u32,
    said: AtomicBool,
}

impl Launchers {
    pub fn new(etc: PathBuf, owner: u32, own: u32) -> Launchers {
        Launchers {
            etc,
            owner,
            own,
            said: AtomicBool::new(false),
        }
    }

    /// The lists, if they can be trusted and there is exactly one group of members in
    /// them. If not, `say` hears why every launcher is refused, unless it has heard so
    /// already.
    pub fn lists(&self, say: impl Fn(&str)) -> io::Result<Lists> {
        let both = || -> Result<Lists, String> {
            let lists = Lists::read(&self.etc, self.owner).map_err(|e| e.to_string())?;
            let reserved = lists.reserved();
            members(&lists.accounts(&reserved)).map_err(|why| why.name())?;
            Ok(lists)
        };
        let both = both().map_err(|why| {
            if !self.said.swap(true, Ordering::SeqCst) {
                say(&format!("every launcher is refused: {why}"));
            }
            io::Error::other(why)
        })?;
        self.said.store(false, Ordering::SeqCst);
        Ok(both)
    }

    /// The user of `caller`, if they may connect. Root is the helper, which has a socket
    /// of its own, and the launchers' refuses it by name.
    pub fn user(&self, caller: Caller, say: impl Fn(&str)) -> io::Result<u32> {
        if caller.user == 0 || caller.user == self.own {
            return Ok(caller.user);
        }
        let lists = self.lists(say)?;
        let reserved = lists.reserved();
        let refused = |why: zcage_protocol::members::Refused| {
            io::Error::new(io::ErrorKind::PermissionDenied, why.name())
        };
        may_ask(caller, &lists.accounts(&reserved)).map_err(refused)?;
        Ok(caller.user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const USERS: &str = "ann:x:1000:1000::/:/bin/sh\nbob:x:1001:1001::/:/bin/sh\n\
        audit:x:990:990::/:/bin/sh\nzcage-tasks:x:989:989::/:/bin/sh\n\
        task:x:200001:200001::/:/bin/sh\n";

    /// A folder in the place of `/etc`, which only its owner can write to.
    struct Etc(PathBuf);

    impl Etc {
        fn new(name: &str) -> Etc {
            let folder = std::env::temp_dir().join(format!("zc-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&folder);
            fs::create_dir(&folder).unwrap();
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
            Etc(folder)
        }

        fn write(&self, name: &str, text: &[u8]) {
            let file = self.0.join(name);
            fs::write(&file, text).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        }

        fn launchers(&self) -> Launchers {
            let owner = fs::metadata(&self.0).unwrap().uid();
            Launchers::new(self.0.clone(), owner, 990)
        }
    }

    impl Drop for Etc {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_a_member_as_of_now_may_connect_and_unusable_lists_let_nobody_in() {
        let etc = Etc::new("who");
        let who = etc.launchers();
        let heard = RefCell::new(Vec::new());
        let may = |user: u32| {
            let caller = Caller { user, group: user };
            who.user(caller, |said| heard.borrow_mut().push(said.to_owned()))
                .is_ok()
        };

        // Neither list is there. It is said once, whoever comes.
        assert!(!may(1000) && !may(1000) && !may(1001));
        assert_eq!(heard.borrow().len(), 1, "{heard:?}");
        assert!(heard.borrow()[0].starts_with("every launcher is refused: "));
        assert!(may(0) && may(990));

        etc.write("passwd", USERS.as_bytes());
        etc.write("group", b"zcage:x:985:ann,audit,task,gone\n");
        // No file of ranges is no range.
        assert!(may(1000) && !may(1001) && may(200_001) && !may(1002));
        etc.write("subuid", b"zcage-tasks:200000:3072\n");
        assert!(may(1000) && !may(200_001));
        assert_eq!(heard.borrow().len(), 1, "a refusal was logged");

        // Taken out, and still with the group in an old session.
        etc.write("group", b"zcage:x:985:bob\n");
        let old = Caller {
            user: 1000,
            group: 985,
        };
        assert!(!may(1000) && who.user(old, |_| ()).is_err() && may(1001));

        // Without the group, it is said again.
        etc.write("group", b"other:x:985:bob\n");
        assert!(!may(1001) && !may(1000));
        assert_eq!(heard.borrow().len(), 2, "{heard:?}");
    }

    /// SEC-ISO-005, SEC-AUTH-002: nobody with a number that a line of the tasks' account
    /// gives may connect, also if no launch may use that range.
    #[test]
    fn a_range_that_no_launch_may_use_still_keeps_its_numbers_out() {
        let etc = Etc::new("ranges");
        etc.write("passwd", USERS.as_bytes());
        etc.write("group", b"zcage:x:985:ann,task,zcage-tasks\n");
        let who = etc.launchers();
        let may = |user: u32, group: u32| who.user(Caller { user, group }, |_| ()).is_ok();
        for (subuid, subgid) in [
            // Doubled, of the wrong size, by the account's number, and on a user.
            ("zcage-tasks:300000:3072\nzcage-tasks:200000:2\n", ""),
            ("989:200001:1\n", ""),
            ("", "zcage-tasks:200000:3072\n"),
        ] {
            etc.write("subuid", subuid.as_bytes());
            etc.write("subgid", subgid.as_bytes());
            assert!(may(1000, 1000), "{subuid:?} {subgid:?}");
            assert!(!may(200_001, 200_001), "{subuid:?} {subgid:?}");
            // Also as the group alone, and the account itself.
            assert!(!may(1000, 200_001) && !may(989, 989));
        }
    }

    /// A list that somebody else could have written says nothing.
    #[test]
    fn lists_that_others_can_write_let_nobody_in() {
        let etc = Etc::new("trust");
        let who = etc.launchers();
        let may = || {
            let caller = Caller {
                user: 1000,
                group: 1000,
            };
            who.user(caller, |_| ()).is_ok()
        };
        for name in ["passwd", "group", "subuid", "subgid"] {
            etc.write("passwd", USERS.as_bytes());
            etc.write("group", b"zcage:x:985:ann\n");
            etc.write("subuid", b"");
            etc.write("subgid", b"");
            assert!(may(), "{name}");
            let file = etc.0.join(name);
            for mode in [0o664, 0o646] {
                fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
                assert!(!may(), "{name} {mode:o}");
            }
            // A link, also to a good file.
            fs::remove_file(&file).unwrap();
            etc.write("other", b"zcage:x:985:ann\n");
            std::os::unix::fs::symlink(etc.0.join("other"), &file).unwrap();
            assert!(!may(), "{name} as a link");
            fs::remove_file(&file).unwrap();
        }
        fs::set_permissions(&etc.0, fs::Permissions::from_mode(0o775)).unwrap();
        etc.write("passwd", USERS.as_bytes());
        etc.write("group", b"zcage:x:985:ann\n");
        assert!(!may(), "the folder");
        fs::set_permissions(&etc.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(may());
        // Somebody else's.
        let other = Launchers::new(etc.0.clone(), who.owner + 1, 990);
        assert!(other.lists(|_| ()).is_err());
    }

    /// SEC-AUTH-002, SEC-RES-002: a user can put bytes that are no text into their own
    /// line of the user list. It costs only the one that the line is about.
    #[test]
    fn bytes_that_are_no_text_cost_only_the_one_whose_line_they_are_in() {
        let etc = Etc::new("bytes");
        let who = etc.launchers();
        let may = |user: u32| {
            let caller = Caller { user, group: user };
            who.user(caller, |_| ()).is_ok()
        };
        let lines: &[&[u8]] = &[
            b"ann:x:1000:1000::/:/bin/sh",
            // A stranger's line, and a member's own.
            b"eve:x:1002:1002:\xff,\xfe:/home/eve:/bin/sh",
            b"bob:x:1001:1001:,\xff:/:/bin/sh",
            // Two names that differ only in such a byte.
            b"c\xfe:x:1003:1003::/:/bin/sh",
            b"c\xff:x:1004:1004::/:/bin/sh",
        ];
        etc.write("passwd", &lines.join(&b'\n'));
        etc.write("group", b"zcage:x:985:ann,bob,c\xfe\nother\xff:x:986:eve\n");
        assert!(may(1000) && may(1001));
        assert!(!may(1002) && !may(1003) && !may(1004));
        let read = who.lists(|_| ()).unwrap();
        let found = members(&read.accounts(&[])).unwrap();
        assert_eq!(found.users, [1000, 1001]);
        assert_eq!(found.left_out.len(), 1, "{found:?}");

        // No line is left out, so a number that is there twice still is.
        let second: &[u8] = b"\nd\xff:x:1000:1000::/:/bin/sh\n";
        etc.write("passwd", &[&lines.join(&b'\n')[..], second].concat());
        assert!(!may(1000) && may(1001));
    }
}

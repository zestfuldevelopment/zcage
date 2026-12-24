//! Which users may connect as launchers (SEC-AUTH-002, SEC-AUD-004).
//!
//! The kernel lets in whoever has the group, and a session that is older than its user's
//! removal still has it. So each new connection is held against the list of members as it
//! is now, with the same rule as the helper's.
//!
//! **Nobody who is refused here is recorded or logged,** or they could fill the disk. Only
//! lists that cannot be used are logged, once until they can be used again.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use zcage_protocol::members::{Accounts, Caller, TASKS, may_ask, members};

/// The lists of this computer, and who runs the collector.
pub struct Launchers {
    /// `/etc/passwd`.
    pub users: PathBuf,
    /// `/etc/group`.
    pub groups: PathBuf,
    /// It writes the store itself, so it may say what it likes here too.
    pub own: u32,
    said: AtomicBool,
}

impl Launchers {
    pub fn new(users: PathBuf, groups: PathBuf, own: u32) -> Launchers {
        Launchers {
            users,
            groups,
            own,
            said: AtomicBool::new(false),
        }
    }

    /// Both lists, if there is exactly one group of members in them. If not, `say` hears
    /// why every launcher is refused, unless it has heard so already.
    pub fn lists(&self, say: impl Fn(&str)) -> io::Result<[String; 2]> {
        let read = |path: &PathBuf| {
            fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
        };
        let both = || -> Result<[String; 2], String> {
            let [users, groups] = [read(&self.users)?, read(&self.groups)?];
            let accounts = Accounts {
                users: &users,
                groups: &groups,
                reserved: &[TASKS],
            };
            members(&accounts).map_err(|why| why.name())?;
            Ok([users, groups])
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
        let [users, groups] = self.lists(say)?;
        let accounts = Accounts {
            users: &users,
            groups: &groups,
            reserved: &[TASKS],
        };
        let refused = |why: zcage_protocol::members::Refused| {
            io::Error::new(io::ErrorKind::PermissionDenied, why.name())
        };
        may_ask(caller, &accounts).map_err(refused)?;
        Ok(caller.user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const USERS: &str = "ann:x:1000:1000::/:/bin/sh\nbob:x:1001:1001::/:/bin/sh\n\
        audit:x:990:990::/:/bin/sh\ntask:x:900001:900001::/:/bin/sh\n";

    #[test]
    fn only_a_member_as_of_now_may_connect_and_unusable_lists_let_nobody_in() {
        let folder = std::env::temp_dir().join(format!("zc-who-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        let [users, groups] = ["passwd", "group"].map(|name| folder.join(name));
        let who = Launchers::new(users.clone(), groups.clone(), 990);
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

        fs::write(&users, USERS).unwrap();
        fs::write(&groups, "zcage:x:985:ann,audit,task,gone\n").unwrap();
        assert!(may(1000) && !may(1001) && !may(900_001) && !may(1002));
        assert_eq!(heard.borrow().len(), 1, "a refusal was logged");

        // Taken out, and still with the group in an old session.
        fs::write(&groups, "zcage:x:985:bob\n").unwrap();
        let old = Caller {
            user: 1000,
            group: 985,
        };
        assert!(!may(1000) && who.user(old, |_| ()).is_err() && may(1001));

        // Without the group, it is said again.
        fs::write(&groups, "other:x:985:bob\n").unwrap();
        assert!(!may(1001) && !may(1000));
        assert_eq!(heard.borrow().len(), 2, "{heard:?}");
        fs::remove_dir_all(&folder).unwrap();
    }
}

//! The helper's unit and socket as other users of the machine find them (SEC-AUTH-002,
//! SEC-CFG-002, SEC-ISO-005, SEC-RES-001).
//!
//! The workflow makes two ordinary users: one is a member of the group, one is not.

use crate::cases::All;
use crate::machine::{Asked, GROUPS, INSTALLED, MEETING, Machine, Outcome, at, hosted};
use crate::machine::{group, host, launchers_socket, snapshot, unit_ended, unit_logs, want};
use crate::several::{Owner, STORE};
use rustix::fs::lgetxattr;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use zcage_helper::connection::SOCKET;

const MEMBER: &str = "zcage-test-in";
const OTHER: &str = "zcage-test-out";
/// Every Sentry's user, and two of the reserved range.
const NOT_CALLERS: [u32; 3] = [65534, 900_000, 900_001];
/// All that a launch needs, so nothing else is turned on above it.
const CONTROLLERS: [&str; 4] = ["cpu", "io", "memory", "pids"];
/// The platform's limit for the end of a clean launch.
const LONGEST_END: u128 = 10_000;

/// A user with no group but their own.
const NO_GROUP: &str = "--clear-groups";

/// The number of an account, or of a group.
fn number_in(file: &str, name: &str) -> Outcome<u32> {
    let all = at(file, fs::read_to_string(file))?;
    let mut lines = all.lines();
    let line = lines.find_map(|l| l.strip_prefix(name)?.strip_prefix(":x:"));
    let number = line.and_then(|l| l.split(':').next()?.parse().ok());
    number.ok_or(format!("{file} has no {name}"))
}

fn group_number(name: &str) -> Outcome<u32> {
    number_in("/etc/group", name)
}

fn number_of(name: &str) -> Outcome<u32> {
    number_in("/etc/passwd", name)
}

/// What the test program says as `user`. Without `groups`, a member is one who has not
/// logged in again since they were added. With zcage's group, it is a session from before
/// they were taken out.
fn as_user(machine: &Machine, user: u32, groups: &str, words: &[&str]) -> Outcome<String> {
    let program = format!("{INSTALLED}/zcage-caller-test");
    let [hosted, actions] = hosted();
    let (own, group) = (format!("--reuid={user}"), format!("--regid={user}"));
    let mut command = vec!["setpriv", &own, &group, groups, "env", "-i"];
    command.extend([hosted.as_str(), actions.as_str(), program.as_str()]);
    command.extend(words);
    machine.root(command)
}

/// The users that the access list of `socket` names. Each may read and write, and so may
/// the mask. Everybody else has nothing.
fn named(socket: &str) -> Outcome<BTreeSet<u32>> {
    let mut list = vec![0; 4096];
    let length = lgetxattr(socket, "system.posix_acl_access", &mut list[..]);
    let length = at("the access list", length)?;
    // A version, and then the kind, the rights and the number of each entry.
    let list = list.get(4..length).ok_or("the access list is short")?;
    let mut users = BTreeSet::new();
    let (mut mask, mut others) = (None, None);
    for entry in list.as_chunks::<8>().0 {
        let kind = u16::from_le_bytes([entry[0], entry[1]]);
        let rights = u16::from_le_bytes([entry[2], entry[3]]);
        let number = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        match kind {
            0x02 => {
                want(rights == 6, format!("{number} has {rights}"))?;
                users.insert(number);
            }
            0x10 => mask = Some(rights),
            0x20 => others = Some(rights),
            _ => {}
        }
    }
    let seen = format!("{socket}: mask {mask:?}, others {others:?}");
    want(mask == Some(6) && others == Some(0), seen)?;
    Ok(users)
}

fn controllers(file: &Path) -> Outcome<BTreeSet<String>> {
    let text = at("the controllers", fs::read_to_string(file))?;
    Ok(text.split_whitespace().map(str::to_owned).collect())
}

impl All {
    pub fn users(&mut self) -> Outcome<()> {
        let seen = self.sockets_shown();
        self.case("user.sockets-shown", seen);
        let seen = self.member();
        self.case("user.member-before-new-login", seen);
        let seen = self.strangers();
        self.case("user.stranger-refused", seen);
        let seen = self.removed();
        self.case("user.removed-member-refused", seen);
        let root = ["env", "-i"].map(str::to_owned).into_iter().chain(hosted());
        let program = format!("{INSTALLED}/zcage-caller-test");
        let words = [program, "connect".to_owned(), SOCKET.to_owned()];
        let command: Vec<String> = root.chain(words).collect();
        let seen = self.unheard("caller_is_root", |machine| machine.root(&command));
        self.case("user.root-refused", seen);
        let seen = self.stores_of_another();
        self.case("user.stores-of-another", seen);
        let seen = self.own_mounts();
        self.case("unit.own-mounts", seen);
        Ok(())
    }

    /// After every other launch, because it is about all of them.
    pub fn units(&mut self) {
        let recovered = at(
            "the recovery",
            fs::read_to_string(Path::new(MEETING).join("recovered")),
        );
        let recovered = recovered.and_then(|text| {
            want(text == "ran\n", format!("{text:?}"))?;
            Ok("once, when the socket was started".to_owned())
        });
        self.case("unit.recovery-ran-once", recovered);
        let ends = self.ends();
        self.case("unit.gone-in-time", ends);
    }

    fn sockets_shown(&mut self) -> Outcome<String> {
        for socket in [SOCKET, launchers_socket()] {
            let facts = at("a socket", fs::symlink_metadata(socket))?;
            let mode = facts.mode() & 0o7777;
            want(
                facts.uid() == 0 && mode == 0o660,
                format!("{socket}: {mode:o}"),
            )?;
        }
        let own = rustix::process::getuid().as_raw();
        let members = BTreeSet::from([own, number_of(MEMBER)?]);
        for socket in [SOCKET, launchers_socket()] {
            let users = named(socket)?;
            want(
                users == members,
                format!("{socket}: {users:?}, not {members:?}"),
            )?;
        }
        Ok("root 0660, the masks rw, and exactly the two members by name on both".to_owned())
    }

    fn member(&mut self) -> Outcome<String> {
        let member = number_of(MEMBER)?;
        let before = unit_logs("")?;
        let said = as_user(&self.machine, member, NO_GROUP, &["connect", SOCKET])?;
        want(said == "connected: greeted\n", &said)?;
        let new = unit_logs("")?;
        let [name] = &new.difference(&before).collect::<Vec<_>>()[..] else {
            return Err("not one unit".to_owned());
        };
        unit_ended(name)?;
        want(name.ends_with(&format!("-{member}")), name)?;
        let words = ["connect", launchers_socket()];
        let said = as_user(&self.machine, member, NO_GROUP, &words)?;
        want(
            said == "connected: greeted\n",
            format!("the collector: {said}"),
        )?;
        Ok("both sockets connect and greet, without the group".to_owned())
    }

    /// The kernel refuses them, so no helper starts.
    fn strangers(&mut self) -> Outcome<String> {
        let before = unit_logs("")?;
        for user in [number_of(OTHER)?].into_iter().chain(NOT_CALLERS) {
            for socket in [SOCKET, launchers_socket()] {
                let said = as_user(&self.machine, user, NO_GROUP, &["connect", socket])?;
                let refused = said == "no connection: PermissionDenied\n";
                want(refused, format!("{user} at {socket}: {said}"))?;
            }
        }
        want(unit_logs("")? == before, "a helper was started")?;
        Ok("four users at both sockets, and no helper started".to_owned())
    }

    /// The kernel still lets them in at both sockets: by the access list, until a socket
    /// starts again, and by the group of an old session. Neither program listens.
    fn removed(&mut self) -> Outcome<String> {
        self.machine
            .root(["gpasswd", "--delete", MEMBER, "zcage"])?;
        let seen = self.after_removal();
        // Whatever was seen, for what follows.
        self.machine.root(["usermod", "-aG", "zcage", MEMBER])?;
        seen
    }

    fn after_removal(&mut self) -> Outcome<String> {
        let member = number_of(MEMBER)?;
        let old_session = format!("--groups={}", group_number("zcage")?);
        let mark = self.machine.mark()?;
        for groups in [NO_GROUP, &old_session] {
            self.unheard("caller_not_a_member", |machine| {
                as_user(machine, member, groups, &["connect", SOCKET])
            })?;
            let words = ["connect", launchers_socket()];
            let said = as_user(&self.machine, member, groups, &words)?;
            let refused = said == "connected: no word\n";
            want(refused, format!("the collector, {groups}: {said}"))?;
        }
        // Or somebody who may not ask could fill the store.
        let records = self.machine.since(&mark)?.len();
        want(records == 0, format!("{records} records of it"))?;
        Ok("no word and no record, also with an old session".to_owned())
    }

    /// Somebody whom the kernel lets in, and the helper refuses for `reason` without a
    /// word.
    fn unheard(
        &mut self,
        reason: &str,
        connect: impl FnOnce(&Machine) -> Outcome<String>,
    ) -> Outcome<String> {
        let before = unit_logs("")?;
        let said = connect(&self.machine)?;
        let new = unit_logs("")?;
        let [name] = &new.difference(&before).collect::<Vec<_>>()[..] else {
            return Err(format!("not one unit: {said}"));
        };
        let (log, status) = unit_ended(name)?;
        want(said == "connected: no word\n", &said)?;
        want(log.contains(&format!("helper: refused: {reason} ")), &log)?;
        want(status == "exited 0", &status)?;
        want(!log.contains("ready after"), "it went on")?;
        Ok(format!("{reason}, and not one byte came back"))
    }

    /// Two users who are not the owner try to change the owner's four files.
    fn stores_of_another(&mut self) -> Outcome<String> {
        let base = self.machine.base.join("others");
        at("a folder", fs::create_dir(&base))?;
        let owner = Owner::new(&base, "here")?;
        owner.store(&["source"], &["source"], 10)?;
        let folder = owner.root.join(STORE);
        let names: Vec<String> = at("the stores", fs::read_dir(&folder))?
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        want(names.len() == 4, format!("{names:?}"))?;
        let before = snapshot(&owner.root)?;
        let place = folder.to_str().ok_or("the folder's name")?;
        for user in [number_of(OTHER)?, number_of(MEMBER)?] {
            let mut words = vec!["change", place];
            words.extend(names.iter().map(String::as_str));
            let said = as_user(&self.machine, user, NO_GROUP, &words)?;
            let tried: Vec<&str> = said.lines().filter(|l| !l.starts_with("own: ")).collect();
            // Its own file is made and removed, so only the owner's folder refuses it.
            want(said.matches("own: done\n").count() == 2, &said)?;
            want(tried.len() == 4 * 3 + 1, &said)?;
            let refused = tried.iter().all(|l| l.ends_with(": PermissionDenied"));
            want(refused, &said)?;
        }
        want(snapshot(&owner.root)? == before, "something changed")?;
        owner.load().map_err(|why| format!("{why:?}"))?;
        Ok("13 tries of each of two users, all refused, and every byte is the same".to_owned())
    }

    /// Nobody outside sees what the helper mounts, and it is gone with the launch. The
    /// machine's own mounts stay as they are, and so do the controllers above the unit.
    fn own_mounts(&mut self) -> Outcome<String> {
        let folder = self.folder("own-mounts")?;
        let root = self.machine.another();
        let machines = || at("the mounts", fs::read_to_string("/proc/self/mountinfo"));
        let before = machines()?;
        let seen = RefCell::new(Err("nobody looked".to_owned()));
        let ran = self.launch(&Asked::new(&folder, &["/probe"]), || {
            *seen.borrow_mut() = look(&root).and_then(|name| Ok((name, machines()?)));
        })?;
        let after = machines()?;
        want(ran.helper == Some(0), format!("{:?}", ran.helper))?;
        let (name, during) = seen.into_inner()?;
        want(
            before == during && before == after,
            "the machine's mounts changed",
        )?;
        // Without any process in it, the kernel ends it and all of its mounts.
        let all = "readlink /proc/[0-9]*/ns/mnt || true";
        let all = self.machine.root(["sh", "-c", all])?;
        want(all.contains("mnt:["), "no process was seen")?;
        want(!all.lines().any(|l| l == name), "its mounts still exist")?;
        Ok("only the helper saw them, and no process has them any more".to_owned())
    }

    fn ends(&self) -> Outcome<String> {
        let text = fs::read_to_string(self.machine.out.join("unit-ends.txt"));
        let text = at("the ends", text)?;
        let clean = text.lines().filter(|l| l.contains(" exited 0 "));
        let took: Option<Vec<u128>> = clean
            .map(|l| l.strip_suffix(" ms")?.rsplit(' ').next()?.parse().ok())
            .collect();
        let mut took = took.ok_or("a line of the ends")?;
        took.sort_unstable();
        let (Some(&longest), middle) = (took.last(), took.get(took.len() / 2)) else {
            return Err("no clean launch".to_owned());
        };
        want(longest < LONGEST_END, format!("one took {longest} ms"))?;
        let middle = middle.copied().unwrap_or_default();
        let count = took.len();
        Ok(format!(
            "{count} clean ends: {middle} ms in the middle, {longest} ms at most"
        ))
    }
}

/// The name of the helper's mounts. It has the copies, and its unit has only the
/// controllers that it asked for, up to the slice.
fn look(root: &Machine) -> Outcome<String> {
    want(host(root, "sandbox")?.device.is_some(), "no copies")?;
    let unit = group("")?;
    let known: BTreeSet<String> = CONTROLLERS.map(str::to_owned).into();
    let mut machines = controllers(&Path::new(MEETING).join("controllers"))?;
    machines.extend(known.clone());
    for (folder, allowed) in [
        (unit.as_path(), &known),
        (Path::new(GROUPS), &known),
        (Path::new("/sys/fs/cgroup"), &machines),
    ] {
        let on = controllers(&folder.join("cgroup.subtree_control"))?;
        want(
            on.is_subset(allowed),
            format!("{}: {on:?}", folder.display()),
        )?;
    }
    let helper = at(
        "the helper",
        fs::read_to_string(unit.join("helper/cgroup.procs")),
    )?;
    let helper = helper.lines().next().ok_or("no helper")?;
    let name = root.root(["readlink", &format!("/proc/{helper}/ns/mnt")])?;
    Ok(name.trim_end().to_owned())
}

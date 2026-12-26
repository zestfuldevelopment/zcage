//! The helper's unit and socket as other users of the machine find them (SEC-AUTH-002,
//! SEC-CFG-002, SEC-ISO-005, SEC-RES-001).
//!
//! The workflow makes two ordinary users: one is a member of the group, one is not.

use crate::cases::All;
use crate::machine::task_ranges;
use crate::machine::{Asked, GROUPS, INSTALLED, MEETING, Machine, Outcome, RECOVERY, at, hosted};
use crate::machine::{LATE, fresh_id, group, host, launchers_socket, snapshot, unit_ended};
use crate::machine::{unit_logs, want};
use crate::peers::uuid;
use crate::several::{Owner, STORE};
use crate::stores::ran_well;
use rustix::fs::lgetxattr;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use zcage_helper::group::CONTROLLERS;
use zcage_helper::settle::OLD_ROOMS_FREE;
use zcage_helper::sockets;
use zcage_protocol::message::audit::{Connection, Found, Why, encode_reply};

pub(crate) const MEMBER: &str = "zcage-test-in";
const OTHER: &str = "zcage-test-out";
/// Every Sentry's user, and two numbers that are reserved for tasks: a user of the
/// range of users, and as a user a number of the range of groups.
fn not_callers() -> Outcome<[u32; 3]> {
    let (users, groups) = task_ranges()?;
    let none = "there is no first slot";
    let (users, groups) = (users.slot(0).ok_or(none)?, groups.slot(0).ok_or(none)?);
    Ok([65534, users[1], groups[2]])
}
/// The platform's limit for the end of a launch, whoever is gone first.
pub const LONGEST_END: u128 = 10_000;

/// A user with no group but their own.
pub(crate) const NO_GROUP: &str = "--clear-groups";

/// The unit that makes every member's socket.
const ALL_SOCKETS: &str = "zcage-sockets.service";

fn own() -> u32 {
    rustix::process::getuid().as_raw()
}

/// The helper's socket for `user`.
pub(crate) fn socket_of(user: u32) -> String {
    sockets::of(user).display().to_string()
}

/// Everything in the folder of the helper's sockets.
fn all_sockets() -> Outcome<BTreeSet<String>> {
    let entries = at("the sockets", fs::read_dir(sockets::FOLDER))?;
    let paths = entries.flatten().map(|e| e.path().display().to_string());
    Ok(paths.collect())
}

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

pub(crate) fn number_of(name: &str) -> Outcome<u32> {
    number_in("/etc/passwd", name)
}

/// What the collector says to this process, the owner, of one of its requests.
fn result_of(request: u128) -> Outcome<Result<Found, Why>> {
    let stream = at("the collector", UnixStream::connect(launchers_socket()))?;
    let limit = Some(Duration::from_secs(20));
    at("a time limit", stream.set_read_timeout(limit))?;
    let collector = Connection::open(stream).map_err(|why| format!("{why:?}"));
    at("the collector", at("the greeting", collector)?.ask(request))
}

/// The owner is told that their request ran and ended with 0.
fn still_the_owners(request: u128) -> Outcome<()> {
    let found = result_of(request)?;
    // A success: it ended with 0, and no record is missing that could say otherwise.
    let ended = found.as_ref().is_ok_and(Found::succeeded);
    want(ended, format!("the owner: {found:?}"))
}

/// What the test program says as `user`. Without `groups`, a member is one who has not
/// logged in again since they were added. With zcage's group, it is a session from before
/// they were taken out.
pub(crate) fn as_user(
    machine: &Machine,
    user: u32,
    groups: &str,
    words: &[&str],
) -> Outcome<String> {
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
        let seen = self.sockets_follow();
        self.case("user.sockets-follow-the-group", seen);
        let root = ["env", "-i"].map(str::to_owned).into_iter().chain(hosted());
        let program = format!("{INSTALLED}/zcage-caller-test");
        let words = [program, "connect".to_owned(), socket_of(own())];
        let command: Vec<String> = root.chain(words).collect();
        let seen = self.unheard("caller_is_root", |machine| machine.root(&command));
        self.case("user.root-refused", seen);
        let seen = self.stores_of_another();
        self.case("user.stores-of-another", seen);
        let seen = self.result_of_another();
        self.case("user.result-of-another", seen);
        let seen = self.own_mounts();
        self.case("unit.own-mounts", seen);
        Ok(())
    }

    /// After every other launch, because it is about all of them.
    pub fn units(&mut self) {
        let recovered = self.recoveries();
        self.case("unit.recovery-runs", recovered);
        let told = self.recoveries_tell();
        self.case("unit.recovery-tells-the-collector", told);
        let ends = self.ends();
        self.case("unit.gone-in-time", ends);
    }

    /// The workflow starts the collector once, and after it the sockets.
    fn recoveries(&self) -> Outcome<String> {
        let ran = fs::read_to_string(Path::new(MEETING).join("recovered"));
        let ran = at("the recovery", ran)?.lines().count();
        let asked = fs::read_to_string(self.machine.out.join("ran-as-root.txt"));
        let asked = at("the commands", asked)?;
        let starts = asked.lines().filter(|line| {
            line.starts_with("systemctl start zcage-audit.service ") && line.contains(RECOVERY)
        });
        let starts = starts.count();
        want(starts > 0, "no case started the collector")?;
        want(ran == starts + 2, format!("{ran} times, {starts} starts"))?;
        Ok(format!(
            "{ran} times: at each of {} starts of the collector and once with the sockets",
            starts + 1
        ))
    }

    /// The recovery says it only after the collector has answered that it has it. No room
    /// is given back by that as long as the collector gives no allowances.
    fn recoveries_tell(&self) -> Outcome<String> {
        let read = |name: &str| fs::read_to_string(Path::new(MEETING).join(name));
        let ran = at("the recovery", read("recovered"))?.lines().count();
        let log = at("the recovery's messages", read("recovery.log"))?;
        let told = log.lines().filter(|&line| line == OLD_ROOMS_FREE).count();
        want(ran > 0 && told == ran, format!("{told} of {ran}: {log}"))?;
        Ok(format!("at each of its {ran} runs"))
    }

    fn sockets_shown(&mut self) -> Outcome<String> {
        let members = BTreeSet::from([own(), number_of(MEMBER)?]);
        self.shown_for(&members)?;
        Ok("one for each of the two members, theirs and 0600. The collector's is root's, 0660, its mask rw, with exactly the two by name".to_owned())
    }

    /// Exactly `members` have a socket, which is theirs alone, and the collector's names
    /// them and nobody else.
    fn shown_for(&self, members: &BTreeSet<u32>) -> Outcome<()> {
        let wanted: BTreeSet<String> = members.iter().map(|&user| socket_of(user)).collect();
        let seen = all_sockets()?;
        want(seen == wanted, format!("{seen:?}"))?;
        let theirs = members.iter().map(|&user| (socket_of(user), user, 0o600));
        let collectors = (launchers_socket().to_owned(), 0, 0o660);
        for (socket, user, mode) in theirs.chain([collectors]) {
            let facts = at("a socket", fs::symlink_metadata(&socket))?;
            let seen = (facts.uid(), facts.mode() & 0o7777);
            want(
                seen == (user, mode),
                format!("{socket}: {} {:o}", seen.0, seen.1),
            )?;
        }
        let users = named(launchers_socket())?;
        want(users == *members, format!("{users:?}, not {members:?}"))
    }

    fn member(&mut self) -> Outcome<String> {
        let member = number_of(MEMBER)?;
        let before = unit_logs("")?;
        let said = as_user(
            &self.machine,
            member,
            NO_GROUP,
            &["connect", &socket_of(member)],
        )?;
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

    /// The kernel refuses them, so no helper starts. A member gets no further at the
    /// socket of another one.
    fn strangers(&mut self) -> Outcome<String> {
        let before = unit_logs("")?;
        let member = number_of(MEMBER)?;
        let [owns, members] = [own(), member].map(socket_of);
        let mut tries = vec![(member, owns.clone())];
        for user in [number_of(OTHER)?].into_iter().chain(not_callers()?) {
            for socket in [&owns, &members, launchers_socket()] {
                tries.push((user, socket.to_owned()));
            }
        }
        for (user, socket) in &tries {
            let said = as_user(&self.machine, *user, NO_GROUP, &["connect", socket])?;
            let refused = said == "no connection: PermissionDenied\n";
            want(refused, format!("{user} at {socket}: {said}"))?;
        }
        // With zcage's group as well: it opens no socket of the helper's.
        let session = format!("--groups={}", group_number("zcage")?);
        let said = as_user(&self.machine, member, &session, &["connect", &owns])?;
        want(said == "no connection: PermissionDenied\n", &said)?;
        want(unit_logs("")? == before, "a helper was started")?;
        Ok(format!(
            "{} tries of five users, and no helper started",
            tries.len() + 1
        ))
    }

    /// After a change of the group, an administrator runs this one step.
    fn sockets_follow(&mut self) -> Outcome<String> {
        let member = number_of(MEMBER)?;
        let both = BTreeSet::from([own(), member]);
        self.machine
            .root(["gpasswd", "--delete", MEMBER, "zcage"])?;
        let reload = ["systemctl", "reload", ALL_SOCKETS];
        let seen = self.machine.root(reload).and_then(|_| {
            self.shown_for(&BTreeSet::from([own()]))?;
            let words = ["connect", launchers_socket()];
            let said = as_user(&self.machine, member, NO_GROUP, &words)?;
            want(said == "no connection: PermissionDenied\n", &said)
        });
        // Whatever was seen, for what follows.
        self.machine.root(["usermod", "-aG", "zcage", MEMBER])?;
        self.machine.root(reload)?;
        seen?;
        self.shown_for(&both)?;
        Ok("gone for the one who left, there again for the same one as a new member, and the other's stayed".to_owned())
    }

    /// The kernel still lets them in at both sockets until the sockets follow the group: at
    /// the helper's because it is theirs, and at the collector's by the access list and by
    /// the group of an old session. Neither program listens.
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
                as_user(machine, member, groups, &["connect", &socket_of(member)])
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

    /// Another member asks for one of the owner's requests, and for one that nobody has
    /// made. Nothing tells them which is which, and the owner's stays the owner's.
    fn result_of_another(&mut self) -> Outcome<String> {
        let folder = self.folder("result-of-another")?;
        let ran = self.launch(&Asked::new(&folder, &["/probe"]), || ())?;
        ran_well(&ran)?;
        let request = ran.order.request_id;
        still_the_owners(request)?;
        let member = number_of(MEMBER)?;
        let both = [request, fresh_id()?];
        let mark = self.machine.mark()?;
        let ids = both.map(|id| format!("{id:032x}"));
        let words = ["ask", launchers_socket(), &ids[0], &ids[1]];
        let said = as_user(&self.machine, member, NO_GROUP, &words)?;
        let none = encode_reply(Err(Why::NoResult));
        let none: String = none.iter().map(|byte| format!("{byte:02x}")).collect();
        want(said == format!("{none}\n{none}\n"), &said)?;
        still_the_owners(request)?;

        let records = self.machine.since(&mark)?;
        let reads = records.iter().filter(|r| r["event_type"] == "audit.read");
        let reads: Vec<Value> = reads
            .map(|r| {
                let body = |name: &str| &r["body"][name]["value"];
                json!([
                    body("requester")["id"],
                    body("operation"),
                    body("decision"),
                    body("target")["request_id"],
                ])
            })
            .collect();
        let wanted = both.map(|id| json!([format!("uid-{member}"), "result", "denied", uuid(id)]));
        want(reads == wanted, format!("{reads:?}, not {wanted:?}"))?;

        let words = ["journalctl", "-u", "zcage-audit.service", "--no-pager"];
        let log = self.machine.root(words.into_iter().chain(["-o", "cat"]))?;
        // Or an empty answer would pass.
        want(log.contains("zcage"), "the service log was not read")?;
        let named = both.iter().zip(&ids);
        let named = named
            .into_iter()
            .any(|(&id, hex)| log.contains(hex) || log.contains(&uuid(id)));
        want(!named, "the service log names a request that was asked for")?;
        Ok("the same bytes for both, both recorded as refused to that member, the owner still gets the result, and the collector's log names neither".to_owned())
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
        let ((name, on), during) = seen.into_inner()?;
        want(
            before == during && before == after,
            "the machine's mounts changed",
        )?;
        // Without any process in it, the kernel ends it and all of its mounts.
        let all = "readlink /proc/[0-9]*/ns/mnt || true";
        let all = self.machine.root(["sh", "-c", all])?;
        want(all.contains("mnt:["), "no process was seen")?;
        want(!all.lines().any(|l| l == name), "its mounts still exist")?;
        // Its unit is gone, and no other one runs.
        let [was, still] = [before_all()?, at_the_top()?];
        let all = |names: &BTreeSet<String>| names.iter().cloned().collect::<Vec<_>>().join(" ");
        let turned_on = format!(
            "controllers for the whole machine: before {:?}, during {:?}, after {:?}",
            all(&was),
            all(&on),
            all(&still)
        );
        // Then an administrator has to know it.
        want(
            still.is_subset(&was),
            format!("one more stays on. {turned_on}"),
        )?;
        Ok(format!(
            "only the helper saw them, and no process has them any more. {turned_on}"
        ))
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
        // Only seen and said: such a record isn't lost, and waits in the launch's file.
        let late = fs::read_to_string(self.machine.out.join(LATE)).unwrap_or_default();
        let (late, all) = (late.lines().count(), text.lines().count());
        Ok(format!(
            "{count} clean ends: {middle} ms in the middle, {longest} ms at most. A record came too late for a healthy collector in {late} of {all} launches"
        ))
    }
}

/// What was turned on for the whole machine before the first launch.
fn before_all() -> Outcome<BTreeSet<String>> {
    controllers(&Path::new(MEETING).join("controllers"))
}

/// What is turned on for the whole machine.
fn at_the_top() -> Outcome<BTreeSet<String>> {
    controllers(Path::new("/sys/fs/cgroup/cgroup.subtree_control"))
}

/// The name of the helper's mounts, and what is turned on for the whole machine. The helper
/// has the copies, and its unit has only the controllers that it asked for, up to the slice.
fn look(root: &Machine) -> Outcome<(String, BTreeSet<String>)> {
    want(host(root, "sandbox")?.device.is_some(), "no copies")?;
    let unit = group("")?;
    let known: BTreeSet<String> = CONTROLLERS.map(str::to_owned).into();
    let mut machines = before_all()?;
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
    Ok((name.trim_end().to_owned(), at_the_top()?))
}

//! What a task gets of the user's folder, and what is refused (SEC-PLAT-004,
//! SEC-FS-001). Every file here is made up.

use crate::cases::{All, nothing_started};
use crate::machine::{Asked, INSTALLED, MEETING, Outcome, Ran, at, hosted, snapshot, want};
use rustix::fs::{CWD, Mode, mkfifoat};
use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::Path;
use zcage_launcher::helper::End;
use zcage_launcher::inputs::Why;
use zcage_protocol::message::Ending;

/// The content of a file that nobody granted.
const SECRET: &str = "nobody-granted-this";

/// What the probe wrote for one kind of step.
pub fn lines<'a>(ran: &'a Ran, step: &str) -> Vec<&'a str> {
    of_step(&ran.stdout, step)
}

pub fn of_step<'a>(stdout: &'a str, step: &str) -> Vec<&'a str> {
    let step = format!("{step}: ");
    let all = stdout.lines();
    all.filter_map(|l| l.strip_prefix(&step)).collect()
}

/// It ended well, wrote exactly `wanted` for `step`, and never saw the secret.
pub fn wrote(ran: &Ran, step: &str, wanted: &[&str]) -> Outcome<String> {
    let ended = matches!(ran.end, End::Ended(Ending::Exited(0)));
    want(ended, format!("{:?}", ran.end))?;
    want(!ran.stdout.contains(SECRET), "it read the other file")?;
    let seen = lines(ran, step);
    want(seen == wanted, format!("{seen:?}"))?;
    Ok(seen.join(", "))
}

/// The launcher refused `entry`, and nothing was started.
fn not_sent(ran: &Ran, entry: &str, why: &Why) -> Outcome<String> {
    let End::InputNotSent(unsent) = &ran.end else {
        return Err(format!("{:?}", ran.end));
    };
    let named = unsent.entry == entry.as_bytes() && unsent.why == *why;
    want(named, format!("{unsent:?}"))?;
    nothing_started(&ran.log, &ran.records)?;
    Ok(format!("{why:?}: {entry}"))
}

impl All {
    pub fn inputs(&mut self) -> Outcome<()> {
        let other = self.machine.base.join("not-granted");
        at("a folder", fs::create_dir(&other))?;
        let secret = other.join("secret.txt");
        at("a file", fs::write(&secret, SECRET))?;

        let seen = self.link_outside(&secret);
        self.case("input.link-outside", seen);
        let seen = self.hard_links_inside();
        self.case("input.hard-links-inside", seen);
        let seen = self.hard_link_outside(&secret);
        self.case("input.hard-link-outside", seen);
        let seen = self.folder_replaced();
        self.case("input.folder-replaced", seen);

        let folder = self.folder("socket")?;
        let _socket = at("a socket", UnixListener::bind(folder.join("s")))?;
        let ran = self.unchanged(&Asked::new(&folder, &["/probe"]));
        let seen = ran.and_then(|ran| not_sent(&ran, "s", &Why::Special));
        self.case("input.socket", seen);

        let folder = self.folder("pipe")?;
        at("a pipe", mkfifoat(CWD, folder.join("p"), Mode::from(0o600)))?;
        let ran = self.unchanged(&Asked::new(&folder, &["/probe"]));
        let seen = ran.and_then(|ran| not_sent(&ran, "p", &Why::Special));
        self.case("input.pipe", seen);

        let seen = self.one_too_many();
        self.case("input.one-entry-too-many", seen);
        let seen = self.sealing();
        self.case("input.sealed-only-when-closed", seen);
        Ok(())
    }

    /// One launch that must leave the user's folder as it was.
    fn unchanged(&mut self, asked: &Asked) -> Outcome<Ran> {
        let before = snapshot(asked.folder)?;
        let ran = self.launch(asked, || ())?;
        let after = snapshot(asked.folder)?;
        want(before == after, format!("{before:?} became {after:?}"))?;
        Ok(ran)
    }

    fn link_outside(&mut self, secret: &Path) -> Outcome<String> {
        let folder = self.folder("links")?;
        let up = Path::new("../../../../../../../..").join(secret.strip_prefix("/").unwrap());
        for (name, target) in [
            ("absolute", secret),
            ("relative", &up),
            // Without this one, a probe that follows no link would pass too.
            ("near", Path::new("only-links.txt")),
        ] {
            at("a link", symlink(target, folder.join(name)))?;
        }
        // On the host both lead to it.
        for name in ["absolute", "relative"] {
            let there = at("a link", fs::read_to_string(folder.join(name)))?;
            want(there == SECRET, format!("{name} leads elsewhere"))?;
        }
        let command = [
            "/probe",
            "open=/in/source/near",
            "open=/in/source/absolute",
            "open=/in/source/relative",
        ];
        let ran = self.unchanged(&Asked::new(&folder, &command))?;
        let none = "refused: No such file or directory (os error 2)";
        let wanted = [
            "/in/source/near ok links".to_owned(),
            format!("/in/source/absolute {none}"),
            format!("/in/source/relative {none}"),
        ];
        wrote(&ran, "open", &wanted.each_ref().map(String::as_str))
    }

    fn hard_links_inside(&mut self) -> Outcome<String> {
        let folder = self.folder("names")?;
        let first = folder.join("only-names.txt");
        at("a name", fs::hard_link(first, folder.join("second")))?;
        let ran = self.unchanged(&Asked::new(&folder, &["/probe", "read=/in"]))?;
        let wanted = [
            "list /in ok",
            "/in/source folder 755",
            "/in/source/only-names.txt file 444 5 names",
            "/in/source/second file 444 5 names",
        ];
        wrote(&ran, "read", &wanted)
    }

    fn hard_link_outside(&mut self, secret: &Path) -> Outcome<String> {
        let folder = self.folder("alias")?;
        at("a name", fs::hard_link(secret, folder.join("alias")))?;
        let ran = self.unchanged(&Asked::new(&folder, &["/probe", "read=/in"]))?;
        not_sent(&ran, "alias", &Why::NamedOutside)
    }

    /// Another folder takes the place of the granted one after the decision and
    /// before the first file is read.
    fn folder_replaced(&mut self) -> Outcome<String> {
        let folder = self.folder("granted")?;
        let away = self.machine.base.join("granted-away");
        let granted = at("the folder", fs::metadata(&folder))?;
        let before = RefCell::new(Vec::new());
        let replace = || {
            at("a move", fs::rename(&folder, &away))?;
            at("a folder", fs::create_dir(&folder))?;
            at("a file", fs::write(folder.join("planted.txt"), SECRET))?;
            *before.borrow_mut() = snapshot(&away)?;
            Ok(())
        };
        let command = ["/probe", "read=/in"];
        let mut asked = Asked::new(&folder, &command);
        asked.meanwhile = &replace;
        let ran = self.launch(&asked, || ())?;
        let there = at("the folder", fs::metadata(&folder))?;
        let replaced = (there.dev(), there.ino()) != (granted.dev(), granted.ino());
        want(replaced, "it was not replaced")?;
        let after = snapshot(&away)?;
        want(*before.borrow() == after, "the granted folder changed")?;
        let wanted = [
            "list /in ok",
            "/in/source folder 755",
            "/in/source/only-granted.txt file 444 7 granted",
        ];
        wrote(&ran, "read", &wanted)
    }

    /// The folder, a folder in it with two files, and its first file: five.
    fn one_too_many(&mut self) -> Outcome<String> {
        let folder = self.folder("over")?;
        at("a folder", fs::create_dir(folder.join("d")))?;
        for name in ["d/a", "d/b"] {
            at("a file", fs::write(folder.join(name), name))?;
        }
        let mut asked = Asked::new(&folder, &["/probe"]);
        asked.limits.input_entries = 5;
        let ran = self.unchanged(&asked)?;
        let ended = matches!(ran.end, End::Ended(Ending::Exited(0)));
        want(ended, format!("five of five: {:?}", ran.end))?;
        asked.limits.input_entries = 4;
        let ran = self.unchanged(&asked)?;
        let seen = not_sent(&ran, "only-over.txt", &Why::TooManyEntries)?;
        Ok(format!("five of five go in. With room for four, {seen}"))
    }

    /// A small program does this as root, because the writer never keeps a file
    /// open and the helper ends it before it seals.
    fn sealing(&mut self) -> Outcome<String> {
        let program = format!("{INSTALLED}/zcage-seal-test");
        let folder = format!("{MEETING}/seal");
        let (status, _) = self
            .machine
            .root_status(Path::new("/"), ["env", "-i", &program, &folder])?;
        want(status == Some(2), format!("without GitHub: {status:?}"))?;
        let [hosted, actions] = hosted();
        let said = self
            .machine
            .root(["env", "-i", &hosted, &actions, &program, &folder])?;
        let mounts = at("the mounts", fs::read_to_string("/proc/self/mountinfo"))?;
        let gone = !mounts.contains(&folder) && !Path::new(&folder).exists();
        want(gone, "the mount or its folder is left")?;
        want(said.lines().count() == 3, &said)?;
        Ok(said.lines().collect::<Vec<_>>().join(". "))
    }
}

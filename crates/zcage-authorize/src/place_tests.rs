//! What only the crate can show about reading the stores: a change between the check
//! and the read, and what no test without root can make.

use crate::place::{FILES, Found, allowed, checked, home, read};
use crate::unusable::Fault;
use rustix::fs::{FileType, stat};
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

struct Machine(PathBuf);

impl Machine {
    fn new(test: &str) -> Machine {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let m = Machine(base.join(format!("zcage-place-{}-{test}", std::process::id())));
        fs::create_dir_all(m.folder()).unwrap();
        let mut at = m.folder();
        while at.starts_with(&m.0) {
            fs::set_permissions(&at, Permissions::from_mode(0o755)).unwrap();
            at.pop();
        }
        for (name, _) in FILES {
            m.put(name, "old");
        }
        // So that every later change shows in the times.
        sleep(Duration::from_millis(20));
        m
    }

    fn folder(&self) -> PathBuf {
        self.0.join("home/ada/.config/zcage")
    }

    fn put(&self, name: &str, text: &str) {
        let path = self.folder().join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    }

    fn read(&self, meanwhile: impl FnMut(&str)) -> Result<Found, Fault> {
        let user = fs::metadata(&self.0).unwrap().uid();
        let passwd = format!("ada:x:{user}:1::/home/ada:/bin/sh");
        read(&self.0, user, &passwd, meanwhile).map_err(|e| e.why)
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn stores_that_stay_the_same_are_read() {
    let m = Machine::new("same");
    let found = m.read(|_| ()).ok().unwrap();
    assert_eq!(
        found.bytes,
        [const { Some(()) }; 4].map(|s| s.map(|()| b"old".to_vec()))
    );
}

/// Whichever file is open, and whichever is swapped or written to at that moment.
#[test]
fn a_change_while_the_stores_are_read_is_refused() {
    for (open, _) in FILES {
        for (changed, _) in FILES {
            for how in ["swap", "write", "delete"] {
                let m = Machine::new(&format!("{how}-{open}-{changed}"));
                let mut asked = Vec::new();
                let found = m.read(|name| {
                    asked.push(name.to_owned());
                    if name != open {
                        return;
                    }
                    match how {
                        "swap" => {
                            m.put("new", "new");
                            let to = m.folder().join(changed);
                            fs::rename(m.folder().join("new"), to).unwrap();
                        }
                        "write" => fs::write(m.folder().join(changed), "new").unwrap(),
                        _ => fs::remove_file(m.folder().join(changed)).unwrap(),
                    }
                });
                let place = |n: &str| FILES.iter().position(|f| f.0 == n).unwrap();
                let case = format!("{how} {changed} while {open} is open");
                if place(changed) <= place(open) {
                    assert_eq!(found.err(), Some(Fault::Changed), "{case}");
                    continue;
                }
                // It was changed before zcage looked at it, so the new one is whole.
                let new = Some(b"new".to_vec());
                match (how, changed) {
                    ("delete", "settings.json") => assert_eq!(found.ok().unwrap().bytes[3], None),
                    ("delete", _) => assert_eq!(found.err(), Some(Fault::Missing), "{case}"),
                    _ => assert_eq!(found.ok().unwrap().bytes[place(changed)], new, "{case}"),
                }
            }
        }
    }
}

#[test]
fn settings_that_appear_while_the_stores_are_read_are_not_ignored() {
    let m = Machine::new("appear");
    fs::remove_file(m.folder().join("settings.json")).unwrap();
    assert_eq!(m.read(|_| ()).ok().unwrap().bytes[3], None);
    let late = m.read(|name| {
        if name == "profiles.json" {
            m.put("settings.json", "new");
        }
    });
    assert_eq!(late.ok().unwrap().bytes[3], Some(b"new".to_vec()));
    // And after zcage had found none.
    fs::remove_file(m.folder().join("settings.json")).unwrap();
    let late = m.read(|name| {
        if name == "settings.json" {
            m.put("settings.json", "new");
        }
    });
    assert_eq!(late.err(), Some(Fault::Changed));
}

/// No test can make a file of root's, so the look at one is changed.
#[test]
fn a_folder_may_be_roots_and_a_file_may_not() {
    let m = Machine::new("root");
    let user = fs::metadata(&m.0).unwrap().uid();
    let mut folder = stat(m.folder()).unwrap();
    let mut file = stat(m.folder().join("policy.json")).unwrap();
    assert_eq!(checked(&folder, user, FileType::Directory), Ok(()));
    assert_eq!(checked(&file, user, FileType::RegularFile), Ok(()));
    (folder.st_uid, file.st_uid) = (0, 0);
    assert_eq!(checked(&folder, user, FileType::Directory), Ok(()));
    let roots = Err(Fault::OtherOwner(0));
    assert_eq!(checked(&file, user, FileType::RegularFile), roots);
    (folder.st_uid, file.st_uid) = (user + 1, user + 1);
    let strange = Err(Fault::OtherOwner(user + 1));
    assert_eq!(checked(&folder, user, FileType::Directory), strange);
    assert_eq!(checked(&file, user, FileType::RegularFile), strange);
}

#[test]
fn zcage_works_only_for_one_user_who_is_not_root() {
    assert_eq!(allowed((1000, 1000), (7, 7)), Ok(1000));
    assert_eq!(allowed((0, 0), (0, 0)), Err(Fault::Root));
    for (users, groups) in [
        ((1000, 0), (7, 7)),
        ((0, 1000), (7, 7)),
        ((1000, 1000), (7, 0)),
    ] {
        assert_eq!(allowed(users, groups), Err(Fault::TwoUsers));
    }
}

#[test]
fn a_home_folder_needs_exactly_one_line() {
    let ada = "ada:x:1000:1000:Ada,,,:/home/ada:/bin/sh";
    let get = |text: &str| home(1000, text).map(Path::to_owned);
    assert_eq!(get(ada), Some("/home/ada".into()));
    let among = format!("root:x:0:0::/root:/bin/sh\n{ada}\nbob:x:10001:1::/home/bob:/bin/sh");
    assert_eq!(get(&among), Some("/home/ada".into()));
    for text in [
        String::new(),
        format!("{ada}\nother:x:1000:1::/home/other:/bin/sh"),
        format!("{ada}\nother:x:1000:1:::/bin/sh"),
        format!("#{ada}"),
        format!("+{ada}"),
        format!("-{ada}"),
        "ada:x:1000:1000::/home/ada".into(),
        "ada:x:1000:1000:::/bin/sh".into(),
        "ada:x:1000:1000::home/ada:/bin/sh".into(),
        ":x:1000:1000::/home/ada:/bin/sh".into(),
        "ada:x:01000x:1000::/home/ada:/bin/sh".into(),
    ] {
        assert_eq!(get(&text), None, "{text}");
    }
}

#[test]
fn a_home_folder_with_a_way_back_up_is_refused() {
    let m = Machine::new("up");
    let user = fs::metadata(&m.0).unwrap().uid();
    let passwd = format!("ada:x:{user}:1::/home/../home/ada:/bin/sh");
    let found = read(&m.0, user, &passwd, |_| ());
    assert_eq!(found.err().map(|e| e.why), Some(Fault::UnknownUser));
}

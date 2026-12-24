//! SEC-CFG-002: a setting that can't be read or understood is an error, and never a
//! default. And nobody but its owner can put anything in its place.

use zcage_protocol::setting::{Limits, numbers};

#[test]
fn only_whole_numbers_with_plain_names_are_understood() {
    let all = |text: &str| -> Option<Vec<(String, u64)>> {
        let all = numbers(text.as_bytes())?;
        Some(all.into_iter().map(|(n, v)| (n.to_string(), v)).collect())
    };
    let is = |pairs: &[(&str, u64)]| Some(pairs.iter().map(|(n, v)| (n.to_string(), *v)).collect());
    assert_eq!(all("{}"), is(&[]));
    assert_eq!(all(" {\r\n\t} \n"), is(&[]));
    assert_eq!(all(r#"{"b":0,"a_c" : 12 }"#), is(&[("a_c", 12), ("b", 0)]));
    assert_eq!(all(r#"{"a":18446744073709551615}"#), is(&[("a", u64::MAX)]));
    for bad in [
        "",
        " ",
        "{",
        "}",
        "[]",
        "7",
        "null",
        r#"{"a"}"#,
        r#"{"a":}"#,
        r#"{"a":1"#,
        r#"{"a":1,}"#,
        r#"{,"a":1}"#,
        r#"{"a":1 "b":2}"#,
        r#"{"a":1}}"#,
        r#"{"a":1}{}"#,
        r#"{"a":1} x"#,
        // The same name twice, also with the same value.
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"b":3,"a":1}"#,
        // Another kind of value.
        r#"{"a":-1}"#,
        r#"{"a":+1}"#,
        r#"{"a":1.0}"#,
        r#"{"a":1e3}"#,
        r#"{"a":007}"#,
        r#"{"a":1 2}"#,
        r#"{"a":18446744073709551616}"#,
        r#"{"a":"1"}"#,
        r#"{"a":true}"#,
        r#"{"a":null}"#,
        r#"{"a":[1]}"#,
        r#"{"a":{"b":1}}"#,
        "{\"a\":\u{663}}",
        // Names that could be read in two ways.
        r#"{"":1}"#,
        r#"{"A":1}"#,
        r#"{"a b":1}"#,
        r#"{"\u0061":1}"#,
        r#"{"a\nb":1}"#,
        r#"{"a\"b":1}"#,
        r#"{a:1}"#,
        r#"{'a':1}"#,
        // No JSON, though some programs take it.
        "\u{feff}{}",
        "{} // note",
        "{\u{a0}}",
        "{}\u{a0}",
        "{\"a\":1}\0",
    ] {
        assert_eq!(all(bad), None, "{bad}");
    }
    assert_eq!(numbers(b"{\"a\xff\":1}"), None);
}

#[test]
fn the_limits_are_taken_whole_or_not_at_all() {
    let text = |format, audit: u64, launches: u64| {
        format!(r#"{{"format":{format},"audit_bytes":{audit},"launches":{launches}}}"#)
    };
    let read = |text: &str| Limits::parse(text.as_bytes());
    assert_eq!(read(&text(1, 4 << 30, 64)), Some(Limits::NORMAL));
    // The two ends.
    let least = Limits {
        audit_bytes: 128 << 20,
        launches: 1,
        memory_bytes: None,
    };
    assert_eq!(read(&text(1, 128 << 20, 1)), Some(least));
    let most = Limits {
        audit_bytes: u64::MAX,
        launches: 1024,
        memory_bytes: None,
    };
    assert_eq!(read(&text(1, u64::MAX, 1024)), Some(most));
    for bad in [
        text(0, 4 << 30, 64),
        text(2, 4 << 30, 64),
        text(1, (128 << 20) - 1, 64),
        text(1, 4 << 30, 0),
        text(1, 4 << 30, 1025),
        // It must not be cut to 32 bits, which would give 64.
        text(1, 4 << 30, (1 << 32) + 64),
        r#"{"audit_bytes":4294967296,"launches":64}"#.into(),
        r#"{"format":1,"launches":64}"#.into(),
        r#"{"format":1,"audit_bytes":4294967296}"#.into(),
        r#"{"format":1,"audit_bytes":4294967296,"launches":64,"memory_bytes":0}"#.into(),
        r#"{"format":1,"audit_bytes":4294967296,"launches":64,"other":1}"#.into(),
        "{}".into(),
    ] {
        assert_eq!(read(&bad), None, "{bad}");
    }
    // What an installation writes is read as the same.
    let own = Limits {
        audit_bytes: 1 << 31,
        launches: 3,
        memory_bytes: Some(5 << 30),
    };
    for limits in [Limits::NORMAL, own, least, most] {
        assert_eq!(read(&limits.text()), Some(limits));
    }
}

#[cfg(unix)]
mod files {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;
    use zcage_protocol::setting::{MOST, read};

    /// An empty folder that only this user can write to, and the user's number.
    fn folder(name: &str) -> (PathBuf, u32) {
        let at = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("setting-{name}"));
        let _ = fs::remove_dir_all(&at);
        fs::create_dir_all(&at).unwrap();
        mode(&at, 0o755);
        let owner = fs::metadata(&at).unwrap().uid();
        (at, owner)
    }

    fn mode(at: &Path, mode: u32) {
        fs::set_permissions(at, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn it_reads_what_is_there_and_says_when_nothing_is() {
        let (at, owner) = folder("there");
        let file = at.join("a.json");
        assert_eq!(read(&file, owner).unwrap(), None);
        assert_eq!(read(&at.join("none/a.json"), owner).unwrap(), None);
        fs::write(&file, "{}").unwrap();
        for good in [0o644, 0o600, 0o444, 0o755] {
            mode(&file, good);
            assert_eq!(read(&file, owner).unwrap().unwrap(), b"{}");
        }
        fs::write(&file, vec![b' '; MOST as usize]).unwrap();
        assert_eq!(read(&file, owner).unwrap().unwrap().len() as u64, MOST);
        fs::write(&file, vec![b' '; MOST as usize + 1]).unwrap();
        read(&file, owner).unwrap_err();
    }

    #[test]
    fn nobody_else_may_have_written_it() {
        let (at, owner) = folder("others");
        let file = at.join("a.json");
        fs::write(&file, "{}").unwrap();
        for bad in [0o664, 0o646, 0o666, 0o620, 0o602] {
            mode(&file, bad);
            read(&file, owner).unwrap_err();
        }
        mode(&file, 0o644);
        // Another owner, of both and of the file alone.
        read(&file, owner + 1).unwrap_err();
        for bad in [0o775, 0o757, 0o1777] {
            mode(&at, bad);
            read(&file, owner).unwrap_err();
            // Whoever can write there could have taken it away.
            read(&at.join("none.json"), owner).unwrap_err();
        }
        mode(&at, 0o755);
        read(&file, owner).unwrap();
    }

    #[test]
    fn the_file_has_an_owner_of_its_own() {
        // A folder and a file of two owners, without root: the system's own.
        let (owner, file) = (0, Path::new("/etc/hosts"));
        if fs::symlink_metadata("/etc").unwrap().is_dir() && file.exists() {
            read(file, owner).unwrap();
            read(file, owner + 1).unwrap_err();
        }
    }

    #[test]
    fn a_link_is_an_error_wherever_it_points() {
        let (at, owner) = folder("links");
        let (file, link) = (at.join("a.json"), at.join("b.json"));
        fs::write(&file, "{}").unwrap();
        for target in ["a.json", "nowhere", "b.json"] {
            symlink(target, &link).unwrap();
            read(&link, owner).unwrap_err();
            fs::remove_file(&link).unwrap();
        }
        let (other, _) = folder("links-other");
        fs::remove_dir(&other).unwrap();
        symlink(&at, &other).unwrap();
        read(&other.join("a.json"), owner).unwrap_err();
        fs::remove_file(&other).unwrap();
    }

    #[test]
    fn it_never_waits_for_a_pipe() {
        let (at, owner) = folder("pipe");
        let pipe = at.join("a.json");
        let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
        assert!(made.success());
        let (tell, told) = mpsc::channel();
        std::thread::spawn(move || tell.send(read(&pipe, owner).is_err()));
        assert_eq!(told.recv_timeout(Duration::from_secs(10)), Ok(true));
        read(&at, owner).unwrap_err();
    }

    #[test]
    fn a_setting_has_a_fixed_place() {
        for bad in ["a.json", "", "/", "./a.json"] {
            read(Path::new(bad), 0).unwrap_err();
        }
    }
}

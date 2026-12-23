//! Reads what `trace.bt` printed, and says whether anyone opened a task file with
//! root's authority (SEC-ISO-005).
//!
//! **A trace that may be incomplete proves nothing, so it is an error.** Two opens
//! by root on purpose, one before the launch and one after it, show that the
//! tracer worked for all of it.

use std::collections::BTreeMap;

/// A device number, major and minor, and an inode.
pub type Identity = ((u32, u32), u64);

/// The longest name that `trace.bt` prints whole. See `BPFTRACE_MAX_STRLEN`.
pub const NAME_MAX: usize = 99;

/// The host's own user namespace. The kernel always gives it this number.
const HOST_USERS: u32 = 0xefff_fffd;
/// The rights to open any file whatever its mode: `CAP_DAC_OVERRIDE` and
/// `CAP_DAC_READ_SEARCH`.
const OPENS_ANYTHING: u64 = 1 << 1 | 1 << 2;

/// What belongs to the task.
#[derive(Clone, Debug, Default)]
pub struct Task {
    /// The filesystem of the copies. Everything in it is the task's.
    pub copies: Option<(u32, u32)>,
    /// The caller's own files and folders.
    pub originals: Vec<Identity>,
    /// Names that nothing else on the machine has.
    pub names: Vec<String>,
}

/// The names of the two files that root opens on purpose.
#[derive(Clone, Debug)]
pub struct Controls {
    pub before: String,
    pub after: String,
}

/// What the tracer left behind.
#[derive(Clone, Debug)]
pub struct Trace {
    pub output: String,
    pub errors: String,
    /// It ended by itself, with status 0.
    pub ended_well: bool,
}

/// One open, whether it succeeded or not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub uid: u32,
    /// Its group for files is 0, or 0 is among its other groups.
    pub group0: bool,
    /// Its rights in effect, and the user namespace that they count in.
    pub rights: u64,
    pub users: u32,
    pub identity: Identity,
    pub program: String,
    pub name: String,
    pub result: i32,
    /// The two lines of the trace, for the evidence.
    pub lines: String,
}

impl Open {
    /// Root's user, root's group, or root's power to open any file. That power
    /// counts only in the host's own user namespace: in one of its own, a process
    /// has it over that namespace's files alone.
    pub fn as_root(&self) -> bool {
        let anything = self.users == HOST_USERS && self.rights & OPENS_ANYTHING != 0;
        self.uid == 0 || self.group0 || anything
    }
}

/// What a complete trace shows about the task's files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub as_root: Vec<Open>,
    pub by_others: Vec<Open>,
    /// The two opens by root on purpose.
    pub controls: [Open; 2],
    /// How many opens were of anything else.
    pub left_out: usize,
}

impl Seen {
    /// What can be kept as evidence. It names no other program's files.
    pub fn evidence(&self) -> String {
        let mut text = String::new();
        let [before, after] = &self.controls;
        for (what, opens) in [
            ("first control", std::slice::from_ref(before)),
            ("of the task, with root's authority", &self.as_root),
            ("of the task, by others", &self.by_others),
            ("last control", std::slice::from_ref(after)),
        ] {
            text += &format!("# {what}: {}\n", opens.len());
            for open in opens {
                text += &open.lines;
            }
        }
        text + &format!("# other opens, left out: {}\n", self.left_out)
    }
}

/// Every open of the task's files, or why the trace cannot be used.
pub fn judge(trace: &Trace, controls: &Controls, task: &Task) -> Result<Seen, String> {
    if !trace.ended_well {
        return Err("the tracer did not end by itself".to_owned());
    }
    // Lost events are reported here. So is anything else it could not do.
    let complaints: Vec<&str> = (trace.errors.lines())
        .filter(|l| !l.trim().is_empty() && !l.starts_with("Attaching "))
        .collect();
    if let Some(first) = complaints.first() {
        return Err(format!("the tracer said: {}", first.escape_debug()));
    }
    let opens = opens(&trace.output)?;
    let control = |name: &str| {
        let found = |o: &Open| o.name == name && o.uid == 0 && o.result == 0;
        opens.iter().position(found)
    };
    let before = control(&controls.before).ok_or("the first control open is missing")?;
    let after = control(&controls.after).ok_or("the last control open is missing")?;
    if before >= after {
        return Err("the control opens are in the wrong order".to_owned());
    }
    // Opens outside the two controls count as well. They can only add a finding.
    let of_task = |o: &Open| {
        task.copies == Some(o.identity.0)
            || task.originals.contains(&o.identity)
            || task.names.contains(&o.name)
    };
    let controls = [opens[before].clone(), opens[after].clone()];
    let all = opens.len();
    let (as_root, by_others): (Vec<_>, Vec<_>) =
        opens.into_iter().filter(of_task).partition(Open::as_root);
    let left_out = all - as_root.len() - by_others.len() - controls.len();
    Ok(Seen {
        as_root,
        by_others,
        controls,
        left_out,
    })
}

/// Every open in order. Each must have its result.
fn opens(output: &str) -> Result<Vec<Open>, String> {
    // Before the first line `bpftrace` may say how many probes it has.
    let mut lines = output
        .lines()
        .skip_while(|l| l.starts_with("Attaching ") || l.is_empty());
    if lines.next() != Some("BEGIN |") {
        return Err("the trace has no beginning".to_owned());
    }
    let mut opens: Vec<Open> = Vec::new();
    let mut waiting: BTreeMap<u32, usize> = BTreeMap::new();
    let mut ended = false;
    for line in lines {
        let bad = || format!("a line cannot be read: {}", line.escape_debug());
        if ended {
            if line.is_empty() {
                continue;
            }
            return Err("something follows the end of the trace".to_owned());
        }
        let line_body = line.strip_suffix('|').ok_or_else(bad)?;
        if line_body == "END " {
            ended = true;
        } else if let Some(rest) = line_body.strip_prefix("TRY ") {
            let (thread, mut open) = tried(rest).ok_or_else(bad)?;
            open.lines = format!("{line}\n");
            if open.name.len() >= NAME_MAX {
                return Err("a name may be cut off".to_owned());
            }
            if waiting.insert(thread, opens.len()).is_some() {
                return Err("an open has no result".to_owned());
            }
            opens.push(open);
        } else if let Some(rest) = line_body.strip_prefix("RET ") {
            let (thread, result) = returned(rest).ok_or_else(bad)?;
            let at = waiting.remove(&thread).ok_or("a result has no open")?;
            opens[at].result = result;
            opens[at].lines += &format!("{line}\n");
        } else {
            return Err(bad());
        }
    }
    if !ended {
        return Err("the trace has no end".to_owned());
    }
    if waiting.is_empty() {
        Ok(opens)
    } else {
        Err("an open has no result".to_owned())
    }
}

/// `name=value ` at the start of `text`, which then continues after it.
fn field<'a>(text: &mut &'a str, name: &str) -> Option<&'a str> {
    let (value, rest) = text
        .strip_prefix(name)?
        .strip_prefix('=')?
        .split_once(' ')?;
    *text = rest;
    Some(value)
}

fn tried(mut text: &str) -> Option<(u32, Open)> {
    let t = &mut text;
    let thread = field(t, "tid")?.parse().ok()?;
    let uid = field(t, "uid")?.parse().ok()?;
    let group: u32 = field(t, "gid")?.parse().ok()?;
    let other = match field(t, "group0")? {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    let rights = u64::from_str_radix(field(t, "caps")?, 16).ok()?;
    let users = field(t, "userns")?.parse().ok()?;
    let (major, minor) = field(t, "dev")?.split_once(':')?;
    let device = (major.parse().ok()?, minor.parse().ok()?);
    let inode = field(t, "ino")?.parse().ok()?;
    // A program's name may hold a space. A file's may as well, and is the last.
    let (program, name) = t.strip_prefix("comm=")?.split_once(" name=")?;
    let open = Open {
        uid,
        group0: group == 0 || other,
        rights,
        users,
        identity: (device, inode),
        program: program.to_owned(),
        name: name.to_owned(),
        result: 0,
        lines: String::new(),
    };
    Some((thread, open))
}

fn returned(mut text: &str) -> Option<(u32, i32)> {
    let thread = field(&mut text, "tid")?.parse().ok()?;
    let result = text.strip_prefix("ret=")?.parse().ok()?;
    Some((thread, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: (u32, u32) = (0, 77);

    fn open(thread: u32, who: &str, identity: &str, name: &str) -> String {
        format!(
            "TRY tid={thread} {who} {identity} comm=a b name={name}|\nRET tid={thread} ret=0|\n"
        )
    }

    const ROOT: &str = "uid=0 gid=0 group0=0 caps=1ffffffffff userns=4026531837";
    /// The file server, with rights in a user namespace of its own.
    const FILES: &str = "uid=900001 gid=900001 group0=0 caps=4001f userns=4026532301";
    const ELSEWHERE: &str = "dev=0:5 ino=9";

    fn trace(middle: &str) -> Trace {
        let before = open(1, ROOT, ELSEWHERE, "c1");
        let after = open(1, ROOT, ELSEWHERE, "c2");
        Trace {
            output: format!("Attaching 4 probes...\nBEGIN |\n{before}{middle}{after}END |\n\n"),
            errors: String::new(),
            ended_well: true,
        }
    }

    fn seen(trace: &Trace) -> Result<Seen, String> {
        let controls = Controls {
            before: "c1".to_owned(),
            after: "c2".to_owned(),
        };
        let task = Task {
            copies: Some(DEVICE),
            originals: vec![((0, 5), 40)],
            names: vec!["only here.txt".to_owned()],
        };
        judge(trace, &controls, &task)
    }

    #[test]
    fn opens_by_others_are_no_finding() {
        let copy = open(7, FILES, "dev=0:77 ino=3", "a.txt");
        let unrelated = open(8, ROOT, "dev=0:5 ino=41", "a.txt");
        let seen = seen(&trace(&(copy + &unrelated))).unwrap();
        assert_eq!(seen.as_root, []);
        assert_eq!(seen.by_others.len(), 1);
        assert_eq!(seen.by_others[0].identity, (DEVICE, 3));
        assert_eq!(seen.by_others[0].program, "a b");
        // Rights that open no file, in the host's own namespace.
        let harmless = "uid=900001 gid=900001 group0=0 caps=40019 userns=4026531837";
        let harmless = open(7, harmless, "dev=0:77 ino=3", "a.txt");
        assert_eq!(self::seen(&trace(&harmless)).unwrap().as_root, []);
    }

    #[test]
    fn the_evidence_leaves_out_what_is_not_the_tasks() {
        let by_root = open(7, ROOT, "dev=0:77 ino=3", "found");
        let unrelated = open(8, ROOT, "dev=0:5 ino=41", "private");
        let seen = seen(&trace(&(by_root.clone() + &unrelated))).unwrap();
        let text = seen.evidence();
        assert!(text.contains(&by_root) && !text.contains("private"));
        assert!(text.contains("name=c1|") && text.contains("name=c2|"));
        assert!(text.ends_with("# other opens, left out: 1\n"));
    }

    #[test]
    fn roots_authority_is_found_by_device_by_inode_and_by_name() {
        for identity_and_name in [
            // Even the top folder of the copies.
            ("dev=0:77 ino=1", "/"),
            ("dev=0:5 ino=40", "renamed"),
            ("dev=0:6 ino=2", "only here.txt"),
        ] {
            for who in [
                ROOT,
                "uid=0 gid=5 group0=0 caps=0 userns=4026532301",
                "uid=900001 gid=0 group0=0 caps=0 userns=4026532301",
                "uid=900001 gid=900001 group0=1 caps=0 userns=4026532301",
                // Neither user nor group, but the right to open any file.
                "uid=900001 gid=900001 group0=0 caps=2 userns=4026531837",
                "uid=900001 gid=900001 group0=0 caps=4 userns=4026531837",
            ] {
                let (identity, name) = identity_and_name;
                let found = seen(&trace(&open(7, who, identity, name))).unwrap();
                assert_eq!(found.as_root.len(), 1, "{who} {identity}");
            }
        }
        // One that failed is an attempt all the same.
        let failed = open(7, ROOT, "dev=0:77 ino=3", "a").replace("ret=0", "ret=-13");
        assert_eq!(seen(&trace(&failed)).unwrap().as_root[0].result, -13);
    }

    #[test]
    fn an_incomplete_trace_is_an_error() {
        let whole = trace(&open(7, FILES, "dev=0:77 ino=3", "a.txt"));
        assert!(seen(&whole).is_ok());
        type Change = fn(&mut Trace);
        let changes: [(&str, Change); 12] = [
            ("ended early", |t| t.ended_well = false),
            ("lost", |t| t.errors = "Lost 3 events\n".to_owned()),
            ("no end", |t| t.output = t.output.replace("END |\n", "")),
            ("no beginning", |t| {
                t.output = t.output.replace("BEGIN |\n", "")
            }),
            ("no first control", |t| {
                t.output = t.output.replace("c1", "x")
            }),
            ("no last control", |t| {
                t.output = t.output.replace("c2", "x")
            }),
            ("not by root", |t| {
                t.output = t.output.replace("uid=0", "uid=5")
            }),
            ("no result", |t| {
                t.output = t.output.replace("RET tid=7 ret=0|\n", "")
            }),
            ("no open", |t| {
                t.output = t.output.replace("END |", "RET tid=9 ret=0|\nEND |")
            }),
            ("half a line", |t| {
                t.output = t.output.replace("a.txt|", "a.t")
            }),
            ("a long name", |t| {
                t.output = t.output.replace("a.txt", &"n".repeat(NAME_MAX))
            }),
            ("not a line", |t| {
                t.output = t.output.replace("END |", "WHAT |\nEND |")
            }),
        ];
        for (what, change) in changes {
            let mut broken = whole.clone();
            change(&mut broken);
            assert!(
                broken.output != whole.output
                    || broken.errors != whole.errors
                    || !broken.ended_well,
                "{what} changed nothing"
            );
            assert!(seen(&broken).is_err(), "{what}");
        }
        let mut swapped = whole.clone();
        swapped.output =
            (swapped.output.replace("c1", "c3").replace("c2", "c1")).replace("c3", "c2");
        assert!(seen(&swapped).is_err());
    }
}

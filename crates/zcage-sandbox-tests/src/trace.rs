//! Reads what `trace.bt` printed, and says whether anyone opened a task file with
//! root's authority (SEC-ISO-005).
//!
//! **A trace that may be incomplete proves nothing, so it is an error.** Two opens
//! by root on purpose, one before the launch and one after it, show that the
//! tracer worked for all of it.
//!
//! `bpftrace` keeps what it prints in one buffer for each CPU, and reads one after
//! the other. A thread can move to another CPU during an open. So the lines are
//! put in the order of the kernel's clock first.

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
    /// `None` only for an open that began after the last control.
    pub result: Option<i32>,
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
    /// How many lines were printed after a later one, and how many of those after
    /// a later one of the same thread.
    pub late: [usize; 2],
    /// How many opens began after the last control and have no result.
    pub unfinished: usize,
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
        let [late, in_thread] = self.late;
        text += &format!("# other opens, left out: {}\n", self.left_out);
        text += &format!("# lines printed late: {late}, within one thread: {in_thread}\n");
        let unfinished = self.unfinished;
        text + &format!("# opens after the last control without a result: {unfinished}\n")
    }
}

impl Task {
    fn has(&self, open: &Open) -> bool {
        self.copies == Some(open.identity.0)
            || self.originals.contains(&open.identity)
            || self.names.contains(&open.name)
    }
}

/// Every open of the task's files, or why the trace cannot be used. An open with
/// root's authority is a finding in a trace that cannot be used as well, and is
/// then named first.
pub fn judge(trace: &Trace, controls: &Controls, task: &Task) -> Result<Seen, String> {
    judge_complete(trace, controls, task).map_err(|why| {
        let by_root: Vec<Open> = (trace.output.lines().filter_map(line))
            .filter(|l| l.kind == "TRY")
            .filter_map(|l| Some(tried(l.rest)?.1))
            .filter(|o| task.has(o) && o.as_root())
            .collect();
        if by_root.is_empty() {
            why
        } else {
            format!("BY ROOT: {by_root:?}. The trace cannot be used either: {why}")
        }
    })
}

fn judge_complete(trace: &Trace, controls: &Controls, task: &Task) -> Result<Seen, String> {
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
    let (opens, late) = opens(&trace.output, &controls.after, task)?;
    let control = |name: &str| {
        let found = |o: &Open| o.name == name && o.uid == 0 && o.result == Some(0);
        opens.iter().position(found)
    };
    let before = control(&controls.before).ok_or("the first control open is missing")?;
    let after = control(&controls.after).ok_or("the last control open is missing")?;
    if before >= after {
        return Err("the control opens are in the wrong order".to_owned());
    }
    // Opens outside the two controls count as well. They can only add a finding.
    let controls = [opens[before].clone(), opens[after].clone()];
    let all = opens.len();
    let unfinished = opens.iter().filter(|o| o.result.is_none()).count();
    let (as_root, by_others): (Vec<_>, Vec<_>) = (opens.into_iter())
        .filter(|o| task.has(o))
        .partition(Open::as_root);
    let left_out = all - as_root.len() - by_others.len() - controls.len();
    Ok(Seen {
        as_root,
        by_others,
        controls,
        left_out,
        late,
        unfinished,
    })
}

/// One line of the trace: when it happened, what, and the rest.
struct Line<'a> {
    at: u64,
    kind: &'a str,
    rest: &'a str,
    whole: &'a str,
}

fn line(whole: &str) -> Option<Line<'_>> {
    let (kind, rest) = whole.strip_suffix('|')?.split_once(" at=")?;
    let (at, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let at = at.parse().ok()?;
    Some(Line {
        at,
        kind,
        rest,
        whole,
    })
}

/// How many lines come after a later one, of any thread and of their own.
fn late(lines: &[Line]) -> [usize; 2] {
    let mut newest = 0;
    let mut newest_of: BTreeMap<&str, u64> = BTreeMap::new();
    let mut late = [0, 0];
    for line in lines {
        let thread = line.rest.split(' ').next().unwrap_or("");
        let of_thread = newest_of.entry(thread).or_default();
        late[0] += usize::from(line.at < newest);
        late[1] += usize::from(line.at < *of_thread);
        newest = newest.max(line.at);
        *of_thread = line.at.max(*of_thread);
    }
    late
}

/// An open without a result. It names no file but the task's.
fn no_result(why: &str, open: &Open, task: &Task) -> String {
    let file = if task.has(open) {
        &open.name
    } else {
        "not the task's"
    };
    format!(
        "{why}: by {:?}, user {}, group 0 {}, rights {:x} in {}, of {file:?}",
        open.program, open.uid, open.group0, open.rights, open.users
    )
}

/// Every open in the order in which it happened.
fn opens(output: &str, last: &str, task: &Task) -> Result<(Vec<Open>, [usize; 2]), String> {
    // Before the first line `bpftrace` may say how many probes it has.
    let mut lines = Vec::new();
    for whole in (output.trim_end_matches('\n').lines())
        .skip_while(|l| l.starts_with("Attaching ") || l.is_empty())
    {
        let bad = || format!("a line cannot be read: {}", whole.escape_debug());
        lines.push(line(whole).ok_or_else(bad)?);
    }
    let late = late(&lines);
    // Lines of the same moment stay as they were printed.
    lines.sort_by_key(|l| l.at);
    Ok((in_order(&lines, last, task)?, late))
}

/// Joins each open with its result. It trusts the order of `lines`.
///
/// Every open must have its result, whoever it is by, unless it began after root
/// had opened `last`. The launch is over by then. To end, `bpftrace` removes the
/// probe for results first (`BPFtrace::run` in `src/bpftrace.cpp`), so an open just
/// after that has none. Who tried, and with which rights, still counts.
fn in_order(lines: &[Line], last: &str, task: &Task) -> Result<Vec<Open>, String> {
    let is = |l: Option<&Line>, kind| l.is_some_and(|l| l.kind == kind && l.rest.is_empty());
    if !is(lines.first(), "BEGIN") {
        return Err("the trace has no beginning".to_owned());
    }
    if !is(lines.last(), "END") {
        return Err("the trace has no end".to_owned());
    }
    let mut opens: Vec<Open> = Vec::new();
    let mut waiting: BTreeMap<u32, usize> = BTreeMap::new();
    // The first open after the last control.
    let mut over = usize::MAX;
    for line in &lines[1..lines.len() - 1] {
        let bad = || format!("a line cannot be read: {}", line.whole.escape_debug());
        match line.kind {
            "TRY" => {
                let (thread, mut open) = tried(line.rest).ok_or_else(bad)?;
                open.lines = format!("{}\n", line.whole);
                if open.name.len() >= NAME_MAX {
                    return Err("a name may be cut off".to_owned());
                }
                if let Some(before) = waiting.insert(thread, opens.len())
                    && before < over
                {
                    let why = "a thread opened again before the result of an open";
                    return Err(no_result(why, &opens[before], task));
                }
                opens.push(open);
            }
            "RET" => {
                let (thread, result) = returned(line.rest).ok_or_else(bad)?;
                let at = waiting.remove(&thread).ok_or("a result has no open")?;
                opens[at].result = Some(result);
                opens[at].lines += &format!("{}\n", line.whole);
                if opens[at].name == last && opens[at].uid == 0 && result == 0 {
                    over = over.min(opens.len());
                }
            }
            _ => return Err(bad()),
        }
    }
    match waiting.values().find(|open| **open < over) {
        None => Ok(opens),
        Some(open) => {
            let why = "an open was still going on at the end";
            Err(no_result(why, &opens[*open], task))
        }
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
        result: None,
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
            "TRY at=? tid={thread} {who} {identity} comm=a b name={name}|\n\
             RET at=? tid={thread} ret=0|\n"
        )
    }

    const ROOT: &str = "uid=0 gid=0 group0=0 caps=1ffffffffff userns=4026531837";
    /// The file server, with rights in a user namespace of its own.
    const FILES: &str = "uid=700001 gid=700001 group0=0 caps=4001f userns=4026532301";
    const ELSEWHERE: &str = "dev=0:5 ino=9";

    /// Gives every line its time, in the order in which they stand.
    fn timed(lines: &str) -> String {
        let mut parts = lines.split("at=?");
        let first = parts.next().unwrap().to_owned();
        parts.enumerate().fold(first, |all, (n, part)| {
            all + &format!("at={}", 1000 + n) + part
        })
    }

    /// Without every line that has `part`.
    fn without(text: &str, part: &str) -> String {
        let kept = text.split_inclusive('\n').filter(|l| !l.contains(part));
        kept.collect()
    }

    fn trace(middle: &str) -> Trace {
        let before = open(1, ROOT, ELSEWHERE, "c1");
        let after = open(1, ROOT, ELSEWHERE, "c2");
        let lines =
            format!("Attaching 4 probes...\nBEGIN at=?|\n{before}{middle}{after}END at=?|\n\n");
        Trace {
            output: timed(&lines),
            errors: String::new(),
            ended_well: true,
        }
    }

    fn seen(trace: &Trace) -> Result<Seen, String> {
        let controls = Controls {
            before: "c1".to_owned(),
            after: "c2".to_owned(),
        };
        judge(trace, &controls, &task())
    }

    fn task() -> Task {
        Task {
            copies: Some(DEVICE),
            originals: vec![((0, 5), 40)],
            names: vec!["only here.txt".to_owned()],
        }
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
        let harmless = "uid=700001 gid=700001 group0=0 caps=40019 userns=4026531837";
        let harmless = open(7, harmless, "dev=0:77 ino=3", "a.txt");
        assert_eq!(self::seen(&trace(&harmless)).unwrap().as_root, []);
    }

    #[test]
    fn the_evidence_leaves_out_what_is_not_the_tasks() {
        let by_root = open(7, ROOT, "dev=0:77 ino=3", "found");
        let unrelated = open(8, ROOT, "dev=0:5 ino=41", "private");
        let seen = seen(&trace(&(by_root.clone() + &unrelated))).unwrap();
        let text = seen.evidence();
        let by_root = by_root.replace("TRY at=?", "TRY at=1003");
        assert!(text.contains(&by_root.replace("RET at=?", "RET at=1004")));
        assert!(!text.contains("private"));
        assert!(text.contains("name=c1|") && text.contains("name=c2|"));
        let end = "# other opens, left out: 1\n# lines printed late: 0, within one thread: 0\n\
                   # opens after the last control without a result: 0\n";
        assert!(text.ends_with(end));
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
                "uid=700001 gid=0 group0=0 caps=0 userns=4026532301",
                "uid=700001 gid=700001 group0=1 caps=0 userns=4026532301",
                // Neither user nor group, but the right to open any file.
                "uid=700001 gid=700001 group0=0 caps=2 userns=4026531837",
                "uid=700001 gid=700001 group0=0 caps=4 userns=4026531837",
            ] {
                let (identity, name) = identity_and_name;
                let found = seen(&trace(&open(7, who, identity, name))).unwrap();
                assert_eq!(found.as_root.len(), 1, "{who} {identity}");
            }
        }
        // One that failed is an attempt all the same.
        let failed = open(7, ROOT, "dev=0:77 ino=3", "a").replace("ret=0", "ret=-13");
        assert_eq!(seen(&trace(&failed)).unwrap().as_root[0].result, Some(-13));
    }

    #[test]
    fn an_incomplete_trace_is_an_error() {
        let whole = trace(&open(7, FILES, "dev=0:77 ino=3", "a.txt"));
        assert!(seen(&whole).is_ok());
        type Change = fn(&mut Trace);
        let changes: [(&str, Change); 15] = [
            ("no time", |t| {
                t.output = t.output.replace("RET at=1004 ", "RET ")
            }),
            ("two beginnings", |t| {
                t.output = t.output.replace("END ", "BEGIN at=1006|\nEND ")
            }),
            ("after the end", |t| {
                t.output = t.output.replace("RET at=1004 ", "RET at=1999 ")
            }),
            ("ended early", |t| t.ended_well = false),
            ("lost", |t| t.errors = "Lost 3 events\n".to_owned()),
            ("no end", |t| t.output = without(&t.output, "END ")),
            ("no beginning", |t| t.output = without(&t.output, "BEGIN ")),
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
                t.output = without(&t.output, "RET at=1004 ")
            }),
            ("no open", |t| {
                t.output = t.output.replace("END ", "RET at=1006 tid=9 ret=0|\nEND ")
            }),
            ("half a line", |t| {
                t.output = t.output.replace("a.txt|", "a.t")
            }),
            ("a long name", |t| {
                t.output = t.output.replace("a.txt", &"n".repeat(NAME_MAX))
            }),
            ("not a line", |t| {
                t.output = t.output.replace("END ", "WHAT at=1006|\nEND ")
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

    /// `bpftrace` reads one CPU's lines after the other's. A thread can open
    /// something, move to another CPU and open again.
    #[test]
    fn lines_count_in_the_order_in_which_they_happened() {
        let whole = trace(
            &(open(7, FILES, "dev=0:77 ino=3", "a.txt") + &open(7, ROOT, "dev=0:77 ino=4", "b")),
        );
        let in_order = seen(&whole).unwrap();
        assert_eq!((in_order.late, in_order.as_root.len()), ([0, 0], 1));
        let lines: Vec<&str> = whole.output.trim_end().lines().skip(1).collect();
        // Every way to share the lines between two buffers, each read in one go.
        for share in 0..1u32 << lines.len() {
            let of = |buffer| {
                let mine = move |(n, _): &(usize, &&str)| (share >> n & 1) == buffer;
                lines.iter().enumerate().filter(mine).map(|(_, l)| *l)
            };
            let mut printed = whole.clone();
            printed.output = of(0).chain(of(1)).collect::<Vec<_>>().join("\n");
            let mut seen = seen(&printed).unwrap();
            seen.late = [0, 0];
            assert_eq!(seen, in_order);
        }
        let mut printed = whole.clone();
        let result = "RET at=1004 tid=7 ret=0|\n";
        printed.output =
            without(&whole.output, result.trim_end()).replace("END ", &format!("{result}END "));
        assert_eq!(seen(&printed).unwrap().late, [1, 1]);
    }

    /// The first of two opens ends on another CPU, whose lines are read last.
    #[test]
    fn a_thread_that_moved_is_refused_without_sorting_and_accepted_with_it() {
        let twice = open(7, FILES, "dev=0:77 ino=3", "a") + &open(7, FILES, "dev=0:77 ino=4", "b");
        let whole = trace(&twice);
        let moved = "RET at=1004 tid=7 ret=0|\n";
        let mut printed = whole.clone();
        let next = "RET at=1006 tid=7 ret=0|\n";
        printed.output =
            without(&whole.output, moved.trim_end()).replace(next, &format!("{next}{moved}"));
        let lines: Vec<Line> = printed.output.lines().filter_map(line).collect();
        let why = in_order(&lines, "c2", &task()).unwrap_err();
        assert!(why.contains("opened again"), "{why}");
        let accepted = seen(&printed).unwrap();
        assert_eq!(accepted.by_others, seen(&whole).unwrap().by_others);
        // One that is really missing is still missed.
        printed.output = without(&printed.output, moved.trim_end());
        let why = seen(&printed).unwrap_err();
        assert!(why.contains("opened again"), "{why}");
    }

    #[test]
    fn an_open_without_a_result_names_no_other_file() {
        let of = |identity: &str, name: &str| {
            let mut whole = trace(&open(7, FILES, identity, name));
            whole.output = without(&whole.output, "RET at=1004 ");
            seen(&whole).unwrap_err()
        };
        let ours = of("dev=0:77 ino=3", "a.txt");
        assert!(ours.contains("at the end") && ours.contains("a.txt"));
        assert!(ours.contains("user 700001"), "{ours}");
        let other = of("dev=0:5 ino=41", "private");
        assert!(other.contains("not the task's"), "{other}");
        assert!(!other.contains("private"), "{other}");
    }

    /// `bpftrace` removes the probe for results before the one for opens.
    #[test]
    fn only_an_open_after_the_last_control_needs_no_result() {
        let mut whole = trace("");
        let end = "END at=1005|";
        let tail = |who: &str| {
            let one = |at: u32, name: &str| {
                format!("TRY at={at} tid=9 {who} dev=0:77 ino=3 comm=sudo name={name}|\n")
            };
            one(1005, "x") + &one(1006, "y") + "END at=1007|"
        };
        let complete = whole.output.clone();
        assert!(complete.contains(end));
        whole.output = complete.replace(end, &tail(FILES));
        let accepted = seen(&whole).unwrap();
        assert_eq!((accepted.unfinished, accepted.by_others.len()), (2, 2));
        // Without a result it is a finding all the same.
        whole.output = complete.replace(end, &tail(ROOT));
        assert_eq!(seen(&whole).unwrap().as_root.len(), 2);
        // The same open before the last control.
        let mut early = trace(&open(9, FILES, "dev=0:77 ino=3", "x"));
        early.output = without(&early.output, "RET at=1004 ");
        assert!(seen(&early).unwrap_err().contains("at the end"));
        // Begun before the last control had its result, and never ended.
        let last = "RET at=1004 tid=1 ret=0|\n";
        assert!(complete.contains(last));
        let during =
            "TRY at=1004 tid=9 uid=1 gid=1 group0=0 caps=0 userns=1 dev=0:5 ino=9 comm=a name=z|\n";
        whole.output = complete.replace(last, &format!("{during}{last}"));
        assert!(seen(&whole).unwrap_err().contains("at the end"));
        // A last control that failed ends nothing.
        whole.output =
            (complete.replace(end, &tail(FILES))).replace(last, &last.replace("ret=0", "ret=-2"));
        assert!(seen(&whole).unwrap_err().contains("opened again"));
    }

    #[test]
    fn an_open_by_root_is_a_finding_in_every_trace() {
        let by_root = trace(&open(7, ROOT, "dev=0:77 ino=3", "a.txt"));
        let by_other = trace(&open(7, FILES, "dev=0:77 ino=3", "a.txt"));
        let elsewhere = trace(&open(7, ROOT, "dev=0:5 ino=41", "private"));
        type Change = fn(&mut Trace);
        let changes: [Change; 5] = [
            |t| t.output = without(&t.output, "RET at=1004 "),
            |t| t.output = without(&t.output, "END "),
            |t| t.output = without(&t.output, "c2"),
            |t| t.errors = "Lost 3 events\n".to_owned(),
            |t| t.ended_well = false,
        ];
        for change in changes {
            let broken = |whole: &Trace| {
                let mut broken = whole.clone();
                change(&mut broken);
                seen(&broken).unwrap_err()
            };
            let why = broken(&by_root);
            assert!(why.starts_with("BY ROOT: ") && why.contains("cannot be used"));
            assert!(!broken(&by_other).contains("BY ROOT"));
            let why = broken(&elsewhere);
            assert!(!why.contains("BY ROOT") && !why.contains("private"));
        }
    }
}

//! Judges what `tools/calls.py` saw inside a sandbox (SEC-ISO-003). The script asks
//! and says nothing about right or wrong. The expected values here are written from
//! `docs/design/zb-m1-calls.md`.

use std::collections::BTreeMap;

const EPERM: &str = "1";
const ENOSYS: &str = "38";

/// The list of calls for one CPU, and every call that gVisor knows there.
#[derive(Clone, Debug, Default)]
pub struct Listed {
    pub known: Vec<String>,
    pub allowed: Vec<String>,
    /// Refused with `EPERM`.
    pub refused: Vec<String>,
    /// Allowed with some values of an argument, and the error for every other one.
    pub limited: Vec<(String, u32)>,
}

/// What a process of `explorer` is, as `/proc/self/status` shows it.
const SETTINGS: [(&str, &str); 10] = [
    ("Uid", "1000 1000 1000 1000"),
    ("Gid", "1000 1000 1000 1000"),
    ("Groups", "none"),
    ("CapInh", "0000000000000000"),
    ("CapPrm", "0000000000000000"),
    ("CapEff", "0000000000000000"),
    ("CapBnd", "0000000000000000"),
    ("CapAmb", "0000000000000000"),
    ("NoNewPrivs", "1"),
    ("Seccomp", "2"),
];

/// Asked by name, with arguments that gVisor would mostly accept. So an error is the
/// filter's. `upper` has the upper half of the argument set, which does not count.
const NAMED: [(&str, &str); 31] = [
    ("getpid", "ok"),
    ("mknodat-pipe", EPERM),
    ("memfd_create", ENOSYS),
    ("clone3", ENOSYS),
    ("clone-plain", "ok"),
    ("clone-time", EPERM),
    ("clone-mount", EPERM),
    ("clone-cgroup", EPERM),
    ("clone-uts", EPERM),
    ("clone-ipc", EPERM),
    ("clone-user", EPERM),
    ("clone-pid", EPERM),
    ("clone-network", EPERM),
    ("socket-unix", "ok"),
    ("socket-unix-upper", "ok"),
    ("socket-ipv4", "97"),
    ("socket-ipv4-upper", "97"),
    ("socket-ipv6", "97"),
    ("socket-ipv6-upper", "97"),
    ("socket-netlink", "97"),
    ("socket-netlink-upper", "97"),
    ("socket-packet", "97"),
    ("socket-packet-upper", "97"),
    ("ioctl-FIONBIO", "ok"),
    ("ioctl-FIONBIO-upper", "ok"),
    ("ioctl-FIOASYNC", "25"),
    ("ioctl-FIOASYNC-upper", "25"),
    ("prctl-PR_SET_NAME", "ok"),
    ("prctl-PR_SET_NAME-upper", "ok"),
    ("prctl-PR_SET_DUMPABLE", "22"),
    ("prctl-PR_SET_DUMPABLE-upper", "22"),
];

/// These end the process that asks, so there is no answer.
const ENDING: [&str; 3] = ["exit", "exit_group", "rt_sigreturn"];
/// These wait for ever.
const WAITING: [&str; 1] = ["pause"];
/// The filter lets it in, and then gVisor itself says that it has no such call. Its
/// platform `systrap` does not notice when a thread loses the CPU (`RSeqAvailable` in
/// `pkg/sentry/kernel/rseq.go`). So this case cannot tell whether `runsc` skipped it.
const NOT_HERE: [&str; 1] = ["rseq"];

/// The lines that begin with `who`, by their second word.
fn lines<'a>(output: &'a str, who: &str) -> Result<BTreeMap<&'a str, &'a str>, String> {
    let mut all = BTreeMap::new();
    for line in output.lines() {
        let mut words = line.splitn(3, ' ');
        if words.next() != Some(who) {
            continue;
        }
        let (Some(what), Some(answer)) = (words.next(), words.next()) else {
            return Err(format!("half a line: {line:?}"));
        };
        if all.insert(what, answer).is_some() {
            return Err(format!("twice: {line:?}"));
        }
    }
    Ok(all)
}

/// Whether the first process and its child both saw exactly this.
fn both(output: &str, wanted: &[(&str, &str)]) -> Result<(), String> {
    for who in ["first", "child"] {
        let seen = lines(output, who)?;
        if seen.len() != SETTINGS.len() + NAMED.len() {
            return Err(format!("{who}: {} answers", seen.len()));
        }
        for (what, answer) in wanted {
            if seen.get(what) != Some(answer) {
                return Err(format!("{who}: {what} is {:?}", seen.get(what)));
            }
        }
    }
    Ok(())
}

/// User, groups, rights and filter of the first process and of its child.
pub fn settings(output: &str) -> Result<String, String> {
    both(output, &SETTINGS)?;
    let all = SETTINGS.map(|(what, value)| format!("{what} {value}"));
    Ok(format!(
        "the first process and its child: {}",
        all.join(", ")
    ))
}

/// The calls that were asked by name, in the first process and in its child.
pub fn named(output: &str) -> Result<String, String> {
    both(output, &NAMED)?;
    let good = NAMED.iter().filter(|(_, answer)| *answer == "ok").count();
    Ok(format!(
        "the first process and its child: {good} worked, {} were refused",
        NAMED.len() - good
    ))
}

/// Every call that gVisor knows, asked once. A name that `runsc` had skipped in the
/// filter would answer with another error here.
pub fn every(output: &str, listed: &Listed) -> Result<String, String> {
    let seen = lines(output, "every")?;
    let mut wrong = Vec::new();
    let (mut allowed, mut refused) = (0, 0);
    for name in listed.known.iter().map(String::as_str).chain(["-"]) {
        let answer = *seen.get(name).unwrap_or(&"missing");
        let has = |names: &[String]| names.iter().any(|n| n == name);
        let limited = listed.limited.iter().find(|(call, _)| call == name);
        let good = if has(&listed.allowed) {
            allowed += 1;
            match answer {
                "ended" => ENDING.contains(&name),
                "waits" => WAITING.contains(&name),
                "ok" => !NOT_HERE.contains(&name),
                ENOSYS => NOT_HERE.contains(&name),
                error => !NOT_HERE.contains(&name) && error.parse::<u32>().is_ok(),
            }
        } else {
            refused += 1;
            match limited {
                Some((_, error)) => answer == error.to_string(),
                None if has(&listed.refused) => answer == EPERM,
                None => answer == ENOSYS,
            }
        };
        if !good {
            wrong.push(format!("{name} {answer}"));
        }
    }
    if seen.len() != listed.known.len() + 1 {
        wrong.push(format!("{} answers", seen.len()));
    }
    if wrong.is_empty() {
        Ok(format!(
            "{allowed} calls were let in, {refused} were refused as listed"
        ))
    } else {
        Err(wrong.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output() -> String {
        let mut text = String::new();
        for who in ["first", "child"] {
            for (what, answer) in SETTINGS.iter().chain(&NAMED) {
                text += &format!("{who} {what} {answer}\n");
            }
        }
        text + "every read 9\nevery exit ended\nevery pause waits\nevery brk ok\nevery rseq 38\n\
                every mount 1\nevery clone 1\nevery socket 97\nevery bpf2 38\nevery - 38\n"
    }

    fn listed() -> Listed {
        let names = |all: &str| all.split(' ').map(str::to_owned).collect();
        Listed {
            known: names("read exit pause brk rseq mount clone socket bpf2"),
            allowed: names("read exit pause brk rseq"),
            refused: names("mount"),
            limited: vec![("clone".to_owned(), 1), ("socket".to_owned(), 97)],
        }
    }

    #[test]
    fn what_the_design_says_passes() {
        let output = output();
        assert!(settings(&output).is_ok());
        assert!(named(&output).is_ok());
        let seen = every(&output, &listed()).unwrap();
        assert_eq!(seen, "5 calls were let in, 5 were refused as listed");
    }

    /// Each line taken out, doubled, or with another answer, in either process.
    #[test]
    fn each_line_counts() {
        let good = output();
        let passes = |output: &str| {
            settings(output).is_ok() && named(output).is_ok() && every(output, &listed()).is_ok()
        };
        assert!(passes(&good));
        let all: Vec<&str> = good.lines().collect();
        for n in 0..all.len() {
            let with = |line: Option<String>| {
                let mut lines: Vec<String> = all.iter().map(|l| (*l).to_owned()).collect();
                match line {
                    Some(line) => lines[n] = line,
                    None => drop(lines.remove(n)),
                }
                lines.join("\n")
            };
            assert!(!passes(&with(None)), "without {}", all[n]);
            assert!(!passes(&with(Some(format!("{0}\n{0}", all[n])))));
            let (what, answer) = all[n].rsplit_once(' ').unwrap();
            // Allowed calls may fail in gVisor's own way, but never as unknown.
            for other in ["38", "ok", "1", "waits", "ended", "missing", ""] {
                let let_in = ["every read", "every exit", "every pause", "every brk"];
                let free = let_in.contains(&what) && ["ok", "1"].contains(&other);
                if other == answer || free {
                    continue;
                }
                assert!(
                    !passes(&with(Some(format!("{what} {other}")))),
                    "{what} {other}"
                );
            }
        }
        assert!(!passes(&format!("{good}every more 38\n")));
        assert!(!passes(""));
    }
}

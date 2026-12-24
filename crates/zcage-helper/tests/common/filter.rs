//! What a filter of system calls answers, read in the way that `runsc` reads it. This
//! is written from `runsc/specutils/seccomp/seccomp.go` and `pkg/seccomp/seccomp.go`
//! at `release-20261222.0`, and apart from the code that builds the filter.
#![allow(dead_code)]

use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Allowed,
    /// Refused, with this error.
    Error(u64),
    /// Anything that this reader does not know. It is never the right answer.
    Unknown,
}

fn action(action: &Value, error: Option<&Value>) -> Answer {
    match action.as_str() {
        Some("SCMP_ACT_ALLOW") => Answer::Allowed,
        // Without a number, `runsc` takes EPERM.
        Some("SCMP_ACT_ERRNO") => Answer::Error(error.and_then(Value::as_u64).unwrap_or(1)),
        _ => Answer::Unknown,
    }
}

/// The first rule that names the call and whose conditions hold decides.
pub fn answer(filter: &Value, call: &str, arguments: [u64; 6]) -> Answer {
    for rule in filter["syscalls"].as_array().into_iter().flatten() {
        let named = rule["names"].as_array().into_iter().flatten();
        if !named.into_iter().any(|n| n == call) {
            continue;
        }
        let conditions = rule.get("args").and_then(Value::as_array);
        let conditions = conditions.map_or(&[][..], Vec::as_slice);
        let mut holds = Vec::new();
        let mut places = Vec::new();
        for c in conditions {
            let number = |name: &str| c[name].as_u64();
            let (Some(place), Some(mask), Some(value)) =
                (number("index"), number("value"), number("valueTwo"))
            else {
                return Answer::Unknown;
            };
            if c["op"] != "SCMP_CMP_MASKED_EQ" || place > 5 {
                return Answer::Unknown;
            }
            holds.push(arguments[place as usize] & mask == value);
            places.push(place);
        }
        places.sort_unstable();
        // Two conditions on one argument make the whole rule "one of them".
        let one_of = places.windows(2).any(|p| p[0] == p[1]);
        let matches = if one_of {
            holds.contains(&true)
        } else {
            !holds.contains(&false)
        };
        if matches {
            return action(&rule["action"], rule.get("errnoRet"));
        }
    }
    action(&filter["defaultAction"], filter.get("defaultErrnoRet"))
}

pub struct Known {
    pub name: &'static str,
    /// Whether each CPU has it: x86-64, ARM64.
    pub on: [bool; 2],
    pub works: bool,
}

pub const TABLE: &str = include_str!("../gvisor-calls.txt");

/// Every call that gVisor knows.
pub fn known() -> Vec<Known> {
    let lines = TABLE.lines().filter(|l| !l.starts_with('#'));
    let calls = lines.map(|line| {
        let words: Vec<_> = line.split(' ').collect();
        let [name, x86_64, arm64, support] = words[..] else {
            panic!("{line:?}")
        };
        Known {
            name,
            on: [x86_64 != "-", arm64 != "-"],
            works: ["full", "partly"].contains(&support),
        }
    });
    calls.collect()
}

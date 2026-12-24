//! The filter of `explorer` that also lets a task make IPv4 and IPv6 sockets, so that
//! the sandbox's network is tested by itself (SEC-NET-001). Only the tests' own program
//! has it.

use serde_json::{Value, json};

/// `AF_INET` and `AF_INET6`.
const FAMILIES: [u32; 2] = [2, 10];

/// `filter` with a rule more for each of the two, next to the one that allows
/// `AF_UNIX`. `None` if there is not exactly one such rule.
pub fn with_sockets(mut filter: Value) -> Option<Value> {
    let rules = filter["syscalls"].as_array_mut()?;
    let allows = |rule: &Value| {
        rule["names"] == json!(["socket"]) && rule["action"] == json!("SCMP_ACT_ALLOW")
    };
    let mut found = (0..rules.len()).filter(|&n| allows(&rules[n]));
    let (at, None) = (found.next()?, found.next()) else {
        return None;
    };
    for family in FAMILIES {
        let mut rule = rules[at].clone();
        *rule.pointer_mut("/args/0/valueTwo")? = json!(family);
        // Before the rule that refuses all others: `runsc` takes the first that fits.
        rules.insert(at + 1, rule);
    }
    Some(filter)
}

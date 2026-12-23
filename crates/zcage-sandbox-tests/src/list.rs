//! The committed list of cases against those that ran.

use std::collections::{BTreeMap, BTreeSet};

/// Each case's name and what must be seen, from `sandbox-cases.txt`.
pub fn parse(text: &str) -> Result<BTreeMap<&str, &str>, String> {
    let mut cases = BTreeMap::new();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (name, wanted) = line
            .split_once(' ')
            .ok_or_else(|| format!("no description: {line}"))?;
        if cases.insert(name, wanted.trim_start()).is_some() {
            return Err(format!("listed twice: {name}"));
        }
    }
    if cases.is_empty() {
        return Err("no case is listed".to_owned());
    }
    Ok(cases)
}

/// What one case showed. `Err` is a failure.
pub struct Ran {
    pub name: &'static str,
    pub observed: Result<String, String>,
}

/// Every reason why the run as a whole fails. None means that it passed.
pub fn faults(cases: &BTreeMap<&str, &str>, ran: &[Ran]) -> Vec<String> {
    let mut faults = Vec::new();
    let mut names = BTreeSet::new();
    for case in ran {
        if !names.insert(case.name) {
            faults.push(format!("{} ran twice", case.name));
        }
        if !cases.contains_key(case.name) {
            faults.push(format!("{} ran and is not listed", case.name));
        }
        if case.observed.is_err() {
            faults.push(format!("{} failed", case.name));
        }
    }
    for name in cases.keys().filter(|n| !names.contains(*n)) {
        faults.push(format!("{name} is listed and did not run"));
    }
    faults
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ran(name: &'static str, passed: bool) -> Ran {
        let seen = "seen".to_owned();
        Ran {
            name,
            observed: if passed { Ok(seen) } else { Err(seen) },
        }
    }

    #[test]
    fn only_exactly_the_listed_cases_pass() {
        let cases = parse("# why\n\na.b   first case\nc.d second\n").unwrap();
        assert_eq!(cases["a.b"], "first case");
        let count = |ran: &[Ran]| faults(&cases, ran).len();
        assert_eq!(count(&[ran("a.b", true), ran("c.d", true)]), 0);
        assert_eq!(count(&[ran("a.b", true), ran("c.d", false)]), 1);
        assert_eq!(count(&[ran("a.b", true)]), 1);
        assert_eq!(count(&[]), 2);
        let twice = [ran("a.b", true), ran("c.d", true), ran("c.d", true)];
        assert_eq!(count(&twice), 1);
        let more = [ran("a.b", true), ran("c.d", true), ran("e", true)];
        assert_eq!(count(&more), 1);
    }

    #[test]
    fn a_list_that_says_nothing_is_refused() {
        for bad in ["", "# only this\n", "a.b x\na.b y\n", "a.b\n"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let committed = include_str!("../../zcage-helper/sandbox-cases.txt");
        assert!(parse(committed).unwrap().len() > 30);
    }
}

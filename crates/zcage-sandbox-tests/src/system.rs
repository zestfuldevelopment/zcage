//! What the first lines of a run say about the machine (SEC-ISO-001).

use zcage_helper::evaluated::System;
use zcage_helper::preflight::{Facts, judge};
use zcage_protocol::message::needs::{Condition, State};

/// The system of this run and those that the helper takes, so that a new kernel of
/// GitHub's explains itself: then every launch is refused.
pub fn lines(facts: &Facts, tested: &[System]) -> String {
    let known = |text: &Option<String>| text.clone().unwrap_or_else(|| "not known".to_owned());
    let mut text = format!(
        "system: Linux {}, {:?}, pages of {:?} bytes, gVisor {}\n",
        known(&facts.kernel),
        facts.cpu,
        facts.page_size,
        known(&facts.gvisor_version),
    );
    for s in tested
        .iter()
        .filter(|s| facts.cpu.is_none_or(|cpu| s.cpu == cpu))
    {
        text += &format!(
            "expected: Linux {}, {:?}, pages of {} bytes, gVisor {}\n",
            s.series, s.cpu, s.page_size, s.gvisor
        );
    }
    if judge(facts, tested).state(Condition::TestedSystem) != State::Holds {
        text += "THIS SYSTEM IS NOT A TESTED ONE: the helper refuses every launch with \
                 not_evaluated. The list is crates/zcage-helper/src/evaluated.rs\n";
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcage_helper::evaluated::SYSTEMS;

    #[test]
    fn a_new_kernel_explains_itself() {
        for s in SYSTEMS {
            let mut facts = Facts {
                kernel: Some("7.0.0-1020-azure".to_owned()),
                cpu: Some(s.cpu),
                page_size: Some(s.page_size),
                gvisor_version: Some(s.gvisor.to_owned()),
                ..Facts::of_system(s.profile)
            };
            let said = lines(&facts, SYSTEMS);
            assert_eq!(said.lines().count(), 2, "{said}");
            facts.kernel = Some("7.1.0-1001-azure".to_owned());
            let said = lines(&facts, SYSTEMS);
            for part in [
                "Linux 7.1.0-1001-azure,",
                "expected: Linux 7.0,",
                "NOT A TESTED ONE",
            ] {
                assert!(said.contains(part), "{part}: {said}");
            }
        }
    }
}

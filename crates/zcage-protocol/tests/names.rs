//! SEC-PLAT-002: the names that zcage gives another program keep their bytes, and the
//! list has every one. They stand in audit records, so a change here changes records.

use std::collections::BTreeSet;
use zcage_protocol::message::audit::Refused;
use zcage_protocol::names::{reason, unmet};

#[test]
fn the_reasons_of_a_refusal() {
    let audit = [
        Refused::InvalidRequest,
        Refused::PlatformUnsupported { unmet: Vec::new() },
        Refused::ProfileUnsupported { unmet: Vec::new() },
        Refused::PrerequisiteUnmet {
            unmet: Vec::new(),
            after: None,
        },
        Refused::AuditUnavailable { after: None },
        Refused::InputNotGranted { after: 1 },
        Refused::InputRefused { after: 1 },
        Refused::OrderRefused { after: 1 },
    ];
    let mut names: Vec<&str> = audit.iter().map(Refused::name).collect();
    names.extend(["not_authorized", "cancelled"]);
    assert_eq!(reason::ALL, names);
    assert_eq!(
        reason::ALL[..8],
        [
            "invalid_request",
            "platform_unsupported",
            "profile_unsupported",
            "prerequisite_unmet",
            "audit_unavailable",
            "input_not_granted",
            "input_refused",
            "order_refused",
        ]
    );
}

#[test]
fn what_can_be_unmet() {
    assert_eq!(
        unmet::OTHERS,
        [
            "linux",
            "live_grant",
            "host_time",
            "committed_grant",
            "fresh_id",
            "inputs_within_limit",
            "rules_within_limit",
            "usable_store",
            "input_outside_zcage",
            "input_without_other_resource",
            "gvisor_backend",
            "explorer_profile",
            "read_only_inputs",
            "helper_access",
            "helper_access_not_checked",
        ]
    );
    let all = unmet::all();
    let once: BTreeSet<&String> = all.iter().collect();
    assert_eq!(once.len(), all.len(), "a name is there twice: {all:?}");
    for name in ["backend_missing", "noswap", "collector_not_checked"] {
        assert!(all.iter().any(|one| one == name), "{name}");
    }
}

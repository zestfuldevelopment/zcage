//! The names that zcage gives to another program for why it did not go ahead
//! (SEC-PLAT-002). **Each is written here once.** [`reason::ALL`] and [`unmet::all`]
//! list every one that the code knows, and each of them has a sentence for people.

use crate::message::needs::Condition;

/// A constant for each name, and a list of them all, so that none is left out of it.
macro_rules! names {
    ($list:ident: $($name:ident = $text:literal,)*) => {
        $(pub const $name: &str = $text;)*
        pub const $list: &[&str] = &[$($name),*];
    };
}

/// Why a launch was refused: the audit's `reason`, and two more.
pub mod reason {
    /// Not a reason: what `zcage result` says in place of one that this release does not
    /// know, such as one that an older or a newer zcage recorded. **It is in no list,** so
    /// that a caller reads it as a word that it doesn't know.
    pub const NOT_KNOWN_HERE: &str = "not_known_here";

    names! { ALL:
        INVALID_REQUEST = "invalid_request",
        PLATFORM_UNSUPPORTED = "platform_unsupported",
        PROFILE_UNSUPPORTED = "profile_unsupported",
        PREREQUISITE_UNMET = "prerequisite_unmet",
        AUDIT_UNAVAILABLE = "audit_unavailable",
        INPUT_NOT_GRANTED = "input_not_granted",
        INPUT_REFUSED = "input_refused",
        ORDER_REFUSED = "order_refused",
        // No input was granted. The audit has the decisions, and no `launch.refused`.
        NOT_AUTHORIZED = "not_authorized",
        // Stopped before the start. **Nothing writes it yet.**
        CANCELLED = "cancelled",
    }
}

/// What is missing.
pub mod unmet {
    use super::Condition;

    // Those that are no word for a condition of the machine.
    names! { OTHERS:
        LINUX = "linux",
        LIVE_GRANT = "live_grant",
        HOST_TIME = "host_time",
        COMMITTED_GRANT = "committed_grant",
        FRESH_ID = "fresh_id",
        INPUTS_WITHIN_LIMIT = "inputs_within_limit",
        RULES_WITHIN_LIMIT = "rules_within_limit",
        USABLE_STORE = "usable_store",
        INPUT_OUTSIDE_ZCAGE = "input_outside_zcage",
        INPUT_WITHOUT_OTHER_RESOURCE = "input_without_other_resource",
        GVISOR_BACKEND = "gvisor_backend",
        EXPLORER_PROFILE = "explorer_profile",
        READ_ONLY_INPUTS = "read_only_inputs",
        // The user has no socket at the helper. **Nothing writes these two yet.**
        HELPER_ACCESS = "helper_access",
        HELPER_ACCESS_NOT_CHECKED = "helper_access_not_checked",
    }

    /// Every name: the others, and for each condition the word for each way in which
    /// it can fail and the word for when nobody checked it.
    pub fn all() -> Vec<String> {
        let mut all: Vec<String> = OTHERS.iter().map(|&name| name.to_owned()).collect();
        for &condition in Condition::ALL {
            all.extend(condition.reasons().iter().map(|&why| condition.lacks(why)));
            all.push(condition.not_checked());
        }
        all
    }
}

//! One short English sentence for each reason of a refusal and each name of what is
//! unmet, with what the owner can do. zcage's own text uses them, and a caller can
//! copy them from `texts.json` beside the samples.

use super::FORMAT;
use super::line::quoted;

/// For each name in [`reason::ALL`](zcage_protocol::names::reason::ALL).
pub const REASONS: &[(&str, &str)] = &[
    (
        "invalid_request",
        "The launch was asked for in a way that zcage does not accept; check the command and its options.",
    ),
    (
        "platform_unsupported",
        "zcage cannot launch on this system; use a computer with a supported system.",
    ),
    (
        "profile_unsupported",
        "This version of zcage cannot enforce the profile; change the profile or update zcage.",
    ),
    (
        "prerequisite_unmet",
        "Something that a launch needs is missing; see the names of what is unmet.",
    ),
    (
        "audit_unavailable",
        "The launch could not be recorded; ask an administrator to check the audit service and its store.",
    ),
    (
        "input_not_granted",
        "The policy does not grant an input that the launch needs; change the policy or the request.",
    ),
    (
        "input_refused",
        "The files of an input were refused; see what zcage said about that input.",
    ),
    (
        "order_refused",
        "zcage's helper refused the launch; try again, and ask an administrator if it stays so.",
    ),
    (
        "not_authorized",
        "No input was granted; change the policy if this launch should be allowed.",
    ),
    (
        "cancelled",
        "The launch was stopped before it started; start it again if you still want it.",
    ),
];

/// For each name in [`unmet::all`](zcage_protocol::names::unmet::all).
pub const UNMET: &[(&str, &str)] = &[
    (
        "linux",
        "zcage launches on Linux only; use a Linux computer.",
    ),
    (
        "live_grant",
        "A grant expired before the start; try again, or give it more time.",
    ),
    (
        "host_time",
        "This computer's clock gave no usable time; set the clock.",
    ),
    ("committed_grant", "A grant could not be stored; try again."),
    (
        "fresh_id",
        "This computer gave no random number; try again, or restart it.",
    ),
    (
        "inputs_within_limit",
        "Too many inputs were asked for; ask for fewer.",
    ),
    (
        "rules_within_limit",
        "Too many policy rules match the inputs; simplify the policy or ask for fewer inputs.",
    ),
    (
        "usable_store",
        "A policy, resource or settings file is missing, damaged or of an unknown version; repair it or update zcage.",
    ),
    (
        "input_outside_zcage",
        "An input holds files of zcage's own; choose another folder for it.",
    ),
    (
        "input_without_other_resource",
        "An input holds the folder of another resource; choose folders that do not hold each other.",
    ),
    (
        "gvisor_backend",
        "The profile names a backend that zcage does not have; name gVisor.",
    ),
    (
        "explorer_profile",
        "This version of zcage launches the explorer profile only; choose it.",
    ),
    (
        "read_only_inputs",
        "This version of zcage gives read-only inputs only; take the other rights out of the profile.",
    ),
    (
        "helper_access",
        "You have no access to zcage's helper; ask an administrator to install zcage and add you to its group.",
    ),
    (
        "helper_access_not_checked",
        "zcage's helper did not answer; try again, and ask an administrator if it stays so.",
    ),
    (
        "backend_missing",
        "gVisor is not installed; ask an administrator to install it with zcage.",
    ),
    (
        "gvisor_release_missing",
        "A file of gVisor is missing; ask an administrator to install zcage again.",
    ),
    (
        "gvisor_release_changed",
        "A file of gVisor is not as it was released; ask an administrator to install zcage again.",
    ),
    (
        "release_withdrawn",
        "The installed gVisor was withdrawn; ask an administrator to update zcage.",
    ),
    (
        "release_too_old",
        "The installed gVisor is too old; ask an administrator to update zcage.",
    ),
    (
        "release_wrong_cpu",
        "The installed gVisor is for another CPU; ask an administrator to install the right one.",
    ),
    ("gvisor_not_checked", "gVisor was not checked; try again."),
    (
        "own_files_release_missing",
        "A file of zcage is missing; ask an administrator to install zcage again.",
    ),
    (
        "own_files_release_changed",
        "A file of zcage is not as it was released; ask an administrator to install zcage again.",
    ),
    (
        "own_files_not_checked",
        "zcage's own files were not checked; try again.",
    ),
    (
        "not_evaluated",
        "zcage was not tested on a computer like this; use a tested system.",
    ),
    (
        "tested_system_not_checked",
        "Whether zcage was tested on this system was not checked; try again.",
    ),
    (
        "slot_no_identity",
        "There are no user IDs free for a task; ask an administrator to check the ranges of zcage.",
    ),
    (
        "too_many_launches",
        "You have as many launches as you may have; wait for one to end, or stop one.",
    ),
    (
        "no_memory_left",
        "Your launches have all the memory that they may have; wait for one to end, or stop one.",
    ),
    ("busy", "Others are in the way; try again."),
    (
        "settings_unusable",
        "The computer's limits for zcage cannot be used; ask an administrator to read the helper's log.",
    ),
    (
        "slot_not_checked",
        "Whether there is room for a launch was not checked; try again.",
    ),
    (
        "user_ids",
        "There are no user IDs for the task; ask an administrator to set up the ranges of zcage.",
    ),
    (
        "user_ids_not_checked",
        "The user IDs for tasks were not checked; try again.",
    ),
    (
        "group_ids",
        "There are no group IDs for the task; ask an administrator to set up the ranges of zcage.",
    ),
    (
        "group_ids_not_checked",
        "The group IDs for tasks were not checked; try again.",
    ),
    (
        "audit_unavailable",
        "The audit service cannot record; ask an administrator to check it and its store.",
    ),
    (
        "collector_not_checked",
        "The audit service was not checked; try again.",
    ),
    (
        "control_groups",
        "The computer lacks control groups of version 2 as zcage needs them; ask an administrator.",
    ),
    (
        "control_groups_not_checked",
        "The control groups were not checked; try again.",
    ),
    (
        "cpu_controller",
        "The CPU controller of control groups is missing; ask an administrator to turn it on.",
    ),
    (
        "cpu_controller_not_checked",
        "The CPU controller was not checked; try again.",
    ),
    (
        "memory_controller",
        "The memory controller of control groups is missing; ask an administrator to turn it on.",
    ),
    (
        "memory_controller_not_checked",
        "The memory controller was not checked; try again.",
    ),
    (
        "pids_controller",
        "The process controller of control groups is missing; ask an administrator to turn it on.",
    ),
    (
        "pids_controller_not_checked",
        "The process controller was not checked; try again.",
    ),
    (
        "noswap",
        "The kernel allows no memory filesystem that never swaps; use a newer kernel.",
    ),
    (
        "noswap_not_checked",
        "Whether memory can be kept from swapping was not checked; try again.",
    ),
    (
        "namespaces",
        "The kernel does not allow the namespaces that zcage needs; ask an administrator.",
    ),
    (
        "namespaces_not_checked",
        "The namespaces were not checked; try again.",
    ),
    (
        "call_filter",
        "The kernel has no filters for system calls; use a kernel that has them.",
    ),
    (
        "call_filter_not_checked",
        "The filters for system calls were not checked; try again.",
    ),
];

/// The bytes of `texts.json`, one name to a line.
pub fn file() -> String {
    let list = |all: &[(&str, &str)]| {
        let one = |&(name, sentence): &(&str, &str)| {
            let mut line = String::from("    ");
            quoted(&mut line, name);
            line.push_str(": ");
            quoted(&mut line, sentence);
            line
        };
        all.iter().map(one).collect::<Vec<_>>().join(",\n")
    };
    format!(
        "{{\n  \"format\": {FORMAT},\n  \"document\": \"zcage.texts\",\n  \"reasons\": {{\n{}\n  }},\n  \"unmet\": {{\n{}\n  }}\n}}\n",
        list(REASONS),
        list(UNMET),
    )
}

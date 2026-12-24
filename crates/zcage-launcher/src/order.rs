//! From the core's answer to the message for the helper (SEC-AUTH-005,
//! SEC-AUD-003).

use zcage_authorize::{Answer, LaunchOrder, Store};
use zcage_policy::{Holder, Right, RightSet};
use zcage_protocol::message::{self, Command, Granted, Label, Launch, Rights};

/// The only profile that this version can enforce.
const PROFILE: &str = "explorer";

/// Why the helper cannot be asked for this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAsked {
    /// The first slice takes exactly one input.
    NotOneInput,
    /// The decision and the committed grant disagree, or an input of the order
    /// was not granted in full.
    NotAsDecided,
    /// This version of zcage cannot enforce the profile. See [`unsupported`].
    Profile,
    /// A name that the audit format cannot hold.
    Name,
}

/// What of the store's profile this version of zcage cannot enforce, for
/// `launch.refused`. Nothing may be asked of the core while there is something.
pub fn unsupported(store: &Store) -> Vec<String> {
    let mut unmet = Vec::new();
    if store.profile() != PROFILE {
        unmet.push("explorer_profile".to_owned());
    }
    if store.rights() != RightSet::none().with(Right::Read) {
        unmet.push("read_only_inputs".to_owned());
    }
    unmet
}

/// Whether this version can launch the order. So far it takes exactly one input, also
/// if a second one would be left out.
pub fn takes(order: &LaunchOrder) -> bool {
    order.inputs().len() == 1 && order.decisions().len() == 1
}

/// The message for `order`. The grant and the limits come from the order and
/// not from the caller. `event_id` names the launcher's record of the
/// decision.
pub fn message(order: &LaunchOrder, event_id: u128, command: Command) -> Result<Launch, NotAsked> {
    let ([input], [decided]) = (order.inputs(), order.decisions()) else {
        return Err(NotAsked::NotOneInput);
    };
    let authority = input.authority();
    let Answer::Granted {
        held,
        delegable,
        expires_at,
        ..
    } = &decided.answer
    else {
        return Err(NotAsked::NotAsDecided);
    };
    let decided_at = decided.decided_at.ok_or(NotAsked::NotAsDecided)?;
    let same = decided.in_full()
        && decided.input == input.name()
        && decided.grant_id == authority.id
        && decided.resource == Some(authority.resource)
        && decided.recipient == authority.holder
        && Some(decided.parent) == authority.parent
        && *expires_at == authority.expires_at
        && decided.policy_revision.get() == order.policy_revision().get();
    if !same {
        return Err(NotAsked::NotAsDecided);
    }
    let read = RightSet::none().with(Right::Read);
    if order.profile() != PROFILE || *held != read {
        return Err(NotAsked::Profile);
    }
    let label = |name: &str| Label::new(name).ok_or(NotAsked::Name);
    Ok(Launch {
        request_id: order.request_id(),
        profile: label(order.profile())?,
        policy_revision: order.policy_revision().get(),
        granted: Granted {
            event_id,
            input: label(input.name())?,
            requester: holder(decided.requester),
            recipient: holder(decided.recipient),
            parent: decided.parent.get(),
            grant_id: decided.grant_id.get(),
            resource: authority.resource.key.get(),
            generation: decided.generation.0,
            requested: rights(decided.requested),
            requested_delegable: rights(decided.requested_delegable),
            held: rights(*held),
            delegable: rights(*delegable),
            decided_at_ms: decided_at.0,
            requested_expires_at_ms: decided.requested_expires_at.0,
            // The earliest expiry in the order, which has one input.
            expires_at_ms: order.expires_at().0,
            rules: decided
                .rules
                .iter()
                .map(|r| label(r))
                .collect::<Result<_, _>>()?,
        },
        command,
        limits: order.limits(),
    })
}

fn holder(from: Holder) -> message::Holder {
    message::Holder {
        subject: from.subject.get(),
        sandbox: from.sandbox.get(),
    }
}

fn rights(from: RightSet) -> Rights {
    Rights {
        read: from.contains(Right::Read),
        write: from.contains(Right::Write),
    }
}

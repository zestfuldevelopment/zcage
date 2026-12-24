//! From the core's answer to the message for the helper (SEC-AUTH-005,
//! SEC-AUD-003).

use zcage_authorize::{Answer, Decided, Input, LaunchOrder, Store};
use zcage_policy::{Holder, Right, RightSet};
use zcage_protocol::message::{self, Command, Granted, Label, Launch, Rights};

/// The only profile that this version can enforce.
const PROFILE: &str = "explorer";
/// What a record says is missing for a profile with another backend. It does not hold
/// the name, and `zcage settings` does.
pub(crate) const GVISOR: &str = "gvisor_backend";

/// Why the helper cannot be asked for this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAsked {
    /// A decision and the committed grant disagree, or an input of the order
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
    if store.other_backend().is_some() {
        unmet.push(GVISOR.to_owned());
    }
    if store.profile() != PROFILE {
        unmet.push("explorer_profile".to_owned());
    }
    if store.rights() != RightSet::none().with(Right::Read) {
        unmet.push("read_only_inputs".to_owned());
    }
    unmet
}

/// The message for `order`. The grants and the limits come from the order and
/// not from the caller. `event_ids` name the launcher's records of the decisions, as
/// [`Records::ordered`](crate::records::Records::ordered) gives them.
pub fn message(
    order: &LaunchOrder,
    event_ids: &[u128],
    command: Command,
) -> Result<Launch, NotAsked> {
    let decisions = order.decisions();
    let (Some(first), true) = (decisions.first(), decisions.len() == event_ids.len()) else {
        return Err(NotAsked::NotAsDecided);
    };
    // A decision without an input was no full grant, or a repository file left the
    // input out. The launch does not act on it.
    let of = |input: &Input| {
        let mut both = decisions.iter().zip(event_ids);
        let found = both.find(|(decided, _)| decided.input == input.name());
        let (decided, &event_id) = found.ok_or(NotAsked::NotAsDecided)?;
        if decided.requester != first.requester || decided.recipient != first.recipient {
            return Err(NotAsked::NotAsDecided);
        }
        granted(order, input, decided, event_id)
    };
    Ok(Launch {
        request_id: order.request_id(),
        profile: label(order.profile())?,
        policy_revision: order.policy_revision().get(),
        requester: holder(first.requester),
        recipient: holder(first.recipient),
        granted: order.inputs().iter().map(of).collect::<Result<_, _>>()?,
        command,
        limits: order.limits(),
    })
}

/// The grant for one input, if it is what the core decided.
fn granted(
    order: &LaunchOrder,
    input: &Input,
    decided: &Decided,
    event_id: u128,
) -> Result<Granted, NotAsked> {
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
    let rules = decided.rules.iter().map(|rule| label(rule));
    Ok(Granted {
        event_id,
        input: label(input.name())?,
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
        expires_at_ms: authority.expires_at.0,
        rules: rules.collect::<Result<_, _>>()?,
    })
}

fn label(name: &str) -> Result<Label, NotAsked> {
    Label::new(name).ok_or(NotAsked::Name)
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

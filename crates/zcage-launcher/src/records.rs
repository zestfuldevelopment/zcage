//! The launcher's records (SEC-AUD-003, SEC-AUD-005): what the core answered for
//! each input, and why a launch does not go ahead. They go to the audit
//! collector, and **nothing is started before it has them.**
//!
//! The launcher has no file of its own. What has not arrived it holds, and sends
//! again, in order and as it was, with whatever it says next. It ends with the
//! launcher, and then the session stays without its end.
//!
//! **No program uses this yet.**

use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, socket_with};
use std::collections::{BTreeSet, VecDeque};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zcage_authorize::{
    Answer as CoreAnswer, Decided, Forbidden, LaunchOrder, LeftOut, Refusal, StoreError,
    Why as NoOrder,
};
use zcage_policy::{Holder, Reason, Right, RightSet};
use zcage_protocol::message::audit::{
    self, Answer, Connection, Correlation, Decision, Denial, Event, Refused, Said, Verdict, Why,
};
use zcage_protocol::message::needs::Found;
use zcage_protocol::message::{self, Label, Rights, Unread};
use zcage_protocol::names::unmet as unmet_name;
use zcage_protocol::time::{Until, left};

/// How long it waits before it asks a busy or broken collector again.
const PAUSE: Duration = Duration::from_millis(50);
/// The collector's socket for the launcher, as its unit makes it.
pub const SOCKET: &str = "/run/zcage/audit/launcher.sock";

/// Why the collector may not have a record. Nothing may start after it.
#[derive(Debug)]
pub enum NotRecorded {
    /// zcage is not for root.
    Root,
    /// It is not known to have arrived. It is sent again with whatever is said
    /// next.
    NotKept(io::Error),
    /// The store holds another record under this ID, and this one too.
    Disputed,
    /// The member's allowance has no room for it (SEC-RES-004), and has again
    /// after at least this many seconds. Nothing of it was written.
    OverLimit(u32),
    /// The member's part of the audit store, or the whole store, has no more.
    /// Waiting does not help. Nothing of it was written.
    StorePartFull,
    /// No record can hold what there is to say.
    Unfit(&'static str),
}

/// What kept a launch from going on after its order was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// The files of the input were refused.
    Input,
    /// The helper refused the order.
    Order,
    /// The machine lacks something, or something could not be checked.
    NotReady(Found),
    /// A record that had to be kept was not.
    Audit,
}

/// Where the last decision stands, for a refusal that follows it.
#[derive(Clone)]
struct After {
    event_id: u128,
    parent: u128,
    workload: message::Holder,
    policy_revision: [u8; 32],
    rules: Vec<Label>,
}

/// One run of the launcher, as the collector sees it: one session.
pub struct Records {
    socket: PathBuf,
    within: Duration,
    epoch: u128,
    sequence: u64,
    /// Said and not known to have arrived, in order.
    waiting: VecDeque<Said>,
    request: Option<(u128, Label)>,
    /// The decision about each input, by name.
    decided: Vec<(String, After)>,
}

/// zcage refuses root before it asks for anything.
fn refuse_root(users: [u32; 2]) -> Result<(), NotRecorded> {
    match users.contains(&0) {
        true => Err(NotRecorded::Root),
        false => Ok(()),
    }
}

impl Records {
    /// `socket` is the collector's for launchers, and `within` the longest that
    /// one call waits for it. Nothing is sent yet.
    pub fn new(socket: PathBuf, within: Duration) -> Result<Records, NotRecorded> {
        let real = rustix::process::getuid().as_raw();
        refuse_root([real, rustix::process::geteuid().as_raw()])?;
        Ok(Records {
            socket,
            within,
            epoch: random().map_err(NotRecorded::NotKept)?,
            sequence: 0,
            waiting: VecDeque::new(),
            request: None,
            decided: Vec::new(),
        })
    }

    /// Asks whether there is room for a launch, before the policy is asked, so
    /// that nothing is read or decided for one that could not be recorded. A yes
    /// promises nothing: the helper asks for the room itself. Nothing is
    /// recorded. A busy collector is asked again until the deadline.
    pub fn room(&self) -> Result<(), NotRecorded> {
        let deadline = Instant::now() + self.within;
        loop {
            match (self.ask_room(deadline)?, left(deadline)) {
                (Ok(()), _) => return Ok(()),
                (Err(Why::Busy), Some(left)) => sleep(left.min(PAUSE)),
                (Err(why), _) => return Err(refused_for_good(why)),
            }
        }
    }

    fn ask_room(&self, deadline: Instant) -> Result<Result<(), Why>, NotRecorded> {
        let not_kept = |e| NotRecorded::NotKept(e);
        let stream = connect(&self.socket, deadline).map_err(not_kept)?;
        let unread = |why| not_kept(io::Error::other(format!("{why:?}")));
        let mut connection = Connection::open(Until::new(&stream, deadline)).map_err(unread)?;
        connection.room_for_launch().map_err(not_kept)
    }

    /// Records each decision of an order, and gives their event IDs, in the order
    /// of [`LaunchOrder::decisions`]. The order may be asked for after `Ok`.
    pub fn ordered(&mut self, order: &LaunchOrder) -> Result<Vec<u128>, NotRecorded> {
        let profile = label(order.profile())?;
        self.request = Some((order.request_id(), profile));
        let ids = self.decisions(order.request_id(), order.decisions(), None)?;
        self.send()?;
        Ok(ids)
    }

    /// Records the end of a launch that its order did not get past. `input` names
    /// the input that it was about, and `None` the last one decided. `detail` is
    /// the reason that the helper gave, if it was the helper. For [`Stopped::NotReady`] it
    /// is the first thing that fails, and the record names all of them.
    pub fn stopped(
        &mut self,
        what: Stopped,
        input: Option<&str>,
        detail: Option<message::Reason>,
    ) -> Result<(), NotRecorded> {
        let (request, profile) = self.request.clone().ok_or(NotRecorded::Unfit("no order"))?;
        let of = |name: &str| self.decided.iter().find(|(n, _)| n == name);
        let found = input.map_or_else(|| self.decided.last(), of);
        let (_, after) = found.cloned().ok_or(NotRecorded::Unfit("no decision"))?;
        let reason = match what {
            Stopped::Input => Refused::InputRefused {
                after: after.event_id,
            },
            Stopped::Order => Refused::OrderRefused {
                after: after.event_id,
            },
            Stopped::NotReady(found) => Refused::PrerequisiteUnmet {
                unmet: found.unmet(),
                after: Some(after.event_id),
            },
            Stopped::Audit => Refused::AuditUnavailable {
                after: Some(after.event_id),
            },
        };
        let detail = match what {
            Stopped::NotReady(found) => found.failed().next().map(|(_, why)| why),
            _ => detail,
        };
        self.refusal(request, reason, Some(profile), Some(&after), detail)?;
        self.send()
    }

    /// Records why there is no order: each decision that was made, and, unless
    /// no input at all was granted, the refusal. `profile` is that of the store
    /// that was asked.
    pub fn refused(&mut self, refusal: &Refusal, profile: &str) -> Result<(), NotRecorded> {
        // Without an ID nothing can be told apart, and nothing was decided.
        let Some(request) = refusal.request_id() else {
            return match refusal.why() {
                NoOrder::Unsupported => {
                    let request = random().map_err(NotRecorded::NotKept)?;
                    let unmet = vec![unmet_name::LINUX.to_owned()];
                    let profile = Some(label(profile)?);
                    let reason = Refused::PlatformUnsupported { unmet };
                    self.refusal(request, reason, profile, None, None)?;
                    self.send()
                }
                _ => Err(NotRecorded::Unfit("no request ID")),
            };
        };
        let profile = label(profile)?;
        self.request = Some((request, profile.clone()));
        let uncommitted = matches!(refusal.why(), NoOrder::NotCommitted(_))
            .then(|| refusal.decisions().len().checked_sub(1))
            .flatten();
        self.decisions(request, refusal.decisions(), uncommitted)?;
        if let Some((reason, after)) = self.why_refused(refusal)? {
            self.refusal(request, reason, Some(profile), after.as_ref(), None)?;
        }
        self.send()
    }

    /// Records that this version of zcage cannot enforce the profile. The core was not
    /// asked. `unmet` is what [`unsupported`](crate::order::unsupported) gives.
    pub fn unsupported(&mut self, profile: &str, unmet: Vec<String>) -> Result<(), NotRecorded> {
        let request = random().map_err(NotRecorded::NotKept)?;
        let reason = Refused::ProfileUnsupported { unmet };
        self.refusal(request, reason, Some(label(profile)?), None, None)?;
        self.send()
    }

    /// Ends the session. The launcher says nothing after it.
    pub fn close(&mut self) -> Result<(), NotRecorded> {
        if self.sequence == 0 {
            return Ok(());
        }
        self.say(
            random().map_err(NotRecorded::NotKept)?,
            Event::SessionClosed,
        )?;
        let sent = self.send();
        // A limit refused a record that still waited, so only the end is left.
        let limit = matches!(
            sent,
            Err(NotRecorded::OverLimit(_) | NotRecorded::StorePartFull)
        );
        if limit && !self.waiting.is_empty() {
            self.send()?;
        }
        sent
    }

    /// The reason of `launch.refused` and the decision that it follows, or `None`
    /// if the decisions say all.
    fn why_refused(
        &self,
        refusal: &Refusal,
    ) -> Result<Option<(Refused, Option<After>)>, NotRecorded> {
        let last = || self.decided.last().map(|(_, after)| after.clone());
        let of = |name: &str| {
            let found = self.decided.iter().find(|(n, _)| n == name);
            found.map(|(_, after)| after.clone())
        };
        let unmet = |what: &str, after: Option<After>| {
            let reason = Refused::PrerequisiteUnmet {
                unmet: vec![what.to_owned()],
                after: after.as_ref().map(|a| a.event_id),
            };
            Ok(Some((reason, after)))
        };
        match refusal.why() {
            NoOrder::Denied(name) => {
                let granted = |d: &Decided| matches!(d.answer, CoreAnswer::Granted { .. });
                if !refusal.decisions().iter().any(granted) {
                    return Ok(None);
                }
                let after = of(name).ok_or(NotRecorded::Unfit("no decision"))?;
                let reason = Refused::InputNotGranted {
                    after: after.event_id,
                };
                Ok(Some((reason, Some(after))))
            }
            why @ NoOrder::Expired(name) => unmet(one_name(why), of(name)),
            why @ (NoOrder::NoTime | NoOrder::NotCommitted(_) | NoOrder::NoId) => {
                unmet(one_name(why), last())
            }
            NoOrder::Store(why) => {
                let unmet = of_store(why);
                Ok(Some((
                    Refused::PrerequisiteUnmet { unmet, after: None },
                    None,
                )))
            }
            NoOrder::Backend(_) => {
                let unmet = vec![unmet_name::GVISOR_BACKEND.to_owned()];
                Ok(Some((Refused::ProfileUnsupported { unmet }, None)))
            }
            why @ (NoOrder::TooManyInputs(_) | NoOrder::TooManyRequired(_)) => {
                unmet(one_name(why), None)
            }
            NoOrder::Profile
            | NoOrder::Zero(_)
            | NoOrder::NoInput
            | NoOrder::Repeated(_)
            | NoOrder::Missing(_) => Ok(Some((Refused::InvalidRequest, None))),
            NoOrder::Repository { input, .. } | NoOrder::LeftOut(LeftOut { input, .. }) => {
                let after = of(input).ok_or(NotRecorded::Unfit("no decision"))?;
                let reason = Refused::InputRefused {
                    after: after.event_id,
                };
                Ok(Some((reason, Some(after))))
            }
            NoOrder::Unsupported => Err(NotRecorded::Unfit("an ID on another system")),
        }
    }

    /// Queues the decisions and remembers where each stands.
    fn decisions(
        &mut self,
        request: u128,
        decisions: &[Decided],
        uncommitted: Option<usize>,
    ) -> Result<Vec<u128>, NotRecorded> {
        let mut ids = Vec::new();
        for (n, decided) in decisions.iter().enumerate() {
            let event_id = random().map_err(NotRecorded::NotKept)?;
            // A grant is committed only when it was granted in full.
            let committed = decided.in_full() && uncommitted != Some(n);
            let decision = decision(request, decided, committed)?;
            let after = After {
                event_id,
                parent: decision.parent,
                workload: decision.recipient,
                policy_revision: decided.policy_revision.get(),
                rules: decision.rules.clone(),
            };
            self.say(event_id, Event::Decision(Box::new(decision)))?;
            self.decided.push((decided.input.clone(), after));
            ids.push(event_id);
        }
        Ok(ids)
    }

    fn refusal(
        &mut self,
        request_id: u128,
        reason: Refused,
        profile: Option<Label>,
        after: Option<&After>,
        detail: Option<message::Reason>,
    ) -> Result<(), NotRecorded> {
        let refusal = audit::Refusal {
            detail,
            request_id,
            reason,
            profile,
            correlation: Correlation::NotSupplied,
            parent: after.map(|a| a.parent),
            workload: after.map(|a| a.workload.subject),
            sandbox: after.map(|a| a.workload.sandbox),
            policy_revision: after.map(|a| a.policy_revision),
            rules: after.map_or_else(Vec::new, |a| a.rules.clone()),
        };
        let event_id = random().map_err(NotRecorded::NotKept)?;
        self.say(event_id, Event::Refusal(Box::new(refusal)))
    }

    /// Queues one event, after the start of the session if it is the first.
    fn say(&mut self, event_id: u128, event: Event) -> Result<(), NotRecorded> {
        if self.sequence == 0 {
            self.queue(
                random().map_err(NotRecorded::NotKept)?,
                Event::SessionStarted,
            )?;
        }
        self.queue(event_id, event)
    }

    fn queue(&mut self, event_id: u128, event: Event) -> Result<(), NotRecorded> {
        let at = SystemTime::now().duration_since(UNIX_EPOCH);
        let at = at.map_err(|_| NotRecorded::Unfit("a time before 1970"))?;
        let said = Said {
            event_id,
            epoch: self.epoch,
            sequence: self.sequence + 1,
            at,
            event,
        };
        audit::encode(&said).map_err(|_| NotRecorded::Unfit("not an event for a record"))?;
        self.sequence += 1;
        self.waiting.push_back(said);
        Ok(())
    }

    /// Sends what waits, on one connection, and on another if that one breaks
    /// before an answer, until the deadline.
    fn send(&mut self) -> Result<(), NotRecorded> {
        let deadline = Instant::now() + self.within;
        loop {
            match self.on_one_connection(deadline) {
                Ok(()) => return Ok(()),
                Err(Failed::For(good)) => return Err(good),
                Err(Failed::Now(e)) => match left(deadline) {
                    Some(left) => sleep(left.min(PAUSE)),
                    None => return Err(NotRecorded::NotKept(e)),
                },
            }
        }
    }

    /// Forgets what waits, none of which is stored. The session goes on with the
    /// number after the last record that was kept, so it has no gap. **The
    /// session's end stays** if it waits behind the refused record of a session
    /// that has begun.
    fn drop_waiting(&mut self) {
        let Some(first) = self.waiting.front() else {
            return;
        };
        let first = first.sequence;
        self.sequence = first - 1;
        // Nothing may follow a decision that is not there.
        let dropped = &self.waiting;
        let gone = |after: &After| dropped.iter().any(|said| said.event_id == after.event_id);
        self.decided.retain(|(_, after)| !gone(after));
        let last = self.waiting.pop_back();
        self.waiting.clear();
        // The first record of all is the start.
        if let Some(mut end) = last
            && first > 1
            && end.sequence > first
            && matches!(end.event, Event::SessionClosed)
        {
            end.sequence = first;
            self.sequence = first;
            self.waiting.push_back(end);
        }
    }

    fn on_one_connection(&mut self, deadline: Instant) -> Result<(), Failed> {
        if self.waiting.is_empty() {
            return Ok(());
        }
        let not_kept = |e| Failed::For(NotRecorded::NotKept(e));
        // A collector that is not there is not waited for.
        let stream = connect(&self.socket, deadline).map_err(not_kept)?;
        let mut connection = match Connection::open(Until::new(&stream, deadline)) {
            Ok(connection) => connection,
            Err(Unread::Version(theirs)) => {
                let why = format!("the collector speaks version {theirs}");
                return Err(not_kept(io::Error::other(why)));
            }
            Err(why) => return Err(Failed::Now(io::Error::other(format!("{why:?}")))),
        };
        while let Some(said) = self.waiting.front() {
            match connection.tell(said).map_err(Failed::Now)? {
                Answer::Kept => {
                    self.waiting.pop_front();
                }
                Answer::Conflicting => {
                    self.waiting.pop_front();
                    return Err(Failed::For(NotRecorded::Disputed));
                }
                Answer::Refused(Why::Busy) => {
                    return Err(Failed::Now(io::Error::other("the collector is busy")));
                }
                // By a limit, and nothing of it is stored. Sent again it would only
                // be refused and counted again, and hold back the session's end
                // (SEC-RES-004, SEC-AUD-004).
                Answer::Refused(why @ (Why::OverLimit(_) | Why::StorePartFull)) => {
                    self.drop_waiting();
                    return Err(Failed::For(refused_for_good(why)));
                }
                // Asking again at once would only be refused, or counted, again.
                Answer::Refused(why) => return Err(Failed::For(refused_for_good(why))),
                // Of a message that asks for room, and this is none.
                Answer::Granted => {
                    let why = "the collector answered something else";
                    return Err(not_kept(io::Error::other(why)));
                }
            }
        }
        Ok(())
    }
}

/// What a refusal means for which another try would not do.
fn refused_for_good(why: Why) -> NotRecorded {
    match why {
        Why::Root => NotRecorded::Root,
        Why::OverLimit(seconds) => NotRecorded::OverLimit(seconds),
        Why::StorePartFull => NotRecorded::StorePartFull,
        why => {
            let why = format!("the collector refused: {why:?}");
            NotRecorded::NotKept(io::Error::other(why))
        }
    }
}

enum Failed {
    /// Another try may do.
    Now(io::Error),
    /// Another try would not.
    For(NotRecorded),
}

/// Connects, and gives up at the deadline. On Linux the time limit for sending
/// covers a listener that accepts nobody.
fn connect(path: &std::path::Path, deadline: Instant) -> io::Result<UnixStream> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let left = left(deadline).ok_or(io::ErrorKind::TimedOut)?;
    set_socket_timeout(&socket, Timeout::Send, Some(left))?;
    rustix::net::connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(socket.into())
}

fn random() -> io::Result<u128> {
    let mut bytes = [0; 16];
    let got = rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())?;
    match got == bytes.len() {
        true => Ok(u128::from_ne_bytes(bytes)),
        false => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

fn label(text: &str) -> Result<Label, NotRecorded> {
    Label::new(text).ok_or(NotRecorded::Unfit("a name that no record can hold"))
}

/// The record of one decision of the core.
fn decision(request_id: u128, from: &Decided, committed: bool) -> Result<Decision, NotRecorded> {
    let verdict = match &from.answer {
        CoreAnswer::Granted {
            held, expires_at, ..
        } => Verdict::Granted {
            held: rights(*held),
            expires_at_ms: expires_at.0,
            committed,
        },
        CoreAnswer::Denied(reason) => Verdict::Denied(denial(*reason)?),
    };
    let holder = |h: Holder| message::Holder {
        subject: h.subject.get(),
        sandbox: h.sandbox.get(),
    };
    Ok(Decision {
        request_id,
        input: label(&from.input)?,
        requester: holder(from.requester),
        recipient: holder(from.recipient),
        parent: from.parent.get(),
        grant_id: from.grant_id.get(),
        resource: from.resource.map(|r| r.key.get()),
        requested: rights(from.requested),
        requested_delegable: rights(from.requested_delegable),
        requested_expires_at_ms: from.requested_expires_at.0,
        decided_at_ms: from.decided_at.map(|t| t.0),
        generation: from.generation.0,
        policy_revision: Some(from.policy_revision.get()),
        rules: from
            .rules
            .iter()
            .map(|r| label(r))
            .collect::<Result<_, _>>()?,
        correlation: Correlation::NotSupplied,
        verdict,
    })
}

fn rights(from: RightSet) -> Rights {
    Rights {
        read: from.contains(Right::Read),
        write: from.contains(Right::Write),
    }
}

/// The unmet name of a reason for which there is no order, where it is one word alone.
/// Empty for every other reason.
fn one_name(why: &NoOrder) -> &'static str {
    match why {
        NoOrder::Expired(_) => unmet_name::LIVE_GRANT,
        NoOrder::NoTime => unmet_name::HOST_TIME,
        NoOrder::NotCommitted(_) => unmet_name::COMMITTED_GRANT,
        NoOrder::NoId => unmet_name::FRESH_ID,
        NoOrder::TooManyInputs(_) | NoOrder::TooManyRequired(_) => unmet_name::INPUTS_WITHIN_LIMIT,
        _ => "",
    }
}

/// What of the owner's stores is unmet. A folder that no input may be has a name of its
/// own, so that nobody takes it for a missing one.
fn of_store(why: &StoreError) -> Vec<String> {
    let StoreError::Forbidden(all) = why else {
        return vec![unmet_name::USABLE_STORE.to_owned()];
    };
    let name = |one: &Forbidden| match one {
        Forbidden::OfZcage(_) => unmet_name::INPUT_OUTSIDE_ZCAGE,
        Forbidden::HoldsAnother { .. } => unmet_name::INPUT_WITHOUT_OTHER_RESOURCE,
        Forbidden::TooManyRules(_) => unmet_name::RULES_WITHIN_LIMIT,
    };
    // Each kind once, however many inputs have it.
    let names: BTreeSet<&str> = all.iter().map(name).collect();
    names.into_iter().map(str::to_owned).collect()
}

fn denial(reason: Reason) -> Result<Denial, NotRecorded> {
    Ok(match reason {
        Reason::PolicyUnavailable => Denial::PolicyUnavailable,
        Reason::PolicyInvalid => Denial::PolicyInvalid,
        Reason::TimeUnavailable => Denial::TimeUnavailable,
        Reason::GrantIdInUse => Denial::GrantIdInUse,
        Reason::ResourceUnresolved => Denial::ResourceUnresolved,
        Reason::ParentUnknown => Denial::ParentUnknown,
        Reason::ParentNotHeld => Denial::ParentNotHeld,
        Reason::ParentResourceMismatch => Denial::ParentResourceMismatch,
        Reason::ParentInvalid => Denial::ParentInvalid,
        Reason::ParentTerminated => Denial::ParentTerminated,
        Reason::ParentRevoked => Denial::ParentRevoked,
        Reason::ParentExpired => Denial::ParentExpired,
        Reason::RequestExpired => Denial::RequestExpired,
        Reason::NoCommonRights => Denial::NoCommonRights,
        // These requests ask only for rights that the core knows.
        Reason::RightUnknown => return Err(NotRecorded::Unfit("an unknown right")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_mistake_in_a_store_has_its_name() {
        let of_zcage = || Forbidden::OfZcage("a".into());
        let holds = || Forbidden::HoldsAnother {
            input: "a".into(),
            other: "b".into(),
        };
        let (outside, without) = ("input_outside_zcage", "input_without_other_resource");
        for (all, names) in [
            (vec![of_zcage()], vec![outside]),
            (vec![holds(), holds()], vec![without]),
            (vec![holds(), of_zcage()], vec![outside, without]),
            (
                vec![holds(), Forbidden::TooManyRules(65)],
                vec![without, "rules_within_limit"],
            ),
        ] {
            assert_eq!(of_store(&StoreError::Forbidden(all)), names);
        }
        let other = StoreError::SameDirectory("a".into());
        assert_eq!(of_store(&other), ["usable_store"]);
    }

    #[test]
    fn a_reason_with_one_unmet_name_keeps_it() {
        use zcage_authorize::NotCommitted;
        for (why, name) in [
            (NoOrder::Expired("a".into()), "live_grant"),
            (NoOrder::NoTime, "host_time"),
            (
                NoOrder::NotCommitted(NotCommitted::StateChanged),
                "committed_grant",
            ),
            (NoOrder::NoId, "fresh_id"),
            (NoOrder::TooManyInputs(17), "inputs_within_limit"),
            (NoOrder::TooManyRequired(17), "inputs_within_limit"),
        ] {
            assert_eq!(one_name(&why), name);
        }
    }

    #[test]
    fn zcage_is_not_for_root() {
        for users in [[0, 0], [0, 1000], [1000, 0]] {
            assert!(matches!(refuse_root(users), Err(NotRecorded::Root)));
        }
        assert!(refuse_root([1000, 1000]).is_ok());
    }
}

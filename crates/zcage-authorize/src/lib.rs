//! The only road from a request to a [`LaunchOrder`] (SEC-AUTH-005).
//!
//! [`authorize`] loads the policy, opens each named resource, asks the proved
//! core about each, commits each grant and returns the order. Nothing else makes
//! one, and `seal` holds the compile tests that show it.
//!
//! This crate is outside the proof. The README beside it says what it does not
//! yet do.
#![forbid(unsafe_code)]

mod commit;
mod host;
mod seal;

pub use commit::NotCommitted;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zcage_policy::{
    Authority, AuthorityId, Decision, Generation, Holder, PolicyRevision, Reason, Request,
    RequestedDelegable, RequestedRights, ResourceId, ResourceKey, ResourceKind, Right, RightSet,
    SandboxId, State, SubjectId, Timestamp, decide,
};
use zcage_policy_loader::{Bindings, DuplicateName, Origin, Rejection};

/// What the owner allows.
///
/// ZB-M1 loads this from the owner's stores, which are not built yet. Until then
/// whoever calls [`authorize`] chooses the policy and the directories, so an
/// order is no boundary against the calling program.
pub struct Store {
    /// The exact bytes of the policy document.
    pub policy: Vec<u8>,
    pub profile: Profile,
    pub resources: Vec<Resource>,
}

/// Who the workload is to the policy.
pub struct Profile {
    /// The subject name that policy rules use.
    pub name: String,
    pub subject: SubjectId,
    /// How long a grant lasts.
    pub lifetime: Duration,
    /// The resources a launch must have. Any other input may be left out.
    pub required: Vec<String>,
}

/// A directory the owner chose.
pub struct Resource {
    /// The name that policy rules and launches use.
    pub name: String,
    pub key: ResourceKey,
    /// Absolute, with no link anywhere on it.
    pub path: PathBuf,
    /// The device and inode of the directory the owner chose. Another directory
    /// at the same path is refused.
    pub device: u64,
    pub inode: u64,
}

/// Leave to start one workload over the directories in [`inputs`](Self::inputs).
///
/// It cannot be built, copied, deserialized or changed outside this crate.
pub struct LaunchOrder {
    profile: String,
    policy_revision: PolicyRevision,
    inputs: Vec<Input>,
    left_out: Vec<LeftOut>,
}

impl LaunchOrder {
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// The digest of the policy that granted every input.
    pub fn policy_revision(&self) -> PolicyRevision {
        self.policy_revision
    }

    /// What the workload gets, never empty, in the order asked for.
    pub fn inputs(&self) -> &[Input] {
        &self.inputs
    }

    /// The optional inputs that were asked for and are not in the order.
    pub fn left_out(&self) -> &[LeftOut] {
        &self.left_out
    }
}

impl std::fmt::Debug for LaunchOrder {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let inputs: Vec<&str> = self.inputs.iter().map(Input::name).collect();
        f.debug_struct("LaunchOrder")
            .field("profile", &self.profile)
            .field("inputs", &inputs)
            .field("left_out", &self.left_out)
            .finish_non_exhaustive()
    }
}

/// One directory and the committed grant that covers it.
///
/// It holds the open directory, so it keeps referring to the directory that was
/// checked whatever later happens to the path.
pub struct Input {
    name: String,
    authority: Authority,
    directory: host::Directory,
}

impl Input {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// A copy of the committed authority: the grant's ID, holder, resource,
    /// rights and expiry. Changing the copy does not change the order.
    pub fn authority(&self) -> Authority {
        self.authority
    }

    /// The directory that was checked, open for reading.
    #[cfg(target_os = "linux")]
    pub fn directory(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.directory)
    }
}

/// An optional input that was asked for and not granted.
#[derive(Debug, PartialEq)]
pub struct LeftOut {
    pub name: String,
    pub reason: Reason,
    pub unresolved: Option<Unresolved>,
}

/// Why there is no order.
#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// Only Linux can launch.
    Unsupported,
    /// The host could not issue an ID.
    NoId,
    Store(StoreError),
    /// No input was asked for. Nothing launches without a decision.
    NoInput,
    /// An input was asked for twice.
    Repeated(String),
    /// A required input was not asked for.
    Missing(String),
    /// The core denied a required input, or every input. `unresolved` says why
    /// when the host could not identify the resource.
    Denied {
        input: String,
        reason: Reason,
        unresolved: Option<Unresolved>,
    },
    NotCommitted(NotCommitted),
}

/// Why a store cannot be used.
#[derive(Debug, PartialEq)]
pub enum StoreError {
    Policy(Rejection),
    DuplicateName(DuplicateName),
    /// Two resources have this resource's key, so one ID would mean both.
    DuplicateKey(String),
}

/// Why the host could not identify a resource (SEC-PLAT-004).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unresolved {
    /// The store has no resource by that name.
    NotNamed,
    /// The stored path is relative.
    NotAbsolute,
    /// A link is on the path.
    Link,
    NotADirectory,
    /// It is missing, or the caller cannot read it.
    Unavailable,
    /// Another directory is at the path.
    Replaced,
}

/// Decides whether to launch over the resources called `inputs`, and if so
/// returns the only thing that can start the workload.
///
/// Each input is one request to the core, and each grant is for `read` with
/// nothing to pass on. The order holds every required input or does not exist.
/// An optional input that is denied is left out and listed.
pub fn authorize(store: &Store, inputs: &[&str]) -> Result<LaunchOrder, Refusal> {
    if !cfg!(target_os = "linux") {
        return Err(Refusal::Unsupported);
    }
    let (bindings, resources) = bind(store).map_err(Refusal::Store)?;
    check(&store.profile, inputs)?;
    let policy = zcage_policy_loader::load(Origin::Owner, &store.policy, &bindings)
        .map_err(|e| Refusal::Store(StoreError::Policy(e)))?
        .into_policy();
    let policy_revision = policy.revision;

    let id = || host::fresh_id().ok_or(Refusal::NoId);
    // One launcher asks for one workload, whatever the number of inputs.
    let launcher = Holder {
        subject: SubjectId::new(id()?),
        sandbox: SandboxId::new(id()?),
    };
    let workload = Holder {
        subject: store.profile.subject,
        sandbox: SandboxId::new(id()?),
    };
    let now = now();
    let expires_at = Timestamp(now.map_or(0, |now| {
        let lifetime = u64::try_from(store.profile.lifetime.as_millis()).unwrap_or(u64::MAX);
        now.0.saturating_add(lifetime)
    }));
    let mut state = State {
        generation: Generation(0),
        policy: Some(policy),
        authorities: Vec::new(),
    };

    let mut granted = Vec::new();
    let mut left_out = Vec::new();
    for &name in inputs {
        let opened = match store
            .resources
            .iter()
            .zip(&resources)
            .find(|(r, _)| r.name == name)
        {
            None => Err(Unresolved::NotNamed),
            Some((r, &resource)) => {
                host::open(&r.path, r.device, r.inode).map(|directory| (resource, directory))
            }
        };
        let root = AuthorityId::new(id()?);
        // The launcher's own authority over the resource it opened. There is
        // none for one it could not identify, and the core denies that first.
        if let Ok((resource, _)) = &opened {
            let root = Authority::root(root, launcher, *resource, expires_at);
            commit::add(&mut state, root).map_err(Refusal::NotCommitted)?;
        }
        let request = Request {
            now,
            requester: launcher,
            parent: root,
            recipient: workload,
            grant_id: AuthorityId::new(id()?),
            resource: opened.as_ref().ok().map(|(resource, _)| *resource),
            rights: RequestedRights(RightSet::none().with(Right::Read)),
            delegable: RequestedDelegable(RightSet::none()),
            expires_at,
        };
        let outcome = decide(state, &request);
        state = outcome.next;
        let (reason, unresolved) = match (outcome.decision, opened) {
            (Decision::Granted { grant, .. }, Ok((_, directory))) => {
                let authority =
                    commit::commit(&mut state, &request, grant).map_err(Refusal::NotCommitted)?;
                granted.push(Input {
                    name: name.to_owned(),
                    authority,
                    directory,
                });
                continue;
            }
            // The core never grants a request that names no resource. If it
            // did, there would be no directory to hand out.
            (Decision::Granted { .. }, Err(unresolved)) => {
                (Reason::ResourceUnresolved, Some(unresolved))
            }
            (Decision::Denied(reason), opened) => (reason, opened.err()),
        };
        left_out.push(LeftOut {
            name: name.to_owned(),
            reason,
            unresolved,
        });
    }

    let required = |input: &LeftOut| store.profile.required.contains(&input.name);
    let refused = match left_out.iter().position(required) {
        Some(at) => Some(at),
        None => granted.is_empty().then_some(0),
    };
    if let Some(at) = refused {
        let LeftOut {
            name,
            reason,
            unresolved,
        } = left_out.swap_remove(at);
        return Err(Refusal::Denied {
            input: name,
            reason,
            unresolved,
        });
    }
    Ok(LaunchOrder {
        profile: store.profile.name.clone(),
        policy_revision,
        inputs: granted,
        left_out,
    })
}

/// What can be refused before any policy is read.
fn check(profile: &Profile, inputs: &[&str]) -> Result<(), Refusal> {
    if inputs.is_empty() {
        return Err(Refusal::NoInput);
    }
    let mut asked = BTreeSet::new();
    if let Some(&twice) = inputs.iter().find(|&&name| !asked.insert(name)) {
        return Err(Refusal::Repeated(twice.to_owned()));
    }
    match profile
        .required
        .iter()
        .find(|r| !asked.contains(r.as_str()))
    {
        Some(missing) => Err(Refusal::Missing(missing.clone())),
        None => Ok(()),
    }
}

/// The names the policy may use, and the ID of each resource in store order.
fn bind(store: &Store) -> Result<(Bindings, Vec<ResourceId>), StoreError> {
    let mut bindings = Bindings::new();
    bindings
        .bind_subject(&store.profile.name, store.profile.subject)
        .map_err(StoreError::DuplicateName)?;
    let mut keys = BTreeSet::new();
    let mut ids = Vec::with_capacity(store.resources.len());
    for resource in &store.resources {
        if !keys.insert(resource.key.get()) {
            return Err(StoreError::DuplicateKey(resource.name.clone()));
        }
        let id = ResourceId {
            kind: ResourceKind::FileTree,
            key: resource.key,
        };
        bindings
            .bind_resource(&resource.name, id)
            .map_err(StoreError::DuplicateName)?;
        ids.push(id);
    }
    Ok((bindings, ids))
}

/// `None` if the clock cannot be read. A clock that went backwards between runs
/// is not noticed (GAP-14).
fn now() -> Option<Timestamp> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(since.as_millis()).ok().map(Timestamp)
}

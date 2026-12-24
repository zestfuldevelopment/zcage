//! The only road from a request to a [`LaunchOrder`] (SEC-AUTH-005).
//!
//! [`authorize`] loads the policy, opens each named resource, asks the proved
//! core about each, commits each grant and returns the order. Nothing else makes
//! one, and `seal` holds the compile tests that show it.
//!
//! **The [`Store`] is the weak spot.** It says what the owner allows, so whoever
//! makes one decides what an order may cover. [`Store::load`] reads it from the
//! owner's folder and takes no place from its caller. The other ways to make one are
//! for tests, behind the `fixtures` feature. That feature is off by default, and a
//! release build with it does not compile.
//!
//! This crate is outside the proof. The README beside it says what it does not
//! yet do.
#![forbid(unsafe_code)]

#[cfg(all(feature = "fixtures", not(debug_assertions)))]
compile_error!("`fixtures` lets the caller choose the policy, so a release build must not have it");

mod commit;
mod formats;
mod host;
mod others;
#[cfg(target_os = "linux")]
mod place;
#[cfg(all(test, target_os = "linux"))]
mod place_tests;
mod record;
#[cfg(target_os = "linux")]
mod repository;
mod seal;
mod settings;
#[cfg(all(test, target_os = "linux"))]
mod time_tests;
mod unusable;

pub use commit::NotCommitted;
pub use formats::{Messages, Settings, SomeLimits};
pub use others::Others;
pub use record::{Answer, Decided};
pub use settings::{Applied, Asked, LeftOut, Report, Source};
pub use unusable::{Fault, Unusable};

use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zcage_policy::{
    Authority, AuthorityId, Decision, Generation, Holder, PolicyRevision, Request,
    RequestedDelegable, RequestedRights, ResourceId, ResourceKey, ResourceKind, RightSet,
    SandboxId, State, SubjectId, Timestamp, decide,
};
use zcage_policy_loader::{Bindings, DuplicateName, LoadedPolicy, Origin, Rejection};
use zcage_protocol::message::Limits;
/// The most inputs of one launch, and the most rules that may match them together.
pub use zcage_protocol::message::{INPUTS_MAX, RULES_MAX};

/// What the owner allows.
pub struct Store {
    policy: Vec<u8>,
    /// The one that the owner chose.
    profile: Profile,
    /// The owner's other profiles. A policy may have rules for them.
    others: Vec<Profile>,
    resources: Vec<Resource>,
    settings: Settings,
    /// Where each store is, and its version if it is there.
    files: Vec<(PathBuf, Option<&'static str>)>,
    /// zcage's own folders, which no input may touch.
    #[cfg(target_os = "linux")]
    own: place::Own,
}

impl Store {
    /// The stores of the user who runs this program, from the one place where they
    /// may lie. **Nobody can name another,** and no variable is read.
    #[cfg(target_os = "linux")]
    pub fn load() -> Result<Store, Unusable> {
        let user = place::user()?;
        let passwd = std::fs::read("/etc/passwd")
            .map_err(|e| Unusable::new("/etc/passwd", Fault::Unreadable(e.kind())))?;
        let passwd = String::from_utf8_lossy(&passwd);
        Store::of(place::read(Path::new("/"), user, &passwd, |_| ())?, user)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn load() -> Result<Store, Unusable> {
        Err(Unusable::new("", Fault::Unsupported))
    }

    /// The stores in a made-up machine whose `/` is `root`.
    #[cfg(all(feature = "fixtures", target_os = "linux"))]
    pub fn load_in(root: &Path, user: u32, passwd: &str) -> Result<Store, Unusable> {
        Store::of(place::read(root, user, passwd, |_| ())?, user)
    }

    #[cfg(target_os = "linux")]
    fn of(found: place::Found, user: u32) -> Result<Store, Unusable> {
        let [policy, resources, profiles, settings] = found.bytes;
        let at = |n: usize| found.folder.join(place::FILES[n].0);
        let there = |n: usize, bytes: Option<Vec<u8>>| {
            bytes.ok_or_else(|| Unusable::new(at(n), Fault::Missing))
        };
        let versions = formats::VERSIONS.into_iter().enumerate();
        // Only the settings may be missing.
        let files = versions.map(|(n, v)| (at(n), (n != 3 || settings.is_some()).then_some(v)));
        let files = files.collect();
        let policy = there(0, policy)?;
        let resources =
            formats::resources(&there(1, resources)?).map_err(|why| Unusable::new(at(1), why))?;
        let (mut others, chosen) = formats::profiles(&there(2, profiles)?, user)
            .map_err(|why| Unusable::new(at(2), why))?;
        let settings = match settings {
            Some(bytes) => formats::settings(&bytes).map_err(|why| Unusable::new(at(3), why))?,
            None => Settings::default(),
        };
        Ok(Store {
            policy,
            profile: others.remove(chosen),
            others,
            resources,
            settings,
            files,
            own: found.own,
        })
    }

    /// The most that a launch from this store may use.
    pub fn limits(&self) -> Limits {
        self.profile.limits
    }

    /// The owner's settings. Without a file they are all left out.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The rights that a launch from this store asks for on each input.
    pub fn rights(&self) -> RightSet {
        self.profile.rights
    }

    /// The backend that the profile names, if it is not the one there is. Then no launch
    /// from this store gets an order (SEC-ISO-001).
    pub fn other_backend(&self) -> Option<&str> {
        let named = self.profile.backend.as_str();
        (named != BACKEND).then_some(named)
    }

    /// The name of the profile that a launch from this store is for, for its
    /// record.
    pub fn profile(&self) -> &str {
        &self.profile.name
    }

    /// A store made up by a test. `policy` is the exact bytes of the document.
    #[cfg(feature = "fixtures")]
    pub fn fixture(policy: Vec<u8>, profile: Profile, resources: Vec<Resource>) -> Store {
        Store {
            policy,
            profile,
            others: Vec::new(),
            resources,
            settings: Settings::default(),
            files: Vec::new(),
            #[cfg(target_os = "linux")]
            own: place::Own::none(),
        }
    }
}

/// The only backend there is. Nothing chooses another one.
pub const BACKEND: &str = "gvisor";

/// Who the workload is to the policy, and what it needs.
pub struct Profile {
    /// The subject name that policy rules use.
    pub name: String,
    pub subject: SubjectId,
    /// How long a grant lasts.
    pub lifetime: Duration,
    /// The rights each input needs. An input granted only some of them counts as
    /// denied. Nothing is ever asked for to pass on.
    pub rights: RightSet,
    /// The resources a launch must have. Any other input may be left out.
    pub required: Vec<String>,
    /// What has to isolate the workload. Any name but [`BACKEND`] refuses every launch.
    pub backend: String,
    /// The most that a task may use. Others may only ask for less.
    pub limits: Limits,
}

/// A directory the owner chose.
pub struct Resource {
    /// The name that policy rules and launches use.
    pub name: String,
    pub key: ResourceKey,
    /// Absolute, with no link anywhere on it.
    pub path: PathBuf,
    /// The device and inode of the directory the owner chose.
    pub device: u64,
    pub inode: u64,
    /// When it was made, in seconds since 1970, or 0 if its filesystem does not say.
    /// Another directory at the same path is refused by this, because it can have the
    /// same device and inode.
    pub created: u64,
}

/// Leave to start one workload over the directories in [`inputs`](Self::inputs).
///
/// It cannot be built, copied, deserialized or changed outside this crate.
pub struct LaunchOrder {
    request_id: u128,
    profile: String,
    policy_revision: PolicyRevision,
    expires_at: Timestamp,
    limits: Limits,
    inputs: Vec<Input>,
    decisions: Vec<Decided>,
}

impl LaunchOrder {
    /// zcage's own ID for this launch.
    pub fn request_id(&self) -> u128 {
        self.request_id
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// The digest of the policy that granted every input.
    pub fn policy_revision(&self) -> PolicyRevision {
        self.policy_revision
    }

    /// The first instant at which some grant in the order is no longer live.
    /// Whatever acts on the order must check it against a fresh time.
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// The most that the workload may use: the smallest that the profile, the owner's
    /// settings, a repository file and the caller give.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// What the workload gets, never empty, in the order asked for.
    pub fn inputs(&self) -> &[Input] {
        &self.inputs
    }

    /// Every decision, in the order asked for.
    pub fn decisions(&self) -> &[Decided] {
        &self.decisions
    }

    /// The optional inputs that were asked for and are not in the order, because they
    /// were not granted in full or a repository file leaves them out.
    pub fn left_out(&self) -> impl Iterator<Item = &Decided> {
        let there = |d: &Decided| self.inputs.iter().any(|i| i.name == d.input);
        self.decisions.iter().filter(move |d| !there(d))
    }
}

impl std::fmt::Debug for LaunchOrder {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("LaunchOrder")
            .field("profile", &self.profile)
            .field("decisions", &self.decisions)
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
    #[cfg(target_os = "linux")]
    others: Others,
}

impl Input {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// A copy of the committed authority: the grant's ID, holder, resource,
    /// rights and expiry. Changing the copy does not change the order. What
    /// enforces it must refuse a right that it cannot enforce.
    pub fn authority(&self) -> Authority {
        self.authority
    }

    /// The directory that was checked, open for reading.
    ///
    /// **The handle alone confines nothing.** `..` and links under it lead
    /// outside. Whoever walks it must stay beneath it and follow no link, as the
    /// ZB-M1 plan describes for the copies.
    #[cfg(target_os = "linux")]
    pub fn directory(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.directory)
    }

    /// What must not be found below the directory. Whoever walks it must ask this
    /// about each folder, and refuse the input if it is one.
    #[cfg(target_os = "linux")]
    pub fn others(&self) -> &Others {
        &self.others
    }
}

/// Why there is no order, with every decision that was made.
#[derive(Debug)]
pub struct Refusal {
    why: Box<Why>,
    request_id: Option<u128>,
    decisions: Vec<Decided>,
}

impl Refusal {
    pub fn why(&self) -> &Why {
        &self.why
    }

    /// zcage's own ID for this launch, if one could be issued.
    pub fn request_id(&self) -> Option<u128> {
        self.request_id
    }

    pub fn decisions(&self) -> &[Decided] {
        &self.decisions
    }
}

#[derive(Debug, PartialEq)]
pub enum Why {
    /// Only Linux can launch.
    Unsupported,
    /// The host could not issue an ID.
    NoId,
    Store(StoreError),
    /// The profile names this backend, and there is no such one.
    Backend(String),
    /// The caller named a profile that the owner did not choose.
    Profile,
    /// The caller gave 0 for this limit.
    Zero(&'static str),
    /// No input was asked for. Nothing launches without a decision.
    NoInput,
    /// So many inputs were asked for, and no message or record holds that many.
    TooManyInputs(usize),
    /// The profile requires so many inputs that nothing could ever launch.
    TooManyRequired(usize),
    /// An input was asked for twice.
    Repeated(String),
    /// A required input was not asked for.
    Missing(String),
    /// This input was not granted in full, and it is required or no input was.
    /// Its decision says what the core answered.
    Denied(String),
    /// The repository file of this input cannot be used, so nobody knows what it
    /// wanted to narrow.
    Repository {
        input: String,
        why: Fault,
    },
    /// A repository file leaves out this input, and it is required or no other is left.
    LeftOut(LeftOut),
    /// No usable time to check the grants against.
    NoTime,
    /// This input's grant expired before the order was made.
    Expired(String),
    NotCommitted(NotCommitted),
}

/// Why a store cannot be used.
#[derive(Debug, PartialEq)]
pub enum StoreError {
    Policy(Rejection),
    DuplicateName(DuplicateName),
    /// Two resources have this resource's key, so one ID would mean both.
    DuplicateKey(String),
    /// This resource is the same directory as another, so what is denied under
    /// one name could be read under the other.
    SameDirectory(String),
    /// Everything that is wrong with the inputs that were asked for. Never empty.
    Forbidden(Vec<Forbidden>),
}

/// What is wrong with the inputs that were asked for, whatever the core would say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Forbidden {
    /// This input is one of zcage's own folders, lies in one or contains one.
    OfZcage(String),
    /// Another resource of the store lies in this input, and could be read through it.
    HoldsAnother { input: String, other: String },
    /// So many rules of the policy match the inputs together, and one record of the
    /// launch could not name them all.
    TooManyRules(usize),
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
/// Each input is one request to the core, for the profile's rights with nothing
/// to pass on. The order holds every required input or does not exist. An
/// optional input that is not granted in full is left out. A repository file in a
/// granted input can leave out more and lower the limits.
pub fn authorize(store: &Store, inputs: &[&str]) -> Result<LaunchOrder, Refusal> {
    let asked = Asked {
        inputs,
        ..Asked::default()
    };
    authorize_as(store, &asked).0
}

/// [`authorize`] with everything that a caller can ask for, and which value of each
/// setting applies. If there is no order, the report may lack the repository files, and
/// [`Report::with_repositories`] says so.
pub fn authorize_as(store: &Store, asked: &Asked) -> (Result<LaunchOrder, Refusal>, Report) {
    let mut report = Report::new(store, asked);
    let order = authorize_at(store, asked, &mut report, system_time);
    (order, report)
}

/// Which value of each setting applies before any input is chosen. It asks the core
/// nothing and opens no input, but the policy must be valid.
pub fn report(store: &Store, asked: &Asked) -> Result<Report, Why> {
    let mut report = Report::new(store, asked);
    let (bindings, _) = bind(store).map_err(Why::Store)?;
    narrows(&store.profile, asked)?;
    report.valid_policy(load(store, &bindings)?.policy().revision.get());
    Ok(report)
}

/// [`authorize`], with the clock that it reads.
fn authorize_at(
    store: &Store,
    asked: &Asked,
    report: &mut Report,
    clock: impl FnMut() -> Option<Timestamp>,
) -> Result<LaunchOrder, Refusal> {
    let refuse = |why, request_id, decisions| Refusal {
        why: Box::new(why),
        request_id,
        decisions,
    };
    if !cfg!(target_os = "linux") {
        return Err(refuse(Why::Unsupported, None, Vec::new()));
    }
    let Some(request_id) = host::fresh_id() else {
        return Err(refuse(Why::NoId, None, Vec::new()));
    };
    let mut decisions = Vec::new();
    match judge(store, asked, report, Clock::new(clock), &mut decisions) {
        Ok((policy_revision, expires_at, granted)) => Ok(LaunchOrder {
            request_id,
            profile: store.profile.name.clone(),
            policy_revision,
            expires_at,
            limits: report.applied(store.profile.limits),
            inputs: granted,
            decisions,
        }),
        Err(why) => Err(refuse(why, Some(request_id), decisions)),
    }
}

/// Everything an order needs, or why there is none. Each decision is added to
/// `decisions` as it is made.
fn judge(
    store: &Store,
    asked: &Asked,
    report: &mut Report,
    mut clock: Clock<impl FnMut() -> Option<Timestamp>>,
    decisions: &mut Vec<Decided>,
) -> Result<(PolicyRevision, Timestamp, Vec<Input>), Why> {
    // The order has no place for a backend, so there must be none with another one.
    if let Some(other) = store.other_backend() {
        return Err(Why::Backend(other.to_owned()));
    }
    let (bindings, resources) = bind(store).map_err(Why::Store)?;
    let inputs = asked.inputs;
    narrows(&store.profile, asked)?;
    check(&store.profile, inputs)?;
    let loaded = load(store, &bindings)?;
    let policy_revision = loaded.policy().revision;
    report.valid_policy(policy_revision.get());
    let matching = |resource| rules_for(&loaded, store.profile.subject, resource);
    let rules: Vec<Vec<String>> = resources.iter().map(|&r| matching(r)).collect();

    // All of them before the core is asked about any. A folder that no input may be is a
    // mistake in the store and no answer of the policy, so then nothing is decided.
    let (mut all, mut forbidden) = (Vec::new(), Vec::new());
    for &name in inputs {
        let found = store.resources.iter().position(|r| r.name == name);
        let opened = match found {
            None => Err(Unresolved::NotNamed),
            Some(at) => resolve(store, at, &mut forbidden),
        };
        all.push((name, found, opened));
    }
    let matching = all.iter().filter_map(|&(_, found, _)| found);
    let matching = matching.map(|at| rules[at].len()).sum();
    if matching > RULES_MAX {
        forbidden.push(Forbidden::TooManyRules(matching));
    }
    if !forbidden.is_empty() {
        return Err(Why::Store(StoreError::Forbidden(forbidden)));
    }

    let id = || host::fresh_id().ok_or(Why::NoId);
    // One launcher asks for one workload, whatever the number of inputs.
    let launcher = Holder {
        subject: SubjectId::new(id()?),
        sandbox: SandboxId::new(id()?),
    };
    let workload = Holder {
        subject: store.profile.subject,
        sandbox: SandboxId::new(id()?),
    };
    let lifetime = u64::try_from(store.profile.lifetime.as_millis()).unwrap_or(u64::MAX);
    let mut state = State {
        generation: Generation(0),
        policy: Some(loaded.into_policy()),
        authorities: Vec::new(),
    };

    let mut granted = Vec::new();
    for (name, found, opened) in all {
        let resource = found.filter(|_| opened.is_ok()).map(|at| resources[at]);
        let parent = AuthorityId::new(id()?);
        let now = clock.now();
        let expires_at = Timestamp(now.map_or(0, |now| now.0.saturating_add(lifetime)));
        // The launcher's own authority over the resource it opened. There is
        // none for one it could not identify, and the core denies that first.
        if let Some(resource) = resource {
            let root = Authority::root(parent, launcher, resource, expires_at);
            commit::add(&mut state, root).map_err(Why::NotCommitted)?;
        }
        let request = Request {
            now,
            requester: launcher,
            parent,
            recipient: workload,
            grant_id: AuthorityId::new(id()?),
            resource,
            rights: RequestedRights(store.profile.rights),
            delegable: RequestedDelegable(RightSet::none()),
            expires_at,
        };
        let generation = state.generation;
        let outcome = decide(state, &request);
        state = outcome.next;
        let (answer, grant) = match outcome.decision {
            Decision::Granted { grant, withheld } => {
                let authority = grant.get_authority();
                let answer = Answer::Granted {
                    held: authority.held.0,
                    delegable: authority.delegable.0,
                    withheld: withheld.0,
                    expires_at: authority.expires_at,
                };
                (answer, Some(grant))
            }
            Decision::Denied(reason) => (Answer::Denied(reason), None),
        };
        let decided = Decided {
            input: name.to_owned(),
            requester: request.requester,
            parent: request.parent,
            recipient: request.recipient,
            grant_id: request.grant_id,
            resource,
            unresolved: opened.as_ref().err().copied(),
            requested: request.rights.0,
            requested_delegable: request.delegable.0,
            requested_expires_at: request.expires_at,
            decided_at: request.now,
            generation,
            policy_revision,
            // None matches a resource that the core did not get.
            rules: found
                .filter(|_| resource.is_some())
                .map_or_else(Vec::new, |at| rules[at].clone()),
            answer,
        };
        let in_full = decided.in_full();
        decisions.push(decided);
        // A grant with a right withheld is never committed, so it is never used.
        if let (true, Some(grant), Ok(directory)) = (in_full, grant, opened) {
            let authority =
                commit::commit(&mut state, &request, grant).map_err(Why::NotCommitted)?;
            granted.push(Input {
                name: name.to_owned(),
                authority,
                directory,
                #[cfg(target_os = "linux")]
                others: Others::than(found.unwrap_or(usize::MAX), &store.resources),
            });
        }
    }

    let required = |d: &&Decided| !d.in_full() && store.profile.required.contains(&d.input);
    if let Some(denied) = decisions.iter().find(required) {
        return Err(Why::Denied(denied.input.clone()));
    }
    if granted.is_empty() {
        // Every input was optional and none was granted.
        return Err(Why::Denied(inputs[0].to_owned()));
    }
    // Only now, because each of these grants is committed.
    report.narrow(store, asked, &repositories(&granted, &store.profile.name)?);
    report.with_repositories = granted.iter().all(may_be_read);
    let needed = store.profile.required.iter().map(String::as_str);
    let first = granted[0].name.clone();
    granted.retain(|i| report.leaves_out(&i.name).is_none());
    let nothing_left = granted.is_empty().then_some(first.as_str());
    if let Some(left_out) = needed
        .chain(nothing_left)
        .find_map(|i| report.leaves_out(i))
    {
        return Err(Why::LeftOut(left_out.clone()));
    }
    let Some(first_to_expire) = granted.iter().min_by_key(|i| i.authority.expires_at.0) else {
        return Err(Why::NoInput);
    };
    let expires_at = first_to_expire.authority.expires_at;
    let now = clock.now().ok_or(Why::NoTime)?;
    if now.0 >= expires_at.0 {
        return Err(Why::Expired(first_to_expire.name.clone()));
    }
    Ok((policy_revision, expires_at, granted))
}

/// Opens the resource at this place in the store, and adds to `forbidden` why it must not
/// be an input.
#[cfg(target_os = "linux")]
fn resolve(
    store: &Store,
    at: usize,
    forbidden: &mut Vec<Forbidden>,
) -> Result<host::Directory, Unresolved> {
    let chosen = &store.resources[at];
    let directory = host::open(&chosen.path, chosen.device, chosen.inode, chosen.created)?;
    let up = place::way_up(&directory).map_err(|_| Unresolved::Unavailable)?;
    if store.own.touches(&up) {
        forbidden.push(Forbidden::OfZcage(chosen.name.clone()));
    }
    // Whatever the policy says about the inner one. The core decides one resource at a
    // time, so nobody could tell a wanted overlap from a forgotten one.
    let others = store.resources.iter().enumerate().filter(|(n, _)| *n != at);
    for (_, other) in others {
        // By name, because it may be deleted, made again or not mounted now. And by
        // where its path leads, because that can go through a link.
        let inside = other.path.starts_with(&chosen.path)
            || place::way_up_from(&other.path).is_some_and(|other| other.contains(&up[0]));
        if inside {
            forbidden.push(Forbidden::HoldsAnother {
                input: chosen.name.clone(),
                other: other.name.clone(),
            });
        }
    }
    Ok(directory)
}

#[cfg(not(target_os = "linux"))]
fn resolve(
    store: &Store,
    at: usize,
    _: &mut Vec<Forbidden>,
) -> Result<host::Directory, Unresolved> {
    let chosen = &store.resources[at];
    host::open(&chosen.path, chosen.device, chosen.inode, chosen.created)
}

/// A grant to write alone is no permission to open the repository file.
fn may_be_read(input: &Input) -> bool {
    input.authority.held.0.contains(zcage_policy::Right::Read)
}

/// The repository file of each input that has one and may be read.
#[cfg(target_os = "linux")]
fn repositories(
    granted: &[Input],
    chosen: &str,
) -> Result<Vec<(String, formats::Repository)>, Why> {
    let mut files = Vec::new();
    for input in granted.iter().filter(|input| may_be_read(input)) {
        let file = repository::read(input.directory(), chosen, || ());
        let file = file.map_err(|why| Why::Repository {
            input: input.name.clone(),
            why,
        })?;
        files.extend(file.map(|file| (input.name.clone(), file)));
    }
    Ok(files)
}

#[cfg(not(target_os = "linux"))]
fn repositories(_: &[Input], _: &str) -> Result<Vec<(String, formats::Repository)>, Why> {
    Err(Why::Unsupported)
}

fn load(store: &Store, bindings: &Bindings) -> Result<LoadedPolicy, Why> {
    zcage_policy_loader::load(Origin::Owner, &store.policy, bindings)
        .map_err(|e| Why::Store(StoreError::Policy(e)))
}

/// Whether anything can launch with the profile, and the caller asks for nothing that
/// only the owner can choose.
fn narrows(profile: &Profile, asked: &Asked) -> Result<(), Why> {
    if profile.required.len() > INPUTS_MAX {
        return Err(Why::TooManyRequired(profile.required.len()));
    }
    if asked.profile.is_some_and(|name| name != profile.name) {
        return Err(Why::Profile);
    }
    let mut limits = settings::LIMITS.into_iter().zip(asked.limits.each());
    match limits.find(|(_, value)| *value == Some(0)) {
        Some((name, _)) => Err(Why::Zero(name)),
        None => Ok(()),
    }
}

/// What can be refused before any policy is read.
fn check(profile: &Profile, inputs: &[&str]) -> Result<(), Why> {
    if inputs.is_empty() {
        return Err(Why::NoInput);
    }
    // Before any folder is opened.
    if inputs.len() > INPUTS_MAX {
        return Err(Why::TooManyInputs(inputs.len()));
    }
    let mut asked = BTreeSet::new();
    if let Some(&twice) = inputs.iter().find(|&&name| !asked.insert(name)) {
        return Err(Why::Repeated(twice.to_owned()));
    }
    let mut required = profile.required.iter();
    match required.find(|r| !asked.contains(r.as_str())) {
        Some(missing) => Err(Why::Missing(missing.clone())),
        None => Ok(()),
    }
}

/// The names the policy may use, and the ID of each resource in store order.
fn bind(store: &Store) -> Result<(Bindings, Vec<ResourceId>), StoreError> {
    let mut bindings = Bindings::new();
    for profile in std::iter::once(&store.profile).chain(&store.others) {
        bindings
            .bind_subject(&profile.name, profile.subject)
            .map_err(StoreError::DuplicateName)?;
    }
    let mut keys = BTreeSet::new();
    let mut directories = BTreeSet::new();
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
        if !directories.insert((resource.device, resource.inode)) {
            return Err(StoreError::SameDirectory(resource.name.clone()));
        }
        ids.push(id);
    }
    Ok((bindings, ids))
}

/// The owner's ID of every rule for this subject and resource.
fn rules_for(loaded: &LoadedPolicy, subject: SubjectId, resource: ResourceId) -> Vec<String> {
    let rules = loaded.policy().rules.iter().zip(loaded.rule_ids());
    rules
        .filter(|(rule, _)| rule.subject == subject && rule.resource == resource)
        .map(|(_, id)| id.clone())
        .collect()
}

/// A clock that stops being usable once it cannot be read or goes backwards.
/// One that went backwards between runs is not noticed (GAP-14).
struct Clock<F> {
    read: F,
    last: Timestamp,
    broken: bool,
}

impl<F: FnMut() -> Option<Timestamp>> Clock<F> {
    fn new(read: F) -> Self {
        Clock {
            read,
            last: Timestamp(0),
            broken: false,
        }
    }

    fn now(&mut self) -> Option<Timestamp> {
        match (self.read)() {
            Some(now) if !self.broken && now.0 >= self.last.0 => {
                self.last = now;
                Some(now)
            }
            _ => {
                self.broken = true;
                None
            }
        }
    }
}

fn system_time() -> Option<Timestamp> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(since.as_millis()).ok().map(Timestamp)
}

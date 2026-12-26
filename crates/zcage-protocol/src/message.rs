//! What the launcher and the helper tell each other besides the input files
//! (SEC-ISO-005).
//!
//! Every field has a fixed place, so nothing can be repeated, left out or added.
//! **The order has no place for a host path, a flag of the sandbox, a mount or an
//! environment variable.** Its arguments are used inside the sandbox only.
//!
//! Before any message, each side sends a fixed word (6) and the version of these
//! messages (2), the launcher first. A side that does not know the other's version
//! reads nothing more. **Any change to a message is a new version.** The audit
//! collector and those who send to it greet in the same way, the sender first.
//!
//! A message is its length (4), then its kind (1) and its fields. Numbers are
//! big-endian. A list or text is its length (2) and then its content.

use needs::{Answer, Found};
use std::io::{self, Read, Write};

pub mod audit;
pub mod needs;
pub mod own;
mod redact;

/// What both sides send first.
const WORD: [u8; 6] = *b"zcage:";
/// The version of all messages here, of [`audit`] and of the stream of input files.
pub const VERSION: u16 = 16;

/// The longest message, without its length.
pub const MESSAGE_MAX: usize = 64 * 1024;
/// The longest reply, with its length: [`Reply::NotReady`].
pub const REPLY_MAX: usize = 4 + 1 + needs::LENGTH;
/// The most arguments, the program's own name included.
pub const ARGUMENTS_MAX: usize = 64;
/// The most rules that one record may name: for one decision, and for all inputs of a
/// launch together.
pub const RULES_MAX: usize = 64;
/// The most inputs of one launch. It has at least one.
pub const INPUTS_MAX: usize = 16;

const LAUNCH: u8 = 1;
const GO: u8 = 2;
const SEND_INPUT: u8 = 3;
const READY: u8 = 4;
const ENDED: u8 = 5;
const REFUSED: u8 = 6;
const NOT_READY: u8 = 7;

/// A name that the policy format and the audit schema both accept: 1 to 128 ASCII
/// letters, digits, `.`, `_`, `:` or `-`, starting with a letter or digit. So it
/// is never `..` and never a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label(String);

impl Label {
    pub fn new(text: &str) -> Option<Label> {
        let first = text.bytes().next()?.is_ascii_alphanumeric();
        let all = text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
        (first && all && text.len() <= 128).then(|| Label(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What the workload runs: an absolute path inside the sandbox, then its
/// arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command(Vec<String>);

impl Command {
    /// `None` if there is no program, its path is not absolute, there are too
    /// many arguments or one holds a zero byte.
    pub fn new(arguments: Vec<String>) -> Option<Command> {
        let absolute = arguments.first()?.starts_with('/');
        let plain = !arguments.iter().any(|a| a.contains('\0'));
        (absolute && plain && arguments.len() <= ARGUMENTS_MAX).then_some(Command(arguments))
    }

    pub fn arguments(&self) -> &[String] {
        &self.0
    }
}

/// Rights vocabulary 1, on a folder.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rights {
    pub read: bool,
    pub write: bool,
}

/// Who holds or asks for an authority, by the IDs that the launcher issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holder {
    pub subject: u128,
    pub sandbox: u128,
}

/// One input of a launch, and the grant that covers it. The launcher says all of
/// this, and the helper cannot check it. It is for the audit record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Granted {
    /// The launcher's ID for its record of this decision.
    pub event_id: u128,
    /// The input's name in the policy. The workload finds it under this name.
    pub input: Label,
    pub parent: u128,
    pub grant_id: u128,
    pub resource: u128,
    pub generation: u64,
    pub requested: Rights,
    pub requested_delegable: Rights,
    pub held: Rights,
    pub delegable: Rights,
    pub decided_at_ms: u64,
    pub requested_expires_at_ms: u64,
    pub expires_at_ms: u64,
    /// The owner's ID of each rule that applies.
    pub rules: Vec<Label>,
}

/// What the task may use. The helper refuses a value over its own cap and never
/// lowers one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Thousandths of one CPU.
    pub cpu_thousandths: u32,
    /// The sandbox's memory. It never swaps.
    pub memory_bytes: u64,
    /// Processes and threads that the workload may have.
    pub processes: u32,
    /// The size of `/tmp`.
    pub scratch_bytes: u64,
    /// From the start of the workload to its forced end.
    pub wall_ms: u32,
    /// The content of all copies.
    pub input_bytes: u64,
    /// Folders, files and links in the copies.
    pub input_entries: u32,
}

impl Limits {
    /// Each limit under the name that an audit record gives it.
    pub fn named(&self) -> [(&'static str, u64); 7] {
        [
            ("cpu_thousandths", self.cpu_thousandths.into()),
            ("memory_bytes", self.memory_bytes),
            ("processes", self.processes.into()),
            ("scratch_bytes", self.scratch_bytes),
            ("wall_ms", self.wall_ms.into()),
            ("input_bytes", self.input_bytes),
            ("input_entries", self.input_entries.into()),
        ]
    }
}

/// Asks for one sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    pub request_id: u128,
    pub profile: Label,
    /// The SHA-256 digest of the policy.
    pub policy_revision: [u8; 32],
    /// Who asked for every grant. One launcher asks for one workload.
    pub requester: Holder,
    /// The workload, which holds every grant.
    pub recipient: Holder,
    /// Every input, in the order in which their copies are sent.
    pub granted: Vec<Granted>,
    pub command: Command,
    pub limits: Limits,
}

/// From the launcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    Launch(Box<Launch>),
    /// The launch was reported as going ahead. Start the workload.
    Go,
}

/// From the helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Send the input files now. The pipe for them comes with this message.
    SendInput,
    /// Every limit is in force and nothing has run. The workload's output comes
    /// with this message.
    Ready,
    /// The task was started and is over. This is also what the clean-up left.
    Ended(Ending, Left),
    /// Nothing ran. Also what the clean-up left.
    Refused(Reason, Left),
    /// The machine lacks something that a launch needs. Nothing was made. It names all
    /// that is missing, and all that was not checked.
    NotReady(Found),
}

/// What a launch left on the machine, as far as the helper could see.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Left(u8);

impl Left {
    pub const NOTHING: Left = Left(0);
    pub const PROCESSES: Left = Left(1);
    /// Control groups.
    pub const GROUPS: Left = Left(2);
    pub const MOUNTS: Left = Left(4);
    pub const FILES: Left = Left(8);
    /// The task's own user IDs, which no other task gets until they are free.
    pub const USERS: Left = Left(16);
    /// An audit record that was not kept.
    pub const RECORDS: Left = Left(32);
    const NAMES: [&str; 6] = [
        "processes",
        "control groups",
        "mounts",
        "files",
        "user IDs",
        "unkept records",
    ];

    pub fn and(self, more: Left) -> Left {
        Left(self.0 | more.0)
    }

    /// Whether all of `part` is among it.
    pub fn has(self, part: Left) -> bool {
        self.0 & part.0 == part.0
    }

    /// For a person.
    pub fn names(self) -> Vec<&'static str> {
        let there = |bit: &usize| self.0 & (1 << bit) != 0;
        let bits = (0..Self::NAMES.len()).filter(there);
        bits.map(|bit| Self::NAMES[bit]).collect()
    }

    fn from_bits(bits: u8) -> Option<Left> {
        (bits >> Self::NAMES.len() == 0).then_some(Left(bits))
    }
}

/// How a workload that was started ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// The sandbox reported this exit code. The workload chose it, also one like
    /// 137, which a shell uses for a program that a signal ended.
    Exited(u8),
    /// The sandbox reported that this signal, from 1 to 64, ended it.
    Signalled(u8),
    /// It ran past its time and was stopped.
    TimeLimit,
    /// Its launcher was gone, so it was stopped. **That is zcage's own launcher and not the
    /// program that started it.**
    LauncherGone,
    /// It is gone, and how it ended was lost. Never a success.
    Unknown,
    /// The host cannot say whether it is gone. Never a success.
    Unresolved,
    /// It had as much recorded as one launch may, and was stopped
    /// (SEC-RES-004).
    AuditQuota,
    /// The user stopped it (SEC-RES-002).
    Stopped,
}

impl Ending {
    fn code(self) -> [u8; 2] {
        match self {
            Ending::Exited(code) => [0, code],
            Ending::TimeLimit => [1, 0],
            Ending::Unknown => [2, 0],
            Ending::Unresolved => [3, 0],
            Ending::Signalled(signal) => [4, signal],
            Ending::AuditQuota => [5, 0],
            Ending::LauncherGone => [6, 0],
            Ending::Stopped => [7, 0],
        }
    }

    fn from_code(code: [u8; 2]) -> Option<Ending> {
        match code {
            [0, code] => Some(Ending::Exited(code)),
            [1, 0] => Some(Ending::TimeLimit),
            [2, 0] => Some(Ending::Unknown),
            [3, 0] => Some(Ending::Unresolved),
            [4, signal @ 1..=64] => Some(Ending::Signalled(signal)),
            [5, 0] => Some(Ending::AuditQuota),
            [6, 0] => Some(Ending::LauncherGone),
            [7, 0] => Some(Ending::Stopped),
            _ => None,
        }
    }
}

macro_rules! reasons {
    ($($(#[$doc:meta])* $name:ident = $code:literal $text:literal,)*) => {
        /// Why nothing ran.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Reason { $($(#[$doc])* $name,)* }

        impl Reason {
            pub const ALL: &[Reason] = &[$(Reason::$name),*];

            /// The name that a person and an audit record see.
            pub fn name(self) -> &'static str {
                match self { $(Reason::$name => $text),* }
            }

            fn code(self) -> u8 {
                match self { $(Reason::$name => $code),* }
            }

            fn from_code(code: u8) -> Option<Reason> {
                match code { $($code => Some(Reason::$name),)* _ => None }
            }
        }
    };
}

reasons! {
    /// The order was damaged, or not an order.
    InvalidOrder = 1 "invalid_order",
    OverCap = 2 "over_cap",
    Expired = 3 "expired",
    /// A right or a profile that the helper cannot enforce, or no right to read.
    RightNotEnforced = 4 "right_not_enforced",
    /// This is not a machine that the helper may run on.
    NotDisposable = 5 "not_disposable",
    /// A file of the release is missing.
    ReleaseMissing = 6 "release_missing",
    /// A file of the release has another digest, owner or place.
    ReleaseChanged = 7 "release_changed",
    /// The kernel refused a filesystem in memory that never swaps.
    Noswap = 8 "noswap",
    ControlGroups = 9 "control_groups",
    /// The stream of input files was refused.
    InputRefused = 10 "input_refused",
    /// The copies could not be made read-only.
    CopiesNotSealed = 11 "copies_not_sealed",
    AuditUnavailable = 12 "audit_unavailable",
    /// The sandbox could not be made, or could not start its program.
    SandboxFailed = 13 "sandbox_failed",
    /// A limit read back was missing or different.
    LimitDiffers = 14 "limit_differs",
    /// A process of the sandbox had another user, or any extra group.
    IdentityDiffers = 15 "identity_differs",
    /// The launcher went away before the start.
    LauncherGone = 16 "launcher_gone",
    /// Any other failure of the host.
    HostFailure = 17 "host_failure",
    /// The task could still run when its grant expires.
    OutlastsGrant = 18 "outlasts_grant",
    /// The other side speaks another version of these messages.
    VersionUnknown = 19 "version_unknown",
    /// This user has used the request ID before.
    RequestIdUsed = 20 "request_id_used",
    /// The user stopped the launch before its workload was started.
    Stopped = 21 "cancelled",
    /// A file belongs to a version that was withdrawn.
    ReleaseWithdrawn = 22 "release_withdrawn",
    /// A file belongs to a version below the recorded minimum.
    ReleaseTooOld = 23 "release_too_old",
    /// A file was made for the other CPU.
    ReleaseWrongCpu = 24 "release_wrong_cpu",
    /// There is nothing at all where gVisor should be.
    BackendMissing = 25 "backend_missing",
    /// zcage was not tested on such a system.
    NotEvaluated = 26 "not_evaluated",
    /// There are no user or group IDs for the task.
    NoIdentity = 27 "no_identity",
    /// The kernel lacks a kind of namespace, or allows none of it.
    Namespaces = 28 "namespaces",
    /// The kernel has no filters for system calls.
    CallFilter = 29 "call_filter",
    /// This user has as many launches as one may have.
    TooManyLaunches = 30 "too_many_launches",
    /// This user's launches have all the memory that they may have.
    NoMemoryLeft = 31 "no_memory_left",
    /// Others are in the way. It can be tried again.
    Busy = 32 "busy",
    /// The file with the limits is missing or cannot be used. Only an administrator can
    /// change that, and the helper's log says what is wrong.
    SettingsUnusable = 33 "settings_unusable",
    /// The user's allowance has no room for a launch now (SEC-RES-004).
    OverLimit = 34 "over_limit",
    /// The audit store has no more for this user, or for anybody (SEC-RES-004).
    StorePartFull = 35 "store_part_full",
}

/// Why no message was read.
#[derive(Debug, PartialEq, Eq)]
pub enum Unread {
    /// The other side closed before a new message.
    Closed,
    /// It closed inside a message, or reading failed.
    Broken,
    /// It is not a message, or holds a value that is not allowed.
    Invalid,
    /// The other side greeted with this version, which is not ours.
    Version(u16),
}

pub fn write_greeting(to: &mut impl Write) -> io::Result<()> {
    to.write_all(&[&WORD[..], &VERSION.to_be_bytes()].concat())
}

/// Reads the other side's first bytes, and not one more.
pub fn read_greeting(from: &mut impl Read) -> Result<(), Unread> {
    let greeting: [u8; 8] = read_first(from)?;
    match greeting.split_last_chunk::<2>() {
        Some((word, version)) if *word == WORD => match u16::from_be_bytes(*version) {
            VERSION => Ok(()),
            other => Err(Unread::Version(other)),
        },
        _ => Err(Unread::Invalid),
    }
}

pub fn read_ask(from: &mut impl Read) -> Result<Ask, Unread> {
    decode(&read_message(from)?, |kind, f| match kind {
        LAUNCH => Some(Ask::Launch(Box::new(launch(f)?))),
        GO => Some(Ask::Go),
        _ => None,
    })
}

pub fn read_reply(from: &mut impl Read) -> Result<Reply, Unread> {
    decode_reply(&read_message(from)?)
}

/// Reads a reply that arrived whole, its length included.
pub fn decode_reply_message(message: &[u8]) -> Result<Reply, Unread> {
    let mut rest = message;
    let body = read_message(&mut rest)?;
    if !rest.is_empty() {
        return Err(Unread::Invalid);
    }
    decode_reply(&body)
}

fn decode_reply(body: &[u8]) -> Result<Reply, Unread> {
    decode(body, |kind, f| match kind {
        SEND_INPUT => Some(Reply::SendInput),
        READY => Some(Reply::Ready),
        ENDED => {
            let ending = Ending::from_code([f.byte()?, f.byte()?])?;
            Some(Reply::Ended(ending, Left::from_bits(f.byte()?)?))
        }
        REFUSED => {
            let reason = Reason::from_code(f.byte()?)?;
            Some(Reply::Refused(reason, Left::from_bits(f.byte()?)?))
        }
        NOT_READY => {
            let found = Found::from_bytes(f.array()?)?;
            // It is a refusal, so something has to stand in the way.
            (found.answer() != Answer::Available).then_some(Reply::NotReady(found))
        }
        _ => None,
    })
}

/// Reads one message body. A length over the most allowed is refused before any
/// memory is set aside for it.
fn read_message(from: &mut impl Read) -> Result<Vec<u8>, Unread> {
    let length: [u8; 4] = read_first(from)?;
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
    if length == 0 || length > MESSAGE_MAX {
        return Err(Unread::Invalid);
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body).map_err(|_| Unread::Broken)?;
    Ok(body)
}

/// Reads the bytes that something begins with, or finds the end before them.
fn read_first<const N: usize>(from: &mut impl Read) -> Result<[u8; N], Unread> {
    let mut bytes = [0; N];
    let mut got = 0;
    while got < N {
        match from.read(&mut bytes[got..]) {
            Ok(0) if got == 0 => return Err(Unread::Closed),
            Ok(0) => return Err(Unread::Broken),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Unread::Broken),
        }
    }
    Ok(bytes)
}

/// The whole body has to be used up.
fn decode<T>(body: &[u8], read: impl FnOnce(u8, &mut Fields) -> Option<T>) -> Result<T, Unread> {
    let mut fields = Fields(body);
    let value = fields.byte().and_then(|kind| read(kind, &mut fields));
    value.filter(|_| fields.0.is_empty()).ok_or(Unread::Invalid)
}

fn launch(f: &mut Fields) -> Option<Launch> {
    Some(Launch {
        request_id: f.id()?,
        profile: f.label()?,
        policy_revision: f.array()?,
        requester: f.holder()?,
        recipient: f.holder()?,
        granted: f
            .list(INPUTS_MAX, Fields::granted)
            .filter(|all| !all.is_empty())?,
        command: Command::new(f.list(ARGUMENTS_MAX, Fields::text)?)?,
        limits: f.limits()?,
    })
}

/// What is left of a message body.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn limits(&mut self) -> Option<Limits> {
        Some(Limits {
            cpu_thousandths: self.u32()?,
            memory_bytes: self.u64()?,
            processes: self.u32()?,
            scratch_bytes: self.u64()?,
            wall_ms: self.u32()?,
            input_bytes: self.u64()?,
            input_entries: self.u32()?,
        })
    }

    fn granted(&mut self) -> Option<Granted> {
        Some(Granted {
            event_id: self.id()?,
            input: self.label()?,
            parent: self.id()?,
            grant_id: self.id()?,
            resource: self.id()?,
            generation: self.u64()?,
            requested: self.rights()?,
            requested_delegable: self.rights()?,
            held: self.rights()?,
            delegable: self.rights()?,
            decided_at_ms: self.u64()?,
            requested_expires_at_ms: self.u64()?,
            expires_at_ms: self.u64()?,
            rules: self.list(RULES_MAX, Fields::label)?,
        })
    }

    fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array().map(|[b]| b)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn id(&mut self) -> Option<u128> {
        self.array().map(u128::from_be_bytes)
    }

    fn holder(&mut self) -> Option<Holder> {
        Some(Holder {
            subject: self.id()?,
            sandbox: self.id()?,
        })
    }

    fn rights(&mut self) -> Option<Rights> {
        let bits = self.byte()?;
        (bits <= 3).then_some(Rights {
            read: bits & 1 != 0,
            write: bits & 2 != 0,
        })
    }

    fn length(&mut self) -> Option<usize> {
        self.array().map(|b| u16::from_be_bytes(b).into())
    }

    fn text(&mut self) -> Option<String> {
        let length = self.length()?;
        let text = std::str::from_utf8(self.bytes(length)?).ok()?;
        Some(text.to_owned())
    }

    fn label(&mut self) -> Option<Label> {
        Label::new(&self.text()?)
    }

    fn list<T>(&mut self, max: usize, item: fn(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let count = self.length().filter(|&n| n <= max)?;
        (0..count).map(|_| item(self)).collect()
    }
}

/// The whole message, its length included. An error means that it is longer than
/// the other side would read.
pub fn encode_ask(ask: &Ask) -> io::Result<Vec<u8>> {
    let mut out = Out(Vec::new());
    match ask {
        Ask::Go => out.0.push(GO),
        Ask::Launch(l) => {
            out.0.push(LAUNCH);
            out.launch(l)?;
        }
    }
    out.framed()
}

/// The whole message, its length included.
pub fn encode_reply(reply: Reply) -> Vec<u8> {
    let body = match reply {
        Reply::SendInput => vec![SEND_INPUT],
        Reply::Ready => vec![READY],
        Reply::Ended(ending, left) => {
            let [how, code] = ending.code();
            vec![ENDED, how, code, left.0]
        }
        Reply::Refused(reason, left) => vec![REFUSED, reason.code(), left.0],
        Reply::NotReady(found) => [&[NOT_READY][..], &found.to_bytes()].concat(),
    };
    const { assert!(REPLY_MAX <= 255) };
    let mut message = vec![0, 0, 0, body.len() as u8];
    message.extend(body);
    message
}

pub fn write_ask(to: &mut impl Write, ask: &Ask) -> io::Result<()> {
    to.write_all(&encode_ask(ask)?)
}

struct Out(Vec<u8>);

impl Out {
    fn framed(self) -> io::Result<Vec<u8>> {
        if self.0.len() > MESSAGE_MAX {
            return Err(io::Error::other("the message is too long"));
        }
        let length = u32::try_from(self.0.len()).map_err(io::Error::other)?;
        Ok([&length.to_be_bytes()[..], &self.0].concat())
    }

    fn launch(&mut self, l: &Launch) -> io::Result<()> {
        self.id(l.request_id);
        self.text(l.profile.as_str())?;
        self.0.extend(l.policy_revision);
        for holder in [l.requester, l.recipient] {
            self.id(holder.subject);
            self.id(holder.sandbox);
        }
        if l.granted.is_empty() || l.granted.len() > INPUTS_MAX {
            return Err(io::Error::other("the launch has no input or too many"));
        }
        self.length(l.granted.len())?;
        for one in &l.granted {
            self.granted(one)?;
        }
        self.length(l.command.0.len())?;
        for argument in &l.command.0 {
            self.text(argument)?;
        }
        self.limits(&l.limits);
        Ok(())
    }

    fn limits(&mut self, limits: &Limits) {
        self.u32(limits.cpu_thousandths);
        self.u64(limits.memory_bytes);
        self.u32(limits.processes);
        self.u64(limits.scratch_bytes);
        self.u32(limits.wall_ms);
        self.u64(limits.input_bytes);
        self.u32(limits.input_entries);
    }

    fn granted(&mut self, g: &Granted) -> io::Result<()> {
        self.id(g.event_id);
        self.text(g.input.as_str())?;
        for id in [g.parent, g.grant_id, g.resource] {
            self.id(id);
        }
        self.u64(g.generation);
        for r in [g.requested, g.requested_delegable, g.held, g.delegable] {
            self.0.push(u8::from(r.read) | u8::from(r.write) << 1);
        }
        for time in [g.decided_at_ms, g.requested_expires_at_ms, g.expires_at_ms] {
            self.u64(time);
        }
        if g.rules.len() > RULES_MAX {
            return Err(io::Error::other("the decision names too many rules"));
        }
        self.length(g.rules.len())?;
        for rule in &g.rules {
            self.text(rule.as_str())?;
        }
        Ok(())
    }

    fn id(&mut self, id: u128) {
        self.0.extend(id.to_be_bytes());
    }

    fn u64(&mut self, number: u64) {
        self.0.extend(number.to_be_bytes());
    }

    fn u32(&mut self, number: u32) {
        self.0.extend(number.to_be_bytes());
    }

    fn length(&mut self, length: usize) -> io::Result<()> {
        let length = u16::try_from(length).map_err(io::Error::other)?;
        self.0.extend(length.to_be_bytes());
        Ok(())
    }

    fn text(&mut self, text: &str) -> io::Result<()> {
        self.length(text.len())?;
        self.0.extend(text.as_bytes());
        Ok(())
    }
}

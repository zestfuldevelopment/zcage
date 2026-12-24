//! The file of usage (SEC-RES-004): what each member has left of the two
//! allowances, and what was refused and is in no record yet. It is replaced as a
//! whole, so it is a picture of one moment, up to a position of the log. What
//! the store got later is taken off again at a start.
//! [The design](../../../docs/design/zb-m1-users.md#the-count).
//!
//! **A start never gives more than was there.** Without the file, or with one
//! that is not understood, every allowance is empty.

use crate::allowance::{Balance, Counted, Ledger, Member, Need, Short, Sizes};
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zcage_protocol::message::audit::Why;

const FILE: &str = "usage";
/// What the next file is written to before it gets the name of the last one.
const NEW: &str = "usage.new";
/// Far more than 4096 members need.
const MOST: u64 = 2 << 20;
const FORMAT: u64 = 1;
const DAY: Duration = Duration::from_secs(86_400);

/// Where the allowances are kept, and what they are worked out from.
pub struct Allowances {
    /// The folder of the file, which only the collector writes in.
    pub folder: PathBuf,
    /// The size of the audit store.
    pub audit_bytes: u64,
    /// How many may use zcage.
    pub members: u32,
    /// Which start of the computer this is.
    pub boot: u128,
    /// A clock that nobody can set and that goes on during sleep.
    pub clock: Box<dyn Fn() -> Duration + Send + Sync>,
    /// How long after one writing of the file the next may follow.
    pub every: Duration,
}

/// Writes a file of usage in which nothing is used, for a new installation.
pub fn init(folder: &Path) -> io::Result<()> {
    write(
        folder,
        &text(0, 0, Duration::ZERO, 0, [0, 0], None, Vec::new()),
    )
}

fn text(
    boot: u128,
    store: u128,
    at: Duration,
    through: u64,
    [booted, freed]: [u64; 2],
    emptied: Option<Duration>,
    members: Vec<Value>,
) -> Vec<u8> {
    let file = json!({
        "format": FORMAT,
        "boot": format!("{boot:032x}"),
        "store": format!("{store:032x}"),
        "at_ns": nanos(at),
        "through": through,
        "booted": booted,
        "freed": freed,
        "emptied_ns": emptied.map(nanos),
        "members": members,
    });
    file.to_string().into_bytes()
}

fn nanos(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// Replaces the file. A crash leaves the old one or the new one.
fn write(folder: &Path, bytes: &[u8]) -> io::Result<()> {
    let new = folder.join(NEW);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&new, folder.join(FILE))?;
    File::open(folder)?.sync_all()
}

struct Stored {
    boot: u128,
    store: u128,
    at: Duration,
    through: u64,
    booted: u64,
    freed: u64,
    emptied: Option<Duration>,
    members: Vec<(u32, Member)>,
}

fn read(folder: &Path) -> Result<Stored, String> {
    let file = File::open(folder.join(FILE)).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    let read = file.take(MOST + 1).read_to_end(&mut bytes);
    read.map_err(|e| e.to_string())?;
    let value = (bytes.len() as u64 <= MOST)
        .then(|| serde_json::from_slice::<Value>(&bytes).ok())
        .flatten();
    value
        .as_ref()
        .and_then(parse)
        .ok_or_else(|| "it is not understood".to_owned())
}

fn parse(file: &Value) -> Option<Stored> {
    let id = |value: &Value| u128::from_str_radix(value.as_str()?, 16).ok();
    let time = |value: &Value| value.as_u64().map(Duration::from_nanos);
    if file["format"].as_u64()? != FORMAT {
        return None;
    }
    let at = time(&file["at_ns"])?;
    let member = |member: &Value| {
        let user = u32::try_from(member["user"].as_u64()?).ok()?;
        let counted = Counted {
            launches: member["counted"]["launches"].as_u64()?,
            results: member["counted"]["results"].as_u64()?,
            reads: member["counted"]["reads"].as_u64()?,
        };
        let member = Member {
            launches: Balance::of(member["launches"].as_i64()?, at),
            questions: Balance::of(member["questions"].as_i64()?, at),
            counted,
            since: (time(&member["since_ns"])?, member["since_day"].as_u64()?),
            // Worked out from the store.
            used: 0,
        };
        Some((user, member))
    };
    Some(Stored {
        boot: id(&file["boot"])?,
        store: id(&file["store"])?,
        at,
        through: file["through"].as_u64()?,
        booted: file["booted"].as_u64()?,
        freed: file["freed"].as_u64()?,
        emptied: match &file["emptied_ns"] {
            Value::Null => None,
            emptied => Some(time(emptied)?),
        },
        members: file["members"]
            .as_array()?
            .iter()
            .map(member)
            .collect::<Option<_>>()?,
    })
}

/// The allowances of a running collector.
pub(crate) struct Account {
    ledger: Ledger,
    allowances: Allowances,
    /// The store's ID.
    store: u128,
    /// The computer has started since the file was written, and where in the
    /// log is still to be noted.
    new_boot: bool,
}

impl Account {
    /// Reads the file. The position is that of the last record that the file
    /// has taken off already.
    pub(crate) fn open(allowances: Allowances, store: u128) -> (Account, u64) {
        let sizes = Sizes::of(allowances.audit_bytes, allowances.members);
        let mut ledger = Ledger::new(sizes);
        let now = (allowances.clock)();
        let mut new_boot = false;
        let through = match read(&allowances.folder) {
            Ok(stored) => {
                let same_boot = stored.boot == allowances.boot;
                // The time that the computer was off does not count.
                ledger.emptied = stored
                    .emptied
                    .map(|then| if same_boot { then } else { now });
                for (user, mut member) in stored.members {
                    if !same_boot {
                        let left = member.launches.left(sizes.launches, stored.at);
                        member.launches = Balance::of(left, now);
                        let left = member.questions.left(sizes.questions, stored.at);
                        member.questions = Balance::of(left, now);
                        member.since.0 = now;
                    }
                    // Filled up to now before later records are taken off, so
                    // that what a full allowance could not take in is lost here
                    // as it was then.
                    member.launches.left(sizes.launches, now);
                    member.questions.left(sizes.questions, now);
                    ledger.members.insert(user, member);
                }
                // Another store's positions say nothing about this one.
                new_boot = !same_boot;
                match stored.store == store {
                    true => {
                        ledger.booted = stored.booted;
                        ledger.freed = stored.freed;
                        stored.through
                    }
                    false => 0,
                }
            }
            Err(why) => {
                eprintln!("the file of usage: {why}: every allowance starts empty");
                ledger.emptied = Some(now);
                u64::MAX
            }
        };
        // So that the next start finds what this one found.
        ledger.changed = true;
        let account = Account {
            ledger,
            allowances,
            store,
            new_boot,
        };
        (account, through)
    }

    /// The store is open, and its next record will stand at `position`. If the
    /// computer has started since the file was written, all that is before it
    /// is from an earlier start.
    pub(crate) fn opened(&mut self, position: u64) {
        if self.new_boot {
            self.ledger.booted = position;
        }
    }

    pub(crate) fn recovered(&mut self) {
        self.ledger.recovered();
    }

    pub(crate) fn every(&self) -> Duration {
        self.allowances.every
    }

    fn now(&self) -> Duration {
        (self.allowances.clock)()
    }

    /// Whether `user` has room for `need`. If not, it is counted.
    pub(crate) fn room(&mut self, user: u32, need: Need) -> Result<(), Why> {
        let day = SystemTime::now().duration_since(UNIX_EPOCH);
        let day = day.unwrap_or_default().as_secs();
        let now = self.now();
        let room = self.ledger.room(user, need, now, day);
        room.map_err(|short| match short {
            Short::Wait(seconds) => Why::OverLimit(seconds),
            Short::Full => Why::StorePartFull,
        })
    }

    pub(crate) fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub(crate) fn set_room(&mut self, epoch: u128, user: u32, connection: u64) {
        self.ledger.set_room(epoch, user, connection);
    }

    pub(crate) fn release(&mut self, connection: u64) {
        self.ledger.release(connection);
    }

    /// Whether the end of this session is paid for.
    pub(crate) fn is_paid(&self, sender: u32, epoch: u128) -> bool {
        self.ledger.is_paid(sender, epoch)
    }

    /// `record`, from `sender`, is stored. `charged` if the file did not have
    /// it.
    pub(crate) fn note(&mut self, sender: u32, record: &Value, charged: bool) {
        let length = record.to_string().len();
        let now = self.now();
        self.ledger.note(sender, record, length, now, charged);
    }

    /// The counts that have been waiting a day for their record, with the time
    /// of day at which each began.
    pub(crate) fn due(&self) -> Vec<(u32, Counted, Duration)> {
        let now = self.now();
        let waited = |member: &Member| now.saturating_sub(member.since.0) >= DAY;
        let members = self.ledger.members.iter();
        members
            .filter(|(_, member)| !member.counted.is_empty() && waited(member))
            .map(|(&user, member)| (user, member.counted, Duration::from_secs(member.since.1)))
            .collect()
    }

    /// The file as it should be now, if it is behind. `through` is the last
    /// position of the log. Nothing is written here, so that nobody waits for
    /// the disk.
    pub(crate) fn picture(&mut self, through: u64) -> Option<Vec<u8>> {
        if !std::mem::take(&mut self.ledger.changed) {
            return None;
        }
        let now = self.now();
        let sizes = self.ledger.sizes;
        // After a day everybody who is new has all of both again.
        let recent = |then: &Duration| now.saturating_sub(*then) < DAY;
        self.ledger.emptied = self.ledger.emptied.filter(recent);
        let member = |(user, member): (&u32, &mut Member)| {
            let counted = member.counted;
            json!({
                "user": user,
                // Rounded down, so never more than is there.
                "launches": member.launches.left(sizes.launches, now),
                "questions": member.questions.left(sizes.questions, now),
                "counted": {
                    "launches": counted.launches,
                    "results": counted.results,
                    "reads": counted.reads,
                },
                "since_ns": nanos(member.since.0),
                "since_day": member.since.1,
            })
        };
        let members = self.ledger.members.iter_mut().map(member).collect();
        Some(text(
            self.allowances.boot,
            self.store,
            now,
            through,
            [self.ledger.booted, self.ledger.freed],
            self.ledger.emptied,
            members,
        ))
    }

    pub(crate) fn folder(&self) -> PathBuf {
        self.allowances.folder.clone()
    }

    /// Puts a picture in the place of the file.
    pub(crate) fn save(folder: &Path, picture: &[u8]) -> io::Result<()> {
        write(folder, picture)
    }

    /// The file is behind, because a writing failed.
    pub(crate) fn not_saved(&mut self) {
        self.ledger.changed = true;
    }
}

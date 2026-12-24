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
/// How often the file is written while nothing happens but time passing, which
/// a crash must not take from anybody.
const AGAIN: Duration = Duration::from_secs(600);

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
    unknown: Option<[i64; 2]>,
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
        "unknown": unknown.map(|[launches, questions]| {
            json!({ "launches": launches, "questions": questions })
        }),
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
    unknown: Option<[Balance; 2]>,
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

/// The ID of the store that the file counts for, and the position of the last
/// record of it that it has taken off. `None` if the file is missing or not
/// understood.
pub(crate) fn taken(folder: &Path) -> Option<(u128, u64)> {
    let stored = read(folder).ok()?;
    Some((stored.store, stored.through))
}

/// Writes the file again so that every allowance begins empty. What was counted
/// stays. It names no start of the computer, so the next one that reads it fills
/// from then on, whatever clock it has.
pub(crate) fn empty_all(folder: &Path) -> io::Result<()> {
    let unread = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
    let file = File::open(folder.join(FILE))?;
    let mut value: Value = serde_json::from_reader(file.take(MOST))?;
    parse(&value).ok_or_else(|| unread("the file of usage is not understood".into()))?;
    let empty = json!({ "launches": 0, "questions": 0 });
    value["boot"] = format!("{:032x}", 0).into();
    // Also for who is not in the file yet.
    value["unknown"] = empty;
    for member in value["members"].as_array_mut().into_iter().flatten() {
        member["launches"] = 0.into();
        member["questions"] = 0.into();
    }
    write(folder, value.to_string().as_bytes())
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
            since: (at, member["since_day"].as_u64()?),
            waited: time(&member["waited_ns"])?,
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
        unknown: match &file["unknown"] {
            Value::Null => None,
            unknown => Some([
                Balance::of(unknown["launches"].as_i64()?, at),
                Balance::of(unknown["questions"].as_i64()?, at),
            ]),
        },
        members: file["members"]
            .as_array()?
            .iter()
            .map(member)
            .collect::<Option<_>>()?,
    })
}

/// How long the computer has been on since the member's count began.
fn age(member: &Member, now: Duration) -> Duration {
    member
        .waited
        .saturating_add(now.saturating_sub(member.since.0))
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
    /// When the last picture of the file was taken.
    written: Duration,
}

/// When an intent that found no room is told to come back, in seconds. A launch
/// runs for 10 minutes at most, and of many one ends far sooner.
const ANOTHER_ENDS: u32 = 60;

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
                // The time that the computer was off does not count. Filled up
                // to now before later records are taken off, so that what a
                // full allowance could not take in is lost here as it was then.
                let filled = |mut balance: Balance, size| {
                    if !same_boot {
                        balance = Balance::of(balance.left(size, stored.at), now);
                    }
                    balance.left(size, now);
                    balance
                };
                ledger.unknown = stored.unknown.map(|[launches, questions]| {
                    [
                        filled(launches, sizes.launches),
                        filled(questions, sizes.questions),
                    ]
                });
                for (user, mut member) in stored.members {
                    if !same_boot {
                        member.since.0 = now;
                    }
                    member.launches = filled(member.launches, sizes.launches);
                    member.questions = filled(member.questions, sizes.questions);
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
                ledger.unknown = Some([Balance::of(0, now); 2]);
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
            written: now,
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

    /// Like [`Account::room`], for an intent. A launch that has no room takes
    /// one of the rooms with its intent. **It is never refused as busy:** the
    /// helper sends such a message again, and nothing is to start later.
    pub(crate) fn room_for_intent(&mut self, user: u32, need: Need) -> Result<(), Why> {
        let none_left = matches!(need, Need::Intent(_)) && self.ledger.no_more_rooms();
        let room = match none_left {
            true => Err(Why::Busy),
            false => self.room(user, need),
        };
        room.map_err(|why| match why {
            Why::Busy => Why::OverLimit(ANOTHER_ENDS),
            why => why,
        })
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
            Short::Busy => Why::Busy,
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

    /// The first member from `from` on whose count has waited, with the
    /// computer on, a day for its record, with the time of day at which the
    /// count began.
    pub(crate) fn due(&self, from: u32) -> Option<(u32, Counted, Duration)> {
        let now = self.now();
        let mut members = self.ledger.members.range(from..);
        members.find_map(|(&user, member)| {
            let due = !member.counted.is_empty() && age(member, now) >= DAY;
            due.then(|| (user, member.counted, Duration::from_secs(member.since.1)))
        })
    }

    /// The file as it should be now, if it is behind: after a change, and now
    /// and then while time still counts for somebody. `through` is the last
    /// position of the log. Nothing is written here, so that nobody waits for
    /// the disk.
    pub(crate) fn picture(&mut self, through: u64) -> Option<Vec<u8>> {
        let now = self.now();
        let sizes = self.ledger.sizes;
        let waited = now.saturating_sub(self.written) >= AGAIN && self.time_counts(now);
        if !std::mem::take(&mut self.ledger.changed) && !waited {
            return None;
        }
        self.written = now;
        // Once both are full, everybody who is new has all of both again.
        let full = |size: u64| size.cast_signed();
        let unknown = self.ledger.unknown.as_mut().map(|[launches, questions]| {
            [
                launches.left(sizes.launches, now),
                questions.left(sizes.questions, now),
            ]
        });
        let unknown = unknown.filter(|&[launches, questions]| {
            launches < full(sizes.launches) || questions < full(sizes.questions)
        });
        if unknown.is_none() {
            self.ledger.unknown = None;
        }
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
                "waited_ns": nanos(age(member, now)),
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
            unknown,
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

    /// Whether it matters how long the computer goes on: an allowance fills up,
    /// or a count waits.
    fn time_counts(&mut self, now: Duration) -> bool {
        let sizes = self.ledger.sizes;
        let mut members = self.ledger.members.values_mut();
        // It is `None` once it is full.
        self.ledger.unknown.is_some()
            || members.any(|member| {
                member.launches.left(sizes.launches, now) < sizes.launches.cast_signed()
                    || member.questions.left(sizes.questions, now) < sizes.questions.cast_signed()
                    || !member.counted.is_empty()
            })
    }

    /// The file is behind: a writing failed, or the collector stops and the
    /// time up to now is to be in it.
    pub(crate) fn behind(&mut self) {
        self.ledger.changed = true;
    }
}

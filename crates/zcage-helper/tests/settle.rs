//! SEC-RES-002, SEC-AUD-005: a launch is ended as it should be, whoever died and at
//! whatever step, `settle` itself included. The launch files are real. The machine and
//! the collector are made up, and no process is ended.
#![cfg(target_os = "linux")]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zcage_helper::delivery::NotSaid;
use zcage_helper::launch_file::{
    Content, Disk, Folder, LaunchFile, Look, Name, Stopped, Taken, read,
};
use zcage_helper::launch_state::{Entry, Kind, Message, Opened, UnitGroup};
use zcage_helper::settle::{End, Halted, Host, Recovered, Settler};
use zcage_helper::stops::Stops;
use zcage_protocol::message::audit::{self, Event, Launched, Outcome, Redacted, Said, Why};
use zcage_protocol::message::own::Fate;
use zcage_protocol::message::{Command, Ending, Label};
use zcage_protocol::time::{RECORD, RECORD_SETTLED};

const USER: u32 = 1000;
const SLOT: u16 = 7;
const BOOT: u128 = 0xb007;
const INODE: u64 = 4711;
const EPOCH: u128 = 0x900;
const INTENT: u128 = 2;
const STARTED: Duration = Duration::from_secs(5);

fn name(request_id: u128) -> Name {
    Name {
        user: USER,
        request_id,
    }
}

fn group(request_id: u128) -> UnitGroup {
    UnitGroup {
        unit: format!("zcage-helper@{request_id}-1-1000.service"),
        boot_id: BOOT,
        inode: INODE,
    }
}

fn launched() -> Launched {
    Launched {
        request_id: 1,
        caller: USER,
        parent: Some(0x301),
        workload: 0x203,
        sandbox: 0x204,
        gvisor: Label::new("release-fixture").unwrap(),
        policy_revision: [0xa1; 32],
        rules: vec![Label::new("rule-read").unwrap()],
    }
}

fn says(sequence: u64, kind: Kind, event: Event) -> Entry {
    let said = Said {
        event_id: sequence.into(),
        epoch: EPOCH,
        sequence,
        at: STARTED,
        event,
    };
    Entry::Message(Message {
        kind,
        sequence,
        event_id: said.event_id,
        bytes: audit::encode(&said).unwrap(),
    })
}

/// Everything that a helper writes, from its first message to its last.
fn life() -> Vec<Entry> {
    let intent = Event::Intent {
        launch: launched(),
        profile: Label::new("explorer").unwrap(),
        decisions: vec![1],
        command: Redacted::of(&Command::new(vec!["/probe".to_owned()]).unwrap()),
        limits: zcage_protocol::message::Limits {
            cpu_thousandths: 1_000,
            memory_bytes: 1 << 28,
            processes: 64,
            scratch_bytes: 1 << 26,
            wall_ms: 60_000,
            input_bytes: 1 << 20,
            input_entries: 100,
        },
    };
    let started = Event::WorkloadStarted {
        launch: launched(),
        intent: INTENT,
        started: STARTED,
    };
    let limit = Event::TimeLimit {
        launch: launched(),
        intent: INTENT,
    };
    let outcome = Event::Outcome {
        launch: launched(),
        intent: INTENT,
        outcome: EXITED,
    };
    vec![
        says(1, Kind::SessionStarted, Event::SessionStarted),
        Entry::Delivered(1),
        says(2, Kind::Intent, intent),
        Entry::Delivered(2),
        Entry::Starting(STARTED),
        says(3, Kind::WorkloadStarted, started),
        Entry::Delivered(3),
        says(4, Kind::TimeLimit, limit),
        Entry::Delivered(4),
        says(5, Kind::Outcome, outcome),
        Entry::Settled,
        Entry::Delivered(5),
        says(6, Kind::SessionClosed, Event::SessionClosed),
        Entry::Delivered(6),
    ]
}

const EXITED: Outcome = Outcome::Exited {
    started: STARTED,
    ended: STARTED,
    code: 3,
};
/// As many entries of [`life`] as there are when each of these has just been written.
const INTENT_WRITTEN: usize = 3;
const INTENT_KEPT: usize = 4;
const STARTING: usize = 5;
const LIMIT_WRITTEN: usize = 8;
const OUTCOME_WRITTEN: usize = 10;

struct Died;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Group {
    /// This launch's, and it can be ended.
    Ours,
    /// One of its processes cannot be ended.
    Stuck,
    /// It cannot be looked at.
    Unreadable,
    /// There is no group of this name.
    None,
    /// A later unit has the same name.
    Another,
    /// The machine has been started again, and even the inode number is the same.
    AfterRestart,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Collector {
    Keeps,
    Away,
    /// It has not kept the decision that the intent names.
    TakesNoIntent,
    /// It keeps the next message, and its answer does not arrive.
    LosesAnswer,
    /// It holds another record under the ID of each message, and keeps this one beside it.
    Disputes,
}

/// The machine and the collector. Each step first asks whether it still lives.
struct World {
    at: PathBuf,
    launches: Folder,
    stops: Stops,
    steps_left: Cell<usize>,
    group: Cell<Group>,
    /// How often the group of [`Group::Ours`] or [`Group::Stuck`] was ended.
    ended: Cell<usize>,
    touched_another: Cell<bool>,
    /// How long it takes to end a group.
    takes: Cell<Duration>,
    /// This launch gets another version while a group is being ended.
    changes: Cell<Option<u128>>,
    slots: RefCell<Vec<(u16, Name)>>,
    slots_fail: Cell<bool>,
    collector: Cell<Collector>,
    /// What the collector was asked to wait for at most, each time.
    asked: RefCell<Vec<Duration>>,
    /// What the collector has of each launch.
    records: RefCell<BTreeMap<u128, Vec<Said>>>,
    /// How often the collector was told that the old rooms are free.
    freed: Cell<usize>,
}

impl World {
    fn new(test: &str) -> World {
        let at = std::env::temp_dir().join(format!("zcage-settle-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&at);
        fs::create_dir_all(at.join("launches")).unwrap();
        fs::create_dir(at.join("stop")).unwrap();
        World {
            launches: Folder::open(&at.join("launches")).unwrap(),
            stops: Stops::open(&at.join("stop")).unwrap(),
            at,
            steps_left: Cell::new(usize::MAX),
            group: Cell::new(Group::Ours),
            ended: Cell::new(0),
            touched_another: Cell::new(false),
            takes: Cell::new(Duration::ZERO),
            changes: Cell::new(None),
            slots: RefCell::new(Vec::new()),
            slots_fail: Cell::new(false),
            collector: Cell::new(Collector::Keeps),
            asked: RefCell::new(Vec::new()),
            records: RefCell::new(BTreeMap::new()),
            freed: Cell::new(0),
        }
    }

    fn step(&self) {
        match self.steps_left.get().checked_sub(1) {
            Some(left) => self.steps_left.set(left),
            None => resume_unwind(Box::new(Died)),
        }
    }

    fn path(&self, request_id: u128) -> PathBuf {
        self.at.join("launches").join(name(request_id).text())
    }

    /// A launch whose helper died after `upto` entries. The collector has what the file
    /// says that it has.
    fn launch(&self, request_id: u128, upto: usize) {
        let mut file = self
            .launches
            .begin(Opened {
                user: USER,
                request_id,
                session: Label::new("a-session").unwrap(),
                slot: SLOT,
                group: group(request_id),
            })
            .unwrap();
        self.slots.borrow_mut().push((SLOT, name(request_id)));
        for entry in &life()[..upto] {
            file.add(entry).unwrap();
            if let Entry::Delivered(n) = entry {
                let all = life();
                let sent = all.iter().find_map(|e| match e {
                    Entry::Message(m) if m.sequence == *n => Some(m),
                    _ => None,
                });
                self.keep(request_id, &sent.unwrap().bytes);
            }
            if *entry == Entry::Settled {
                self.slots.borrow_mut().retain(|s| s.1 != name(request_id));
            }
        }
    }

    /// The same record again is no second one.
    fn keep(&self, request_id: u128, bytes: &[u8]) {
        let said = audit::read(&mut &bytes[..]).unwrap();
        let mut all = self.records.borrow_mut();
        let records = all.entry(request_id).or_default();
        match records.iter().find(|r| r.event_id == said.event_id) {
            Some(before) => assert_eq!(*before, said),
            None => records.push(said),
        }
    }

    fn make_another_version(&self, request_id: u128) {
        let mut bytes = fs::read(self.path(request_id)).unwrap();
        bytes[8..16].copy_from_slice(&[0, 0, 0, 9, 255, 255, 255, 246]);
        fs::write(self.path(request_id), bytes).unwrap();
    }

    fn settler(&self) -> Settler<'_, World> {
        Settler {
            launches: &self.launches,
            stops: &self.stops,
            host: self,
        }
    }

    fn settle(&self, request_id: u128) -> End {
        self.settler().settle(name(request_id), &mut Vec::new())
    }

    /// `settle` that dies after so many steps. `None`: it did.
    fn settle_until(&self, request_id: u128, steps: usize) -> Option<End> {
        let path = self.path(request_id);
        let bytes = fs::read(&path).unwrap();
        let Ok(Content::Open { state, next }) = read(&bytes, name(request_id)) else {
            // `take` cuts off what is left.
            return Some(self.settle(request_id));
        };
        let disk = Mortal {
            file: OpenOptions::new().write(true).open(path).unwrap(),
            world: self,
        };
        let file = LaunchFile::new(disk, *state, next);
        self.steps_left.set(steps);
        let mut within = RECORD;
        let end = catch_unwind(AssertUnwindSafe(|| {
            let mut log = Vec::new();
            self.settler()
                .finish(file, &mut within, RECORD_SETTLED, &mut log)
        }));
        self.steps_left.set(usize::MAX);
        end.map_err(|died| assert!(died.is::<Died>(), "a fault"))
            .ok()
    }

    fn fate(&self, request_id: u128) -> Fate {
        let until = Instant::now() + Duration::from_secs(5);
        match self.launches.look(name(request_id), until).unwrap() {
            Look::Over(fate) => fate,
            other => panic!("{other:?}"),
        }
    }

    fn has_mark(&self, request_id: u128) -> bool {
        self.stops.asked(name(request_id)).unwrap()
    }

    fn records_of(&self, request_id: u128) -> Vec<Said> {
        let all = self.records.borrow();
        all.get(&request_id).cloned().unwrap_or_default()
    }

    /// All outcomes that the collector has of this launch, the last word at the end. It also checks what
    /// is true for every whole session.
    fn outcomes(&self, request_id: u128) -> Vec<Outcome> {
        let records = self.records_of(request_id);
        let mut outcomes = Vec::new();
        for (record, sequence) in records.iter().zip(1..) {
            assert_eq!((record.sequence, record.epoch), (sequence, EPOCH));
            if let Event::Outcome {
                launch,
                intent,
                outcome,
            } = &record.event
            {
                assert_eq!((launch, *intent), (&launched(), INTENT));
                outcomes.push(*outcome);
            }
        }
        if let Some(last) = records.last() {
            assert_eq!(last.event, Event::SessionClosed);
        }
        outcomes
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.at);
    }
}

/// A file that can be left in the middle of a write.
struct Mortal<'a> {
    file: File,
    world: &'a World,
}

impl Disk for Mortal<'_> {
    fn put(&self, bytes: &[u8], at: u64) -> io::Result<()> {
        self.world.step();
        // The start of a file that is over is written at once.
        if at > 0 {
            self.file.put(&bytes[..bytes.len() / 2], at)?;
            self.world.step();
        }
        self.file.put(bytes, at)
    }

    fn cut(&self, length: u64) -> io::Result<()> {
        self.world.step();
        self.file.cut(length)
    }

    fn sync(&self) -> io::Result<()> {
        self.world.step();
        Ok(())
    }
}

impl Host for World {
    /// Whether it is this launch's.
    type Group = bool;

    fn boot_id(&self) -> io::Result<u128> {
        self.step();
        Ok(match self.group.get() {
            Group::AfterRestart => BOOT + 1,
            _ => BOOT,
        })
    }

    fn group(&self, unit: &str) -> io::Result<Option<(bool, u64)>> {
        self.step();
        assert!(unit.starts_with("zcage-helper@"));
        match self.group.get() {
            Group::Ours | Group::Stuck => Ok(Some((true, INODE))),
            Group::AfterRestart => Ok(Some((false, INODE))),
            Group::Another => Ok(Some((false, INODE + 1))),
            Group::None => Ok(None),
            Group::Unreadable => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }

    fn end(&self, ours: &bool, _: Instant) -> io::Result<Vec<u32>> {
        self.step();
        self.touched_another
            .set(self.touched_another.get() || !ours);
        self.ended.set(self.ended.get() + 1);
        std::thread::sleep(self.takes.get());
        if let Some(other) = self.changes.take() {
            self.make_another_version(other);
        }
        Ok(match self.group.get() {
            Group::Stuck => vec![42],
            _ => Vec::new(),
        })
    }

    fn give_back(&self, slot: u16, name: Name) -> io::Result<()> {
        self.step();
        if self.slots_fail.get() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.slots.borrow_mut().retain(|s| *s != (slot, name));
        Ok(())
    }

    fn send<D: Disk>(&self, file: &mut LaunchFile<D>, within: Duration) -> Result<(), NotSaid> {
        self.asked.borrow_mut().push(within);
        let id = file.state().opened.request_id;
        let not_yet = || NotSaid::NotYet(io::ErrorKind::TimedOut.into());
        while let Some(message) = file.state().to_do().send.first().map(|m| (*m).clone()) {
            self.step();
            match self.collector.get() {
                Collector::Away => return Err(not_yet()),
                Collector::TakesNoIntent if message.kind == Kind::Intent => {
                    let refused = Entry::Refused(message.sequence);
                    file.add(&refused).map_err(NotSaid::File)?;
                    return Err(NotSaid::Refused(Why::NotDecided));
                }
                Collector::LosesAnswer => {
                    self.keep(id, &message.bytes);
                    self.collector.set(Collector::Keeps);
                    return Err(not_yet());
                }
                Collector::Keeps | Collector::TakesNoIntent | Collector::Disputes => {
                    self.keep(id, &message.bytes);
                }
            }
            self.step();
            let delivered = Entry::Delivered(message.sequence);
            file.add(&delivered).map_err(NotSaid::File)?;
            if self.collector.get() == Collector::Disputes {
                return Err(NotSaid::Disputed);
            }
        }
        Ok(())
    }

    fn recovered(&self) -> Result<(), NotSaid> {
        self.step();
        match self.collector.get() {
            Collector::Away => Err(NotSaid::NotYet(io::ErrorKind::TimedOut.into())),
            _ => {
                self.freed.set(self.freed.get() + 1);
                Ok(())
            }
        }
    }
}

fn is_unknown(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Unknown { started, ended } if *started == STARTED && ended > started)
}

/// What has to be so once nothing is left to do.
fn check_over(w: &World, id: u128, upto: usize, case: &str) {
    assert_eq!(fs::metadata(w.path(id)).unwrap().len(), 50, "{case}");
    assert!(w.slots.borrow().iter().all(|s| s.1 != name(id)), "{case}");
    assert!(!w.has_mark(id), "{case}");
    assert!(!w.touched_another.get(), "{case}");
    // Only the launch's own helper records a stop, also where a mark is there.
    let records = w.records_of(id);
    let stop = |r: &Said| matches!(r.event, Event::Stop { .. });
    assert!(!records.iter().any(stop), "{case}");
    let outcomes = w.outcomes(id);
    let (unresolved, last) = match &outcomes[..] {
        [] => (None, None),
        [last] => (None, Some(last)),
        [first, last] => (Some(first), Some(last)),
        more => panic!("{case}: {more:?}"),
    };
    if let Some(first) = unresolved {
        let cancellation = (upto >= LIMIT_WRITTEN).then_some(4);
        let wanted = Outcome::Unresolved {
            started: STARTED,
            cancellation,
        };
        assert_eq!(*first, wanted, "{case}");
    }
    // Refused for good, or never written: nothing ran, and there is no intent either.
    let intent = w.records_of(id).iter().any(|r| r.event_id == INTENT);
    assert_eq!(last.is_some(), intent, "{case}");
    let fate = w.fate(id);
    match last {
        None => assert!(upto < INTENT_KEPT && fate == Fate::NotStarted, "{case}"),
        Some(Outcome::NotStarted(_)) => {
            assert!((INTENT_WRITTEN..STARTING).contains(&upto), "{case}");
            assert_eq!(fate, Fate::NotStarted, "{case}");
        }
        Some(last) if upto >= OUTCOME_WRITTEN => {
            assert_eq!(*last, EXITED, "{case}");
            assert_eq!(fate, Fate::Ran(Ending::Exited(3)), "{case}");
        }
        Some(last) => {
            assert!(upto >= STARTING && is_unknown(last), "{case}: {last:?}");
            assert_eq!(fate, Fate::Ran(Ending::Unknown), "{case}");
        }
    }
}

/// The table of the design: whoever died, and at whatever step, and then a `settle` that
/// dies at each of its own.
#[test]
fn every_death_ends_the_same_way() {
    let groups = [
        Group::Ours,
        Group::Stuck,
        Group::None,
        Group::Another,
        Group::AfterRestart,
    ];
    let collectors = [
        Collector::Keeps,
        Collector::TakesNoIntent,
        Collector::LosesAnswer,
        Collector::Away,
        Collector::Disputes,
    ];
    let whole = life().len();
    let deaths: usize = std::thread::scope(|scope| {
        let all: Vec<_> = (0..=whole)
            .map(|upto| {
                scope.spawn(move || {
                    let mut deaths = 0;
                    for group in groups {
                        for collector in collectors {
                            deaths += die_at_each_step(upto, group, collector);
                        }
                    }
                    deaths
                })
            })
            .collect();
        all.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert!(deaths > 1_000, "{deaths}");
}

fn die_at_each_step(upto: usize, group: Group, collector: Collector) -> usize {
    // The file and the collector as they are at the death, once for all of these.
    let first = World::new(&format!("death-{upto}-{group:?}-{collector:?}"));
    first.launch(1, upto);
    let bytes = fs::read(first.path(1)).unwrap();
    let sent = first.records_of(1);
    for steps in 0.. {
        let case = format!("{upto} {group:?} {collector:?} {steps}");
        let w = &first;
        fs::write(w.path(1), &bytes).unwrap();
        w.records.borrow_mut().insert(1, sent.clone());
        w.group.set(group);
        w.collector.set(collector);
        w.ended.set(0);
        let settled = life()[..upto].contains(&Entry::Settled);
        *w.slots.borrow_mut() = match settled {
            true => Vec::new(),
            false => vec![(SLOT, name(1))],
        };
        w.stops.ask(name(1)).unwrap();

        let end = w.settle_until(1, steps);
        // What was there stays there, whatever happened.
        assert_eq!(w.records_of(1)[..sent.len()], sent, "{case}");
        // The next ones. The collector is back at last.
        for _ in 0..2 {
            w.settle_until(1, usize::MAX);
        }
        // And the process that stayed is gone at last.
        if group == Group::Stuck {
            w.group.set(Group::None);
        }
        w.collector.set(match collector {
            Collector::TakesNoIntent => collector,
            _ => Collector::Keeps,
        });
        assert_eq!(w.settle_until(1, usize::MAX), Some(End::Over), "{case}");
        check_over(w, 1, upto, &case);
        let is_ours = matches!(group, Group::Ours | Group::Stuck) && !settled;
        assert_eq!(w.ended.get() > 0, is_ours, "{case}");
        if let Some(end) = end {
            // It came through without dying.
            let waits = matches!(collector, Collector::Away | Collector::LosesAnswer);
            let all_sent = upto >= life().len();
            let stays = group == Group::Stuck && !settled;
            let wanted = match (stays, waits && !all_sent && upto > 0) {
                (true, _) => End::Remains,
                (false, true) => End::Records,
                (false, false) => End::Over,
            };
            assert_eq!(end, wanted, "{case}");
            return steps;
        }
    }
    unreachable!()
}

/// Its time limit can end it anywhere, also between two launches. The deaths inside a
/// write are in the test before: a file that `recover` opens writes at once.
#[test]
fn a_recover_that_dies_is_finished_by_the_next_one() {
    // One for each place where the helper can have died, made once and then copied.
    let whole = life().len();
    let made = World::new("recover-dies");
    for upto in 0..=whole {
        made.launch(upto as u128 + 1, upto);
    }
    let files: Vec<_> = (1..=whole as u128 + 1)
        .map(|id| (id, fs::read(made.path(id)).unwrap()))
        .collect();
    let slots = made.slots.take();
    let records = made.records.take();
    let copy = |steps: usize| {
        let w = World::new(&format!("recover-dies-{steps}"));
        for (id, bytes) in &files {
            fs::write(w.path(*id), bytes).unwrap();
            w.stops.ask(name(*id)).unwrap();
        }
        *w.slots.borrow_mut() = slots.clone();
        *w.records.borrow_mut() = records.clone();
        w
    };
    // `true`: it came through without dying.
    let die_after = |steps: usize| {
        let w = copy(steps);
        let later = Instant::now() + Duration::from_secs(60);
        let recover = || w.settler().recover(None, usize::MAX, later, || ()).unwrap();
        w.steps_left.set(steps);
        let first = catch_unwind(AssertUnwindSafe(recover));
        w.steps_left.set(usize::MAX);
        let second = recover();
        assert!(second.done.iter().all(|d| d.1 == End::Over), "{steps}");
        assert!(second.left.is_empty());
        for upto in 0..=whole {
            let case = format!("{steps} {upto}");
            check_over(&w, upto as u128 + 1, upto, &case);
        }
        assert!(recover().done.is_empty(), "{steps}");
        match first {
            Ok(first) => {
                assert_eq!(first.done.len(), whole + 1);
                true
            }
            Err(died) => {
                assert!(died.is::<Died>(), "a fault");
                false
            }
        }
    };
    let die_after = &die_after;
    let deaths: usize = std::thread::scope(|scope| {
        let all: Vec<_> = (0..16)
            .map(|from| {
                let each = (from..).step_by(16);
                scope.spawn(move || each.take_while(|steps| !die_after(*steps)).count())
            })
            .collect();
        all.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert!(deaths > 50, "{deaths}");
}

/// A process that stays, or a group that cannot be looked at: said once, and the truth
/// follows when it is gone.
#[test]
fn what_cannot_be_ended_is_unresolved_once_and_settled_later() {
    for group in [Group::Stuck, Group::Unreadable] {
        for upto in 0..OUTCOME_WRITTEN {
            let w = World::new(&format!("stuck-{group:?}-{upto}"));
            w.launch(1, upto);
            w.stops.ask(name(1)).unwrap();
            w.group.set(group);
            let case = format!("{upto} {group:?}");
            for _ in 0..3 {
                let mut log = Vec::new();
                let end = w.settler().settle(name(1), &mut log);
                assert_eq!(end, End::Remains, "{case}");
                // The process is named, or why nobody knows.
                let why = match group {
                    Group::Stuck => "[42]",
                    _ => "permission denied",
                };
                let start = name(1).text();
                assert!(
                    log[0].starts_with(&start) && log[0].contains(why),
                    "{log:?}"
                );
                // Its slot is kept, and it is not over.
                assert_eq!(*w.slots.borrow(), [(SLOT, name(1))], "{case}");
                assert!(w.has_mark(1), "{case}");
                let unresolved = w
                    .records_of(1)
                    .iter()
                    .filter(|r| {
                        let Event::Outcome { outcome, .. } = &r.event else {
                            return false;
                        };
                        matches!(outcome, Outcome::Unresolved { .. })
                    })
                    .count();
                assert_eq!(unresolved, usize::from(upto >= STARTING), "{case}");
            }
            w.group.set(Group::None);
            assert_eq!(w.settle(1), End::Over, "{case}");
            check_over(&w, 1, upto, &case);
        }
    }
}

#[test]
fn a_slot_that_cannot_be_given_back_keeps_the_launch_open() {
    let w = World::new("slot");
    w.launch(1, STARTING);
    w.slots_fail.set(true);
    assert_eq!(w.settle(1), End::Remains);
    // Its records are sent all the same.
    assert!(is_unknown(&w.outcomes(1)[0]));
    w.slots_fail.set(false);
    // Another launch has the slot by now.
    *w.slots.borrow_mut() = vec![(SLOT, name(9))];
    assert_eq!(w.settle(1), End::Over);
    assert_eq!(*w.slots.borrow(), [(SLOT, name(9))]);
}

/// A clock that was set back must not make an end before its start.
#[test]
fn an_end_is_never_before_its_start() {
    let w = World::new("clock");
    w.launch(1, INTENT_KEPT);
    let start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + RECORD * 100;
    match w.launches.take(name(1)) {
        Taken::Open(mut file) => file.add(&Entry::Starting(start)).unwrap(),
        other => panic!("{other:?}"),
    }
    assert_eq!(w.settle(1), End::Over);
    let wanted = Outcome::Unknown {
        started: start,
        ended: start,
    };
    assert_eq!(w.outcomes(1), [wanted]);
}

#[test]
fn recover_leaves_out_what_runs_and_goes_past_what_is_damaged() {
    let w = World::new("recover");
    for id in 1..=5 {
        w.launch(id, 0);
    }
    let running = w.launches.take(name(2));
    assert!(matches!(running, Taken::Open(_)));
    fs::write(w.path(3), "").unwrap();
    fs::write(w.at.join("launches/notes"), "").unwrap();
    // Not a file, so the system does not let anybody read it.
    fs::remove_file(w.path(4)).unwrap();
    fs::create_dir(w.path(4)).unwrap();
    let later = || Instant::now() + Duration::from_secs(20);
    let recovered = w
        .settler()
        .recover(None, usize::MAX, later(), || ())
        .unwrap();
    let wanted = [
        (name(1), End::Over),
        (name(3), End::Unusable),
        (name(4), End::Unusable),
        (name(5), End::Over),
    ];
    assert_eq!(recovered.done, wanted);
    assert!(recovered.left.is_empty());
    let log = recovered.log.join("\n");
    let damaged = format!("{}: damaged at 0", name(3).text());
    assert!(log.contains("\"notes\"") && log.contains(&damaged), "{log}");
    assert!(log.contains(&format!("{}: ", name(4).text())), "{log}");
    // Those two keep their slots, and so does the one that runs.
    let slots: Vec<Name> = w.slots.borrow().iter().map(|s| s.1).collect();
    assert_eq!(slots, [name(2), name(3), name(4)]);
    assert_eq!(fs::read(w.path(3)).unwrap(), b"");
    assert_eq!(w.settle(2), End::Running);
    drop(running);
    assert_eq!(w.settle(2), End::Over);
    // Over is over, and one that never was is no launch.
    assert_eq!(w.settle(2), End::Over);
    assert_eq!(w.settle(77), End::Unusable);
}

/// SEC-RES-004: the collector keeps the rooms of launches from before a start
/// of the computer until it is told. It is told only when every launch was
/// looked at and each of those is over, so that no end is left without room.
#[test]
fn the_old_rooms_are_freed_only_when_every_old_launch_is_over() {
    let later = || Instant::now() + Duration::from_secs(20);
    let recover = |w: &World, most| w.settler().recover(None, most, later(), || ()).unwrap();
    let case = |test: &str, boot| {
        let w = World::new(test);
        w.group.set(boot);
        w
    };
    let freed = |w: &World, recovered: Recovered, told: bool, why: &str| {
        let log = recovered.log.join("\n");
        assert_eq!(recovered.rooms_freed, told, "{log}");
        assert_eq!(w.freed.get() > 0, told, "{log}");
        assert_eq!(told, !log.contains("the old rooms stay taken"), "{log}");
        assert!(log.contains(why), "{log}");
    };

    let w = case("free-none", Group::AfterRestart);
    freed(&w, recover(&w, usize::MAX), true, "");

    // The run before a launch goes round from its own name, and says nothing.
    let w = case("free-before", Group::AfterRestart);
    let before = w
        .settler()
        .recover(Some(name(9)), usize::MAX, later(), || ())
        .unwrap();
    assert!(!before.rooms_freed && w.freed.get() == 0, "{before:?}");

    let w = case("free-away", Group::AfterRestart);
    w.collector.set(Collector::Away);
    freed(&w, recover(&w, usize::MAX), false, "was not told");

    // An end waits. Freed once it is delivered.
    for (test, boot, told) in [
        ("free-waits", Group::AfterRestart, false),
        ("free-waits-now", Group::Ours, true),
    ] {
        let w = case(test, boot);
        w.launch(1, INTENT_WRITTEN);
        w.collector.set(Collector::LosesAnswer);
        let why = if told { "" } else { "is not over" };
        freed(&w, recover(&w, usize::MAX), told, why);
        freed(&w, recover(&w, usize::MAX), true, "");
    }

    // One that nobody looked at.
    let w = case("free-left", Group::AfterRestart);
    w.launch(1, 1);
    freed(&w, recover(&w, 0), false, "was not looked at");

    for (test, boot, told) in [
        ("free-runs", Group::AfterRestart, false),
        ("free-runs-now", Group::Ours, true),
    ] {
        let w = case(test, boot);
        w.launch(1, 1);
        let running = w.launches.take(name(1));
        assert!(matches!(running, Taken::Open(_)));
        let why = if told { "" } else { "is not over" };
        freed(&w, recover(&w, usize::MAX), told, why);
    }

    // A damaged file never gets an end. One that cannot be read may.
    let w = case("free-damaged", Group::AfterRestart);
    w.launch(1, 1);
    fs::write(w.path(1), "").unwrap();
    freed(&w, recover(&w, usize::MAX), true, "damaged");
    let w = case("free-unread", Group::AfterRestart);
    w.launch(1, 1);
    fs::remove_file(w.path(1)).unwrap();
    fs::create_dir(w.path(1)).unwrap();
    freed(&w, recover(&w, usize::MAX), false, "is not over");
}

/// It is found before anything is changed, wherever in the folder it is.
#[test]
fn a_file_of_another_version_stops_recover_before_it_changes_anything() {
    for other in 1..=3 {
        let w = World::new(&format!("version-{other}"));
        for id in 1..=3 {
            w.launch(id, STARTING);
        }
        w.make_another_version(other);
        let before: Vec<_> = (1..=3).map(|id| fs::read(w.path(id)).unwrap()).collect();
        let until = Instant::now() + Duration::from_secs(20);
        let stopped = w
            .settler()
            .recover(None, usize::MAX, until, || ())
            .unwrap_err();
        assert!(matches!(stopped.why, Stopped::Version(n, 9) if n == name(other)));
        assert_eq!(stopped.before, Recovered::default());
        assert_eq!(w.settle(other), End::Version(9));
        let after: Vec<_> = (1..=3).map(|id| fs::read(w.path(id)).unwrap()).collect();
        assert_eq!(before, after);
        assert_eq!((w.ended.get(), w.slots.borrow().len()), (0, 3));
    }
    // One that comes while the first launch is being settled stops it there.
    let w = World::new("version-later");
    for id in 1..=3 {
        w.launch(id, STARTING);
    }
    w.changes.set(Some(2));
    let until = Instant::now() + Duration::from_secs(20);
    let stopped = w
        .settler()
        .recover(None, usize::MAX, until, || ())
        .unwrap_err();
    let Halted { why, before } = *stopped;
    assert!(matches!(why, Stopped::Version(n, 9) if n == name(2)));
    // What was done before that is not lost.
    assert_eq!(before.done, [(name(1), End::Over)]);
    assert_eq!(before.left, [name(3)]);
    let version = format!("{}: of version 9", name(2).text());
    assert_eq!(before.log, [version]);
    assert_eq!((w.ended.get(), w.slots.borrow().len()), (1, 2));
}

#[test]
fn recover_keeps_to_its_limits_and_lets_everybody_have_a_turn() {
    let w = World::new("limits");
    for id in 1..=6 {
        w.launch(id, 0);
    }
    // These can never be settled.
    w.group.set(Group::Stuck);
    let ids = |r: &Recovered| -> Vec<u128> { r.done.iter().map(|d| d.0.request_id).collect() };
    let left = |r: &Recovered| -> Vec<u128> { r.left.iter().map(|n| n.request_id).collect() };
    let later = Instant::now() + Duration::from_secs(20);
    let from = |id| w.settler().recover(id, 2, later, || ()).unwrap();
    let none = from(None);
    assert_eq!((ids(&none), left(&none)), (vec![1, 2], vec![3, 4, 5, 6]));
    let four = from(Some(name(4)));
    assert_eq!((ids(&four), left(&four)), (vec![5, 6], vec![1, 2, 3, 4]));
    let five = from(Some(name(5)));
    assert_eq!((ids(&five), left(&five)), (vec![6, 1], vec![2, 3, 4, 5]));
    // A name that is not there, as that of the launch that begins now.
    let nine = from(Some(name(9)));
    assert_eq!(ids(&nine), [1, 2]);

    // The one that it had begun is finished, however long it takes, and no other is begun.
    w.takes.set(Duration::from_millis(300));
    let soon = Instant::now() + Duration::from_millis(100);
    let one = w.settler().recover(None, 4, soon, || ()).unwrap();
    assert_eq!((ids(&one), left(&one)), (vec![1], vec![2, 3, 4, 5, 6]));
    w.takes.set(Duration::ZERO);

    // The time is over: all are named, and nothing was done.
    w.ended.set(0);
    let late = w
        .settler()
        .recover(None, usize::MAX, Instant::now(), || ())
        .unwrap();
    assert_eq!((late.done.len(), late.left.len()), (0, 6));
    assert_eq!(w.ended.get(), 0);
}

#[test]
fn a_collector_that_does_not_answer_is_asked_once_by_recover() {
    let w = World::new("away");
    for id in 1..=4 {
        w.launch(id, 1);
    }
    w.collector.set(Collector::Away);
    let later = || Instant::now() + Duration::from_secs(20);
    let recovered = w
        .settler()
        .recover(None, usize::MAX, later(), || ())
        .unwrap();
    assert!(recovered.done.iter().all(|d| d.1 == End::Records));
    let asked = w.asked.take();
    assert!(asked.len() == 1 && asked[0] <= RECORD && asked[0] > RECORD / 2);
    // All else is done, for each of them.
    assert!(w.slots.borrow().is_empty());
    // Also if a process stays, which is another end.
    w.group.set(Group::Stuck);
    for id in 5..=7 {
        w.launch(id, 1);
    }
    w.settler()
        .recover(Some(name(4)), usize::MAX, later(), || ())
        .unwrap();
    assert_eq!(w.asked.take().len(), 1);
}

/// The unit is there until its stop command has ended. Ending comes before the clock.
#[test]
fn a_stop_command_gives_the_collector_less_time_once_nothing_is_left() {
    let w = World::new("short");
    w.collector.set(Collector::Away);
    // One that the helper has settled, and one that this has to end first.
    for (id, steps) in [(1, 1), (2, STARTING)] {
        w.launch(id, steps);
        assert_eq!(w.settle(id), End::Records, "{id}");
        let asked = w.asked.take();
        assert_eq!(asked.len(), 1, "{id}");
        assert!(
            asked[0] <= RECORD_SETTLED && asked[0] > RECORD_SETTLED / 2,
            "{asked:?}"
        );
    }
    w.group.set(Group::Stuck);
    w.launch(3, STARTING);
    assert_eq!(w.settle(3), End::Remains);
    let asked = w.asked.take();
    assert!(asked.len() == 1 && asked[0] > RECORD / 2, "{asked:?}");
}

/// It holds both records then, so the message is not sent again. The rest still is.
#[test]
fn a_disputed_record_is_named_and_holds_up_nothing() {
    let w = World::new("disputed");
    w.launch(1, STARTING);
    w.collector.set(Collector::Disputes);
    let mut log = Vec::new();
    assert_eq!(w.settler().settle(name(1), &mut log), End::Over);
    // The outcome and the end of the session, each once.
    let line = format!("{}: a record says something else", name(1).text());
    assert_eq!(log, [line.clone(), line]);
    assert_eq!(w.asked.take().len(), 2);
    check_over(&w, 1, STARTING, "disputed");
    assert_eq!(w.records_of(1).len(), 4);
}

#[test]
fn a_unit_finds_its_own_launch_and_no_other() {
    let w = World::new("unit");
    for id in 1..=3 {
        w.launch(id, STARTING);
    }
    let later = || Instant::now() + Duration::from_secs(20);
    let find = |user, group: &UnitGroup| w.settler().launch_of(user, group, later());
    assert_eq!(find(USER, &group(2)).unwrap(), Some(name(2)));
    assert_eq!(find(USER + 1, &group(2)).unwrap(), None);
    // The same name after a restart, or for a later unit.
    for (boot_id, inode) in [(BOOT + 1, INODE), (BOOT, INODE + 1)] {
        let unit = group(2).unit;
        let other = UnitGroup {
            unit,
            boot_id,
            inode,
        };
        assert_eq!(find(USER, &other).unwrap(), None);
    }
    // Bad files hide no other, but "there is none" is no longer sure. There are many,
    // because a folder gives its files in any order.
    for id in 11..=20 {
        w.launch(id, 0);
        fs::write(w.path(id), "").unwrap();
    }
    fs::write(w.path(1), "").unwrap();
    assert_eq!(find(USER, &group(2)).unwrap(), Some(name(2)));
    assert!(find(USER, &group(1)).is_err());
    w.settle(2);
    for id in (11..=20).chain([1]) {
        fs::remove_file(w.path(id)).unwrap();
    }
    assert_eq!(find(USER, &group(2)).unwrap(), None);
    let late = w.settler().launch_of(USER, &group(3), Instant::now());
    assert!(late.is_err());
}

/// Two at once: the unit's stop command and a `recover`.
#[test]
fn only_one_can_settle_at_a_time() {
    let w = World::new("two");
    w.launch(1, STARTING);
    let path = w.path(1);
    let folder = Folder::open(&w.at.join("launches")).unwrap();
    let held = folder.take(name(1));
    let before = fs::read(&path).unwrap();
    assert_eq!(w.settle(1), End::Running);
    let until = Instant::now() + Duration::from_secs(20);
    let recovered = w.settler().recover(None, usize::MAX, until, || ()).unwrap();
    // It runs since this start, so it holds up no old room.
    let nothing = Recovered {
        rooms_freed: true,
        ..Recovered::default()
    };
    assert_eq!(recovered, nothing);
    assert_eq!((fs::read(&path).unwrap(), w.ended.get()), (before, 0));
    drop(held);
    assert_eq!(w.settle(1), End::Over);
}

#[test]
fn a_file_that_cannot_be_written_keeps_its_slot() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let w = World::new("readonly");
    w.launch(1, STARTING);
    fs::set_permissions(w.path(1), fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(w.settle(1), End::Unusable);
    assert_eq!(*w.slots.borrow(), [(SLOT, name(1))]);
}

//! Ends a task at its time limit, whatever the disk does (SEC-AUTH-004, SEC-RES-002).
//! [The design](../../../docs/design/zb-m1-users.md) says why. `task` starts one before
//! each `runsc start`.
//!
//! A second thread does this one thing. It holds the files of the sandbox's group from
//! before the start, so it opens nothing later and never reaches a group that was made
//! again under the same name. Once it runs it asks for no memory, writes no record and no
//! log line, and does not report to the watchdog, which would hide a helper that hangs.

use crate::watchdog::Deadline;
use rustix::event::{EventfdFlags, PollFd, PollFlags, Timespec, eventfd, poll};
use rustix::io::Errno;
use rustix::mm::{MlockAllFlags, mlockall};
use rustix::time::{ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags};
use rustix::time::{clock_gettime, timerfd_create, timerfd_settime};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use zcage_protocol::time::EMPTY;

/// Between two writes while the group is not empty, because one write can pass over a
/// process (see [`Group::end_all`](crate::group::Group::end_all)).
const AGAIN: Duration = Duration::from_millis(5);
/// The thread calls a few functions and holds no more than some numbers.
const STACK: usize = 128 * 1024;

/// The clock that the deadline is on, and what wakes the thread. A test makes one up.
pub trait Alarm: Send + 'static {
    fn now(&self) -> Duration;
    /// A handle that can be read once the clock has reached `at`.
    fn set(&self, at: Duration) -> io::Result<OwnedFd>;
}

/// A time on the clock of an alarm, as the deadline of a wait.
#[derive(Debug)]
pub struct Due<'a, A>(pub &'a A, pub Duration);

impl<A> Clone for Due<'_, A> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<A> Copy for Due<'_, A> {}

impl<A: Alarm> Deadline for Due<'_, A> {
    fn left(&self) -> Option<Duration> {
        self.1
            .checked_sub(self.0.now())
            .filter(|left| !left.is_zero())
    }
}

/// The clock that nobody sets and that goes on while the computer sleeps. The timer does
/// not wake a computer. It is due at once when the computer wakes after its time.
#[derive(Clone, Copy, Debug)]
pub struct Boot;

impl Alarm for Boot {
    fn now(&self) -> Duration {
        let at = clock_gettime(ClockId::Boottime);
        // This clock starts at zero and counts up.
        Duration::new(at.tv_sec.unsigned_abs(), at.tv_nsec.unsigned_abs() as u32)
    }

    fn set(&self, at: Duration) -> io::Result<OwnedFd> {
        let timer = timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::CLOEXEC)?;
        // Zero would turn the timer off.
        let at = at.max(Duration::from_nanos(1));
        let once = Itimerspec {
            it_interval: Timespec::default(),
            it_value: timespec(at),
        };
        timerfd_settime(&timer, TimerfdTimerFlags::ABSTIME, &once)?;
        Ok(timer)
    }
}

fn timespec(time: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(time.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: time.subsec_nanos().into(),
    }
}

/// What the two threads tell each other. A time is in nanoseconds, and 0 is none.
#[derive(Default)]
struct Told {
    over: AtomicBool,
    arrived: AtomicU64,
    killed: AtomicU64,
    failed: AtomicI32,
}

fn keep(cell: &AtomicU64, time: Duration) {
    let nanos = u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
    cell.store(nanos.max(1), Ordering::Release);
}

fn kept(cell: &AtomicU64) -> Option<Duration> {
    let nanos = cell.load(Ordering::Acquire);
    (nanos != 0).then(|| Duration::from_nanos(nanos))
}

/// Ends the sandbox's group at the deadline, unless it is dropped before. Dropping it
/// waits until the thread is gone.
///
/// **Drop it before [`View::leave`](crate::own_view::View::leave) and before the group is
/// removed.** It holds two files of the control groups' mount, so that mount would be busy
/// and stay.
pub struct Ender {
    told: Arc<Told>,
    wake: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

impl Ender {
    /// Ends everything in `group` when `clock` reaches `at`. `answers` is the connection
    /// on which the task's end is said: the thread only sees when something can be read
    /// there. An answer does not stop the kill. **After an error nothing may be started.**
    pub fn start(
        group: &Path,
        answers: Option<OwnedFd>,
        at: Duration,
        clock: impl Alarm,
    ) -> io::Result<Ender> {
        let kill = OpenOptions::new()
            .write(true)
            .open(group.join("cgroup.kill"))?;
        let events = File::open(group.join("cgroup.events"))?;
        let due = clock.set(at)?;
        let wake = eventfd(0, EventfdFlags::CLOEXEC)?;
        let told = Arc::new(Told::default());
        let thread = Waiting {
            kill,
            events,
            answers,
            due,
            wake: wake.try_clone()?,
            at,
            clock,
            told: told.clone(),
        };
        let thread = thread::Builder::new()
            .name("ender".to_owned())
            .stack_size(STACK)
            .spawn(move || thread.run())?;
        Ok(Ender {
            told,
            wake,
            thread: Some(thread),
        })
    }

    /// When the group was first told to end, on the clock of the alarm.
    pub fn killed(&self) -> Option<Duration> {
        kept(&self.told.killed)
    }

    /// Why the last write that failed did so.
    pub fn failed(&self) -> Option<Errno> {
        let raw = self.told.failed.load(Ordering::Acquire);
        (raw != 0).then(|| Errno::from_raw_os_error(raw))
    }

    /// For a whole answer that was read at `read_at`: when it had arrived, if that was
    /// before the kill. Then it is the task's own end. `None`: it is the time limit's.
    pub fn own_end(&self, read_at: Duration) -> Option<Duration> {
        // In this order: what was seen before the kill is there once the kill is.
        let killed = self.killed();
        match kept(&self.told.arrived) {
            Some(arrived) => Some(arrived.min(read_at)),
            None => killed
                .is_none_or(|killed| read_at < killed)
                .then_some(read_at),
        }
    }
}

impl Drop for Ender {
    fn drop(&mut self) {
        self.told.over.store(true, Ordering::Release);
        // If it cannot be woken, it looks when the alarm is due.
        let _ = rustix::io::write(&self.wake, &1u64.to_ne_bytes());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// What the second thread has.
struct Waiting<A> {
    kill: File,
    events: File,
    answers: Option<OwnedFd>,
    due: OwnedFd,
    wake: OwnedFd,
    at: Duration,
    clock: A,
    told: Arc<Told>,
}

impl<A: Alarm> Waiting<A> {
    fn over(&self) -> bool {
        self.told.over.load(Ordering::Acquire)
    }

    fn run(mut self) {
        while self.clock.now() < self.at {
            let [due, answered] = self.sleep();
            if self.over() {
                return;
            }
            if answered {
                self.heard();
            }
            if due {
                // Or it would stay readable, should the time not have come.
                let _ = rustix::io::read(&self.due, &mut [0; 8]);
            }
        }
        // One more look: what has arrived by now came before the kill.
        if self.answers.as_ref().is_some_and(readable) {
            self.heard();
        }
        if !self.over() {
            self.end();
        }
    }

    /// Until the alarm is due, something can be read on the connection, or this thread
    /// is woken. Says which of the first two it was.
    fn sleep(&self) -> [bool; 2] {
        let mut looked = [
            PollFd::new(&self.wake, PollFlags::IN),
            PollFd::new(&self.due, PollFlags::IN),
            PollFd::new(&self.wake, PollFlags::IN),
        ];
        // The third is looked at only if there is a connection.
        let mut handles = 2;
        if let Some(answers) = &self.answers {
            looked[2] = PollFd::new(answers, PollFlags::IN);
            handles = 3;
        }
        match poll(&mut looked[..handles], None) {
            Ok(_) => [
                !looked[1].revents().is_empty(),
                handles == 3 && !looked[2].revents().is_empty(),
            ],
            Err(Errno::INTR) => [false; 2],
            // It cannot be waited for, so the clock is looked at again and again.
            Err(_) => {
                thread::sleep(AGAIN);
                [false; 2]
            }
        }
    }

    /// Notes when the answer arrived, and watches the connection no more.
    fn heard(&mut self) {
        keep(&self.told.arrived, self.clock.now());
        self.answers = None;
    }

    fn end(&self) {
        let killed = self.clock.now();
        keep(&self.told.killed, killed);
        loop {
            if let Err(e) = (&self.kill).write_all(b"1") {
                let raw = e.raw_os_error().unwrap_or(Errno::IO.raw_os_error());
                self.told.failed.store(raw, Ordering::Release);
            }
            if empty(&self.events) || self.clock.now().saturating_sub(killed) >= EMPTY {
                return;
            }
            let mut woken = [PollFd::new(&self.wake, PollFlags::IN)];
            if poll(&mut woken, Some(&timespec(AGAIN))).is_err() {
                thread::sleep(AGAIN);
            }
            if self.over() {
                return;
            }
        }
    }
}

fn readable(handle: &OwnedFd) -> bool {
    let mut looked = [PollFd::new(&handle, PollFlags::IN)];
    poll(&mut looked, Some(&Timespec::default())).is_ok_and(|ready| ready > 0)
}

/// Whether the group and all below it have no process. A file that cannot be read says
/// no.
fn empty(events: &File) -> bool {
    // `cgroup.events` is two short lines.
    let mut text = [0; 64];
    let length = events.read_at(&mut text, 0).unwrap_or(0);
    text[..length]
        .split(|&byte| byte == b'\n')
        .any(|line| line == b"populated 0")
}

/// Keeps all that is mapped now in memory, so that the second thread never waits for the
/// disk to give a page back. Call it after [`Ender::start`], and start nothing if it
/// fails. It needs the right to lock memory, which root has.
pub fn hold_in_memory() -> io::Result<()> {
    mlockall(MlockAllFlags::CURRENT).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::thread::sleep;
    use std::time::Instant;

    /// What a busy machine may add to a deadline, or to any step that these tests wait for.
    const MARGIN: Duration = Duration::from_secs(2);

    /// Waits until `so`, which is to come at once.
    fn until(what: &str, mut so: impl FnMut() -> bool) {
        let since = Instant::now();
        while !so() {
            assert!(since.elapsed() < MARGIN, "{what}");
            sleep(Duration::from_millis(2));
        }
    }

    /// Waits until the thread has nothing more to do, so nothing more is written.
    fn ends(ender: &Ender) {
        until("the thread goes on", || {
            ender.thread.as_ref().is_some_and(JoinHandle::is_finished)
        });
    }

    /// A folder with the two files of a group. A plain file takes each write after the
    /// one before, so it shows how often the group was told to end.
    struct Fake(PathBuf);

    impl Fake {
        fn new(name: &str, populated: u8) -> Fake {
            let folder =
                std::env::temp_dir().join(format!("zc-ender-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&folder);
            fs::create_dir(&folder).unwrap();
            fs::write(folder.join("cgroup.kill"), "").unwrap();
            let fake = Fake(folder);
            fake.populated(populated);
            fake
        }

        fn populated(&self, populated: u8) {
            let events = format!("populated {populated}\nfrozen 0\n");
            fs::write(self.0.join("cgroup.events"), events).unwrap();
        }

        fn written(&self) -> usize {
            fs::read(self.0.join("cgroup.kill")).unwrap().len()
        }

        /// Waits until it goes on being written.
        fn goes_on(&self) {
            let least = self.written() + 3;
            until("it is not written again", || self.written() >= least);
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A clock that stands until the test moves it.
    #[derive(Clone)]
    struct MadeUp(Arc<(Mutex<Duration>, OwnedFd)>);

    const BEGIN: Duration = Duration::from_secs(1000);
    const LIMIT: Duration = Duration::from_secs(1600);

    impl MadeUp {
        fn new() -> MadeUp {
            let due = eventfd(0, EventfdFlags::CLOEXEC).unwrap();
            MadeUp(Arc::new((Mutex::new(BEGIN), due)))
        }

        fn jump(&self, to: Duration) {
            *self.0.0.lock().unwrap() = to;
            rustix::io::write(&self.0.1, &1u64.to_ne_bytes()).unwrap();
        }
    }

    impl Alarm for MadeUp {
        fn now(&self) -> Duration {
            *self.0.0.lock().unwrap()
        }

        fn set(&self, _at: Duration) -> io::Result<OwnedFd> {
            self.0.1.try_clone()
        }
    }

    fn started(group: &Fake, answers: Option<&UnixStream>, clock: &MadeUp) -> Ender {
        let answers = answers.map(|a| OwnedFd::from(a.try_clone().unwrap()));
        Ender::start(&group.0, answers, LIMIT, clock.clone()).unwrap()
    }

    #[test]
    fn the_group_is_ended_at_the_deadline_and_not_before() {
        let group = Fake::new("deadline", 0);
        let begin = Boot.now();
        let at = begin + Duration::from_millis(300);
        let ender = Ender::start(&group.0, None, at, Boot).unwrap();
        sleep(at.saturating_sub(Boot.now()));
        // Once is enough for an empty group, and then the thread is done.
        ends(&ender);
        let killed = ender.killed().unwrap();
        assert!(killed >= at && killed < at + MARGIN, "{:?}", killed - begin);
        assert_eq!((group.written(), ender.failed()), (1, None));
    }

    #[test]
    fn a_clock_that_jumps_past_the_deadline_ends_it_at_once() {
        let (group, clock) = (Fake::new("jump", 0), MadeUp::new());
        let ender = started(&group, None, &clock);
        // Short of it, also when the alarm says that something is there.
        clock.jump(LIMIT - Duration::from_nanos(1));
        sleep(Duration::from_millis(50));
        assert_eq!((group.written(), ender.killed()), (0, None));
        clock.jump(LIMIT + Duration::from_secs(3600));
        ends(&ender);
        assert_eq!(group.written(), 1);
        assert_eq!(ender.killed(), Some(LIMIT + Duration::from_secs(3600)));
    }

    #[test]
    fn a_launch_that_is_over_is_left_alone() {
        let (group, clock) = (Fake::new("over", 1), MadeUp::new());
        let ender = started(&group, None, &clock);
        let since = Instant::now();
        drop(ender);
        assert!(since.elapsed() < MARGIN);
        // The thread is gone, with its share of the clock. So its group may be removed.
        assert_eq!(Arc::strong_count(&clock.0), 1);
        assert_eq!(group.written(), 0);
    }

    #[test]
    fn it_goes_on_until_the_group_is_empty() {
        let (group, clock) = (Fake::new("until-empty", 1), MadeUp::new());
        let ender = started(&group, None, &clock);
        clock.jump(LIMIT);
        group.goes_on();
        group.populated(0);
        ends(&ender);
    }

    #[test]
    fn it_stops_when_it_is_told_that_the_launch_is_over() {
        let (group, clock) = (Fake::new("told", 1), MadeUp::new());
        let ender = started(&group, None, &clock);
        clock.jump(LIMIT);
        group.goes_on();
        let since = Instant::now();
        drop(ender);
        assert!(since.elapsed() < MARGIN);
        assert_eq!(Arc::strong_count(&clock.0), 1);
    }

    #[test]
    fn it_gives_up_on_a_group_that_stays() {
        let (group, clock) = (Fake::new("gives-up", 1), MadeUp::new());
        let ender = started(&group, None, &clock);
        clock.jump(LIMIT);
        group.goes_on();
        clock.jump(LIMIT + EMPTY - Duration::from_secs(1));
        group.goes_on();
        clock.jump(LIMIT + EMPTY);
        ends(&ender);
    }

    #[test]
    fn a_write_that_fails_is_tried_again_and_told() {
        let (group, clock) = (Fake::new("fails", 1), MadeUp::new());
        // The kernel takes every write to this one with "no space".
        fs::remove_file(group.0.join("cgroup.kill")).unwrap();
        std::os::unix::fs::symlink("/dev/full", group.0.join("cgroup.kill")).unwrap();
        let ender = started(&group, None, &clock);
        assert_eq!(ender.failed(), None);
        clock.jump(LIMIT);
        until("no failure", || ender.failed().is_some());
        assert_eq!(ender.failed(), Some(Errno::NOSPC));
    }

    #[test]
    fn an_answer_before_the_kill_is_the_tasks_own_and_does_not_stop_it() {
        let (group, clock) = (Fake::new("answered", 0), MadeUp::new());
        let (ours, mut sentry) = UnixStream::pair().unwrap();
        let ender = started(&group, Some(&ours), &clock);
        let answer = BEGIN + Duration::from_secs(5);
        clock.jump(answer);
        sentry.write_all(b"{").unwrap();
        until("not seen", || kept(&ender.told.arrived).is_some());
        assert_eq!(ender.killed(), None);
        clock.jump(LIMIT);
        ends(&ender);
        assert_eq!(group.written(), 1);
        // Read after a disk that hung past the deadline.
        assert_eq!(ender.own_end(LIMIT + Duration::from_secs(60)), Some(answer));
        // Read before the thread looked.
        let early = BEGIN + Duration::from_secs(1);
        assert_eq!(ender.own_end(early), Some(early));
    }

    #[test]
    fn an_answer_after_the_kill_is_the_time_limits() {
        let (group, clock) = (Fake::new("late", 0), MadeUp::new());
        let (ours, mut sentry) = UnixStream::pair().unwrap();
        let ender = started(&group, Some(&ours), &clock);
        clock.jump(LIMIT);
        ends(&ender);
        sentry.write_all(b"{}").unwrap();
        assert_eq!(ender.own_end(LIMIT + Duration::from_secs(1)), None);
        // One that the first thread had read before the kill is still the task's.
        let early = LIMIT - Duration::from_secs(1);
        assert_eq!(ender.own_end(early), Some(early));
    }

    #[test]
    fn what_has_arrived_at_the_deadline_is_seen_at_the_last_look() {
        let (group, clock) = (Fake::new("last-look", 0), MadeUp::new());
        let (ours, mut sentry) = UnixStream::pair().unwrap();
        // The deadline has passed before the thread runs, and the answer is there.
        sentry.write_all(b"{}").unwrap();
        clock.jump(LIMIT);
        let ender = started(&group, Some(&ours), &clock);
        ends(&ender);
        assert_eq!(ender.own_end(LIMIT + Duration::from_secs(1)), Some(LIMIT));
    }

    #[test]
    fn without_the_files_of_the_group_nothing_is_started() {
        for missing in ["cgroup.kill", "cgroup.events"] {
            let group = Fake::new(missing, 0);
            fs::remove_file(group.0.join(missing)).unwrap();
            let error = Ender::start(&group.0, None, LIMIT, MadeUp::new())
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::NotFound, "{missing}");
            // And the missing one was not made.
            assert!(!group.0.join(missing).exists());
        }
    }

    #[test]
    fn an_alarm_that_cannot_be_set_starts_nothing() {
        struct NoTimer;
        impl Alarm for NoTimer {
            fn now(&self) -> Duration {
                BEGIN
            }
            fn set(&self, _at: Duration) -> io::Result<OwnedFd> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }
        let group = Fake::new("no-timer", 0);
        let error = Ender::start(&group.0, None, LIMIT, NoTimer).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}

//! Tells systemd that the helper's main loop goes on (SEC-RES-002).
//!
//! A helper that hangs could not end its task at the time limit. So systemd kills it
//! if it has not reported for a while.
//!
//! **A report is sent only by [`Watchdog::until`], after it has really looked at what
//! it waits for.** A thread that reports by itself would hide a helper that hangs. So
//! this cannot be given to another thread:
//!
//! ```compile_fail,E0277
//! fn in_a_thread<T: Send>() {}
//! in_a_thread::<zcage_helper::watchdog::Watchdog>();
//! ```
//!
//! The same with something else, so that the test above fails for its own reason:
//!
//! ```
//! fn in_a_thread<T: Send>() {}
//! in_a_thread::<zcage_helper::caller::Caller>();
//! ```

use std::ffi::OsString;
use std::io;
use std::marker::PhantomData;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_protocol::time::{REPORT, left};

/// When a wait is over. An [`Instant`] does not go on while the computer sleeps. A time
/// limit of a task has one that does: [`Due`](crate::ender::Due).
pub trait Deadline {
    /// The time until it, or `None` once it has passed.
    fn left(&self) -> Option<Duration>;
}

impl Deadline for Instant {
    fn left(&self) -> Option<Duration> {
        left(*self)
    }
}

/// Between two looks at what the helper waits for.
const LOOK: Duration = Duration::from_millis(5);

pub struct Watchdog {
    to: UnixDatagram,
    /// How long after the last report the next one is due.
    every: Duration,
    last: Instant,
    /// Keeps it in the thread that made it.
    here: PhantomData<*const ()>,
}

/// Why nobody would notice a helper that hangs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwatched {
    /// systemd did not say where to report, or cannot be reached there.
    NoSocket,
    /// No watchdog, or one for another process.
    NotForUs,
    /// The unit has another limit than the table.
    OtherLimit,
}

impl Unwatched {
    pub fn name(self) -> &'static str {
        match self {
            Unwatched::NoSocket => "no_notify_socket",
            Unwatched::NotForUs => "no_watchdog",
            Unwatched::OtherLimit => "other_watchdog_limit",
        }
    }
}

impl Watchdog {
    /// From what systemd put into the environment. `limit` is what the unit has to
    /// have, and `process` is this one.
    pub fn new(
        variable: impl Fn(&str) -> Option<OsString>,
        process: u32,
        limit: Duration,
    ) -> Result<Watchdog, Unwatched> {
        let number = |name| variable(name)?.to_str()?.parse::<u128>().ok();
        if number("WATCHDOG_PID") != Some(process.into()) {
            return Err(Unwatched::NotForUs);
        }
        match number("WATCHDOG_USEC") {
            None => return Err(Unwatched::NotForUs),
            Some(set) if set != limit.as_micros() => return Err(Unwatched::OtherLimit),
            Some(_) => {}
        }
        let socket = variable("NOTIFY_SOCKET").ok_or(Unwatched::NoSocket)?;
        let to = connect(Path::new(&socket)).map_err(|_| Unwatched::NoSocket)?;
        Ok(Watchdog {
            to,
            // A shorter limit is for tests.
            every: REPORT.min(limit / 6),
            last: Instant::now(),
            here: PhantomData,
        })
    }

    /// For a test of something that waits. Nobody hears its reports.
    #[cfg(test)]
    pub(crate) fn unheard() -> Watchdog {
        Watchdog {
            to: UnixDatagram::unbound().unwrap(),
            every: REPORT,
            last: Instant::now(),
            here: PhantomData,
        }
    }

    /// Says that the helper is ready. Without it, systemd ends the unit.
    pub fn ready(&self) -> io::Result<()> {
        self.to.send(b"READY=1").map(drop)
    }

    /// Looks again and again until `look` finds something, and gives `None` after
    /// `deadline`. systemd hears of it only while this goes on.
    pub fn until<T>(
        &mut self,
        deadline: impl Deadline,
        mut look: impl FnMut() -> io::Result<Option<T>>,
    ) -> io::Result<Option<T>> {
        loop {
            let found = look()?;
            self.report();
            if found.is_some() {
                return Ok(found);
            }
            if deadline.left().is_none() {
                return Ok(None);
            }
            sleep(LOOK);
        }
    }

    /// If one is due. A report that cannot be sent is tried again at the next look.
    /// If that never works, systemd ends the helper, which is what it is for.
    fn report(&mut self) {
        if self.last.elapsed() >= self.every && self.to.send(b"WATCHDOG=1").is_ok() {
            self.last = Instant::now();
        }
    }
}

fn connect(socket: &Path) -> io::Result<UnixDatagram> {
    if !socket.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let to = UnixDatagram::unbound()?;
    to.connect(socket)?;
    // A systemd that takes nothing must not make the helper hang.
    to.set_nonblocking(true)?;
    Ok(to)
}

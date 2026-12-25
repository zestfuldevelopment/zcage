//! The collector's store, and whether it has stopped (SEC-AUD-004, SEC-AUD-005).

use serde_json::Value;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use zcage_audit_store::{Appended, Error, Store};

/// The store, to read as it is. **Everything that can stop it goes through
/// here,** which takes over [`Store::stopped`] whatever came back: a store can
/// acknowledge a record and stop just after it, and the collector ends then, not
/// only at the next record.
pub(crate) struct Watched(Store);

impl Deref for Watched {
    type Target = Store;

    fn deref(&self) -> &Store {
        &self.0
    }
}

impl Watched {
    pub(crate) fn new(store: Store) -> Watched {
        Watched(store)
    }

    /// [`Store::append_if`], or [`Store::append_end_if`] for a record that
    /// `ends` something.
    ///
    /// `aside` is what the launches with room may still write. It is handed to
    /// the store here, where it counts, so that no change to a room can be
    /// left out.
    pub(crate) fn append_if(
        &mut self,
        stopped: &AtomicBool,
        ends: bool,
        aside: u64,
        sender: u32,
        record: &Value,
        allowed: impl FnOnce(&Store) -> bool,
    ) -> Result<Appended, Error> {
        self.0.set_aside(aside);
        let appended = match ends {
            true => self.0.append_end_if(sender, record, allowed),
            false => self.0.append_if(sender, record, allowed),
        };
        self.note(stopped);
        appended
    }

    /// [`Store::room`], which can try for the next segment, and so stop.
    pub(crate) fn room(&mut self, stopped: &AtomicBool) -> bool {
        let room = self.0.room();
        self.note(stopped);
        room
    }

    fn note(&self, stopped: &AtomicBool) {
        stopped.fetch_or(self.0.stopped(), Ordering::SeqCst);
    }
}

//! Who writes next (SEC-RES-004). One record at a time is written and synced,
//! for everybody, so the order decides who waits: first what ends a launch,
//! then each member in turn, one record or question each, however often one of
//! them asks. [The design](../../../docs/design/zb-m1-users.md#5-the-writer-takes-turns).
//!
//! The queue has a lock of its own, which is held only to join it or to leave
//! it. So others line up while a record syncs, and the next is chosen when it
//! is done.
//!
//! **A place in the queue always gets free:** with the turn, or when its time is
//! over. A turn ends when it is dropped, also by a panic.

use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// What a turn is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Who {
    /// A record that ends a launch.
    End,
    /// One record or question of a member. `None` stands for what the helper
    /// records without saying for whom.
    Member(Option<u32>),
}

/// `value`, which one thread at a time holds, in the order above.
pub(crate) struct Turns<T> {
    queue: Mutex<Queue>,
    left: Condvar,
    value: Mutex<T>,
}

#[derive(Default)]
struct Queue {
    taken: bool,
    /// The number of the next to line up.
    next: u64,
    ends: VecDeque<u64>,
    /// Each member who waits, the next one first, with their numbers in the
    /// order in which they came.
    members: VecDeque<(Option<u32>, VecDeque<u64>)>,
}

impl Queue {
    fn line_up(&mut self, who: Who) -> u64 {
        let number = self.next;
        self.next += 1;
        match who {
            Who::End => self.ends.push_back(number),
            Who::Member(member) => {
                let waiting = self.members.iter_mut().find(|(m, _)| *m == member);
                match waiting {
                    Some((_, numbers)) => numbers.push_back(number),
                    // Who did not wait comes after all who do.
                    None => self.members.push_back((member, [number].into())),
                }
            }
        }
        number
    }

    /// Gives up the place `number`.
    fn leave(&mut self, number: u64) {
        self.ends.retain(|&n| n != number);
        for (_, numbers) in &mut self.members {
            numbers.retain(|&n| n != number);
        }
        self.members.retain(|(_, numbers)| !numbers.is_empty());
    }

    /// Takes the turn if nobody has it and `number` is the next.
    fn take(&mut self, number: u64) -> bool {
        if self.taken {
            return false;
        }
        if let Some(&end) = self.ends.front() {
            let mine = end == number;
            if mine {
                self.ends.pop_front();
                self.taken = true;
            }
            return mine;
        }
        let first = self.members.front();
        if first.and_then(|(_, numbers)| numbers.front()) != Some(&number) {
            return false;
        }
        if let Some((member, mut numbers)) = self.members.pop_front() {
            numbers.pop_front();
            // Behind all others, if they have more to say.
            if !numbers.is_empty() {
                self.members.push_back((member, numbers));
            }
        }
        self.taken = true;
        true
    }
}

impl<T> Turns<T> {
    pub(crate) fn new(value: T) -> Turns<T> {
        Turns {
            queue: Mutex::default(),
            left: Condvar::new(),
            value: Mutex::new(value),
        }
    }

    /// Waits for `who`'s turn, however long it takes.
    pub(crate) fn take(&self, who: Who) -> Turn<'_, T> {
        let mut queue = self.queue();
        let number = queue.line_up(who);
        while !queue.take(number) {
            queue = self
                .left
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
        drop(queue);
        self.hold()
    }

    /// As [`take`](Self::take), but gives the place up after `within`.
    pub(crate) fn take_within(&self, who: Who, within: Duration) -> Option<Turn<'_, T>> {
        let started = Instant::now();
        let mut queue = self.queue();
        let number = queue.line_up(who);
        while !queue.take(number) {
            let Some(remains) = within.checked_sub(started.elapsed()) else {
                queue.leave(number);
                // The next may have waited behind this one.
                self.left.notify_all();
                return None;
            };
            queue = self
                .left
                .wait_timeout(queue, remains)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        drop(queue);
        Some(self.hold())
    }

    /// Only the one whose turn it is comes here. A thread that panicked while
    /// writing leaves the store to refuse what does not fit, so the others go on.
    fn hold(&self) -> Turn<'_, T> {
        let value = self.value.lock().unwrap_or_else(PoisonError::into_inner);
        Turn {
            value: Some(value),
            turns: self,
        }
    }

    /// Nothing that can panic runs under this lock.
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many wait to end a launch, and each member who waits, the next one
    /// first, with how often.
    #[cfg(test)]
    pub(crate) fn lined_up(&self) -> (usize, Vec<(Option<u32>, usize)>) {
        let queue = self.queue();
        let members = queue.members.iter().map(|(m, numbers)| (*m, numbers.len()));
        (queue.ends.len(), members.collect())
    }
}

/// A turn, which ends when this is dropped, also after a panic.
pub(crate) struct Turn<'a, T> {
    value: Option<MutexGuard<'a, T>>,
    turns: &'a Turns<T>,
}

impl<T> Deref for Turn<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value.as_ref().expect("held until the turn ends")
    }
}

impl<T> DerefMut for Turn<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value.as_mut().expect("held until the turn ends")
    }
}

impl<T> Drop for Turn<'_, T> {
    fn drop(&mut self) {
        // The value first, so that the next finds it free.
        self.value = None;
        self.turns.queue().taken = false;
        self.turns.left.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    const A: Who = Who::Member(Some(1001));
    const B: Who = Who::Member(Some(1002));
    const C: Who = Who::Member(None);

    fn until(what: impl Fn() -> bool) {
        let started = Instant::now();
        while !what() {
            assert!(started.elapsed() < Duration::from_secs(10));
            thread::yield_now();
        }
    }

    fn waiting<T>(turns: &Turns<T>) -> usize {
        let (ends, members) = turns.lined_up();
        ends + members.iter().map(|(_, often)| often).sum::<usize>()
    }

    /// The order in which `asked` get their turns, if they line up in the order
    /// given while another holds one.
    fn order(asked: &[(&'static str, Who)]) -> Vec<&'static str> {
        let turns = Arc::new(Turns::new(Vec::new()));
        let first = turns.take(A);
        let threads: Vec<_> = asked
            .iter()
            .enumerate()
            .map(|(before, &(name, who))| {
                let shared = turns.clone();
                let thread = thread::spawn(move || shared.take(who).push(name));
                until(|| waiting(&turns) == before + 1);
                thread
            })
            .collect();
        drop(first);
        for thread in threads {
            thread.join().unwrap();
        }
        turns.take(A).clone()
    }

    #[test]
    fn each_member_in_turn_however_often_one_of_them_asks() {
        let order = order(&[("a1", A), ("a2", A), ("a3", A), ("b1", B), ("c1", C)]);
        assert_eq!(order, ["a1", "b1", "c1", "a2", "a3"]);
    }

    #[test]
    fn what_ends_a_launch_comes_first() {
        let order = order(&[("a1", A), ("b1", B), ("end1", Who::End), ("end2", Who::End)]);
        assert_eq!(order, ["end1", "end2", "a1", "b1"]);
    }

    #[test]
    fn who_asks_again_waits_behind_those_who_waited() {
        let turns = Arc::new(Turns::new(Vec::new()));
        let holds = turns.take(A);
        let other = {
            let shared = turns.clone();
            thread::spawn(move || shared.take(B).push("b"))
        };
        until(|| waiting(&turns) == 1);
        drop(holds);
        turns.take(A).push("a");
        other.join().unwrap();
        assert_eq!(*turns.take(A), ["b", "a"]);
    }

    #[test]
    fn one_at_a_time() {
        let turns = Arc::new(Turns::new(0));
        let inside = Arc::new(AtomicBool::new(false));
        let threads: Vec<_> = (0..8)
            .map(|n| {
                let (turns, inside) = (turns.clone(), inside.clone());
                thread::spawn(move || {
                    for _ in 0..200 {
                        let who = [Who::End, A, B, C][n % 4];
                        let mut count = turns.take(who);
                        assert!(!inside.swap(true, Ordering::SeqCst));
                        *count += 1;
                        inside.store(false, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(*turns.take(A), 1600);
    }

    #[test]
    fn a_place_is_free_when_its_time_is_over() {
        let turns = Arc::new(Turns::new(Vec::new()));
        let holds = turns.take(A);
        for who in [A, B, Who::End] {
            assert!(turns.take_within(who, Duration::from_millis(1)).is_none());
        }
        assert_eq!(turns.lined_up(), (0, Vec::new()));
        // Who gave up does not hold up the one behind.
        let gives_up = {
            let shared = turns.clone();
            thread::spawn(move || shared.take_within(B, Duration::from_millis(200)).is_some())
        };
        until(|| waiting(&turns) == 1);
        let behind = {
            let shared = turns.clone();
            thread::spawn(move || shared.take(C).push("c"))
        };
        until(|| waiting(&turns) == 2);
        assert!(!gives_up.join().unwrap());
        drop(holds);
        behind.join().unwrap();
        let turn = turns.take_within(A, Duration::from_secs(10));
        assert_eq!(*turn.unwrap(), ["c"]);
    }

    #[test]
    fn a_panic_ends_a_turn() {
        let turns = Arc::new(Turns::new(0));
        let shared = turns.clone();
        let panicked = thread::spawn(move || {
            let _turn = shared.take(A);
            panic!("while writing");
        });
        assert!(panicked.join().is_err());
        assert_eq!(*turns.take(B), 0);
    }
}

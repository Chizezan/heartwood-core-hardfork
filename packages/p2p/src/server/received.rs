//! The bytes a node has received and is not done with, with the limit its sockets share: those of
//! the unfinished messages, and those of the whole requests whose answers are not given yet (a
//! public request waits up to 8 s for the block being processed).
//!
//! - Strangers share one budget, seeds and the peers the node dialled another, and each forger's
//!   link has its own ([`super::P2pServer::received`]): nobody uses up another's.
//! - Up to its budget nobody waits, but a socket with more than [`LOW_RECEIVED`] of requests
//!   unanswered reads no new one while the budget is more than half used.
//! - Over it, a socket that holds no more than [`LOW_RECEIVED`] is read as before: every request
//!   but a block fits. The larger messages are read in turn, the oldest first: as many as fit in
//!   [`RESERVE`] more than the budget, and the oldest always. The others stay in the sockets of
//!   their peers, which see a slow reader and nothing else.
//! - Only a message that has the turn and brings less than [`TURN_BYTES`] in [`TURN`] ends its
//!   socket, without a ban or a score. So half messages keep nobody waiting for good, and a peer
//!   that sends while it is read is never ended.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, timeout};

/// The received bytes that the sockets of strangers hold together before they are read in turn, and
/// those that the sockets of known peers hold: 384 MiB each, 91 of the largest blocks.
pub const NODE_RECEIVED: u64 = 384 * 1024 * 1024;
/// What a socket may hold whatever the others do: 576 KiB, more than a relay's largest batch of
/// transactions ([`crate::broadcaster::MAX_BATCH_BYTES`]).
pub const LOW_RECEIVED: u64 = 576 * 1024;
/// The part of the budget, one in this many, that the messages read in turn may use beyond it.
pub const RESERVE: u64 = 4;
/// How long a message that has the turn may bring less than [`TURN_BYTES`].
pub const TURN: Duration = Duration::from_secs(5);
/// The bytes a message that has the turn must bring in each [`TURN`], or its rest.
pub const TURN_BYTES: u64 = 64 * 1024;
/// How often a socket that waits looks whether a turn has run out.
const LOOK: Duration = Duration::from_secs(1);

/// The received bytes of the sockets that share a limit.
#[derive(Debug)]
pub struct ReceiveBudget(Mutex<State>);

#[derive(Debug)]
struct State {
    limit: u64,
    /// What all the sockets hold: the sum of their `unfinished` and `waiting`.
    used: u64,
    /// The sum of the sockets' `waiting`.
    waiting: u64,
    /// The sockets that wait to be read.
    asleep: usize,
    opened: u64,
    sockets: BTreeMap<u64, Held>,
}

/// What one socket holds.
#[derive(Debug)]
struct Held {
    /// The bytes of its unfinished message, and what the message still misses.
    unfinished: u64,
    missing: u64,
    /// When that message began.
    since: Instant,
    /// The bytes of its requests that are not answered.
    waiting: u64,
    /// The turn its message has: since when it has brought less than [`TURN_BYTES`], and what it
    /// held then.
    turn: Option<(Instant, u64)>,
    /// It waits to be read.
    asleep: bool,
    /// It has waited since the last [`SocketBytes::was_kept_waiting`].
    kept: bool,
    /// It was told to end.
    ended: bool,
    signals: Arc<Signals>,
}

#[derive(Debug, Default)]
struct Signals {
    /// The socket may be read again.
    wake: Notify,
    /// The socket is to end.
    end: Notify,
}

impl Default for ReceiveBudget {
    fn default() -> ReceiveBudget {
        ReceiveBudget(Mutex::new(State {
            limit: NODE_RECEIVED,
            used: 0,
            waiting: 0,
            asleep: 0,
            opened: 0,
            sockets: BTreeMap::new(),
        }))
    }
}

impl Held {
    /// Whether the socket is not to be read while `used` bytes are held under `limit`.
    fn waits(&self, used: u64, limit: u64) -> bool {
        if used > limit {
            self.unfinished.saturating_add(self.waiting) > LOW_RECEIVED && self.turn.is_none()
        } else {
            used > limit / 2 && self.waiting > LOW_RECEIVED
        }
    }
}

impl State {
    /// Over the budget, give the turns at `now` and end the messages that did not use theirs.
    /// While the unanswered requests alone are over it nobody has one: their bytes come back.
    fn give_turns(&mut self, now: Instant) {
        let none = self.waiting > self.limit;
        let most = self.limit.saturating_add(self.limit / RESERVE);
        let mut wanted = self.used;
        let mut large: Vec<&mut Held> = (self.sockets.values_mut())
            .filter(|held| held.unfinished > LOW_RECEIVED && !held.ended)
            .collect();
        large.sort_by_key(|held| held.since);
        for (at, held) in large.into_iter().enumerate() {
            wanted = wanted.saturating_add(held.missing);
            if none || (at > 0 && wanted > most) {
                held.turn = None;
                continue;
            }
            let (since, _) = *held.turn.get_or_insert((now, held.unfinished));
            if now.saturating_duration_since(since) >= TURN {
                held.ended = true;
                held.signals.end.notify_one();
            }
        }
    }

    /// After a change at `now`: the turns, and the sockets that need not wait any more.
    fn settle(&mut self, now: Instant) {
        if self.asleep == 0 {
            return;
        }
        if self.used > self.limit {
            self.give_turns(now);
        }
        for held in self.sockets.values_mut().filter(|held| held.asleep) {
            if !held.waits(self.used, self.limit) {
                held.asleep = false;
                self.asleep = self.asleep.saturating_sub(1);
                held.signals.wake.notify_one();
            }
        }
    }
}

impl ReceiveBudget {
    /// The bytes received and not done with.
    pub fn used(&self) -> u64 {
        self.state().used
    }

    /// The limit, in bytes.
    pub fn limit(&self) -> u64 {
        self.state().limit
    }

    /// Change the limit to `limit` bytes.
    pub fn set_limit(&self, limit: u64) {
        let mut state = self.state();
        state.limit = limit;
        state.settle(Instant::now());
    }

    /// The share of a socket that opens now.
    pub(super) fn open(self: &Arc<Self>) -> Arc<SocketBytes> {
        let signals = Arc::new(Signals::default());
        let held = Held {
            unfinished: 0,
            missing: 0,
            since: Instant::now(),
            waiting: 0,
            turn: None,
            asleep: false,
            kept: false,
            ended: false,
            signals: Arc::clone(&signals),
        };
        let mut state = self.state();
        state.opened = state.opened.saturating_add(1);
        let id = state.opened;
        state.sockets.insert(id, held);
        Arc::new(SocketBytes {
            budget: Arc::clone(self),
            id,
            signals,
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The part of a budget that one socket holds: given back when its reader and the last of its
/// requests are gone.
#[derive(Debug)]
pub(super) struct SocketBytes {
    budget: Arc<ReceiveBudget>,
    id: u64,
    signals: Arc<Signals>,
}

impl SocketBytes {
    /// The socket holds `bytes` of an unfinished message that misses `missing` more; `new` when
    /// a message was taken since, so that this is the next one.
    pub(super) fn unfinished(&self, bytes: usize, missing: u64, new: bool) {
        let (bytes, now) = (bytes as u64, Instant::now());
        let mut state = self.budget.state();
        let Some(held) = state.sockets.get_mut(&self.id) else {
            return;
        };
        let before = std::mem::replace(&mut held.unfinished, bytes);
        held.missing = missing;
        if new || before == 0 {
            (held.since, held.turn) = (now, None);
        }
        if (held.turn).is_some_and(|(_, then)| bytes.saturating_sub(then) >= TURN_BYTES) {
            held.turn = Some((now, bytes));
        }
        state.used = state.used.saturating_sub(before).saturating_add(bytes);
        if bytes < before {
            state.settle(now);
        }
    }

    /// Count `bytes` of a request until its answer: until the value is dropped.
    pub(super) fn waiting(self: &Arc<Self>, bytes: usize) -> WaitingBytes {
        let bytes = bytes as u64;
        let mut state = self.budget.state();
        if let Some(held) = state.sockets.get_mut(&self.id) {
            held.waiting = held.waiting.saturating_add(bytes);
            state.waiting = state.waiting.saturating_add(bytes);
            state.used = state.used.saturating_add(bytes);
        }
        WaitingBytes(Arc::clone(self), bytes)
    }

    /// Wait until the socket may be read.
    pub(super) async fn room(&self) {
        while self.waits() {
            let _ = timeout(LOOK, self.signals.wake.notified()).await;
        }
    }

    /// Whether the socket has to wait, after the turns are given.
    fn waits(&self) -> bool {
        let mut state = self.budget.state();
        let (used, limit) = (state.used, state.limit);
        let Some(held) = state.sockets.get_mut(&self.id) else {
            return false;
        };
        let wait = held.waits(used, limit);
        let slept = std::mem::replace(&mut held.asleep, wait);
        if wait {
            (held.kept, held.turn) = (true, None);
        }
        state.asleep = (state.asleep)
            .saturating_add(usize::from(wait))
            .saturating_sub(usize::from(slept));
        if wait {
            state.settle(Instant::now());
        }
        (state.sockets.get(&self.id)).is_some_and(|held| held.asleep)
    }

    /// Whether the node has not read the socket for a time since the last call.
    pub(super) fn was_kept_waiting(&self) -> bool {
        let mut state = self.budget.state();
        (state.sockets.get_mut(&self.id)).is_some_and(|held| std::mem::take(&mut held.kept))
    }

    /// Wait until the socket is to end for its unfinished message.
    pub(super) async fn told_to_end(&self) {
        self.signals.end.notified().await;
    }
}

impl Drop for SocketBytes {
    fn drop(&mut self) {
        let mut state = self.budget.state();
        if let Some(held) = state.sockets.remove(&self.id) {
            let bytes = held.unfinished.saturating_add(held.waiting);
            state.used = state.used.saturating_sub(bytes);
            state.waiting = state.waiting.saturating_sub(held.waiting);
            state.asleep = (state.asleep).saturating_sub(usize::from(held.asleep));
            state.settle(Instant::now());
        }
    }
}

/// The bytes of a request that is not answered; given back when dropped.
#[derive(Debug)]
pub(super) struct WaitingBytes(Arc<SocketBytes>, u64);

impl Drop for WaitingBytes {
    fn drop(&mut self) {
        let mut state = self.0.budget.state();
        if let Some(held) = state.sockets.get_mut(&self.0.id) {
            held.waiting = held.waiting.saturating_sub(self.1);
            state.waiting = state.waiting.saturating_sub(self.1);
            state.used = state.used.saturating_sub(self.1);
            state.settle(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests;

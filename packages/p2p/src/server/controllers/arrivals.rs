//! How far from the start of their slots the new blocks of peers come, by this host's clock: a host
//! whose clock is wrong forges blocks that nobody takes, and nothing else tells it so.
//!
//! The middle one of the last [`COUNT`] tells, so that two blocks that a peer held back, or that a
//! forger with a wrong clock made, say nothing. Only a block above all noted before counts: one
//! height once, and no old block that a peer sends to a node that is catching up. After [`AGAIN_MS`]
//! without a new block (the network paused, or a height was far above the chain) the record starts
//! again, as it does with the process.

use std::collections::VecDeque;

/// How many blocks are judged together.
pub const COUNT: usize = 5;
/// The least time between two warnings, and the time after which the record starts again, in
/// milliseconds.
pub const AGAIN_MS: i64 = 10 * 60_000;

/// The last new blocks of peers.
#[derive(Debug, Default)]
pub struct Arrivals {
    /// How long after the start of its slot each came, in milliseconds (negative: before it).
    late_ms: VecDeque<i64>,
    /// The height of the last one, and when it came by the monotonic clock.
    last: Option<(u32, i64)>,
    warned_ms: Option<i64>,
}

impl Arrivals {
    /// Whether a block at `height` that comes at `now_ms` (monotonic) is a new one.
    pub fn is_new(&self, height: u32, now_ms: i64) -> bool {
        self.last
            .is_none_or(|(last, at)| height > last || now_ms.saturating_sub(at) >= AGAIN_MS)
    }

    /// Note a block at `height` that came `late_ms` after the start of its slot, at `now_ms`
    /// (monotonic). How late the middle one is, when that is `most_ms` or more either way and no
    /// warning was given for [`AGAIN_MS`].
    pub fn note(&mut self, height: u32, late_ms: i64, most_ms: u64, now_ms: i64) -> Option<i64> {
        if !self.is_new(height, now_ms) {
            return None;
        }
        let long_ago = |at: i64| now_ms.saturating_sub(at) >= AGAIN_MS;
        if self.last.is_some_and(|(_, at)| long_ago(at)) {
            self.late_ms.clear();
        }
        self.last = Some((height, now_ms));
        self.late_ms.push_back(late_ms);
        if self.late_ms.len() > COUNT {
            self.late_ms.pop_front();
        }
        let mut sorted = Vec::from(self.late_ms.clone());
        sorted.sort_unstable();
        let middle = *sorted.get(COUNT / 2).filter(|_| sorted.len() == COUNT)?;
        if middle.unsigned_abs() < most_ms || !self.warned_ms.is_none_or(long_ago) {
            return None;
        }
        self.warned_ms = Some(now_ms);
        Some(middle)
    }
}

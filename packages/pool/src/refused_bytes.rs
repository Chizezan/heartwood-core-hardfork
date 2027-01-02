//! What the pool remembers of the transactions it refused: the refusals that stand for the tip,
//! so that the same bytes cost no second check.
//!
//! The id of a transaction does not cover its witness, so two transactions with different
//! witnesses share one: a refusal is kept for the id and the hash of the witness together, which
//! stand for the exact bytes that were judged.
//!
//! A refusal is kept only while everything the rules read is the same ([`Grounds`]): a new tip, or
//! a clock that moves the values, the round or the slots of the next block, forgets all of them, and
//! so does a revert.

use std::collections::{BTreeMap, VecDeque};

use heartwood_crypto::blocks::merkle::witness_leaf;
use heartwood_crypto::transactions::Transaction;
use heartwood_transactions::pool_query::SlotBounds;

use crate::errors::{PoolCode, Refusal};

/// How many refusals are kept; the oldest goes first. An entry is two 64-byte keys, a refusal and its
/// message (the reason's text): together they stay below 512 KiB.
const KEPT: usize = 1_024;

/// The bytes of a transaction: its id, which covers all but the witness, and its witness's hash.
pub(crate) type Bytes = ([u8; 32], [u8; 32]);

/// The [`Bytes`] of `transaction`.
pub(crate) fn bytes_of<O>(transaction: &Transaction<O>) -> Bytes {
    (
        transaction.id().0,
        witness_leaf(transaction.witness_bytes()),
    )
}

/// What the rules judge a transaction on, besides its own bytes: the tip's height (a revert, which
/// can end at the same height, forgets by itself), the height of the values in force, the round of the
/// next block on a chain that enforces finality, the slots of the time-locked rules and the finalized
/// height of the hash-locked ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grounds {
    pub(crate) tip: u32,
    pub(crate) values: u32,
    pub(crate) round: Option<u32>,
    pub(crate) slots: SlotBounds,
    pub(crate) finalized: Option<u32>,
}

/// The refusals that stand, by the bytes they were given for.
#[derive(Debug, Default)]
pub(crate) struct RefusedBytes {
    grounds: Option<Grounds>,
    refused: BTreeMap<Bytes, Refusal>,
    order: VecDeque<Bytes>,
}

impl RefusedBytes {
    /// The refusal kept for `bytes`, when it was given on `grounds`.
    pub(crate) fn refusal(&mut self, bytes: &Bytes, grounds: Grounds) -> Option<Refusal> {
        if self.grounds != Some(grounds) {
            self.forget();
            self.grounds = Some(grounds);
        }
        self.refused.get(bytes).cloned()
    }

    /// Keep `refusal`, given for `bytes` on the grounds [`RefusedBytes::refusal`] was last asked
    /// with. A judgement that could not be made (the verifier unavailable, a fault of the state)
    /// says nothing of the bytes and is not kept.
    pub(crate) fn remember(&mut self, bytes: Bytes, refusal: &Refusal) {
        if matches!(refusal.code, PoolCode::Retry | PoolCode::Other) {
            return;
        }
        if self.refused.insert(bytes, refusal.clone()).is_none() {
            self.order.push_back(bytes);
        }
        while self.order.len() > KEPT {
            if let Some(oldest) = self.order.pop_front() {
                self.refused.remove(&oldest);
            }
        }
    }

    /// Forget every refusal: the state they were given on changed.
    pub(crate) fn forget(&mut self) {
        self.refused.clear();
        self.order.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(n: u32) -> Bytes {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        (id, [7; 32])
    }

    fn grounds() -> Grounds {
        Grounds {
            tip: 5,
            values: 1,
            round: Some(2),
            slots: SlotBounds::for_admission(9, 10),
            finalized: Some(3),
        }
    }

    fn refusal() -> Refusal {
        Refusal::new(PoolCode::BadWitness, "bad_signature", "bad_signature")
    }

    #[test]
    fn the_oldest_goes_first_and_the_bound_holds() {
        let mut kept = RefusedBytes::default();
        assert_eq!(kept.refusal(&bytes(0), grounds()), None);
        for n in 0..=KEPT as u32 {
            kept.remember(bytes(n), &refusal());
            kept.remember(bytes(n), &refusal());
        }
        assert_eq!((kept.refused.len(), kept.order.len()), (KEPT, KEPT));
        assert_eq!(kept.refusal(&bytes(0), grounds()), None);
        for n in [1, KEPT as u32] {
            assert_eq!(kept.refusal(&bytes(n), grounds()), Some(refusal()));
        }
        let (id, _) = bytes(1);
        assert_eq!(kept.refusal(&(id, [8; 32]), grounds()), None, "a copy");
    }

    #[test]
    fn a_refusal_stands_while_nothing_it_was_judged_on_moves() {
        let now = grounds();
        let moved = [
            Grounds { tip: 6, ..now },
            Grounds { values: 6, ..now },
            Grounds {
                round: Some(3),
                ..now
            },
            Grounds {
                slots: SlotBounds::for_admission(9, 11),
                ..now
            },
            Grounds {
                finalized: Some(4),
                ..now
            },
        ];
        for later in moved {
            let mut kept = RefusedBytes::default();
            assert_eq!(kept.refusal(&bytes(1), now), None);
            kept.remember(bytes(1), &refusal());
            assert_eq!(kept.refusal(&bytes(1), now), Some(refusal()));
            assert_eq!(kept.refusal(&bytes(1), later), None, "{later:?}");
        }
    }

    #[test]
    fn what_could_not_be_judged_is_not_kept() {
        let mut kept = RefusedBytes::default();
        assert_eq!(kept.refusal(&bytes(1), grounds()), None);
        for (code, reason) in [
            (PoolCode::Retry, "verifier_unavailable"),
            (PoolCode::Other, "internal_error"),
        ] {
            kept.remember(bytes(1), &Refusal::new(code, reason, reason));
            assert_eq!(kept.refusal(&bytes(1), grounds()), None, "{reason}");
        }
    }

    /// The figure in the comment of [`KEPT`]: a map node of eleven entries is at least five
    /// full, and the queue's room is a power of two.
    #[test]
    fn the_memory_stays_below_its_figure() {
        let entry = size_of::<Bytes>() + size_of::<Refusal>();
        let nodes = (KEPT / 5 + 1) * (11 * entry + 16 + 12 * size_of::<usize>());
        let queue = (KEPT + 1).next_power_of_two() * size_of::<Bytes>();
        let messages = KEPT * 48;
        assert!(nodes + queue + messages < 512 * 1024);
    }
}

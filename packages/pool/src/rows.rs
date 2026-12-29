//! The work a transaction does on balances: the balance rows of the accounts it writes, once for
//! each credit.
//!
//! An account keeps all its balances in one record, so a write to it costs time and undo memory in
//! proportion to the assets it holds, a number any sender can raise for any account. The pool
//! therefore refuses, at admission, and leaves out of a collation, a transaction whose work passes
//! [`Options::max_touched_balance_rows`](crate::Options). Two kinds are taken over that limit,
//! because a refusal would leave their sender no way out: one that passes it by its sender's own
//! rows alone, and a claim or a refund ([`Work::refused`]). Of these, a sender may have few waiting
//! ([`fitting`]) and a block holds few ([`BlockWork`]). It is a rule of this node's pool, not of a
//! block: a block that carries any of them is judged by the rules of the operation alone.

use std::collections::BTreeMap;

use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_state::Ledger;
use heartwood_transactions::pool_query::balance_rows;

use crate::errors::{PoolCode, Refusal};

/// The work of one transaction, in balance rows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Work {
    /// The sender's rows: once for what every operation writes, and once more for each credit of
    /// the sender and each entry of a time lock after the first.
    own: usize,
    /// The rows of the other accounts, once for each credit.
    others: usize,
    /// What the transaction is, for the bounds.
    kind: Kind,
}

/// What the bounds tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A claim or a refund of a hash lock, which has an expiry to meet.
    HashLock,
    /// A claim of a time lock or of a name.
    Claim,
    Other,
}

/// The credits `transaction` makes on `ledger`, and the entries of a time lock, which debit the
/// sender one by one, as (account, times). The maker of a swap and the holder of a claimed name are
/// written too, once.
fn writes(ledger: &Ledger, transaction: &Transaction<Operation>) -> BTreeMap<[u8; 32], usize> {
    let mut writes = BTreeMap::new();
    let sender = transaction.unsigned().sender;
    writes.insert(sender, 1);
    let mut write = |account: [u8; 32]| {
        let times: &mut usize = writes.entry(account).or_insert(0);
        *times = times.saturating_add(1);
    };
    let entry = |id| ledger.escrow().and_then(|escrow| escrow.get(id));
    match &transaction.unsigned().operation {
        Operation::Transfer(transfer) => {
            transfer.lines.iter().for_each(|line| write(line.recipient));
        }
        Operation::AssetCreate(creation) => {
            (creation.distribution().iter()).for_each(|entry| write(*entry.recipient.as_bytes()));
        }
        Operation::TimeLockTransfer(lock) => {
            lock.entries().iter().skip(1).for_each(|_| write(sender));
        }
        Operation::Swap(swap) => write(*swap.offer().maker().as_bytes()),
        Operation::NameClaim(claim) => write(claim.holder),
        Operation::TimeLockClaim(claim) => {
            (claim.ids().iter().filter_map(entry))
                .for_each(|held| write(*held.recipient.as_bytes()));
        }
        Operation::HtlcClaim(claim) => {
            (entry(&claim.escrow).iter()).for_each(|held| write(*held.recipient.as_bytes()));
        }
        Operation::HtlcRefund(refund) => {
            (entry(&refund.escrow).iter()).for_each(|held| write(*held.sender.as_bytes()));
        }
        _ => {}
    }
    writes
}

impl Work {
    /// The work of `transaction` on `ledger`.
    pub(crate) fn of(ledger: &Ledger, transaction: &Transaction<Operation>) -> Work {
        let (mut own, mut others) = (0_usize, 0_usize);
        for (account, times) in writes(ledger, transaction) {
            let rows = balance_rows(ledger, &account).saturating_mul(times);
            let side = if account == transaction.unsigned().sender {
                &mut own
            } else {
                &mut others
            };
            *side = side.saturating_add(rows);
        }
        let kind = match &transaction.unsigned().operation {
            Operation::HtlcClaim(_) | Operation::HtlcRefund(_) => Kind::HashLock,
            Operation::TimeLockClaim(_) | Operation::NameClaim(_) => Kind::Claim,
            _ => Kind::Other,
        };
        Work { own, others, kind }
    }

    fn total(self) -> usize {
        self.own.saturating_add(self.others)
    }

    /// Whether the work passes the limit `max`: such a transaction is refused, or is held to the
    /// bounds.
    pub(crate) fn over(self, max: usize) -> bool {
        self.total() > max
    }

    /// Whether the pool refuses a transaction of this work under the limit `max`. The sender's rows
    /// count for at most half of the limit, so that they alone refuse nothing: every account can
    /// always send its assets away. A claim or a refund is never refused, for its sender does not
    /// choose the account it pays, and a hash lock not claimed in time goes back to its sender.
    pub(crate) fn refused(self, max: usize) -> bool {
        self.kind == Kind::Other && self.own.min(max / 2).saturating_add(self.others) > max
    }
}

/// Room for the work of transactions over the limit: `max` rows in all, and beside them one
/// transaction whose own work passes `max`.
#[derive(Debug, Clone, Copy)]
struct Room {
    max: usize,
    used: usize,
    past: bool,
}

impl Room {
    fn new(max: usize) -> Room {
        Room {
            max,
            used: 0,
            past: false,
        }
    }

    /// Whether `work` still fits.
    fn fits(&self, work: Work) -> bool {
        let rows = work.total();
        if rows > self.max {
            !self.past
        } else {
            self.used.saturating_add(rows) <= self.max
        }
    }

    /// Count `work`.
    fn take(&mut self, work: Work) {
        let rows = work.total();
        if rows > self.max {
            self.past = true;
        } else {
            self.used = self.used.saturating_add(rows);
        }
    }
}

/// The room of one block for transactions over the limit: as many rows as its transactions would
/// have at the limit, and as many again for the claims and refunds of hash locks, so that nothing
/// else can hold those up until a lock expires.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BlockWork {
    hash_locks: Room,
    others: Room,
}

impl BlockWork {
    /// The room of a block of `transactions` under the limit `max`.
    pub(crate) fn new(max: usize, transactions: usize) -> BlockWork {
        let room = Room::new(max.saturating_mul(transactions));
        BlockWork {
            hash_locks: room,
            others: room,
        }
    }

    /// The room for `work`, which is over the limit.
    fn room(&mut self, work: Work) -> &mut Room {
        match work.kind {
            Kind::HashLock => &mut self.hash_locks,
            Kind::Claim | Kind::Other => &mut self.others,
        }
    }

    /// Whether the block still has room for `work`.
    pub(crate) fn fits(&mut self, work: Work) -> bool {
        self.room(work).fits(work)
    }

    /// Count `work`, which the block now holds.
    pub(crate) fn take(&mut self, work: Work) {
        self.room(work).take(work);
    }
}

/// How many of `queue`, one sender's transactions in nonce order, may wait together under the limit
/// `max`: those over it are at most `count`, with as many rows as `share` transactions at the limit.
pub(crate) fn fitting<'a>(
    ledger: &Ledger,
    max: usize,
    share: usize,
    count: usize,
    queue: impl Iterator<Item = &'a Transaction<Operation>>,
) -> usize {
    let (mut room, mut over) = (Room::new(max.saturating_mul(share)), 0_usize);
    queue
        .map(|transaction| Work::of(ledger, transaction))
        .take_while(|work| {
            if !work.over(max) {
                return true;
            }
            let fits = over < count && room.fits(*work);
            over = over.saturating_add(1);
            room.take(*work);
            fits
        })
        .count()
}

/// The refusal of a transaction whose work passes `max`.
pub(crate) fn refusal(max: usize) -> Refusal {
    Refusal::new(
        PoolCode::Apply,
        "too_many_balance_rows",
        format!(
            "too_many_balance_rows: the accounts the transaction writes hold more than {max} balances in all, counted once for each credit"
        ),
    )
}

/// The refusal of a transaction over the limit whose sender has as much of that kind waiting as it
/// may.
pub(crate) fn no_room() -> Refusal {
    Refusal::new(
        PoolCode::ExceedsMaxCount,
        "sender_pool_limit",
        "sender_pool_limit: the sender has as many transactions with much work on balances in the pool as it may",
    )
}

//! How much a start holds while it puts the undo records of the last blocks back in memory, read at
//! the process's allocator: the journal's bytes and one record, however many large records the store
//! keeps. The test is alone in its file, since the allocator is the process's.

#![allow(clippy::arithmetic_side_effects, clippy::expect_used)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::{Knobs, LATE, Limits, Net, Scratch, put_undo};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, ChainStore, Node, NodeConfig, NodeParts, QueueLimits, RestorePath,
    Restored, restore,
};
use heartwood_crypto::Milestones;
use heartwood_database::ChainRead;
use heartwood_kernel::ManualClock;
use heartwood_primitives::{Address, Name};
use heartwood_state::ApplyContext;
use heartwood_state::accounts::{AccountRepository, VoteEntry};
use heartwood_state::journal::JOURNAL_BYTES;
use heartwood_state::persist::{
    StoreForms, decode_account, decode_block_undo, encode_account, encode_block_undo,
};
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};

/// The test process's allocator counts what it holds.
#[global_allocator]
static ALLOCATOR: &StatsAlloc<std::alloc::System> = &INSTRUMENTED_SYSTEM;

/// The bytes the process holds from its allocator now.
fn held() -> usize {
    let stats = ALLOCATOR.stats();
    stats.bytes_allocated.wrapping_sub(stats.bytes_deallocated)
}

/// Run `work` and answer the most bytes the process held above those it held before, read every
/// tenth of a millisecond.
fn most_held<T>(work: impl FnOnce() -> T) -> (T, usize) {
    let (before, most, done) = (held(), AtomicUsize::new(0), AtomicBool::new(false));
    let answer = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                most.fetch_max(held().saturating_sub(before), Ordering::Relaxed);
                std::thread::sleep(Duration::from_micros(100));
            }
        });
        let answer = work();
        done.store(true, Ordering::Relaxed);
        answer
    });
    (answer, most.into_inner())
}

/// The accounts of one large record, each with a key and a vote for 53 validators.
const ACCOUNTS: u32 = 12_000;
/// The blocks above the genesis block, each with a large record.
const BLOCKS: usize = 8;

/// The images of [`ACCOUNTS`] accounts, made of `sample`'s stored form.
fn accounts(sample: &[u8]) -> AccountRepository {
    let vote: Vec<VoteEntry> = (0..53_u8)
        .map(|n| VoteEntry {
            validator: Name::from_bytes(&[b'v', b'a' + n / 26, b'a' + n % 26]).expect("a name"),
            basis_points: if n < 36 { 189 } else { 188 },
        })
        .collect();
    let mut accounts = AccountRepository::new();
    for n in 0..ACCOUNTS {
        let mut address = [0xEE; 32];
        address[..4].copy_from_slice(&n.to_be_bytes());
        let mut account = decode_account(Address::from_bytes(address), sample).expect("an account");
        account.set_vote(Some(vote.clone()));
        accounts.put(account).expect("put");
    }
    accounts
}

/// The network's rules, for the node thread.
struct Rules(Arc<Net>);

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        self.0.milestones()
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        self.0.genesis_context()
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        self.0.block_context(height)
    }
}

fn start(net: &Net, store: &mut ChainStore) -> Restored {
    restore(store, net, &net.pinned, &net.genesis.bytes).expect("a start")
}

#[test]
fn a_start_holds_no_more_undo_records_than_the_journals_bytes_and_one_record() {
    let net = Arc::new(Net::new(5, 4, Limits::default()));
    let scratch = Scratch::new("undo-memory");
    let mut store = scratch.open();
    let mut state = start(&net, &mut store).state;
    for n in 0..BLOCKS {
        let transfer = net.transfer(&state, n % 4, net.others[(n + 1) % 4].address, 1_000);
        let bytes = net.forge(&state, &[transfer], &Knobs::default());
        let processed = net.process(&mut state, bytes, LATE).expect("a block");
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
    }
    let signed = state.ledger().account(&net.others[0].address);
    let images = accounts(&encode_account(signed.expect("an account")).expect("its record"));
    let forms = StoreForms::of(&net.milestones).expect("the forms");
    let mut one = 0;
    for height in 2..=state.height() {
        let row = store.database().undo(height).expect("a read");
        let record = row.expect("a record").record;
        let mut undo = decode_block_undo(&record, height, &forms).expect("it reads");
        for (address, _) in images.iter() {
            undo.payout.capture_account(&images, address);
        }
        let record = encode_block_undo(&undo).expect("a record");
        drop(undo);
        let before = held();
        let back = decode_block_undo(&record, height, &forms).expect("it reads");
        one = one.max(held() - before + record.len());
        drop(back);
        put_undo(&mut store, height, record);
    }
    drop(images);
    drop(store);

    let mut store = scratch.open();
    let (restored, most) = most_held(|| start(&net, &mut store));
    assert_eq!(restored.path, RestorePath::FromRecords);
    let kept = restored.state.journal().len();
    println!("one record {one}, the most held {most}, {kept} of {BLOCKS} records in memory");
    assert!((1..BLOCKS).contains(&kept));
    // The rest of the start (the state, the store's pages) is far below a megabyte here.
    let bound = JOURNAL_BYTES + one + (1 << 20);
    assert!(
        most <= bound,
        "the start held {most} bytes, more than {bound}"
    );
    drop((restored, store));

    // The node's own start reads the records its view needs, down to the block that started the
    // round (block 5), one at a time.
    let config = NodeConfig {
        rules: Rules(Arc::clone(&net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: JOURNAL_BYTES,
    };
    let parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    let (node, most) = most_held(|| Node::spawn(config, parts, BlockProcessor).expect("a node"));
    println!("the most the node's own start held {most}");
    assert!(node.handle().committed().ranking().is_some());
    assert!(
        most <= bound,
        "the node held {most} bytes, more than {bound}"
    );
    node.stop().expect("a clean stop");
}

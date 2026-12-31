//! The view of a node whose start left undo records of its round in the store, too large for the
//! journal: it holds what a start with every record in memory holds, the ranking of the round and
//! the keys of the round before it, and so does the view after a removal into that round.

#![allow(clippy::arithmetic_side_effects, clippy::expect_used)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../blockchain/tests/lifted/mod.rs"]
mod lifted;

use std::sync::Arc;

use common::{Net, Scratch, swell_undo};
use heartwood_blockchain::{
    BlockProcessor, Committed, IncomingBlock, Node, NodeConfig, NodeParts, QueueLimits, restore,
};
use heartwood_core::app::chain::key_in_force_by_slot;
use heartwood_kernel::ManualClock;
use heartwood_state::journal::JOURNAL_BYTES;
use lifted::{Lifted, Rules};

fn node(net: &Arc<Net>, scratch: &Scratch) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: JOURNAL_BYTES,
    };
    let parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

/// What `view` holds of its round and of the one before.
fn rounds(view: &Committed) -> String {
    assert!(view.ranking().is_some() && view.start_ranking().is_some());
    format!(
        "{:?} {:?} {:?} {:?}",
        view.key_tables,
        view.registered_keys,
        view.ranking(),
        view.start_ranking()
    )
}

#[test]
fn a_view_made_with_undo_records_from_the_store_holds_the_round_and_the_keys_before_it() {
    let net = Arc::new(lifted::net_enforced(4));
    let scratch = Scratch::new("undo-view");
    let mut chain = Lifted::new(&net);
    // Four slots a round: the tip, block 12, is the last of round 3 (slots 8 to 11).
    for slot in 1..=11 {
        chain.accept(slot, &[]);
    }
    let running = node(&net, &scratch);
    for bytes in &chain.blocks {
        let block = IncomingBlock {
            bytes: bytes.clone(),
        };
        (running.handle().handle_incoming_block(block, false)).expect("queued");
    }
    for _ in 0..6_000 {
        if running.handle().status().expect("a status").height == 12 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    running.stop().expect("a clean stop");

    // The views of a start, and after a removal of four blocks, into the round before.
    let views = || {
        let node = node(&net, &scratch);
        let started = node.handle().committed();
        assert_eq!(started.tip.height, 12);
        assert_eq!(node.handle().remove_blocks_blocking(4), Ok(4));
        let removed = node.handle().committed();
        node.stop().expect("a clean stop");
        (started, removed)
    };
    // The removal is done on a copy of the store, so that both starts read the same one.
    let kept = Scratch::new("undo-view-kept");
    copy(&scratch, &kept);
    let (whole, whole_removed) = views();
    copy(&kept, &scratch);
    let mut store = scratch.open();
    for height in [10, 11] {
        swell_undo(&mut store, &net, height, JOURNAL_BYTES * 35 / 100);
    }
    let restored = restore(
        &mut store,
        &Rules(Arc::clone(&net)),
        &net.pinned,
        &net.genesis.bytes,
    );
    let held = restored.expect("a start").state.journal().len();
    drop(store);
    println!("{held} records in memory");
    let (cut, cut_removed) = views();

    let round = cut.round.number();
    for record in cut.validators.iter() {
        assert_eq!(
            key_in_force_by_slot(&cut, record, round - 1),
            Some(record.keys.consensus.key.clone()),
            "the key an attestation of the round before is verified with"
        );
    }
    assert_eq!(rounds(&cut), rounds(&whole));
    assert_eq!(cut_removed.round.number(), round - 1);
    assert_eq!(rounds(&cut_removed), rounds(&whole_removed));
}

/// Make the data directory of `to` a copy of `from`'s, whose store is closed.
fn copy(from: &Scratch, to: &Scratch) {
    let _ = std::fs::remove_dir_all(&to.dir);
    let (from, to) = (from.settings().path, to.settings().path);
    let parent = from.parent().expect("the store's directory");
    let target = to.parent().expect("the store's directory");
    std::fs::create_dir_all(target).expect("the directory");
    for file in std::fs::read_dir(parent).expect("the files") {
        let file = file.expect("a file");
        std::fs::copy(file.path(), target.join(file.file_name())).expect("a copy");
    }
}

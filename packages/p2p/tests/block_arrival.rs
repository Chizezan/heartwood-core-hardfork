//! The warning that this host's clock and the chain do not fit together: a relay with a clock that is
//! set per block is posted blocks by its peers, each with a real signature, and its log is read.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod peer_fakes;

use std::net::IpAddr;
use std::sync::Arc;

use chain_support::served_node::{ListedPeers, ServedNode, controllers_at};
use chain_support::*;
use heartwood_kernel::{Clock, ManualClock};
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::hidden::HiddenPeers;
use heartwood_p2p::options::P2pOptions;
use heartwood_p2p::server::controllers::Controllers;
use heartwood_p2p::server::seams::{PoolNote, RouteHandlers, ServerRequest, SessionId};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use peer_fakes::Warnings;
use tracing::subscriber::DefaultGuard;

/// The height of the relay's tip.
const TIP: u32 = 9;
/// What the warning is found by.
const TEXT: &str = "clock and the chain";
const MINUTE: u32 = 60;

/// A relay whose tip is [`TIP`], with its log and its clock.
struct Relay {
    controllers: Controllers,
    clock: Arc<ManualClock>,
    log: Warnings,
    _guard: DefaultGuard,
}

fn relay() -> Relay {
    heartwood_primitives::mldsa::assume_self_test_passed();
    let (log, guard) = Warnings::collect();
    let clock = Arc::new(ManualClock::new(started(TIP * 8)));
    let node = Arc::new(ServedNode::new(chain(TIP, 0)));
    Relay {
        controllers: controllers_at(
            &node,
            Arc::new(ListedPeers::default()),
            Arc::default(),
            HiddenPeers::new([]),
            (P2pOptions::default(), Arc::clone(&clock)),
        ),
        clock,
        log,
        _guard: guard,
    }
}

/// The time, in milliseconds since the Unix epoch, at which `seconds` of the network have passed.
fn started(seconds: u32) -> i64 {
    (i64::from(devnet().1.epoch_seconds) + i64::from(seconds)) * 1_000
}

/// The block at `height` by the validator whose turn it is, whose slot starts `pause` seconds later
/// than on a chain that missed none.
fn block(height: u32, pause: u32) -> ChainBlock {
    let producer = producer_of(height);
    let key = seed(producer, 0);
    signed_block(
        &identity(),
        height,
        [height as u8; 32],
        producer,
        key,
        pause,
    )
}

impl Relay {
    /// Post `block` from a peer, or from the relay's own forger, `late_ms` after its slot started by
    /// the relay's clock.
    async fn posted(&self, block: &ChainBlock, late_ms: i64, from_forger: bool) {
        let slot = block.header.timestamp - block.header.timestamp % 8;
        self.clock.set(started(slot) + late_ms);
        let request = ServerRequest {
            payload: ClientRequest::PostBlock {
                block: block.bytes.clone(),
            }
            .encode(&Headers::new("4.3.0", 4002).unwrap()),
            ip: IpAddr::from([192, 0, 2, 7]),
            session: SessionId(1),
            from_forger,
            node_id: None,
            pool: PoolNote::default(),
        };
        let answer = self.controllers.handle(RouteId::PostBlock, request).await;
        assert!(answer.is_ok(), "nothing is refused for its time");
    }

    /// Post the block of a peer at each of `heights`, on a chain that paused for `pause` seconds.
    async fn post(&self, heights: std::ops::Range<u32>, pause: u32, late_ms: i64) {
        for height in heights {
            self.posted(&block(height, pause), late_ms, false).await;
        }
    }

    /// The warnings about the clock since the last call.
    fn warnings(&self) -> Vec<String> {
        self.log.take(TEXT)
    }
}

#[tokio::test]
async fn five_blocks_far_from_the_start_of_their_slots_bring_one_warning() {
    for (late_ms, about, side) in [
        (12_000, "about 12 s apart", "that much too late"),
        (-12_000, "about 12 s apart", "that much too early"),
        (-60_300, "about 60 s apart", "that much too early"),
        (3_600_000, "about 3600 s apart", "that much too late"),
        (4_000, "about 4 s apart", "that much too late"),
        (-4_000, "about 4 s apart", "that much too early"),
    ] {
        let relay = relay();
        relay.post(10..14, 0, late_ms).await;
        assert_eq!(relay.warnings(), Vec::<String>::new(), "four say nothing");
        relay.post(14..16, 0, late_ms).await;
        let warnings = relay.warnings();
        assert_eq!(warnings.len(), 1, "{late_ms}: {warnings:?}");
        assert!(warnings[0].contains(" WARN "), "{warnings:?}");
        assert!(warnings[0].contains(about), "{warnings:?}");
        assert!(warnings[0].contains(side), "{warnings:?}");
    }
}

#[tokio::test]
async fn less_than_half_a_block_time_is_no_warning() {
    for late_ms in [0, 700, 3_999, -200, -3_999] {
        let relay = relay();
        relay.post(10..20, 0, late_ms).await;
        assert_eq!(relay.warnings(), Vec::<String>::new(), "{late_ms}");
    }
}

#[tokio::test]
async fn the_warning_comes_again_after_ten_minutes_and_not_before() {
    let relay = relay();
    relay.post(10..15, 0, 12_000).await;
    assert_eq!(relay.warnings().len(), 1);
    // The blocks go on, one in a minute: the tenth minute after the warning's block is height 24's.
    for height in 15..24 {
        relay
            .post(height..height + 1, (height - 14) * 52, 12_000)
            .await;
    }
    assert_eq!(relay.warnings(), Vec::<String>::new());
    relay.post(24..26, 10 * 52, 12_000).await;
    assert_eq!(relay.warnings().len(), 1);
}

/// Two blocks of five may be far off: blocks that a peer held back, or blocks whose slots have not
/// started because the clock of the host that forged them is wrong.
#[tokio::test]
async fn two_blocks_of_five_say_nothing() {
    for far_ms in [45_000, -45_000] {
        let relay = relay();
        for height in 10..30 {
            let late_ms = if height % 5 < 2 { far_ms } else { 300 };
            relay.post(height..height + 1, 0, late_ms).await;
        }
        assert_eq!(relay.warnings(), Vec::<String>::new(), "{far_ms}");
    }
}

/// The blocks that say nothing of the clock, each far from the start of its slot.
#[tokio::test]
async fn only_new_blocks_of_peers_signed_by_a_seat_count() {
    let relay = relay();
    // The relay's own forger's blocks.
    for height in 10..20 {
        relay.posted(&block(height, 0), 12_000, true).await;
    }
    // One block from many peers, and other blocks at its height.
    for pause in [0, 0, 0, 0, 0, 1, 2, 3, 4] {
        relay.posted(&block(10, pause), 12_000, false).await;
    }
    // Blocks at the tip or below it, sent again, and second blocks of those slots.
    relay.post(2..10, 0, 90_000).await;
    relay.post(2..10, 3, 90_000).await;
    // Blocks of a producer without a seat, and blocks signed with another key than the producer's.
    for height in 11..20 {
        let stranger = signed_block(&identity(), height, [9; 32], 9, seed(9, 0), 0);
        relay.posted(&stranger, 12_000, false).await;
        let producer = producer_of(height);
        let key = seed(producer_of(height + 1), 0);
        let forged = signed_block(&identity(), height, [9; 32], producer, key, 0);
        relay.posted(&forged, 12_000, false).await;
    }
    assert_eq!(relay.warnings(), Vec::<String>::new());
    // The one noted above is the first of five.
    relay.post(11..14, 0, 12_000).await;
    assert_eq!(relay.warnings(), Vec::<String>::new());
    relay.post(14..15, 0, 12_000).await;
    assert_eq!(relay.warnings().len(), 1);
}

/// A node that was off and is catching up: its peers post the chain's new blocks, far above its tip
/// and in time, and one of them sends it old blocks that it does not have yet.
#[tokio::test]
async fn a_node_that_is_catching_up_is_not_warned() {
    let relay = relay();
    for height in 500..520 {
        relay.post(height..height + 1, 0, 400).await;
        let old = block(height - 480, 0);
        let now = relay.clock.now_ms();
        let late_ms = now - started(old.header.timestamp);
        relay.posted(&old, late_ms, false).await;
    }
    assert_eq!(relay.warnings(), Vec::<String>::new());
}

/// Blocks after a pause of the network are in slots of their own time, and what was noted ten
/// minutes before the first of them counts no more.
#[tokio::test]
async fn a_pause_of_the_network_starts_the_record_again() {
    let relay = relay();
    relay.post(10..14, 0, 12_000).await;
    let pause = 10 * MINUTE + 8;
    // Four late ones and this one were five.
    relay.post(14..15, pause, 12_000).await;
    relay.post(15..30, pause, 500).await;
    assert_eq!(relay.warnings(), Vec::<String>::new());
}

/// A height far above the chain, which only a validator can sign, keeps the later blocks out for ten
/// minutes and no longer.
#[tokio::test]
async fn one_height_far_above_the_chain_does_not_end_the_watch() {
    let relay = relay();
    relay.post(100_000..100_001, 0, 0).await;
    // The wall clock goes back to the chain's time; ten minutes pass by the other one.
    let back = started(10 * 8) - relay.clock.now_ms();
    relay.clock.step(back);
    relay.clock.advance(i64::from(10 * MINUTE) * 1_000);
    relay.post(100..106, 0, 12_000).await;
    assert_eq!(relay.warnings().len(), 1);
}

/// After a correction of the clock the middle one is in time again with the third block.
#[tokio::test]
async fn a_corrected_clock_is_not_warned_of_again() {
    let relay = relay();
    relay.post(10..15, 0, -12_000).await;
    assert_eq!(relay.warnings().len(), 1);
    for height in 15..60 {
        relay
            .post(height..height + 1, (height - 14) * 52, 300)
            .await;
    }
    assert_eq!(relay.warnings(), Vec::<String>::new());
}

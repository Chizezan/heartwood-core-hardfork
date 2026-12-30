//! The tips the peers name, as the follower is given them: the real connector, communicator,
//! verifier and network monitor against the production server over real TLS on an in-memory pipe,
//! with a served chain of ID blocks whose rounds are counted by slot. A tip on another branch is a
//! claim when it is one of the blocks the verification checked, when the served blocks link it to
//! them and it is signed, or, further on, when it is served signed by a seated validator. A tip the
//! node could not check is no claim, and its peer stays a peer and a source.
//!
//! Every block is built with the production encoders and carries a real signature.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod server_support;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chain_support::served_node::{ServedNode, connector, serve};
use chain_support::*;
use heartwood_crypto::Milestones;
use heartwood_kernel::{Clock, ManualClock};
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::connector::Connector;
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::monitor::CleanseOptions;
use heartwood_p2p::options::P2pOptions;
use heartwood_p2p::seams::{PeerAcceptor, PeerClient};
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::view::{NoEvents, OnlineSink, RoundAfterError};
use heartwood_p2p::{
    AcceptOptions, ChainView, Communicator, CommunicatorParts, MonitorParts, NetworkMonitor, Peer,
    PeerRepository, PeerVerifier, SharedPeer,
};
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_primitives::Address;
use heartwood_primitives::mldsa;
use serde_json::json;
use server_support::{START_MS, VERSION, options as server_options};

/// Five seats and a block in every slot of 8 seconds, so that the block at height `h` of
/// [`chain`] is in slot `h` and round `1 + h / 5`.
fn by_slot() -> Milestones {
    let (_, network) = devnet();
    let file = json!({"milestones": [{
        "height": 1, "activeValidators": SEATS, "blockTime": 8,
        "p2p.minimumVersions": [">=4.3.0"], "finality.roundsBySlot": true,
    }]});
    Milestones::load(&file.to_string(), network.hrp).unwrap()
}

/// Where the served peer lives.
fn at(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

/// The address the servers see the client come from.
fn source() -> IpAddr {
    IpAddr::from([192, 0, 2, 200])
}

const PING: Duration = Duration::from_secs(30);

struct Online;

impl OnlineSink for Online {
    fn set_version(&self, _validator: Address, _round: u32, _version: String) {}
}

struct NoAcceptor;

impl PeerAcceptor for NoAcceptor {
    fn validate_peer_ip(&self, _peer: &mut PeerAddress, _options: AcceptOptions) -> bool {
        false
    }
    async fn validate_and_accept(&self, _peer: PeerAddress, _options: AcceptOptions) {}
}

type Client = Communicator<Connector, PeerVerifier, Rules>;
type Monitor = NetworkMonitor<Client, NoAcceptor, Rules>;

/// Our node, the peer it knows, and the monitor over them.
struct Bench {
    client: Arc<Client>,
    monitor: Arc<Monitor>,
    repository: Arc<PeerRepository>,
    clock: Arc<ManualClock>,
    node: Arc<ServedNode>,
    peer: SharedPeer,
}

/// A node whose chain is `chain`, by slot, and the peer `node` at `at(1)`, known to it.
async fn bench(chain: TestChain, node: ServedNode) -> Bench {
    mldsa::selftest::run().expect("the start-up self-test passes");
    let node = Arc::new(node);
    let mut servers = HashMap::new();
    servers.insert(at(1), serve(&node, server_options(), vec![]).await);
    let chain = Arc::new(chain.with_milestones(by_slot()));
    let clock = Arc::new(ManualClock::new(START_MS));
    let repository = Arc::new(PeerRepository::new());
    let options = Arc::new(P2pOptions {
        version: VERSION.to_owned(),
        ..P2pOptions::default()
    });
    let verifier = PeerVerifier::new(chain.clone(), chain.clone(), clock.clone());
    let client = Arc::new(
        Communicator::new(CommunicatorParts {
            transport: Arc::new(connector(servers, source())),
            verifier: Arc::new(verifier),
            rules: Arc::new(Rules::new(100, 25)),
            repository: Arc::clone(&repository),
            chain: chain.clone(),
            online: Arc::new(Online),
            attestations: heartwood_p2p::attestation::AttestationStore::new(),
            events: Arc::new(NoEvents),
            options: Arc::clone(&options),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
        })
        .expect("the options name a version"),
    );
    let view: Arc<dyn ChainView> = chain.clone();
    let wall: Arc<dyn Clock> = clock.clone();
    let monitor = Arc::new(NetworkMonitor::new(MonitorParts {
        client: Arc::clone(&client),
        acceptor: Arc::new(NoAcceptor),
        rules: Arc::new(Rules::new(100, 25)),
        repository: Arc::clone(&repository),
        chain: view,
        events: Arc::new(NoEvents),
        options: Arc::clone(&options),
        clock: wall,
        sampler: Sampler::from_os().expect("a random source"),
        runtime: tokio::runtime::Handle::current(),
    }));
    let peer = SharedPeer::new(Peer::new(at(1), 4002));
    repository.set(peer.clone());
    Bench {
        client,
        monitor,
        repository,
        clock,
        node,
        peer,
    }
}

impl Bench {
    /// A full verification of the peer, as a cleanse makes it. The peer verifies: it stays a peer
    /// and a source, with no violation, whatever became of its tip.
    async fn full_ping(&self) {
        let pinged = self.client.ping(&self.peer, PING, false, true, false).await;
        assert!(pinged.expect("the ping is answered").is_some());
        self.is_kept();
    }

    fn is_kept(&self) {
        assert!(self.repository.has(at(1)), "it stays a peer");
        let peer = self.peer.snapshot();
        assert!(peer.is_verified() && peer.is_forked(), "{peer:?}");
        assert!(peer.violations.is_empty() && peer.infractions.is_empty());
    }

    /// The claims as (height, common height).
    fn claims(&self) -> Vec<(u32, u32)> {
        let claims = self.monitor.tip_claims();
        (claims.iter())
            .map(|claim| (claim.header.height, claim.common))
            .collect()
    }

    /// The peer is still asked for blocks: a page after `common` holds its blocks.
    async fn is_a_source(&self, common: u32) {
        let page = self.monitor.fetch_page(at(1), common, 10).await;
        assert!(!page.expect("a page").is_empty());
    }

    /// The peer's chain is `blocks` from now on. A fast ping names the new tip, and the next
    /// cleanse verifies the peer against it.
    async fn moves_on_to(&self, blocks: Vec<Arc<ChainBlock>>) {
        self.node.reorg(blocks);
        self.clock.advance(10_000);
        let pinged = self.client.ping(&self.peer, PING, false, true, true).await;
        assert!(pinged.expect("the ping is answered").is_some());
        self.clock.advance(10_000);
        self.monitor.cleanse_peers(CleanseOptions::default()).await;
        self.is_kept();
    }
}

/// `blocks` with one more, by `producer` and signed with `signer`, in the slot of its height.
fn and_one(blocks: &[Arc<ChainBlock>], producer: u8, signer: [u8; 32]) -> Vec<Arc<ChainBlock>> {
    let last = blocks.last().unwrap();
    let (height, previous) = (last.height() + 1, *last.id.as_bytes());
    let next = signed_block(&identity(), height, previous, producer, signer, 3);
    let mut blocks = blocks.to_vec();
    blocks.push(Arc::new(next));
    blocks
}

/// A peer whose status names the block `named` and whose store holds `stored`.
fn naming(named: ChainBlock, stored: Vec<Arc<ChainBlock>>) -> ServedNode {
    ServedNode::over(TestChain::new(vec![Arc::new(named)]), stored)
}

/// The peer's blocks after the common block are checked, and the tip its status names is not among
/// its blocks: at a height the checked blocks reach, and far above them.
#[tokio::test(start_paused = true)]
async fn a_named_tip_that_is_not_among_the_blocks_of_the_peer_is_no_claim() {
    let ours = chain(9, 0);
    let stored = fork(&ours, 5, 12, 3, |_| None);
    for height in [8, 12, 13, 40] {
        let named = signed_block(&identity(), height, [7; 32], 9, seed(9, 0), 3);
        let node = naming(named, stored.clone());
        let bench = bench(TestChain::new(ours.clone()), node).await;
        bench.full_ping().await;
        assert_eq!(bench.claims(), vec![], "a tip named at {height}");
        bench.is_a_source(5).await;
    }
}

/// The tip is served and follows the checked blocks, past the round they are judged in, and no
/// seated validator signed it: by a key that is not its producer's, by a producer without a seat,
/// in a slot that has not started.
#[tokio::test(start_paused = true)]
async fn a_tip_past_the_checked_blocks_without_a_seated_validators_signature_is_no_claim() {
    let ours = chain(9, 0);
    let base = fork(&ours, 5, 11, 3, |_| None);
    // The node holds a key for validator 7 and gives it no seat.
    let node = || TestChain::new(ours.clone()).with_key(7, 1, seed(7, 0));
    let mut late = base.clone();
    let previous = *late.last().unwrap().id.as_bytes();
    let far = 4_000_000_000 - 12 * 8;
    late.push(Arc::new(signed_block(
        &identity(),
        12,
        previous,
        producer_of(12),
        seed(producer_of(12), 0),
        far,
    )));
    for (what, theirs) in [
        ("another key", and_one(&base, producer_of(12), seed(9, 0))),
        ("no seat", and_one(&base, 7, seed(7, 0))),
        ("a later slot", late),
    ] {
        let bench = bench(node(), ServedNode::new(theirs)).await;
        bench.full_ping().await;
        assert_eq!(bench.claims(), vec![], "{what}");
        bench.is_a_source(5).await;
    }
}

/// A fork the node's records cannot take back is judged by no signature: it gives no claim, and
/// the node could not switch to it either.
#[tokio::test(start_paused = true)]
async fn a_fork_no_block_of_which_could_be_judged_gives_no_claim() {
    let ours = chain(9, 0);
    // Slot 5 opens round 2 after the common block of slot 4.
    let theirs = fork(&ours, 4, 12, 3, |_| None);
    let node = TestChain::new(ours).without_round_after(RoundAfterError::Beyond);
    let bench = bench(node, ServedNode::new(theirs)).await;
    bench.full_ping().await;
    assert_eq!(bench.claims(), vec![]);
    bench.is_a_source(4).await;
}

/// The honest forks: a short one inside a round, one over a round boundary, one whose first block
/// opens a round, one whose tip is far more than a segment away, and a node far behind on a
/// short branch of its own. Each is a claim after one verification.
#[tokio::test(start_paused = true)]
async fn the_tip_of_an_honest_fork_is_a_claim_however_far_it_is() {
    let network = chain(60, 0);
    let seats = [0, 1, 2, 3, 4];
    for (what, ours, theirs, common) in [
        (
            "one block",
            network[..8].to_vec(),
            fork(&network, 7, 8, 3, |_| None),
            7,
        ),
        (
            "inside the round",
            network[..8].to_vec(),
            fork(&network, 5, 9, 3, |_| None),
            5,
        ),
        (
            "over a round boundary",
            network[..9].to_vec(),
            fork(&network, 8, 12, 3, |_| None),
            8,
        ),
        (
            "opens a round",
            network[..12].to_vec(),
            fork(&network, 9, 14, 3, |_| None),
            9,
        ),
        (
            "far more than a segment",
            network[..40].to_vec(),
            fork(&network, 20, 45, 3, |_| None),
            20,
        ),
        (
            "the node is far behind",
            fork(&network, 5, 9, 3, |_| None),
            network.clone(),
            5,
        ),
    ] {
        let tip = theirs.last().unwrap().height();
        let node = TestChain::new(ours).with_round_after(&seats);
        let bench = bench(node, ServedNode::new(theirs)).await;
        bench.full_ping().await;
        assert_eq!(bench.claims(), vec![(tip, common)], "{what}");
    }
}

/// On the peer's branch an election seated a validator the node does not know there, or a
/// validator changed its key: the node cannot check a tip by that validator. It names no claim for
/// now, and the peer's next tip, by a validator the node knows, is one again.
#[tokio::test(start_paused = true)]
async fn a_tip_by_a_validator_the_node_cannot_check_waits_for_the_peers_next_tip() {
    let ours = chain(40, 0);
    // The tip is in the reply of the segment (height 26), and far beyond it (height 45).
    for tip in [26, 45] {
        let base = fork(&ours, 20, tip - 1, 3, |_| None);
        let changed = producer_of(tip);
        for (what, producer, key) in [
            ("elected", 7, seed(7, 0)),
            ("a new key", changed, seed(changed, 1)),
        ] {
            let theirs = and_one(&base, producer, key);
            let bench = bench(
                TestChain::new(ours.clone()),
                ServedNode::new(theirs.clone()),
            )
            .await;
            bench.full_ping().await;
            assert_eq!(bench.claims(), vec![], "{what} at {tip}");
            bench.is_a_source(20).await;
            let next = producer_of(tip + 1);
            bench
                .moves_on_to(and_one(&theirs, next, seed(next, 0)))
                .await;
            assert_eq!(bench.claims(), vec![(tip + 1, 20)], "{what} at {tip}");
        }
    }
}

/// The seats change at a round boundary between the common block and a tip far above it: from slot
/// 40 on validator 5 sits in the place of validator 0. The tip is the block of slot 45, the first
/// place of the next round. The node judges its signer by the seats it knows itself: a signer that
/// gained the seat, or that holds it only on the peer's branch, names no claim, and the peer is
/// kept, unscored and a source, until a tip by a validator the node knows. A signer whose seat the
/// node does not know to be lost still names a claim, and the follower judges its blocks.
#[tokio::test(start_paused = true)]
async fn a_tip_whose_signer_gained_or_lost_its_seat_in_between_is_never_held_against_the_peer() {
    let (before, after) = ([0, 1, 2, 3, 4], [5, 1, 2, 3, 4]);
    let ours = chain(38, 0);
    for (what, known, on_the_branch, is_claim) in [
        ("gained, not known here yet", before, after, false),
        ("gained, known here", after, after, true),
        ("lost here, held on the branch", after, before, false),
        ("lost, not known here yet", before, before, true),
    ] {
        let by_seat = |slot: u32| on_the_branch[usize::from(producer_of(slot))];
        let mut theirs = fork(&ours, 20, 39, 3, |_| None);
        for slot in 40..=45 {
            theirs = and_one(&theirs, by_seat(slot), seed(by_seat(slot), 0));
        }
        let node = TestChain::new(ours.clone()).seating_these(&known);
        let bench = bench(node, ServedNode::new(theirs.clone())).await;
        // `full_ping` holds that the peer is kept with no violation and no infraction.
        bench.full_ping().await;
        let claims = if is_claim { vec![(45, 20)] } else { vec![] };
        assert_eq!(bench.claims(), claims, "{what}");
        bench.is_a_source(20).await;
        let next = and_one(&theirs, by_seat(46), seed(by_seat(46), 0));
        bench.moves_on_to(next).await;
        assert_eq!(bench.claims(), vec![(46, 20)], "{what}, the next tip");
    }
}

/// The node's own state holds the key a validator changed to: a tip signed with it is a claim, and
/// one signed with the key it replaced is not.
#[tokio::test(start_paused = true)]
async fn a_tip_is_checked_with_the_key_in_force_in_its_round() {
    let ours = chain(40, 0);
    let base = fork(&ours, 20, 44, 3, |_| None);
    let producer = producer_of(45);
    // Slot 45 is in round 10; the key of generation 1 is in force from round 8 on.
    for (generation, claims) in [(1, vec![(45, 20)]), (0, vec![])] {
        let node = TestChain::new(ours.clone()).with_key(producer, 8, seed(producer, 1));
        let theirs = and_one(&base, producer, seed(producer, generation));
        let bench = bench(node, ServedNode::new(theirs)).await;
        bench.full_ping().await;
        assert_eq!(bench.claims(), claims, "generation {generation}");
    }
}

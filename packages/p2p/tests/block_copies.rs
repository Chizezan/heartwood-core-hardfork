//! What a node holds while it posts one large block to many peers: one encoded request for all of
//! them, and a small amount for each. The peers are real servers' readers over the TLS profile on
//! in-memory pipes, so nothing is held in a kernel buffer the counts cannot see. They read slowly,
//! never answer, or end the connection in the middle of the block; at the end of each everything is
//! given back.
//!
//! The readings are the live bytes at the process's allocator (`leak_support`), so the tests of this
//! file run one after the other, and no other test is in it.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod leak_support;
mod peer_fakes;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::connector::Connector;
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::seams::PeerAcceptor;
use heartwood_p2p::server::listener::{self, Frame, FrameReader, FrameWriter, Upgrade};
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::{AcceptOptions, Communicator, MonitorParts, NetworkMonitor};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::post_block_encode_response;
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_p2p_wire::nes::{Heartbeat, Kind, Message};
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use leak_support::held;
use peer_fakes::{Fixture, Verifier, block, chain_at, options, peer};
use tokio::sync::{Mutex, watch};
use tokio::time::{Instant, sleep};
use zeroize::Zeroizing;

/// The peers a block is posted to.
const PEERS: u8 = 16;
/// The size of the block: about that of a block full of large payments.
const BLOCK: usize = 4_170_000;
/// The room of the pipe to a peer: what its kernel would take of a block.
const PIPE: usize = 16 * 1024;
/// The most a node may hold for one peer beside the shared request: the piece being written, what
/// the TLS stream keeps of it (64 KiB at most each) and what a request waiting for its answer needs.
const FOR_EACH_PEER: u64 = 192 * 1024;
/// The most the live bytes may stand above the reading before the block once it is over.
const LEFT: u64 = 64 * 1024;
const LIMIT: Duration = Duration::from_secs(10);

/// The allocator is the process's: one test at a time.
static ALONE: Mutex<()> = Mutex::const_new(());

/// What the peers do after the hello and the first block.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Then {
    /// Nothing until the gate opens; then they read it and answer.
    Wait,
    /// End the connection once the gate opens, having read none of it.
    Cut,
}

/// The peers' side: the gate they wait at, and how many blocks reached one of them whole.
struct Peers {
    gate: watch::Sender<bool>,
    whole: Arc<AtomicUsize>,
}

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// The dial to the peers: each connection has a server's side in a task, which says so in the hello
/// that it pings every 15 s and never does.
fn dial(then: Then, blocks: Blocks) -> (Dial, Peers) {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (server, client) = (identity(1), identity(2));
    let accepts = Arc::new(TlsProfile::server(&server, Arc::new(AnyNode)).expect("a server"));
    let dials = Arc::new(TlsProfile::client_pinned(&client, server.node_id()).expect("a client"));
    let (gate, opened) = watch::channel(false);
    let whole = Arc::new(AtomicUsize::new(0));
    let peers = Peers {
        gate,
        whole: whole.clone(),
    };
    let dial: Dial = Arc::new(move |_| {
        let (near, far) = tokio::io::duplex(PIPE);
        let (accepts, dials) = (accepts.clone(), dials.clone());
        let (opened, whole, blocks) = (opened.clone(), whole.clone(), blocks.clone());
        tokio::spawn(async move {
            let (stream, _) = tls::accept(accepts, far, LIMIT).await.expect("accept");
            let stream = Box::new(stream) as Box<dyn Stream>;
            let Upgrade::Open(frames, replies) = listener::upgrade(stream).await else {
                panic!("the server did not open the WebSocket");
            };
            serve(frames, replies, then, opened, &whole, &blocks).await;
        });
        Box::pin(async move {
            let connected = tls::connect(dials, near, LIMIT).await;
            let (stream, _) = connected.map_err(std::io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    });
    (dial, peers)
}

/// The next message, and whether its bytes are those of a request to post `block` with its id.
async fn next(frames: &mut FrameReader, block: &ChainBlock) -> Option<(Message, bool)> {
    let Frame::Binary(bytes) = frames.next().await else {
        return None;
    };
    let message = Message::parse(&bytes).expect("a message");
    let request = ClientRequest::PostBlock {
        block: block.bytes.clone(),
    };
    let payload = request.encode(&Headers::new("4.3.1", 4002).unwrap());
    let written = Message::request(message.id, RouteId::PostBlock, payload);
    let same = written.encode().unwrap() == bytes;
    Some((message, same))
}

async fn serve(
    mut frames: FrameReader,
    replies: FrameWriter,
    then: Then,
    mut opened: watch::Receiver<bool>,
    whole: &AtomicUsize,
    blocks: &Blocks,
) {
    let (hello, _) = next(&mut frames, &blocks[0]).await.expect("a hello");
    assert_eq!(hello.kind, Kind::Hello);
    let heartbeat = Heartbeat {
        interval: 15_000,
        timeout: 5_000,
    };
    let answer = Message::server_hello(hello.id, heartbeat, "peer".into());
    replies.binary(&answer.encode().unwrap(), true);
    for block in blocks {
        let (message, same) = next(&mut frames, block).await.expect("a block");
        assert!(
            same,
            "another message than the request encoded for this peer"
        );
        whole.fetch_add(1, Ordering::SeqCst);
        let reply = post_block_encode_response(&PostBlockResponse {
            status: Some(true),
            height: Some(12),
            ..PostBlockResponse::default()
        });
        let answer = Message::response(message.id, reply);
        replies.binary(&answer.encode().unwrap(), true);
        drop(message);
        let _ = opened.wait_for(|open| *open).await;
        if then == Then::Cut {
            return;
        }
    }
    // The connection stays open until the node ends it.
    while !matches!(frames.next().await, Frame::Ended) {}
}

struct NoAcceptor;

impl PeerAcceptor for NoAcceptor {
    fn validate_peer_ip(&self, _: &mut PeerAddress, _: AcceptOptions) -> bool {
        false
    }
    async fn validate_and_accept(&self, _: PeerAddress, _: AcceptOptions) {}
}

type Monitor = NetworkMonitor<Communicator<Connector, Verifier, Rules>, NoAcceptor, Rules>;

/// A node with [`PEERS`] peers, a session open to each: a first block was posted to all and
/// answered, so that the buffers a connection keeps are there.
async fn node(dial: Dial, blocks: &Blocks) -> Arc<Monitor> {
    let connector = Connector::with_dial(dial);
    let fixture = Fixture::over(connector, Rules::new(100, 25), chain_at(10), options());
    for last in 1..=PEERS {
        fixture.repository.set(peer(last));
    }
    let monitor = Arc::new(NetworkMonitor::new(MonitorParts {
        client: Arc::new(fixture.communicator),
        acceptor: Arc::new(NoAcceptor),
        rules: fixture.rules,
        repository: fixture.repository,
        chain: fixture.chain,
        events: fixture.events,
        options: fixture.options,
        clock: fixture.clock,
        sampler: Sampler::from_os().unwrap(),
        runtime: tokio::runtime::Handle::current(),
    }));
    monitor.broadcast_block(&blocks[0]).await;
    monitor
}

/// The first block and the one that is measured, of [`BLOCK`] bytes each: only their heads are ever
/// read here.
type Blocks = [Arc<ChainBlock>; 2];

fn blocks() -> Blocks {
    [11, 12].map(|height| {
        let mut block = block(height);
        block.bytes.reserve_exact(BLOCK - block.bytes.len());
        (block.bytes.len()..BLOCK).for_each(|n| block.bytes.push((n % 251) as u8));
        Arc::new(block)
    })
}

/// The highest reading of the live bytes from its making to its end, read all the time by a thread
/// of its own.
struct Highest(Arc<(AtomicBool, AtomicU64)>, std::thread::JoinHandle<()>);

impl Highest {
    fn start() -> Highest {
        let shared = Arc::new((AtomicBool::new(false), AtomicU64::new(0)));
        let reading = shared.clone();
        let thread = std::thread::spawn(move || {
            while !reading.0.load(Ordering::Relaxed) {
                reading.1.fetch_max(held().bytes, Ordering::Relaxed);
                std::thread::yield_now();
            }
        });
        Highest(shared, thread)
    }

    fn end(self) -> u64 {
        self.0.0.store(true, Ordering::Relaxed);
        self.1.join().expect("the reading thread");
        self.0.1.load(Ordering::Relaxed)
    }
}

fn above(bytes: u64, before: u64) -> u64 {
    bytes.saturating_sub(before)
}

/// The block posted to every peer, none of which reads: what the node holds then is checked. The
/// reading before it, and the broadcast that still waits.
async fn posted(
    monitor: &Arc<Monitor>,
    block: &Arc<ChainBlock>,
) -> (u64, tokio::task::JoinHandle<()>) {
    let before = held().bytes;
    let highest = Highest::start();
    let (sending, sent) = (monitor.clone(), block.clone());
    let broadcast = tokio::spawn(async move { sending.broadcast_block(&sent).await });
    // The clock is paused: a millisecond passes once every task waits.
    sleep(Duration::from_millis(1)).await;
    assert!(!broadcast.is_finished(), "no peer has answered");
    let (now, most) = (above(held().bytes, before), above(highest.end(), before));
    let (one, each) = (BLOCK as u64, FOR_EACH_PEER * u64::from(PEERS));
    println!(
        "{PEERS} peers, a block of {BLOCK} bytes: {now} bytes held, {most} at the highest; for each peer beside one block {}",
        above(now, one) / u64::from(PEERS)
    );
    assert!(
        now <= one + each,
        "{now} bytes are held for {PEERS} peers: {} blocks",
        now / one
    );
    // While the request is encoded the block is there up to four times.
    assert!(
        most <= 4 * one + each,
        "{most} bytes were held for {PEERS} peers: {} blocks",
        most / one
    );
    (before, broadcast)
}

#[tokio::test(start_paused = true)]
async fn a_block_for_many_slow_peers_is_held_once() {
    let _alone = ALONE.lock().await;
    let blocks = blocks();
    let (dial, peers) = dial(Then::Wait, blocks.clone());
    let monitor = node(dial, &blocks).await;
    let (before, broadcast) = posted(&monitor, &blocks[1]).await;
    peers.gate.send_replace(true);
    broadcast.await.unwrap();
    let whole = peers.whole.load(Ordering::SeqCst);
    assert_eq!(whole, 2 * usize::from(PEERS), "both blocks reached each");
    sleep(Duration::from_millis(1)).await;
    let left = above(held().bytes, before);
    assert!(left <= LEFT, "{left} bytes are left after the answers");
}

#[tokio::test(start_paused = true)]
async fn a_block_for_peers_that_never_answer_is_given_back() {
    let _alone = ALONE.lock().await;
    let blocks = blocks();
    let (dial, _peers) = dial(Then::Wait, blocks.clone());
    let monitor = node(dial, &blocks).await;
    let (before, broadcast) = posted(&monitor, &blocks[1]).await;
    let started = Instant::now();
    broadcast.await.unwrap();
    assert!(started.elapsed() <= LIMIT, "{:?}", started.elapsed());
    // The peers did not ping either: the node ends the sessions 20 s after their last message.
    sleep(Duration::from_secs(60)).await;
    let left = above(held().bytes, before);
    assert!(left <= LEFT, "{left} bytes are left after the sessions");
}

#[tokio::test(start_paused = true)]
async fn a_block_cut_off_in_the_middle_is_given_back() {
    let _alone = ALONE.lock().await;
    let blocks = blocks();
    let (dial, peers) = dial(Then::Cut, blocks.clone());
    let monitor = node(dial, &blocks).await;
    let (before, broadcast) = posted(&monitor, &blocks[1]).await;
    let started = Instant::now();
    peers.gate.send_replace(true);
    broadcast.await.unwrap();
    assert_eq!(started.elapsed(), Duration::ZERO, "no time-out was needed");
    let whole = peers.whole.load(Ordering::SeqCst);
    assert_eq!(whole, usize::from(PEERS), "the second block reached none");
    sleep(Duration::from_millis(1)).await;
    let left = above(held().bytes, before);
    assert!(left <= LEFT, "{left} bytes are left after the cut");
}

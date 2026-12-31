//! getBlocks beside the other requests: on a node with one thread for its requests, whose store keeps
//! a read waiting, the other peers are answered meanwhile, and only so many blocks are read at once.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod server_support;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chain_support::chain;
use chain_support::served_node::{ListedPeers, ReadGate, ServedNode, controllers};
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::hidden::HiddenPeers;
use heartwood_p2p::server::controllers::Controllers;
use heartwood_p2p::server::controllers::blocks::BLOCK_READS;
use heartwood_p2p::server::seams::{
    PoolNote, RouteHandlers, ServerRefusal, ServerRequest, SessionId,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::{ListedBlock, get_blocks_encode_response};
use heartwood_p2p_wire::messages::Proto;
use heartwood_p2p_wire::messages::blocks::GetBlocksRequest;
use tokio::task::JoinHandle;
use tokio::time::sleep;

/// A node of nine blocks whose reads wait at the gate, and its controllers.
struct Bench {
    chain: Vec<Arc<ChainBlock>>,
    node: Arc<ServedNode>,
    gate: Arc<ReadGate>,
    controllers: Arc<Controllers>,
}

fn bench() -> Bench {
    let chain = chain(9, 0);
    let (node, gate) = ServedNode::new(chain.clone()).gated();
    let node = Arc::new(node);
    let peers = Arc::new(ListedPeers::default());
    let hidden = HiddenPeers::new([]);
    let controllers = Arc::new(controllers(&node, peers, Arc::default(), hidden));
    Bench {
        chain,
        node,
        gate,
        controllers,
    }
}

type Answer = Result<Vec<u8>, ServerRefusal>;

impl Bench {
    /// The request of the peer number `peer`, on a task of its own as the server runs it.
    fn ask(&self, route: RouteId, payload: Vec<u8>, peer: u8) -> JoinHandle<Answer> {
        let controllers = Arc::clone(&self.controllers);
        let request = ServerRequest {
            payload,
            ip: IpAddr::from([192, 0, 2, peer]),
            session: SessionId(peer.into()),
            from_forger: false,
            node_id: None,
            pool: PoolNote::default(),
        };
        tokio::spawn(async move { controllers.handle(route, request).await })
    }

    fn blocks(&self, peer: u8) -> JoinHandle<Answer> {
        let request = GetBlocksRequest {
            last_block_height: Some(1),
            block_limit: Some(400),
            serialised: Some(true),
            ..GetBlocksRequest::default()
        };
        self.ask(RouteId::GetBlocks, request.encode(), peer)
    }

    async fn status(&self, peer: u8) -> Answer {
        let payload = server_support::status_request(server_support::VERSION);
        self.ask(RouteId::GetStatus, payload, peer).await.unwrap()
    }

    /// Wait until `count` reads wait at the gate, a second at most.
    async fn reads(&self, count: usize) {
        for _ in 0..100 {
            if self.gate.reads().0 == count {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    }
}

#[tokio::test]
async fn a_status_is_answered_while_the_blocks_of_another_peer_are_read() {
    let bench = bench();
    let blocks = bench.blocks(1);
    bench.reads(1).await;
    assert!(bench.status(2).await.is_ok());
    bench.gate.open();
    assert!(blocks.await.unwrap().is_ok());
    let (_, _, in_vain) = bench.gate.reads();
    assert_eq!(in_vain, 0, "the read kept the status waiting to its end");
}

#[tokio::test]
async fn so_many_blocks_are_read_at_once_and_the_other_requests_wait_and_get_the_same_answer() {
    let bench = bench();
    let count = u8::try_from(BLOCK_READS).unwrap() + 4;
    let asked: Vec<_> = (1..=count).map(|peer| bench.blocks(peer)).collect();
    bench.reads(BLOCK_READS).await;
    sleep(Duration::from_millis(100)).await;
    assert_eq!(bench.gate.reads(), (BLOCK_READS, BLOCK_READS, 0));
    assert!(bench.status(99).await.is_ok());
    bench.gate.open();
    let listed: Vec<ListedBlock> = (bench.chain.iter().skip(1))
        .map(|block| ListedBlock {
            block: block.bytes.clone(),
        })
        .collect();
    let mut answers = Vec::new();
    for answer in asked {
        answers.push(answer.await.unwrap().expect("none is refused"));
    }
    let whole = get_blocks_encode_response(&listed);
    assert!(answers.iter().all(|answer| *answer == whole));
    assert_eq!(bench.node.store_asks(), vec![(2, 8); count.into()]);
    assert_eq!(bench.gate.reads(), (0, BLOCK_READS, 0));
}

/// A request that is dropped while it waits reads nothing. One that is dropped while its blocks are
/// read keeps its place until the read has ended.
#[tokio::test]
async fn a_dropped_request_reads_nothing_more_and_gives_its_place_back() {
    let bench = bench();
    let full = u8::try_from(BLOCK_READS).unwrap();
    let reading: Vec<_> = (0..full).map(|peer| bench.blocks(peer)).collect();
    bench.reads(BLOCK_READS).await;
    let (dropped, waiting) = (bench.blocks(10), bench.blocks(11));
    sleep(Duration::from_millis(50)).await;
    dropped.abort();
    reading[0].abort();
    sleep(Duration::from_millis(50)).await;
    assert_eq!(bench.gate.reads(), (BLOCK_READS, BLOCK_READS, 0));
    bench.gate.open();
    assert!(waiting.await.unwrap().is_ok());
    for answer in reading.into_iter().skip(1) {
        assert!(answer.await.unwrap().is_ok());
    }
    assert_eq!(bench.node.store_asks().len(), BLOCK_READS + 1);
    assert_eq!(bench.gate.reads(), (0, BLOCK_READS, 0));
}

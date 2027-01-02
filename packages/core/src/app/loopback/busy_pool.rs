//! Real relays over loopback, one of them with a pool lane that is full: a transaction another
//! relay posts to it is not lost. It reaches the chain through a relay that has room, or through the
//! full one once it has room again. The full relay's own API answers an error meanwhile.
//!
//! The lane is filled for real. The node thread copies the record of online validators for every
//! pool call; a thread of the test holds that record, so the call that runs waits for it, and the
//! calls behind it fill the lane to its bound. No block job runs, so no request waits for one.

use std::net::Ipv4Addr;
use std::sync::{PoisonError, mpsc};
use std::time::Duration;

use futures_util::FutureExt;
use heartwood_blockchain::NodeError;
use heartwood_cli::Role;
use heartwood_p2p::identity as node_key;

use super::transactions::{confirmed_at, held, id_of, serving_with, settle, transfer};
use super::{
    Shape, Tree, api_post, attach, core_profile, forger, free_port, genesis_shaped, iso,
    network_identifier, now_seconds, reach, tree_shaped, until,
};
use crate::app::relay::{Extras, Serving};
use crate::commands::relay::RelayRun;
use crate::config::RelayConfig;

/// How long the lane stays full after the posts to the full relay were sent: a post takes a few
/// milliseconds over loopback.
const FULL_FOR: Duration = Duration::from_secs(3);

/// One relay of the mesh, with its node API.
struct Node {
    tree: Tree,
    config: RelayConfig,
    relay: Serving,
}

/// Relays that know one another, each with its API: the first one's forger makes the chain until
/// the others follow it and report synced (a relay whose tip is three slots old does not), and
/// then rests.
async fn mesh(name: &str, octets: &[u8]) -> Vec<Node> {
    let epoch = iso(now_seconds() - 1);
    let shape = Shape::default();
    let trees: Vec<Tree> = (0..octets.len())
        .map(|k| {
            let name = format!("{name}-{k}");
            if k == 0 {
                return tree_shaped(&name, &epoch, &shape).0;
            }
            let tree = Tree::of(&name, genesis_shaped(1, &epoch, &shape));
            heartwood_cli::node_key::generate(&tree.config(), false).unwrap();
            tree
        })
        .collect();
    let places: Vec<(Ipv4Addr, u16)> = (octets.iter())
        .map(|octet| {
            let ip = Ipv4Addr::new(127, 0, 0, *octet);
            (ip, free_port(ip))
        })
        .collect();
    let entries: Vec<serde_json::Value> = (trees.iter().zip(&places))
        .map(|(tree, (ip, port))| {
            let id = match node_key::load_stored(&tree.config(), None).unwrap() {
                node_key::Stored::Plain(key) => key.node_id().to_hex(),
                node_key::Stored::Sealed(_) => panic!("a devnet tree's node key holds its seed"),
            };
            serde_json::json!({ "ip": ip.to_string(), "port": port, "nodeId": id })
        })
        .collect();
    let mut nodes: Vec<Node> = Vec::new();
    let mut forging = None;
    for (k, tree) in trees.into_iter().enumerate() {
        let others = entries.iter().enumerate().filter(|(other, _)| *other != k);
        let others: Vec<serde_json::Value> = others.map(|(_, entry)| entry.clone()).collect();
        tree.peers(&others);
        let config = if k == 0 {
            core_profile(&tree)
        } else {
            tree.load()
        };
        let (ip, port) = places[k];
        let (relay, plan) = serving_with(&config, ip, port, true, Extras::default()).await;
        if k == 0 {
            forging = Some(attach(plan, &relay).await);
        }
        reach(&relay, 3).await;
        nodes.push(Node {
            tree,
            config,
            relay,
        });
    }
    until(
        "every relay to know the others and report synced",
        90,
        || {
            (nodes.iter()).all(|node| {
                node.relay.relay.monitor.peer_count() == octets.len() - 1
                    && node.relay.view.published().synced
            })
        },
    )
    .await;
    forging.expect("the first relay forges").stop().await;
    settle(&nodes[0].relay).await;
    let height = nodes[0].relay.handle.committed().tip.height;
    for node in &nodes {
        reach(&node.relay, height).await;
    }
    nodes
}

/// A pool lane that is full until this is dropped.
struct FullLane {
    /// Dropped to let the node thread go on.
    release: Option<mpsc::Sender<()>>,
    holder: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FullLane {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(holder) = self.holder.take() {
            let _ = holder.join();
        }
    }
}

/// Put empty posts in the lane of `relay` until it takes no more; how many it took.
fn fill(relay: &Serving) -> usize {
    for taken in 0..1_000 {
        // The first poll of the call puts it in the lane, or answers that there is no room.
        match relay.handle.post_transactions(Vec::new()).now_or_never() {
            None => {}
            Some(Err(NodeError::Busy(_))) => return taken,
            Some(other) => panic!("the held node thread answered: {other:?}"),
        }
    }
    panic!("the lane has no bound");
}

/// Hold the node thread of `relay` in a pool call and fill the lane behind it.
async fn full_lane(relay: &Serving) -> FullLane {
    let online = std::sync::Arc::clone(&relay.online);
    let (release, released) = mpsc::channel::<()>();
    let (holding, held) = tokio::sync::oneshot::channel();
    let holder = std::thread::spawn(move || {
        let _record = online.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = holding.send(());
        // Ends when the sender is dropped.
        let _ = released.recv();
    });
    held.await.expect("the record is held");
    let lane = FullLane {
        release: Some(release),
        holder: Some(holder),
    };
    fill(relay);
    // The thread took one call out of the lane and waits in it: its place is filled too.
    tokio::time::sleep(Duration::from_millis(200)).await;
    fill(relay);
    lane
}

/// Submit `transaction` to the API of `node`: the status and the answer.
async fn submit(node: &Node, transaction: &[u8]) -> (u16, serde_json::Value) {
    api_post(
        node.relay.api_addr().expect("the relay serves its API"),
        "/api/transaction/submit",
        &serde_json::json!({
            "network_identifier": network_identifier(&node.config),
            "transactions": [{ "signed_transaction": hex::encode(transaction) }],
        }),
    )
    .await
}

/// Wait until the pool of `relay` holds the transaction `id`; while its lane is still being emptied
/// a read finds no room, and is made again.
async fn holds(relay: &Serving, id: [u8; 32], what: &str) {
    for _ in 0..600 {
        match relay.handle.pool_transaction(id).await {
            Ok(Some(_)) => return,
            Ok(None) | Err(NodeError::Busy(_)) => {}
            Err(other) => panic!("{what}: {other}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what}: not in the pool after 60 seconds");
}

/// The first relay's forger makes blocks until `id` is in its chain, and every relay applies the
/// block at the same height.
async fn confirmed_everywhere(nodes: &[Node], id: [u8; 32]) {
    let first = &nodes[0];
    let plan = forger::plan(Role::Core, &first.config, &RelayRun::default());
    let forging = attach(plan, &first.relay).await;
    until("the transaction in the forger's chain", 90, || {
        confirmed_at(&first.config, &id).is_some()
    })
    .await;
    let height = confirmed_at(&first.config, &id).expect("confirmed");
    for node in nodes {
        reach(&node.relay, height).await;
        assert_eq!(confirmed_at(&node.config, &id), Some(height));
    }
    forging.stop().await;
}

async fn stop(nodes: Vec<Node>) {
    for node in nodes.into_iter().rev() {
        node.relay.stop(Ok(())).await.expect("a clean stop");
    }
}

/// The forger's relay has room, the relay beside it has none: the transaction is offered to both,
/// and reaches the chain through the one with room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_posted_to_a_full_relay_reaches_the_chain_through_another_relay() {
    let nodes = mesh("busy-other", &[101, 102, 103]).await;
    let [with_room, poster, full] = nodes.as_slice() else {
        panic!("three relays");
    };
    let next = with_room.relay.handle.committed().tip.height + 1;
    let transaction = transfer(&with_room.tree, 0, 1, next, None);
    let id = id_of(&transaction);

    let lane = full_lane(&full.relay).await;
    let (status, answer) = submit(poster, &transaction).await;
    assert_eq!(status, 200, "{answer}");
    let offers = &poster.relay.relay.services.announce;
    until("the offer to both relays", 20, || offers.offered() >= 2).await;
    holds(&with_room.relay, id, "the relay with room").await;
    tokio::time::sleep(FULL_FOR).await;
    assert_eq!(fill(&full.relay), 0, "the lane was full all the time");
    assert_eq!(full.relay.view.published().pool_size, 0);
    drop(lane);

    confirmed_everywhere(&nodes, id).await;
    assert_eq!(offers.offered(), 2, "each relay was offered it once");
    stop(nodes).await;
}

/// The only relay beside the poster is the forger's, and it has no room when the one offer comes.
/// Nobody else holds the transaction: the full relay asks for it when it has room again.
///
/// Its own API answers 503 while the lane is full: a wallet never reads that as taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_offered_once_to_a_full_relay_reaches_the_chain_when_it_has_room_again() {
    let nodes = mesh("busy-again", &[104, 105]).await;
    let [full, poster] = nodes.as_slice() else {
        panic!("two relays");
    };
    let next = full.relay.handle.committed().tip.height + 1;
    let transaction = transfer(&full.tree, 0, 1, next, None);
    let not_taken = transfer(&full.tree, 1, 2, next, None);
    let (id, not_taken_id) = (id_of(&transaction), id_of(&not_taken));

    let lane = full_lane(&full.relay).await;
    let (status, answer) = submit(poster, &transaction).await;
    assert_eq!(status, 200, "{answer}");
    let offers = &poster.relay.relay.services.announce;
    until("the offer to the full relay", 20, || offers.offered() >= 1).await;
    let (status, answer) = submit(full, &not_taken).await;
    assert_eq!(status, 503, "a full lane is an error of the API: {answer}");
    tokio::time::sleep(FULL_FOR).await;
    assert_eq!(fill(&full.relay), 0, "the lane was full all the time");
    assert_eq!(full.relay.view.published().pool_size, 0);
    drop(lane);

    holds(&full.relay, id, "the relay that was full").await;
    assert!(!held(&full.relay, not_taken_id).await);
    confirmed_everywhere(&nodes, id).await;
    assert_eq!(
        offers.offered(),
        1,
        "it was offered once and then asked for"
    );
    stop(nodes).await;
}

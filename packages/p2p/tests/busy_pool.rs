//! A node whose pool has more work waiting than it takes, over real TLS: a peer that posts or asks
//! for transactions is told that none was taken and none is listed, and keeps its socket; the
//! forger's request still fails, since an empty list would become an empty block; and a socket that
//! had nothing but such answers for a minute, over enough of them, ends without a ban.
//!
//! The tests run on tokio's paused clock, so a minute of requests takes no minute.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod server_support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use chain_support::chain;
use chain_support::served_node::{ServedNode, node_identity, serve};
use heartwood_p2p::P2pServer;
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::tls::{self, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::transactions::{
    PostTransactionsInput, UnconfirmedRequestInput, get_unconfirmed_transactions_decode_response,
    get_unconfirmed_transactions_encode_request, post_transactions_decode_response,
    post_transactions_encode_request,
};
use heartwood_p2p_wire::limits;
use heartwood_p2p_wire::messages::shared::Headers as WireHeaders;
use heartwood_p2p_wire::requests::{BlockLimit, ClientRequest, Headers};
use server_support::{FORGER, VERSION, options, peer, status_request};
use tokio::time::{Instant, sleep_until};

const LIMIT: Duration = Duration::from_secs(10);

/// A server over `node` and the address its caller comes from.
struct Bench {
    node: Arc<ServedNode>,
    server: Arc<P2pServer>,
    caller: IpAddr,
}

/// A node that stores twelve blocks and holds three transactions, called from `caller`.
async fn bench(caller: IpAddr) -> Bench {
    let node = Arc::new(ServedNode::new(chain(12, 0)));
    node.pool((1..=3_u8).map(|n| vec![n; 200]).collect());
    let server = serve(&node, options(), vec![]).await;
    Bench {
        node,
        server,
        caller,
    }
}

impl Bench {
    /// A new socket to the server.
    async fn dial(&self) -> Socket {
        let config = TlsProfile::client_unpinned(&node_identity(2)).expect("a client");
        let config = Arc::new(config);
        let (server, caller) = (Arc::clone(&self.server), self.caller);
        let dial: Dial = Arc::new(move |_| {
            let (client, served) = tokio::io::duplex(1024 * 1024);
            server.accept(Box::new(served), caller);
            let config = Arc::clone(&config);
            Box::pin(async move {
                let (stream, _) = tls::connect(config, client, LIMIT)
                    .await
                    .map_err(io::Error::other)?;
                Ok(Box::new(stream) as Box<dyn Stream>)
            })
        });
        let options = ConnectOptions {
            retries: 0,
            ..ConnectOptions::default()
        };
        let hook = Arc::new(|_: SessionError| {});
        let address = SocketAddr::new(peer(1), 4002);
        let (session, connected) = Session::connect(address, options, hook, dial);
        connected.await.expect("the session opens");
        Socket(session)
    }

    /// The caller is not banned: a new socket opens and a post on it is taken.
    async fn is_welcome(&self) {
        assert_eq!(self.server.ban_reason(self.caller), None);
        self.node.pool_is_busy(false);
        let taken = self.dial().await.post(99).await;
        assert_eq!(taken.expect("answered on a new socket").len(), 1);
    }
}

/// One socket of the caller.
struct Socket(Session);

impl Socket {
    async fn ask(&self, route: RouteId, payload: Vec<u8>) -> Result<Vec<u8>, SessionError> {
        let most = limits::MAX_MESSAGE_BYTES;
        self.0.request(route, payload, LIMIT, most).await
    }

    /// Post one transaction of the byte `n`: the ids the node took.
    async fn post(&self, n: u8) -> Result<Vec<String>, SessionError> {
        let payload = post_transactions_encode_request(&PostTransactionsInput {
            transactions: vec![vec![n; 200]],
            headers: headers(),
        });
        let answer = self.ask(RouteId::PostTransactions, payload).await?;
        Ok(post_transactions_decode_response(&answer).expect("a post's answer"))
    }

    /// Ask for the pool: its size and how many transactions came.
    async fn pool(&self) -> Result<(u32, usize), SessionError> {
        let payload = get_unconfirmed_transactions_encode_request(&UnconfirmedRequestInput {
            count_only: None,
            exclude: Vec::new(),
            headers: headers(),
        });
        let answer = self
            .ask(RouteId::GetUnconfirmedTransactions, payload)
            .await?;
        let listing = get_unconfirmed_transactions_decode_response(&answer).expect("a listing");
        let size = listing.message.pool_size.expect("the pool's size");
        Ok((size, listing.transactions.len()))
    }

    /// Requests the pool has no part in: the status and two blocks.
    async fn other_requests(&self) {
        self.ask(RouteId::GetStatus, status_request(VERSION))
            .await
            .expect("a status");
        let blocks = ClientRequest::GetBlocks {
            last_block_height: NonZeroU32::new(1).unwrap(),
            block_limit: BlockLimit::new(2).unwrap(),
            headers_only: false,
        };
        let payload = blocks.encode(&Headers::new(VERSION, 4002).unwrap());
        self.ask(RouteId::GetBlocks, payload).await.expect("blocks");
    }
}

fn headers() -> Option<WireHeaders> {
    Some(WireHeaders {
        version: Some(VERSION.to_owned()),
        port: Some(4002),
        ..WireHeaders::default()
    })
}

/// `ms` after `start`.
async fn at(start: Instant, ms: u64) {
    sleep_until(start + Duration::from_millis(ms)).await;
}

// ---- the answers ------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_peer_is_told_that_a_busy_pool_took_none_and_lists_none_and_keeps_its_socket() {
    let bench = bench(peer(2)).await;
    let socket = bench.dial().await;
    bench.node.pool_is_busy(true);
    let taken = socket.post(1).await.expect("a post is answered");
    assert!(taken.is_empty(), "none was taken: {taken:?}");
    let listed = socket.pool().await.expect("a request is answered");
    assert_eq!(listed, (3, 0), "the pool's true size, and none of it");
    assert!(bench.node.posted().is_empty());
    // The pool takes work again, and the same socket is served.
    bench.node.pool_is_busy(false);
    assert_eq!(socket.post(1).await.expect("answered").len(), 1);
    assert_eq!(socket.pool().await.expect("answered"), (3, 3));
    assert_eq!(bench.server.sessions_of(bench.caller).len(), 1);
    assert_eq!(bench.server.ban_reason(bench.caller), None);
}

/// An empty list would be read as an empty pool, and the block would be empty.
#[tokio::test(start_paused = true)]
async fn the_forgers_request_and_post_fail_on_a_busy_pool() {
    let bench = bench(FORGER).await;
    let served = bench.dial().await.pool().await;
    assert_eq!(served.expect("served while there is room"), (3, 3));
    bench.node.pool_is_busy(true);
    let refused = bench.dial().await.pool().await;
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(bench.node.collations(), [true, true], "both were validated");
    let refused = bench.dial().await.post(1).await;
    assert!(refused.is_err(), "{refused:?}");
}

/// "Busy" passes, "stopped" does not: a stopped node still ends the socket at the first request
/// or post, with the reason its close bans the caller for.
#[tokio::test(start_paused = true)]
async fn a_stopped_node_is_not_answered_as_a_busy_one() {
    for post in [false, true] {
        let bench = bench(peer(2)).await;
        bench.node.pool_has_stopped();
        let socket = bench.dial().await;
        let failed = if post {
            socket.post(1).await.is_err()
        } else {
            socket.pool().await.is_err()
        };
        assert!(failed, "post {post}");
        // The close is noted by a task of the server.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(
            bench.server.ban_reason(bench.caller).as_deref(),
            Some("An internal server error occurred"),
            "post {post}"
        );
    }
}

// ---- how long a socket lives on them ----------------------------------------------------------

/// The most posts the server takes from one address, 25 a second, for 55 seconds: an honest sender
/// at the limit keeps its socket. One post the pool took sets the time back, so the next 55 seconds
/// are survived too.
#[tokio::test(start_paused = true)]
async fn posts_at_the_allowed_rate_keep_the_socket_and_one_that_was_taken_sets_the_time_back() {
    let bench = bench(peer(2)).await;
    let socket = bench.dial().await;
    for turn in 0..2 {
        bench.node.pool_is_busy(true);
        let start = Instant::now();
        for n in 0..55 * 25_u64 {
            at(start, n * 40).await;
            let taken = socket.post(1).await;
            assert!(taken.is_ok_and(|ids| ids.is_empty()), "turn {turn}, {n}");
        }
        // A second of its own, so that it is not the 26th post of one.
        at(start, 56_000).await;
        bench.node.pool_is_busy(false);
        assert_eq!(socket.post(1).await.expect("served").len(), 1);
        at(start, 57_500).await;
    }
}

/// A served request for the pool sets the time back as a served post does.
#[tokio::test(start_paused = true)]
async fn a_served_request_for_the_pool_sets_the_time_back() {
    let bench = bench(peer(2)).await;
    let socket = bench.dial().await;
    let start = Instant::now();
    for second in 0..110_u64 {
        at(start, second * 1_000).await;
        bench.node.pool_is_busy(second != 55);
        let listed = socket.pool().await;
        let count = if second == 55 { 3 } else { 0 };
        assert_eq!(listed.expect("answered"), (3, count), "second {second}");
    }
}

/// One post a second and never a served call: the socket ends when the minute is full, and the
/// status and the blocks asked in between do not keep it. The caller is not banned.
#[tokio::test(start_paused = true)]
async fn a_minute_of_busy_answers_ends_the_socket_whatever_else_it_asks_and_bans_no_one() {
    let bench = bench(peer(2)).await;
    let socket = bench.dial().await;
    bench.node.pool_is_busy(true);
    let start = Instant::now();
    for second in 0..59_u64 {
        at(start, second * 1_000).await;
        let taken = socket.post(1).await;
        assert!(taken.is_ok_and(|ids| ids.is_empty()), "second {second}");
        if second % 5 == 0 {
            socket.other_requests().await;
        }
    }
    at(start, 61_000).await;
    let ended = socket.post(1).await;
    assert!(ended.is_err(), "the minute is full: {ended:?}");
    bench.is_welcome().await;
}

/// A slow caller is not ended by the time alone: a post every ten seconds is under the count at the
/// minute, and the tenth ends the socket.
#[tokio::test(start_paused = true)]
async fn the_minute_alone_ends_no_socket_before_the_tenth_post() {
    let bench = bench(peer(2)).await;
    let socket = bench.dial().await;
    bench.node.pool_is_busy(true);
    let start = Instant::now();
    for n in 0..9_u64 {
        at(start, n * 10_000).await;
        let taken = socket.post(1).await;
        assert!(taken.is_ok_and(|ids| ids.is_empty()), "post {}", n + 1);
    }
    at(start, 90_000).await;
    let ended = socket.post(1).await;
    assert!(ended.is_err(), "the tenth: {ended:?}");
    bench.is_welcome().await;
}

/// The same for the requests for the pool, of which there must be thirty.
#[tokio::test(start_paused = true)]
async fn the_minute_alone_ends_no_socket_before_the_thirtieth_request() {
    let bench = bench(peer(2)).await;
    let socket = bench.dial().await;
    bench.node.pool_is_busy(true);
    let start = Instant::now();
    for n in 0..29_u64 {
        at(start, n * 4_000).await;
        let listed = socket.pool().await.expect("answered");
        assert_eq!(listed, (3, 0), "request {}", n + 1);
    }
    at(start, 116_000).await;
    let ended = socket.pool().await;
    assert!(ended.is_err(), "the thirtieth: {ended:?}");
    bench.is_welcome().await;
}

//! The bytes a node has received and is not done with: what the unfinished messages and the
//! unanswered requests of all sockets hold together, who waits when that is over the budget, whose
//! socket ends, and that every way out of a message gives its bytes back. A message over its
//! route's limit ends its socket as soon as its first bytes name the route.
//!
//! The tests run on tokio's paused clock over in-memory connections with small pipes: what a peer
//! has written, the server has read, but for a pipe's room.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::connector::Connector;
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::node_services::QueueState;
use heartwood_p2p::scoring::Scoring;
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::session::SessionEnd;
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::transactions::{
    PostTransactionsInput, post_transactions_encode_request,
};
use heartwood_p2p_wire::limits;
use heartwood_p2p_wire::messages::Proto;
use heartwood_p2p_wire::messages::blocks::PostBlockRequest;
use heartwood_p2p_wire::nes::{Kind, Message};
use server_support::*;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const MIB: usize = 1024 * 1024;
/// The room of a connection's pipe.
const PIPE: usize = 16 * 1024;
/// Longer than any wait of a test.
const NEVER: Duration = Duration::from_secs(100_000);
/// The budget of the tests, for the strangers and for the known peers.
const BUDGET: usize = 8 * MIB;

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// Hold the node to `bytes` received from strangers, and as many from known peers.
fn limit(bench: &Bench, bytes: usize) {
    for known in [false, true] {
        bench.server.received(known).set_limit(bytes as u64);
    }
}

/// The bytes the node counts, of strangers and known peers.
fn held(bench: &Bench) -> u64 {
    bench.server.received(false).used() + bench.server.received(true).used()
}

/// A connected client from `ip` over a small pipe, its hello done.
async fn helloed(bench: &Bench, ip: IpAddr) -> Raw {
    helloed_over(bench, ip, PIPE).await
}

/// [`helloed`] over a pipe with room for `room` bytes.
async fn helloed_over(bench: &Bench, ip: IpAddr, room: usize) -> Raw {
    let (client, served) = tokio::io::duplex(room);
    bench.server.accept(Box::new(served), ip);
    let mut raw = Raw::open(client).await.unwrap();
    raw.hello().await;
    raw
}

/// A postBlock of a block of `size` bytes, as the client's frame.
fn block_post(id: u32, size: usize) -> Vec<u8> {
    let request = PostBlockRequest {
        block: Some(vec![7; size]),
        ..PostBlockRequest::default()
    };
    binary(&Message::request(id, RouteId::PostBlock, request.encode()))
}

/// A postTransactions of one transaction of `size` bytes: its payload.
fn transactions(size: usize) -> Vec<u8> {
    post_transactions_encode_request(&PostTransactionsInput {
        transactions: vec![vec![7; size]],
        ..PostTransactionsInput::default()
    })
}

/// Whether the server closed a socket of `ip`.
fn closed(bench: &Bench, ip: IpAddr) -> bool {
    let events = bench.fakes.events.events();
    events.iter().any(|(_, from, open)| *from == ip && !*open)
}

/// The node processes a block, or has done with it.
fn processing(bench: &Bench, running: bool) {
    bench.fakes.node.set_queue(QueueState {
        new_block: true,
        running,
    });
}

/// `count` strangers that each send a block of 4 MiB less its last byte as far as the server takes
/// it, and then hold their sockets open and send nothing.
async fn holders(bench: &Bench, count: u8) -> Vec<(IpAddr, Raw, usize)> {
    holders_of(bench, count, block_post(2, 4 * MIB)).await
}

/// [`holders`] of `message`.
async fn holders_of(bench: &Bench, count: u8, message: Vec<u8>) -> Vec<(IpAddr, Raw, usize)> {
    let message = Arc::new(message);
    let mut sending = Vec::new();
    for last in 100..100 + count {
        let mut raw = helloed(bench, peer(last)).await;
        let message = Arc::clone(&message);
        sending.push(tokio::spawn(async move {
            let part = &message[..message.len() - 1];
            let written = raw.write_while_taken(part, ms(500)).await;
            (peer(last), raw, written)
        }));
    }
    let mut holding = Vec::new();
    for sender in sending {
        holding.push(sender.await.unwrap());
    }
    holding
}

/// Send `message` whole from `ip` and read until the answer to request `id`; how long it took, or
/// `None` when the socket ended first.
async fn answered(mut raw: Raw, message: Arc<Vec<u8>>, id: u32) -> Option<(Raw, Duration)> {
    let start = Instant::now();
    let mut written = 0;
    while written < message.len() {
        // A peer whose bytes are not taken waits, as TCP does.
        let more = raw.write_while_taken(&message[written..], NEVER).await;
        if more == 0 {
            return None;
        }
        written += more;
    }
    loop {
        match raw.next().await {
            Sent::Binary(Message {
                kind: Kind::Request,
                id: answered,
                ..
            }) if answered == id => return Some((raw, Instant::now() - start)),
            Sent::Binary(_) => {}
            _ => return None,
        }
    }
}

/// Nobody was scored, reported or banned, `ips` least of all.
fn blameless(bench: &Bench, ips: impl IntoIterator<Item = IpAddr>) {
    assert_eq!(bench.fakes.peers.violations(), []);
    for ip in ips {
        assert_eq!(bench.server.ban_reason(ip), None, "{ip}");
    }
}

#[tokio::test(start_paused = true)]
async fn unfinished_messages_hold_no_more_than_the_node_budget() {
    let bench = Bench::new().await;
    limit(&bench, 2 * BUDGET);
    let holding = holders(&bench, 16).await;
    let open = holding.iter().filter(|(ip, ..)| !closed(&bench, *ip));
    let taken: usize = open.map(|(_, _, written)| written).sum();
    assert!(
        taken <= 3 * BUDGET,
        "{taken} bytes of unfinished messages, over the budget of {} and its reserve",
        2 * BUDGET
    );
}

#[tokio::test(start_paused = true)]
async fn requests_that_wait_for_a_block_are_counted_and_all_answered_after_it() {
    let bench = Bench::new().await;
    limit(&bench, BUDGET);
    processing(&bench, true);
    let mut raw = helloed(&bench, peer(2)).await;
    let mut posts = Vec::new();
    for id in 2..22 {
        let post = Message::request(id, RouteId::PostTransactions, transactions(MIB));
        posts.extend(binary(&post));
    }
    let taken = raw.write_while_taken(&posts, ms(500)).await;
    assert!(
        taken <= BUDGET,
        "{taken} bytes of requests that wait, over the budget of {BUDGET}"
    );
    // The block is done: the rest is read, and every post has its answer on the same socket.
    processing(&bench, false);
    let rest = raw.write_while_taken(&posts[taken..], ms(5_000)).await;
    assert_eq!(taken + rest, posts.len());
    let mut answers = 0;
    while answers < 20 {
        match timeout(ms(5_000), raw.next()).await.unwrap() {
            Sent::Binary(Message {
                kind: Kind::Request,
                ..
            }) => answers += 1,
            Sent::Binary(_) => {}
            other => panic!("{other:?}"),
        }
    }
    assert!(!closed(&bench, peer(2)));
    blameless(&bench, [peer(2)]);
    assert_eq!(held(&bench), 0);
}

#[tokio::test(start_paused = true)]
async fn a_message_over_its_routes_limit_ends_the_socket_before_it_is_whole() {
    let hello = || binary(&Message::client_hello(1));
    let cases = [
        (RouteId::GetStatus, MIB),
        (RouteId::GetUnconfirmedTransactions, MIB),
        (RouteId::PostTransactions, 2 * MIB),
        (RouteId::PostBlock, 6 * MIB),
        (RouteId::GetSlotNumber, 2 * MIB),
    ];
    for ip in [peer(2), FORGER] {
        for (route, size) in cases {
            let whole = binary(&Message::request(2, route, vec![7; size]));
            let part = whole[..64 * 1024].to_vec();
            let (one, two) = (Fakes::new(), Fakes::new());
            let end = session_end(&one, ip, &[hello(), whole]).await;
            assert!(matches!(end, SessionEnd::Terminated { .. }), "{end:?}");
            assert_eq!(session_end(&two, ip, &[hello(), part]).await, end);
            assert_eq!(one.peers.calls(), two.peers.calls());
        }
        // The same bytes as a text message are no request: they close it as text that is not UTF-8.
        let text = Message::request(2, RouteId::GetStatus, vec![7; MIB]);
        let text = frame(0x81, &text.encode().unwrap());
        let end = session_end(&Fakes::new(), ip, &[hello(), text]).await;
        assert_eq!(end, SessionEnd::Closed);
        // In fragments: the first names the route and is within its limit, the second is not.
        let message = Message::request(2, RouteId::GetStatus, vec![7; MIB]);
        let message = message.encode().unwrap();
        let first = frame(0x02, &message[..200]);
        let second = frame(0x80, &message[200..])[..1024].to_vec();
        let whole = binary(&Message::request(2, RouteId::GetStatus, vec![7; MIB]));
        let (one, two) = (Fakes::new(), Fakes::new());
        let end = session_end(&one, ip, &[hello(), whole]).await;
        assert_eq!(session_end(&two, ip, &[hello(), first, second]).await, end);
    }
}

#[tokio::test(start_paused = true)]
async fn a_message_at_its_routes_limit_is_read_to_its_end() {
    let bench = Bench::new().await;
    let most = limits::transactions_limit(40, limits::DEFAULT_MAX_TRANSACTION_BYTES);
    let payload = transactions(most - (transactions(MIB).len() - MIB));
    assert_eq!(payload.len(), most);
    let message = binary(&Message::request(2, RouteId::PostTransactions, payload));
    let raw = helloed(&bench, peer(2)).await;
    assert!(answered(raw, Arc::new(message), 2).await.is_some());
    // One byte more is refused.
    let payload = transactions(most + 1 - (transactions(MIB).len() - MIB));
    let message = binary(&Message::request(2, RouteId::PostTransactions, payload));
    let raw = helloed(&bench, peer(3)).await;
    assert!(answered(raw, Arc::new(message), 2).await.is_none());
}

#[tokio::test(start_paused = true)]
async fn half_messages_that_hold_the_budget_do_not_keep_another_from_finishing() {
    let bench = Bench::new().await;
    limit(&bench, 4 * BUDGET);
    let holding = holders(&bench, 24).await;
    let block = Arc::new(block_post(2, 4 * MIB));
    // A small request is answered at once.
    let status = binary(&Message::request(
        2,
        RouteId::GetStatus,
        status_request(VERSION),
    ));
    let raw = helloed(&bench, peer(2)).await;
    let (raw, took) = answered(raw, Arc::new(status), 2).await.unwrap();
    assert!(took < ms(100), "{took:?}");
    let sent = answered(raw, block, 2);
    let (_raw, took) = timeout(ms(30_000), sent).await.unwrap().unwrap();
    assert!(took <= ms(15_000), "{took:?}");
    blameless(&bench, holding.iter().map(|(ip, ..)| *ip));
}

/// A stranger that holds a message as [`holders`] do, over a new socket each time one ends.
fn holds_for_ever(bench: &Arc<Bench>, ip: IpAddr) -> JoinHandle<()> {
    let bench = Arc::clone(bench);
    tokio::spawn(async move {
        let message = block_post(2, 4 * MIB);
        loop {
            let mut raw = helloed(&bench, ip).await;
            let mut written = 0;
            while written < message.len() - 1 {
                let part = &message[written..message.len() - 1];
                match raw.write_while_taken(part, ms(1_000)).await {
                    0 if closed_now(&bench, ip) => break,
                    more => written += more,
                }
                sleep(ms(1)).await;
            }
            while !closed_now(&bench, ip) {
                sleep(ms(100)).await;
            }
        }
    })
}

/// Whether no socket of `ip` is open.
fn closed_now(bench: &Bench, ip: IpAddr) -> bool {
    bench.server.sessions_of(ip).is_empty()
}

#[tokio::test(start_paused = true)]
async fn a_peer_finishes_among_strangers_that_come_back_with_new_half_messages() {
    let bench = Arc::new(Bench::new().await);
    limit(&bench, 4 * BUDGET);
    let strangers: Vec<_> = (100..124)
        .map(|last| holds_for_ever(&bench, peer(last)))
        .collect();
    sleep(ms(20_000)).await;
    let mut raw = helloed(&bench, peer(2)).await;
    for id in 2..7 {
        let sent = answered(raw, Arc::new(block_post(id, 4 * MIB)), id);
        let (kept, took) = timeout(ms(120_000), sent).await.unwrap().unwrap();
        assert!(took <= ms(60_000), "post {id} took {took:?}");
        raw = kept;
        sleep(ms(2_000)).await;
    }
    assert!(!closed(&bench, peer(2)));
    blameless(&bench, [peer(2)]);
    strangers.iter().for_each(JoinHandle::abort);
}

/// A stranger that sends the `first` bytes of a block of 4 MiB at once, as far as the server and a
/// pipe of 1 MiB take them, and 72 KiB of the rest every 4 s, over a new socket each time one ends.
/// It makes a request before, and when `busy`, that has no answer yet, so that the heartbeat never
/// finds it idle.
fn trickles_for_ever(bench: &Arc<Bench>, ip: IpAddr, first: usize) -> JoinHandle<()> {
    let bench = Arc::clone(bench);
    tokio::spawn(async move {
        let message = block_post(2, 4 * MIB);
        let peers = Message::request(3, RouteId::GetPeers, status_request(VERSION));
        loop {
            let mut raw = helloed_over(&bench, ip, MIB).await;
            raw.bytes(&binary(&peers)).await;
            let mut written = raw.write_while_taken(&message[..first], ms(500)).await;
            while !closed_now(&bench, ip) {
                sleep(ms(4_000)).await;
                let end = (written + 72 * 1024).min(message.len() - 1);
                let more = &message[written..end];
                written += raw.write_while_taken(more, ms(100)).await;
            }
        }
    })
}

/// How long a post of 4 MiB takes that begins after `count` strangers with [`trickles_for_ever`],
/// under a budget of 64 MiB.
async fn post_among_trickles(count: u8, first: usize, busy: bool) -> Duration {
    let bench = Arc::new(Bench::new().await);
    limit(&bench, 8 * BUDGET);
    if busy {
        let never = StubAnswer::After(NEVER, Vec::new());
        bench.fakes.handlers.answer(RouteId::GetPeers, never);
    }
    let strangers: Vec<_> = (100..100 + count)
        .map(|last| trickles_for_ever(&bench, peer(last), first))
        .collect();
    sleep(ms(2_000)).await;
    let raw = helloed(&bench, peer(2)).await;
    let status = Message::request(2, RouteId::GetStatus, status_request(VERSION));
    let (raw, _) = answered(raw, Arc::new(binary(&status)), 2).await.unwrap();
    let sent = answered(raw, Arc::new(block_post(3, 4 * MIB)), 3);
    let (_raw, took) = timeout(NEVER, sent).await.unwrap().unwrap();
    assert!(!closed(&bench, peer(2)));
    blameless(&bench, [peer(2)]);
    strangers.iter().for_each(JoinHandle::abort);
    took
}

/// The strangers of the two tests below, and the longest wait of the post among them. At least
/// three of their messages have the turn at once: the reserve is 16 MiB, less the 64 KiB that each
/// of the 48 sockets may read beyond the budget, and a message with a turn misses 3.5 MiB at most.
/// Each turn takes 10 s and the second in which the node looks: 46 of the 48 are gone after 16
/// turns, and the post has the 17th.
const TRICKLES: u8 = 48;
const AMONG_TRICKLES: Duration = Duration::from_secs(17 * 11);

#[tokio::test(start_paused = true)]
async fn a_peer_finishes_among_strangers_that_send_just_enough_to_be_read() {
    let took = post_among_trickles(TRICKLES, 3 * MIB / 2, false).await;
    assert!(took <= AMONG_TRICKLES, "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn a_peer_finishes_among_strangers_that_send_just_enough_and_wait_for_an_answer() {
    let took = post_among_trickles(TRICKLES, 3 * MIB / 2, true).await;
    assert!(took <= AMONG_TRICKLES, "{took:?}");
}

/// 16 strangers that hold `message` under a budget of 16 MiB: what the node takes of it, and how
/// soon a post of 4 MiB is answered after them.
async fn without_a_route(message: Vec<u8>) {
    let bench = Bench::new().await;
    limit(&bench, 2 * BUDGET);
    let holding = holders_of(&bench, 16, message).await;
    let open = holding.iter().filter(|(ip, ..)| !closed(&bench, *ip));
    let taken: usize = open.map(|(_, _, written)| written).sum();
    let raw = helloed(&bench, peer(2)).await;
    let sent = answered(raw, Arc::new(block_post(2, 4 * MIB)), 2);
    let (_raw, took) = timeout(NEVER, sent).await.unwrap().unwrap();
    assert!(taken <= 3 * BUDGET, "{taken} bytes");
    assert!(took <= ms(2_000), "{took:?}");
    blameless(&bench, holding.iter().map(|(ip, ..)| *ip));
}

#[tokio::test(start_paused = true)]
async fn text_messages_hold_no_more_than_the_budget_and_have_no_turn() {
    without_a_route(frame(0x81, &vec![b'a'; 4 * MIB])).await;
}

#[tokio::test(start_paused = true)]
async fn requests_that_name_no_route_have_no_turn() {
    let mut message = Message::request(2, RouteId::PostBlock, vec![7; 4 * MIB]);
    message.path = "p2p.peer.unknown".to_owned();
    without_a_route(binary(&message)).await;
}

#[tokio::test(start_paused = true)]
async fn many_peers_that_post_a_full_block_at_once_are_all_answered_and_none_is_ended() {
    let bench = Bench::new().await;
    limit(&bench, BUDGET);
    // The node processes the first copy for 3 s: the others wait whole until it is done.
    processing(&bench, true);
    let block = Arc::new(block_post(2, 4 * MIB));
    let mut posts = Vec::new();
    for last in 2..34 {
        let raw = helloed(&bench, peer(last)).await;
        posts.push(tokio::spawn(answered(raw, Arc::clone(&block), 2)));
    }
    sleep(ms(3_000)).await;
    processing(&bench, false);
    let mut open = Vec::new();
    for (post, last) in posts.into_iter().zip(2..) {
        let done = timeout(ms(30_000), post).await.unwrap().unwrap();
        assert!(done.is_some(), "the socket of {} ended", peer(last));
        open.push(done);
    }
    assert!((2..34).all(|last| !closed(&bench, peer(last))));
    blameless(&bench, (2..34).map(peer));
    assert_eq!(held(&bench), 0);
}

#[tokio::test(start_paused = true)]
async fn the_forger_and_the_known_peers_have_room_that_strangers_cannot_use() {
    let bench = Bench::new().await;
    limit(&bench, BUDGET);
    let known = peer(3);
    bench.fakes.peers.trust(known);
    let _holding = holders(&bench, 16).await;
    for ip in [FORGER, known] {
        let raw = helloed(&bench, ip).await;
        let block = Arc::new(block_post(2, 4 * MIB));
        let (_raw, took) = answered(raw, block, 2).await.unwrap();
        assert!(took < ms(100), "{ip} took {took:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_socket_ended_for_its_unfinished_message_is_neither_banned_nor_scored() {
    let bench = Bench::new().await;
    // Synced long ago: a socket that closes with no request made is banned otherwise.
    let long_ago = START_MS - 600_000;
    bench.fakes.node.set_first_synced(Some(long_ago));
    limit(&bench, BUDGET);
    let holding = holders(&bench, 16).await;
    // Somebody waits for the room.
    let raw = helloed(&bench, peer(2)).await;
    let waits = tokio::spawn(answered(raw, Arc::new(block_post(2, 4 * MIB)), 2));
    sleep(ms(7_000)).await;
    let ended = holding.iter().filter(|(ip, ..)| closed(&bench, *ip));
    assert!(ended.count() > 0, "no holder was ended");
    assert!(waits.await.unwrap().is_some());
    blameless(&bench, holding.iter().map(|(ip, ..)| *ip));
}

/// Three strangers whose posts of 4 MiB are answered after 90 s, which hold more than the budget
/// until then, and a fourth whose first request, a post of 1 MiB, the node does not read meanwhile.
async fn kept_waiting(bench: &Bench) -> impl Future<Output = Option<(Raw, Duration)>> + use<> {
    // Synced long ago: a socket that closes with no request made is banned otherwise.
    let long_ago = START_MS - 600_000;
    bench.fakes.node.set_first_synced(Some(long_ago));
    limit(bench, BUDGET);
    let slow = StubAnswer::After(ms(90_000), Vec::new());
    bench.fakes.handlers.answer(RouteId::PostBlock, slow);
    for last in 3..6 {
        let raw = helloed(bench, peer(last)).await;
        tokio::spawn(answered(raw, Arc::new(block_post(2, 4 * MIB)), 2));
    }
    sleep(ms(100)).await;
    let raw = helloed(bench, peer(2)).await;
    let post = Message::request(2, RouteId::PostTransactions, transactions(MIB));
    answered(raw, Arc::new(binary(&post)), 2)
}

#[tokio::test(start_paused = true)]
async fn a_peer_the_node_does_not_read_is_not_closed_as_idle_or_for_making_no_request() {
    let bench = Bench::new().await;
    let post = kept_waiting(&bench).await;
    let (_raw, took) = post.await.expect("the socket stays open");
    assert!(took > ms(80_000), "the node read on: {took:?}");
    assert!(!closed(&bench, peer(2)));
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_gives_up_a_message_the_node_does_not_read_is_not_banned() {
    let bench = Bench::new().await;
    let post = kept_waiting(&bench).await;
    assert!(timeout(ms(12_000), post).await.is_err());
    // The node sees the end when it reads the socket again.
    sleep(ms(90_000)).await;
    assert!(closed(&bench, peer(2)));
    blameless(&bench, [peer(2)]);
}

#[tokio::test(start_paused = true)]
async fn a_peer_the_node_does_not_read_can_be_closed_to_make_room_and_is_not_banned() {
    let bench = Bench::with(ServerOptions {
        max_inbound_connections: 5,
        reserved_inbound_connections: 1,
        ..options()
    })
    .await;
    let post = tokio::spawn(kept_waiting(&bench).await);
    sleep(ms(1_000)).await;
    let before = held(&bench);
    let newcomer = IpAddr::from([198, 51, 100, 1]);
    assert!(bench.raw(newcomer).await.is_some(), "it finds room");
    assert!(post.await.unwrap().is_none(), "the newest socket ended");
    blameless(&bench, [peer(2)]);
    assert!(held(&bench) + 512 * 1024 < before, "its bytes came back");
}

/// Eight strangers whose posts of transactions are answered after `until`, and which hold more than
/// the budget until then: no large message of another stranger is read meanwhile. They have it after
/// 0.1 s.
async fn full_until(bench: &Bench, until: Duration) {
    // Synced long ago: a socket that closes with no request made is banned otherwise.
    let long_ago = START_MS - 600_000;
    bench.fakes.node.set_first_synced(Some(long_ago));
    limit(bench, BUDGET);
    let slow = StubAnswer::After(until, Vec::new());
    (bench.fakes.handlers).answer(RouteId::PostTransactions, slow);
    let post = Message::request(2, RouteId::PostTransactions, transactions(1_200 * 1024));
    let post = Arc::new(binary(&post));
    for last in 10..18 {
        let raw = helloed(bench, peer(last)).await;
        tokio::spawn(answered(raw, Arc::clone(&post), 2));
    }
    sleep(ms(100)).await;
}

/// The payload of a post of a block of `size` bytes.
fn block_payload(size: usize) -> Vec<u8> {
    let request = PostBlockRequest {
        block: Some(vec![7; size]),
        ..PostBlockRequest::default()
    };
    request.encode()
}

/// A post of a block of `size` bytes from `client`, the node's own, given up after `wait`.
async fn posted(client: &Connector, size: usize, wait: Duration) -> Result<(), SessionError> {
    let (server, payload) = (SocketAddr::new(peer(1), 4002), block_payload(size));
    let answer = client.emit(server, RouteId::PostBlock, payload, wait, 0);
    answer.await.map(|_| ())
}

/// When a peer's post of 1 MiB begins and when the node reads it, in ms after the server's start,
/// from which its heartbeats of 15 s count: waits of 12, 50 and 200 s, and waits that begin with a
/// heartbeat's answer behind the post and end shortly before the next heartbeat.
const WAITS: [(u64, u64); 6] = [
    (100, 12_100),
    (100, 50_100),
    (100, 200_100),
    (14_900, 29_500),
    (14_900, 59_500),
    (14_900, 209_500),
];

#[tokio::test(start_paused = true)]
async fn a_peer_kept_waiting_is_answered_and_keeps_its_socket() {
    for (from, until) in WAITS {
        let bench = Bench::new().await;
        full_until(&bench, ms(until)).await;
        sleep(ms(from - 100)).await;
        let client = Connector::with_dial(bench.dial(peer(2)));
        let (start, wait) = (Instant::now(), ms(until - from));
        let answer = posted(&client, MIB, NEVER).await;
        assert_eq!(answer, Ok(()), "kept waiting for {wait:?}");
        assert!(start.elapsed() + ms(200) > wait, "the node read on");
        sleep(ms(100_000)).await;
        assert!(!closed(&bench, peer(2)), "kept waiting for {wait:?}");
        assert_eq!(posted(&client, 1024, ms(10_000)).await, Ok(()));
        blameless(&bench, [peer(2)]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_gave_up_its_message_while_kept_waiting_is_not_banned() {
    for (from, until) in WAITS {
        for again in [false, true] {
            let bench = Bench::new().await;
            full_until(&bench, ms(until)).await;
            sleep(ms(from - 100)).await;
            let client = Connector::with_dial(bench.dial(peer(2)));
            // As a relay posts: it waits 10 s for the answer.
            let gave_up = posted(&client, MIB, ms(10_000)).await;
            assert_eq!(gave_up, Err(SessionError::Timeout));
            if again {
                let _ = posted(&client, MIB, ms(10_000)).await;
            }
            sleep(ms(until)).await;
            blameless(&bench, [peer(2)]);
            // It answers late, for which the client ends the connection; the next one serves it.
            assert_eq!(
                bench.fakes.handlers.requests().len(),
                9 + usize::from(again)
            );
            assert_eq!(posted(&client, MIB, ms(10_000)).await, Ok(()));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_left_while_kept_waiting_and_came_back_is_answered() {
    for (from, until) in WAITS {
        let bench = Bench::new().await;
        full_until(&bench, ms(until)).await;
        sleep(ms(from - 100)).await;
        let client = Connector::with_dial(bench.dial(peer(2)));
        let gave_up = posted(&client, MIB, ms(10_000)).await;
        assert_eq!(gave_up, Err(SessionError::Timeout));
        client.disconnect(peer(1));
        assert_eq!(posted(&client, MIB, NEVER).await, Ok(()));
        sleep(ms(100_000)).await;
        blameless(&bench, [peer(2)]);
        assert_eq!(bench.server.sessions_of(peer(2)).len(), 1);
    }
}

/// A peer that the node keeps waiting from 0.1 s to 50.1 s, for three heartbeats, and that sends
/// `pings` behind its message; whether its socket ended by 55 s.
async fn pings_behind(bench: &Bench, pings: usize) -> (Raw, bool) {
    full_until(bench, ms(50_100)).await;
    let mut raw = helloed_over(bench, peer(2), 4 * MIB).await;
    let mut sent = block_post(2, MIB);
    for id in 3..3 + pings {
        sent.extend(binary(&Message::ping(u32::try_from(id).unwrap())));
    }
    raw.bytes(&sent).await;
    sleep(ms(54_900)).await;
    (raw, closed(bench, peer(2)))
}

#[tokio::test(start_paused = true)]
async fn a_peer_kept_waiting_may_send_no_more_pings_than_it_was_asked_for() {
    // The first ping is in its time, and the three heartbeats of the wait excuse three more.
    let bench = Bench::new().await;
    let (mut raw, ended) = pings_behind(&bench, 4).await;
    assert!(!ended);
    blameless(&bench, [peer(2)]);
    // They are used up: the next two at once are too many, as at any other time.
    let two = [binary(&Message::ping(20)), binary(&Message::ping(21))];
    raw.bytes(&two.concat()).await;
    sleep(ms(10)).await;
    let limit = Some("Exceeded ping limit".to_owned());
    assert_eq!(bench.server.ban_reason(peer(2)), limit);
    // One more behind the message.
    let bench = Bench::new().await;
    assert!(pings_behind(&bench, 5).await.1);
    assert_eq!(bench.server.ban_reason(peer(2)), limit);
}

#[tokio::test(start_paused = true)]
async fn pings_that_come_too_fast_end_the_socket_without_a_wait_and_long_after_one() {
    let limit = Some("Exceeded ping limit".to_owned());
    let two = [binary(&Message::ping(20)), binary(&Message::ping(21))].concat();
    let bench = Bench::new().await;
    let mut raw = helloed(&bench, peer(2)).await;
    raw.bytes(&two).await;
    sleep(ms(10)).await;
    assert_eq!(bench.server.ban_reason(peer(2)), limit);
    let bench = Bench::new().await;
    let (mut raw, ended) = pings_behind(&bench, 1).await;
    assert!(!ended);
    for id in 5..8 {
        sleep(ms(15_000)).await;
        raw.bytes(&binary(&Message::ping(id))).await;
    }
    sleep(ms(5_000)).await;
    raw.bytes(&two).await;
    sleep(ms(10)).await;
    assert_eq!(bench.server.ban_reason(peer(2)), limit);
}

/// The blocks of a peer, one every 8 s, of which the node does not read the first, of 1 MiB, before
/// `until`: each post's result, and the peer's score.
async fn blocks_behind(until: u64, wait: Duration) -> (Vec<Result<(), SessionError>>, u32) {
    let scoring = Arc::new(Scoring::default());
    let bench = Bench::scored(options(), Arc::clone(&scoring)).await;
    full_until(&bench, ms(until)).await;
    let client = Connector::with_dial(bench.dial(peer(2)));
    let mut posts = Vec::new();
    for at in (0..until).step_by(8_000) {
        let (client, size) = (client.clone(), if at == 0 { MIB } else { 10 * 1024 });
        posts.push(tokio::spawn(async move {
            sleep(ms(at)).await;
            posted(&client, size, wait).await
        }));
    }
    let mut answers = Vec::new();
    for post in posts {
        answers.push(post.await.unwrap());
    }
    sleep(ms(until)).await;
    blameless(&bench, [peer(2)]);
    (answers, scoring.score(peer(2), START_MS))
}

#[tokio::test(start_paused = true)]
async fn the_blocks_a_peer_posts_while_kept_waiting_are_not_over_the_rate_limit() {
    // As a relay posts, which has given up the first ones by then.
    for until in [12_000, 17_000, 25_000] {
        assert_eq!(blocks_behind(until, ms(10_000)).await.1, 0, "{until}");
    }
    for until in [12_000, 17_000, 25_000, 50_000, 200_000] {
        let (answers, score) = blocks_behind(until, NEVER).await;
        assert_eq!(answers, vec![Ok(()); answers.len()], "{until}");
        assert_eq!(score, 0, "{until}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_kept_waiting_is_held_to_the_rate_limit_and_refused_after_as_long() {
    let bench = Bench::new().await;
    full_until(&bench, ms(20_000)).await;
    let mut raw = helloed_over(&bench, peer(2), 4 * MIB).await;
    let mut sent = block_post(2, MIB);
    (3..103).for_each(|id| sent.extend(block_post(id, 1024)));
    raw.bytes(&sent).await;
    sleep(ms(20_000)).await;
    // Two posts in 2 s, as the limit allows, for the 20 s that the wait took.
    let handled = || bench.fakes.handlers.requests().len() - 8;
    for seconds in 1..20 {
        sleep(ms(1_000)).await;
        assert!(handled() <= 2 * (seconds / 2 + 1), "after {seconds} s");
        assert!(!closed(&bench, peer(2)), "after {seconds} s");
    }
    sleep(ms(3_000)).await;
    assert!(closed(&bench, peer(2)));
    assert!(handled() <= 24, "{}", handled());
    let refused = Some("Rate limit exceeded".to_owned());
    assert_eq!(bench.server.ban_reason(peer(2)), refused);
}

#[tokio::test(start_paused = true)]
async fn every_way_out_of_a_message_gives_its_bytes_back() {
    let bench = Bench::new().await;
    limit(&bench, BUDGET);
    let block = block_post(2, 2 * MIB);
    let half = &block[..MIB];
    let request = |route, payload| binary(&Message::request(2, route, payload));
    // Answered.
    let raw = helloed(&bench, peer(2)).await;
    let raw = answered(raw, Arc::new(block.clone()), 2).await;
    assert!(raw.is_some() && held(&bench) == 0);
    // Refused: over its route's limit, a route that is none, a body that does not decode.
    let refused = [
        request(RouteId::GetStatus, vec![7; MIB]),
        request(RouteId::PostBlock, vec![7; MIB]),
        frame(0x81, &vec![b'a'; MIB]),
    ];
    for (last, message) in (3..).zip(refused) {
        let raw = helloed(&bench, peer(last)).await;
        assert!(answered(raw, Arc::new(message), 2).await.is_none());
        sleep(ms(10)).await;
        assert_eq!(held(&bench), 0, "refused, {last}");
    }
    // The connection broke in the middle of a message.
    let mut raw = helloed(&bench, peer(7)).await;
    assert_eq!(raw.write_while_taken(half, ms(100)).await, half.len());
    sleep(ms(10)).await;
    assert!(held(&bench) >= (MIB - PIPE) as u64, "{}", held(&bench));
    drop(raw);
    sleep(ms(10)).await;
    assert_eq!(held(&bench), 0, "broken");
    // The heartbeat closed it, and the wait for its close frame ended.
    let mut raw = helloed(&bench, peer(8)).await;
    raw.write_while_taken(half, ms(100)).await;
    sleep(ms(70_000)).await;
    assert!(closed(&bench, peer(8)));
    assert_eq!(held(&bench), 0, "timed out");
    // The socket closed while its request waited: the bytes come back as the wait ends.
    processing(&bench, true);
    let mut raw = helloed(&bench, peer(9)).await;
    raw.write_while_taken(&block, ms(100)).await;
    sleep(ms(10)).await;
    drop(raw);
    sleep(ms(10)).await;
    assert!(held(&bench) >= 2 * MIB as u64);
    processing(&bench, false);
    sleep(ms(10)).await;
    assert_eq!(held(&bench), 0, "closed while it waited");
    // The holders of the whole budget, ended for one that waits, by the heartbeat and by the
    // node's stop.
    let holding = holders(&bench, 16).await;
    assert!(held(&bench) > BUDGET as u64);
    let (stop, stopped) = watch::channel(false);
    let server = Arc::clone(&bench.server);
    let serving = tokio::spawn(async move { server.serve(stopped).await });
    sleep(ms(7_000)).await;
    stop.send_replace(true);
    drop(holding);
    serving.await.unwrap();
    sleep(ms(10)).await;
    assert_eq!(held(&bench), 0, "stopped");
}

//! The connector against mock peers: one session per IP, the pause between sessions to one IP,
//! concurrent requests sharing a session, and the disconnects.
//!
//! The tests run on tokio's paused clock over the mock peers' in-memory connections, and over
//! those of the production server where its own rules meet the connector's.

mod chain_support;
mod peer_fakes;
mod server_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_p2p::connector::{Connector, RECONNECT_PAUSE};
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::monitor::CleanseOptions;
use heartwood_p2p::seams::{PeerAcceptor, PeerClient, PeerTransport};
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p::testing::{MockPeer, Reply, Script, ServedChain};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::{
    AcceptOptions, Communicator, MonitorParts, NetworkMonitor, Peer, PeerProcessor, PeerRepository,
    ProcessorParts, SharedPeer,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_primitives::Address;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

const LONG: Duration = Duration::from_secs(60);

type Answer = JoinHandle<(Result<Vec<u8>, SessionError>, Instant)>;

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, last))
}

/// A peer on 127.0.0.`last` that answers getStatus `answers` times with the answer's number.
async fn peer(last: u8, answers: u8) -> MockPeer {
    let script = (1..=answers).fold(Script::new(), |script, n| {
        script.on(RouteId::GetStatus, Reply::Payload(vec![n]))
    });
    MockPeer::scripted(ip(last), script).await.unwrap()
}

/// getStatus to `address` through the connector, in a task; the answer and when it came.
fn emit(connector: &Connector, address: SocketAddr) -> Answer {
    let connector = connector.clone();
    tokio::spawn(async move {
        let answer = connector
            .emit(address, RouteId::GetStatus, vec![1], LONG, 0)
            .await;
        (answer, Instant::now())
    })
}

async fn answer(answer: Answer) -> Result<Vec<u8>, SessionError> {
    answer.await.unwrap().0
}

#[tokio::test(start_paused = true)]
async fn one_session_per_ip_whatever_the_port() {
    let (a, b) = (peer(1, 2).await, peer(2, 1).await);
    let connector = Connector::with_dial(MockPeer::dial(&[&a, &b]));
    assert_eq!(answer(emit(&connector, a.address())).await, Ok(vec![1]));
    let other_port = SocketAddr::new(a.address().ip(), a.address().port().wrapping_add(1));
    assert_eq!(answer(emit(&connector, other_port)).await, Ok(vec![2]));
    assert_eq!(answer(emit(&connector, b.address())).await, Ok(vec![1]));
    assert_eq!((a.connections(), b.connections()), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn concurrent_requests_to_one_ip_share_its_session() {
    let a = peer(1, 6).await;
    let connector = Connector::with_dial(MockPeer::dial(&[&a]));
    assert_eq!(answer(emit(&connector, a.address())).await, Ok(vec![1]));
    let pending: Vec<_> = (0..5).map(|_| emit(&connector, a.address())).collect();
    let mut answers = Vec::new();
    for request in pending {
        answers.push(answer(request).await.unwrap()[0]);
    }
    answers.sort_unstable();
    assert_eq!(answers, [2, 3, 4, 5, 6]);
    assert_eq!(a.connections(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_request_while_the_session_is_created_fails_at_once() {
    // As in the reference, the second request finds the session that the first one is still
    // connecting, and sending on it fails.
    let a = peer(1, 2).await;
    let connector = Connector::with_dial(MockPeer::dial(&[&a]));
    let first = emit(&connector, a.address());
    let second = emit(&connector, a.address());
    assert_eq!(answer(first).await, Ok(vec![1]));
    assert_eq!(answer(second).await, Err(SessionError::Disconnect));
    assert_eq!(a.connections(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_new_session_to_an_ip_waits_10_s_after_the_last_one() {
    let a = peer(1, 3).await;
    let connector = Connector::with_dial(MockPeer::dial(&[&a]));
    let start = Instant::now();
    assert_eq!(answer(emit(&connector, a.address())).await, Ok(vec![1]));
    sleep(Duration::from_secs(2)).await;
    connector.disconnect(a.address().ip());
    let (again, at) = emit(&connector, a.address()).await.unwrap();
    assert_eq!((again, at - start), (Ok(vec![2]), RECONNECT_PAUSE));
    assert_eq!(a.connections(), 2);
    // Once 10 s have passed since the last one, a session is created at once.
    sleep(RECONNECT_PAUSE).await;
    connector.disconnect(a.address().ip());
    let created = Instant::now();
    let (third, at) = emit(&connector, a.address()).await.unwrap();
    assert_eq!((third, at - created), (Ok(vec![3]), Duration::ZERO));
}

#[tokio::test(start_paused = true)]
async fn disconnect_terminates_the_session_and_its_requests() {
    let a = MockPeer::scripted(ip(1), Script::new()).await.unwrap();
    let connector = Connector::with_dial(MockPeer::dial(&[&a]));
    let pending = emit(&connector, a.address());
    sleep(ms(10)).await;
    PeerTransport::disconnect(&connector, a.address().ip());
    assert_eq!(answer(pending).await, Err(SessionError::Disconnect));
    // Disconnecting an IP without a session does nothing.
    connector.disconnect(ip(9));
}

#[tokio::test(start_paused = true)]
async fn a_session_that_closed_is_opened_anew_by_the_next_request() {
    let script = Script::new()
        .on(RouteId::GetStatus, Reply::Close)
        .on(RouteId::GetStatus, Reply::Payload(vec![2]))
        .on(RouteId::GetStatus, Reply::Close)
        .on(RouteId::GetStatus, Reply::Payload(vec![3]));
    let a = MockPeer::scripted(ip(1), script).await.unwrap();
    let connector = Connector::with_dial(MockPeer::dial(&[&a]));
    assert_eq!(
        answer(emit(&connector, a.address())).await,
        Err(SessionError::Disconnect)
    );
    sleep(RECONNECT_PAUSE).await;
    assert_eq!(a.connections(), 1, "it does not reconnect by itself");
    assert_eq!(answer(emit(&connector, a.address())).await, Ok(vec![2]));
    assert_eq!(
        answer(emit(&connector, a.address())).await,
        Err(SessionError::Disconnect)
    );
    // Asked again at once, it waits for the rest of the 10 s.
    let start = Instant::now();
    let (third, at) = emit(&connector, a.address()).await.unwrap();
    assert_eq!((third, at - start), (Ok(vec![3]), RECONNECT_PAUSE));
    assert_eq!(a.connections(), 3);
}

/// `dial`, each of whose connections ends when `cut` is notified, as a router or a provider ends it.
fn cuttable(dial: Dial, cut: &Arc<Notify>) -> Dial {
    let cut = Arc::clone(cut);
    Arc::new(move |address| {
        let (opening, cut) = (dial(address), Arc::clone(&cut));
        Box::pin(async move {
            let mut served = opening.await?;
            let (client, mut line) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut line, &mut served) => {}
                    () = cut.notified() => {}
                }
            });
            Ok(Box::new(client) as Box<dyn Stream>)
        })
    })
}

#[tokio::test(start_paused = true)]
async fn a_healthy_peer_is_kept_after_one_broken_connection_however_long_it_is_not_asked() {
    // The server ends a session that asks nothing for 60 s after its hello and bans its address,
    // so a connection that is made again and then left alone would lose the peer.
    let mut lost = Vec::new();
    for quiet in [1, 9, 40, 59, 65, 70, 130] {
        let bench = server_support::Bench::new().await;
        let status = peer_fakes::status_of(&peer_fakes::block(10));
        let handlers = &bench.fakes.handlers;
        handlers.answer(RouteId::GetStatus, StubAnswer::Payload(status));
        let cut = Arc::new(Notify::new());
        let dial = cuttable(bench.dial(server_support::peer(9)), &cut);
        let fixture = peer_fakes::Fixture::over(
            Connector::with_dial(dial),
            Rules::new(100, 25),
            peer_fakes::chain_at(10),
            peer_fakes::options(),
        );
        let peer = peer_fakes::peer(1);
        fixture.repository.set(peer.clone());
        let client = Arc::new(fixture.communicator);
        let clock = fixture.clock;
        let acceptor = PeerProcessor::new(ProcessorParts {
            client: Arc::clone(&client),
            rules: Arc::clone(&fixture.rules),
            repository: Arc::clone(&fixture.repository),
            events: fixture.events.clone(),
            options: Arc::clone(&fixture.options),
            interfaces: Vec::new(),
            clock: clock.clone(),
        });
        let monitor = NetworkMonitor::new(MonitorParts {
            client,
            acceptor: Arc::new(acceptor),
            rules: fixture.rules,
            repository: Arc::clone(&fixture.repository),
            chain: fixture.chain,
            events: fixture.events,
            options: fixture.options,
            clock,
            sampler: Sampler::from_os().unwrap(),
            runtime: tokio::runtime::Handle::current(),
        });
        let forced = CleanseOptions {
            force_ping: true,
            ..CleanseOptions::default()
        };
        monitor.cleanse_peers(forced).await;
        assert!(fixture.repository.has(peer.ip()), "the peer answers");
        assert_eq!(handlers.requests().len(), 1);
        cut.notify_waiters();
        sleep(Duration::from_secs(quiet)).await;
        monitor.cleanse_peers(forced).await;
        if !fixture.repository.has(peer.ip()) || handlers.requests().len() != 2 {
            lost.push(quiet);
        }
    }
    assert_eq!(lost, [0; 0], "seconds after which the peer was lost");
}

/// A peer that is gone is not dialled again before 10 s have passed, and nothing of the node waits
/// for that: not the poll of the idle follower, which announces no block meanwhile, not the
/// announcement of a block to the other peers, and not the network state a forger asks for. It is
/// so when nobody else is left to ask, and the peer is asked again after the pause.
#[tokio::test(start_paused = true)]
async fn nothing_waits_out_the_pause_of_a_peer_that_is_gone() {
    let mut slow = Vec::new();
    // With no poll before it, the network state is asked for while the pause lasts.
    for (gone, alive, polls) in [(1, 0, 70), (2, 0, 70), (2, 1, 70), (1, 0, 0), (2, 1, 0)] {
        let mut peers = Vec::new();
        for n in 1..=gone + alive {
            let chain = ServedChain {
                blocks: (1..=10).map(peer_fakes::block).collect(),
                attestations: Vec::new(),
                peers: Vec::new(),
                empty_first_get_blocks: false,
            };
            peers.push(MockPeer::serving(ip(n), chain).await.unwrap());
        }
        let (cut, stopped) = (Arc::new(Notify::new()), Arc::new(AtomicBool::new(false)));
        let up = MockPeer::dial(&peers.iter().collect::<Vec<_>>());
        let (ending, down) = (cuttable(up.clone(), &cut), Arc::clone(&stopped));
        let (dial, dials) = timed(Arc::new(move |address: SocketAddr| {
            if address.ip() > ip(gone) {
                up(address)
            } else if down.load(Ordering::SeqCst) {
                MockPeer::dial(&[])(address)
            } else {
                ending(address)
            }
        }));
        let fixture = peer_fakes::Fixture::over(
            Connector::with_dial(dial),
            Rules::new(100, 25),
            peer_fakes::chain_at(10),
            peer_fakes::options(),
        );
        let repository = Arc::clone(&fixture.repository);
        for peer in &peers {
            let (ip, port) = (peer.address().ip(), peer.address().port());
            repository.set(SharedPeer::new(Peer::new(ip, port)));
        }
        let client = Arc::new(fixture.communicator);
        let acceptor = PeerProcessor::new(ProcessorParts {
            client: Arc::clone(&client),
            rules: Arc::clone(&fixture.rules),
            repository: Arc::clone(&fixture.repository),
            events: fixture.events.clone(),
            options: Arc::clone(&fixture.options),
            interfaces: Vec::new(),
            clock: fixture.clock.clone(),
        });
        let monitor = NetworkMonitor::new(MonitorParts {
            client,
            acceptor: Arc::new(acceptor),
            rules: fixture.rules,
            repository: fixture.repository,
            chain: fixture.chain,
            events: fixture.events,
            options: fixture.options,
            clock: fixture.clock,
            sampler: Sampler::from_os().unwrap(),
            runtime: tokio::runtime::Handle::current(),
        });
        let full = CleanseOptions {
            force_ping: true,
            ..CleanseOptions::default()
        };
        monitor.cleanse_peers(full).await;
        assert_eq!(repository.len(), peers.len(), "every peer answers");
        for peer in repository.peers() {
            // One that carries a validator: a forger's request asks it.
            peer.with(|peer| peer.validators = vec![Address::from_bytes([7; 32])]);
        }
        stopped.store(true, Ordering::SeqCst);
        cut.notify_waiters();
        let mut timed = |what, since: Instant| {
            if since.elapsed() > ms(100) {
                slow.push((what, gone, alive, since.elapsed()));
            }
        };
        // 35 s of the idle follower: a poll every 500 ms, and a block every 8 s.
        for tick in 0..polls {
            sleep(ms(500)).await;
            let start = Instant::now();
            let poll = monitor.download_blocks_from_height(10, 1, true, Some(ms(2_000)), true);
            assert!(poll.await.is_empty());
            timed("poll", start);
            if tick % 16 == 0 {
                let start = Instant::now();
                monitor.broadcast_block(&peer_fakes::block(10)).await;
                timed("announcement", start);
            }
        }
        let asked = dials.lock().unwrap().len();
        let least = if polls == 0 { 0 } else { 4 * usize::from(gone) };
        assert!(alive > 0 || asked >= least, "{asked} dials");
        sleep(ms(500)).await;
        let start = Instant::now();
        let state = CleanseOptions {
            quorum_only: true,
            leave_paused: true,
            ..CleanseOptions::PING_ALL
        };
        monitor.cleanse_peers(state).await;
        timed("network state", start);
        // Its ping goes on, and finds the peer gone.
        sleep(RECONNECT_PAUSE).await;
        assert_eq!(repository.len(), usize::from(alive));
        for peer in peers.iter().skip(usize::from(gone)) {
            let requests = peer.requests();
            let posts = (requests.iter()).filter(|(route, _)| *route == RouteId::PostBlock);
            assert_eq!(
                posts.count(),
                if polls == 0 { 0 } else { 5 },
                "every block reaches the peer that is there"
            );
        }
    }
    assert_eq!(slow, [], "what waited, with how many gone and there");
}

/// Requests that wait on a connection which ends fail a moment later than it: their errors are no
/// reason to end the connection made meanwhile, and nor are those of the requests that find it
/// still opening. The peer is there all the time.
#[tokio::test(start_paused = true)]
async fn errors_of_an_ended_session_do_not_end_the_one_made_after_it() {
    let mut late = Vec::new();
    let status = StubAnswer::Payload(peer_fakes::status_of(&peer_fakes::block(10)));
    // How long after its error each request is made again: one at once, or all a little later.
    for again in [[0, 500, 500, 500], [60; 4]] {
        let bench = server_support::Bench::new().await;
        let handlers = &bench.fakes.handlers;
        let cut = Arc::new(Notify::new());
        let (client, peer, _) = asking(&bench, &cut);
        handlers.answer(RouteId::GetStatus, status.clone());
        let ping = client.ping(&peer, LONG, false, true, false);
        assert!(ping.await.is_ok_and(|state| state.is_some()));
        sleep(RECONNECT_PAUSE).await;
        handlers.answer(RouteId::GetStatus, StubAnswer::After(LONG, Vec::new()));
        let asked = again.map(|again| {
            let (client, peer) = (Arc::clone(&client), peer.clone());
            tokio::spawn(async move {
                while client.ping(&peer, LONG, false, true, false).await.is_err() {
                    sleep(ms(again)).await;
                }
            })
        });
        sleep(ms(2_000)).await;
        assert_eq!(handlers.requests().len(), 5, "all wait on one connection");
        handlers.answer(RouteId::GetStatus, status.clone());
        cut.notify_waiters();
        let start = Instant::now();
        for asked in asked {
            let _ = tokio::time::timeout(LONG, asked).await;
        }
        let opened = (bench.fakes.events.events().iter())
            .filter(|(_, _, open)| *open)
            .count();
        if start.elapsed() > Duration::from_secs(1) || opened != 2 {
            late.push((again, start.elapsed(), opened));
        }
    }
    assert_eq!(late, [], "asked again after, answered after, connections");
}

/// A request that finds a session still waiting for its hello is not sent and fails at once: it
/// was not on that session, which goes on opening.
#[tokio::test(start_paused = true)]
async fn requests_that_find_a_session_still_opening_do_not_end_it() {
    let (gate, wait) = tokio::sync::watch::channel(false);
    let a = MockPeer::answering_with_held_hello(
        SocketAddr::new(ip(1), 0),
        Arc::new(|_, _| Reply::Payload(Vec::new())),
        vec![],
        wait,
    )
    .await
    .unwrap();
    let hello = Arc::new(|_| {
        Some(heartwood_p2p::handshake::HelloExchange {
            send: vec![1],
            check: Arc::new(|_| Ok(())),
            current: Arc::new(|| true),
        })
    });
    let fixture = peer_fakes::Fixture::over(
        Connector::over(MockPeer::dial(&[&a]), hello),
        Rules::new(100, 25),
        peer_fakes::chain_at(10),
        peer_fakes::options(),
    );
    let client = Arc::new(fixture.communicator);
    let peer = SharedPeer::new(Peer::new(a.address().ip(), a.address().port()));
    let first = (Arc::clone(&client), peer.clone());
    let first = tokio::spawn(async move { first.0.get_peers(&first.1, true).await });
    sleep(ms(50)).await;
    assert_eq!(a.connections(), 1);
    for _ in 0..3 {
        assert_eq!(client.get_peers(&peer, true).await, None);
    }
    gate.send(true).unwrap();
    assert_eq!(first.await.unwrap(), Some(Vec::new()));
    assert_eq!((a.connections(), a.requests().len()), (1, 1));
}

/// A peer that is removed loses its connection whatever its state, also one that is just opening;
/// and the errors of a connection's own requests end it.
#[tokio::test(start_paused = true)]
async fn a_removal_ends_a_session_that_is_opening_and_errors_end_their_own() {
    let bench = server_support::Bench::new().await;
    let handlers = &bench.fakes.handlers;
    let (client, peer, connector) = asking(&bench, &Arc::default());
    let start = Instant::now();
    let opening = (Arc::clone(&client), peer.clone());
    let opening = tokio::spawn(async move { opening.0.get_peers(&opening.1, true).await });
    sleep(ms(10)).await;
    client.remove_peer(peer.ip());
    assert_eq!(opening.await.unwrap(), None);
    assert_eq!(start.elapsed(), ms(10), "it does not open any more");
    sleep(RECONNECT_PAUSE).await;
    assert!(handlers.requests().is_empty());
    // Three requests that get no answer in their 5 s.
    assert_eq!(client.get_peers(&peer, true).await, Some(Vec::new()));
    handlers.answer(RouteId::GetPeers, StubAnswer::After(LONG, Vec::new()));
    let open = || {
        let events = bench.fakes.events.events();
        events.iter().filter(|(_, _, open)| *open).count() * 2 - events.len()
    };
    for left in [1, 1, 0] {
        assert_eq!(client.get_peers(&peer, true).await, None);
        sleep(ms(10)).await;
        assert_eq!(open(), left);
    }
    assert!(connector.last_error(peer.ip()).is_none());
}

/// The checks of a peer whose failure ends its connection: the monitor's ping of its peers, its
/// check of a claimed tip, and the ping of a candidate.
const CHECKS: [&str; 3] = ["peers", "claim", "candidate"];

/// A check whose request waits on a connection that ends fails a moment later than it: it is no
/// reason to end the connection made meanwhile, which another request of the node uses. The peer
/// is there all the time.
#[tokio::test(start_paused = true)]
async fn a_check_that_got_no_answer_does_not_end_the_connection_made_since() {
    let mut late = Vec::new();
    for check in CHECKS {
        let bench = server_support::Bench::new().await;
        let handlers = &bench.fakes.handlers;
        let cut = Arc::new(Notify::new());
        let node = Checking::over(slow_to_open(&bench, &cut));
        assert_eq!(node.client.get_peers(&node.peer, true).await, Some(vec![]));
        sleep(RECONNECT_PAUSE).await;
        handlers.answer(RouteId::GetStatus, StubAnswer::After(LONG, Vec::new()));
        let (client, peer) = (Arc::clone(&node.client), node.peer.clone());
        let asked = tokio::spawn(async move {
            while client.ping(&peer, LONG, false, true, false).await.is_err() {}
        });
        sleep(ms(50)).await;
        let checked = node.start(check);
        sleep(ms(2_000)).await;
        assert_eq!(handlers.requests().len(), 3, "both wait on one connection");
        let status = peer_fakes::status_of(&peer_fakes::block(10));
        handlers.answer(RouteId::GetStatus, StubAnswer::Payload(status));
        cut.notify_waiters();
        let start = Instant::now();
        let _ = tokio::time::timeout(LONG, asked).await;
        if start.elapsed() > Duration::from_secs(1) {
            late.push((check, start.elapsed()));
        }
        checked.await.unwrap();
        assert!(!node.repository.has(node.peer.ip()), "it is forgotten");
    }
    assert_eq!(
        late,
        [],
        "the check that failed, and when the peer answered"
    );
}

/// A check whose request gets no answer in its time ends the connection the request was on.
#[tokio::test(start_paused = true)]
async fn a_check_that_got_no_answer_ends_its_own_connection() {
    for check in CHECKS {
        let bench = server_support::Bench::new().await;
        let node = Checking::over(slow_to_open(&bench, &Arc::default()));
        let silent = StubAnswer::After(LONG, Vec::new());
        bench.fakes.handlers.answer(RouteId::GetStatus, silent);
        let checked = node.start(check);
        sleep(ms(1_000)).await;
        assert_eq!(open(&bench), 1);
        checked.await.unwrap();
        sleep(ms(10)).await;
        assert_eq!(open(&bench), 0, "{check}");
        assert!(!node.repository.has(node.peer.ip()));
    }
}

/// A check that fails for what the peer is, here its chain, ends whatever connection the peer has:
/// also one made since the check's request, open already or just opening.
#[tokio::test(start_paused = true)]
async fn a_check_that_the_peer_failed_ends_the_connection_made_since() {
    for check in CHECKS {
        for cut_after in [500, 980] {
            let bench = server_support::Bench::new().await;
            let handlers = &bench.fakes.handlers;
            let cut = Arc::new(Notify::new());
            let node = Checking::over(slow_to_open(&bench, &cut));
            assert_eq!(node.client.get_peers(&node.peer, true).await, Some(vec![]));
            sleep(RECONNECT_PAUSE).await;
            let status = peer_fakes::status_of(&peer_fakes::block(10));
            handlers.answer(RouteId::GetStatus, StubAnswer::Payload(status));
            handlers.answer(RouteId::GetPeers, StubAnswer::After(LONG, Vec::new()));
            // The peer answers at once, and the check of its chain takes a second.
            *node.verifier.full.lock().unwrap() = Ok(None);
            *node.verifier.delay.lock().unwrap() = ms(1_000);
            let start = Instant::now();
            let checked = node.start(check);
            sleep(ms(cut_after)).await;
            cut.notify_waiters();
            sleep(ms(1)).await;
            assert_eq!(node.client.get_peers(&node.peer, true).await, None);
            assert_eq!(start.elapsed(), ms(1_000), "{check}, {cut_after}");
            checked.await.unwrap();
            sleep(ms(100)).await;
            assert_eq!(open(&bench), 0, "{check}, {cut_after}");
            assert!(!node.repository.has(node.peer.ip()));
        }
    }
}

/// How many connections to `bench` are open.
fn open(bench: &server_support::Bench) -> usize {
    let events = bench.fakes.events.events();
    events.iter().filter(|(_, _, open)| *open).count() * 2 - events.len()
}

type Client = Communicator<Connector, peer_fakes::Verifier, Rules>;
type Acceptor = PeerProcessor<Client, Rules>;

/// A node's client, its monitor and its acceptance, and the peer they check.
struct Checking {
    client: Arc<Client>,
    monitor: Arc<NetworkMonitor<Client, Acceptor, Rules>>,
    acceptor: Arc<Acceptor>,
    repository: Arc<PeerRepository>,
    verifier: Arc<peer_fakes::Verifier>,
    peer: SharedPeer,
}

impl Checking {
    fn over(connector: Connector) -> Checking {
        let fixture = peer_fakes::Fixture::over(
            connector,
            Rules::new(100, 25),
            peer_fakes::chain_at(10),
            peer_fakes::options(),
        );
        // A public address, which the acceptance takes; every dial reaches the bench.
        let peer = SharedPeer::new(Peer::new(IpAddr::from([11, 0, 0, 1]), 4002));
        fixture.repository.set(peer.clone());
        let client = Arc::new(fixture.communicator);
        let acceptor = Arc::new(PeerProcessor::new(ProcessorParts {
            client: Arc::clone(&client),
            rules: Arc::clone(&fixture.rules),
            repository: Arc::clone(&fixture.repository),
            events: fixture.events.clone(),
            options: Arc::clone(&fixture.options),
            interfaces: Vec::new(),
            clock: fixture.clock.clone(),
        }));
        let monitor = Arc::new(NetworkMonitor::new(MonitorParts {
            client: Arc::clone(&client),
            acceptor: Arc::clone(&acceptor),
            rules: fixture.rules,
            repository: Arc::clone(&fixture.repository),
            chain: fixture.chain,
            events: fixture.events,
            options: fixture.options,
            clock: fixture.clock,
            sampler: Sampler::from_os().unwrap(),
            runtime: tokio::runtime::Handle::current(),
        }));
        Checking {
            client,
            monitor,
            acceptor,
            repository: fixture.repository,
            verifier: fixture.verifier,
            peer,
        }
    }

    /// Start the check named `check`, one of [`CHECKS`], in a task that ends with it.
    fn start(&self, check: &str) -> JoinHandle<()> {
        let (monitor, acceptor) = (Arc::clone(&self.monitor), Arc::clone(&self.acceptor));
        let options = CleanseOptions {
            force_ping: true,
            ..CleanseOptions::default()
        };
        match check {
            "peers" => tokio::spawn(async move { monitor.cleanse_peers(options).await }),
            "claim" => {
                let claimed = peer_fakes::block(10).id;
                let check = monitor.claim_conflicts(self.peer.ip(), claimed);
                check.expect("a check of the claim")
            }
            _ => {
                self.repository.forget(self.peer.ip());
                let candidate = PeerAddress {
                    ip: self.peer.ip().to_string(),
                    port: self.peer.port(),
                };
                let options = AcceptOptions {
                    seed: true,
                    dialled: true,
                    ..AcceptOptions::default()
                };
                tokio::spawn(async move { acceptor.validate_and_accept(candidate, options).await })
            }
        }
    }
}

/// A connector whose connections to `bench` take 50 ms to open and end when `cut` is notified.
fn slow_to_open(bench: &server_support::Bench, cut: &Arc<Notify>) -> Connector {
    let dial = cuttable(bench.dial(server_support::peer(9)), cut);
    Connector::with_dial(Arc::new(move |address| {
        let opening = dial(address);
        Box::pin(async move {
            sleep(ms(50)).await;
            opening.await
        })
    }))
}

/// A communicator whose connections to `bench` take 50 ms to open and end when `cut` is notified,
/// the peer it holds, and its connector.
fn asking(
    bench: &server_support::Bench,
    cut: &Arc<Notify>,
) -> (Arc<impl PeerClient + use<>>, SharedPeer, Connector) {
    let connector = slow_to_open(bench, cut);
    let fixture = peer_fakes::Fixture::over(
        connector.clone(),
        Rules::new(100, 25),
        peer_fakes::chain_at(10),
        peer_fakes::options(),
    );
    let peer = peer_fakes::peer(1);
    fixture.repository.set(peer.clone());
    (Arc::new(fixture.communicator), peer, connector)
}

/// `dial`, and the moment of each time it was used.
fn timed(dial: Dial) -> (Dial, Arc<Mutex<Vec<Instant>>>) {
    let dials: Arc<Mutex<Vec<Instant>>> = Arc::default();
    let log = Arc::clone(&dials);
    let dial: Dial = Arc::new(move |address| {
        log.lock().unwrap().push(Instant::now());
        dial(address)
    });
    (dial, dials)
}

#[tokio::test(start_paused = true)]
async fn one_ip_is_dialled_once_in_ten_seconds_however_often_it_is_asked_and_fails() {
    let closing = (0..100).fold(Script::new(), |script, _| {
        script.on(RouteId::GetStatus, Reply::Close)
    });
    let closing = MockPeer::scripted(ip(1), closing).await.unwrap();
    // Nobody listens; and a peer that ends each connection at the first request.
    for dial in [MockPeer::dial(&[]), MockPeer::dial(&[&closing])] {
        let (dial, dials) = timed(dial);
        let connector = Connector::with_dial(dial);
        let address = SocketAddr::new(ip(1), 4002);
        let asking: Vec<_> = (0..5)
            .map(|n| {
                let connector = connector.clone();
                tokio::spawn(async move {
                    sleep(ms(n)).await;
                    for _ in 0..100_000 {
                        let answer = connector.emit(address, RouteId::GetStatus, vec![1], LONG, 0);
                        assert!(answer.await.is_err());
                        sleep(ms(7)).await;
                    }
                })
            })
            .collect();
        sleep(Duration::from_secs(65)).await;
        asking.iter().for_each(JoinHandle::abort);
        let dials = dials.lock().unwrap().clone();
        let gaps: Vec<_> = dials.windows(2).map(|two| two[1] - two[0]).collect();
        assert!(gaps.iter().all(|gap| *gap >= RECONNECT_PAUSE), "{gaps:?}");
        assert!(
            dials.len() >= 6,
            "it is dialled anew: {} dials",
            dials.len()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_that_waited_waits_again_after_a_session_made_meanwhile() {
    let a = peer(1, 3).await;
    let (dial, dials) = timed(MockPeer::dial(&[&a]));
    let connector = Connector::with_dial(dial);
    let start = Instant::now();
    assert_eq!(answer(emit(&connector, a.address())).await, Ok(vec![1]));
    connector.disconnect(a.address().ip());
    // Both requests wait for the rest of the 10 s. The first makes a session then, which is ended
    // before it dials and before the second looks for one: the second waits for 10 s from it.
    let first = emit(&connector, a.address());
    let ending = connector.clone();
    tokio::spawn(async move {
        sleep(RECONNECT_PAUSE).await;
        ending.disconnect(ip(1));
    });
    let second = emit(&connector, a.address());
    assert!(answer(first).await.is_err());
    assert!(answer(second).await.is_ok());
    let dials: Vec<_> = (dials.lock().unwrap().iter())
        .map(|at| *at - start)
        .collect();
    assert_eq!(dials, [Duration::ZERO, 2 * RECONNECT_PAUSE]);
}

#[tokio::test(start_paused = true)]
async fn a_failed_first_connection_is_made_again_by_a_request_after_the_pause() {
    let connector = Connector::with_dial(MockPeer::dial(&[]));
    let nobody = SocketAddr::new(ip(7), 4002);
    let failed = Err(SessionError::Ws("Socket error".into()));
    assert_eq!(answer(emit(&connector, nobody)).await, failed);
    // The next one waits for the rest of the 10 s.
    let start = Instant::now();
    let (answer_later, at) = emit(&connector, nobody).await.unwrap();
    assert_eq!((answer_later, at - start), (failed, RECONNECT_PAUSE));
}

#[tokio::test(start_paused = true)]
async fn the_last_error_is_kept_per_ip() {
    let connector = Connector::new();
    assert_eq!(connector.last_error(ip(1)), None);
    PeerTransport::set_error(&connector, ip(1), "Error");
    connector.set_error(ip(2), "TypeError");
    assert_eq!(connector.last_error(ip(1)), Some("Error"));
    PeerTransport::forget_error(&connector, ip(1));
    assert_eq!(connector.last_error(ip(1)), None);
    assert_eq!(connector.last_error(ip(2)), Some("TypeError"));
    // A disconnected peer's error goes with it: failed candidates left one each, for good.
    PeerTransport::disconnect(&connector, ip(2));
    assert_eq!(connector.last_error(ip(2)), None);
}

#[tokio::test(start_paused = true)]
async fn the_transport_trait_emits_through_the_connector() {
    let a = peer(1, 1).await;
    let connector = Connector::with_dial(MockPeer::dial(&[&a]));
    let peer = heartwood_p2p::SharedPeer::new(heartwood_p2p::Peer::new(
        a.address().ip(),
        a.address().port(),
    ));
    let answer = PeerTransport::emit(&connector, &peer, RouteId::GetStatus, vec![1], LONG, 0);
    assert_eq!(answer.await, Ok(vec![1]));
    assert_eq!(a.requests(), vec![(RouteId::GetStatus, vec![1])]);
}

#[tokio::test]
async fn the_connector_reaches_a_mock_peer_over_tcp() {
    let a = peer(1, 1).await;
    let connector = Connector::new();
    let answer = connector
        .emit(a.address(), RouteId::GetStatus, vec![1], LONG, 0)
        .await;
    assert_eq!(answer, Ok(vec![1]));
}

#[tokio::test(start_paused = true)]
async fn a_dial_with_no_hello_to_send_fails_and_opens_nothing() {
    let a = peer(1, 1).await;
    let connector =
        Connector::with_dial(MockPeer::dial(&[&a])).with_hello(std::sync::Arc::new(|_| None));
    let answer = connector
        .emit(a.address(), RouteId::GetStatus, vec![1], LONG, 0)
        .await;
    assert!(matches!(answer, Err(SessionError::Ws(_))), "{answer:?}");
    assert_eq!(a.connections(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_connector_of_a_node_wire_wants_a_hello_for_every_dial() {
    let a = peer(1, 1).await;
    let connector = Connector::over(MockPeer::dial(&[&a]), std::sync::Arc::new(|_| None));
    let answer = connector
        .emit(a.address(), RouteId::GetStatus, vec![1], LONG, 0)
        .await;
    assert!(matches!(answer, Err(SessionError::Ws(_))), "{answer:?}");
    assert_eq!(a.connections(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_session_opens_again_when_its_checked_hello_is_no_longer_current() {
    use heartwood_p2p::handshake::HelloExchange;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    let a = peer(1, 3).await;
    let protocol = Arc::new(AtomicU32::new(2));
    let view = Arc::clone(&protocol);
    let connector = Connector::over(
        MockPeer::dial(&[&a]),
        Arc::new(move |_| {
            let view = Arc::clone(&view);
            let at_dial = view.load(Ordering::SeqCst);
            Some(HelloExchange {
                send: vec![1],
                check: Arc::new(|_| Ok(())),
                current: Arc::new(move || view.load(Ordering::SeqCst) == at_dial),
            })
        }),
    );
    assert_eq!(answer(emit(&connector, a.address())).await, Ok(vec![1]));
    assert_eq!(answer(emit(&connector, a.address())).await, Ok(vec![2]));
    assert_eq!(a.connections(), 1);
    protocol.store(3, Ordering::SeqCst);
    assert_eq!(answer(emit(&connector, a.address())).await, Ok(vec![3]));
    assert_eq!(a.connections(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_request_during_an_authenticated_dial_cannot_outrun_the_hello() {
    use heartwood_p2p::handshake::HelloExchange;
    use std::sync::Arc;

    let (gate, wait) = tokio::sync::watch::channel(false);
    let a = MockPeer::answering_with_held_hello(
        SocketAddr::new(ip(1), 0),
        Arc::new(|_, _| Reply::Payload(vec![1])),
        vec![],
        wait,
    )
    .await
    .unwrap();
    let connector = Connector::over(
        MockPeer::dial(&[&a]),
        Arc::new(|_| {
            Some(HelloExchange {
                send: vec![1],
                check: Arc::new(|_| Ok(())),
                current: Arc::new(|| true),
            })
        }),
    );
    let first = emit(&connector, a.address());
    sleep(ms(50)).await;
    assert_eq!(a.connections(), 1);
    assert_eq!(
        answer(emit(&connector, a.address())).await,
        Err(SessionError::Disconnect)
    );
    gate.send(true).unwrap();
    assert_eq!(answer(first).await, Ok(vec![1]));
    assert_eq!(a.requests().len(), 1);
}

const SMALL: usize = 1024 * 1024;
const LARGE: usize = 20 * 1024 * 1024;

/// A peer that answers getBlocks with `blocks` bytes and getPeers with `peers` bytes, each 200 ms
/// after the request, and getStatus at once.
async fn slow_peer(blocks: usize, peers: usize) -> MockPeer {
    let after = |bytes: usize| Reply::After(ms(200), Box::new(Reply::Payload(vec![0; bytes])));
    let script = Script::new()
        .on(RouteId::GetBlocks, after(blocks))
        .on(RouteId::GetPeers, after(peers))
        .on(RouteId::GetStatus, Reply::Payload(vec![1]));
    MockPeer::scripted(ip(1), script).await.unwrap()
}

fn emit_on(
    connector: &Connector,
    address: SocketAddr,
    route: RouteId,
    limit: usize,
) -> JoinHandle<Result<Vec<u8>, SessionError>> {
    let connector = connector.clone();
    tokio::spawn(async move { connector.emit(address, route, vec![1], LONG, limit).await })
}

#[tokio::test(start_paused = true)]
async fn a_small_request_sent_during_a_getblocks_does_not_lower_the_blocks_reply_limit() {
    let peer = slow_peer(SMALL + SMALL / 2, 0).await;
    let connector = Connector::with_dial(MockPeer::dial(&[&peer]));
    let blocks = emit_on(&connector, peer.address(), RouteId::GetBlocks, LARGE);
    sleep(ms(50)).await;
    let status = emit_on(&connector, peer.address(), RouteId::GetStatus, SMALL);
    assert_eq!(status.await.unwrap(), Ok(vec![1]));
    let blocks = blocks
        .await
        .unwrap()
        .expect("the block reply is under its own limit");
    assert_eq!(blocks.len(), SMALL + SMALL / 2);
}

#[tokio::test(start_paused = true)]
async fn a_getblocks_sent_during_a_small_request_does_not_raise_that_requests_reply_limit() {
    let peer = slow_peer(1, 2 * SMALL).await;
    let connector = Connector::with_dial(MockPeer::dial(&[&peer]));
    let peers = emit_on(&connector, peer.address(), RouteId::GetPeers, SMALL);
    sleep(ms(50)).await;
    let blocks = emit_on(&connector, peer.address(), RouteId::GetBlocks, LARGE);
    assert!(
        peers.await.unwrap().is_err(),
        "a getPeers reply over its own limit is refused"
    );
    drop(blocks);
}

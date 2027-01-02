//! Failover across up to three relays, in list order, and the attestation routes' own links per
//! key and relay: a relay that goes down moves the forger to the next one, and a key that a relay
//! does not admit is served by its link to the next relay alone.

#[path = "support/links.rs"]
mod links;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use heartwood_forger::client::Client;
use heartwood_forger::errors::RelayError;
use heartwood_forger::options::RelayHost;
use heartwood_forger::seams::{AttestLink, Deadline, RelayLink};
use heartwood_p2p::testing::{Answer, Reply};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::internal::{
    self, AttestationRequest, CurrentRound, LastBlockData, SlotNumber,
};
use links::*;

fn answer(route: RouteId, _: &[u8]) -> Option<Vec<u8>> {
    match route {
        RouteId::GetSlotNumber => Some(internal::encode(&SlotNumber(9))),
        RouteId::GetAttestationRequest => Some(internal::encode(&AttestationRequest::Idle)),
        _ => None,
    }
}

fn deadline() -> Deadline {
    Deadline::after(Duration::from_secs(5))
}

/// Call until the answer comes from `host`: the sessions of a relay that went down close on their
/// own time, and a call in that moment fails.
async fn call_until_on(client: &Client, host: &RelayHost) {
    let start = Instant::now();
    loop {
        if client.get_slot_number(None, deadline()).await == Ok(9) && client.selected() == *host {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no answer from {host:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn the_forger_moves_down_its_list_as_its_relays_go_down() {
    let a = Relay::start(110, None, answers(answer)).await;
    let b = Relay::start(111, None, answers(answer)).await;
    let c = Relay::start(112, None, answers(answer)).await;
    let hosts = vec![a.host(), b.host(), c.host()];
    let client = Client::new(options(hosts.clone()), vec![link_key(1)]).unwrap();
    assert_eq!(
        client.select_host().await.unwrap(),
        hosts[0],
        "the first, in order"
    );
    assert_eq!(client.get_slot_number(None, deadline()).await, Ok(9));
    assert_eq!(
        (
            a.count(RouteId::GetSlotNumber),
            b.count(RouteId::GetSlotNumber)
        ),
        (1, 0)
    );
    a.stop();
    call_until_on(&client, &hosts[1]).await;
    assert!(b.count(RouteId::GetSlotNumber) >= 1);
    b.stop();
    call_until_on(&client, &hosts[2]).await;
    assert!(c.count(RouteId::GetSlotNumber) >= 1);
    c.stop();
    let start = Instant::now();
    let failure = loop {
        match client.get_slot_number(None, deadline()).await {
            Err(failure @ RelayError::HostNoResponse { .. }) => break failure,
            _ => assert!(
                start.elapsed() < Duration::from_secs(20),
                "relays are still answering"
            ),
        }
    };
    assert!(failure.to_string().contains("didn't respond"), "{failure}");
    client.dispose();
}

#[tokio::test]
async fn a_key_the_first_relay_does_not_admit_links_to_the_next_relay_alone() {
    let (key_a, key_b) = (identity(1).node_id(), identity(2).node_id());
    // The first relay admits the first key only, the second admits both.
    let a = Relay::start(113, Some(vec![key_a]), answers(answer)).await;
    let b = Relay::start(114, Some(vec![key_a, key_b]), answers(answer)).await;
    let client = Arc::new(
        Client::new(
            options(vec![a.host(), b.host()]),
            vec![link_key(1), link_key(2)],
        )
        .unwrap(),
    );
    let (first, unadmitted) = (client.key_link(0).unwrap(), client.key_link(1).unwrap());
    let second = unadmitted.next_relay().unwrap();
    assert!(second.next_relay().is_none());
    assert!(client.key_link(2).is_none());
    first.select().await.unwrap();
    second.select().await.unwrap();
    first.attestation_request().await.unwrap();
    second.attestation_request().await.unwrap();
    assert_eq!(
        a.count(RouteId::GetAttestationRequest),
        1,
        "the first key's poll"
    );
    assert_eq!(
        b.count(RouteId::GetAttestationRequest),
        1,
        "the second key's poll"
    );
    assert_eq!(
        a.clients(),
        vec![key_a],
        "the first relay saw only the key it admits"
    );
    let waited = tokio::time::timeout(Duration::from_secs(1), unadmitted.select()).await;
    assert!(waited.is_err(), "waited for, while another serves the key");
    client.dispose();
}

#[tokio::test]
async fn a_relay_that_links_but_fails_its_calls_is_passed_over_for_the_next_one() {
    let a = Relay::start(117, None, answers(answer)).await;
    let b = Relay::start(118, None, answers(answer)).await;
    let hosts = vec![a.host(), b.host()];
    let client = Arc::new(Client::new(options(hosts), vec![link_key(1)]).unwrap());
    let link = client.key_link(0).unwrap();
    let next = link.next_relay().unwrap();
    link.select().await.unwrap();
    next.select().await.unwrap();
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert_eq!(
        (
            a.count(RouteId::GetAttestationRequest),
            b.count(RouteId::GetAttestationRequest)
        ),
        (1, 0)
    );
    // The first relay keeps its session open and fails its calls: the caller says so, and it is
    // left alone although it is still ready, while the second relay goes on.
    link.failed();
    let waited = tokio::time::timeout(Duration::from_secs(1), link.select()).await;
    assert!(waited.is_err(), "the first relay is passed over");
    next.select().await.unwrap();
    assert_eq!(
        next.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert_eq!(
        (
            a.count(RouteId::GetAttestationRequest),
            b.count(RouteId::GetAttestationRequest)
        ),
        (1, 1)
    );
    // With the second gone, the first is used again: passed over is not struck off.
    b.stop();
    let start = Instant::now();
    while next.attestation_request().await.is_ok() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "the second relay still answers"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    next.failed();
    link.select().await.unwrap();
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert_eq!(a.count(RouteId::GetAttestationRequest), 2);
    client.dispose();
}

#[tokio::test]
async fn a_forger_with_one_relay_keeps_it_after_a_failed_call() {
    let only = Relay::start(119, None, answers(answer)).await;
    let client = Arc::new(Client::new(options(vec![only.host()]), vec![link_key(1)]).unwrap());
    let link = client.key_link(0).unwrap();
    link.select().await.unwrap();
    link.failed();
    let started = Instant::now();
    link.select().await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "passed over is not struck off"
    );
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    client.dispose();
}

#[tokio::test]
async fn a_poll_on_a_link_that_is_down_fails_and_the_keys_link_to_the_next_relay_serves() {
    let a = Relay::start(115, None, answers(answer)).await;
    let b = Relay::start(116, None, answers(answer)).await;
    let client =
        Arc::new(Client::new(options(vec![a.host(), b.host()]), vec![link_key(1)]).unwrap());
    let link = client.key_link(0).unwrap();
    link.select().await.unwrap();
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    a.stop();
    let start = Instant::now();
    while link.attestation_request().await.is_ok() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "the poll still answers"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let next = link.next_relay().unwrap();
    next.select().await.unwrap();
    assert_eq!(
        next.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert!(b.count(RouteId::GetAttestationRequest) >= 1);
    client.dispose();
}

/// A listed relay that is down is no error of the attester while another relay serves the key, and
/// it is dialled seldom then; with no other relay it is dialled at every sweep and is an error.
#[tokio::test]
async fn a_relay_that_is_down_is_waited_for_in_silence_while_another_serves_the_key() {
    let a = Relay::start(123, None, answers(answer)).await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let mut down = a.host_pinned_to(identity(124).node_id());
    down.port = listener.local_addr().unwrap().port();
    let dials = Arc::new(AtomicUsize::new(0));
    let counted = dials.clone();
    // Every connection is closed at once, before a handshake.
    let closing = tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    let client = Arc::new(Client::new(options(vec![a.host(), down]), vec![link_key(1)]).unwrap());
    let link = client.key_link(0).unwrap();
    let next = link.next_relay().unwrap();
    link.select().await.unwrap();
    let waited = tokio::time::timeout(Duration::from_secs(6), next.select()).await;
    assert!(waited.is_err(), "no error while the first relay serves");
    assert_eq!(dials.load(Ordering::SeqCst), 1, "one dial in 6 s");
    a.stop();
    let failure = next.select().await.unwrap_err();
    assert!(
        matches!(failure, RelayError::HostNoResponse { .. }),
        "{failure}"
    );
    assert!(dials.load(Ordering::SeqCst) >= 4);
    closing.abort();
    client.dispose();
}

/// A link that has stood since before an activation states an old hello, and its relay refuses the
/// poll for it. The slot loop links the relay it uses again; a later relay's link is made again
/// by the attester's own call.
#[tokio::test]
async fn a_later_relays_link_is_made_again_after_a_refusal_for_the_protocol_version() {
    let polls = AtomicUsize::new(0);
    let refusing_once: Answer = Arc::new(move |route, payload| match route {
        RouteId::GetAttestationRequest if polls.fetch_add(1, Ordering::SeqCst) > 0 => {
            Reply::Payload(answer(route, payload).unwrap())
        }
        _ => Reply::Error {
            status: 499,
            payload: br#"{"error":"Unknown","message":"incompatible_protocol: another version"}"#
                .to_vec(),
        },
    });
    let a = Relay::start(125, None, answers(answer)).await;
    let b = Relay::start(126, None, refusing_once).await;
    let client =
        Arc::new(Client::new(options(vec![a.host(), b.host()]), vec![link_key(1)]).unwrap());
    let link = client.key_link(0).unwrap();
    let next = link.next_relay().unwrap();
    link.select().await.unwrap();
    next.select().await.unwrap();
    assert!(next.attestation_request().await.is_err());
    next.select().await.unwrap();
    assert_eq!(
        next.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert_eq!((a.clients().len(), b.clients().len()), (1, 2));
    client.dispose();
}

/// A relay whose link is up and whose node does not answer the round holds the slot loop's calls
/// for one deadline, and then the next call goes to the next relay that is ready.
#[tokio::test]
async fn a_relay_that_links_but_never_answers_the_round_is_passed_over_by_the_slot_loop() {
    let silent_on_round: Answer = Arc::new(|route, payload| match answer(route, payload) {
        Some(bytes) => Reply::Payload(bytes),
        None => Reply::Silence,
    });
    let mut tip = serde_json::Map::new();
    tip.insert("height".to_owned(), 1.into());
    let round = CurrentRound {
        all_validators: Vec::new(),
        can_forge: true,
        current: 1,
        current_forger: None,
        validators: Vec::new(),
        last_block: LastBlockData::new(tip).expect("a tip"),
        next_forger: None,
        reward: "0".to_owned(),
        timestamp: 8,
    };
    let serving: Answer = Arc::new(move |route, payload| match route {
        RouteId::GetCurrentRound => Reply::Payload(internal::encode(&round)),
        _ => match answer(route, payload) {
            Some(bytes) => Reply::Payload(bytes),
            None => Reply::Silence,
        },
    });
    let a = Relay::start(121, None, silent_on_round).await;
    let b = Relay::start(122, None, serving).await;
    let client =
        Arc::new(Client::new(options(vec![a.host(), b.host()]), vec![link_key(1)]).unwrap());
    let started = Instant::now();
    assert!(
        client.get_round().await.is_err(),
        "the first relay never answers"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the call is held for less than a slot of the network: {:?}",
        started.elapsed()
    );
    assert_eq!(client.get_round().await.map(|round| round.timestamp), Ok(8));
    assert_eq!(client.selected(), b.host());
    assert_eq!(
        (
            a.count(RouteId::GetCurrentRound),
            b.count(RouteId::GetCurrentRound)
        ),
        (1, 1),
        "the second call went to the second relay"
    );
    client.dispose();
}

/// A relay that answers the slot at once, and the round only while `quick` is set.
async fn relay_of_changing_speed(seed: u8, quick: &Arc<AtomicBool>) -> Relay {
    let mut tip = serde_json::Map::new();
    tip.insert("height".to_owned(), 1.into());
    let round = CurrentRound {
        all_validators: Vec::new(),
        can_forge: true,
        current: 1,
        current_forger: None,
        validators: Vec::new(),
        last_block: LastBlockData::new(tip).expect("a tip"),
        next_forger: None,
        reward: "0".to_owned(),
        timestamp: 8,
    };
    let quick = quick.clone();
    let serving: Answer = Arc::new(move |route, payload| match route {
        RouteId::GetCurrentRound if quick.load(Ordering::SeqCst) => {
            Reply::Payload(internal::encode(&round))
        }
        _ => match answer(route, payload) {
            Some(bytes) => Reply::Payload(bytes),
            None => Reply::Silence,
        },
    });
    Relay::start(seed, None, serving).await
}

/// A relay marked slow leaves the slot loop's calls to the next relay that is ready, and the
/// attestation links do not change; once it answers a round within the time it is the first again.
#[tokio::test]
async fn a_relay_marked_slow_is_left_for_a_ready_one_until_it_answers_a_round_in_time() {
    let quick = Arc::new(AtomicBool::new(false));
    let a = relay_of_changing_speed(127, &quick).await;
    let b = relay_of_changing_speed(128, &quick).await;
    let hosts = [a.host(), b.host()];
    let client = Arc::new(Client::new(options(hosts.to_vec()), vec![link_key(1)]).unwrap());
    call_until_on(&client, &hosts[0]).await;
    client.mark_slow();
    call_until_on(&client, &hosts[1]).await;
    let link = client.key_link(0).unwrap();
    link.select().await.unwrap();
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert_eq!(a.count(RouteId::GetAttestationRequest), 1);
    // It is asked for its round and does not answer in time: it stays marked.
    client.time_slow(Duration::from_millis(300)).await;
    assert_eq!(a.count(RouteId::GetCurrentRound), 1);
    assert_eq!(client.select_host().await.unwrap(), hosts[1]);
    // It answers in time: the next selection takes it, and until then the other stays selected.
    quick.store(true, Ordering::SeqCst);
    client.time_slow(Duration::from_secs(10)).await;
    assert_eq!(client.selected(), hosts[1]);
    assert_eq!(client.select_host().await.unwrap(), hosts[0]);
    // A relay that is not marked is not asked.
    client.time_slow(Duration::from_secs(10)).await;
    assert_eq!(
        (
            a.count(RouteId::GetCurrentRound),
            b.count(RouteId::GetCurrentRound)
        ),
        (2, 0)
    );
    client.dispose();
}

/// A mark changes nothing where no quicker relay is ready: with every relay marked the first is
/// chosen, and a marked relay goes before one that is passed over.
#[tokio::test]
async fn a_relay_marked_slow_stays_the_one_chosen_when_no_better_one_is_ready() {
    let quick = Arc::new(AtomicBool::new(false));
    let a = relay_of_changing_speed(129, &quick).await;
    let b = relay_of_changing_speed(130, &quick).await;
    let hosts = [a.host(), b.host()];
    let client = Client::new(options(hosts.to_vec()), vec![link_key(1)]).unwrap();
    call_until_on(&client, &hosts[0]).await;
    client.mark_slow();
    call_until_on(&client, &hosts[1]).await;
    client.mark_slow();
    assert_eq!(client.select_host().await.unwrap(), hosts[0], "both marked");
    client.dispose();
    let client = Client::new(options(hosts.to_vec()), vec![link_key(2)]).unwrap();
    call_until_on(&client, &hosts[0]).await;
    client.mark_slow();
    call_until_on(&client, &hosts[1]).await;
    client.pass_over();
    assert_eq!(
        client.select_host().await.unwrap(),
        hosts[0],
        "the second is passed over"
    );
    client.dispose();
    let client = Client::new(options(vec![a.host()]), vec![link_key(3)]).unwrap();
    call_until_on(&client, &hosts[0]).await;
    client.mark_slow();
    assert_eq!(client.select_host().await.unwrap(), hosts[0], "one relay");
    client.dispose();
}

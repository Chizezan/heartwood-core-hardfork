use super::*;

const MIB: u64 = 1024 * 1024;

fn budget(limit: u64) -> Arc<ReceiveBudget> {
    let budget = Arc::<ReceiveBudget>::default();
    budget.set_limit(limit);
    budget
}

/// A socket that holds `mib` MiB of a message that misses 1 MiB more.
fn half(budget: &Arc<ReceiveBudget>, mib: u64) -> Arc<SocketBytes> {
    let socket = budget.open();
    socket.unfinished(usize::try_from(mib * MIB).unwrap(), Some(MIB), false);
    socket
}

/// Whether `socket` was told to end.
async fn ends(socket: &SocketBytes) -> bool {
    timeout(Duration::from_millis(1), socket.told_to_end())
        .await
        .is_ok()
}

#[tokio::test(start_paused = true)]
async fn over_the_budget_the_oldest_messages_are_read_as_far_as_the_reserve_goes() {
    let budget = budget(8 * MIB);
    let mut sockets = Vec::new();
    for _ in 0..5 {
        sockets.push(half(&budget, 2));
        tokio::time::advance(Duration::from_millis(10)).await;
    }
    // 10 MiB held under a limit of 8: the reserve ends at 10, so that only the oldest is read.
    let waits = |sockets: &[Arc<SocketBytes>]| -> Vec<bool> {
        sockets.iter().map(|socket| socket.waits()).collect()
    };
    waits(&sockets);
    assert_eq!(waits(&sockets), [false, true, true, true, true]);
    // A socket with little is read whatever the others hold.
    let small = budget.open();
    small.unfinished(MIB as usize / 2, Some(0), false);
    assert!(!small.waits());
    drop(small);
    // The oldest is done, and the others are within the budget.
    sockets.remove(0);
    assert_eq!(budget.used(), 8 * MIB);
    assert_eq!(waits(&sockets), [false; 4]);
    sockets.clear();
    assert_eq!(budget.used(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_turn_ends_for_a_message_that_does_not_come_on_and_for_no_other() {
    // 9 MiB held under a limit of 8.5: the reserve is enough for the rests of the two oldest.
    let budget = budget(8 * MIB + MIB / 2);
    let silent = half(&budget, 3);
    tokio::time::advance(Duration::from_millis(1)).await;
    let (mut held, whole) = (3 * MIB, 3 * MIB + MIB / 2);
    let sending = half(&budget, 3);
    let send = |held: u64| sending.unfinished(held as usize, Some(whole - held), false);
    send(held);
    tokio::time::advance(Duration::from_millis(1)).await;
    let next = half(&budget, 3);
    assert!(next.waits());
    for _ in 0..4 {
        tokio::time::advance(Duration::from_millis(1_200)).await;
        assert!(!ends(&silent).await);
        held += TURN_BYTES;
        send(held);
        assert!(next.waits());
    }
    tokio::time::advance(Duration::from_millis(1_200)).await;
    assert!(next.waits());
    assert!(ends(&silent).await);
    assert!(!ends(&sending).await && !ends(&next).await);
    // The next one was kept waiting, which is no idleness of its own; the first was not.
    assert!(next.was_kept_waiting() && !next.was_kept_waiting());
    assert!(!silent.was_kept_waiting());
}

#[tokio::test(start_paused = true)]
async fn requests_that_are_over_the_budget_alone_give_nobody_a_turn_and_end_nobody() {
    let budget = budget(4 * MIB);
    let asking = budget.open();
    let requests = asking.waiting(5 * MIB as usize);
    let socket = half(&budget, 1);
    for _ in 0..20 {
        assert!(socket.waits() && asking.waits());
        tokio::time::advance(LOOK).await;
    }
    assert!(!ends(&socket).await && !ends(&asking).await);
    // The answer is given: both are read, and the bytes are back though the socket is open.
    drop(requests);
    assert!(!socket.waits() && !asking.waits());
    assert_eq!(budget.used(), MIB);
}

#[tokio::test(start_paused = true)]
async fn a_socket_with_much_unanswered_reads_no_new_request_above_half_the_budget() {
    let budget = budget(4 * MIB);
    let (busy, other) = (budget.open(), budget.open());
    let first = busy.waiting(2 * MIB as usize);
    assert!(!busy.waits());
    let second = other.waiting(MIB as usize / 2);
    assert!(busy.waits() && !other.waits());
    let woken = tokio::spawn({
        let busy = Arc::clone(&busy);
        async move { busy.room().await }
    });
    drop((first, second));
    woken.await.unwrap();
    // The session is gone before its request is answered: what is left comes back with it.
    let last = busy.waiting(MIB as usize);
    drop(busy);
    assert_eq!(budget.used(), MIB);
    drop(last);
    assert_eq!(budget.used(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_turn_ends_10_s_after_it_began_however_steadily_the_message_comes() {
    let budget = budget(8 * MIB);
    let sending = budget.open();
    let mut held = 6 * MIB;
    let mut send = || {
        held += TURN_BYTES;
        sending.unfinished(held as usize, Some(4 * MIB), false);
    };
    send();
    let next = half(&budget, 3);
    for _ in 0..9 {
        assert!(next.waits());
        tokio::time::advance(Duration::from_millis(1_100)).await;
        send();
        assert!(!ends(&sending).await);
    }
    tokio::time::advance(Duration::from_millis(1_100)).await;
    assert!(next.waits());
    assert!(ends(&sending).await);
}

#[tokio::test(start_paused = true)]
async fn a_message_keeps_its_turn_when_more_requests_wait_for_their_answers() {
    // The reserve is just enough for the rests of both messages.
    let budget = budget(8 * MIB + MIB / 2);
    let asking = budget.open();
    let first = asking.waiting(5 * MIB as usize / 2 + 100_000);
    let (older, younger) = (half(&budget, 3), half(&budget, 3));
    assert!(!older.waits() && !younger.waits());
    let second = asking.waiting(MIB as usize);
    let next = half(&budget, 1);
    assert!(next.waits());
    assert!(!older.waits() && !younger.waits());
    drop((first, second));
}

#[tokio::test(start_paused = true)]
async fn what_the_small_sockets_hold_takes_no_turn_from_the_large_ones() {
    let budget = budget(8 * MIB);
    let small: Vec<_> = (0..14).map(|_| budget.open()).collect();
    for socket in &small {
        socket.unfinished(MIB as usize / 2, Some(0), false);
    }
    // 11 MiB held under a limit of 8, but only 4 of them by the two messages.
    let large = [half(&budget, 2), half(&budget, 2)];
    assert!(!large[0].waits() && !large[1].waits());
}

#[tokio::test(start_paused = true)]
async fn a_message_that_is_no_request_on_a_route_has_no_turn() {
    let budget = budget(4 * MIB);
    let nowhere = budget.open();
    nowhere.unfinished(3 * MIB as usize, None, false);
    assert!(!nowhere.waits() && !ends(&nowhere).await);
    let next = half(&budget, 2);
    assert!(!next.waits());
    assert!(ends(&nowhere).await && !ends(&next).await);
}

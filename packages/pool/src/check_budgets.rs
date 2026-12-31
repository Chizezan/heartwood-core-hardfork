//! The bounds the pool puts on the work it does to refuse an entry: where a batch came from, the
//! checks a peer may have failed at one block, the offers of its swaps that may have failed at one
//! tip, the witness checks of transactions that cannot be
//! admitted at one tip, and the views a peer may have built for transactions whose witness was not
//! verified first (`docs/spec/operations.md` section 3). A client of the API has the bounds of a
//! peer in counts of its own, and only its refused entries count. They are rules of the pool, not of
//! a block.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

/// How many evidence verifications of one peer, or of one client of the API, may fail at one block
/// before the pool answers its next evidence `view_unavailable` (`Retry`) without verifying it.
pub const EVIDENCE_CHECK_BUDGET: usize = 4;

/// How many witnesses of transactions whose nonce is not their sender's next the pool verifies at
/// one tip, all sources but the clients of the API together, and those clients together once more;
/// beyond it such a transaction is refused on its nonce unverified.
pub const OFF_NONCE_CHECK_BUDGET: usize = 64;

/// How many of those one peer, or one client of the API, may use at one tip.
pub const OFF_NONCE_CHECK_BUDGET_PER_PEER: usize = 16;

/// How many swaps of one peer, or of one client of the API, may fail for their offer's witness at
/// one tip before the pool answers its next swap `view_unavailable` (`Retry`) without verifying a
/// signature of it.
pub const OFFER_CHECK_BUDGET: usize = 4;

/// How many views one peer may make the pool build at one tip for transactions whose witness was
/// not verified first (a sender without a record, one with a key change pending, a nonce past the
/// bound above) and whose sender has transactions held; beyond it the pool answers `view_unavailable`
/// (`Retry`) without building the view. Without this bound the refusals of such transactions are
/// not counted against their sender, and nothing else would limit the views they cost. A client of
/// the API has the same number, and only the views of its refused transactions use it up: a wallet
/// may post many good transactions of a new account at once.
pub const UNCHECKED_VIEW_BUDGET_PER_PEER: usize = 32;

/// The peers whose counts are kept at once; a peer beyond them is treated as having spent its
/// budget.
const PEERS_KEPT: usize = 4_096;

/// Where a batch of entries came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The client of this node's API at this address. It has the limits of a peer, in counts of its
    /// own.
    Api(IpAddr),
    /// This node: its own observer, its stored rows. Never limited per peer.
    Local,
    /// The peer at this address.
    Peer(IpAddr),
}

/// The block a peer is counted in: an IPv4 address by itself (an IPv4-mapped IPv6 address as its
/// IPv4 address), an IPv6 address by its /64, the smallest block one subscriber holds, since an
/// address of a /64 costs its holder nothing. The rate limiter, the handshake limits and the
/// scores of the p2p server count a source the same way.
fn source_key(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

/// A count for each source: the addresses of one IPv6 /64 share one.
#[derive(Debug, Default)]
pub(crate) struct PeerCounts(BTreeMap<IpAddr, usize>);

impl PeerCounts {
    /// Whether `peer` has used `limit`, or cannot be counted any more.
    pub(crate) fn spent(&self, peer: &IpAddr, limit: usize) -> bool {
        let count = self.0.get(&source_key(*peer));
        count.map_or(self.0.len() >= PEERS_KEPT, |count| *count >= limit)
    }

    /// One more for `peer`.
    pub(crate) fn add(&mut self, peer: IpAddr) {
        let peer = source_key(peer);
        if self.0.len() < PEERS_KEPT || self.0.contains_key(&peer) {
            let count = self.0.entry(peer).or_insert(0);
            *count = count.saturating_add(1);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

/// The counts of the peers and, apart from them, of the clients of the API: a count holds a bounded
/// number of addresses, and the clients cannot take the places of the peers.
#[derive(Debug, Default)]
struct SourceCounts {
    api: PeerCounts,
    peers: PeerCounts,
}

impl SourceCounts {
    /// Whether `source` has used `limit`. This node's own posts are never limited.
    fn spent(&self, source: Source, limit: usize) -> bool {
        match source {
            Source::Api(client) => self.api.spent(&client, limit),
            Source::Local => false,
            Source::Peer(peer) => self.peers.spent(&peer, limit),
        }
    }

    /// One more for `source`.
    fn add(&mut self, source: Source) {
        match source {
            Source::Api(client) => self.api.add(client),
            Source::Local => {}
            Source::Peer(peer) => self.peers.add(peer),
        }
    }

    fn clear(&mut self) {
        self.api.clear();
        self.peers.clear();
    }
}

/// The witness checks of off-nonce transactions that remain at the tip being judged.
#[derive(Debug, Default)]
pub(crate) struct OffNonceChecks {
    tip: u32,
    used: usize,
    /// The checks used by the clients of the API, which leave the others theirs.
    used_api: usize,
    sources: SourceCounts,
}

impl OffNonceChecks {
    /// Take one check for a transaction from `source` at `tip`: whether one remains.
    pub(crate) fn take(&mut self, source: Source, tip: u32) -> bool {
        if self.tip != tip {
            self.tip = tip;
            self.used = 0;
            self.used_api = 0;
            self.sources.clear();
        }
        let used = match source {
            Source::Api(_) => &mut self.used_api,
            Source::Local | Source::Peer(_) => &mut self.used,
        };
        if *used >= OFF_NONCE_CHECK_BUDGET
            || self.sources.spent(source, OFF_NONCE_CHECK_BUDGET_PER_PEER)
        {
            return false;
        }
        self.sources.add(source);
        *used += 1;
        true
    }
}

/// The swaps refused for their offer's witness, for each peer and each client of the API at the tip
/// being judged.
#[derive(Debug, Default)]
pub(crate) struct FailedOffers {
    tip: u32,
    sources: SourceCounts,
}

impl FailedOffers {
    /// Whether `source` has had its failed offers at `tip`: its next swap is not verified. This
    /// node's own posts are never limited.
    pub(crate) fn spent(&mut self, source: Source, tip: u32) -> bool {
        if self.tip != tip {
            self.tip = tip;
            self.sources.clear();
        }
        self.sources.spent(source, OFFER_CHECK_BUDGET)
    }

    /// The offer of a swap from `source` failed, at the tip last asked for.
    pub(crate) fn charge(&mut self, source: Source) {
        self.sources.add(source);
    }
}

/// The views built for transactions whose witness was not verified first, for each peer at the tip
/// being judged, and those of them that ended in a refusal, for each client of the API.
#[derive(Debug, Default)]
pub(crate) struct UncheckedViews {
    tip: u32,
    sources: SourceCounts,
}

impl UncheckedViews {
    /// Take one view for a transaction from `source` at `tip`: whether the source has one left.
    /// This node's own posts are never limited. A view of a client of the API counts only when it is
    /// [`UncheckedViews::refused`].
    pub(crate) fn take(&mut self, source: Source, tip: u32) -> bool {
        if self.tip != tip {
            self.tip = tip;
            self.sources.clear();
        }
        if self.sources.spent(source, UNCHECKED_VIEW_BUDGET_PER_PEER) {
            return false;
        }
        if matches!(source, Source::Peer(_)) {
            self.sources.add(source);
        }
        true
    }

    /// The view last taken for `source` ended in a refusal.
    pub(crate) fn refused(&mut self, source: Source) {
        if matches!(source, Source::Api(_)) {
            self.sources.add(source);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(last: u8) -> Source {
        Source::Peer(IpAddr::from([10, 0, 0, last]))
    }

    #[test]
    fn a_peer_has_its_share_of_the_tip_and_a_new_tip_starts_again() {
        let mut checks = OffNonceChecks::default();
        for _ in 0..OFF_NONCE_CHECK_BUDGET_PER_PEER {
            assert!(checks.take(peer(1), 7));
        }
        assert!(!checks.take(peer(1), 7));
        assert!(checks.take(peer(2), 7), "another peer's share is its own");
        assert!(checks.take(peer(1), 8), "a new tip");
    }

    #[test]
    fn the_tip_has_a_bound_for_all_sources() {
        let mut checks = OffNonceChecks::default();
        for _ in 0..OFF_NONCE_CHECK_BUDGET {
            assert!(checks.take(Source::Local, 3));
        }
        assert!(!checks.take(Source::Local, 3));
        assert!(!checks.take(peer(9), 3));
    }

    #[test]
    fn a_peer_has_its_share_of_views_at_a_tip_and_this_node_has_no_bound() {
        let mut views = UncheckedViews::default();
        for _ in 0..UNCHECKED_VIEW_BUDGET_PER_PEER {
            assert!(views.take(peer(1), 5));
        }
        assert!(!views.take(peer(1), 5));
        assert!(views.take(peer(2), 5), "another peer's share is its own");
        assert!(views.take(Source::Local, 5));
        assert!(views.take(peer(1), 6), "a new tip");
    }

    #[test]
    fn a_peer_has_its_share_of_failed_offers_at_a_tip_and_this_node_has_no_bound() {
        let mut offers = FailedOffers::default();
        for _ in 0..OFFER_CHECK_BUDGET {
            for source in [peer(1), Source::Local] {
                assert!(!offers.spent(source, 5));
                offers.charge(source);
            }
        }
        assert!(offers.spent(peer(1), 5));
        assert!(!offers.spent(peer(2), 5), "another peer's share is its own");
        assert!(!offers.spent(Source::Local, 5));
        assert!(!offers.spent(peer(1), 6), "a new tip");
    }

    fn client(last: u8) -> Source {
        Source::Api(IpAddr::from([10, 0, 0, last]))
    }

    #[test]
    fn the_clients_of_the_api_have_checks_of_their_own_and_leave_the_others_theirs() {
        let mut checks = OffNonceChecks::default();
        let clients = OFF_NONCE_CHECK_BUDGET / OFF_NONCE_CHECK_BUDGET_PER_PEER;
        for last in 0..clients as u8 {
            for _ in 0..OFF_NONCE_CHECK_BUDGET_PER_PEER {
                assert!(checks.take(client(last), 7));
            }
            assert!(!checks.take(client(last), 7), "its share");
        }
        assert!(!checks.take(client(99), 7), "the bound of all clients");
        for _ in 0..OFF_NONCE_CHECK_BUDGET_PER_PEER {
            assert!(checks.take(peer(1), 7), "the same address as a peer");
        }
        assert!(checks.take(Source::Local, 7));
        assert!(checks.take(client(1), 8), "a new tip");
    }

    #[test]
    fn only_the_refused_views_of_a_client_of_the_api_count() {
        let mut views = UncheckedViews::default();
        for _ in 0..2 * UNCHECKED_VIEW_BUDGET_PER_PEER {
            assert!(views.take(client(1), 5));
        }
        for _ in 0..UNCHECKED_VIEW_BUDGET_PER_PEER {
            assert!(views.take(client(1), 5));
            views.refused(client(1));
        }
        assert!(!views.take(client(1), 5));
        for other in [client(2), peer(1), Source::Local] {
            assert!(views.take(other, 5), "{other:?}");
        }
        assert!(views.take(client(1), 6), "a new tip");
    }

    #[test]
    fn a_client_of_the_api_has_its_share_of_failed_offers_and_uses_none_of_a_peers() {
        let mut offers = FailedOffers::default();
        for _ in 0..OFFER_CHECK_BUDGET {
            assert!(!offers.spent(client(1), 5));
            offers.charge(client(1));
        }
        assert!(offers.spent(client(1), 5));
        for other in [client(2), peer(1), Source::Local] {
            assert!(!offers.spent(other, 5), "{other:?}");
        }
        assert!(!offers.spent(client(1), 6), "a new tip");
    }

    #[test]
    fn many_clients_of_the_api_leave_the_places_of_the_peers() {
        let ip = |n: u32| IpAddr::from(n.to_be_bytes());
        let (mut offers, mut views) = (FailedOffers::default(), UncheckedViews::default());
        for n in 0..PEERS_KEPT as u32 {
            offers.charge(Source::Api(ip(n)));
            views.refused(Source::Api(ip(n)));
        }
        let beyond = ip(PEERS_KEPT as u32);
        assert!(offers.spent(Source::Api(beyond), 0));
        assert!(!views.take(Source::Api(beyond), 0));
        assert!(!offers.spent(Source::Peer(beyond), 0));
        assert!(views.take(Source::Peer(beyond), 0));
    }

    fn v6(block: u16, host: u16) -> IpAddr {
        IpAddr::from([0x2001, 0xdb8, 0, block, 0, 0, 0, host])
    }

    #[test]
    fn the_addresses_of_one_ipv6_64_share_a_count_and_other_blocks_do_not() {
        let mut counts = PeerCounts::default();
        counts.add(v6(1, 1));
        counts.add(v6(1, 2));
        assert!(counts.spent(&v6(1, 3), 2), "a third address of the /64");
        assert!(counts.spent(&v6(1, 1), 2));
        assert!(!counts.spent(&v6(2, 1), 1), "another /64");
        assert_eq!(counts.0.len(), 1);
    }

    #[test]
    fn ipv4_addresses_are_counted_one_by_one_and_a_mapped_address_as_its_ipv4() {
        let mut counts = PeerCounts::default();
        let a = IpAddr::from([192, 0, 2, 1]);
        counts.add(a);
        assert!(counts.spent(&a, 1));
        assert!(!counts.spent(&IpAddr::from([192, 0, 2, 2]), 1));
        let mapped = IpAddr::V6(std::net::Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        assert!(counts.spent(&mapped, 1));
    }

    #[test]
    fn the_budgets_of_the_tip_count_a_64_as_one_peer() {
        let mut checks = OffNonceChecks::default();
        for n in 0..OFF_NONCE_CHECK_BUDGET_PER_PEER as u16 {
            assert!(checks.take(Source::Peer(v6(1, n)), 7));
        }
        assert!(!checks.take(Source::Peer(v6(1, 999)), 7));
        assert!(checks.take(Source::Peer(v6(2, 1)), 7));
        let mut views = UncheckedViews::default();
        for n in 0..UNCHECKED_VIEW_BUDGET_PER_PEER as u16 {
            assert!(views.take(Source::Peer(v6(1, n)), 5));
        }
        assert!(!views.take(Source::Peer(v6(1, 999)), 5));
        assert!(views.take(Source::Peer(v6(2, 1)), 5));
    }

    #[test]
    fn the_peers_kept_are_bounded() {
        let mut counts = PeerCounts::default();
        for n in 0..PEERS_KEPT as u32 {
            counts.add(IpAddr::from(n.to_be_bytes()));
        }
        let beyond = IpAddr::from([255, 255, 255, 255]);
        assert!(counts.spent(&beyond, 1));
        counts.add(beyond);
        assert_eq!(counts.0.len(), PEERS_KEPT);
    }
}

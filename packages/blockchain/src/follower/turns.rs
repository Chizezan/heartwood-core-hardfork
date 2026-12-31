//! The order among the peers that name a better tip. A peer whose last branch did not bring its
//! tip comes after the peers whose last did: its claim is chosen only when none of theirs is
//! better than the node's tip. It is an order and no refusal, and when the last branch of every
//! peer failed it changes nothing.
//!
//! The mark of a peer ends with the first good branch it serves. It also ends once a good branch
//! of any peer was taken since and [`ASIDE_TIMES`](crate::fork_choice::ASIDE_TIMES) times the time
//! of the failed branch have passed ([`ASIDE_MOST`](crate::fork_choice::ASIDE_MOST) at most), so
//! that a peer that failed once does not stay behind for ever.

use std::collections::VecDeque;
use std::net::IpAddr;

use tokio::time::Instant;

use crate::fork_choice::ASIDE_KEPT;

/// The peer of a failed branch.
#[derive(Debug)]
struct Mark {
    peer: IpAddr,
    /// Until when the mark stays whatever the other peers serve.
    until: Instant,
    /// Whether a good branch of another peer was taken since.
    taken_since: bool,
}

/// The peers whose last branch failed, the last to fail at the end: at most [`ASIDE_KEPT`], the
/// first forgotten first.
#[derive(Debug, Default)]
pub(super) struct Failed(VecDeque<Mark>);

impl Failed {
    /// The branch of `peer` failed: it comes after the others until `until` at least.
    pub(super) fn mark(&mut self, peer: IpAddr, until: Instant) {
        self.0.retain(|mark| mark.peer != peer);
        self.0.push_back(Mark {
            peer,
            until,
            taken_since: false,
        });
        while self.0.len() > ASIDE_KEPT {
            self.0.pop_front();
        }
    }

    /// The branch of `peer` brought its tip.
    pub(super) fn good(&mut self, peer: IpAddr) {
        self.0.retain(|mark| mark.peer != peer);
        for mark in &mut self.0 {
            mark.taken_since = true;
        }
    }

    /// Forget the marks that are over at `now`.
    pub(super) fn forget(&mut self, now: Instant) {
        self.0.retain(|mark| !mark.taken_since || now < mark.until);
    }

    /// Whether the last branch of `peer` failed.
    pub(super) fn holds(&self, peer: IpAddr) -> bool {
        self.0.iter().any(|mark| mark.peer == peer)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn ip(n: u32) -> IpAddr {
        IpAddr::from(n.to_be_bytes())
    }

    #[test]
    fn only_the_peer_of_the_failed_branch_is_marked_and_its_good_branch_clears_it() {
        let (mut failed, now) = (Failed::default(), Instant::now());
        failed.mark(ip(1), now);
        assert!(failed.holds(ip(1)) && !failed.holds(ip(2)));
        failed.good(ip(1));
        assert!(!failed.holds(ip(1)));
        // A peer that fails again is marked again.
        failed.mark(ip(1), now);
        assert!(failed.holds(ip(1)));
    }

    #[test]
    fn a_mark_ends_when_its_time_is_over_and_another_peer_brought_a_good_branch_since() {
        let (mut failed, now) = (Failed::default(), Instant::now());
        let (soon, later) = (now + Duration::from_secs(1), now + Duration::from_secs(9));
        failed.mark(ip(1), soon);
        failed.good(ip(3));
        failed.mark(ip(2), soon);
        failed.forget(now);
        assert!(failed.holds(ip(1)) && failed.holds(ip(2)));
        // No good branch since the second peer failed.
        failed.forget(later);
        assert!(!failed.holds(ip(1)) && failed.holds(ip(2)));
        failed.good(ip(3));
        failed.forget(later);
        assert!(!failed.holds(ip(2)));
    }

    #[test]
    fn the_marks_kept_are_bounded_and_the_first_is_forgotten_first() {
        let (mut failed, now) = (Failed::default(), Instant::now());
        let most = u32::try_from(ASIDE_KEPT).unwrap();
        for n in 0..most {
            failed.mark(ip(n), now);
        }
        // Marked again, the first is the last to have failed.
        failed.mark(ip(0), now);
        assert_eq!(failed.0.len(), ASIDE_KEPT);
        failed.mark(ip(most), now);
        assert_eq!(failed.0.len(), ASIDE_KEPT);
        assert!(failed.holds(ip(0)) && !failed.holds(ip(1)) && failed.holds(ip(most)));
    }
}

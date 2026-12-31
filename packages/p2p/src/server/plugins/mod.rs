//! The plugin chain, in the reference's order. Before the payload is read: the forger allowlist
//! on internal routes (403 "IP unauthorised on internal route"), the rate limit (429 "Rate limit
//! exceeded", the forger's addresses exempt), the payload's limits (413: the route's, then the
//! one the block parameters give postBlock and postTransactions), AwaitBlock on public routes.
//! After: a public route marks its socket as having made an endpoint request, then
//! the codec's decode, the version gate and the route's schema, a known peer's version recorded,
//! readiness (499 "App is not ready" before the blockchain starts). Before the handler: every
//! public route tries to accept the caller as a peer at its headers' port or the node's. Then the
//! handler, and before the response: the ban of a refusal below 499 (a 404 as "Not a websocket
//! connection"; an error of the node itself, a 500, bans nobody) and `connection: close` on a
//! refusal to a caller that is not the forger.
//!
//! A request that may have come while the node kept its socket waiting is held back at the rate
//! limit until there is room, for as long as that wait took, and refused only after.
//!
//! A request whose body the route's codec cannot decode is also a transport violation of its
//! caller (no honest client sends one); the forger's addresses are never recorded.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_kernel::Clock;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::limits::BlockParams;
use heartwood_p2p_wire::nes::{Kind, Message};
use tokio::sync::OwnedMutexGuard;
use tokio::time::{Instant, sleep};

use super::ServerOptions;
use super::await_block::await_block;
use super::ban_hammer::BanHammer;
use super::listener::HEAD;
use super::rate_limit::InboundLimiter;
use super::seams::{
    PoolAnswer, PoolNote, RouteHandlers, ServerRefusal, ServerRequest, SessionId, SocketClosed,
};
use super::session::route_of;
use super::validation::{
    VersionGate, check_derived_size, check_request, check_size, longest_payload,
};
use crate::node_services::{AwaitRecord, NodeServices, PeerSide};
use crate::scoring::{Offence, Source, Violation};

/// A request's answer, and whether the close-connection plugin marked it `connection: close`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The response's payload, or the refusal.
    pub result: Result<Vec<u8>, ServerRefusal>,
    /// `connection: close`: a refusal to a caller that is not the forger. Over nes it only
    /// changes the text the refusal carries on (see [`super::session::reply`]).
    pub close: bool,
    /// What the pool did with the request, when it asked the pool for work.
    pub pool: Option<PoolAnswer>,
}

/// What the plugin chain is made of.
pub struct PluginParts {
    /// The server's options.
    pub options: Arc<ServerOptions>,
    /// The node.
    pub node: Arc<dyn NodeServices>,
    /// The peer side.
    pub peers: Arc<dyn PeerSide>,
    /// The route handlers.
    pub handlers: Arc<dyn RouteHandlers>,
    /// The bans.
    pub ban_hammer: Arc<BanHammer>,
    /// The wall clock of the bans.
    pub clock: Arc<dyn Clock>,
}

/// The pace of a request that may have come while the node kept its socket waiting: until then it is
/// held back while it is over the rate limit, not refused, and with it the reading of the socket. So
/// what came in a longer time and is read at once is held to the limit and not punished.
pub(super) type Pace = (Instant, OwnedMutexGuard<()>);

/// How often a request held back asks the limit again.
const PACE: Duration = Duration::from_secs(1);

/// The plugin chain around the handlers.
pub struct Plugins {
    parts: PluginParts,
    limiter: InboundLimiter,
}

impl Plugins {
    /// The chain of `parts`.
    pub fn new(parts: PluginParts) -> Plugins {
        let options = &parts.options;
        let limiter = InboundLimiter::new(options.rate_limit, options.rate_limit_post_transactions);
        Plugins { parts, limiter }
    }

    /// The server's options.
    pub fn options(&self) -> &ServerOptions {
        &self.parts.options
    }

    /// The peer side.
    pub fn peers(&self) -> &dyn PeerSide {
        self.parts.peers.as_ref()
    }

    /// Whether `ip` is one of the forger's addresses (`remoteAccess`).
    pub fn is_forger(&self, ip: IpAddr) -> bool {
        self.parts.options.remote_access.contains(&ip)
    }

    /// A request from `ip` on `session` to `route` (`None`: a path that names no route, which
    /// the reference's HTTP router answers 404) with `payload`, through every plugin and the
    /// handler; `closed` fires when the request's socket closes.
    pub async fn handle(
        &self,
        route: Option<RouteId>,
        payload: Vec<u8>,
        ip: IpAddr,
        session: SessionId,
        closed: SocketClosed,
    ) -> Answer {
        (self.answer(route, (payload, 0), ip, session, closed, None)).await
    }

    /// The longest message that may begin with `head`: its frame and the payload its route takes.
    /// `None` while `head` does not show the route; no limit for a message that names none, which
    /// is judged when it is whole.
    pub(super) fn longest_message(&self, head: &[u8]) -> Option<u64> {
        let Ok(message) = Message::parse(head) else {
            return (head.len() >= HEAD).then_some(u64::MAX);
        };
        let route = match message.kind {
            Kind::Request => route_of(&message.path).ok().flatten(),
            _ => None,
        };
        let Some(route) = route else {
            return Some(u64::MAX);
        };
        let largest = BlockParams::largest(self.parts.node.chain().milestones());
        let limit = longest_payload(route, &largest, self.parts.options.post_limit());
        let frame = head.len().saturating_sub(message.payload.len());
        Some(frame.saturating_add(limit) as u64)
    }

    /// The node kept a request of `session` from `ip` waiting: its close bans nobody for having made
    /// none.
    pub(super) fn request_waited(&self, ip: IpAddr, session: SessionId) {
        self.parts.ban_hammer.established(ip, session);
    }

    /// [`Plugins::handle`] of a payload of which so many bytes were not read: none, but for one over
    /// its route's limit; `pace` when the node kept its socket waiting.
    pub(super) async fn answer(
        &self,
        route: Option<RouteId>,
        payload: (Vec<u8>, usize),
        ip: IpAddr,
        session: SessionId,
        closed: SocketClosed,
        pace: Option<Pace>,
    ) -> Answer {
        let from_forger = self.is_forger(ip);
        let pool = PoolNote::default();
        let note = pool.clone();
        let result = match route {
            Some(route) => (self.chain(route, payload, ip, session, closed, (note, pace))).await,
            None => Err(ServerRefusal::new(404, "Not Found")),
        };
        if let Err(refusal) = &result
            && refusal.status < 499
        {
            let reason = match refusal.status {
                404 => "Not a websocket connection",
                _ => refusal.message.as_str(),
            };
            let now = self.parts.clock.monotonic_ms();
            let bans = &self.parts.ban_hammer;
            bans.refused(session);
            let source = Source {
                ip,
                node_id: bans.node_of(session),
            };
            if let Some(crossed) = refusal.sanctioned {
                bans.ban_crossed(&source, crossed, reason, now);
            } else {
                let offence = match refusal.status {
                    429 => Offence::RateLimited,
                    _ => Offence::Refused,
                };
                bans.offend(&source, offence, reason, now);
            }
        }
        if (result.as_ref()).is_err_and(|refusal| refusal.status >= 500) {
            // An error of this node is no fault of the caller: the socket's close bans nobody.
            self.parts.ban_hammer.refused(session);
        }
        let close = !from_forger && result.is_err();
        let pool = pool.get();
        Answer {
            result,
            close,
            pool,
        }
    }

    async fn chain(
        &self,
        route: RouteId,
        (payload, missing): (Vec<u8>, usize),
        ip: IpAddr,
        session: SessionId,
        closed: SocketClosed,
        (pool, pace): (PoolNote, Option<Pace>),
    ) -> Result<Vec<u8>, ServerRefusal> {
        let from_forger = self.is_forger(ip);
        let parts = &self.parts;
        let public = !route.is_internal();
        if !public && !from_forger {
            return Err(ServerRefusal::new(403, "IP unauthorised on internal route"));
        }
        while !from_forger && !self.limiter.consume(ip, route, Instant::now()) {
            if (pace.as_ref()).is_none_or(|(until, _)| Instant::now() >= *until) {
                return Err(ServerRefusal::new(429, "Rate limit exceeded"));
            }
            sleep(PACE).await;
        }
        drop(pace);
        // The payload's limits first: the route's, then the one the block parameters give
        // postBlock and postTransactions (the largest over every milestone, so the tip does not
        // change it). A payload over either is refused at once, and not held through the wait for
        // the block.
        let length = payload.len().saturating_add(missing);
        check_size(route, length)?;
        let largest = BlockParams::largest(parts.node.chain().milestones());
        check_derived_size(route, length, &largest, parts.options.post_limit())?;
        if public {
            let tip = || parts.node.chain().last_block().height();
            let (tip_before, at_ms) = (tip(), parts.clock.now_ms());
            let bound = parts.options.await_block_bound;
            let outcome = await_block(parts.node.queue_state(), bound, closed).await;
            parts.node.await_block_step(&AwaitRecord {
                route,
                caller: ip,
                at_ms,
                waited: outcome.waited,
                end: outcome.end,
                tip_before,
                tip_after: tip(),
            });
        }
        if public {
            parts.ban_hammer.established(ip, session);
        }
        let chain = parts.node.chain();
        let gate = VersionGate {
            milestone: chain.network_tip().1,
            configured: &parts.options.minimum_versions,
            network_name: &chain.network().name,
        };
        let limit = parts.options.post_limit();
        let checked = check_request(route, &payload, &gate, limit).inspect_err(|refusal| {
            if !from_forger && refusal.message.starts_with("Payload deserialising failed") {
                parts.peers.record_violation(ip, Violation::RequestDecode);
            }
        })?;
        if let Some(version) = checked.version.as_deref().filter(|_| public) {
            parts.peers.record_version(ip, version);
        }
        if !parts.node.is_booted() {
            return Err(ServerRefusal::not_ready());
        }
        if public {
            parts
                .peers
                .accept(ip, checked.port.unwrap_or(parts.options.port));
        }
        let request = ServerRequest {
            payload,
            ip,
            session,
            from_forger,
            node_id: parts.ban_hammer.node_of(session),
            pool,
        };
        parts.handlers.handle(route, request).await
    }
}

//! The blocks controller: getBlocks (from `lastBlockHeight + 1`, `blockLimit` or 400, nothing above
//! the tip, cut at the byte limit derived from `block.maxPayload` (20 MiB less 100 KiB, each block
//! counted with its list prefix), `<ip> has downloaded <n> blocks from height <h>`) and postBlock
//! (the block read; more transactions than the milestone allows refused; for a caller that is not
//! the forger, a pinged block answered at once and a block that does not chain to the last
//! downloaded block refused, and kept as the peer's claim when the node holds its parent, and
//! handed to the node as well when it is another block for the slot and producer of one of the
//! node's newest blocks; the producer's validator named and ranked, and a block of the node's own
//! forger whose producer has no rank logged as not taken; then the node's incoming block). A frozen
//! devnet relay (`devnet.frozen`, devnet builds only) answers every posted block that reads `false`
//! and hands none to the node.
//!
//! A posted block whose header and block witness cannot be read, or that has more transactions
//! than the milestone allows (the specification's 150 where no milestone sets
//! `block.maxTransactions`), is a body the route refuses: 400 "Validation failed", which ends the
//! socket and scores the caller. The one exception is a header version this node does not list: it
//! is a block of a peer past a milestone the node has not reached, and the route answers `false`
//! with no 400, no offence and the socket left open. A body that does not frame with a whole
//! header is not refused here: the node judges it, and a block posted here that the node refuses
//! for a fault that needs no local state (a decoding failure, a count or a size over a maximum
//! the release's milestone table fixes, a proof that fails against the key the transaction
//! carries: the refusal codes the node's table lists) gives the sender the offence of
//! that 400 and ends the socket the block came on (see
//! [`crate::server::P2pServer::refuse_posted_block`]). A block refused for a fault that depends on
//! the node's own view (an unknown or different parent, a slot or producer that differs from its
//! schedule, a milestone it has not reached) gives no offence, no violation of the network
//! monitor and leaves the socket open. The
//! genesis block is never sent: a request below the first block after it starts at that block.

use std::sync::{Arc, Mutex, PoisonError};

use heartwood_crypto::blocks::{BlockError, BlockHeader, BlockWitness, GENESIS_HEIGHT};
use heartwood_crypto::crypto::slots;
use heartwood_kernel::{ChainLink, debug, info, is_block_chained, warning};
use heartwood_p2p_wire::codecs::blocks::{
    cut_to_limit, get_blocks_decode_request, get_blocks_encode_response, post_block_decode_request,
    post_block_encode_response,
};
use heartwood_p2p_wire::limits::BlockParams;
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_primitives::Address;
use heartwood_primitives::mldsa::VerifyOutcome;
use tokio::sync::Semaphore;

use super::arrivals::Arrivals;
use super::{ControllerParts, internal, invalid};
use crate::broadcaster::{grouped, plural};
use crate::chain::ChainBlock;
use crate::scoring::Source;
use crate::server::seams::{ServerRefusal, ServerRequest};
use crate::verifier::verify_witness;

/// The blocks a getBlocks answers when it names no limit, and the most it ever answers
/// ([`heartwood_p2p_wire::limits::MAX_BLOCKS`]).
pub const DEFAULT_BLOCK_LIMIT: u32 = 400;
/// How many getBlocks are answered at once; the others wait. Each takes one processor and one of
/// the four readers the peers' requests share, so one reader is always left for the other routes.
pub const BLOCK_READS: usize = 3;

/// getBlocks: answered on a blocking thread once one of `places` is free, so that no other request
/// waits for the store or the encoding. The chain is read when the place is there.
pub async fn get_blocks(
    parts: &Arc<ControllerParts>,
    places: &Arc<Semaphore>,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    let place = (Arc::clone(places).acquire_owned().await).map_err(internal)?;
    let (parts, request) = (Arc::clone(parts), request.clone());
    let answer = tokio::task::spawn_blocking(move || {
        // Given back when the read has ended, whether or not its answer is still waited for.
        let _place = place;
        read_blocks(&parts, &request)
    });
    answer.await.map_err(internal)?
}

/// The answer of a getBlocks.
fn read_blocks(parts: &ControllerParts, request: &ServerRequest) -> Result<Vec<u8>, ServerRefusal> {
    let asked = get_blocks_decode_request(&request.payload).map_err(invalid)?;
    let limit = (asked.block_limit.filter(|&limit| limit != 0)).unwrap_or(DEFAULT_BLOCK_LIMIT);
    let limit = limit.min(DEFAULT_BLOCK_LIMIT);
    let last_height = parts.node.chain().last_block().height();
    let from = asked.last_block_height.unwrap_or(0).checked_add(1);
    let from = from.map(|from| from.max(GENESIS_HEIGHT + 1));
    let Some(from) = from.filter(|&from| from <= last_height) else {
        return Ok(get_blocks_encode_response(&[]));
    };
    // The store can already contain the next commit. Never serve a block
    // above the observed tip under the previous protocol's request gate.
    let limit = limit.min(last_height.saturating_sub(from).saturating_add(1));
    if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() {
        if heartwood_p2p_wire::codecs::history::negotiated(&request.payload, &asked)
            .map_err(invalid)?
        {
            return parts
                .node
                .history_page(from, limit)
                .map_err(|_| ServerRefusal::not_ready());
        }
        if parts.node.seal_cursor().map_err(internal)? >= from {
            return Err(ServerRefusal::new(426, "History version 1 required"));
        }
    }
    let blocks = (parts.node.blocks_for_download(from, limit, false)).map_err(internal)?;
    // The reply ends at its count or its byte limit, whichever comes first; the limit follows the
    // largest block any milestone allows, so a whole block always has a reply of its own.
    let limit = BlockParams::largest(parts.node.chain().milestones()).block_reply_limit();
    let sent = cut_to_limit(blocks, limit);
    let (count, height) = (plural("block", sent.len()), grouped(from.into()));
    info!(
        "{} has downloaded {count} from height {height} :floppy_disk:",
        request.ip
    );
    Ok(get_blocks_encode_response(&sent))
}

/// Whether a head that does not read is refused for its version alone: the version list is a
/// milestone's, so the fault is the node's view and not the bytes' (`header_version_unlisted`).
/// Every other failure of the head is a body no honest peer posts.
fn is_a_version_not_reached(error: &BlockError) -> bool {
    matches!(error, BlockError::HeaderVersionUnlisted)
}

/// postBlock.
pub async fn post_block(
    parts: &ControllerParts,
    arrivals: &Mutex<Arrivals>,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    let posted = post_block_decode_request(&request.payload).map_err(invalid)?;
    let bytes = posted.block.unwrap_or_default();
    let chain = parts.node.chain();
    let (milestones, network) = (chain.milestones(), chain.network());
    let last_height = || parts.node.chain().last_block().height();
    let answer = |status: bool, height: u32| {
        post_block_encode_response(&PostBlockResponse {
            status: Some(status),
            height: Some(height),
            ..PostBlockResponse::default()
        })
    };
    // The head is read here; the body's framing is the node's to judge (`ChainBlock::read`). A
    // head of a version this node does not list is a block of a peer past a milestone this node
    // has not reached: answered `false`, with no 400 and no offence.
    let block = match ChainBlock::read(&bytes) {
        Ok(block) => block,
        Err(error) if is_a_version_not_reached(&error) => {
            return Ok(answer(false, last_height()));
        }
        Err(error) => return Err(invalid(error)),
    };
    let header = block.header;
    // The cap reads the milestone entry of the block's round (the block after the tip by its
    // timestamp, any other height the largest cap up to it), with the specification's default
    // where it sets none.
    let most = chain.block_params(&header).max_transactions;
    if header.number_of_transactions > most {
        return Err(invalid(()));
    }
    // A frozen devnet relay takes no block: not taken, no claim, nothing handed to the node.
    #[cfg(feature = "devnet")]
    if parts.options.frozen {
        info!("Devnet freeze: refused a block from {}", request.ip);
        return Ok(answer(false, last_height()));
    }
    if !request.from_forger {
        // Only the copy the node was handed counts as another receipt of the block: the id covers
        // the header alone, so a copy with another body or witness is a block to hand over.
        let copy = heartwood_primitives::hash::sha256(&bytes);
        if parts.node.ping_block_id(&block.id, header.height, copy) {
            return Ok(answer(true, last_height()));
        }
        note_arrival(parts, arrivals, &block);
        let next = ChainLink {
            id: *block.id.as_bytes(),
            previous_block: header.previous_block,
            height: header.height,
            timestamp: header.timestamp,
        };
        let downloaded = parts.node.last_downloaded_block();
        if is_block_chained(&downloaded, &next, milestones).is_err() {
            // A block of another branch whose parent the node holds names a tip the fork choice
            // may fetch (docs/finality.md section 7, Candidates), when it can be that parent's
            // child: any other names nothing, and is answered as a claim is.
            let held = chain.last_blocks();
            let Some(parent) =
                (held.iter()).find(|held| held.id.as_bytes() == &header.previous_block)
            else {
                return Ok(answer(false, last_height()));
            };
            if follows_signed(parts, &block, &parent.header) {
                let now = parts.clock.now_ms();
                (parts.peers).posted_claim(request.ip, (&header, block.id), parent.height(), now);
            }
            // A second block for the slot and producer of one the node holds is also the node's to
            // take in (docs/finality.md section 7, Demotion): it refuses it with no offence (the
            // block does not follow its tip) and holds it once it validates it on its branch.
            let slot = |held: &BlockHeader| {
                let block_time = (milestones.at(held.height).block_time).map_or(1, u32::from);
                held.timestamp.checked_div(block_time.max(1))
            };
            let pairs = (held.iter()).any(|held| {
                held.id != block.id
                    && held.header.producer == header.producer
                    && slot(&held.header) == slot(&header)
            });
            if !pairs {
                return Ok(answer(false, last_height()));
            }
        }
    }
    let producer = chain.validator_by_address(&Address::from_bytes(header.producer));
    let ranked = producer.and_then(|validator| {
        let rank = parts.node.validator_rank(&validator.name)?;
        Some((validator.name, rank))
    });
    let Some((name, rank)) = ranked else {
        if request.from_forger {
            let height = grouped(header.height.into());
            warning!(
                "Not taken: the forger's block at height {height} has a producer without a seat"
            );
        }
        return Ok(answer(false, last_height()));
    };
    info!(
        "Received new block forged by validator {name} (#{rank}) at height {} with {} reward on {} :package:",
        grouped(header.height.into()),
        header.reward,
        network.name
    );
    debug!(
        "The id of the new block is {}",
        heartwood_primitives::hex::encode(block.id.as_bytes())
    );
    let count = usize::try_from(header.number_of_transactions).unwrap_or(usize::MAX);
    debug!(
        "It contains {} and was received from {}",
        plural("transaction", count),
        request.ip
    );
    parts.node.handle_incoming_block(
        block,
        request.from_forger,
        Source {
            ip: request.ip,
            node_id: request.node_id,
        },
        request.session,
    );
    Ok(answer(true, last_height()))
}

/// Note when a new block of a peer came, against the start of its slot, and warn when the last ones
/// came half a block time or more off (see [`Arrivals`]). A block counts when it is above the tip
/// and the blocks noted before, and signed by a validator with a seat, so that no other peer can
/// bring the warning about. Nothing is refused for it.
fn note_arrival(parts: &ControllerParts, arrivals: &Mutex<Arrivals>, block: &ChainBlock) {
    let (now, at) = (parts.clock.monotonic_ms(), parts.clock.now_ms());
    let (chain, header) = (parts.node.chain(), &block.header);
    let held = || arrivals.lock().unwrap_or_else(PoisonError::into_inner);
    if header.height <= chain.last_block().height()
        || !held().is_new(header.height, now)
        || !signed_by_a_seat(parts, block)
    {
        return;
    }
    let block_time = (chain.milestones().at(header.height).block_time).map_or(1, u64::from);
    let start = slots::slot_info(i64::from(header.timestamp), block_time).start_time;
    let start = start.saturating_add(i64::from(chain.network().epoch_seconds));
    let late = at.saturating_sub(start.saturating_mul(1_000));
    let half = block_time.saturating_mul(500);
    if let Some(late) = held().note(header.height, late, half, now) {
        let seconds = late.unsigned_abs().saturating_add(500) / 1_000;
        let side = if late < 0 { "early" } else { "late" };
        warning!(
            "This host's clock and the chain are about {seconds} s apart: the middle one of the last 5 new blocks of peers came that much too {side} for its slot. The clock of this host may be wrong, or those of the hosts that forge. Check it (heartwood doctor, clock.sync): a validator whose clock is wrong loses its blocks"
        );
    }
}

/// Whether `block` can be the child of `parent`, as far as its header and its signature tell: at
/// the next height, later than it, and signed by a validator with a seat in its round. The
/// schedule of the slot is not asked for: on another branch the round may be in another order. The
/// signature is checked last; a caller posts within the route's limit, so that is what it costs.
fn follows_signed(parts: &ControllerParts, block: &ChainBlock, parent: &BlockHeader) -> bool {
    let header = &block.header;
    if parent.height.checked_add(1) != Some(header.height) || header.timestamp <= parent.timestamp {
        return false;
    }
    signed_by_a_seat(parts, block)
}

/// Whether `block` is signed by its producer, a validator with a seat in the block's round.
fn signed_by_a_seat(parts: &ControllerParts, block: &ChainBlock) -> bool {
    let header = &block.header;
    let BlockWitness::Signature(signature) = &block.witness else {
        return false;
    };
    let (Some(key), Some(identity)) = (
        parts.node.producer_key(header),
        parts.node.chain().chain_identity(),
    ) else {
        return false;
    };
    verify_witness(&identity, block.id, &key, signature) == VerifyOutcome::Accepted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_header_version_the_node_does_not_list_is_answered_without_the_400() {
        use BlockError::*;
        for error in [
            Truncated,
            TrailingBytes,
            ReservedFieldNonzero,
            BadScheme,
            BadSignatureLength,
            BadBlockWitness,
            BadGenesisHeader,
            BadPrevious,
            BadEconomics,
        ] {
            assert!(!is_a_version_not_reached(&error), "{error:?}");
        }
        assert!(is_a_version_not_reached(&HeaderVersionUnlisted));
    }
}

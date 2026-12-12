//! Bounded PoW context for an independently finalized mainnet header.
//! Validators endorse their locally reconstructed context, not bytes proposed by a peer.
use crate::gpu_pow_consensus::DifficultyChain;
use codec::{Decode, Encode};
use eagle_runtime::{opaque::Block, Header};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use sc_consensus_pow::{Error, PowAux};
use sp_core::{ed25519, hashing::blake2_256, Pair, H256};
use sp_runtime::traits::Header as _;
use std::collections::VecDeque;
use svy_post_quantum_candidate::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};

const DOMAIN: &[u8] = b"Solvyren/finalized-pow-window/v1";
pub(crate) const GENESIS: &str =
    "0x678107bc4d21a4e7f9b12ee817af0c93f074cf04fbd7ee716976af42ca92f4c8";
const MAX_BYTES: usize = 512 * 1024;

// At 24,120 the *next* block already uses ten previous intervals.
fn count(height: u32) -> usize {
    let intervals = if height >= 24_120 { 10 } else { 60 };
    (height.min(intervals) + 1) as usize
}

#[derive(Clone, Encode, Decode)]
pub(crate) struct WorkRow {
    pub header: Header,
    pub timestamp: u64,
    pub difficulty: u128,
    pub total: u128,
}

pub(crate) struct Seat {
    pub legacy: ed25519::Public,
    pub pq: [u8; PUBLIC_KEY_BYTES],
    pub weight: u64,
}

pub(crate) struct Vote {
    pub seat: usize,
    pub legacy: ed25519::Signature,
    pub pq: [u8; SIGNATURE_BYTES],
}

pub(crate) fn message(genesis: H256, set: u64, height: u32, target: H256, bytes: &[u8]) -> Vec<u8> {
    (DOMAIN, genesis, set, height, target, blake2_256(bytes)).encode()
}

pub(crate) fn context() -> &'static [u8] {
    DOMAIN
}

/// Recipient resolves the authorized roster and the finalized target independently.
pub(crate) fn restore(
    genesis: H256,
    set: u64,
    height: u32,
    target: H256,
    bytes: &[u8],
    seats: &[Seat],
    votes: &[Vote],
) -> Result<VecDeque<WorkRow>, String> {
    if genesis != GENESIS.parse::<H256>().unwrap()
        || bytes.len() > MAX_BYTES
        || seats.is_empty()
        || seats.len() > 128
        || votes.len() > seats.len()
    {
        return Err("invalid checkpoint domain or size".into());
    }
    let mut total_weight = 0u128;
    for (i, seat) in seats.iter().enumerate() {
        if seat.weight == 0
            || seats[..i]
                .iter()
                .any(|s| s.legacy == seat.legacy || s.pq == seat.pq)
        {
            return Err("invalid checkpoint authority set".into());
        }
        total_weight += u128::from(seat.weight);
    }
    let payload = message(genesis, set, height, target, bytes);
    let mut signed = 0u128;
    let mut last = None;
    for vote in votes {
        let seat = seats.get(vote.seat).ok_or("unknown checkpoint validator")?;
        let pk = VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::from(seat.pq));
        let sig =
            Signature::<MlDsa65>::try_from(vote.pq.as_slice()).map_err(|_| "bad PQ signature")?;
        if last.is_some_and(|i| i >= vote.seat)
            || !ed25519::Pair::verify(&vote.legacy, &payload, &seat.legacy)
            || !pk.verify_with_context(&payload, DOMAIN, &sig)
        {
            return Err("invalid checkpoint endorsement".into());
        }
        last = Some(vote.seat);
        signed += u128::from(seat.weight);
    }
    if signed * 3 <= total_weight * 2 {
        return Err("insufficient checkpoint voting weight".into());
    }
    let mut input = bytes;
    let codec::Compact(length) =
        codec::Compact::<u32>::decode(&mut input).map_err(|e| e.to_string())?;
    if length as usize != count(height) {
        return Err("incomplete checkpoint history".into());
    }
    let mut rows = VecDeque::<WorkRow>::new();
    for i in 0..length {
        let row = WorkRow::decode(&mut input).map_err(|e| e.to_string())?;
        let number = height - (length - 1 - i);
        if *row.header.number() != number
            || (number == 0
                && (row.header.hash() != genesis
                    || row.timestamp != 0
                    || row.total != 0
                    || row.difficulty != 0))
            || (number > 0
                && (row.timestamp == 0
                    || row.difficulty == 0
                    || row.difficulty > 1u128 << 120
                    || row.total < row.difficulty))
        {
            return Err("invalid checkpoint work record".into());
        }
        if let Some(parent) = rows.back() {
            if *row.header.parent_hash() != parent.header.hash()
                || row.timestamp <= parent.timestamp
                || parent.total.checked_add(row.difficulty) != Some(row.total)
            {
                return Err("discontinuous checkpoint work window".into());
            }
        }
        rows.push_back(row);
    }
    if !input.is_empty() || rows.back().map(|row| row.header.hash()) != Some(target) {
        return Err("wrong checkpoint target".into());
    }
    Ok(rows)
}

/// Capture against the archive's finalized hash under the caller's import lock.
pub(crate) fn capture(chain: &impl DifficultyChain, target: H256) -> Result<Vec<u8>, Error<Block>> {
    let tip = chain.pow_header(target)?;
    let mut rows = VecDeque::new();
    let mut cursor = target;
    for _ in 0..count(*tip.number()) {
        let header = chain.pow_header(cursor)?;
        let (difficulty, total) = if *header.number() == 0 {
            (0, 0)
        } else {
            let PowAux {
                difficulty,
                total_difficulty,
            } = chain
                .pow_aux(cursor)?
                .ok_or_else(|| Error::Other("archive is missing checkpoint PoW work".into()))?;
            (difficulty, total_difficulty)
        };
        let timestamp = chain.pow_timestamp(cursor)?;
        cursor = *header.parent_hash();
        rows.push_front(WorkRow {
            header,
            timestamp,
            difficulty,
            total,
        });
    }
    let bytes = rows.encode();
    if bytes.len() > MAX_BYTES {
        return Err(Error::Other("oversized checkpoint window".into()));
    }
    Ok(bytes)
}

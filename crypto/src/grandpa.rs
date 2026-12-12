use ed25519_dalek::{Signature, VerifyingKey};

use crate::{Checkpoint, MAX_AUTHORITIES};

pub struct GrandpaAuthority {
    pub key: [u8; 32],
    pub weight: u64,
}

pub struct DirectPrecommit<'a> {
    pub authority_index: usize,
    pub target_height: u32,
    pub target_hash: [u8; 32],
    pub signature: &'a [u8; 64],
}

/// SCALE encoding of the native GRANDPA precommit and its round and set context.
pub fn precommit_message(checkpoint: &Checkpoint) -> [u8; 53] {
    let mut message = [0u8; 53];
    message[0] = 1;
    message[1..33].copy_from_slice(&checkpoint.block_hash);
    message[33..37].copy_from_slice(&checkpoint.block_number.to_le_bytes());
    message[37..45].copy_from_slice(&checkpoint.round.to_le_bytes());
    message[45..].copy_from_slice(&checkpoint.set_id.to_le_bytes());
    message
}

/// Authenticates a bounded subset of native GRANDPA justifications for the
/// isolated rehearsal. Each signed precommit must target the checkpoint itself.
/// The caller resolves the historical authorities and validates chain ancestry.
pub fn verify_direct_grandpa(
    checkpoint: &Checkpoint,
    authorities: &[GrandpaAuthority],
    precommits: &[DirectPrecommit<'_>],
) -> bool {
    if authorities.is_empty()
        || authorities.len() > MAX_AUTHORITIES
        || precommits.len() > authorities.len()
    {
        return false;
    }

    let mut total_weight = 0u128;
    for (index, authority) in authorities.iter().enumerate() {
        if authority.weight == 0
            || authorities[..index]
                .iter()
                .any(|other| other.key == authority.key)
        {
            return false;
        }
        total_weight += u128::from(authority.weight);
    }

    let message = precommit_message(checkpoint);

    let mut signed_weight = 0u128;
    let mut used = [false; MAX_AUTHORITIES];
    for precommit in precommits {
        let index = precommit.authority_index;
        let Some(authority) = authorities.get(index) else {
            return false;
        };
        if used[index]
            || precommit.target_height != checkpoint.block_number
            || precommit.target_hash != checkpoint.block_hash
        {
            return false;
        }
        let Ok(key) = VerifyingKey::from_bytes(&authority.key) else {
            return false;
        };
        if key
            .verify_strict(&message, &Signature::from_bytes(precommit.signature))
            .is_err()
        {
            return false;
        }
        used[index] = true;
        signed_weight += u128::from(authority.weight);
    }
    signed_weight * 3 > total_weight * 2
}

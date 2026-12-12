//! Read the spec-13 registry at an already finalized state.

use codec::{DecodeAll, Encode};
use sp_consensus_grandpa::AuthorityId;
use sp_core::{blake2_128, twox_128, twox_64};
use svy_post_quantum_candidate::PUBLIC_KEY_BYTES;

fn namespace(item: &[u8], set_id: u64) -> Vec<u8> {
    let set = set_id.encode();
    [twox_128(b"OfficialUpgrade").as_slice(), &twox_128(item), &twox_64(&set), &set].concat()
}

pub(crate) fn active_address(set_id: u64) -> Vec<u8> {
    namespace(b"ActivatedValidatorSets", set_id)
}

pub(crate) fn binding_address(set_id: u64, authority: &AuthorityId) -> Vec<u8> {
    let key = authority.encode();
    [namespace(b"ValidatorBindings", set_id).as_slice(), &blake2_128(&key), &key].concat()
}

pub(crate) fn read_keys(
    set_id: u64,
    target_height: u32,
    authorities: &[(AuthorityId, u64)],
    mut storage: impl FnMut(Vec<u8>) -> Result<Option<Vec<u8>>, String>,
) -> Result<Vec<[u8; PUBLIC_KEY_BYTES]>, String> {
    let raw = storage(active_address(set_id))?.ok_or("validator bindings are not active in finalized state")?;
    let first_block = u32::decode_all(&mut raw.as_slice())
        .map_err(|_| "invalid activated validator set")?;
    if first_block == 0 || target_height < first_block {
        return Err("the validator bindings cannot authorize this height".into());
    }

    let mut unique = std::collections::BTreeSet::new();
    let mut result = Vec::with_capacity(authorities.len());
    for (authority, weight) in authorities {
        if *weight != 1 {
            return Err("registry supports only unit-weight validators".into());
        }
        let raw = storage(binding_address(set_id, authority))?.ok_or("validator binding missing from finalized state")?;
        let (height, key) = <(u32, [u8; PUBLIC_KEY_BYTES])>::decode_all(&mut raw.as_slice())
            .map_err(|_| "invalid validator binding encoding")?;
        if first_block != height || !unique.insert(key) {
            return Err("validator bindings have an inconsistent height or duplicate key".into());
        }
        result.push(key);
    }
    Ok(result)
}

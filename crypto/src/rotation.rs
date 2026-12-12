//! Checkpoint verification across independently authenticated authority changes.

use crate::certificate::verify_certificate;
use crate::grandpa::GrandpaAuthority;
use crate::transition::AcceptedCheckpoint;
use crate::validator_binding::{BindingProof, ValidatorBinding};
use crate::{Authority, Checkpoint, MAX_AUTHORITIES};

/// A roster must come from a validated authority change and a trusted binding of
/// its GRANDPA public keys to their ML-DSA public keys. The certificate cannot
/// supply these inputs. A handoff at height H takes effect for proofs at H + 1.
pub struct AuthorityEpoch<'a> {
    pub set_id: u64,
    pub first_block: u32,
    pub grandpa: &'a [GrandpaAuthority],
    pub post_quantum: &'a [Authority<'a>],
}

pub struct AuthorityHistory<'a> {
    genesis: [u8; 32],
    epochs: &'a [AuthorityEpoch<'a>],
}

impl<'a> AuthorityHistory<'a> {
    /// Verifies possession of both keys for every seat in the authenticated
    /// history. The caller must resolve the roster and approved PQ keys from
    /// finalized state. Possession alone does not authorize a roster change.
    pub fn new_with_bindings(
        genesis: [u8; 32],
        epochs: &'a [AuthorityEpoch<'a>],
        proofs: &[&[BindingProof<'_>]],
    ) -> Option<Self> {
        let history = Self::new(genesis, epochs)?;
        if epochs.len() != proofs.len() {
            return None;
        }
        for (epoch, proofs) in epochs.iter().zip(proofs) {
            if epoch.grandpa.len() != proofs.len() {
                return None;
            }
            for ((grandpa, pq), proof) in epoch.grandpa.iter().zip(epoch.post_quantum).zip(*proofs)
            {
                let binding = ValidatorBinding {
                    genesis,
                    set_id: epoch.set_id,
                    first_block: epoch.first_block,
                    grandpa_key: grandpa.key,
                    weight: grandpa.weight,
                    post_quantum_key: pq.public_key,
                };
                if !binding.verify(proof) {
                    return None;
                }
            }
        }
        Some(history)
    }

    pub fn new(genesis: [u8; 32], epochs: &'a [AuthorityEpoch<'a>]) -> Option<Self> {
        if epochs.is_empty() {
            return None;
        }
        for (index, epoch) in epochs.iter().enumerate() {
            if epoch.first_block == 0
                || epoch.grandpa.is_empty()
                || epoch.grandpa.len() > MAX_AUTHORITIES
                || epoch.grandpa.len() != epoch.post_quantum.len()
            {
                return None;
            }
            if let Some(previous) = epochs[..index].last() {
                if previous.set_id.checked_add(1) != Some(epoch.set_id)
                    || previous.first_block >= epoch.first_block
                {
                    return None;
                }
            }
            for (index, (grandpa, pq)) in epoch.grandpa.iter().zip(epoch.post_quantum).enumerate() {
                if grandpa.weight == 0
                    || grandpa.weight != pq.weight
                    || epoch.grandpa[..index]
                        .iter()
                        .any(|peer| peer.key == grandpa.key)
                    || epoch.post_quantum[..index]
                        .iter()
                        .any(|peer| peer.public_key == pq.public_key)
                {
                    return None;
                }
            }
        }
        Some(Self { genesis, epochs })
    }

    /// The node must use its native GRANDPA verifier and authenticated ancestry,
    /// and keep this check and its finality write under the same import lock.
    pub fn check_certificate(
        &self,
        current: &AcceptedCheckpoint,
        candidate: &Checkpoint,
        certificate: &[u8],
        verify_legacy: impl FnOnce(&Checkpoint, &[GrandpaAuthority]) -> bool,
        is_descendant: impl FnOnce(&AcceptedCheckpoint, &Checkpoint) -> bool,
    ) -> bool {
        if candidate.genesis != self.genesis || candidate.block_number <= current.height {
            return false;
        }
        let Some(epoch) = self
            .epochs
            .iter()
            .rev()
            .find(|epoch| epoch.first_block <= candidate.block_number)
        else {
            return false;
        };
        candidate.set_id == epoch.set_id
            && current.height >= epoch.first_block - 1
            && is_descendant(current, candidate)
            && verify_legacy(candidate, epoch.grandpa)
            && verify_certificate(certificate, candidate, epoch.post_quantum).is_ok()
    }
}

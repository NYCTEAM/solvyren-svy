use crate::certificate::verify_certificate;
use crate::{Authority, Checkpoint, Endorsement, verify_checkpoint};

/// An activation rule for a research checkpoint consumer. The genesis, birth
/// height, authority set and legacy verifier must come from trusted chain state.
/// This does not select a chain head or alter GRANDPA's native vote protocol.
pub struct CheckpointTransition<'a> {
    pub genesis: [u8; 32],
    pub first_hybrid_block: u32,
    pub post_quantum_set_id: u64,
    pub post_quantum_authorities: &'a [Authority<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcceptedCheckpoint {
    pub height: u32,
    pub hash: [u8; 32],
}

impl CheckpointTransition<'_> {
    /// Advance a consumer's checkpoint only after canonical ancestry and both
    /// proof rules pass. The node must resolve ancestry on its own verified chain.
    pub fn advance(
        &self,
        current: &mut AcceptedCheckpoint,
        candidate: &Checkpoint,
        endorsements: &[Endorsement<'_>],
        verify_legacy: impl FnOnce(&Checkpoint) -> bool,
        is_descendant: impl FnOnce(&AcceptedCheckpoint, &Checkpoint) -> bool,
    ) -> bool {
        if !self.can_advance(current, candidate, is_descendant)
            || !self.verify(candidate, endorsements, verify_legacy)
        {
            return false;
        }
        *current = AcceptedCheckpoint {
            height: candidate.block_number,
            hash: candidate.block_hash,
        };
        true
    }

    /// Check a native finality candidate and its detached proof before a caller
    /// commits finality. A caller must pass the previous trusted finality and
    /// keep that check and the subsequent commit under the same import lock.
    pub fn check_certificate(
        &self,
        current: &AcceptedCheckpoint,
        candidate: &Checkpoint,
        certificate: Option<&[u8]>,
        verify_legacy: impl FnOnce(&Checkpoint) -> bool,
        is_descendant: impl FnOnce(&AcceptedCheckpoint, &Checkpoint) -> bool,
    ) -> bool {
        if !self.can_advance(current, candidate, is_descendant) {
            return false;
        }
        if candidate.block_number < self.first_hybrid_block {
            return certificate.is_none() && verify_legacy(candidate);
        }
        candidate.set_id == self.post_quantum_set_id
            && verify_legacy(candidate)
            && certificate.is_some_and(|proof| {
                verify_certificate(proof, candidate, self.post_quantum_authorities).is_ok()
            })
    }

    fn can_advance(
        &self,
        current: &AcceptedCheckpoint,
        candidate: &Checkpoint,
        is_descendant: impl FnOnce(&AcceptedCheckpoint, &Checkpoint) -> bool,
    ) -> bool {
        candidate.genesis == self.genesis
            && candidate.block_number > current.height
            && (current.height >= self.first_hybrid_block
                || candidate.block_number <= self.first_hybrid_block)
            && is_descendant(current, candidate)
    }

    pub fn verify(
        &self,
        checkpoint: &Checkpoint,
        endorsements: &[Endorsement<'_>],
        verify_legacy: impl FnOnce(&Checkpoint) -> bool,
    ) -> bool {
        if checkpoint.genesis != self.genesis {
            return false;
        }
        if checkpoint.block_number < self.first_hybrid_block {
            return endorsements.is_empty() && verify_legacy(checkpoint);
        }
        checkpoint.set_id == self.post_quantum_set_id
            && verify_legacy(checkpoint)
            && verify_checkpoint(checkpoint, self.post_quantum_authorities, endorsements)
    }
}

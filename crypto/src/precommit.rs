//! Bounded precommit wire decoding and authentication using a caller-supplied trust root.

use crate::{CHECKPOINT_CONTEXT, Checkpoint, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, verify};

const MAGIC: &[u8; 8] = b"SVYVOTE1";
pub const PRECOMMIT_FRAME_BYTES: usize = 8 + 1 + 84 + SIGNATURE_BYTES;

pub struct Precommit<'a> {
    pub index: usize,
    pub payload: &'a [u8; 84],
    pub signature: &'a [u8; SIGNATURE_BYTES],
}

impl<'a> Precommit<'a> {
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let frame: &[u8; PRECOMMIT_FRAME_BYTES] = frame.try_into().ok()?;
        if &frame[..8] != MAGIC {
            return None;
        }
        Some(Self {
            index: frame[8].into(),
            payload: frame[9..93].try_into().ok()?,
            signature: frame[93..].try_into().ok()?,
        })
    }

    /// The caller obtains the key from the authenticated set, never from this frame.
    pub fn authenticate_payload(&self, key: &[u8; PUBLIC_KEY_BYTES]) -> bool {
        verify(key, CHECKPOINT_CONTEXT, self.payload, self.signature)
    }

    /// Check an endorsement against the exact precommit requested by the local voter.
    pub fn authenticate(
        &self,
        checkpoint: &Checkpoint,
        index: usize,
        key: &[u8; PUBLIC_KEY_BYTES],
    ) -> bool {
        self.index == index
            && *self.payload == checkpoint.signing_bytes()
            && self.authenticate_payload(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Keypair, MlDsa65, SigningKey};

    #[test]
    fn authenticates_a_precommit_at_production_scale_without_accepting_other_targets() {
        let key = SigningKey::<MlDsa65>::from_seed(&[47; 32].into());
        let public_key = key.verifying_key().encode().into();
        let checkpoint = Checkpoint {
            genesis: [1; 32],
            set_id: 0,
            round: 1_200_000,
            block_number: 156_887,
            block_hash: [9; 32],
        };
        let payload = checkpoint.signing_bytes();
        let signature = key
            .expanded_key()
            .sign_deterministic(&payload, CHECKPOINT_CONTEXT)
            .unwrap()
            .encode();
        let mut frame = [0; PRECOMMIT_FRAME_BYTES];
        frame[..8].copy_from_slice(MAGIC);
        frame[8] = 1;
        frame[9..93].copy_from_slice(&payload);
        frame[93..].copy_from_slice(signature.as_slice());

        let vote = Precommit::decode(&frame).unwrap();
        assert!(vote.authenticate(&checkpoint, 1, &public_key));
        assert!(!vote.authenticate(&checkpoint, 0, &public_key));
        let wrong_round = Checkpoint {
            round: checkpoint.round + 1,
            ..checkpoint
        };
        assert!(!vote.authenticate(&wrong_round, 1, &public_key));
        assert!(Precommit::decode(&frame[..PRECOMMIT_FRAME_BYTES - 1]).is_none());
        frame[PRECOMMIT_FRAME_BYTES - 1] ^= 1;
        assert!(
            !Precommit::decode(&frame)
                .unwrap()
                .authenticate_payload(&public_key)
        );
    }
}

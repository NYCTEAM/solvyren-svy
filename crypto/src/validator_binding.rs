//! Proof of possession for pairing a GRANDPA vote key with an ML-DSA vote key.

use ed25519_dalek::{Signature, VerifyingKey};

use crate::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, verify};

pub const VALIDATOR_BINDING_CONTEXT: &[u8] = b"Solvyren/validator-binding/v1";
const PAYLOAD_BYTES: usize = VALIDATOR_BINDING_CONTEXT.len() + 84 + PUBLIC_KEY_BYTES;

pub struct ValidatorBinding<'a> {
    pub genesis: [u8; 32],
    pub set_id: u64,
    pub first_block: u32,
    pub grandpa_key: [u8; 32],
    pub weight: u64,
    pub post_quantum_key: &'a [u8; PUBLIC_KEY_BYTES],
}

pub struct BindingProof<'a> {
    pub grandpa_signature: &'a [u8; 64],
    pub post_quantum_signature: &'a [u8; SIGNATURE_BYTES],
}

impl ValidatorBinding<'_> {
    pub fn signing_bytes(&self) -> [u8; PAYLOAD_BYTES] {
        let mut bytes = [0; PAYLOAD_BYTES];
        let (domain, fields) = bytes.split_at_mut(VALIDATOR_BINDING_CONTEXT.len());
        domain.copy_from_slice(VALIDATOR_BINDING_CONTEXT);
        fields[..32].copy_from_slice(&self.genesis);
        fields[32..40].copy_from_slice(&self.set_id.to_le_bytes());
        fields[40..44].copy_from_slice(&self.first_block.to_le_bytes());
        fields[44..76].copy_from_slice(&self.grandpa_key);
        fields[76..84].copy_from_slice(&self.weight.to_le_bytes());
        fields[84..].copy_from_slice(self.post_quantum_key);
        bytes
    }

    pub fn verify(&self, proof: &BindingProof<'_>) -> bool {
        if self.first_block == 0 || self.weight == 0 {
            return false;
        }
        let Ok(grandpa_key) = VerifyingKey::from_bytes(&self.grandpa_key) else {
            return false;
        };
        let payload = self.signing_bytes();
        grandpa_key
            .verify_strict(&payload, &Signature::from_bytes(proof.grandpa_signature))
            .is_ok()
            && verify(
                self.post_quantum_key,
                VALIDATOR_BINDING_CONTEXT,
                &payload,
                proof.post_quantum_signature,
            )
    }
}

use schnorrkel::{PublicKey, Signature};

use crate::{PUBLIC_KEY_BYTES, WalletAuthorization, verify};

pub const LEGACY_BINDING_CONTEXT: &[u8] = b"Solvyren/sr25519-key-binding/v1";
pub const PQ_BINDING_CONTEXT: &[u8] = b"Solvyren/ML-DSA-key-binding/v1";

pub struct KeyBinding<'a> {
    pub genesis: [u8; 32],
    pub account: [u8; 32],
    pub nonce: u64,
    pub valid_through: u32,
    pub new_key: &'a [u8; PUBLIC_KEY_BYTES],
}

impl KeyBinding<'_> {
    pub fn signing_bytes(&self) -> [u8; 76 + PUBLIC_KEY_BYTES] {
        let mut bytes = [0; 76 + PUBLIC_KEY_BYTES];
        bytes[..32].copy_from_slice(&self.genesis);
        bytes[32..64].copy_from_slice(&self.account);
        bytes[64..72].copy_from_slice(&self.nonce.to_le_bytes());
        bytes[72..76].copy_from_slice(&self.valid_through.to_le_bytes());
        bytes[76..].copy_from_slice(self.new_key);
        bytes
    }
}

/// Isolated state machine for an existing sr25519 account. The caller supplies
/// trusted chain state and persists this state atomically with the transaction.
/// The account identity remains the original sr25519 public key.
pub struct WalletMigration {
    genesis: [u8; 32],
    account: [u8; 32],
    nonce: u64,
    registered_key: Option<[u8; PUBLIC_KEY_BYTES]>,
}

impl WalletMigration {
    pub fn new(genesis: [u8; 32], account: [u8; 32], nonce: u64) -> Self {
        Self {
            genesis,
            account,
            nonce,
            registered_key: None,
        }
    }

    pub fn bind(
        &mut self,
        request: &KeyBinding<'_>,
        current_block: u32,
        legacy_signature: &[u8],
        new_signature: &[u8],
    ) -> bool {
        if self.registered_key.is_some()
            || request.genesis != self.genesis
            || request.account != self.account
            || request.nonce != self.nonce
            || current_block > request.valid_through
        {
            return false;
        }
        let (Ok(key), Ok(signature), Some(next_nonce)) = (
            PublicKey::from_bytes(&self.account),
            Signature::from_bytes(legacy_signature),
            self.nonce.checked_add(1),
        ) else {
            return false;
        };
        let payload = request.signing_bytes();
        if key
            .verify_simple(LEGACY_BINDING_CONTEXT, &payload, &signature)
            .is_err()
            || !verify(request.new_key, PQ_BINDING_CONTEXT, &payload, new_signature)
        {
            return false;
        }
        self.registered_key = Some(*request.new_key);
        self.nonce = next_nonce;
        true
    }

    pub fn authorize(&mut self, intent_hash: [u8; 32], signature: &[u8]) -> bool {
        let (Some(key), Some(next_nonce)) = (&self.registered_key, self.nonce.checked_add(1))
        else {
            return false;
        };
        let intent = WalletAuthorization {
            genesis: self.genesis,
            account: self.account,
            nonce: self.nonce,
            intent_hash,
        };
        if !intent.verify(key, signature) {
            return false;
        }
        self.nonce = next_nonce;
        true
    }
}

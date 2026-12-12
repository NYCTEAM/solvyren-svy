#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "validator-signer")]
extern crate std;

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

pub mod certificate;
pub mod grandpa;
pub mod migration;
pub mod precommit;
#[cfg(feature = "validator-signer")]
pub mod relay;
pub mod rotation;
#[cfg(feature = "validator-signer")]
pub mod signer;
#[cfg(feature = "validator-signer")]
pub mod signer_spool;
pub mod transition;
pub mod validator_binding;

pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;
pub const CHECKPOINT_CONTEXT: &[u8] = b"Solvyren/finality-checkpoint/v1";
pub const WALLET_CONTEXT: &[u8] = b"Solvyren/wallet-authorization/v1";
const MAX_AUTHORITIES: usize = 128;

pub struct Checkpoint {
    pub genesis: [u8; 32],
    pub set_id: u64,
    pub round: u64,
    pub block_number: u32,
    pub block_hash: [u8; 32],
}

impl Checkpoint {
    pub fn signing_bytes(&self) -> [u8; 84] {
        let mut bytes = [0; 84];
        bytes[..32].copy_from_slice(&self.genesis);
        bytes[32..40].copy_from_slice(&self.set_id.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.round.to_le_bytes());
        bytes[48..52].copy_from_slice(&self.block_number.to_le_bytes());
        bytes[52..].copy_from_slice(&self.block_hash);
        bytes
    }
}

pub struct Authority<'a> {
    pub public_key: &'a [u8; PUBLIC_KEY_BYTES],
    pub weight: u64,
}

pub struct Endorsement<'a> {
    pub authority_index: usize,
    pub signature: &'a [u8],
}

/// Verifies a research checkpoint certificate against an independently trusted
/// authority list for `checkpoint.set_id`. Chain selection and GRANDPA voting
/// rules remain the caller's responsibility.
pub fn verify_checkpoint(
    checkpoint: &Checkpoint,
    authorities: &[Authority<'_>],
    endorsements: &[Endorsement<'_>],
) -> bool {
    if authorities.is_empty()
        || authorities.len() > MAX_AUTHORITIES
        || endorsements.len() > authorities.len()
    {
        return false;
    }

    let mut total_weight = 0u128;
    for (index, authority) in authorities.iter().enumerate() {
        if authority.weight == 0
            || authorities[..index]
                .iter()
                .any(|earlier| earlier.public_key == authority.public_key)
        {
            return false;
        }
        total_weight += u128::from(authority.weight);
    }

    let bytes = checkpoint.signing_bytes();
    let mut signed_weight = 0u128;
    let mut previous = None;
    for endorsement in endorsements {
        let index = endorsement.authority_index;
        let Some(authority) = authorities.get(index) else {
            return false;
        };
        if previous.is_some_and(|earlier| earlier >= index)
            || !verify(
                authority.public_key,
                CHECKPOINT_CONTEXT,
                &bytes,
                endorsement.signature,
            )
        {
            return false;
        }
        previous = Some(index);
        signed_weight += u128::from(authority.weight);
    }
    signed_weight * 3 > total_weight * 2
}

pub struct WalletAuthorization {
    pub genesis: [u8; 32],
    pub account: [u8; 32],
    pub nonce: u64,
    pub intent_hash: [u8; 32],
}

impl WalletAuthorization {
    pub fn signing_bytes(&self) -> [u8; 104] {
        let mut bytes = [0; 104];
        bytes[..32].copy_from_slice(&self.genesis);
        bytes[32..64].copy_from_slice(&self.account);
        bytes[64..72].copy_from_slice(&self.nonce.to_le_bytes());
        bytes[72..].copy_from_slice(&self.intent_hash);
        bytes
    }

    /// The caller must look up the account's registered key and enforce the nonce.
    pub fn verify(&self, registered_key: &[u8; PUBLIC_KEY_BYTES], signature: &[u8]) -> bool {
        verify(
            registered_key,
            WALLET_CONTEXT,
            &self.signing_bytes(),
            signature,
        )
    }
}

fn verify(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    let encoded_key = EncodedVerifyingKey::<MlDsa65>::from(*public_key);
    VerifyingKey::<MlDsa65>::decode(&encoded_key).verify_with_context(message, context, &signature)
}

#[cfg(test)]
mod tests {
    use super::verify;

    #[test]
    fn matches_nist_acvp_positive_and_negative_vectors() {
        fn field<'a>(input: &mut &'a [u8]) -> &'a [u8] {
            let size = u16::from_be_bytes(input[..2].try_into().unwrap()) as usize;
            let (data, rest) = input[2..].split_at(size);
            *input = rest;
            data
        }

        for (mut input, valid) in [
            (
                &include_bytes!("../tests/fixtures/nist-acvp-sigver-31.bin")[..],
                false,
            ),
            (
                &include_bytes!("../tests/fixtures/nist-acvp-sigver-32.bin")[..],
                true,
            ),
        ] {
            let public = field(&mut input).try_into().unwrap();
            let signature = field(&mut input);
            let context = field(&mut input);
            let message = field(&mut input);
            assert!(input.is_empty());
            assert_eq!(verify(public, context, message, signature), valid);
        }
    }
}

use crate::precommit::Precommit;
use crate::{
    Authority, Checkpoint, Endorsement, MAX_AUTHORITIES, SIGNATURE_BYTES, verify_checkpoint,
};

const DOMAIN: &[u8; 8] = b"SVYPQC01";
const COUNT_BYTES: usize = 2;
const RECORD_BYTES: usize = 2 + SIGNATURE_BYTES;
pub const INCUMBENT_CERTIFICATE_BYTES: usize = DOMAIN.len() + COUNT_BYTES + 2 * RECORD_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateError {
    InvalidEncoding,
    InvalidEndorsements,
}

/// Encode an incumbent V12 certificate from two exact-target wire endorsements.
/// The caller supplies the finalized, roster-ordered public keys.
pub fn incumbent_certificate(
    checkpoint: &Checkpoint,
    authorities: &[Authority<'_>; 2],
    first: &[u8],
    second: &[u8],
) -> Result<[u8; INCUMBENT_CERTIFICATE_BYTES], CertificateError> {
    let first = Precommit::decode(first).ok_or(CertificateError::InvalidEncoding)?;
    let second = Precommit::decode(second).ok_or(CertificateError::InvalidEncoding)?;
    let votes = if first.index <= second.index {
        [first, second]
    } else {
        [second, first]
    };
    if authorities.iter().any(|authority| authority.weight != 1)
        || authorities[0].public_key == authorities[1].public_key
        || votes[0].index != 0
        || votes[1].index != 1
    {
        return Err(CertificateError::InvalidEndorsements);
    }
    let mut result = [0; INCUMBENT_CERTIFICATE_BYTES];
    result[..8].copy_from_slice(DOMAIN);
    result[8..10].copy_from_slice(&2u16.to_le_bytes());
    for (index, vote) in votes.iter().enumerate() {
        if !vote.authenticate(checkpoint, index, authorities[index].public_key) {
            return Err(CertificateError::InvalidEndorsements);
        }
        let start = 10 + index * RECORD_BYTES;
        result[start..start + 2].copy_from_slice(&(index as u16).to_le_bytes());
        result[start + 2..start + RECORD_BYTES].copy_from_slice(vote.signature);
    }
    Ok(result)
}

/// Verify a detached certificate against the checkpoint and authority list
/// resolved by the caller. The wire format carries only sorted signer indices
/// and signatures. It cannot supply its own chain, target, round or voter set.
pub fn verify_certificate(
    encoded: &[u8],
    checkpoint: &Checkpoint,
    authorities: &[Authority<'_>],
) -> Result<(), CertificateError> {
    let Some(body) = encoded.strip_prefix(DOMAIN) else {
        return Err(CertificateError::InvalidEncoding);
    };
    let Some((count, records)) = body.split_first_chunk::<COUNT_BYTES>() else {
        return Err(CertificateError::InvalidEncoding);
    };
    let count = usize::from(u16::from_le_bytes(*count));
    if count == 0 || count > MAX_AUTHORITIES || records.len() != count * RECORD_BYTES {
        return Err(CertificateError::InvalidEncoding);
    }
    let mut endorsements = [const {
        Endorsement {
            authority_index: 0,
            signature: &[],
        }
    }; MAX_AUTHORITIES];
    for (endorsement, record) in endorsements
        .iter_mut()
        .zip(records.chunks_exact(RECORD_BYTES))
    {
        *endorsement = Endorsement {
            authority_index: usize::from(u16::from_le_bytes([record[0], record[1]])),
            signature: &record[2..],
        };
    }
    if !verify_checkpoint(checkpoint, authorities, &endorsements[..count]) {
        return Err(CertificateError::InvalidEndorsements);
    }
    Ok(())
}

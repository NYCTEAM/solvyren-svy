//! Native signing with a registered key and an exclusively held vote journal.
//!
//! A node resolves the binding from finalized state and supplies the local key
//! from validator custody. Creation of a new journal is a separate setup step.
//! A standby must take over the same journal after the former signer stops.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

use ed25519_dalek::{Signature, VerifyingKey};
use ml_dsa::{Keypair, MlDsa65, SigningKey};

use crate::{CHECKPOINT_CONTEXT, Checkpoint, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, grandpa};

const JOURNAL_TAG: &[u8; 8] = b"SVYSIG01";
const HEADER_BYTES: usize = 8 + 32 + 8 + 4 + 32 + PUBLIC_KEY_BYTES;
const VOTE_BYTES: usize = 8 + 4 + 32 + 64;

/// The caller must derive this binding from the active, finalized validator registry.
pub struct RegisteredSigner {
    pub genesis: [u8; 32],
    pub set_id: u64,
    pub first_block: u32,
    pub grandpa_key: [u8; 32],
    pub pq_key: [u8; PUBLIC_KEY_BYTES],
}

impl RegisteredSigner {
    fn header(&self) -> [u8; HEADER_BYTES] {
        let mut header = [0; HEADER_BYTES];
        header[..8].copy_from_slice(JOURNAL_TAG);
        header[8..40].copy_from_slice(&self.genesis);
        header[40..48].copy_from_slice(&self.set_id.to_le_bytes());
        header[48..52].copy_from_slice(&self.first_block.to_le_bytes());
        header[52..84].copy_from_slice(&self.grandpa_key);
        header[84..].copy_from_slice(&self.pq_key);
        header
    }
}

#[derive(Debug)]
pub enum SignerError {
    Journal(io::Error),
    JournalBusy,
    InvalidJournal,
    InvalidBinding,
    WrongTarget,
    InvalidNativeSignature,
    EarlierRound,
    ConflictingVote,
    SigningFailed,
}

impl From<io::Error> for SignerError {
    fn from(error: io::Error) -> Self {
        Self::Journal(error)
    }
}

pub struct ValidatorSigner<'a> {
    binding: RegisteredSigner,
    grandpa_key: VerifyingKey,
    pq_key: &'a SigningKey<MlDsa65>,
    journal: File,
    latest: Option<Checkpoint>,
    journal_failed: bool,
}

impl<'a> ValidatorSigner<'a> {
    pub fn initialize(
        path: &Path,
        binding: RegisteredSigner,
        key: &'a SigningKey<MlDsa65>,
    ) -> Result<Self, SignerError> {
        Self::load(path, binding, key, true)
    }

    pub fn open(
        path: &Path,
        binding: RegisteredSigner,
        key: &'a SigningKey<MlDsa65>,
    ) -> Result<Self, SignerError> {
        Self::load(path, binding, key, false)
    }

    fn load(
        path: &Path,
        binding: RegisteredSigner,
        key: &'a SigningKey<MlDsa65>,
        initialize: bool,
    ) -> Result<Self, SignerError> {
        if binding.first_block == 0 || key.verifying_key().encode().as_slice() != binding.pq_key {
            return Err(SignerError::InvalidBinding);
        }
        let grandpa_key = VerifyingKey::from_bytes(&binding.grandpa_key)
            .map_err(|_| SignerError::InvalidBinding)?;
        let mut journal = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(initialize)
            .open(path)?;
        journal.try_lock().map_err(|_| SignerError::JournalBusy)?;
        if initialize {
            journal.write_all(&binding.header())?;
            journal.sync_all()?;
        }

        let length = journal.metadata()?.len();
        let bytes = length
            .checked_sub(HEADER_BYTES as u64)
            .ok_or(SignerError::InvalidJournal)?;
        if bytes % VOTE_BYTES as u64 != 0 {
            return Err(SignerError::InvalidJournal);
        }
        journal.seek(SeekFrom::Start(0))?;
        let mut header = [0; HEADER_BYTES];
        journal.read_exact(&mut header)?;
        if header != binding.header() {
            return Err(SignerError::InvalidJournal);
        }
        let latest = if bytes == 0 {
            None
        } else {
            journal.seek(SeekFrom::End(-(VOTE_BYTES as i64)))?;
            let mut record = [0; VOTE_BYTES];
            journal.read_exact(&mut record)?;
            let checkpoint = Checkpoint {
                genesis: binding.genesis,
                set_id: binding.set_id,
                round: u64::from_le_bytes(record[..8].try_into().unwrap()),
                block_number: u32::from_le_bytes(record[8..12].try_into().unwrap()),
                block_hash: record[12..44].try_into().unwrap(),
            };
            if checkpoint.block_number < binding.first_block
                || grandpa_key
                    .verify_strict(
                        &grandpa::precommit_message(&checkpoint),
                        &Signature::from_bytes(record[44..].try_into().unwrap()),
                    )
                    .is_err()
            {
                return Err(SignerError::InvalidJournal);
            }
            Some(checkpoint)
        };
        Ok(Self {
            binding,
            grandpa_key,
            pq_key: key,
            journal,
            latest,
            journal_failed: false,
        })
    }

    /// Only sign an already authenticated native precommit for this validator.
    /// Persist the vote before computing a signature that can leave custody.
    pub fn endorse(
        &mut self,
        checkpoint: Checkpoint,
        native_signature: &[u8; 64],
    ) -> Result<[u8; SIGNATURE_BYTES], SignerError> {
        if self.journal_failed {
            return Err(SignerError::InvalidJournal);
        }
        if checkpoint.genesis != self.binding.genesis
            || checkpoint.set_id != self.binding.set_id
            || checkpoint.block_number < self.binding.first_block
        {
            return Err(SignerError::WrongTarget);
        }
        self.grandpa_key
            .verify_strict(
                &grandpa::precommit_message(&checkpoint),
                &Signature::from_bytes(native_signature),
            )
            .map_err(|_| SignerError::InvalidNativeSignature)?;
        let payload = checkpoint.signing_bytes();
        let same_round = if let Some(previous) = &self.latest {
            if checkpoint.round < previous.round {
                return Err(SignerError::EarlierRound);
            }
            let same_round = checkpoint.round == previous.round;
            if same_round && payload != previous.signing_bytes() {
                return Err(SignerError::ConflictingVote);
            }
            same_round
        } else {
            false
        };
        if !same_round {
            let mut record = [0; VOTE_BYTES];
            record[..8].copy_from_slice(&checkpoint.round.to_le_bytes());
            record[8..12].copy_from_slice(&checkpoint.block_number.to_le_bytes());
            record[12..44].copy_from_slice(&checkpoint.block_hash);
            record[44..].copy_from_slice(native_signature);
            if let Err(error) = self
                .journal
                .write_all(&record)
                .and_then(|()| self.journal.sync_all())
            {
                self.journal_failed = true;
                return Err(SignerError::Journal(error));
            }
            self.latest = Some(checkpoint);
        }
        Ok(self
            .pq_key
            .expanded_key()
            .sign_deterministic(&payload, CHECKPOINT_CONTEXT)
            .map_err(|_| SignerError::SigningFailed)?
            .encode()
            .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey as Ed25519Key};
    use std::{
        env, fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn checkpoint(round: u64, block_hash: [u8; 32]) -> Checkpoint {
        Checkpoint {
            genesis: [13; 32],
            set_id: 0,
            round,
            block_number: 160_000,
            block_hash,
        }
    }

    #[test]
    fn rejects_conflicting_votes_after_reopen_and_excludes_a_second_writer() {
        let ed = Ed25519Key::from_bytes(&[17; 32]);
        let pq = SigningKey::<MlDsa65>::from_seed(&[19; 32].into());
        let binding = || RegisteredSigner {
            genesis: [13; 32],
            set_id: 0,
            first_block: 159_995,
            grandpa_key: ed.verifying_key().to_bytes(),
            pq_key: pq.verifying_key().encode().into(),
        };
        let directory = env::temp_dir().join(std::format!(
            "svy-signer-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let journal = directory.join("seat.journal");
        assert!(matches!(
            ValidatorSigner::open(&journal, binding(), &pq),
            Err(SignerError::Journal(_))
        ));

        let mut signer = ValidatorSigner::initialize(&journal, binding(), &pq).unwrap();
        assert!(matches!(
            ValidatorSigner::open(&journal, binding(), &pq),
            Err(SignerError::JournalBusy)
        ));
        let round = 1_200_001;
        let target = checkpoint(round, [1; 32]);
        let signature =
            |target: &Checkpoint| ed.sign(&grandpa::precommit_message(target)).to_bytes();
        assert!(matches!(
            signer.endorse(target, &[0; 64]),
            Err(SignerError::InvalidNativeSignature)
        ));
        let target = checkpoint(round, [1; 32]);
        let native = signature(&target);
        let endorsed = signer.endorse(target, &native).unwrap();
        assert!(crate::verify(
            &binding().pq_key,
            CHECKPOINT_CONTEXT,
            &checkpoint(round, [1; 32]).signing_bytes(),
            &endorsed
        ));
        drop(signer);

        let mut signer = ValidatorSigner::open(&journal, binding(), &pq).unwrap();
        let conflict = checkpoint(round, [2; 32]);
        let conflicting_signature = signature(&conflict);
        assert!(matches!(
            signer.endorse(conflict, &conflicting_signature),
            Err(SignerError::ConflictingVote)
        ));
        assert_eq!(
            signer.endorse(checkpoint(round, [1; 32]), &native).unwrap(),
            endorsed
        );
        let earlier = checkpoint(round - 1, [3; 32]);
        let earlier_signature = signature(&earlier);
        assert!(matches!(
            signer.endorse(earlier, &earlier_signature),
            Err(SignerError::EarlierRound)
        ));
        let wrong_key = SigningKey::<MlDsa65>::from_seed(&[21; 32].into());
        assert!(matches!(
            ValidatorSigner::open(&journal, binding(), &wrong_key),
            Err(SignerError::InvalidBinding)
        ));
        drop(signer);

        OpenOptions::new()
            .append(true)
            .open(&journal)
            .unwrap()
            .write_all(&[0])
            .unwrap();
        assert!(matches!(
            ValidatorSigner::open(&journal, binding(), &pq),
            Err(SignerError::InvalidJournal)
        ));
        fs::remove_file(journal).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}

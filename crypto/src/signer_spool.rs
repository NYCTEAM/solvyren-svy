//! Files shared only by a native voter and its local signer.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{
    CHECKPOINT_CONTEXT, Checkpoint, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, signer::ValidatorSigner,
};

const REQUEST_LEN: usize = 84 + 64;
static TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn publish(directory: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    let pending = directory.join(std::format!(
        ".{}.{}.pending",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let target = directory.join(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pending)?;
    let saved = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    let result = saved.and_then(|()| match fs::hard_link(&pending, &target) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let mut previous = std::vec::Vec::new();
            let file = match File::open(&target) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return fs::hard_link(&pending, &target);
                }
                Err(error) => return Err(error),
            };
            file.take(data.len() as u64 + 1)
                .read_to_end(&mut previous)?;
            if previous == data { Ok(()) } else { Err(error) }
        }
        other => other,
    });
    let cleanup = fs::remove_file(&pending);
    result.and(cleanup)
}

pub fn queue(
    directory: &Path,
    seat: u8,
    target: &Checkpoint,
    signature: &[u8; 64],
) -> io::Result<()> {
    assert!(seat < 2, "the incumbent set has two seats");
    let mut data = [0; REQUEST_LEN];
    data[..84].copy_from_slice(&target.signing_bytes());
    data[84..].copy_from_slice(signature);
    publish(
        directory,
        &std::format!("{}-{}-{seat}.native", target.set_id, target.round),
        &data,
    )
}

pub fn write_endorsement(
    directory: &Path,
    seat: u8,
    signer: &mut ValidatorSigner<'_>,
    request: &[u8],
) -> io::Result<()> {
    if seat > 1 || request.len() != REQUEST_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid native vote envelope",
        ));
    }
    let target = Checkpoint {
        genesis: request[..32].try_into().unwrap(),
        set_id: u64::from_le_bytes(request[32..40].try_into().unwrap()),
        round: u64::from_le_bytes(request[40..48].try_into().unwrap()),
        block_number: u32::from_le_bytes(request[48..52].try_into().unwrap()),
        block_hash: request[52..84].try_into().unwrap(),
    };
    let name = std::format!("{}-{}-{seat}.vote", target.set_id, target.round);
    let signature = signer
        .endorse(target, request[84..].try_into().unwrap())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, std::format!("{error:?}")))?;
    let mut vote = [0; 84 + SIGNATURE_BYTES];
    vote[..84].copy_from_slice(&request[..84]);
    vote[84..].copy_from_slice(&signature);
    publish(directory, &name, &vote)
}

pub fn matches_endorsement(key: &[u8; PUBLIC_KEY_BYTES], request: &[u8], saved: &[u8]) -> bool {
    request.len() == REQUEST_LEN
        && saved.len() == 84 + SIGNATURE_BYTES
        && saved[..84] == request[..84]
        && crate::verify(key, CHECKPOINT_CONTEXT, &saved[..84], &saved[84..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{grandpa, signer::RegisteredSigner};
    use ed25519_dalek::{Signer, SigningKey as LegacyKey};
    use ml_dsa::{Keypair, MlDsa65, SigningKey};

    #[test]
    fn queues_exact_native_vote_and_republishes_a_verified_endorsement_after_restart() {
        let dir = std::env::temp_dir().join(std::format!(
            "svy-signer-spool-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let native = LegacyKey::from_bytes(&[1; 32]);
        let pq = SigningKey::<MlDsa65>::from_seed(&[2; 32].into());
        let key = pq.verifying_key().encode().into();
        let target = Checkpoint {
            genesis: [3; 32],
            set_id: 0,
            round: 1_200_004,
            block_number: 160_650,
            block_hash: [4; 32],
        };
        let binding = || RegisteredSigner {
            genesis: target.genesis,
            set_id: 0,
            first_block: 160_648,
            grandpa_key: native.verifying_key().to_bytes(),
            pq_key: key,
        };
        let journal = dir.join("journal");
        let sig = native.sign(&grandpa::precommit_message(&target)).to_bytes();
        queue(&dir, 0, &target, &sig).unwrap();
        queue(&dir, 0, &target, &sig).unwrap();
        assert!(queue(&dir, 0, &target, &[0; 64]).is_err());
        let request = fs::read(dir.join("0-1200004-0.native")).unwrap();
        let mut signer = ValidatorSigner::initialize(&journal, binding(), &pq).unwrap();
        let mut damaged = request.clone();
        damaged[84] ^= 1;
        assert!(write_endorsement(&dir, 0, &mut signer, &damaged).is_err());
        write_endorsement(&dir, 0, &mut signer, &request).unwrap();
        let vote = dir.join("0-1200004-0.vote");
        let saved = fs::read(&vote).unwrap();
        assert!(matches_endorsement(&key, &request, &saved));
        drop(signer);
        let mut signer = ValidatorSigner::open(&journal, binding(), &pq).unwrap();
        write_endorsement(&dir, 0, &mut signer, &request).unwrap();
        assert_eq!(fs::read(vote).unwrap(), saved);
        drop(signer);
        fs::remove_dir_all(&dir).unwrap();
    }
}

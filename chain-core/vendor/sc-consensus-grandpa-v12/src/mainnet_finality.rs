//! V12 producer and follower admission check for the already imported target.

use std::{fs::File, io::Read, net::SocketAddr, path::PathBuf, time::Duration};

use codec::{DecodeAll, Encode};
use sp_consensus_grandpa::AuthorityId;
use sp_core::H256;
use svy_post_quantum_candidate::{
    Authority, Checkpoint, PUBLIC_KEY_BYTES,
    certificate::{INCUMBENT_CERTIFICATE_BYTES, verify_certificate},
    relay, signer_spool,
};

const GENESIS: &str = "0x678107bc4d21a4e7f9b12ee817af0c93f074cf04fbd7ee716976af42ca92f4c8";
const CERT_LIMIT: usize = INCUMBENT_CERTIFICATE_BYTES;

// Only this process's local pending GRANDPA targets may produce requests.
// Network hints never confer authority. Each candidate must verify for this round.
type Queue = std::collections::VecDeque<[u8;32]>;
static REQUESTS: std::sync::Mutex<Queue> = std::sync::Mutex::new(Queue::new());
type Replies = std::collections::VecDeque<([u8;32],Vec<u8>)>;
static REPLIES: std::sync::Mutex<Replies> = std::sync::Mutex::new(Replies::new());
pub fn next_svy_request() -> Option<[u8;32]> {
    REQUESTS.lock().ok()?.pop_front()
}
pub fn cache_svy_reply(hash:[u8;32], data:Vec<u8>) {
    if data.len()!=CERT_LIMIT || !data.starts_with(b"SVYPQC01") {return}
    let Ok(mut replies)=REPLIES.lock() else {return};
    if !replies.iter().any(|(h,d)| *h==hash && *d==data) {
        if replies.len()>=32 { replies.pop_front(); }
        replies.push_back((hash,data));
    }
}
pub(crate) struct Required {
    target: Checkpoint,
    keys: [[u8; PUBLIC_KEY_BYTES]; 2],
}

fn marker(raw: Option<Vec<u8>>) -> Result<Option<u32>, String> {
    raw.map(|bytes| {
        u32::decode_all(&mut bytes.as_slice())
            .map_err(|_| "invalid incumbent activation marker".into())
    })
    .transpose()
}

pub(crate) fn required(
    genesis: &impl Encode,
    hash: &impl Encode,
    number: &impl Encode,
    set_id: u64,
    round: u64,
    authorities: &[(AuthorityId, u64)],
    mut finalized_state: impl FnMut(Vec<u8>) -> Result<Option<Vec<u8>>, String>,
    mut target_state: impl FnMut(Vec<u8>) -> Result<Option<Vec<u8>>, String>,
) -> Result<Option<Required>, String> {
    let genesis: [u8; 32] = genesis
        .encode()
        .try_into()
        .map_err(|_| "invalid genesis hash")?;
    if H256::from(genesis) != GENESIS.parse::<H256>().expect("fixed SVY genesis") {
        return Ok(None);
    }
    let block_number = u32::decode_all(&mut number.encode().as_slice())
        .map_err(|_| "invalid SVY finality height")?;
    let activation_key = crate::validator_registry_reader::active_address(0);
    let finalized = marker(finalized_state(activation_key.clone())?)?;
    let at_target = marker(target_state(activation_key)?)?;
    if !crate::incumbent_boundary::active(block_number, finalized, at_target)
        .map_err(str::to_owned)?
    {
        return Ok(None);
    }
    if set_id != 0 || authorities.len() != 2 {
        return Err("the V12 incumbent set differs from the protected set".into());
    }
    let keys = crate::validator_registry_reader::read_keys(
        set_id,
        block_number,
        authorities,
        &mut finalized_state,
    )?;
    let keys = keys
        .try_into()
        .map_err(|_| "invalid number of incumbent keys")?;
    let block_hash = hash
        .encode()
        .try_into()
        .map_err(|_| "invalid SVY target hash")?;
    Ok(Some(Required {
        target: Checkpoint {
            genesis,
            set_id,
            round,
            block_number,
            block_hash,
        },
        keys,
    }))
}

impl Required {
    pub(crate) fn queue_native(&self, seat: u8, signature: &[u8; 64]) -> Result<(), String> {
        let directory = std::env::var_os("SVY_PQ_NATIVE_VOTE_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && path.is_dir())
            .ok_or("protected SVY voting requires a provisioned native vote directory")?;
        signer_spool::queue(&directory, seat, &self.target, signature)
            .map_err(|error| format!("could not publish native vote to local signer: {error}"))
    }

    fn authorities(&self) -> [Authority<'_>; 2] {
        [&self.keys[0], &self.keys[1]].map(|key| Authority {
            public_key: key,
            weight: 1,
        })
    }

    // This can perform I/O. Run before taking the database and authority locks.
    pub(crate) fn prepare(&self) -> Result<Vec<u8>, crate::Error> {
        if std::env::var_os("SVY_P2P_PROOF_PEERS").is_some() &&
            std::env::var_os("SVY_PQ_NATIVE_VOTE_DIR").is_none() {
            let hash=self.target.block_hash;
            let options: Vec<_> = REPLIES.lock().map_err(|_|crate::Error::Safety("reply lock".into()))?
                .iter().filter(|(h,_)| *h==hash).map(|(_,d)|d.clone()).collect();
            for cert in options {
                if self.verified_storage_key(&cert).is_ok() { return Ok(cert) }
            }
            if let Ok(mut q)=REQUESTS.lock() {
                if !q.contains(&hash) {
                    if q.len()>=8 { q.pop_front(); }
                    q.push_back(hash);
                }
            }
            if std::env::var_os("SVY_PQ_RELAY_PEERS").is_none() {
                return Err(crate::Error::SvyProofPending)
            }
        }
        self.prepare_local().map_err(crate::Error::Safety)
    }

    fn prepare_local(&self) -> Result<Vec<u8>, String> {
        if let Ok(config) = std::env::var("SVY_PQ_RELAY_PEERS") {
            let peers = config
                .split(',')
                .map(str::parse::<SocketAddr>)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "invalid SVY PQ relay peer address")?;
            return relay::collect(
                &peers,
                &self.target,
                &self.authorities(),
                Duration::from_secs(3),
            )
            .map(|certificate| certificate.to_vec())
            .map_err(|error| {
                format!("protected SVY relay could not supply certificate: {error:?}")
            });
        }
        self.read_from_disk()
    }

    fn read_from_disk(&self) -> Result<Vec<u8>, String> {
        let Checkpoint {
            set_id,
            round,
            block_number,
            block_hash,
            ..
        } = self.target;
        let directory = std::env::var_os("SVY_PQ_CERTIFICATE_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or("protected SVY finality requires an absolute certificate directory")?;
        let path = directory.join(format!(
            "{set_id}-{round}-{block_number}-{:x}.pq",
            H256::from(block_hash)
        ));
        let mut certificate = Vec::with_capacity(CERT_LIMIT);
        File::open(&path)
            .map_err(|error| {
                format!("missing protected SVY certificate for #{block_number}: {error}")
            })?
            .take((CERT_LIMIT + 1) as u64)
            .read_to_end(&mut certificate)
            .map_err(|error| error.to_string())?;
        Ok(certificate)
    }

    pub(crate) fn verified_storage_key(&self, certificate: &[u8]) -> Result<Vec<u8>, String> {
        if certificate.len() != CERT_LIMIT {
            return Err("invalid protected SVY certificate length".into());
        }
        verify_certificate(certificate, &self.target, &self.authorities())
            .map_err(|error| format!("invalid protected SVY certificate: {error:?}"))?;
        Ok([b"svy:pq:finality:v1:".as_slice(), &self.target.block_hash].concat())
    }
}

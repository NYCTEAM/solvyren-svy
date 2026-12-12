//! V12 incumbent warp proof and authenticated PoW state handoff.

use std::{fs::File, io::Read, path::PathBuf, sync::Arc};

use codec::{Decode, DecodeAll, Encode};
use eagle_runtime::{Header, opaque::Block};
use sc_client_api::AuxStore;
use sc_consensus::{
    BlockCheckParams, BlockImport, BlockImportParams, ForkChoiceStrategy, ImportResult,
};
use sc_network_sync::strategy::warp::{EncodedProof, VerificationResult, WarpSyncProvider};
use sp_blockchain::HeaderBackend;
use sp_consensus::{BlockOrigin, Error};
use sp_consensus_grandpa::{AuthorityList, GRANDPA_ENGINE_ID, GrandpaJustification, SetId};
use sp_core::{H256, ed25519};
use sp_runtime::{
    StateVersion,
    traits::{BlakeTwo256, Hash, Header as _},
};
use sp_trie::StorageProof;
use svy_post_quantum_candidate::{
    Authority, Checkpoint, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, certificate,
};

use crate::{
    mainnet_work_checkpoint::{self as work, Seat, Vote, WorkRow},
    service::FullClient,
};

type Failure = Box<dyn std::error::Error + Send + Sync>;
const MAGIC: &[u8; 8] = b"SVYPQW01";
const LIMIT: usize = 1024 * 1024;

#[derive(Encode, Decode)]
struct Witness {
    registration: Header,
    registration_proof: StorageProof,
    target_proof: StorageProof,
    pq: Vec<u8>,
    work: Vec<u8>,
    work_signatures: [(ed25519::Signature, [u8; SIGNATURE_BYTES]); 2],
}

fn aux(prefix: &[u8], hash: H256) -> Vec<u8> {
    [prefix, hash.as_bytes()].concat()
}

fn pending(hash: H256) -> Vec<u8> {
    aux(b"svy:pq:warp-pending:v1:", hash)
}
fn history(hash: H256) -> Vec<u8> {
    aux(b"svy:pq:warp-history:v1:", hash)
}

pub(crate) fn registered_anchor() -> Result<Option<H256>, Failure> {
    std::env::var_os("SVY_PQ_WARP_REGISTRY_ANCHOR")
        .map(|value| {
            let hash = value
                .to_str()
                .ok_or("invalid SVY warp registry anchor")?
                .parse::<H256>()?;
            if hash.is_zero() {
                return Err("zero SVY warp registry anchor".into());
            }
            Ok(hash)
        })
        .transpose()
}

fn registry(
    header: &Header,
    proof: StorageProof,
    target: u32,
    roster: &AuthorityList,
) -> Result<(u32, Vec<[u8; PUBLIC_KEY_BYTES]>), Failure> {
    use crate::mainnet_warp_registry as reg;
    let marker = reg::active_address(0);
    let set_key = [
        sp_core::twox_128(b"Grandpa"),
        sp_core::twox_128(b"CurrentSetId"),
    ]
    .concat();
    let mut addresses = vec![marker.clone(), set_key.clone()];
    addresses.extend(roster.iter().map(|(id, _)| reg::binding_address(0, id)));
    let mut records = sp_state_machine::read_proof_check::<BlakeTwo256, _>(
        *header.state_root(),
        proof,
        &addresses,
    )
    .map_err(|error| error.to_string())?;
    let first = records
        .get(&marker)
        .and_then(Option::as_ref)
        .ok_or("missing V12 activation")?;
    let first = u32::decode_all(&mut first.as_slice())?;
    let set = records
        .get(&set_key)
        .and_then(Option::as_ref)
        .ok_or("missing proved GRANDPA set ID")?;
    if u64::decode_all(&mut set.as_slice())? != 0 {
        return Err("unsupported proved GRANDPA set".into());
    }
    let keys = reg::read_keys(0, target, roster, |key| {
        records
            .remove(&key)
            .ok_or_else(|| "missing key proof".into())
    })?;
    Ok((first, keys))
}

pub(crate) struct Provider<P> {
    pub inner: P,
    pub client: Arc<FullClient>,
    pub anchor: H256,
}

impl<P: WarpSyncProvider<Block>> Provider<P> {
    fn verify_envelope(
        &self,
        classic: &EncodedProof,
        witness: Witness,
        set: SetId,
        roster: AuthorityList,
    ) -> Result<(VerificationResult<Block>, Vec<WorkRow>, Vec<u8>), Failure> {
        let genesis = self.client.info().genesis_hash;
        if genesis != work::GENESIS.parse::<H256>()?
            || set != 0
            || roster.len() != 2
            || roster.iter().any(|(_, weight)| *weight != 1)
            || witness.registration.hash() != self.anchor
        {
            return Err("unexpected V12 warp trust root".into());
        }
        let result = self.inner.verify(classic, set, roster.clone())?;
        let VerificationResult::Complete(out_set, out_roster, target, fragments) = &result else {
            return Err("V12 needs a complete incumbent proof".into());
        };
        let hash = target.hash();
        if *out_set != set
            || *out_roster != roster
            || fragments.len() != 1
            || fragments[0].0.hash() != hash
        {
            return Err("V12 warp cannot change the incumbent set".into());
        }
        let proof = fragments[0]
            .1
            .get(GRANDPA_ENGINE_ID)
            .ok_or("missing native justification")?;
        let native = GrandpaJustification::<Header>::decode_all(&mut proof.as_slice())?;
        let height = *target.number();
        if native.commit.target_hash != hash || native.commit.target_number != height {
            return Err("native proof target mismatch".into());
        }
        let (first, keys) = registry(
            &witness.registration,
            witness.registration_proof,
            height,
            &roster,
        )?;
        let target_registry = registry(target, witness.target_proof, height, &roster)?;
        if *witness.registration.number() >= first || target_registry != (first, keys.clone()) {
            return Err("V12 registry differs from the pinned pre-activation state".into());
        }
        let target_context = Checkpoint {
            genesis: genesis.into(),
            set_id: set,
            round: native.round,
            block_number: height,
            block_hash: hash.into(),
        };
        let pq_seats = keys
            .iter()
            .map(|key| Authority {
                public_key: key,
                weight: 1,
            })
            .collect::<Vec<_>>();
        certificate::verify_certificate(&witness.pq, &target_context, &pq_seats)
            .map_err(|error| format!("V12 warp endorsement rejected: {error:?}"))?;
        let seats = roster
            .iter()
            .zip(keys)
            .map(|((id, weight), pq)| {
                Ok(Seat {
                    legacy: ed25519::Public::from_raw(
                        id.encode().try_into().map_err(|_| "legacy key size")?,
                    ),
                    pq,
                    weight: *weight,
                })
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        let votes = witness
            .work_signatures
            .into_iter()
            .enumerate()
            .map(|(seat, (legacy, pq))| Vote { seat, legacy, pq })
            .collect::<Vec<_>>();
        let rows = work::restore(genesis, set, height, hash, &witness.work, &seats, &votes)?;
        Ok((result, rows.into(), witness.pq))
    }
}

impl<P: WarpSyncProvider<Block>> WarpSyncProvider<Block> for Provider<P> {
    fn generate(&self, start: H256) -> Result<EncodedProof, Failure> {
        if start != self.client.info().genesis_hash {
            return Err("V12 warp only supports a genesis start".into());
        }
        if let Some(data) = self.client.get_aux(b"svy:public:verified-warp:v1")? {
            return Ok(EncodedProof(data));
        }
        let classic = self.inner.generate(start)?;
        let roster = self.inner.current_authorities();
        let VerificationResult::Complete(_, _, header, _) =
            self.inner.verify(&classic, 0, roster.clone())?
        else {
            return Err("missing complete native proof".into());
        };
        let directory = std::env::var_os("SVY_PQ_WARP_WITNESS_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or("no local V12 warp witness directory")?;
        let path = directory.join(format!("{:x}.warp", header.hash()));
        let mut bytes = Vec::new();
        File::open(path)?
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len().saturating_add(classic.0.len()) > LIMIT {
            return Err("oversized V12 warp checkpoint".into());
        }
        self.verify_envelope(
            &classic,
            Witness::decode_all(&mut bytes.as_slice())?,
            0,
            roster,
        )?;
        let mut wire = MAGIC.to_vec();
        (classic.0, bytes).encode_to(&mut wire);
        if wire.len() > LIMIT {
            return Err("oversized V12 warp envelope".into());
        }
        Ok(EncodedProof(wire))
    }

    fn verify(
        &self,
        wire: &EncodedProof,
        set: SetId,
        roster: AuthorityList,
    ) -> Result<VerificationResult<Block>, Failure> {
        if wire.0.len() > LIMIT {
            return Err("oversized V12 warp envelope".into());
        }
        let mut input = wire
            .0
            .strip_prefix(MAGIC)
            .ok_or("missing V12 warp envelope")?;
        let (classic, witness) = <(Vec<u8>, Vec<u8>)>::decode_all(&mut input)?;
        let witness = Witness::decode_all(&mut witness.as_slice())?;
        let (result, work, certificate) =
            self.verify_envelope(&EncodedProof(classic), witness, set, roster)?;
        let VerificationResult::Complete(set, roster, header, _) = result else {
            return Err("missing verified V12 warp target".into());
        };
        let key = pending(header.hash());
        let state = (work, certificate).encode();
        self.client
            .insert_aux(&[(key.as_slice(), state.as_slice()),
                (b"svy:public:verified-warp:v1".as_slice(), wire.0.as_slice())], &[])?;
        // Carry the verified header into state sync; do not send it to the
        // block importer early as a bodyless, unexecuted block.
        Ok(VerificationResult::Complete(
            set,
            roster,
            header,
            Vec::new(),
        ))
    }

    fn current_authorities(&self) -> AuthorityList {
        self.inner.current_authorities()
    }
}

pub(crate) fn ready(client: &FullClient, block: &BlockImportParams<Block>) -> bool {
    block.with_state()
        && block.origin == BlockOrigin::NetworkInitialSync
        && block.post_digests.is_empty()
        && block.indexed_body.is_none()
        && block.body.as_ref().is_none_or(|body| {
            *block.header.extrinsics_root()
                == BlakeTwo256::ordered_trie_root(
                    body.iter().map(Encode::encode).collect(),
                    StateVersion::V0,
                )
        })
        && client
            .get_aux(&pending(block.header.hash()))
            .is_ok_and(|value| value.is_some())
}

pub(crate) fn recent(
    client: &FullClient,
    hash: H256,
) -> Result<Option<(Header, u64)>, sc_consensus_pow::Error<Block>> {
    use sc_consensus_pow::Error as PowError;
    client
        .get_aux(&history(hash))
        .map_err(PowError::Client)?
        .map(|bytes| {
            <(Header, u64)>::decode_all(&mut bytes.as_slice())
                .map_err(|err| PowError::Other(err.to_string()))
        })
        .transpose()
}

pub(crate) struct Import<P, G> {
    pub pow: P,
    pub grandpa: G,
    pub client: Arc<FullClient>,
}

#[async_trait::async_trait]
impl<P, G> BlockImport<Block> for Import<P, G>
where
    P: BlockImport<Block, Error = Error> + Send + Sync,
    G: BlockImport<Block, Error = Error> + Send + Sync,
{
    type Error = Error;
    async fn check_block(&self, block: BlockCheckParams<Block>) -> Result<ImportResult, Error> {
        self.pow.check_block(block).await
    }
    async fn import_block(
        &self,
        mut block: BlockImportParams<Block>,
    ) -> Result<ImportResult, Error> {
        if !block.with_state() {
            return self.pow.import_block(block).await;
        }
        if !ready(&self.client, &block) {
            return Err(Error::ClientImport(
                "missing verified V12 state checkpoint".into(),
            ));
        }
        let hash = block.header.hash();
        let waiting = pending(hash);
        let bytes = self
            .client
            .get_aux(&waiting)
            .map_err(|e| Error::ClientImport(e.to_string()))?
            .ok_or_else(|| Error::ClientImport("missing authenticated V12 work context".into()))?;
        let (rows, certificate) = <(Vec<WorkRow>, Vec<u8>)>::decode_all(&mut bytes.as_slice())
            .map_err(|e| Error::ClientImport(e.to_string()))?;
        if rows.last().map(|row| row.header.hash()) != Some(hash) {
            return Err(Error::ClientImport(
                "mismatched authenticated V12 work context".into(),
            ));
        }
        for row in rows {
            let row_hash = row.header.hash();
            let key = aux(&sc_consensus_pow::POW_AUX_PREFIX, row_hash);
            block
                .auxiliary
                .push((key, Some((row.difficulty, row.total).encode())));
            block.auxiliary.push((
                history(row_hash),
                Some((row.header, row.timestamp).encode()),
            ));
        }
        block
            .auxiliary
            .push((aux(b"svy:pq:finality:v1:", hash), Some(certificate)));
        block.auxiliary.push((waiting, None));
        // A signed PoW window authorizes the snapshot and forward validation.
        // It cannot authenticate an archival backfill from genesis.
        block.create_gap = false;
        block.fork_choice = Some(ForkChoiceStrategy::LongestChain);
        self.grandpa.import_block(block).await
    }
}

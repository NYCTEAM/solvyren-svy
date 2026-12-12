//! Pull previously published public endorsements from configured validator relays.

use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    thread,
    time::{Duration, Instant},
};

use crate::{
    Authority, Checkpoint,
    certificate::{INCUMBENT_CERTIFICATE_BYTES, incumbent_certificate},
    precommit::{PRECOMMIT_FRAME_BYTES, Precommit},
};

const REQUEST_MAGIC: &[u8; 8] = b"SVYGETV1";
const VOTE_MAGIC: &[u8; 8] = b"SVYVOTE1";
const PAYLOAD_BYTES: usize = 84;
const MAX_PEERS: usize = 8;
const ATTEMPT: Duration = Duration::from_millis(250);
const RECEIVE_BUDGET: Duration = Duration::from_millis(500);

#[derive(Debug)]
pub enum RelayError {
    InvalidPeerConfiguration,
    EndorsementUnavailable,
    InvalidCertificate,
}

fn request(
    peer: &SocketAddr,
    index: usize,
    checkpoint: &Checkpoint,
    authority: &Authority<'_>,
    deadline: Instant,
) -> Option<[u8; PRECOMMIT_FRAME_BYTES]> {
    let mut packet = [0; PRECOMMIT_FRAME_BYTES];
    packet[..8].copy_from_slice(REQUEST_MAGIC);
    packet[8] = u8::try_from(index).ok()?;
    packet[9..9 + PAYLOAD_BYTES].copy_from_slice(&checkpoint.signing_bytes());
    let budget = || {
        let time = deadline
            .saturating_duration_since(Instant::now())
            .min(ATTEMPT);
        (!time.is_zero()).then_some(time)
    };
    let mut stream = TcpStream::connect_timeout(peer, budget()?).ok()?;
    stream.set_write_timeout(Some(budget()?)).ok()?;
    stream.write_all(&packet).ok()?;
    // Each connection carries one request. Signal its end to forwarding
    // transports while keeping the response half open.
    let _ = stream.shutdown(Shutdown::Write);
    let mut response = [0; PRECOMMIT_FRAME_BYTES];
    let mut received = 0;
    while received < response.len() {
        stream.set_read_timeout(Some(budget()?)).ok()?;
        let count = stream.read(&mut response[received..]).ok()?;
        if count == 0 {
            return None;
        }
        received += count;
    }
    Precommit::decode(&response)?
        .authenticate(checkpoint, index, authority.public_key)
        .then_some(response)
}

pub fn collect(
    peers: &[SocketAddr],
    checkpoint: &Checkpoint,
    authorities: &[Authority<'_>; 2],
    timeout: Duration,
) -> Result<[u8; INCUMBENT_CERTIFICATE_BYTES], RelayError> {
    if peers.is_empty()
        || peers.len() > MAX_PEERS
        || peers
            .iter()
            .any(|peer| peer.port() == 0 || peer.ip().is_unspecified())
        || timeout.is_zero()
        || timeout > Duration::from_secs(3)
    {
        return Err(RelayError::InvalidPeerConfiguration);
    }
    let deadline = Instant::now() + timeout;
    let mut votes = [None, None];
    while Instant::now() < deadline {
        for peer in peers {
            for (index, vote) in votes
                .iter_mut()
                .enumerate()
                .filter(|(_, vote)| vote.is_none())
            {
                *vote = request(peer, index, checkpoint, &authorities[index], deadline);
            }
            if let [Some(first), Some(second)] = &votes {
                return incumbent_certificate(checkpoint, authorities, first, second)
                    .map_err(|_| RelayError::InvalidCertificate);
            }
        }
        thread::sleep(
            Duration::from_millis(20).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    Err(RelayError::EndorsementUnavailable)
}

/// Answer one request with a signed frame that was already published locally.
/// The lookup must never invoke a signer and can return only that seat's stored vote.
pub fn serve(
    mut stream: TcpStream,
    lookup: impl FnOnce(u8, &[u8; PAYLOAD_BYTES]) -> Option<[u8; crate::SIGNATURE_BYTES]>,
) -> std::io::Result<()> {
    let deadline = Instant::now() + RECEIVE_BUDGET;
    let mut buffer = [0; PRECOMMIT_FRAME_BYTES];
    let mut received = 0;
    while received < buffer.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        stream.set_read_timeout(Some(remaining))?;
        let count = stream.read(&mut buffer[received..])?;
        if count == 0 {
            return Ok(());
        }
        received += count;
    }
    if &buffer[..8] != REQUEST_MAGIC || buffer[8] > 1 || buffer[93..].iter().any(|byte| *byte != 0)
    {
        return Ok(());
    }
    let payload = buffer[9..93].try_into().expect("fixed wire field");
    if let Some(signature) = lookup(buffer[8], payload) {
        buffer[..8].copy_from_slice(VOTE_MAGIC);
        buffer[93..].copy_from_slice(&signature);
        stream.set_write_timeout(Some(ATTEMPT))?;
        stream.write_all(&buffer)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CHECKPOINT_CONTEXT, SIGNATURE_BYTES, certificate::verify_certificate};
    use ml_dsa::{Keypair, MlDsa65, SigningKey};
    use std::net::TcpListener;

    #[test]
    fn pulls_both_registered_votes_from_distinct_peers() {
        let checkpoint = Checkpoint {
            genesis: [23; 32],
            set_id: 0,
            round: 1_200_004,
            block_number: 160_133,
            block_hash: [51; 32],
        };
        let payload = checkpoint.signing_bytes();
        let keys = [19, 29].map(|seed| SigningKey::<MlDsa65>::from_seed(&[seed; 32].into()));
        let public_keys = keys
            .each_ref()
            .map(|key| key.verifying_key().encode().into());
        let authorities = public_keys.each_ref().map(|key| Authority {
            public_key: key,
            weight: 1,
        });
        let signed: [[u8; SIGNATURE_BYTES]; 2] = keys.each_ref().map(|key| {
            key.expanded_key()
                .sign_deterministic(&payload, CHECKPOINT_CONTEXT)
                .unwrap()
                .encode()
                .into()
        });
        let listeners = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
        let addresses = listeners
            .each_ref()
            .map(|listener| listener.local_addr().unwrap());
        let [first, second] = listeners;
        let a = thread::spawn(move || {
            for _ in 0..2 {
                serve(first.accept().unwrap().0, |index, request| {
                    (index == 0 && *request == payload).then_some(signed[0])
                })
                .unwrap();
            }
        });
        let b = thread::spawn(move || {
            serve(second.accept().unwrap().0, |index, request| {
                (index == 1 && *request == payload).then_some(signed[1])
            })
            .unwrap();
        });
        let certificate = collect(
            &addresses,
            &checkpoint,
            &authorities,
            Duration::from_secs(1),
        )
        .unwrap();
        a.join().unwrap();
        b.join().unwrap();
        assert!(verify_certificate(&certificate, &checkpoint, &authorities).is_ok());
        assert!(matches!(
            collect(
                &addresses,
                &checkpoint,
                &authorities,
                Duration::from_millis(60)
            ),
            Err(RelayError::EndorsementUnavailable)
        ));
    }
}

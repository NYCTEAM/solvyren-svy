//! Serve stored public votes from a single validator through an operator's local relay.

use std::{
    error::Error,
    fs::{self, File},
    io::Read,
    net::{SocketAddr, TcpListener},
    path::Path,
};

use svy_post_quantum_candidate::{SIGNATURE_BYTES, relay};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [listen, index, genesis, directory] = args.as_slice() else {
        return Err(
            "expected loopback listen address, seat index, genesis hex and vote directory".into(),
        );
    };
    let listen: SocketAddr = listen.parse()?;
    let index: u8 = index.parse()?;
    let genesis = genesis.strip_prefix("0x").unwrap_or(genesis);
    let directory = Path::new(directory);
    if !listen.ip().is_loopback()
        || listen.port() == 0
        || index > 1
        || genesis.len() != 64
        || !genesis.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !directory.is_absolute()
        || !directory.is_dir()
    {
        return Err("invalid incumbent vote relay configuration".into());
    }
    let mut chain = [0u8; 32];
    for (i, byte) in chain.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&genesis[i * 2..i * 2 + 2], 16)?;
    }
    let listener = TcpListener::bind(listen)?;
    for stream in listener.incoming() {
        if let Err(error) = relay::serve(stream?, |requested, payload| {
            if requested != index || payload[..32] != chain {
                return None;
            }
            let set = u64::from_le_bytes(payload[32..40].try_into().ok()?);
            let round = u64::from_le_bytes(payload[40..48].try_into().ok()?);
            let file = directory.join(format!("{set}-{round}-{index}.vote"));
            if !fs::symlink_metadata(&file).ok()?.is_file() {
                return None;
            }
            let mut bytes = Vec::new();
            File::open(file)
                .ok()?
                .take((84 + SIGNATURE_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .ok()?;
            bytes.strip_prefix(payload.as_slice())?.try_into().ok()
        }) {
            if error.kind() != std::io::ErrorKind::TimedOut
                && error.kind() != std::io::ErrorKind::ConnectionReset
                && error.kind() != std::io::ErrorKind::WouldBlock
            {
                eprintln!("vote relay request ended: {error}");
            }
        }
    }
    Ok(())
}

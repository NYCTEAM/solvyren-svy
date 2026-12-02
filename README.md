# Solvyren Mainnet runtime spec 11 source bundle

This source bundle reproduces the runtime stored at [Mainnet block 65,197](https://scan.solvyren.com/explorer/block/65197). The finalized block hash is `0xf9e4b2f1963047a38caca6fff927be0095849e02e26ae38e611122c65f72c8da`.

## Contents

- `source/` contains the production-candidate runtime, local dependencies, workspace manifests, locked dependency versions, Cargo settings, and license notices. Third-party registry crates are resolved from `Cargo.lock`.
- The native node and miner implementations are outside the runtime build. Their original manifests and placeholder targets keep the original workspace and lockfile intact. Three local identifiers in a generated benchmark comment block were replaced with descriptive text, preserving the line numbers and executable source.
- `SOURCE-SHA256SUMS` lists the SHA-256 of every packaged source file. `WASM-SHA256SUMS` lists the expected raw and compressed outputs. The adjacent archive checksum identifies the exact distributed tarball.

## Reproduce the Mainnet Wasm

Use a disposable Ubuntu 24.04 x86-64 VM or WSL instance with permission to create a private mount namespace. Use the root account within that environment. Install Rustup under `/root/.cargo` and Zstandard CLI 1.5.5. The build uses Rust 1.89.0, bundled LLD 20.1.7, and the `wasm32v1-none` target.

Verify the downloaded archive with `sha256sum -c solvyren-mainnet-spec11-source.tar.gz.sha256`. Extract it and run these commands from the extracted directory. The first three commands prepare the toolchain and cache. The rebuild itself runs offline.

```bash
export PATH=/root/.cargo/bin:/usr/bin:/bin
rustup toolchain install 1.89.0 --profile minimal --target wasm32v1-none
cargo +1.89.0 fetch --locked --target wasm32v1-none --manifest-path source/Cargo.toml
bash rebuild.sh
(cd rebuild-output && sha256sum -c ../WASM-SHA256SUMS)
```

The helper verifies source hashes, creates an empty Cargo target directory, and mounts the extracted source read-only at `/mnt/f/POAH/output/svy-ecosystem-testnet/source` inside a private mount namespace. That Linux path is recorded in the deployed Wasm by two local pallets. The registry cache uses the default crates.io source under `/root/.cargo/registry/src/`, which also appears in the Wasm. Keep these paths even when the archive is extracted elsewhere. The temporary mount exists only during compilation. The helper checks the byte lengths and hashes before writing the outputs.

To verify the chain reference independently, call `state_getStorage` on a Mainnet node with `["0x3a636f6465", "<finalized block hash above>"]`. Hex-decode the returned `:code` and hash its bytes with SHA-256. The expected digest is `3033ddd74130adba447bcd33304ba36a7900dbf2a28e5d42a55ef44d3340bec4` over exactly 1,044,441 bytes.

#!/usr/bin/env bash
set -euo pipefail

if [[ $# -gt 1 || ${EUID} -ne 0 ]]; then
    echo "Usage (Linux root): bash rebuild.sh [new-output-directory]" >&2
    exit 2
fi

bundle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
output=$(realpath -m -- "${1:-./rebuild-output}")
if [[ -e "$output" || -L "$output" ]]; then
    echo "Choose a new output directory: $output" >&2
    exit 2
fi

export PATH=/root/.cargo/bin:/usr/bin:/bin
export CARGO_HOME=/root/.cargo RUSTUP_HOME=/root/.rustup
toolchain=1.89.0-x86_64-unknown-linux-gnu
if [[ $(uname -m) != x86_64 || $(rustc +"$toolchain" -vV | sed -n 's/^commit-hash: //p') != 29483883eed69d5fb4db01964cdf2af4d86e9cb2 ]]; then
    echo "The pinned Linux x86-64 Rust toolchain is required." >&2
    exit 2
fi
if ! zstd --version | grep -qE 'v1\.5\.5([, ]|$)'; then
    echo "Zstandard CLI 1.5.5 is required." >&2
    exit 2
fi

scratch=$(mktemp -d /tmp/solvyren-spec11-rebuild.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
cp -R -- "$bundle/source" "$scratch/source"
cp -- "$bundle/SOURCE-SHA256SUMS" "$bundle/WASM-SHA256SUMS" "$scratch/"
(
    cd -- "$scratch/source"
    sha256sum --check --strict --quiet ../SOURCE-SHA256SUMS
)

# The temporary /mnt overlay only exists in the child mount namespace.
env -i HOME=/root PATH="$PATH" CARGO_HOME="$CARGO_HOME" RUSTUP_HOME="$RUSTUP_HOME" \
    unshare --mount --propagation private bash -s -- "$scratch" "$toolchain" <<'BUILD'
set -euo pipefail
scratch=$1
toolchain=$2
historical_source=/mnt/f/POAH/output/svy-ecosystem-testnet/source
cd /tmp
mount -t tmpfs -o mode=0755 tmpfs /mnt
mkdir -p -- "$historical_source"
mount --bind "$scratch/source" "$historical_source"
mount -o remount,bind,ro "$historical_source"
cd -- "$historical_source"

export CARGO_TARGET_DIR="$scratch/target" CARGO_BUILD_JOBS=4
export RUSTFLAGS='--cfg substrate_runtime -C link-arg=--export-table -C link-arg=--import-memory -C link-arg=--export=__heap_base'
cargo +"$toolchain" rustc --locked --offline --release --target wasm32v1-none \
    -p eagle-runtime --no-default-features --features svy-program-mainnet --crate-type cdylib

mkdir -- "$scratch/result"
cd -- "$scratch/result"
cp -- "$CARGO_TARGET_DIR/wasm32v1-none/release/eagle_runtime.wasm" solvyren-runtime-v11.raw.wasm
{
    printf '\x52\xbc\x53\x76\x46\xdb\x8e\x05'
    zstd -q -c -12 solvyren-runtime-v11.raw.wasm
} > solvyren-runtime-v11.wasm
test "$(wc -c < solvyren-runtime-v11.raw.wasm)" -eq 5926064
test "$(wc -c < solvyren-runtime-v11.wasm)" -eq 1044441
sha256sum --check --strict ../WASM-SHA256SUMS
BUILD

mkdir -- "$output"
cp -- "$scratch/result/"*.wasm "$output/"
printf 'Verified Wasm files: %s\n' "$output"

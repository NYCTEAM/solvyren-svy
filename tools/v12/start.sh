#!/usr/bin/env bash
# Non-authority V12 follower. Default transport is native P2P only.
set -euo pipefail
umask 077
base=$(realpath -m "${1:-$HOME/.local/share/svy-v12-source-r3}")
cd "$(dirname "$0")"
sha256sum --check SHA256SUMS
[[ -x ../../target/release/solvyren-node ]] || { echo "Build solvyren-node first" >&2; exit 1; }
port=19904
if [[ -n "${SVY_POOL_REWARD_ADDRESS:-}" || -n "${SVY_POOL_JOB_DIR:-}" ]]; then
    : "${SVY_POOL_REWARD_ADDRESS:?Missing reward address}" "${SVY_POOL_JOB_DIR:?Missing job directory}"
    [[ "$base" != "$HOME/.local/share/svy-v12-source-r3" ]] || { echo 'Choose a dedicated pool database' >&2; exit 2; }
    port=9954
    umask 027
fi
mkdir -p "$base"
if [[ "${2:-}" != "--child" ]]; then
    exec python3 -B ./supervise.py "$base" bash ./start.sh "$base" --child
fi
unset SVY_PQ_RELAY_PEERS SVY_PUBLIC_WARP_ENVELOPE SVY_PUBLIC_STATE_RESPONSE SVY_CAPTURE_WARP_RESPONSE SVY_P2P_PROOF_PEERS
if [[ -n "${SVY_PQ_NATIVE_VOTE_DIR:-}" ]]; then echo 'Refusing validator environment' >&2; exit 1; fi
export SVY_PQ_WARP_REGISTRY_ANCHOR=0xf4b4611ae338be6aa17262d01d2273a7027a47cb5949d7bc0f2458f782b2157c
export SVY_P2P_SNAPSHOT_CACHE="$base/checkpoint-state.cache"
mode=warp
if [[ -s "$base/chains/solvyren-svy/db/full/CURRENT" && -s "$SVY_P2P_SNAPSHOT_CACHE" ]]; then
    mode=full
fi
args=(../../target/release/solvyren-node --chain ../../network/mainnet.raw.json --base-path "$base" --sync "$mode" --database rocksdb --state-pruning 65536 --rpc-methods Safe --no-telemetry --no-prometheus --no-mdns --listen-addr /ip4/127.0.0.1/tcp/36504 --rpc-port "$port")
mapfile -t peers <proof-peers.txt
if [[ -n "${SVY_EXTRA_PROOF_NODE:-}" ]]; then peers+=("$SVY_EXTRA_PROOF_NODE"); fi
ids=()
for peer in "${peers[@]}"; do
    [[ $peer == /*/tcp/*/p2p/* ]] || exit 2
    ids+=("${peer##*/}")
done
export SVY_P2P_PROOF_PEERS=$(IFS=,; echo "${ids[*]}")
exec "${args[@]}" --reserved-nodes "${peers[@]}"

# Solvyren V12 • Linux node source and pool integration

[Explorer](https://scan.solvyren.com/explorer) · [Official pool](https://pool.solvyren.com/) · [Linux RC2 downloads](https://github.com/NYCTEAM/solvyren-svy/releases/tag/mainnet-node-v12-rc2)

| Goal | Start here |
|---|---|
| Run an observer without compiling | Follow the **Linux RC2** release instructions. Use its attached tarball and matching checksum. |
| Build a V12 verification node | Use the source preview below. It includes recovery changes after RC2. |
| Connect existing miners | See [official pool connection](docs/pool-listing.md). No wallet import or node installation required. |
| Develop an independent pool | See [operator checklist](pool/README.md) and [SMW/1](pool/smw-protocol.md). Development preview only. |

## Build from source on Linux x86_64

Use a clean checkout and an unprivileged account. Install Rust 1.89.0 with rustup, a C/C++ toolchain, CMake, Clang/libclang, pkg-config, OpenSSL headers and protoc. On Ubuntu 24.04 with rustup installed:

```bash
sudo apt-get install build-essential cmake clang libclang-dev pkg-config libssl-dev protobuf-compiler
rustup toolchain install 1.89.0 --profile minimal
git clone --depth 1 --branch mainnet-v12-source-20261212-r3 https://github.com/NYCTEAM/solvyren-svy.git
cd solvyren-svy
rustup override set 1.89.0
cargo test --locked --manifest-path crypto/Cargo.toml --all-features
SKIP_WASM_BUILD=1 cargo build --release --locked --no-default-features -p solvyren-node --features mainnet-release --bin solvyren-node
bash tools/v12/start.sh "$HOME/.local/share/svy-v12-source-r3"
```

The launcher uses the pinned mainnet specification, a registration anchor and a dedicated proof peer. It binds locally on TCP 36504 and RPC 19904. Use a fresh path separate from any production database. Do not run RC2 on the same ports. Peer availability can delay finality. An additional compatible peer can be supplied as a full multiaddress in `SVY_EXTRA_PROOF_NODE`. Keep proof verification enabled.

### State retention

R2 sets `--state-pruning 65536` for fresh databases. The default retention window can discard timestamps needed to check cumulative work when restarting during a long catch-up. If you previously saw “State already discarded”, keep the old directory and start in a **new** directory. Increasing retention cannot restore missing state. Allow extra disk space. This finite window must exceed the distance from the checkpoint to live finality. The legacy CLI version string is shared with older builds, so check the source tag and SHA-256.

In another terminal run this twice a few blocks apart:

```bash
python3 tools/v12/status.py
```

Confirm the genesis hash, check that finalized height advances and compare the same finalized height and hash with an independent observer. Restart with the same command and repeat. A rising best height alone cannot establish finality. Report OS, commit, heights, block hashes and redacted errors in [Issues](https://github.com/NYCTEAM/solvyren-svy/issues). Never include private keys or wallet backups.

## Scope

The node executes the runtime from chain state. This checkout supplies native follower sources, the modified GRANDPA and network sync crates, ML-DSA verification and the matching raw chain specification. It does not reproduce the deployed upgrade Wasm or the RC2 binary byte for byte. The historical release script, old artifacts and network.json describe earlier releases. Use the commands above for this preview. Do not replace validators or a production pool with this build.

## 中文速查

只想同步主网可下载上方 Linux RC2 附件。自行编译请按上面的命令使用独立空目录，启动后重复运行 status.py，核对创世哈希和最终确认高度，重启后再复核。若只有最新高度增加，不能判定结算已恢复。当前源码供非验证者节点测试。独立矿池需单独编译，详见 pool 目录中的测试说明。已有矿工无需更换地址或提交私钥。

R2 增加状态保留窗口。旧目录若已报 State already discarded，请保留原数据并使用全新目录同步，增大窗口无法找回已清理的状态。请预留磁盘空间。

## R3 recovery

Run the launcher in the foreground or under your service manager with Python 3.9+. It polls every five seconds. Short interruptions allow normal peer recovery. With zero peers for 60 seconds and no progress for 45 seconds, the supervisor restarts its own child on the same database. Other triggers include RPC failure for 150 seconds and both heights stalling for five minutes. Retries back off to five minutes. Check configuration on early startup failure. Manual stop exits the supervisor. A chain-wide finality stall while best height advances requires investigation.

[Recovery evidence and independent pool test](R3-TESTS.md) · [Dedicated pool build](pool/README.md)

使用 R3 启动脚本才有自动恢复功能。短暂断线先自动重连，持续断线且高度停滞会自动重启本脚本启动的节点，保留原数据库。若仍在出块但全网最终确认停滞，请检查验证者和证明传输。

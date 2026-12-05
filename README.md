# ⛏️ `btc_stratum_engine_rs`

A **zero-dependency, pure-Rust** Bitcoin Mainnet solo/lottery mining engine and Stratum v1 client featuring native **CUDA (`sm_86` PTX via `nvcuda.dll`)** + **multi-threaded CPU `SHA-256d`** hybrid hashing, real-time **coinbase payout verification**, **Bech32 (`bc1q...`) wallet management**, and a built-in **HTTP/SSE Web Dashboard**.

---

## ✨ Key Architecture & Features

- **Zero External Crate Dependencies:** Built purely on the Rust standard library (`[dependencies]` is empty in `Cargo.toml`) — custom implementations of `SHA-256` / `SHA-256d`, `RIPEMD-160`, `secp256k1`, `U256`, `Base58`, `Bech32`, `JSON`, and `HTTP/SSE`.
- **Hybrid GPU + CPU Mining (`src/miner/`):**
  - Dynamic `nvcuda.dll` FFI loader executing hand-tuned `sm_86` PTX `SHA-256d` kernels with WDDM TDR-safe adaptive batch sizing.
  - Multi-threaded CPU miner with disjoint `extranonce2` partitioning between GPU and CPU workers (zero duplicate work).
- **Stratum v1 Client & Coinbase Audit Guard (`src/stratum/`):**
  - Strict pre-mining coinbase verification (`coinbase_audit.rs`) ensuring pool jobs pay to the configured Bech32 payout address before dispatching work to workers (`audit_passed` gate).
- **Local Wallet Generator & Guarded WIF (`src/wallet/`):**
  - Generates native SegWit (`P2WPKH` / `bc1q...`) wallets stored locally in `wallet.json` *(excluded from Git via `.gitignore`)*.
- **Embedded HTTP/SSE Dashboard (`src/web/`):**
  - Zero-dependency local web server (`127.0.0.1:8080`) streaming real-time hashrate, share statistics, coinbase audit status, and device controls.

---

## 🚀 Build, Run & Test Locally

> **Note:** Build and test strictly on your local machine (do not run mining tests/benchmarks on hosted CI runners).

```powershell
# 1. Build optimized release binary
cargo build --release

# 2. Run Rust unit & integration test suites
cargo test

# 3. Run Python E2E verification suite (Tier 1..4)
.\e2e_suite\run_e2e.ps1 -Tier all -SkipLive
```

### CLI Usage
```powershell
# Launch local HTTP/SSE dashboard (default: http://127.0.0.1:8080)
.\target\release\btc_stratum_engine_rs.exe

# Headless mode with custom port & data directory
.\target\release\btc_stratum_engine_rs.exe --host 127.0.0.1 --port 8080 --data-dir . --no-browser

# Generate or inspect local wallet.json
.\target\release\btc_stratum_engine_rs.exe --wallet-generate wallet.json
.\target\release\btc_stratum_engine_rs.exe --wallet-load wallet.json
```

---

## 🗂️ Repository Layout

```text
btc_stratum_engine_rs/
├── Cargo.toml                  # Pure-Rust zero-dependency crate config
├── src/
│   ├── main.rs                 # CLI entrypoint & graceful shutdown handler
│   ├── lib.rs                  # Library root
│   ├── state.rs                # Shared engine state & validation
│   ├── crypto/                 # sha256, ripemd160, secp256k1
│   ├── encoding/               # base58, bech32, hex, json
│   ├── math/                   # u256 arithmetic
│   ├── miner/                  # coordinator, cpu, gpu, cuda_ffi, ptx_sm86, types
│   ├── stratum/                # client, coinbase_audit, work
│   ├── wallet/                 # Bech32 wallet & OS CSPRNG
│   └── web/                    # HTTP/SSE server & embedded frontend assets
├── tests/                      # m1_crypto_wallet, m2_miner_gpu_cpu, m3_stratum_audit, m4_web_integration
└── e2e_suite/                  # PowerShell + Python Tier 1-4 black-box E2E suite + fake_stratum
```

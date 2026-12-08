# `zk-nanoda` — Zero-Curve Post-Quantum SP1 STARK Prover for the Independent Lean 4 Kernel

`zk-nanoda` compiles [`nanoda_lib`](https://github.com/ammkrn/nanoda_lib) (`v0.4.33`), an independent pure-Rust typechecker for the Lean 4 kernel, into a **64-bit RISC-V SP1 v6.10.0 Hypercube zkVM guest** with hardware-accelerated SHA-256 precompiles and a **100% curve-free Post-Quantum Blake3 STARK** verifier for Solana SBF — built for **[leanqed.ai](https://leanqed.ai/zk)**.

**Zero elliptic curves. Zero pairings. Zero trusted setup.**

Given any Lean 4.36.0 `Statement.lean` + `Submission.lean`, `zk-nanoda`:
1. Exports the pruned transitive kernel dependency closure to NDJSON v3.1.0 via `lean4export`.
2. Runs the **entire independent `nanoda_lib` Lean 4 kernel checker inside SP1's RISC-V zkVM**.
3. Enforces zero-trust soundness invariants inside the zkVM:
   - Strictly rejects `sorryAx` and every non-standard axiom outside `{propext, Classical.choice, Quot.sound}`.
   - Requires `Submission.solution` to be a monomorphic `Declar::Theorem` (rejects `Axiom` / `Opaque` / `Definition` spoofing).
   - Verifies full kernel definitional equality (`tc.def_eq`) of `Submission.solution : Problem.Target` (or `Problem.Verify Submission.witness` with `tc.infer(expected_ty, Check) ≡ Prop`).
   - In **Constructive Witness Mode**, requires `Submission.witness` to be a computable `Declar::Definition` with **0 axioms** (rejects `Classical.choose`) and commits its canonical `witness_kernel_hash`.
   - Computes a canonical SHA-256 commitment (`statement_kernel_hash`) over the **entire transitive kernel definition closure** of `Problem.Target` / `Problem.Verify`.
4. Commits a compact **146-byte deterministic binary `ZkNanodaPublicValues`** binding `bounty_id`, `solver_pubkey` (preventing mempool front-running), `statement_kernel_hash`, `proof_export_hash`, `witness_kernel_hash`, `declars_checked`, `axioms_mask`, and `mode`.
5. Produces a **zero-curve, Post-Quantum Blake3 STARK (`--mode pq-blake3`)** over KoalaBear ($\mathbb{F}_{p^4}$, $X^4 - 3$) + pure 256-bit Blake3 Merkle trees (`94` FRI queries, `22`-bit PoW), verified natively on Solana SBF via our zero-dependency `no_std` `sol_blake3` verifier (`pq-solana-verifier` + `programs/pq_stark_verifier`).

---

## Pinned Post-Quantum Verifying Keys

- **Outer PQ-Blake3 STARK Verifying Key (`pq_blake3_vk_hash`):**
  `0x7caace5596fb1ea9ba4dc82da50981fab6ff33d86dedee47842a90e3531d92ff`
- **SP1 v6.10.0 KoalaBear Guest Verifying Key (`sp1_vkey_koalabear`):**
  `0x7ed09125eadcd6540f876418b97dc20710d4090af239283b552c3f0f5d3f153c`
- **SP1 v6.10.0 Recursion `vk_root`:**
  `0x002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352`

---

## Quickstart Commands

### 1. Clone & Build `lean4export` + `zk-nanoda`

Prerequisites: [elan](https://github.com/leanprover/elan) (Lean `v4.36.0`), Rust (`cargo`), and the [SP1 toolchain](https://docs.succinct.xyz/docs/sp1/getting-started/install) (`sp1up` v6.10.0).

```bash
git clone https://github.com/spaceresearchai/zk-nanoda
cd zk-nanoda/lean4export && lake build
cd .. && cargo build --release --bin zk-nanoda
```

### 2. Export a Lean 4 Market Proof to Pruned NDJSON

Copy `Statement.lean` from any market on [leanqed.ai](https://leanqed.ai) and write your `sorry`-free `Submission.lean`:

```bash
./target/release/zk-nanoda export \
  --stmt Statement.lean \
  --sub Submission.lean \
  --target Problem.Target \
  --solution Submission.solution \
  --out market.ndjson
```

*(For constructive witness markets, also pass `--witness Submission.witness`.)*

### 3. Generate a Zero-Curve Post-Quantum Blake3 STARK Locally on CPU

Wraps SP1's compressed STARK in a constant-size outer `ShrinkAir` STARK over KoalaBear $\mathbb{F}_{p^4}$ + pure 256-bit Blake3 Merkle trees (`~7.1s` outer wrap on 4 CPU cores; single-worker low-RAM flags keep 100M+ cycle proofs comfortably inside 32 GB RAM):

```bash
SP1_PROVER=cpu \
  SP1_WORKER_NUM_CORE_WORKERS=1 SP1_WORKER_CORE_BUFFER_SIZE=1 \
  SP1_WORKER_NUM_RECURSION_PROVER_WORKERS=1 SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE=1 \
  TRACE_CHUNK_SLOTS=2 MINIMAL_TRACE_CHUNK_THRESHOLD=4194304 \
./target/release/zk-nanoda prove \
  --ndjson market.ndjson \
  --target Problem.Target \
  --solution Submission.solution \
  --bounty-id <MARKET_ID> \
  --solver <YOUR_SOLANA_PUBKEY> \
  --mode pq-blake3 \
  --out proof_pq.bin \
  --json-out proof_pq.json
```

*(You can also run `execute` for fast cycle benchmarking, `--mode core` / `--mode compressed`, wrap any existing compressed STARK in `~7s` via `wrap-pq-blake3`, or verify standalone via `verify-pq-blake3`.)*

### 4. Verify Locally (18 Tamper Checks) & On-Chain on Solana SBF (`sol_blake3`)

```bash
# Run full no_std differential verification (~6 ms) + 18 single-bit tamper checks & export Solana chunks:
./target/release/zk-nanoda export-pq-solana-txs \
  --proof proof_pq.bin \
  --out proof_pq_solana_txs.bin

# Build the 200 KB Solana SBF verifier program:
cargo-build-sbf --manifest-path programs/pq_stark_verifier/Cargo.toml --arch v0

# Stream all 1,617 txs (94 Blake3 Merkle + FRI queries) to Solana SBF:
node scripts/verify-pq-stark-solana.mjs \
  --rpc <SOLANA_RPC_URL> \
  --program <PQ_VERIFIER_PROGRAM_ID> \
  --keypair ~/.config/solana/id.json \
  --chunks proof_pq_solana_txs.bin \
  --concurrency 16 \
  --tamper-test
```

---

## Verified End-to-End Solana SBF Benchmark (`pq_stark_verifier.so`, Agave 4.4.2)

| Metric | Measured Result |
|---|---|
| Cryptographic assumptions | **Zero curves** (KoalaBear $\mathbb{F}_{p^4}$ + native `sol_blake3` + `sol_sha256` only; no pairings, no trusted setup) |
| Soundness parameters | `94` Blake3 FRI queries · `22`-bit PoW · `log_blowup = 2` |
| `ShrinkAir` chips / DAG ops | All `8` chips · `3,202` register-allocated ops · `200` peak `EF` heap slots (`3.2 KB`, fits default `32 KB` Solana heap) |
| `PqSession` PDA size | `8,552 bytes` (fits in 1 `create_account`, **100% rent refunded** on `OP_FINALIZE`) |
| `PqReceipt` PDA size | `256 bytes` (permanent on-chain receipt `["pq_receipt", statement_kernel_hash, bounty_id_le]`) |
| SBF binary size (`--arch v0`) | `204,584 bytes` (`200 KB`) |
| Total transactions / CU | `1,617` txs · `27,771,500` total CU · max **`943,578 CU/tx`** (`ZcChip`, well under `1.4M` CU cap) |
| Max transaction size | `1,051 / 1,232 bytes` |
| Net SOL cost | **`0.010758 SOL`** (including permanent 256 B `PqReceipt` rent; Session rent 100% refunded) |
| Adversarial tamper suite | **`18/18` single-bit flips rejected** across every protocol layer + live on-chain Merkle path tamper rejected (`0x50510026`) |

---

## Repository Layout

```text
zk-nanoda/
├── Cargo.toml                         # Standalone Rust workspace
├── lean4export/                       # Lean 4.36.0 NDJSON v3.1.0 declaration exporter (with pruning)
├── vendor/nanoda_lib/                 # Independent Lean 4 Rust kernel (v0.4.33) + zk_api.rs
├── shared/                            # `no_std` 146-byte canonical ABI (`ZkNanodaInput`, `ZkNanodaPublicValues`)
├── program/                           # SP1 v6.10.0 64-bit RISC-V zkVM guest (`zk-nanoda-program`)
├── host/                              # Pure PQ CLI `zk-nanoda` (`export`, `statement-hash`, `vk`, `execute`, `prove`, `verify`, `wrap-pq-blake3`, `verify-pq-blake3`, `export-pq-spec`, `export-pq-solana-txs`)
├── solana-verifier/                   # `no_std` Solana public-values invariant checker (`verify_bounty_public_values`)
├── pq-solana-verifier/                # Zero-dep `no_std` Solana SBF Post-Quantum Blake3 STARK verifier (8,552 B PDA, pure `sol_blake3`)
├── programs/pq_stark_verifier/        # Native Solana SBF program (200 KB `.so`, 17 opcodes, permanent 256 B `PqReceipt` PDA)
├── scripts/verify-pq-stark-solana.mjs # Concurrent Solana SBF verification driver + live on-chain tamper test
└── examples/
    ├── cantor/                        # Standard theorem + negative attack fixtures
    ├── dlog_witness/                  # Constructive witness bounty + Classical.choose attack fixture
    └── exported/                      # Pre-exported Lean 4.36.0 NDJSON fixtures for fast testing
```

---

## 146-Byte `ZkNanodaPublicValues` Binary Layout (Little-Endian)

| Offset | Size | Field | Description |
|---:|---:|---|---|
| `0..4` | 4 B | `version` | ABI version (`1`) |
| `4..12` | 8 B | `bounty_id` | On-chain `leanqed.ai` market / bounty ID |
| `12..44` | 32 B | `solver_pubkey` | Solver Solana Ed25519 pubkey (anti-front-running) |
| `44..76` | 32 B | `statement_kernel_hash` | Canonical SHA-256 of `Problem.Target` / `Problem.Verify` transitive kernel closure |
| `76..108` | 32 B | `proof_export_hash` | SHA-256 of the verified NDJSON export |
| `108..140` | 32 B | `witness_kernel_hash` | Canonical SHA-256 of 0-axiom `Submission.witness` (`[0; 32]` in standard mode) |
| `140..144` | 4 B | `declars_checked` | Number of Lean 4 kernel declarations verified by `nanoda_lib` |
| `144` | 1 B | `axioms_mask` | Bit 0: `propext`, Bit 1: `Classical.choice`, Bit 2: `Quot.sound` (bits 3..7 always `0`) |
| `145` | 1 B | `mode` | `0` = Standard (`Theorem : Target`), `1` = Constructive Witness (`Theorem : Verify witness`) |

---

## Run Unit & Soundness Tests

```bash
cargo test -p nanoda_lib -p zk-nanoda-shared -p zk-nanoda-solana-verifier -p zk-nanoda-pq-verifier
cargo check -p zk-nanoda-pq-verifier --no-default-features
```

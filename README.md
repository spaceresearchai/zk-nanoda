# `zk-nanoda` — Zero-Trust SP1 zkVM Prover for the Independent Lean 4 Kernel

`zk-nanoda` compiles [`nanoda_lib`](https://github.com/ammkrn/nanoda_lib) (`v0.4.33`), an independent pure-Rust typechecker for the Lean 4 kernel, into a **64-bit RISC-V SP1 v6.10.0 Hypercube zkVM guest** with SP1 hardware-accelerated SHA-256 precompiles — live on **Solana Mainnet** for **[leanqed.ai](https://leanqed.ai/zk)**.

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
5. Produces a **356-byte BN254 Groth16 proof** verifiable natively on **Solana Mainnet** in **~98k CU** via `alt_bn128` pairing precompiles, or a post-quantum hash-based STARK (`core` / `compressed`).

---

## Live Solana Mainnet Deployment (`leanqed.ai`)

- **Solana Mainnet Program:** [`7fQdLh1g6CPB6FKtdjLLxuW7CneYvBXM2wf9CBzNcLHu`](https://solscan.io/account/7fQdLh1g6CPB6FKtdjLLxuW7CneYvBXM2wf9CBzNcLHu)
- **`ZkConfig` PDA:** [`5azLexv5C8b2TZePAEHreUUkb2iTFu2sAuDhZfqbiGEM`](https://solscan.io/account/5azLexv5C8b2TZePAEHreUUkb2iTFu2sAuDhZfqbiGEM)
- **Pinned SP1 v6.10.0 Verifying Key Hash (`vk`):**
  `0x004b23a0fd535b73a8c32438787c27db91413a820eca0e7c879f962abc153f5d`
- **Live Mainnet `verify_zk_proof` (Cantor's Theorem, `97,964 CU`, `845 B` tx):**
  [`4GgFJcSW4GwaUFBhxsDfrZJUVkVFjbn4kdWyzxfH3Kv8y4LvNNDGw2kqR8NgZsh7PXmqcamoqEsbEfrSJnz3gd2Y`](https://solscan.io/tx/4GgFJcSW4GwaUFBhxsDfrZJUVkVFjbn4kdWyzxfH3Kv8y4LvNNDGw2kqR8NgZsh7PXmqcamoqEsbEfrSJnz3gd2Y)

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

### 3. Generate a 356-Byte BN254 Groth16 Proof Locally on CPU

Use single-worker low-RAM flags so 100M+ cycle proofs stay comfortably within 32 GB RAM:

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
  --mode groth16 \
  --out proof.bin \
  --json-out proof.json
```

*(You can also run `execute` for fast cycle benchmarking without proving, or `--mode core` / `--mode compressed` for post-quantum STARKs.)*

### 4. Submit & Verify on Solana Mainnet (~98k CU)

Open **[leanqed.ai/zk](https://leanqed.ai/zk)** → **Verify Custom Groth16 Proof** and paste `onchain_groth16_proof_hex` (356 B) and `public_values_hex` (146 B) from `proof.json`, or request an unsigned Mainnet transaction via API:

```bash
curl -sS -X POST https://leanqed.ai/api/zk-nanoda/prepare-verify-tx \
  -H 'Content-Type: application/json' \
  -d '{
    "payerWallet": "<YOUR_SOLANA_PUBKEY>",
    "groth16ProofHex": "<onchain_groth16_proof_hex from proof.json>",
    "publicValuesHex": "<public_values_hex from proof.json>"
  }'
```

---

## Repository Layout

```text
zk-nanoda/
├── Cargo.toml                 # Standalone Rust workspace (excludes guest `program/`)
├── lean4export/               # Lean 4.36.0 NDJSON v3.1.0 declaration exporter (with pruning)
├── vendor/nanoda_lib/         # Independent Lean 4 Rust kernel (v0.4.33) + zk_api.rs
├── shared/                    # `no_std` 146-byte canonical ABI (`ZkNanodaInput`, `ZkNanodaPublicValues`)
├── program/                   # SP1 v6.10.0 64-bit RISC-V zkVM guest (`zk-nanoda-program`)
├── host/                      # CLI binary `zk-nanoda` (`export`, `statement-hash`, `vk`, `execute`, `prove`, `verify`)
├── solana-verifier/           # `no_std` Solana on-chain settlement checker (`verify_bounty_public_values`)
└── examples/
    ├── cantor/                # Standard theorem + negative attack fixtures
    ├── dlog_witness/          # Constructive witness bounty + Classical.choose attack fixture
    └── exported/              # Pre-exported Lean 4.36.0 NDJSON fixtures for fast testing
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
cargo test -p nanoda_lib -p zk-nanoda-shared -p zk-nanoda-solana-verifier
cargo check -p zk-nanoda-solana-verifier --no-default-features
```

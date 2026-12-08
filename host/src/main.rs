mod pq_blake3;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use nanoda_lib::zk_api::compute_statement_kernel_hash;
use sp1_hypercube::prover::AirProver;
use sp1_sdk::prelude::*;
use sp1_sdk::{include_elf, Elf, ProverClient, SP1ProofWithPublicValues, SP1Stdin};
use zk_nanoda_shared::{
    ZkNanodaInput, ZkNanodaPublicValues, AXIOM_BIT_CLASSICAL_CHOICE, AXIOM_BIT_PROPEXT,
    AXIOM_BIT_QUOT_SOUND, MODE_STANDARD, MODE_WITNESS,
};

/// Compiled 64-bit RISC-V SP1 guest ELF running `nanoda_lib::zk_api::verify_submission_ndjson`.
const ZK_NANODA_ELF: Elf = include_elf!("zk-nanoda-program");

#[derive(Parser)]
#[command(
    name = "zk-nanoda",
    about = "Zero-trust SP1 v6.10.0 post-quantum STARK prover for the independent nanoda Lean 4 kernel"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum ProofMode {
    /// Post-quantum hash-based SP1 Core STARK (fast on Apple Silicon / CPU).
    Core,
    /// Recursively compressed constant-size post-quantum STARK.
    Compressed,
    /// Zero-curve, Post-Quantum Blake3 SP1 Hypercube STARK (native Solana `sol_blake3`, no BN254).
    PqBlake3,
    /// BN254 Groth16 SNARK wrapper (verifies in ~98k CU on Solana).
    Groth16,
}

#[derive(Subcommand)]
enum Commands {
    /// Compile Statement.lean (+ optional Submission.lean) with Lean 4 and prune to NDJSON v3.1.0 via lean4export.
    Export {
        /// Path to Statement.lean
        #[arg(long)]
        stmt: PathBuf,
        /// Optional path to Submission.lean (omit to export Statement-only closure)
        #[arg(long)]
        sub: Option<PathBuf>,
        /// Target declaration name (e.g. Problem.Target or Problem.Verify)
        #[arg(long, default_value = "Problem.Target")]
        target: String,
        /// Solution theorem name (e.g. Submission.solution)
        #[arg(long)]
        solution: Option<String>,
        /// Optional constructive witness definition name (e.g. Submission.witness)
        #[arg(long)]
        witness: Option<String>,
        /// Path to lean4export binary (defaults to sibling ../lean4export/.lake/build/bin/lean4export)
        #[arg(long)]
        exporter: Option<PathBuf>,
        /// Output NDJSON file path
        #[arg(long)]
        out: PathBuf,
    },

    /// Compute the canonical 32-byte `statement_kernel_hash` from an NDJSON export.
    StatementHash {
        /// Path to NDJSON export (either Statement-only or full Submission export)
        #[arg(long)]
        ndjson: PathBuf,
        /// Target declaration name (e.g. Problem.Target or Problem.Verify)
        #[arg(long, default_value = "Problem.Target")]
        target: String,
    },

    /// Print the deterministic SP1 verifying key hash (`vkey`) for pinning in Solana on-chain verifiers.
    Vk,

    /// Dump the pre-decompressed SP1 v6.10.0 BN254 Groth16 verifying key as Rust constants for Solana SBF.
    DumpSolanaVk,

    /// Execute `zk-nanoda-program` in the SP1 RISC-V executor (no proving) and benchmark cycle counts.
    Execute {
        /// Path to Lean 4 NDJSON v3.1.0 export
        #[arg(long)]
        ndjson: PathBuf,
        /// Target declaration name
        #[arg(long, default_value = "Problem.Target")]
        target: String,
        /// Solution theorem name
        #[arg(long, default_value = "Submission.solution")]
        solution: String,
        /// Optional constructive witness definition name
        #[arg(long)]
        witness: Option<String>,
        /// On-chain bounty ID
        #[arg(long, default_value_t = 0)]
        bounty_id: u64,
        /// Solver Solana pubkey (Base58 or 64-char hex)
        #[arg(long, default_value = "11111111111111111111111111111111")]
        solver: String,
        /// Optional expected statement_kernel_hash hex to cross-check
        #[arg(long)]
        expected_statement_hash: Option<String>,
    },

    /// Generate a cryptographic SP1 proof of `nanoda_lib` Lean 4 kernel checking, verify it, and save to disk.
    Prove {
        /// Path to Lean 4 NDJSON v3.1.0 export
        #[arg(long)]
        ndjson: PathBuf,
        /// Target declaration name
        #[arg(long, default_value = "Problem.Target")]
        target: String,
        /// Solution theorem name
        #[arg(long, default_value = "Submission.solution")]
        solution: String,
        /// Optional constructive witness definition name
        #[arg(long)]
        witness: Option<String>,
        /// On-chain bounty ID
        #[arg(long, default_value_t = 0)]
        bounty_id: u64,
        /// Solver Solana pubkey (Base58 or 64-char hex)
        #[arg(long, default_value = "11111111111111111111111111111111")]
        solver: String,
        /// Proof system mode
        #[arg(long, value_enum, default_value_t = ProofMode::Core)]
        mode: ProofMode,
        /// Output path for serialized SP1ProofWithPublicValues (.bin)
        #[arg(long)]
        out: PathBuf,
        /// Optional JSON summary output path (vkey, public values, timing metrics)
        #[arg(long)]
        json_out: Option<PathBuf>,
    },

    /// Verify a saved SP1 proof file against the compiled `zk-nanoda-program` verifying key.
    Verify {
        /// Path to saved SP1ProofWithPublicValues (.bin)
        #[arg(long)]
        proof: PathBuf,
        /// Optional expected statement_kernel_hash hex
        #[arg(long)]
        expected_statement_hash: Option<String>,
        /// Optional expected bounty ID
        #[arg(long)]
        expected_bounty_id: Option<u64>,
        /// Optional expected solver pubkey (Base58 or 64-char hex)
        #[arg(long)]
        expected_solver: Option<String>,
    },

    /// Wrap an existing SP1 `--mode compressed` proof into a zero-curve Post-Quantum Blake3 STARK.
    WrapPqBlake3 {
        /// Path to saved SP1ProofWithPublicValues (`--mode compressed` .bin)
        #[arg(long)]
        compressed_proof: PathBuf,
        /// Output path for serialized PqBlake3ProofBundle (.bin)
        #[arg(long)]
        out: PathBuf,
        /// Optional JSON metrics & public values summary output path
        #[arg(long)]
        json_out: Option<PathBuf>,
    },

    /// Independently verify a saved zero-curve Post-Quantum Blake3 STARK proof (.bin).
    VerifyPqBlake3 {
        /// Path to saved PqBlake3ProofBundle (.bin)
        #[arg(long)]
        proof: PathBuf,
        /// Optional expected statement_kernel_hash hex
        #[arg(long)]
        expected_statement_hash: Option<String>,
        /// Optional expected bounty ID
        #[arg(long)]
        expected_bounty_id: Option<u64>,
        /// Optional expected solver pubkey (Base58 or 64-char hex)
        #[arg(long)]
        expected_solver: Option<String>,
    },

    /// Export static `ShrinkAir` constraint DAG, interactions, and pinned VKs for the no_std Solana verifier.
    ExportPqSpec {
        /// Output Rust file path (e.g. pq-solana-verifier/src/shrink_spec.rs)
        #[arg(long)]
        out: PathBuf,
        /// Optional sample PqBlake3ProofBundle (.bin) to print section byte sizes
        #[arg(long)]
        sample_proof: Option<PathBuf>,
    },

    /// Encode a PQ Blake3 proof into Solana SBF chunked instructions, run full no_std differential
    /// verification + 18 adversarial tamper tests, and optionally save binary chunk stream.
    ExportPqSolanaTxs {
        /// Input PqBlake3ProofBundle (.bin)
        #[arg(long)]
        proof: PathBuf,
        /// Optional output path for length-prefixed binary Solana chunks (.bin)
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn parse_pubkey_32(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed).context("invalid hex pubkey")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("hex pubkey must be 32 bytes"))?;
        return Ok(arr);
    }
    let bytes = bs58::decode(raw.trim())
        .into_vec()
        .with_context(|| format!("invalid Base58 or hex pubkey: {raw}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Base58 pubkey must decode to 32 bytes"))?;
    Ok(arr)
}

fn format_axioms(mask: u8) -> String {
    if mask == 0 {
        return "none (constructive, 0 axioms)".to_string();
    }
    let mut parts = Vec::new();
    if mask & AXIOM_BIT_PROPEXT != 0 {
        parts.push("propext");
    }
    if mask & AXIOM_BIT_CLASSICAL_CHOICE != 0 {
        parts.push("Classical.choice");
    }
    if mask & AXIOM_BIT_QUOT_SOUND != 0 {
        parts.push("Quot.sound");
    }
    parts.join(", ")
}

fn print_public_values(pv: &ZkNanodaPublicValues) {
    let mode_str = match pv.mode {
        MODE_STANDARD => "standard (Theorem : Target)",
        MODE_WITNESS => "constructive-witness (Theorem : Verify witness, 0-axiom witness)",
        other => {
            println!("  mode:                  unknown ({other})");
            return;
        }
    };
    println!("  abi_version:           {}", pv.version);
    println!("  mode:                  {mode_str}");
    println!("  bounty_id:             {}", pv.bounty_id);
    println!(
        "  solver_pubkey:         {} (0x{})",
        bs58::encode(pv.solver_pubkey).into_string(),
        hex::encode(pv.solver_pubkey)
    );
    println!(
        "  statement_kernel_hash: 0x{}",
        hex::encode(pv.statement_kernel_hash)
    );
    println!(
        "  proof_export_hash:     0x{}",
        hex::encode(pv.proof_export_hash)
    );
    println!(
        "  witness_kernel_hash:   0x{}",
        hex::encode(pv.witness_kernel_hash)
    );
    println!("  declars_checked:       {}", pv.declars_checked);
    println!(
        "  axioms_mask:           0x{:02x} ({})",
        pv.axioms_mask,
        format_axioms(pv.axioms_mask)
    );
}

fn default_exporter_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../lean4export/.lake/build/bin/lean4export")
}

fn run_export(
    stmt: &Path,
    sub: Option<&Path>,
    target: &str,
    solution: Option<&str>,
    witness: Option<&str>,
    exporter: Option<&Path>,
    out: &Path,
) -> Result<()> {
    let exporter_bin = exporter
        .map(Path::to_path_buf)
        .unwrap_or_else(default_exporter_path);
    if !exporter_bin.exists() {
        bail!(
            "lean4export binary not found at {}; build it with `cd lean4export && lake build`",
            exporter_bin.display()
        );
    }

    let tmp_dir = std::env::temp_dir().join(format!("zk-nanoda-export-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)?;

    let stmt_dst = tmp_dir.join("Statement.lean");
    fs::copy(stmt, &stmt_dst)
        .with_context(|| format!("failed to copy statement {}", stmt.display()))?;

    let libdir_out = Command::new("lean")
        .arg("--print-libdir")
        .output()
        .context("failed to run `lean --print-libdir`")?;
    if !libdir_out.status.success() {
        bail!("`lean --print-libdir` failed");
    }
    let lean_libdir = String::from_utf8(libdir_out.stdout)?.trim().to_string();
    let lean_path = format!("{}:{lean_libdir}", tmp_dir.display());

    let status = Command::new("lean")
        .current_dir(&tmp_dir)
        .args(["-o", "Statement.olean", "Statement.lean"])
        .status()
        .context("failed to compile Statement.lean")?;
    if !status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        bail!("lean failed to compile {}", stmt.display());
    }

    let (root_module, decls): (&str, Vec<&str>) = if let Some(sub_path) = sub {
        let sub_dst = tmp_dir.join("Submission.lean");
        fs::copy(sub_path, &sub_dst)
            .with_context(|| format!("failed to copy submission {}", sub_path.display()))?;

        let status = Command::new("lean")
            .current_dir(&tmp_dir)
            .env("LEAN_PATH", &lean_path)
            .args(["-o", "Submission.olean", "Submission.lean"])
            .status()
            .context("failed to compile Submission.lean")?;
        if !status.success() {
            let _ = fs::remove_dir_all(&tmp_dir);
            bail!("lean failed to compile {}", sub_path.display());
        }

        let mut list = vec![target];
        if let Some(w) = witness {
            list.push(w);
        }
        if let Some(s) = solution {
            list.push(s);
        }
        ("Submission", list)
    } else {
        ("Statement", vec![target])
    };

    let mut cmd = Command::new(&exporter_bin);
    cmd.current_dir(&tmp_dir)
        .env("LEAN_PATH", &lean_path)
        .arg(root_module)
        .arg("--");
    for d in &decls {
        cmd.arg(d);
    }

    let output = cmd.output().context("failed to run lean4export")?;
    let _ = fs::remove_dir_all(&tmp_dir);

    if !output.status.success() {
        bail!(
            "lean4export failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out, &output.stdout)
        .with_context(|| format!("failed to write {}", out.display()))?;

    let stmt_hash = compute_statement_kernel_hash(&output.stdout, target)
        .map_err(|e| anyhow::anyhow!("statement hash check failed: {e}"))?;
    println!("Exported {} bytes -> {}", output.stdout.len(), out.display());
    println!("statement_kernel_hash: 0x{}", hex::encode(stmt_hash));
    Ok(())
}

fn build_stdin(
    ndjson_path: &Path,
    target: String,
    solution: String,
    witness: Option<String>,
    bounty_id: u64,
    solver: &str,
) -> Result<(SP1Stdin, usize)> {
    let export_ndjson = fs::read(ndjson_path)
        .with_context(|| format!("failed to read NDJSON {}", ndjson_path.display()))?;
    let bytes_len = export_ndjson.len();
    let solver_pubkey = parse_pubkey_32(solver)?;
    let input = ZkNanodaInput {
        export_ndjson,
        target_name: target,
        solution_name: solution,
        witness_name: witness,
        bounty_id,
        solver_pubkey,
    };
    let mut stdin = SP1Stdin::new();
    stdin.write(&input);
    Ok((stdin, bytes_len))
}

#[tokio::main]
async fn main() -> Result<()> {
    sp1_sdk::utils::setup_logger();
    let cli = Cli::parse();

    match cli.command {
        Commands::Export {
            stmt,
            sub,
            target,
            solution,
            witness,
            exporter,
            out,
        } => {
            run_export(
                &stmt,
                sub.as_deref(),
                &target,
                solution.as_deref(),
                witness.as_deref(),
                exporter.as_deref(),
                &out,
            )?;
        }

        Commands::StatementHash { ndjson, target } => {
            let bytes = fs::read(&ndjson)
                .with_context(|| format!("failed to read {}", ndjson.display()))?;
            let hash = compute_statement_kernel_hash(&bytes, &target)
                .map_err(|e| anyhow::anyhow!(e))?;
            println!("0x{}", hex::encode(hash));
        }

        Commands::Vk => {
            let client = ProverClient::from_env().await;
            let pk = client.setup(ZK_NANODA_ELF).await?;
            let vk = pk.verifying_key();
            println!("sp1_vkey_hash_bytes32: {}", vk.bytes32());
        }

        Commands::DumpSolanaVk => {
            use sha2::{Digest, Sha256};
            use sp1_verifier::converter::{
                g1_point_to_uncompressed_bytes, g2_point_to_uncompressed_bytes,
                unchecked_compressed_x_to_g1_point, unchecked_compressed_x_to_g2_point,
            };

            let buf: &[u8] = &sp1_verifier::GROTH16_VK_BYTES;
            let vk_hash: [u8; 32] = Sha256::digest(buf).into();
            let alpha = g1_point_to_uncompressed_bytes(
                &unchecked_compressed_x_to_g1_point(&buf[..32])
                    .map_err(|e| anyhow::anyhow!("alpha g1: {e:?}"))?,
            )
            .map_err(|e| anyhow::anyhow!("alpha bytes: {e:?}"))?;
            let beta = g2_point_to_uncompressed_bytes(
                &unchecked_compressed_x_to_g2_point(&buf[64..128])
                    .map_err(|e| anyhow::anyhow!("beta g2: {e:?}"))?,
            )
            .map_err(|e| anyhow::anyhow!("beta bytes: {e:?}"))?;
            let gamma = g2_point_to_uncompressed_bytes(
                &unchecked_compressed_x_to_g2_point(&buf[128..192])
                    .map_err(|e| anyhow::anyhow!("gamma g2: {e:?}"))?,
            )
            .map_err(|e| anyhow::anyhow!("gamma bytes: {e:?}"))?;
            let delta = g2_point_to_uncompressed_bytes(
                &unchecked_compressed_x_to_g2_point(&buf[224..288])
                    .map_err(|e| anyhow::anyhow!("delta g2: {e:?}"))?,
            )
            .map_err(|e| anyhow::anyhow!("delta bytes: {e:?}"))?;

            let num_k = u32::from_be_bytes([buf[288], buf[289], buf[290], buf[291]]) as usize;
            let mut ks = Vec::with_capacity(num_k);
            let mut offset = 292;
            for i in 0..num_k {
                let pt = g1_point_to_uncompressed_bytes(
                    &unchecked_compressed_x_to_g1_point(&buf[offset..offset + 32])
                        .map_err(|e| anyhow::anyhow!("ic[{i}] g1: {e:?}"))?,
                )
                .map_err(|e| anyhow::anyhow!("ic[{i}] bytes: {e:?}"))?;
                ks.push(pt);
                offset += 32;
            }

            let out = serde_json::json!({
                "groth16_vk_len": buf.len(),
                "groth16_vk_hash_prefix_hex": hex::encode(&vk_hash[..4]),
                "vk_root_hex": hex::encode(*sp1_verifier::VK_ROOT_BYTES),
                "nr_pubinputs": num_k - 1,
                "vk_alpha_g1_hex": hex::encode(alpha),
                "vk_beta_g2_hex": hex::encode(beta),
                "vk_gamma_g2_hex": hex::encode(gamma),
                "vk_delta_g2_hex": hex::encode(delta),
                "vk_ic_hex": ks.iter().map(hex::encode).collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }

        Commands::Execute {
            ndjson,
            target,
            solution,
            witness,
            bounty_id,
            solver,
            expected_statement_hash,
        } => {
            let (stdin, ndjson_len) =
                build_stdin(&ndjson, target, solution, witness, bounty_id, &solver)?;
            let client = ProverClient::from_env().await;

            let t0 = Instant::now();
            let (public_values_raw, report) = client.execute(ZK_NANODA_ELF, stdin).await?;
            let elapsed = t0.elapsed();

            let pv = ZkNanodaPublicValues::from_bytes(public_values_raw.as_slice())
                .map_err(|e| anyhow::anyhow!(e))?;
            pv.validate_invariants().map_err(|e| anyhow::anyhow!(e))?;

            if let Some(exp_hex) = expected_statement_hash {
                let clean = exp_hex.trim().strip_prefix("0x").unwrap_or(exp_hex.trim());
                let got = hex::encode(pv.statement_kernel_hash);
                if !got.eq_ignore_ascii_case(clean) {
                    bail!("statement_kernel_hash mismatch: expected 0x{clean}, got 0x{got}");
                }
            }

            let instructions = report.total_instruction_count();
            let syscalls = report.total_syscall_count();
            println!("=== SP1 zk-nanoda EXECUTION SUCCEEDED ===");
            println!("  ndjson_bytes:          {ndjson_len}");
            println!("  riscv64_instructions:  {instructions}");
            println!("  sp1_syscalls:          {syscalls}");
            println!("  total_cycles:          {}", instructions + syscalls);
            println!("  exec_wall_time_ms:     {:.2}", elapsed.as_secs_f64() * 1000.0);
            println!("--- Committed Public Values ({} bytes) ---", public_values_raw.as_slice().len());
            print_public_values(&pv);
        }

        Commands::Prove {
            ndjson,
            target,
            solution,
            witness,
            bounty_id,
            solver,
            mode,
            out,
            json_out,
        } => {
            let (stdin, ndjson_len) =
                build_stdin(&ndjson, target, solution, witness, bounty_id, &solver)?;
            let client = ProverClient::from_env().await;

            let t_exec = Instant::now();
            let (_, report) = client.execute(ZK_NANODA_ELF, stdin.clone()).await?;
            let exec_secs = t_exec.elapsed().as_secs_f64();

            let t_setup = Instant::now();
            let pk = client.setup(ZK_NANODA_ELF).await?;
            let setup_secs = t_setup.elapsed().as_secs_f64();
            let vkey_hash = pk.verifying_key().bytes32();

            if matches!(mode, ProofMode::PqBlake3) {
                let t_prove = Instant::now();
                let compressed = client.prove(&pk, stdin).compressed().await?;
                let (pq_bundle, metrics) = pq_blake3::wrap_compressed_to_pq_blake3(&compressed).await?;
                let prove_secs = t_prove.elapsed().as_secs_f64();

                let pv = ZkNanodaPublicValues::from_bytes(&pq_bundle.public_values_bytes)
                    .map_err(|e| anyhow::anyhow!(e))?;
                pv.validate_invariants().map_err(|e| anyhow::anyhow!(e))?;

                if let Some(parent) = out.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let raw = bincode::serialize(&pq_bundle)?;
                fs::write(&out, &raw)?;
                println!("=== SP1 zk-nanoda PQ-BLAKE3 STARK GENERATED & VERIFIED (ZERO CURVES) ===");
                println!("  sp1_vkey_hash:         {vkey_hash}");
                println!("  pq_blake3_vk_hash:     {}", metrics.pq_vk_hash_hex);
                println!("  ndjson_bytes:          {ndjson_len}");
                println!("  riscv64_instructions:  {}", report.total_instruction_count());
                println!("  total_prove_time_s:    {prove_secs:.3}");
                println!("  pq_wrap_time_s:        {:.3}", metrics.prove_time_s);
                println!("  pq_verify_time_ms:     {:.2}", metrics.verify_time_ms);
                println!("  proof_file_bytes:      {}", raw.len());
                println!("  proof_saved_to:        {}", out.display());
                print_public_values(&pv);
                if let Some(json_path) = json_out {
                    let summary = serde_json::json!({
                        "mode": "pq-blake3",
                        "sp1_vkey_hash": vkey_hash,
                        "metrics": metrics,
                        "public_values_hex": hex::encode(&pq_bundle.public_values_bytes),
                        "public_values": {
                            "version": pv.version,
                            "mode": pv.mode,
                            "bounty_id": pv.bounty_id,
                            "solver_pubkey_b58": bs58::encode(pv.solver_pubkey).into_string(),
                            "statement_kernel_hash": format!("0x{}", hex::encode(pv.statement_kernel_hash)),
                            "proof_export_hash": format!("0x{}", hex::encode(pv.proof_export_hash)),
                            "witness_kernel_hash": format!("0x{}", hex::encode(pv.witness_kernel_hash)),
                            "declars_checked": pv.declars_checked,
                            "axioms_mask": pv.axioms_mask,
                        }
                    });
                    if let Some(parent) = json_path.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent)?;
                        }
                    }
                    fs::write(&json_path, serde_json::to_string_pretty(&summary)?)?;
                }
                return Ok(());
            }

            let t_prove = Instant::now();
            let proof = match mode {
                ProofMode::Core => client.prove(&pk, stdin).core().await?,
                ProofMode::Compressed => client.prove(&pk, stdin).compressed().await?,
                ProofMode::Groth16 => client.prove(&pk, stdin).groth16().await?,
                ProofMode::PqBlake3 => unreachable!(),
            };
            let prove_secs = t_prove.elapsed().as_secs_f64();

            let t_verify = Instant::now();
            client
                .verify(&proof, pk.verifying_key(), None)
                .context("cryptographic SP1 proof verification failed")?;
            let verify_secs = t_verify.elapsed().as_secs_f64();

            let pv = ZkNanodaPublicValues::from_bytes(proof.public_values.as_slice())
                .map_err(|e| anyhow::anyhow!(e))?;
            pv.validate_invariants().map_err(|e| anyhow::anyhow!(e))?;

            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            proof.save(&out)?;
            let proof_file_bytes = fs::metadata(&out)?.len();

            println!("=== SP1 zk-nanoda PROOF GENERATED & VERIFIED ===");
            println!("  mode:                  {mode:?}");
            println!("  sp1_vkey_hash:         {vkey_hash}");
            println!("  ndjson_bytes:          {ndjson_len}");
            println!("  riscv64_instructions:  {}", report.total_instruction_count());
            println!("  sp1_syscalls:          {}", report.total_syscall_count());
            println!("  exec_time_s:           {exec_secs:.3}");
            println!("  setup_time_s:          {setup_secs:.3}");
            println!("  prove_time_s:          {prove_secs:.3}");
            println!("  verify_time_s:         {verify_secs:.4}");
            println!("  proof_file_bytes:      {proof_file_bytes}");
            println!("  proof_saved_to:        {}", out.display());
            println!("--- Committed Public Values (146 bytes) ---");
            print_public_values(&pv);

            if let Some(json_path) = json_out {
                let onchain_proof_hex = match mode {
                    ProofMode::Groth16 => Some(hex::encode(proof.bytes())),
                    _ => None,
                };
                let summary = serde_json::json!({
                    "mode": format!("{mode:?}").to_lowercase(),
                    "sp1_vkey_hash": vkey_hash,
                    "ndjson_bytes": ndjson_len,
                    "riscv64_instructions": report.total_instruction_count(),
                    "sp1_syscalls": report.total_syscall_count(),
                    "exec_time_s": exec_secs,
                    "setup_time_s": setup_secs,
                    "prove_time_s": prove_secs,
                    "verify_time_s": verify_secs,
                    "proof_file_bytes": proof_file_bytes,
                    "onchain_groth16_proof_hex": onchain_proof_hex,
                    "public_values_hex": hex::encode(proof.public_values.as_slice()),
                    "public_values": {
                        "version": pv.version,
                        "mode": pv.mode,
                        "bounty_id": pv.bounty_id,
                        "solver_pubkey_b58": bs58::encode(pv.solver_pubkey).into_string(),
                        "statement_kernel_hash": format!("0x{}", hex::encode(pv.statement_kernel_hash)),
                        "proof_export_hash": format!("0x{}", hex::encode(pv.proof_export_hash)),
                        "witness_kernel_hash": format!("0x{}", hex::encode(pv.witness_kernel_hash)),
                        "declars_checked": pv.declars_checked,
                        "axioms_mask": pv.axioms_mask,
                    }
                });
                if let Some(parent) = json_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&json_path, serde_json::to_string_pretty(&summary)?)?;
            }
        }

        Commands::Verify {
            proof: proof_path,
            expected_statement_hash,
            expected_bounty_id,
            expected_solver,
        } => {
            let client = ProverClient::from_env().await;
            let pk = client.setup(ZK_NANODA_ELF).await?;
            let proof = SP1ProofWithPublicValues::load(&proof_path)
                .with_context(|| format!("failed to load proof {}", proof_path.display()))?;

            let t0 = Instant::now();
            client
                .verify(&proof, pk.verifying_key(), None)
                .context("SP1 cryptographic verification FAILED")?;
            let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let pv = ZkNanodaPublicValues::from_bytes(proof.public_values.as_slice())
                .map_err(|e| anyhow::anyhow!(e))?;
            pv.validate_invariants().map_err(|e| anyhow::anyhow!(e))?;

            if let Some(exp_hex) = expected_statement_hash {
                let clean = exp_hex.trim().strip_prefix("0x").unwrap_or(exp_hex.trim());
                let got = hex::encode(pv.statement_kernel_hash);
                if !got.eq_ignore_ascii_case(clean) {
                    bail!("statement_kernel_hash mismatch: expected 0x{clean}, got 0x{got}");
                }
            }
            if let Some(exp_id) = expected_bounty_id {
                if pv.bounty_id != exp_id {
                    bail!("bounty_id mismatch: expected {exp_id}, got {}", pv.bounty_id);
                }
            }
            if let Some(exp_solver) = expected_solver {
                let exp_pk = parse_pubkey_32(&exp_solver)?;
                if pv.solver_pubkey != exp_pk {
                    bail!("solver_pubkey mismatch");
                }
            }

            println!("=== SP1 zk-nanoda PROOF VERIFIED ({verify_ms:.2} ms) ===");
            println!("  sp1_vkey_hash:         {}", pk.verifying_key().bytes32());
            print_public_values(&pv);
        }

        Commands::WrapPqBlake3 {
            compressed_proof,
            out,
            json_out,
        } => {
            let compressed = SP1ProofWithPublicValues::load(&compressed_proof).with_context(|| {
                format!("failed to load compressed SP1 proof {}", compressed_proof.display())
            })?;
            let (pq_bundle, metrics) = pq_blake3::wrap_compressed_to_pq_blake3(&compressed).await?;
            let pv = ZkNanodaPublicValues::from_bytes(&pq_bundle.public_values_bytes)
                .map_err(|e| anyhow::anyhow!(e))?;
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let raw = bincode::serialize(&pq_bundle)?;
            fs::write(&out, &raw)?;

            println!("=== SP1 zk-nanoda PQ-BLAKE3 STARK WRAPPED & VERIFIED (ZERO CURVES) ===");
            println!("  pq_blake3_vk_hash:     {}", metrics.pq_vk_hash_hex);
            println!("  sp1_vkey_koalabear:    {}", metrics.sp1_vkey_koalabear_hex);
            println!("  proof_bundle_bytes:    {}", metrics.proof_bundle_bytes);
            println!(
                "  pcs_params:            log_stack={} log_blowup={} pow={}b queries={} fri_rounds={}",
                metrics.log_stacking_height,
                metrics.log_blowup,
                metrics.pow_bits,
                metrics.num_queries,
                metrics.fri_rounds
            );
            println!(
                "  leaf_widths:           prep_cols={} ({} B) main_cols={} ({} B)",
                metrics.prep_cols,
                metrics.prep_cols * 4,
                metrics.main_cols,
                metrics.main_cols * 4
            );
            println!("  setup_time_s:          {:.3}", metrics.setup_time_s);
            println!("  exec_time_s:           {:.3}", metrics.exec_time_s);
            println!("  prove_time_s:          {:.3}", metrics.prove_time_s);
            println!("  verify_time_ms:        {:.2}", metrics.verify_time_ms);
            println!("  chip_heights:          {:?}", metrics.chip_heights);
            println!("  proof_saved_to:        {}", out.display());
            print_public_values(&pv);

            if let Some(json_path) = json_out {
                let summary = serde_json::json!({
                    "mode": "pq-blake3",
                    "metrics": metrics,
                    "public_values_hex": hex::encode(&pq_bundle.public_values_bytes),
                    "public_values": {
                        "version": pv.version,
                        "mode": pv.mode,
                        "bounty_id": pv.bounty_id,
                        "solver_pubkey_b58": bs58::encode(pv.solver_pubkey).into_string(),
                        "statement_kernel_hash": format!("0x{}", hex::encode(pv.statement_kernel_hash)),
                        "proof_export_hash": format!("0x{}", hex::encode(pv.proof_export_hash)),
                        "witness_kernel_hash": format!("0x{}", hex::encode(pv.witness_kernel_hash)),
                        "declars_checked": pv.declars_checked,
                        "axioms_mask": pv.axioms_mask,
                    }
                });
                if let Some(parent) = json_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&json_path, serde_json::to_string_pretty(&summary)?)?;
            }
        }

        Commands::VerifyPqBlake3 {
            proof: proof_path,
            expected_statement_hash,
            expected_bounty_id,
            expected_solver,
        } => {
            let raw = fs::read(&proof_path)
                .with_context(|| format!("failed to read {}", proof_path.display()))?;
            let pq_bundle: pq_blake3::PqBlake3ProofBundle = bincode::deserialize(&raw)
                .with_context(|| format!("failed to deserialize {}", proof_path.display()))?;

            // Recompute canonical outer PQ shrink VK and compiled zk-nanoda SP1 VK to pin BOTH.
            let client = ProverClient::from_env().await;
            let pk = client.setup(ZK_NANODA_ELF).await?;
            let expected_sp1_vk = pk.verifying_key().hash_koalabear();
            let (program, _) = pq_blake3::build_pq_shrink_program();
            let verifier = pq_blake3::pq_blake3_verifier();
            let prover = pq_blake3::PqBlake3Prover::new(verifier.shard_verifier().clone());
            let (_, expected_pq_vk) = prover
                .setup(program, sp1_hypercube::prover::ProverSemaphore::new(1))
                .await;

            let t0 = Instant::now();
            let pv = pq_blake3::verify_pq_blake3_bundle(
                &pq_bundle,
                Some(&expected_pq_vk),
                Some(expected_sp1_vk),
            )?;
            let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

            if let Some(exp_hex) = expected_statement_hash {
                let clean = exp_hex.trim().strip_prefix("0x").unwrap_or(exp_hex.trim());
                let got = hex::encode(pv.statement_kernel_hash);
                if !got.eq_ignore_ascii_case(clean) {
                    bail!("statement_kernel_hash mismatch: expected 0x{clean}, got 0x{got}");
                }
            }
            if let Some(exp_id) = expected_bounty_id {
                if pv.bounty_id != exp_id {
                    bail!("bounty_id mismatch: expected {exp_id}, got {}", pv.bounty_id);
                }
            }
            if let Some(exp_solver) = expected_solver {
                let exp_pk = parse_pubkey_32(&exp_solver)?;
                if pv.solver_pubkey != exp_pk {
                    bail!("solver_pubkey mismatch");
                }
            }

            println!("=== SP1 zk-nanoda PQ-BLAKE3 STARK VERIFIED ({verify_ms:.2} ms, ZERO CURVES) ===");
            println!(
                "  pq_blake3_vk_hash:     0x{}",
                hex::encode(pq_blake3::pq_vk_hash_bytes32(&expected_pq_vk))
            );
            println!("  sp1_vkey_hash:         {}", pk.verifying_key().bytes32());
            print_public_values(&pv);
        }

        Commands::ExportPqSpec { out, sample_proof } => {
            use slop_algebra::PrimeField32;
            let client = ProverClient::from_env().await;
            let pk = client.setup(ZK_NANODA_ELF).await?;
            let sp1_vk = pk.verifying_key().hash_koalabear();
            let sp1_vk_u32: [u32; 8] = std::array::from_fn(|i| sp1_vk[i].as_canonical_u32());
            pq_blake3::export_pq_solana_spec(&out, sample_proof.as_deref(), sp1_vk_u32).await?;
        }

        Commands::ExportPqSolanaTxs { proof: proof_path, out } => {
            let raw = fs::read(&proof_path)
                .with_context(|| format!("failed to read {}", proof_path.display()))?;
            let bundle: pq_blake3::PqBlake3ProofBundle = bincode::deserialize(&raw)
                .with_context(|| format!("failed to deserialize {}", proof_path.display()))?;
            let chunks = pq_blake3::run_pq_solana_self_test(&bundle)?;
            if let Some(out_path) = out {
                // Binary format: [count: u32 LE] followed by `[op: u8, len: u16 LE, payload: len B]`
                let mut bin = Vec::new();
                bin.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
                for (op, payload) in &chunks {
                    bin.push(*op);
                    bin.extend_from_slice(&(payload.len() as u16).to_le_bytes());
                    bin.extend_from_slice(payload);
                }
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&out_path, &bin)?;
                println!(
                    "  Solana chunks saved:   {} ({} bytes, {} instructions)",
                    out_path.display(),
                    bin.len(),
                    chunks.len()
                );
            }
        }
    }

    Ok(())
}

//! Zero-curve, Post-Quantum Blake3 STARK wrapper & verifier for SP1 v6.10.0 (`zk-nanoda`).
//!
//! Architecture:
//! 1. Takes any SP1 v6.10.0 `--mode compressed` proof (a constant-size KoalaBear Poseidon2 STARK
//!    verifying `nanoda_lib` inside SP1 RISC-V).
//! 2. Runs SP1's audited `shrink_program_from_input` (`vk_verification = true` against SP1's
//!    official `vk_map.bin` root) on `ShrinkAir<SP1Field>` (8 chips, pure KoalaBear — zero BN254).
//! 3. Proves that single fixed-shape `ShrinkAir` shard using [`Blake3KoalaBearCtx`]:
//!    - Field: 31-bit KoalaBear (`p = 2^31 - 2^24 + 1`) + degree-4 extension (~124-bit soundness)
//!    - Merkle Tree: pure 256-bit Blake3 (`0x00` leaf domain tag, `0x01` 2-to-1 node domain tag)
//!      matching Solana's native `sol_blake3` syscall (`solana_program::blake3::hashv`) bit-for-bit.
//!    - Fiat-Shamir Challenger: fixed 134-byte Blake3 sponge (`0x10` absorb, `0x20` squeeze)
//!      designed to live inside a compact Solana PDA for chunked multi-tx verification.
//!    - Zero elliptic curves, zero pairings, zero BN254, zero Gnark, zero trusted setup.

use std::borrow::Borrow;
use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::fmt::Write as FmtWrite;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use slop_algebra::{extension::BinomialExtensionField, AbstractField, PrimeField32};
use slop_alloc::CpuBackend;
use slop_challenger::{
    CanObserve, CanSample, CanSampleBits, FieldChallenger, GrindingChallenger, IopCtx,
};
use slop_commit::Message;
use slop_futures::OwnedBorrow;
use slop_koala_bear::KoalaBear;
use slop_merkle_tree::{ComputeTcsOpenings, MerkleTreeTcsProof, TensorCsProver};
use slop_primitives::FriConfig;
use slop_stacked::{StackedBasefoldProof, StackedPcsProver};
use slop_symmetric::{CryptographicHasher, PseudoCompressionFunction};
use slop_tensor::Tensor;
use sp1_core_machine::riscv::RiscvAir;
use sp1_hypercube::prover::{AirProver, CpuShardProver, ProverSemaphore};
use sp1_hypercube::{
    inner_perm, HashableKey, MachineVerifier, MachineVerifyingKey, SP1Pcs, ShardContextImpl,
    ShardProof, ShardVerifier, PROOF_MAX_NUM_PVS,
};
use sp1_primitives::fri_params::{
    unique_decoding_queries_with_custom_grinding, SP1_SHRINK_WRAP_POW_BITS,
};
use sp1_primitives::{poseidon2_hasher, SP1ExtensionField, SP1Field, SP1GlobalContext};
use sp1_prover::recursion::{recursive_verifier, shrink_program_from_input, RecursionVks};
use sp1_prover::shapes::{SP1RecursionProofShape, DEFAULT_ARITY};
use sp1_prover::{
    CompressAir, CpuSP1ProverComponents, SP1ProverComponents, ShrinkAir, SHRINK_MAX_LOG_ROW_COUNT,
};
use sp1_recursion_circuit::machine::{
    SP1CompressWithVKeyWitnessValues, SP1MerkleProofWitnessValues, SP1ShapedWitnessValues,
};
use sp1_recursion_circuit::witness::Witnessable;
use sp1_recursion_compiler::config::InnerConfig;
use sp1_recursion_executor::{
    Executor, RecursionProgram, RecursionPublicValues, NUM_PV_ELMS_TO_HASH,
};
use sp1_sdk::{SP1Proof, SP1ProofWithPublicValues};
use zk_nanoda_shared::ZkNanodaPublicValues;

/// Domain separators — MUST match the on-chain Solana `sol_blake3` verifier byte-for-byte.
pub const DOMAIN_LEAF: u8 = 0x00;
pub const DOMAIN_NODE: u8 = 0x01;
pub const DOMAIN_FS_ABSORB: u8 = 0x10;
pub const DOMAIN_FS_SQUEEZE: u8 = 0x20;
pub const FS_INIT_LABEL: &[u8] = b"zk-nanoda-pq-blake3-v1";

/// Log stacking height for the outer Blake3 PQ STARK (`2^19` rows -> ~64 stacked columns = 256 B leaves).
/// With `PQ_LOG_BLOWUP = 3`, Merkle tree height is 22 (`22 * 32 = 704 B`), so `256 + 704 = 960 B`
/// fits cleanly inside a single 1,232-byte Solana transaction!
pub const PQ_LOG_STACKING_HEIGHT: u32 = 19;
pub const PQ_LOG_BLOWUP: usize = 3;
pub const PQ_POW_BITS: usize = SP1_SHRINK_WRAP_POW_BITS; // 22 bits -> 94 queries (~100-bit provable unique-decoding)

pub fn pq_blake3_fri_config() -> FriConfig<SP1Field> {
    FriConfig::new(
        PQ_LOG_BLOWUP,
        unique_decoding_queries_with_custom_grinding(PQ_LOG_BLOWUP, PQ_POW_BITS),
        PQ_POW_BITS,
    )
}

// ---------------------------------------------------------------------------
// 1. Blake3 Hasher, 2-to-1 Compressor, and Fixed-State Duplex Challenger
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blake3FieldHasher;

impl CryptographicHasher<KoalaBear, [u8; 32]> for Blake3FieldHasher {
    #[inline]
    fn hash_iter<I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = KoalaBear>,
    {
        let mut h = blake3::Hasher::new();
        h.update(&[DOMAIN_LEAF]);
        for f in input {
            h.update(&f.as_canonical_u32().to_le_bytes());
        }
        *h.finalize().as_bytes()
    }

    #[inline]
    fn hash_iter_slices<'a, I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = &'a [KoalaBear]>,
    {
        let mut h = blake3::Hasher::new();
        h.update(&[DOMAIN_LEAF]);
        for slice in input {
            for f in slice {
                h.update(&f.as_canonical_u32().to_le_bytes());
            }
        }
        *h.finalize().as_bytes()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blake3Compressor;

impl PseudoCompressionFunction<[u8; 32], 2> for Blake3Compressor {
    #[inline]
    fn compress(&self, input: [[u8; 32]; 2]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&[DOMAIN_NODE]);
        h.update(&input[0]);
        h.update(&input[1]);
        *h.finalize().as_bytes()
    }
}

/// Fixed-size (102-byte) Blake3 Fiat-Shamir duplex challenger.
///
/// Mirrors the exact state layout stored in the on-chain Solana `PqVerifySession` PDA.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blake3Challenger {
    pub state: [u8; 32],
    pub absorb_buf: [u8; 32],
    pub absorb_len: u8,
    pub output_buf: [u8; 32],
    pub output_rem: u8,
    pub squeeze_counter: u32,
}

impl Default for Blake3Challenger {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3Challenger {
    pub fn new() -> Self {
        let init = *blake3::hash(FS_INIT_LABEL).as_bytes();
        Self {
            state: init,
            absorb_buf: [0u8; 32],
            absorb_len: 0,
            output_buf: [0u8; 32],
            output_rem: 0,
            squeeze_counter: 0,
        }
    }

    #[inline]
    fn flush_absorb(&mut self) {
        if self.absorb_len > 0 {
            let mut h = blake3::Hasher::new();
            h.update(&[DOMAIN_FS_ABSORB]);
            h.update(&self.state);
            h.update(&self.absorb_buf[..self.absorb_len as usize]);
            self.state = *h.finalize().as_bytes();
            self.absorb_len = 0;
            self.squeeze_counter = 0;
            self.output_rem = 0;
        }
    }

    #[inline]
    pub fn observe_bytes(&mut self, bytes: &[u8]) {
        // Any previously squeezed output is invalidated once new transcript bytes arrive.
        self.output_rem = 0;
        self.squeeze_counter = 0;
        let mut off = 0;
        while off < bytes.len() {
            let space = 32 - self.absorb_len as usize;
            let take = space.min(bytes.len() - off);
            self.absorb_buf[self.absorb_len as usize..self.absorb_len as usize + take]
                .copy_from_slice(&bytes[off..off + take]);
            self.absorb_len += take as u8;
            off += take;
            if self.absorb_len == 32 {
                self.flush_absorb();
            }
        }
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        self.flush_absorb();
        if self.output_rem == 0 {
            let mut h = blake3::Hasher::new();
            h.update(&[DOMAIN_FS_SQUEEZE]);
            h.update(&self.state);
            h.update(&self.squeeze_counter.to_le_bytes());
            self.output_buf = *h.finalize().as_bytes();
            self.squeeze_counter = self.squeeze_counter.wrapping_add(1);
            self.output_rem = 8;
        }
        let idx = (8 - self.output_rem) as usize;
        self.output_rem -= 1;
        let b = &self.output_buf[idx * 4..idx * 4 + 4];
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
}

impl CanObserve<KoalaBear> for Blake3Challenger {
    #[inline]
    fn observe(&mut self, value: KoalaBear) {
        self.observe_bytes(&value.as_canonical_u32().to_le_bytes());
    }
}

impl CanObserve<[u8; 32]> for Blake3Challenger {
    #[inline]
    fn observe(&mut self, value: [u8; 32]) {
        self.observe_bytes(&value);
    }
}

impl CanSample<KoalaBear> for Blake3Challenger {
    #[inline]
    fn sample(&mut self) -> KoalaBear {
        // Exact uniform rejection sampling over [0, KoalaBear::ORDER_U32).
        loop {
            let w = self.next_u32() & 0x7fff_ffff;
            if w < KoalaBear::ORDER_U32 {
                return KoalaBear::from_canonical_u32(w);
            }
        }
    }
}

impl CanSampleBits<usize> for Blake3Challenger {
    #[inline]
    fn sample_bits(&mut self, bits: usize) -> usize {
        if bits == 0 {
            return 0;
        }
        debug_assert!(bits <= 32);
        let w = self.next_u32();
        if bits == 32 {
            w as usize
        } else {
            (w as usize) & ((1usize << bits) - 1)
        }
    }
}

impl FieldChallenger<KoalaBear> for Blake3Challenger {}

impl GrindingChallenger for Blake3Challenger {
    type Witness = KoalaBear;

    fn grind(&mut self, bits: usize) -> Self::Witness {
        let witness = (0..KoalaBear::ORDER_U32)
            .into_par_iter()
            .map(KoalaBear::from_canonical_u32)
            .find_any(|&w| self.clone().check_witness(bits, w))
            .expect("failed to find Blake3 PoW witness");
        assert!(self.check_witness(bits, witness));
        witness
    }
}

// ---------------------------------------------------------------------------
// 2. Blake3KoalaBearCtx (`IopCtx`) & Parallel Blake3 Merkle Tree Prover
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Blake3KoalaBearCtx;

impl IopCtx for Blake3KoalaBearCtx {
    type F = KoalaBear;
    type EF = BinomialExtensionField<KoalaBear, 4>;
    type Digest = [u8; 32];
    type Challenger = Blake3Challenger;
    type Hasher = Blake3FieldHasher;
    type Compressor = Blake3Compressor;

    fn default_hasher_and_compressor() -> (Self::Hasher, Self::Compressor) {
        (Blake3FieldHasher, Blake3Compressor)
    }

    fn default_challenger() -> Self::Challenger {
        Blake3Challenger::new()
    }
}

#[derive(Clone, Debug, Default)]
pub struct Blake3MerkleTreeProver;

#[derive(Clone, Debug)]
pub struct Blake3MerkleTreeData {
    pub layers: Arc<Vec<Vec<[u8; 32]>>>,
    pub merkle_root: [u8; 32],
    pub log_height: usize,
    pub total_width: usize,
}

impl TensorCsProver<Blake3KoalaBearCtx, CpuBackend> for Blake3MerkleTreeProver {
    type ProverData = Blake3MerkleTreeData;
    type ProverError = Infallible;

    fn commit_tensors<T>(
        &self,
        tensors: Message<T>,
    ) -> Result<([u8; 32], Self::ProverData), Self::ProverError>
    where
        T: OwnedBorrow<Tensor<KoalaBear, CpuBackend>>,
    {
        assert!(!tensors.is_empty(), "cannot commit empty tensor message");
        let refs: Vec<&Tensor<KoalaBear, CpuBackend>> =
            tensors.iter().map(|t| Borrow::<Tensor<KoalaBear, CpuBackend>>::borrow(t.as_ref())).collect();
        let height = refs[0].sizes()[0];
        assert!(height.is_power_of_two(), "tensor height {height} must be power of two");
        let mut total_width = 0usize;
        for t in &refs {
            assert_eq!(t.sizes()[0], height, "all tensors in message must share height");
            total_width += t.sizes()[1];
        }

        // Hash each row across all tensors in parallel with Blake3 (DOMAIN_LEAF = 0x00).
        let leaf_layer: Vec<[u8; 32]> = (0..height)
            .into_par_iter()
            .map(|row| {
                let mut h = blake3::Hasher::new();
                h.update(&[DOMAIN_LEAF]);
                for t in &refs {
                    let w = t.sizes()[1];
                    let row_slice = &t.as_slice()[row * w..(row + 1) * w];
                    for f in row_slice {
                        h.update(&f.as_canonical_u32().to_le_bytes());
                    }
                }
                *h.finalize().as_bytes()
            })
            .collect();

        // Build binary Merkle tree bottom-up using parallel Blake3 (DOMAIN_NODE = 0x01).
        let mut layers: Vec<Vec<[u8; 32]>> = Vec::new();
        layers.push(leaf_layer);
        while layers.last().unwrap().len() > 1 {
            let prev = layers.last().unwrap();
            let next: Vec<[u8; 32]> = prev
                .par_chunks_exact(2)
                .map(|pair| Blake3Compressor.compress([pair[0], pair[1]]))
                .collect();
            layers.push(next);
        }

        let merkle_root = layers.last().unwrap()[0];
        let log_height = height.ilog2() as usize;

        // Bind (log_height, total_width) identically to `MerkleTreeTcs::verify_tensor_openings`.
        let meta_hash = Blake3FieldHasher.hash_slice(&[
            KoalaBear::from_canonical_usize(log_height),
            KoalaBear::from_canonical_usize(total_width),
        ]);
        let commitment = Blake3Compressor.compress([merkle_root, meta_hash]);

        Ok((
            commitment,
            Blake3MerkleTreeData {
                layers: Arc::new(layers),
                merkle_root,
                log_height,
                total_width,
            },
        ))
    }

    fn prove_openings_at_indices(
        &self,
        data: Self::ProverData,
        indices: &[usize],
    ) -> Result<MerkleTreeTcsProof<[u8; 32]>, Self::ProverError> {
        let height = data.layers.len() - 1;
        debug_assert_eq!(height, data.log_height);
        let mut path_storage = Vec::with_capacity(indices.len() * height);
        for &idx in indices {
            for (lvl, layer) in data.layers.iter().take(height).enumerate() {
                path_storage.push(layer[(idx >> lvl) ^ 1]);
            }
        }
        let paths = Tensor::from(path_storage).reshape([indices.len(), height]);
        Ok(MerkleTreeTcsProof {
            merkle_root: data.merkle_root,
            log_tensor_height: data.log_height,
            width: data.total_width,
            paths,
        })
    }
}

impl ComputeTcsOpenings<Blake3KoalaBearCtx, CpuBackend> for Blake3MerkleTreeProver {
    fn compute_openings_at_indices<T>(
        &self,
        tensors: Message<T>,
        indices: &[usize],
    ) -> Tensor<KoalaBear, CpuBackend>
    where
        T: OwnedBorrow<Tensor<KoalaBear, CpuBackend>>,
    {
        let refs: Vec<&Tensor<KoalaBear, CpuBackend>> =
            tensors.iter().map(|t| Borrow::<Tensor<KoalaBear, CpuBackend>>::borrow(t.as_ref())).collect();
        let total_width: usize = refs.iter().map(|t| t.sizes()[1]).sum();
        let mut out = Vec::with_capacity(indices.len() * total_width);
        for &idx in indices {
            for t in &refs {
                let w = t.sizes()[1];
                out.extend_from_slice(&t.as_slice()[idx * w..(idx + 1) * w]);
            }
        }
        Tensor::from(out).reshape([indices.len(), total_width])
    }
}

// ---------------------------------------------------------------------------
// 3. PQ Blake3 Shrink Prover & Verifier (reusing SP1's exact shrink_program)
// ---------------------------------------------------------------------------

pub type PqBlake3SC =
    ShardContextImpl<Blake3KoalaBearCtx, SP1Pcs<Blake3KoalaBearCtx>, ShrinkAir<SP1Field>>;
pub type PqBlake3ShardProof =
    ShardProof<Blake3KoalaBearCtx, StackedBasefoldProof<Blake3KoalaBearCtx>>;
pub type PqBlake3Prover = CpuShardProver<
    Blake3KoalaBearCtx,
    SP1Pcs<Blake3KoalaBearCtx>,
    StackedPcsProver<Blake3MerkleTreeProver, Blake3KoalaBearCtx>,
    ShrinkAir<SP1Field>,
>;

pub fn pq_blake3_verifier() -> MachineVerifier<Blake3KoalaBearCtx, PqBlake3SC> {
    let machine = CompressAir::<SP1Field>::shrink_machine();
    let shard_verifier = ShardVerifier::from_basefold_parameters(
        pq_blake3_fri_config(),
        PQ_LOG_STACKING_HEIGHT,
        SHRINK_MAX_LOG_ROW_COUNT,
        machine,
    );
    MachineVerifier::new(shard_verifier)
}

/// Deterministic SP1 `shrink_program` verifying a single compressed proof with `vk_verification = true`.
pub fn build_pq_shrink_program() -> (Arc<RecursionProgram<SP1Field>>, RecursionVks) {
    let recursion_vks = RecursionVks::new(None, DEFAULT_ARITY, true);
    let reduce_shape =
        SP1RecursionProofShape::retrieve_or_compute_reduce_shape(RiscvAir::machine(), DEFAULT_ARITY);
    let compress_verifier = CpuSP1ProverComponents::compress_verifier();
    let dummy_input = reduce_shape.dummy_input(
        1,
        recursion_vks.height(),
        compress_verifier
            .shard_verifier()
            .machine()
            .chips()
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>(),
        compress_verifier.max_log_row_count(),
        *compress_verifier.fri_config(),
        compress_verifier.log_stacking_height() as usize,
    );
    let rec_verifier = recursive_verifier::<SP1GlobalContext, _, InnerConfig>(
        compress_verifier.shard_verifier(),
    );
    let program = Arc::new(shrink_program_from_input(&rec_verifier, true, &dummy_input));
    (program, recursion_vks)
}

/// Canonical Blake3 hash of the outer `MachineVerifyingKey<Blake3KoalaBearCtx>` for pinning on Solana.
pub fn pq_vk_hash_bytes32(vk: &MachineVerifyingKey<Blake3KoalaBearCtx>) -> [u8; 32] {
    let mut ch = Blake3Challenger::new();
    vk.observe_into(&mut ch);
    ch.flush_absorb();
    ch.state
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PqBlake3ProofBundle {
    pub version: u32,
    pub log_stacking_height: u32,
    pub log_blowup: usize,
    pub pow_bits: usize,
    pub num_queries: usize,
    /// Exact 146-byte `ZkNanodaPublicValues`
    pub public_values_bytes: Vec<u8>,
    /// Pinned SP1 RISC-V program VK hash (8 KoalaBear field elements as canonical u32)
    pub sp1_vkey_koalabear: [u32; 8],
    /// Pinned outer PQ Blake3 `ShrinkAir` verifying key
    pub pq_vk: MachineVerifyingKey<Blake3KoalaBearCtx>,
    /// The zero-curve, Post-Quantum Blake3 SP1 Hypercube shard proof
    pub proof: PqBlake3ShardProof,
}

#[derive(Debug, Clone, Serialize)]
pub struct PqBlake3Metrics {
    pub pq_vk_hash_hex: String,
    pub sp1_vkey_koalabear_hex: String,
    pub proof_bundle_bytes: usize,
    pub log_stacking_height: u32,
    pub log_blowup: usize,
    pub num_queries: usize,
    pub pow_bits: usize,
    pub prep_cols: usize,
    pub main_cols: usize,
    pub fri_rounds: usize,
    pub setup_time_s: f64,
    pub exec_time_s: f64,
    pub prove_time_s: f64,
    pub verify_time_ms: f64,
    pub chip_heights: Vec<(String, u32)>,
}

/// Wraps an SP1 v6.10.0 `--mode compressed` proof into a zero-curve, Post-Quantum Blake3 STARK.
pub async fn wrap_compressed_to_pq_blake3(
    compressed_bundle: &SP1ProofWithPublicValues,
) -> Result<(PqBlake3ProofBundle, PqBlake3Metrics)> {
    let inner_proof = match &compressed_bundle.proof {
        SP1Proof::Compressed(p) => p.as_ref().clone(),
        other => bail!("expected SP1Proof::Compressed input, got {other:?}"),
    };

    let t_setup = Instant::now();
    let (program, recursion_vks) = build_pq_shrink_program();
    let verifier = pq_blake3_verifier();
    let prover = PqBlake3Prover::new(verifier.shard_verifier().clone());
    let permits = ProverSemaphore::new(1);
    let (pk, pq_vk) = prover.setup(program.clone(), permits.clone()).await;
    let setup_time_s = t_setup.elapsed().as_secs_f64();

    // Execute the audited SP1 shrink recursion program over the compressed proof witness.
    let t_exec = Instant::now();
    let mut runtime =
        Executor::<SP1Field, SP1ExtensionField, _>::new(program.clone(), inner_perm());
    let sp1_hypercube::SP1RecursionProof { vk: inner_vk, proof: inner_shard, vk_merkle_proof } =
        inner_proof;
    let values = vec![inner_vk.hash_koalabear()];
    let shaped_input = SP1ShapedWitnessValues {
        vks_and_proofs: vec![(inner_vk, inner_shard)],
        is_complete: true,
    };
    let merkle_val = SP1MerkleProofWitnessValues {
        root: recursion_vks.root(),
        values,
        vk_merkle_proofs: vec![vk_merkle_proof],
    };
    let shrink_input = SP1CompressWithVKeyWitnessValues { compress_val: shaped_input, merkle_val };

    let mut witness_stream = Vec::new();
    Witnessable::<InnerConfig>::write(&shrink_input, &mut witness_stream);
    runtime.witness_stream = witness_stream.into();
    runtime.run().map_err(|e| anyhow!("SP1 shrink recursion execution failed: {e:?}"))?;
    let mut execution_record = runtime.record;
    verifier
        .machine()
        .generate_dependencies(std::iter::once(&mut execution_record), None);
    let exec_time_s = t_exec.elapsed().as_secs_f64();

    // Prove the single fixed-shape ShrinkAir shard under Blake3KoalaBearCtx (zero curves!).
    let t_prove = Instant::now();
    let pk_arc = unsafe { pk.into_inner() };
    let (pq_shard_proof, permit) = prover
        .prove_shard_with_pk(pk_arc, execution_record, permits)
        .await;
    let _ = permit.release();
    let prove_time_s = t_prove.elapsed().as_secs_f64();

    // Extract SP1 program vkey from the proven RecursionPublicValues.
    let sp1_vk_digest: [SP1Field; 8] = {
        let rec_pvs: &RecursionPublicValues<SP1Field> =
            pq_shard_proof.public_values.as_slice().borrow();
        rec_pvs.sp1_vk_digest
    };
    let sp1_vkey_koalabear: [u32; 8] =
        std::array::from_fn(|i| sp1_vk_digest[i].as_canonical_u32());

    let fri_cfg = pq_blake3_fri_config();
    let bundle = PqBlake3ProofBundle {
        version: 1,
        log_stacking_height: PQ_LOG_STACKING_HEIGHT,
        log_blowup: PQ_LOG_BLOWUP,
        pow_bits: PQ_POW_BITS,
        num_queries: fri_cfg.num_queries,
        public_values_bytes: compressed_bundle.public_values.as_slice().to_vec(),
        sp1_vkey_koalabear,
        pq_vk: pq_vk.clone(),
        proof: pq_shard_proof,
    };

    // Immediately verify end-to-end with sp1-hypercube's reference verifier.
    let t_verify = Instant::now();
    verify_pq_blake3_bundle(&bundle, Some(&pq_vk), Some(sp1_vk_digest))
        .context("self-verification of freshly generated PQ Blake3 proof FAILED")?;
    let verify_time_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

    let serialized = bincode::serialize(&bundle)?;
    let prep_cols = bundle
        .proof
        .evaluation_proof
        .pcs_proof
        .basefold_proof
        .component_polynomials_query_openings_and_proofs[0]
        .proof
        .width;
    let main_cols = bundle
        .proof
        .evaluation_proof
        .pcs_proof
        .basefold_proof
        .component_polynomials_query_openings_and_proofs[1]
        .proof
        .width;
    let fri_rounds = bundle
        .proof
        .evaluation_proof
        .pcs_proof
        .basefold_proof
        .fri_commitments
        .len();

    let chip_heights: Vec<(String, u32)> = bundle
        .proof
        .opened_values
        .chips
        .iter()
        .map(|(name, v)| {
            let h = v.degree.bit_string_evaluation().as_canonical_u32();
            (name.clone(), h)
        })
        .collect();

    let pq_vk_hash = pq_vk_hash_bytes32(&pq_vk);
    let sp1_vk_bytes: Vec<u8> = sp1_vkey_koalabear.iter().flat_map(|w| w.to_le_bytes()).collect();

    let metrics = PqBlake3Metrics {
        pq_vk_hash_hex: format!("0x{}", hex::encode(pq_vk_hash)),
        sp1_vkey_koalabear_hex: format!("0x{}", hex::encode(sp1_vk_bytes)),
        proof_bundle_bytes: serialized.len(),
        log_stacking_height: PQ_LOG_STACKING_HEIGHT,
        log_blowup: PQ_LOG_BLOWUP,
        num_queries: fri_cfg.num_queries,
        pow_bits: PQ_POW_BITS,
        prep_cols,
        main_cols,
        fri_rounds,
        setup_time_s,
        exec_time_s,
        prove_time_s,
        verify_time_ms,
        chip_heights,
    };

    Ok((bundle, metrics))
}

/// Cryptographically verifies a [`PqBlake3ProofBundle`] against SP1's verifier,
/// official `vk_map.bin` root, pinned `pq_vk`, pinned `sp1_vkey`, and 146-byte `ZkNanodaPublicValues`.
pub fn verify_pq_blake3_bundle(
    bundle: &PqBlake3ProofBundle,
    expected_pq_vk: Option<&MachineVerifyingKey<Blake3KoalaBearCtx>>,
    expected_sp1_vkey: Option<[SP1Field; 8]>,
) -> Result<ZkNanodaPublicValues> {
    if bundle.version != 1 {
        bail!("unsupported PQ Blake3 proof version: {}", bundle.version);
    }
    if let Some(exp_vk) = expected_pq_vk {
        if bundle.pq_vk != *exp_vk {
            bail!("outer PQ Blake3 verifying key mismatch");
        }
    }

    let verifier = pq_blake3_verifier();
    let mut challenger = verifier.challenger();
    bundle.pq_vk.observe_into(&mut challenger);

    if bundle.proof.public_values.len() != PROOF_MAX_NUM_PVS {
        bail!(
            "invalid recursion public values length: {}",
            bundle.proof.public_values.len()
        );
    }

    verifier
        .verify_shard(&bundle.pq_vk, &bundle.proof, &mut challenger)
        .map_err(|e| anyhow!("PQ Blake3 shard verification FAILED: {e:?}"))?;

    // Check SP1 RecursionPublicValues invariants (exact same checks as SP1CompressedVerifier).
    let rec_pvs: &RecursionPublicValues<SP1Field> = bundle.proof.public_values.as_slice().borrow();
    if rec_pvs.exit_code != SP1Field::zero() {
        bail!("SP1 guest exited with non-zero code: {:?}", rec_pvs.exit_code);
    }
    if rec_pvs.is_complete != SP1Field::one() {
        bail!("SP1 proof is_complete != 1");
    }

    // Verify Poseidon2-KoalaBear self-digest of RecursionPublicValues.
    let expected_rec_digest = poseidon2_hasher().hash_slice(&rec_pvs.as_array()[0..NUM_PV_ELMS_TO_HASH]);
    if rec_pvs.digest != expected_rec_digest {
        bail!("recursion public values digest mismatch");
    }

    // Verify official SP1 v6.10.0 recursion VK Merkle root (pinned constant, zero recompute cost).
    let official_vk_root: [SP1Field; 8] =
        zk_nanoda_pq_verifier::shrink_spec::SP1_V6_10_VK_ROOT.map(SP1Field::from_canonical_u32);
    if rec_pvs.vk_root != official_vk_root {
        bail!("SP1 recursion vk_root mismatch");
    }

    if let Some(exp_sp1_vk) = expected_sp1_vkey {
        if rec_pvs.sp1_vk_digest != exp_sp1_vk {
            bail!("sp1_vk_digest mismatch");
        }
    }

    // Verify SHA-256 of the 146-byte ZkNanodaPublicValues matches `committed_value_digest`.
    let committed_bytes: Vec<u8> = rec_pvs
        .committed_value_digest
        .iter()
        .flat_map(|w| w.iter().map(|x| x.as_canonical_u32() as u8))
        .collect();
    let sha_digest = Sha256::digest(&bundle.public_values_bytes);
    let b3_digest = blake3::hash(&bundle.public_values_bytes);
    if committed_bytes.as_slice() != sha_digest.as_slice()
        && committed_bytes.as_slice() != b3_digest.as_bytes().as_slice()
    {
        bail!("committed_value_digest does not match 146-byte ZkNanodaPublicValues");
    }

    let pv = ZkNanodaPublicValues::from_bytes(&bundle.public_values_bytes)
        .map_err(|e| anyhow!(e))?;
    pv.validate_invariants().map_err(|e| anyhow!(e))?;

    Ok(pv)
}

// ---------------------------------------------------------------------------
// 4. Deterministic Codegen: Export `ShrinkAir` DAG + Interactions for Solana SBF
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum DagNode {
    Const(u32),
    Prep(u16),
    Main(u16),
    Pub(u16),
    Add(u16, u16),
    Sub(u16, u16),
    Neg(u16),
    Mul(u16, u16),
}

impl DagNode {
    fn pack(self, dst_slot: u16) -> u64 {
        let d = (dst_slot as u64) << 44;
        match self {
            DagNode::Const(c) => (0u64 << 60) | d | (c as u64),
            DagNode::Prep(col) => (1u64 << 60) | d | (col as u64),
            DagNode::Main(col) => (2u64 << 60) | d | (col as u64),
            DagNode::Pub(idx) => (3u64 << 60) | d | (idx as u64),
            DagNode::Add(a, b) => (4u64 << 60) | d | ((b as u64) << 16) | (a as u64),
            DagNode::Sub(a, b) => (5u64 << 60) | d | ((b as u64) << 16) | (a as u64),
            DagNode::Neg(a) => (6u64 << 60) | d | (a as u64),
            DagNode::Mul(a, b) => (7u64 << 60) | d | ((b as u64) << 16) | (a as u64),
        }
    }
}

/// Linear-scan register allocator: maps SSA node IDs to compact recycled slot indices so
/// even the 2,862-op `Poseidon2WideDeg3` chip needs only ~200 slots (~3.2 KB heap on SBF!).
fn allocate_dag_slots(nodes: &[DagNode], constraint_regs: &[u16]) -> (Vec<u64>, Vec<u16>, usize) {
    let n = nodes.len();
    let mut last_use = vec![0usize; n];
    for (i, &node) in nodes.iter().enumerate() {
        last_use[i] = i;
        match node {
            DagNode::Add(a, b) | DagNode::Sub(a, b) | DagNode::Mul(a, b) => {
                last_use[a as usize] = last_use[a as usize].max(i);
                last_use[b as usize] = last_use[b as usize].max(i);
            }
            DagNode::Neg(a) => {
                last_use[a as usize] = last_use[a as usize].max(i);
            }
            _ => {}
        }
    }
    for &r in constraint_regs {
        last_use[r as usize] = n; // keep live until final Horner accumulation
    }

    let mut node_to_slot = vec![0u16; n];
    let mut free_slots: Vec<u16> = Vec::new();
    let mut num_slots: u16 = 0;
    let mut live_until: Vec<(usize, u16)> = Vec::new();
    let mut packed = Vec::with_capacity(n);

    for (i, &node) in nodes.iter().enumerate() {
        // Rewrite operands to their currently allocated physical slots BEFORE freeing inputs.
        let rewritten = match node {
            DagNode::Add(a, b) => DagNode::Add(node_to_slot[a as usize], node_to_slot[b as usize]),
            DagNode::Sub(a, b) => DagNode::Sub(node_to_slot[a as usize], node_to_slot[b as usize]),
            DagNode::Mul(a, b) => DagNode::Mul(node_to_slot[a as usize], node_to_slot[b as usize]),
            DagNode::Neg(a) => DagNode::Neg(node_to_slot[a as usize]),
            other => other,
        };

        // Free any slots whose last use was strictly BEFORE `i` (never overwrite an input of `i`!).
        let mut keep = Vec::with_capacity(live_until.len());
        for (lu, slot) in live_until.drain(..) {
            if lu < i {
                free_slots.push(slot);
            } else {
                keep.push((lu, slot));
            }
        }
        live_until = keep;

        let dst_slot = if let Some(s) = free_slots.pop() {
            s
        } else {
            let s = num_slots;
            num_slots += 1;
            s
        };
        node_to_slot[i] = dst_slot;
        live_until.push((last_use[i], dst_slot));
        packed.push(rewritten.pack(dst_slot));
    }

    let mapped_constraints: Vec<u16> = constraint_regs
        .iter()
        .map(|&r| node_to_slot[r as usize])
        .collect();
    (packed, mapped_constraints, num_slots as usize)
}

struct DagBuilder {
    nodes: Vec<DagNode>,
    intern: HashMap<DagNode, u16>,
    ptr_cache: HashMap<usize, u16>,
}

impl DagBuilder {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            intern: HashMap::new(),
            ptr_cache: HashMap::new(),
        }
    }

    fn emit(&mut self, node: DagNode) -> u16 {
        if let Some(&id) = self.intern.get(&node) {
            return id;
        }
        let id: u16 = self
            .nodes
            .len()
            .try_into()
            .expect("DAG exceeded u16::MAX nodes");
        self.nodes.push(node);
        self.intern.insert(node, id);
        id
    }

    fn lower(&mut self, expr: &slop_uni_stark::SymbolicExpression<SP1Field>) -> u16 {
        use slop_uni_stark::{Entry, SymbolicExpression as SE};
        let ptr = expr as *const SE<SP1Field> as usize;
        if let Some(&id) = self.ptr_cache.get(&ptr) {
            return id;
        }
        let id = match expr {
            SE::Constant(c) => self.emit(DagNode::Const(c.as_canonical_u32())),
            SE::Variable(v) => match v.entry {
                Entry::Preprocessed { offset: 0 } => self.emit(DagNode::Prep(v.index as u16)),
                Entry::Main { offset: 0 } => self.emit(DagNode::Main(v.index as u16)),
                Entry::Public => self.emit(DagNode::Pub(v.index as u16)),
                other => panic!("unexpected ShrinkAir entry variant: {other:?}"),
            },
            SE::Add { x, y, .. } => {
                let a = self.lower(x);
                let b = self.lower(y);
                let (a, b) = if a <= b { (a, b) } else { (b, a) };
                self.emit(DagNode::Add(a, b))
            }
            SE::Sub { x, y, .. } => {
                let a = self.lower(x);
                let b = self.lower(y);
                self.emit(DagNode::Sub(a, b))
            }
            SE::Neg { x, .. } => {
                let a = self.lower(x);
                self.emit(DagNode::Neg(a))
            }
            SE::Mul { x, y, .. } => {
                let a = self.lower(x);
                let b = self.lower(y);
                let (a, b) = if a <= b { (a, b) } else { (b, a) };
                self.emit(DagNode::Mul(a, b))
            }
            SE::IsFirstRow | SE::IsLastRow | SE::IsTransition => {
                panic!("unexpected univariate selector in multilinear ShrinkAir")
            }
        };
        self.ptr_cache.insert(ptr, id);
        id
    }
}

/// Exact symbolic AirBuilder that properly tags `Entry::Preprocessed` vs `Entry::Main`.
struct ExactSymbolicAirBuilder {
    preprocessed: slop_matrix::dense::RowMajorMatrix<slop_uni_stark::SymbolicVariable<SP1Field>>,
    main: slop_matrix::dense::RowMajorMatrix<slop_uni_stark::SymbolicVariable<SP1Field>>,
    public_values: Vec<slop_uni_stark::SymbolicVariable<SP1Field>>,
    constraints: Vec<slop_uni_stark::SymbolicExpression<SP1Field>>,
}

impl slop_air::AirBuilder for ExactSymbolicAirBuilder {
    type F = SP1Field;
    type Expr = slop_uni_stark::SymbolicExpression<SP1Field>;
    type Var = slop_uni_stark::SymbolicVariable<SP1Field>;
    type M = slop_matrix::dense::RowMajorMatrix<Self::Var>;

    fn main(&self) -> Self::M {
        self.main.clone()
    }
    fn is_first_row(&self) -> Self::Expr {
        slop_uni_stark::SymbolicExpression::IsFirstRow
    }
    fn is_last_row(&self) -> Self::Expr {
        slop_uni_stark::SymbolicExpression::IsLastRow
    }
    fn is_transition_window(&self, size: usize) -> Self::Expr {
        assert!(size <= 2);
        slop_uni_stark::SymbolicExpression::IsTransition
    }
    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.constraints.push(x.into());
    }
}

impl slop_air::PairBuilder for ExactSymbolicAirBuilder {
    fn preprocessed(&self) -> Self::M {
        self.preprocessed.clone()
    }
}

impl slop_air::AirBuilderWithPublicValues for ExactSymbolicAirBuilder {
    type PublicVar = slop_uni_stark::SymbolicVariable<SP1Field>;
    fn public_values(&self) -> &[Self::PublicVar] {
        &self.public_values
    }
}

impl sp1_hypercube::air::EmptyMessageBuilder for ExactSymbolicAirBuilder {}

fn extract_exact_symbolic_constraints(
    air: &ShrinkAir<SP1Field>,
    prep_w: usize,
    main_w: usize,
    num_pvs: usize,
) -> Vec<slop_uni_stark::SymbolicExpression<SP1Field>> {
    use slop_air::Air;
    use slop_uni_stark::{Entry, SymbolicVariable};
    let prep_vals = [0, 1]
        .into_iter()
        .flat_map(|offset| {
            (0..prep_w).map(move |index| SymbolicVariable::new(Entry::Preprocessed { offset }, index))
        })
        .collect();
    let main_vals = [0, 1]
        .into_iter()
        .flat_map(|offset| {
            (0..main_w).map(move |index| SymbolicVariable::new(Entry::Main { offset }, index))
        })
        .collect();
    let pv_vals = (0..num_pvs)
        .map(|index| SymbolicVariable::new(Entry::Public, index))
        .collect();
    let mut builder = ExactSymbolicAirBuilder {
        preprocessed: slop_matrix::dense::RowMajorMatrix::new(prep_vals, prep_w),
        main: slop_matrix::dense::RowMajorMatrix::new(main_vals, main_w),
        public_values: pv_vals,
        constraints: Vec::new(),
    };
    air.eval(&mut builder);
    builder.constraints
}

/// Export static `ShrinkAir` constraint DAGs, interactions, pinned keys, and proof size breakdown.
pub async fn export_pq_solana_spec(
    out_rs: &Path,
    sample_proof_path: Option<&Path>,
    sp1_vkey_koalabear: [u32; 8],
) -> Result<()> {
    use slop_air::BaseAir;
    use sp1_hypercube::air::MachineAir;

    let (program, recursion_vks) = build_pq_shrink_program();
    let verifier = pq_blake3_verifier();
    let prover = PqBlake3Prover::new(verifier.shard_verifier().clone());
    let (_, pq_vk) = prover.setup(program, ProverSemaphore::new(1)).await;

    let machine = verifier.machine();
    let mut chips: Vec<_> = machine.chips().iter().cloned().collect();
    chips.sort_by(|a, b| a.name().cmp(b.name()));

    let mut code = String::new();
    writeln!(code, "//! AUTO-GENERATED by `zk-nanoda export-pq-spec` from SP1 v6.10.0 `ShrinkAir`.")?;
    writeln!(code, "//! Do not edit manually. 100% zero-curve, Post-Quantum KoalaBear + Blake3.")?;
    writeln!(code)?;
    writeln!(code, "pub const PQ_LOG_STACKING_HEIGHT: u32 = {PQ_LOG_STACKING_HEIGHT};")?;
    writeln!(code, "pub const PQ_LOG_BLOWUP: usize = {PQ_LOG_BLOWUP};")?;
    writeln!(code, "pub const PQ_POW_BITS: usize = {PQ_POW_BITS};")?;
    writeln!(code, "pub const PQ_NUM_QUERIES: usize = {};", pq_blake3_fri_config().num_queries)?;
    writeln!(code, "pub const SHRINK_MAX_LOG_ROW_COUNT: usize = {SHRINK_MAX_LOG_ROW_COUNT};")?;
    writeln!(code, "pub const PROOF_MAX_NUM_PVS: usize = {PROOF_MAX_NUM_PVS};")?;
    writeln!(code, "pub const NUM_PV_ELMS_TO_HASH: usize = {NUM_PV_ELMS_TO_HASH};")?;
    writeln!(code, "pub const GKR_GRINDING_BITS: usize = {};", sp1_hypercube::GKR_GRINDING_BITS)?;
    writeln!(code)?;

    // Pinned SP1 v6.10.0 official vk_map.bin root & zk-nanoda SP1 vkey & outer PQ Blake3 VK.
    let vk_root: [u32; 8] = std::array::from_fn(|i| recursion_vks.root()[i].as_canonical_u32());
    writeln!(code, "pub const SP1_V6_10_VK_ROOT: [u32; 8] = {vk_root:?};")?;
    writeln!(code, "pub const ZK_NANODA_SP1_VK_KOALABEAR: [u32; 8] = {sp1_vkey_koalabear:?};")?;
    writeln!(code, "pub const PQ_VK_PREPROCESSED_COMMIT: [u8; 32] = {:?};", pq_vk.preprocessed_commit)?;
    let pc_start: [u32; 3] = std::array::from_fn(|i| pq_vk.pc_start[i].as_canonical_u32());
    let septic_x: [u32; 7] =
        std::array::from_fn(|i| pq_vk.initial_global_cumulative_sum.0.x.0[i].as_canonical_u32());
    let septic_y: [u32; 7] =
        std::array::from_fn(|i| pq_vk.initial_global_cumulative_sum.0.y.0[i].as_canonical_u32());
    writeln!(code, "pub const PQ_VK_PC_START: [u32; 3] = {pc_start:?};")?;
    writeln!(code, "pub const PQ_VK_SEPTIC_X: [u32; 7] = {septic_x:?};")?;
    writeln!(code, "pub const PQ_VK_SEPTIC_Y: [u32; 7] = {septic_y:?};")?;
    writeln!(
        code,
        "pub const PQ_VK_ENABLE_UNTRUSTED: u32 = {};",
        pq_vk.untrusted_config.enable_untrusted_programs.as_canonical_u32()
    )?;
    writeln!(
        code,
        "pub const PQ_VK_HASH: [u8; 32] = {:?};",
        pq_vk_hash_bytes32(&pq_vk)
    )?;
    writeln!(code)?;

    // Struct definitions for compact zero-pointer static chip specifications.
    writeln!(code, "#[derive(Clone, Copy, Debug)]")?;
    writeln!(code, "pub struct LinTerm {{ pub weight: u32, pub col: u16, pub is_prep: u8, pub _pad: u8 }}")?;
    writeln!(code, "#[derive(Clone, Copy, Debug)]")?;
    writeln!(code, "pub struct LinCombo {{ pub constant: u32, pub terms_start: u16, pub terms_len: u16 }}")?;
    writeln!(code, "#[derive(Clone, Copy, Debug)]")?;
    writeln!(code, "pub struct InteractionSpec {{")?;
    writeln!(code, "    pub mult_idx: u16,")?;
    writeln!(code, "    pub vals_start: u16,")?;
    writeln!(code, "    pub vals_len: u8,")?;
    writeln!(code, "    pub kind: u8,")?;
    writeln!(code, "    pub is_send: bool,")?;
    writeln!(code, "    pub _pad: u8,")?;
    writeln!(code, "}}")?;
    writeln!(code, "#[derive(Clone, Copy, Debug)]")?;
    writeln!(code, "pub struct ChipSpec {{")?;
    writeln!(code, "    pub name_bytes: [u8; 20],")?;
    writeln!(code, "    pub name_len: u8,")?;
    writeln!(code, "    pub prep_width: u16,")?;
    writeln!(code, "    pub main_width: u16,")?;
    writeln!(code, "    pub num_slots: u16,")?;
    writeln!(code, "    pub ops_start: u16,")?;
    writeln!(code, "    pub ops_len: u16,")?;
    writeln!(code, "    pub cregs_start: u16,")?;
    writeln!(code, "    pub cregs_len: u16,")?;
    writeln!(code, "    pub inters_start: u16,")?;
    writeln!(code, "    pub inters_len: u16,")?;
    writeln!(code, "}}")?;
    writeln!(code)?;
    writeln!(code, "impl ChipSpec {{")?;
    writeln!(code, "    #[inline]")?;
    writeln!(code, "    pub fn name_as_bytes(&self) -> &[u8] {{")?;
    writeln!(code, "        &self.name_bytes[..self.name_len as usize]")?;
    writeln!(code, "    }}")?;
    writeln!(code)?;
    writeln!(code, "    #[inline]")?;
    writeln!(code, "    pub fn name(&self) -> &str {{")?;
    writeln!(code, "        core::str::from_utf8(self.name_as_bytes()).unwrap_or(\"\")")?;
    writeln!(code, "    }}")?;
    writeln!(code, "}}")?;

    let mut dag_consts: Vec<u32> = Vec::new();
    let mut dag_const_map: HashMap<u32, u32> = HashMap::new();
    let mut flat_ops: Vec<u32> = Vec::new();
    let mut flat_cregs: Vec<u16> = Vec::new();
    let mut flat_terms: Vec<(u32, u16, u8)> = Vec::new();
    let mut flat_combos: Vec<(u32, u16, u16)> = Vec::new();
    let mut flat_inters: Vec<(u16, u16, u8, u8, bool)> = Vec::new();
    let mut chip_metas = Vec::with_capacity(chips.len());

    let mut total_prep_cols = 0usize;
    let mut total_main_cols = 0usize;

    let push_combo = |vc: &slop_air::VirtualPairCol<SP1Field>,
                      flat_terms: &mut Vec<(u32, u16, u8)>,
                      flat_combos: &mut Vec<(u32, u16, u16)>|
     -> u16 {
        use slop_air::PairCol;
        let t_start = flat_terms.len() as u16;
        for (col, w) in &vc.column_weights {
            let (is_prep, idx) = match col {
                PairCol::Preprocessed(i) => (1u8, *i as u16),
                PairCol::Main(i) => (0u8, *i as u16),
            };
            flat_terms.push((w.as_canonical_u32(), idx, is_prep));
        }
        let t_len = (flat_terms.len() as u16) - t_start;
        let idx = flat_combos.len() as u16;
        flat_combos.push((vc.constant.as_canonical_u32(), t_start, t_len));
        idx
    };

    for (idx, chip) in chips.iter().enumerate() {
        let name = chip.name();
        let prep_w = chip.air.preprocessed_width();
        let main_w = chip.air.width();
        total_prep_cols += prep_w;
        total_main_cols += main_w;

        // Use a clean custom SymbolicAirBuilder (upstream p3-uni-stark 0.4.3 had a bug where
        // preprocessed variables were tagged `Entry::Main` instead of `Entry::Preprocessed`!).
        let sym_constraints = extract_exact_symbolic_constraints(
            chip.air.as_ref(),
            prep_w,
            main_w,
            PROOF_MAX_NUM_PVS,
        );
        let mut dag = DagBuilder::new();
        let mut c_regs = Vec::with_capacity(sym_constraints.len());
        for c in &sym_constraints {
            c_regs.push(dag.lower(c));
        }

        let (ops_packed64, mapped_c_regs, num_slots) = allocate_dag_slots(&dag.nodes, &c_regs);
        let ops_start = flat_ops.len() as u16;
        for &w64 in &ops_packed64 {
            let op = (w64 >> 60) as u32;
            let dst = ((w64 >> 44) & 0xffff) as u32;
            let (a, b) = if op == 0 {
                let cval = (w64 & 0xffff_ffff) as u32;
                let cidx = *dag_const_map.entry(cval).or_insert_with(|| {
                    let i = dag_consts.len() as u32;
                    dag_consts.push(cval);
                    i
                });
                (cidx, 0u32)
            } else {
                ((w64 & 0xffff) as u32, ((w64 >> 16) & 0xffff) as u32)
            };
            assert!(op < 8 && dst < 256 && a < 1024 && b < 2048);
            flat_ops.push((op << 29) | (dst << 21) | (a << 11) | b);
        }
        let ops_len = (flat_ops.len() as u16) - ops_start;

        let cregs_start = flat_cregs.len() as u16;
        flat_cregs.extend_from_slice(&mapped_c_regs);
        let cregs_len = (flat_cregs.len() as u16) - cregs_start;

        let inters_start = flat_inters.len() as u16;
        for (inter, is_send) in chip
            .sends()
            .iter()
            .map(|s| (s, true))
            .chain(chip.receives().iter().map(|r| (r, false)))
        {
            assert_eq!(
                inter.scope,
                sp1_hypercube::air::InteractionScope::Local,
                "unexpected non-Local interaction scope in ShrinkAir chip {}",
                name
            );
            let mult_idx = push_combo(&inter.multiplicity, &mut flat_terms, &mut flat_combos);
            let vals_start = flat_combos.len() as u16;
            for val in &inter.values {
                push_combo(val, &mut flat_terms, &mut flat_combos);
            }
            let vals_len = (flat_combos.len() as u16 - vals_start) as u8;
            flat_inters.push((mult_idx, vals_start, vals_len, inter.kind as u8, is_send));
        }
        let inters_len = (flat_inters.len() as u16) - inters_start;

        println!(
            "  chip[{idx}] {:<20} prep={:<3} main={:<3} constraints={:<4} dag_ops={:<5} live_slots={:<3} sends={:<2} recvs={:<2}",
            name,
            prep_w,
            main_w,
            cregs_len,
            ops_len,
            num_slots,
            chip.sends().len(),
            chip.receives().len()
        );

        let nb = name.as_bytes();
        assert!(nb.len() <= 20, "chip name too long for 20-byte inline array: {name}");
        let mut name_bytes = [0u8; 20];
        name_bytes[..nb.len()].copy_from_slice(nb);
        chip_metas.push((
            name_bytes,
            nb.len() as u8,
            prep_w as u16,
            main_w as u16,
            num_slots as u16,
            ops_start,
            ops_len,
            cregs_start,
            cregs_len,
            inters_start,
            inters_len,
        ));
    }

    writeln!(code, "pub static DAG_CONSTS: [u32; {}] = {:?};", dag_consts.len(), dag_consts)?;
    writeln!(code, "pub static DAG_OPS: [u32; {}] = {:?};", flat_ops.len(), flat_ops)?;
    writeln!(code, "pub static CONSTRAINT_REGS: [u16; {}] = {:?};", flat_cregs.len(), flat_cregs)?;
    write!(code, "pub static LIN_TERMS: [LinTerm; {}] = [", flat_terms.len())?;
    for (i, &(w, col, is_prep)) in flat_terms.iter().enumerate() {
        if i > 0 { write!(code, ", ")?; }
        write!(code, "LinTerm {{ weight: {w}, col: {col}, is_prep: {is_prep}, _pad: 0 }}")?;
    }
    writeln!(code, "];")?;
    write!(code, "pub static LIN_COMBOS: [LinCombo; {}] = [", flat_combos.len())?;
    for (i, &(c, ts, tl)) in flat_combos.iter().enumerate() {
        if i > 0 { write!(code, ", ")?; }
        write!(code, "LinCombo {{ constant: {c}, terms_start: {ts}, terms_len: {tl} }}")?;
    }
    writeln!(code, "];")?;
    write!(code, "pub static INTERACTIONS: [InteractionSpec; {}] = [", flat_inters.len())?;
    for (i, &(mi, vs, vl, kind, is_send)) in flat_inters.iter().enumerate() {
        if i > 0 { write!(code, ", ")?; }
        write!(
            code,
            "InteractionSpec {{ mult_idx: {mi}, vals_start: {vs}, vals_len: {vl}, kind: {kind}, is_send: {is_send}, _pad: 0 }}"
        )?;
    }
    writeln!(code, "];")?;
    writeln!(code, "pub static SHRINK_CHIPS: [ChipSpec; {}] = [", chip_metas.len())?;
    for &(nb, nl, pw, mw, ns, os, ol, cs, cl, is_, il) in &chip_metas {
        writeln!(
            code,
            "    ChipSpec {{ name_bytes: {nb:?}, name_len: {nl}, prep_width: {pw}, main_width: {mw}, num_slots: {ns}, ops_start: {os}, ops_len: {ol}, cregs_start: {cs}, cregs_len: {cl}, inters_start: {is_}, inters_len: {il} }},",
        )?;
    }
    writeln!(code, "];")?;

    if let Some(parent) = out_rs.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(out_rs, &code)?;

    println!(
        "TOTAL ShrinkAir: {} chips | prep_cols={} main_cols={} | constraints={} | dag_ops={} ({:.1} KB) | interactions={} | rust_file={} bytes",
        chips.len(),
        total_prep_cols,
        total_main_cols,
        flat_cregs.len(),
        flat_ops.len(),
        (flat_ops.len() * 4) as f64 / 1024.0,
        flat_inters.len(),
        code.len()
    );

    // Optional byte breakdown of a real PQ Blake3 proof bundle.
    if let Some(p) = sample_proof_path {
        let raw = std::fs::read(p)?;
        let bundle: PqBlake3ProofBundle = bincode::deserialize(&raw)?;
        let s_gkr = bincode::serialized_size(&bundle.proof.logup_gkr_proof)?;
        let s_zc = bincode::serialized_size(&bundle.proof.zerocheck_proof)?;
        let s_ov = bincode::serialized_size(&bundle.proof.opened_values)?;
        let s_jag_sc = bincode::serialized_size(&bundle.proof.evaluation_proof.sumcheck_proof)?;
        let s_jag_ev = bincode::serialized_size(&bundle.proof.evaluation_proof.jagged_eval_proof)?;
        let bf = &bundle.proof.evaluation_proof.pcs_proof.basefold_proof;
        let s_bf_hdr = bincode::serialized_size(&bf.univariate_messages)?
            + bincode::serialized_size(&bf.fri_commitments)?
            + bincode::serialized_size(&bundle.proof.evaluation_proof.pcs_proof.batch_evaluations)?;
        let s_comp_q = bincode::serialized_size(&bf.component_polynomials_query_openings_and_proofs)?;
        let s_fri_q = bincode::serialized_size(&bf.query_phase_openings_and_proofs)?;
        println!("=== Proof Breakdown ({} bytes total) ===", raw.len());
        println!("  logup_gkr_proof:     {s_gkr} B");
        println!("  zerocheck_proof:     {s_zc} B");
        println!("  opened_values:       {s_ov} B");
        println!("  jagged_sumcheck:     {s_jag_sc} B");
        println!("  jagged_eval_proof:   {s_jag_ev} B");
        println!("  basefold_header:     {s_bf_hdr} B");
        println!(
            "  --- NON-QUERY TOTAL: {} B ---",
            s_gkr + s_zc + s_ov + s_jag_sc + s_jag_ev + s_bf_hdr
        );
        println!("  component_queries:   {s_comp_q} B (streamed per-tx, NOT stored on-chain!)");
        println!("  fri_queries:         {s_fri_q} B (streamed per-tx, NOT stored on-chain!)");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Solana SBF Chunk Encoder + Local Differential & Tamper Test Harness
// ---------------------------------------------------------------------------

fn push_ef(out: &mut Vec<u8>, ef: &SP1ExtensionField) {
    use slop_algebra::AbstractExtensionField;
    for c in <SP1ExtensionField as AbstractExtensionField<SP1Field>>::as_base_slice(ef) {
        out.extend_from_slice(&c.as_canonical_u32().to_le_bytes());
    }
}

/// Encodes a [`PqBlake3ProofBundle`] into the exact ordered sequence of `(opcode, payload)`
/// instructions consumed by both `zk_nanoda_pq_verifier::PqSession` and the Solana SBF program.
///
/// Every single instruction payload is guaranteed `<= 820` bytes so it fits cleanly inside a
/// standard 1,232-byte Solana transaction with ComputeBudget + signatures + blockhash.
pub fn encode_pq_solana_chunks(bundle: &PqBlake3ProofBundle) -> Result<Vec<(u8, Vec<u8>)>> {
    use zk_nanoda_pq_verifier::shrink_spec::{PQ_NUM_QUERIES, SHRINK_CHIPS};

    let mut chunks: Vec<(u8, Vec<u8>)> = Vec::with_capacity(1400);
    let proof = &bundle.proof;

    // Op 0: init_session (`main_commit[32] | chip_degrees[8*u32] | public_values_146[146]`)
    {
        let mut p = Vec::with_capacity(210);
        p.extend_from_slice(&proof.main_commitment);
        for chip in SHRINK_CHIPS {
            let ov = proof
                .opened_values
                .chips
                .get(chip.name())
                .ok_or_else(|| anyhow!("missing chip {} in opened_values", chip.name()))?;
            let deg = ov.degree.bit_string_evaluation().as_canonical_u32();
            p.extend_from_slice(&deg.to_le_bytes());
        }
        if bundle.public_values_bytes.len() != 146 {
            bail!("expected 146-byte ZkNanodaPublicValues");
        }
        p.extend_from_slice(&bundle.public_values_bytes);
        chunks.push((0, p));
    }

    // Op 1: set_rec_public_values (`187 * u32 = 748 B`)
    {
        let mut p = Vec::with_capacity(PROOF_MAX_NUM_PVS * 4);
        for f in &proof.public_values {
            p.extend_from_slice(&f.as_canonical_u32().to_le_bytes());
        }
        chunks.push((1, p));
    }

    // Op 2: gkr_output_chunk (`128` numerators + `128` denominators in chunks of 32 = 520 B)
    let gkr = &proof.logup_gkr_proof;
    let num_slice = gkr.circuit_output.numerator.guts().as_slice();
    let den_slice = gkr.circuit_output.denominator.guts().as_slice();
    for (is_den, slice) in [(0u8, num_slice), (1u8, den_slice)] {
        let mut start = 0usize;
        while start < slice.len() {
            let take = (slice.len() - start).min(32);
            let mut p = Vec::with_capacity(8 + take * 16);
            p.push(is_den);
            p.extend_from_slice(&(start as u16).to_le_bytes());
            if is_den == 0 && start == 0 {
                p.push(1);
                p.extend_from_slice(&gkr.witness.as_canonical_u32().to_le_bytes());
            } else {
                p.push(0);
                p.extend_from_slice(&0u32.to_le_bytes());
            }
            for ef in &slice[start..start + take] {
                push_ef(&mut p, ef);
            }
            chunks.push((2, p));
            start += take;
        }
    }

    // Op 3: gkr_sumcheck_chunk (`18` rounds, degree-3 polys = 64 B each, max 10 polys/tx = 708 B)
    for (r_idx, rp) in gkr.round_proofs.iter().enumerate() {
        let polys = &rp.sumcheck_proof.univariate_polys;
        let mut start = 0usize;
        while start < polys.len() {
            let take = (polys.len() - start).min(10);
            let is_last = start + take == polys.len();
            let mut p = Vec::with_capacity(4 + take * 64 + if is_last { 64 } else { 0 });
            p.push(r_idx as u8);
            p.push(start as u8);
            p.push(take as u8);
            p.push(u8::from(is_last));
            for poly in &polys[start..start + take] {
                for c in &poly.coefficients {
                    push_ef(&mut p, c);
                }
            }
            if is_last {
                push_ef(&mut p, &rp.numerator_0);
                push_ef(&mut p, &rp.numerator_1);
                push_ef(&mut p, &rp.denominator_0);
                push_ef(&mut p, &rp.denominator_1);
            }
            chunks.push((3, p));
            start += take;
        }
    }

    // Op 4: gkr_final_chip_chunk (`prep` then `main` for each chip, max 48 EFs/tx = 772 B)
    for (c_idx, chip) in SHRINK_CHIPS.iter().enumerate() {
        let gkr_ev = gkr
            .logup_evaluations
            .chip_openings
            .get(chip.name())
            .ok_or_else(|| anyhow!("missing chip {} in gkr_evaluations", chip.name()))?;
        let prep_slice = gkr_ev
            .preprocessed_trace_evaluations
            .as_ref()
            .map(|e| e.evaluations().as_slice())
            .unwrap_or(&[]);
        let main_slice = gkr_ev.main_trace_evaluations.evaluations().as_slice();
        for (is_main, slice) in [(0u8, prep_slice), (1u8, main_slice)] {
            let mut start = 0usize;
            while start < slice.len() {
                let take = (slice.len() - start).min(48);
                let mut p = Vec::with_capacity(4 + take * 16);
                p.push(c_idx as u8);
                p.push(is_main);
                p.extend_from_slice(&(start as u16).to_le_bytes());
                for ef in &slice[start..start + take] {
                    push_ef(&mut p, ef);
                }
                chunks.push((4, p));
                start += take;
            }
        }
    }

    // Op 5: zerocheck_sumcheck_chunk (`19` vars, degree-4 polys = 80 B each, max 9 polys/tx = 722 B)
    {
        let polys = &proof.zerocheck_proof.univariate_polys;
        let mut start = 0usize;
        while start < polys.len() {
            let take = (polys.len() - start).min(9);
            let mut p = Vec::with_capacity(2 + take * 80);
            p.push(start as u8);
            p.push(take as u8);
            for poly in &polys[start..start + take] {
                for c in &poly.coefficients {
                    push_ef(&mut p, c);
                }
            }
            chunks.push((5, p));
            start += take;
        }
    }

    // Op 6: zerocheck_chip_chunk (`opened_values` chip-by-chip, max 48 EFs/tx = 772 B)
    for (c_idx, chip) in SHRINK_CHIPS.iter().enumerate() {
        let ov = proof
            .opened_values
            .chips
            .get(chip.name())
            .ok_or_else(|| anyhow!("missing chip {} in opened_values", chip.name()))?;
        for (is_main, slice) in [(0u8, ov.preprocessed.local.as_slice()), (1u8, ov.main.local.as_slice())] {
            let mut start = 0usize;
            while start < slice.len() {
                let take = (slice.len() - start).min(48);
                let mut p = Vec::with_capacity(4 + take * 16);
                p.push(c_idx as u8);
                p.push(is_main);
                p.extend_from_slice(&(start as u16).to_le_bytes());
                for ef in &slice[start..start + take] {
                    push_ef(&mut p, ef);
                }
                chunks.push((6, p));
                start += take;
            }
        }
    }

    // Op 7: jagged_init (`241 B`)
    let ev = &proof.evaluation_proof;
    {
        let mut p = Vec::with_capacity(241);
        for round in 0..2 {
            let rc_cc = &ev.row_counts_and_column_counts[round];
            if rc_cc.len() != 10 {
                bail!("expected 10 tables in jagged round {round}, got {}", rc_cc.len());
            }
            for &(r, c) in rc_cc {
                p.extend_from_slice(&(r as u32).to_le_bytes());
                p.extend_from_slice(&(c as u32).to_le_bytes());
            }
        }
        p.extend_from_slice(&ev.merkle_tree_commitments[0]);
        p.extend_from_slice(&ev.merkle_tree_commitments[1]);
        push_ef(&mut p, &ev.expected_eval);
        p.push(ev.log_m as u8);
        chunks.push((7, p));
    }

    // Op 8: jagged_sumcheck_chunk (`log_m` degree-2 polys = 48 B each, max 15/tx = 722 B)
    {
        let polys = &ev.sumcheck_proof.univariate_polys;
        let mut start = 0usize;
        while start < polys.len() {
            let take = (polys.len() - start).min(15);
            let mut p = Vec::with_capacity(2 + take * 48);
            p.push(start as u8);
            p.push(take as u8);
            for poly in &polys[start..start + take] {
                for c in &poly.coefficients {
                    push_ef(&mut p, c);
                }
            }
            chunks.push((8, p));
            start += take;
        }
    }

    // Op 9: jagged_eval_sumcheck_chunk (`2*(log_m+1)` degree-2 polys = 48 B each, max 15/tx)
    {
        let jsc = &ev.jagged_eval_proof.partial_sumcheck_proof;
        let polys = &jsc.univariate_polys;
        let mut start = 0usize;
        while start < polys.len() {
            let take = (polys.len() - start).min(15);
            let is_first = start == 0;
            let mut p = Vec::with_capacity(4 + if is_first { 16 } else { 0 } + take * 48);
            p.push(start as u8);
            p.push(take as u8);
            p.push(u8::from(is_first));
            p.push(0);
            if is_first {
                push_ef(&mut p, &jsc.claimed_sum);
            }
            for poly in &polys[start..start + take] {
                for c in &poly.coefficients {
                    push_ef(&mut p, c);
                }
            }
            chunks.push((9, p));
            start += take;
        }
    }

    // Op 10: jagged_eval_verify_chunk (split ~330 cols into chunks of 32 cols + dedicated final BranchingProgram tx)
    {
        let total_cols: usize = ev
            .row_counts_and_column_counts
            .iter()
            .flat_map(|r| r.iter().map(|&(_, c)| c))
            .sum();
        let chunk_cols = 32usize;
        let mut start = 0usize;
        while start < total_cols {
            let mut p = Vec::with_capacity(4);
            p.extend_from_slice(&(start as u16).to_le_bytes());
            p.extend_from_slice(&(chunk_cols as u16).to_le_bytes());
            chunks.push((10, p));
            start = (start + chunk_cols).min(total_cols);
        }
        // Final dedicated tx (`max_cols = 0`) runs the 26-layer HR18 BranchingProgram!
        let mut p = Vec::with_capacity(4);
        p.extend_from_slice(&(total_cols as u16).to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        chunks.push((10, p));
    }

    // Op 11: basefold_batch_evals
    let pcs = &ev.pcs_proof;
    let bf = &pcs.basefold_proof;
    {
        let mut p = Vec::new();
        p.extend_from_slice(&bf.batch_grinding_witness.as_canonical_u32().to_le_bytes());
        for round in pcs.batch_evaluations.iter() {
            for ef in round.iter() {
                push_ef(&mut p, ef);
            }
        }
        chunks.push((11, p));
    }

    // Op 12: basefold_commit_chunk (`19` rounds, `96 B`/round, max 7 rounds/tx + 84 B tail)
    {
        let n_rounds = bf.fri_commitments.len();
        let mut start = 0usize;
        while start < n_rounds {
            let max_here = if n_rounds - start <= 7 { 7 } else { 7 };
            let take = (n_rounds - start).min(max_here);
            let is_last = start + take == n_rounds;
            let mut p = Vec::with_capacity(4 + take * 96 + if is_last { 84 } else { 0 });
            p.push(start as u8);
            p.push(take as u8);
            p.push(u8::from(is_last));
            p.push(0);
            for r in start..start + take {
                push_ef(&mut p, &bf.univariate_messages[r][0]);
                push_ef(&mut p, &bf.univariate_messages[r][1]);
                p.extend_from_slice(&bf.fri_commitments[r]);
                p.extend_from_slice(&bf.query_phase_openings_and_proofs[r].proof.merkle_root);
            }
            if is_last {
                push_ef(&mut p, &bf.final_poly);
                p.extend_from_slice(&bf.pow_witness.as_canonical_u32().to_le_bytes());
                p.extend_from_slice(&bf.component_polynomials_query_openings_and_proofs[0].proof.merkle_root);
                p.extend_from_slice(&bf.component_polynomials_query_openings_and_proofs[1].proof.merkle_root);
            }
            chunks.push((12, p));
            start += take;
        }
    }

    // Op 13: component polynomial queries (`94 * 2 = 188` txs, `774 B` prep / `806 B` main)
    for q in 0..PQ_NUM_QUERIES {
        for round_idx in 0..2usize {
            let comp = &bf.component_polynomials_query_openings_and_proofs[round_idx];
            let vals = comp.values.get(q).unwrap().as_slice();
            let path = comp.proof.paths.get(q).unwrap().as_slice();
            let mut p = Vec::with_capacity(2 + vals.len() * 4 + path.len() * 32);
            p.push(q as u8);
            p.push(round_idx as u8);
            for f in vals {
                p.extend_from_slice(&f.as_canonical_u32().to_le_bytes());
            }
            for h in path {
                p.extend_from_slice(h);
            }
            chunks.push((13, p));
        }
    }

    // Op 14: packed FRI query rounds (`<= 790 B` payload per tx!)
    let max_fri_payload = 790usize;
    let n_fri = bf.query_phase_openings_and_proofs.len();
    for q in 0..PQ_NUM_QUERIES {
        let mut r = 0usize;
        while r < n_fri {
            let mut batch_bytes = Vec::new();
            let mut count = 0u8;
            while r < n_fri {
                let qp = &bf.query_phase_openings_and_proofs[r];
                let vals = qp.values.get(q).unwrap().as_slice();
                let path = qp.proof.paths.get(q).unwrap().as_slice();
                let entry_len = vals.len() * 4 + path.len() * 32;
                if count > 0 && 2 + batch_bytes.len() + entry_len > max_fri_payload {
                    break;
                }
                for f in vals {
                    batch_bytes.extend_from_slice(&f.as_canonical_u32().to_le_bytes());
                }
                for h in path {
                    batch_bytes.extend_from_slice(h);
                }
                count += 1;
                r += 1;
            }
            let mut p = Vec::with_capacity(2 + batch_bytes.len());
            p.push(q as u8);
            p.push(count);
            p.extend_from_slice(&batch_bytes);
            chunks.push((14, p));
        }
    }

    // Op 15: finalize
    chunks.push((15, Vec::new()));

    Ok(chunks)
}

/// Executes a full `(opcode, payload)` stream against `zk_nanoda_pq_verifier::PqSession`.
pub fn execute_pq_session_chunks(
    payer: [u8; 32],
    session_id: [u8; 32],
    chunks: &[(u8, Vec<u8>)],
) -> std::result::Result<zk_nanoda_pq_verifier::PqSession, (usize, u8, zk_nanoda_pq_verifier::VerifyError)> {
    use zk_nanoda_pq_verifier::PqSession;
    let mut sess = PqSession::default();
    for (idx, (op, payload)) in chunks.iter().enumerate() {
        let res = match *op {
            0 => sess.op_init(payer, session_id, payload),
            1 => sess.op_set_rec_pvs(payload),
            2 => sess.op_gkr_output_chunk(payload),
            3 => sess.op_gkr_sumcheck_chunk(payload),
            4 => sess.op_gkr_final_chip_chunk(payload),
            5 => sess.op_zerocheck_sumcheck_chunk(payload),
            6 => sess.op_zerocheck_chip_chunk(payload),
            7 => sess.op_jagged_init(payload),
            8 => sess.op_jagged_sumcheck_chunk(payload),
            9 => sess.op_jagged_eval_sumcheck_chunk(payload),
            10 => sess.op_jagged_eval_verify_chunk(payload),
            11 => sess.op_basefold_batch_evals(payload),
            12 => sess.op_basefold_commit_chunk(payload),
            13 => sess.op_verify_component_query(payload),
            14 => sess.op_verify_fri_query_rounds(payload),
            15 => sess.op_finalize(),
            _ => Err(zk_nanoda_pq_verifier::VerifyError::WrongPhase),
        };
        if let Err(e) = res {
            return Err((idx, *op, e));
        }
    }
    Ok(sess)
}

/// Runs differential verification + 12 adversarial single-bit tamper tests across EVERY layer
/// of the `no_std` Solana PQ Blake3 STARK verifier against a real SP1 proof bundle!
pub fn run_pq_solana_self_test(bundle: &PqBlake3ProofBundle) -> Result<Vec<(u8, Vec<u8>)>> {
    use zk_nanoda_pq_verifier::{Phase, PQ_SESSION_SIZE};

    let chunks = encode_pq_solana_chunks(bundle)?;
    let max_payload = chunks.iter().map(|(_, p)| p.len()).max().unwrap_or(0);
    let total_payload_bytes: usize = chunks.iter().map(|(_, p)| p.len()).sum();

    let t0 = Instant::now();
    let sess = execute_pq_session_chunks([7u8; 32], [9u8; 32], &chunks).map_err(|(i, op, e)| {
        anyhow!("no_std PqSession FAILED on valid proof at tx #{i} (op {op}): {e:?}")
    })?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if sess.phase != Phase::Verified as u8 {
        bail!("session ended in unexpected phase {}", sess.phase);
    }

    println!("=== no_std PQ-BLAKE3 SOLANA VERIFIER PASSED ON REAL PROOF ===");
    println!("  PqSession PDA size:    {PQ_SESSION_SIZE} bytes (<= 10,240 B single-tx create_account!)");
    println!("  Total chunk txs:       {}", chunks.len());
    println!("  Max payload/tx:        {max_payload} bytes (Solana 1,232 B tx safe!)");
    println!("  Total streamed bytes:  {total_payload_bytes} bytes");
    println!("  Host verify time:      {elapsed_ms:.2} ms");

    // Negative adversarial tamper battery (flip 1 bit at every single cryptographic boundary!).
    let find_op = |target_op: u8| chunks.iter().position(|(op, _)| *op == target_op).unwrap();
    let tamper_cases: &[(&str, usize, usize)] = &[
        ("PublicValues bounty_id bitflip", 0, 68),
        ("RecursionPublicValues sp1_vk bitflip", 1, 136 * 4),
        ("RecursionPublicValues Poseidon2 digest bitflip", 1, 175 * 4),
        ("GKR output numerator bitflip", find_op(2), 12),
        ("GKR sumcheck coeff bitflip", find_op(3), 8),
        ("GKR final chip opening bitflip", find_op(4), 8),
        ("Zerocheck sumcheck coeff bitflip", find_op(5), 6),
        ("Zerocheck chip opened_values bitflip", find_op(6), 8),
        ("Jagged orig commitment bitflip", find_op(7), 164),
        ("Jagged sumcheck coeff bitflip", find_op(8), 6),
        ("Jagged eval sumcheck coeff bitflip", find_op(9), 24),
        ("BaseFold batch_eval bitflip", find_op(11), 8),
        ("BaseFold FRI commitment bitflip", find_op(12), 40),
        ("Component Merkle leaf bitflip", find_op(13), 6),
        ("Component Merkle path bitflip", find_op(13), 120),
        ("FRI opening bitflip", find_op(14), 6),
        ("FRI Merkle path bitflip", find_op(14), 40),
    ];

    for &(label, tx_idx, byte_off) in tamper_cases {
        let mut bad = chunks.clone();
        bad[tx_idx].1[byte_off] ^= 0x01;
        match execute_pq_session_chunks([7u8; 32], [9u8; 32], &bad) {
            Ok(_) => bail!("SECURITY FAILURE: tampered proof ACCEPTED for case: {label}"),
            Err((fail_tx, fail_op, err)) => {
                println!("  [TAMPER REJECTED] {:<48} -> tx #{fail_tx} op {fail_op}: {err:?}", label);
            }
        }
    }

    // Also verify premature finalize (skipping the last FRI query!) is rejected!
    {
        let mut truncated = chunks.clone();
        truncated.remove(truncated.len() - 2);
        match execute_pq_session_chunks([7u8; 32], [9u8; 32], &truncated) {
            Ok(_) => bail!("SECURITY FAILURE: skipped-query proof ACCEPTED"),
            Err((fail_tx, fail_op, err)) => {
                println!(
                    "  [TAMPER REJECTED] {:<48} -> tx #{fail_tx} op {fail_op}: {err:?}",
                    "Skipped last FRI query (premature finalize)"
                );
            }
        }
    }

    println!("=== ALL {} ADVERSARIAL TAMPER TESTS 100% REJECTED ===", tamper_cases.len() + 1);
    Ok(chunks)
}

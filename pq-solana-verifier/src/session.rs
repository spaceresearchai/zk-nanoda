//! Streaming, chunked, zero-curve Post-Quantum Blake3 STARK verification state machine
//! (`PqSession`, <10 KB `#[repr(C)]`) designed for single-account Solana SBF execution.
//!
//! 100% mathematically equivalent to SP1 v6.10.0 `MachineVerifier<Blake3KoalaBearCtx, PqBlake3SC>`
//! + `RecursionPublicValues` + `ZkNanodaPublicValues`. Zero elliptic curves, zero BN254.

use alloc::vec::Vec;

use crate::air_eval::{
    eval_chip_constraints, eval_chip_padded_adjustment, eval_interaction, eval_interaction_padding,
};
use crate::blake3_fs::{
    blake3_compress, blake3_hash_canonical_u32_bytes, blake3_hash_u32_slice, sha256_hash,
    verify_merkle_path, Blake3Challenger,
};
use crate::branching::eval_branching_program;
use crate::field::{
    eval_mle_at_point, eval_univariate_poly, eval_univariate_zero_plus_one, full_geq_usize_be,
    full_lagrange_eval_ef, full_lagrange_eval_usize_be, partial_lagrange_ef, reverse_bits_len, EF,
    F, P,
};
use crate::poseidon2_kb::poseidon2_hash_slice;
use crate::shrink_spec::{
    GKR_GRINDING_BITS, INTERACTIONS, NUM_PV_ELMS_TO_HASH, PQ_LOG_BLOWUP, PQ_LOG_STACKING_HEIGHT,
    PQ_NUM_QUERIES, PQ_POW_BITS, PQ_VK_ENABLE_UNTRUSTED, PQ_VK_PC_START, PQ_VK_PREPROCESSED_COMMIT,
    PQ_VK_SEPTIC_X, PQ_VK_SEPTIC_Y, PROOF_MAX_NUM_PVS, SHRINK_CHIPS, SHRINK_MAX_LOG_ROW_COUNT,
    SP1_V6_10_VK_ROOT, ZK_NANODA_SP1_VK_KOALABEAR,
};

pub const PQ_SESSION_MAGIC: [u8; 8] = *b"PQSTARK1";
pub const PQ_SESSION_VERSION: u8 = 1;

pub const NUM_CHIPS: usize = 8;
pub const TOTAL_PREP_COLS: usize = 102;
pub const TOTAL_MAIN_COLS: usize = 224;
pub const TOTAL_OPENED_COLS: usize = TOTAL_PREP_COLS + TOTAL_MAIN_COLS; // 326
pub const NUM_INTERACTIONS: usize = 53;
pub const INTERACTION_VARS: usize = 6; // ceil(log2(53))
pub const GKR_OUTPUT_LEN: usize = 1 << (INTERACTION_VARS + 1); // 128
pub const GKR_NUM_ROUNDS: usize = SHRINK_MAX_LOG_ROW_COUNT - 1; // 18
pub const GKR_BETA_SEED_DIM: usize = 3; // ceil(log2(5 + 1))
pub const BASEFOLD_BATCH_GRINDING_BITS: usize = 5;
pub const BASEFOLD_ROUNDS: usize = PQ_LOG_STACKING_HEIGHT as usize; // 19
pub const BASEFOLD_LOG_MAX_HEIGHT: usize = BASEFOLD_ROUNDS + PQ_LOG_BLOWUP; // 22

/// Flat `[prep_offset, main_offset]` within `scratch_ef[0..326]` for each of the 8 ShrinkAir chips.
/// Contiguous layout: chip 0 prep (8), main (3), chip 1 prep (8), main (12), ...
pub const CHIP_SCRATCH_OFFSETS: [(usize, usize); NUM_CHIPS] = [
    (0, 8),     // BaseAlu: prep=8, main=3 (end 11)
    (11, 19),   // ExtAlu: prep=8, main=12 (end 31)
    (31, 37),   // MemoryConst: prep=6, main=1 (end 38)
    (38, 42),   // MemoryVar: prep=4, main=8 (end 50)
    (50, 99),   // Poseidon2WideDeg3: prep=49, main=179 (end 278)
    (278, 287), // PrefixSumChecks: prep=9, main=15 (end 302)
    (302, 312), // PublicValues: prep=10, main=1 (end 313)
    (313, 321), // Select: prep=8, main=5 (end 326)
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    Uninitialized = 0,
    AwaitRecPvs = 1,
    GkrOutput = 2,
    GkrSumcheck = 3,
    GkrFinalChips = 4,
    ZerocheckSumcheck = 5,
    ZerocheckChips = 6,
    JaggedInit = 7,
    JaggedSumcheck = 8,
    JaggedEvalSumcheck = 9,
    JaggedEvalVerify = 10,
    BasefoldBatchEvals = 11,
    BasefoldCommit = 12,
    BasefoldQueries = 13,
    Verified = 14,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VerifyError {
    BadMagic = 1,
    WrongPhase = 2,
    InvalidPayloadLen = 3,
    NonCanonicalField = 4,
    InvalidPublicValues = 5,
    RecExitCodeNonZero = 6,
    RecNotComplete = 7,
    RecVkRootMismatch = 8,
    RecSp1VkeyMismatch = 9,
    RecCommittedDigestMismatch = 10,
    RecPoseidonDigestMismatch = 11,
    InvalidChipDegree = 12,
    GkrPowFailed = 13,
    GkrZeroDenominator = 14,
    GkrCumulativeSumMismatch = 15,
    SumcheckClaimMismatch = 16,
    SumcheckRoundInconsistency = 17,
    GkrRoundEvalMismatch = 18,
    GkrFinalNumMismatch = 19,
    GkrFinalDenMismatch = 20,
    BadChunkCursor = 21,
    ZerocheckEvalMismatch = 22,
    JaggedBadShape = 23,
    JaggedCommitMismatch = 24,
    JaggedPaddingMismatch = 25,
    JaggedMonotonicityFailed = 26,
    JaggedEvalProductMismatch = 27,
    JaggedEvalBranchingMismatch = 28,
    StackedEvalMismatch = 29,
    BasefoldBatchPowFailed = 30,
    BasefoldFriCommitMismatch = 31,
    BasefoldSumcheckMismatch = 32,
    BasefoldFinalPolyMismatch = 33,
    BasefoldPowFailed = 34,
    BasefoldComponentCommitMismatch = 35,
    QueryOutOfRange = 36,
    QueryWrongStage = 37,
    MerkleVerifyFailed = 38,
    FriQueryValueMismatch = 39,
    FriQueryFinalPolyMismatch = 40,
    IncompleteQueries = 41,
}

pub type VResult<T = ()> = Result<T, VerifyError>;

/// Compact `<10 KB` `#[repr(C)]` verification state persisted in a single Solana PDA.
/// 100% safe Rust (zero unions, zero reallocs).
#[derive(Clone)]
#[repr(C)]
pub struct PqSession {
    pub magic: [u8; 8],
    pub version: u8,
    pub phase: u8,
    pub sub_step: u8,
    pub sub_sub: u8,
    pub payer: [u8; 32],
    pub session_id: [u8; 32],
    pub challenger: Blake3Challenger,
    pub public_values_146: [u8; 146],
    pub _pad_pv: [u8; 2],
    pub rec_digest: [u32; 8],
    pub main_commit: [u8; 32],
    pub chip_degrees: [u32; NUM_CHIPS],

    // Phase-reused point arrays
    /// GKR: `[0..25]=eval_point`, `[25..49]=sc_point`, `[49..52]=beta_seed`.
    /// ZC:  `[0..19]=gkr_trace_point`.
    /// JaggedEval: `[0..2*(log_m+1)]=jag_eval_point`.
    /// BaseFold: `[0..19]=betas`.
    pub point_a: [EF; 60],
    /// GKR Final / ZC: `[0..19]=gkr_trace_point` (copied before Jagged).
    /// Jagged: `[0..log_m]=z_trace`.
    pub point_b: [EF; 29],
    /// Zerocheck reduced point `z_row` (`[0..19]`); in BaseFold phase stores `stack_point_rev[0..19]`.
    pub zc_point: [EF; SHRINK_MAX_LOG_ROW_COUNT],
    /// Jagged `z_col` (`[0..num_col_vars]`, max 10).
    pub jag_z_col: [EF; 10],

    // Named phase scalars (16 EFs = 256 B)
    pub s_gkr_alpha: EF,
    pub s_gkr_num_eval: EF,
    pub s_gkr_den_eval: EF,
    pub s_gkr_sc_lambda: EF,
    pub s_sc_expected: EF,
    pub s_aux_a: EF, // gkr_exp_num / zc_alpha / jag_expected_eval
    pub s_aux_b: EF, // gkr_exp_den / zc_gkr_batch / jag_sc_final
    pub s_aux_c: EF, // zc_lambda / jag_eval_val / bf_final_poly
    pub s_aux_d: EF, // zc_final_eval / jag_eval_final
    pub s_aux_e: EF, // zc_eq_val / jag_eval_acc
    pub s_aux_f: EF, // zc_rlc_eval

    // Jagged table sizes (10 tables per round: 8 chips + 2 padding)
    pub jag_prep_rc: [u32; 10],
    pub jag_prep_cc: [u32; 10],
    pub jag_main_rc: [u32; 10],
    pub jag_main_cc: [u32; 10],

    // Merkle commitments / roots: [0]=prep, [1]=main, [2..21]=fri_0..18
    pub merkle_roots: [[u8; 32]; 2 + BASEFOLD_ROUNDS],

    // Small phase cursors & parameters
    pub gkr_eval_len: u8,
    pub gkr_round: u8,
    pub sc_var: u8,
    pub jag_log_m: u8,
    pub jag_num_col_vars: u8,
    pub bf_verified_queries: u8,
    pub bf_prep_cols: u16,
    pub bf_main_cols: u16,
    pub cursor_u16: u16,
    pub _pad_tail: [u8; 4],

    /// Reusable 5,216-byte buffer shared across phases:
    /// - GkrOutput: `num[0..128]`, `den[128..256]`
    /// - GkrFinalChips -> ZerocheckClaim: `gkr_openings[0..326]`
    /// - ZerocheckChips -> JaggedInit: `opened_values[0..326]`
    /// - BasefoldQueries: `[0..64]=batching_coeffs`, `[64..158]=folded_eval[94]`,
    ///   `[158..252]=query_meta[94]` (`c[0]=init_idx, c[1]=cur_idx, c[2]=cur_x_monty, c[3]=stage`)
    pub scratch_ef: [EF; TOTAL_OPENED_COLS],
}

pub const PQ_SESSION_SIZE: usize = core::mem::size_of::<PqSession>();

// Compile-time guarantee: fits inside Solana's single-tx 10,240-byte `create_account` limit!
const _: () = assert!(PQ_SESSION_SIZE <= 10_240);

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn validate_zk_nanoda_pv_146(pv: &[u8; 146]) -> VResult {
    // Exact layout from `zk_nanoda_shared::ZkNanodaPublicValues`:
    // [0..4]     version: u32 (= 1)
    // [4..12]    bounty_id: u64
    // [12..44]   solver_pubkey: [u8; 32]
    // [44..76]   statement_kernel_hash: [u8; 32]
    // [76..108]  proof_export_hash: [u8; 32]
    // [108..140] witness_kernel_hash: [u8; 32]
    // [140..144] declars_checked: u32
    // [144]      axioms_mask: u8
    // [145]      mode: u8 (0 = Standard, 1 = Witness)
    let version = read_u32_le(pv, 0);
    let solver = &pv[12..44];
    let stmt_hash = &pv[44..76];
    let proof_hash = &pv[76..108];
    let witness_hash = &pv[108..140];
    let declars_checked = read_u32_le(pv, 140);
    let axioms_mask = pv[144];
    let mode = pv[145];

    if version != 1 || mode > 1 || declars_checked == 0 || (axioms_mask & !0x07) != 0 {
        return Err(VerifyError::InvalidPublicValues);
    }
    let witness_is_zero = witness_hash.iter().all(|&x| x == 0);
    if (mode == 1 && witness_is_zero) || (mode == 0 && !witness_is_zero) {
        return Err(VerifyError::InvalidPublicValues);
    }
    if stmt_hash.iter().all(|&x| x == 0)
        || proof_hash.iter().all(|&x| x == 0)
        || solver.iter().all(|&x| x == 0)
    {
        return Err(VerifyError::InvalidPublicValues);
    }
    Ok(())
}

impl Default for PqSession {
    fn default() -> Self {
        // Safe zeroed construction; `init_session` initializes magic/phase/challenger.
        Self {
            magic: [0u8; 8],
            version: 0,
            phase: Phase::Uninitialized as u8,
            sub_step: 0,
            sub_sub: 0,
            payer: [0u8; 32],
            session_id: [0u8; 32],
            challenger: Blake3Challenger {
                state: [0u8; 32],
                absorb_buf: [0u8; 32],
                output_buf: [0u8; 32],
                squeeze_counter: 0,
                absorb_len: 0,
                output_rem: 0,
                _pad: [0u8; 2],
            },
            public_values_146: [0u8; 146],
            _pad_pv: [0u8; 2],
            rec_digest: [0u32; 8],
            main_commit: [0u8; 32],
            chip_degrees: [0u32; NUM_CHIPS],
            point_a: [EF::ZERO; 60],
            point_b: [EF::ZERO; 29],
            zc_point: [EF::ZERO; SHRINK_MAX_LOG_ROW_COUNT],
            jag_z_col: [EF::ZERO; 10],
            s_gkr_alpha: EF::ZERO,
            s_gkr_num_eval: EF::ZERO,
            s_gkr_den_eval: EF::ZERO,
            s_gkr_sc_lambda: EF::ZERO,
            s_sc_expected: EF::ZERO,
            s_aux_a: EF::ZERO,
            s_aux_b: EF::ZERO,
            s_aux_c: EF::ZERO,
            s_aux_d: EF::ZERO,
            s_aux_e: EF::ZERO,
            s_aux_f: EF::ZERO,
            jag_prep_rc: [0u32; 10],
            jag_prep_cc: [0u32; 10],
            jag_main_rc: [0u32; 10],
            jag_main_cc: [0u32; 10],
            merkle_roots: [[0u8; 32]; 2 + BASEFOLD_ROUNDS],
            gkr_eval_len: 0,
            gkr_round: 0,
            sc_var: 0,
            jag_log_m: 0,
            jag_num_col_vars: 0,
            bf_verified_queries: 0,
            bf_prep_cols: 0,
            bf_main_cols: 0,
            cursor_u16: 0,
            _pad_tail: [0u8; 4],
            scratch_ef: [EF::ZERO; TOTAL_OPENED_COLS],
        }
    }
}

impl PqSession {
    #[inline]
    fn require_phase(&self, expected: Phase) -> VResult {
        if self.magic != PQ_SESSION_MAGIC || self.version != PQ_SESSION_VERSION {
            return Err(VerifyError::BadMagic);
        }
        if self.phase != expected as u8 {
            return Err(VerifyError::WrongPhase);
        }
        Ok(())
    }

    #[inline]
    fn rec_digest_fields(&self) -> [F; 8] {
        let mut out = [F::ZERO; 8];
        let mut i = 0;
        while i < 8 {
            out[i] = F::from_canonical_u32(self.rec_digest[i]);
            i += 1;
        }
        out
    }

    /// Op 0: Initialize session with `main_commit[32]`, `chip_degrees[8*u32]`, `public_values_146[146]`.
    /// Payload length = `32 + 32 + 146 = 210` bytes.
    #[inline(never)]
    pub fn op_init(&mut self, payer: [u8; 32], session_id: [u8; 32], payload: &[u8]) -> VResult {
        if self.phase != Phase::Uninitialized as u8 {
            return Err(VerifyError::WrongPhase);
        }
        if payload.len() != 210 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let mut main_commit = [0u8; 32];
        main_commit.copy_from_slice(&payload[0..32]);

        let max_rows: u32 = 1u32 << SHRINK_MAX_LOG_ROW_COUNT;
        let mut chip_degrees = [0u32; NUM_CHIPS];
        for i in 0..NUM_CHIPS {
            let deg = read_u32_le(payload, 32 + i * 4);
            // Must fit in `<= 2^19` (valid 20-bit bit decomposition without overflow).
            if deg > max_rows {
                return Err(VerifyError::InvalidChipDegree);
            }
            chip_degrees[i] = deg;
        }

        let mut pv146 = [0u8; 146];
        pv146.copy_from_slice(&payload[64..210]);
        validate_zk_nanoda_pv_146(&pv146)?;

        self.magic = PQ_SESSION_MAGIC;
        self.version = PQ_SESSION_VERSION;
        self.payer = payer;
        self.session_id = session_id;
        self.main_commit = main_commit;
        self.chip_degrees = chip_degrees;
        self.public_values_146 = pv146;
        self.phase = Phase::AwaitRecPvs as u8;
        self.sub_step = 0;
        self.sub_sub = 0;
        Ok(())
    }

    /// Op 1: Verify SP1 `RecursionPublicValues` (`187 * u32 = 748` bytes), check Poseidon2
    /// self-digest, `SP1_V6_10_VK_ROOT`, `ZK_NANODA_SP1_VK_KOALABEAR`, `SHA256(pv146)`,
    /// and initialize the Blake3 Fiat-Shamir transcript.
    #[inline(never)]
    pub fn op_set_rec_pvs(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::AwaitRecPvs)?;
        if payload.len() != PROOF_MAX_NUM_PVS * 4 {
            return Err(VerifyError::InvalidPayloadLen);
        }

        let mut rec_pvs_u32 = [0u32; PROOF_MAX_NUM_PVS];
        let mut rec_pvs_f = [F::ZERO; PROOF_MAX_NUM_PVS];
        for i in 0..PROOF_MAX_NUM_PVS {
            let v = read_u32_le(payload, i * 4);
            let f = F::try_from_canonical_u32(v).ok_or(VerifyError::NonCanonicalField)?;
            rec_pvs_u32[i] = v;
            rec_pvs_f[i] = f;
        }

        // 1. Check `is_complete == 1` (idx 168) and `exit_code == 0` (idx 170).
        if rec_pvs_u32[170] != 0 {
            return Err(VerifyError::RecExitCodeNonZero);
        }
        if rec_pvs_u32[168] != 1 {
            return Err(VerifyError::RecNotComplete);
        }

        // 2. Check official SP1 v6.10.0 `vk_root` (idx 144..152) and pinned `zk-nanoda` `sp1_vk_digest` (idx 136..144).
        if rec_pvs_u32[144..152] != SP1_V6_10_VK_ROOT {
            return Err(VerifyError::RecVkRootMismatch);
        }
        if rec_pvs_u32[136..144] != ZK_NANODA_SP1_VK_KOALABEAR {
            return Err(VerifyError::RecSp1VkeyMismatch);
        }

        // 3. Check `committed_value_digest` (idx 32..64) == SHA-256(public_values_146).
        let sha_digest = sha256_hash(&self.public_values_146);
        for i in 0..32 {
            let b = rec_pvs_u32[32 + i];
            if b > 255 || (b as u8) != sha_digest[i] {
                return Err(VerifyError::RecCommittedDigestMismatch);
            }
        }

        // 4. Check KoalaBear Poseidon2 self-digest over `rec_pvs[0..175]` == `rec_pvs[175..183]`.
        let expected_digest = poseidon2_hash_slice(&rec_pvs_f[0..NUM_PV_ELMS_TO_HASH]);
        for i in 0..8 {
            if expected_digest[i].as_canonical_u32() != rec_pvs_u32[NUM_PV_ELMS_TO_HASH + i] {
                return Err(VerifyError::RecPoseidonDigestMismatch);
            }
            self.rec_digest[i] = rec_pvs_u32[NUM_PV_ELMS_TO_HASH + i];
        }

        // 5. Initialize Blake3 Fiat-Shamir challenger & observe pinned `PQ_VK` (`MachineVerifyingKey::observe_into`).
        let mut ch = Blake3Challenger::new();
        ch.observe_digest(PQ_VK_PREPROCESSED_COMMIT);
        for &w in &PQ_VK_PC_START {
            ch.observe_u32(w);
        }
        for &w in &PQ_VK_SEPTIC_X {
            ch.observe_u32(w);
        }
        for &w in &PQ_VK_SEPTIC_Y {
            ch.observe_u32(w);
        }
        ch.observe_u32(PQ_VK_ENABLE_UNTRUSTED);
        for _ in 0..6 {
            ch.observe_u32(0);
        }

        // 6. Observe `public_values`, `main_commit`, chip count (8), and each chip's `(height, name)`.
        for &w in &rec_pvs_u32 {
            ch.observe_u32(w);
        }
        ch.observe_digest(self.main_commit);
        ch.observe_u32(NUM_CHIPS as u32);
        for c in 0..NUM_CHIPS {
            ch.observe_u32(self.chip_degrees[c]);
            let name = SHRINK_CHIPS[c].name_as_bytes();
            ch.observe_u32(name.len() as u32);
            for &b in name {
                ch.observe_u32(b as u32);
            }
        }

        self.challenger = ch;
        self.phase = Phase::GkrOutput as u8;
        self.sub_step = 0; // 0 = numerator, 1 = denominator
        self.cursor_u16 = 0;
        Ok(())
    }

    /// Op 2: Ingest GKR output layer (`128` numerators then `128` denominators) in chunks.
    /// Payload: `[is_den: u8, start_idx: u16, has_pow: u8, pow_witness: u32, vals: N*16 B]`.
    #[inline(never)]
    pub fn op_gkr_output_chunk(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::GkrOutput)?;
        if payload.len() < 8 || (payload.len() - 8) % 16 != 0 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let is_den = payload[0];
        let start_idx = read_u16_le(payload, 1) as usize;
        let has_pow = payload[3];
        let pow_witness_u32 = read_u32_le(payload, 4);
        let count = (payload.len() - 8) / 16;

        if is_den != self.sub_step || start_idx != self.cursor_u16 as usize || count == 0 {
            return Err(VerifyError::BadChunkCursor);
        }
        if start_idx + count > GKR_OUTPUT_LEN {
            return Err(VerifyError::BadChunkCursor);
        }

        // First chunk of numerator: verify GKR PoW witness & sample alpha, beta_seed, pv_challenge.
        if is_den == 0 && start_idx == 0 {
            if has_pow != 1 {
                return Err(VerifyError::GkrPowFailed);
            }
            let witness =
                F::try_from_canonical_u32(pow_witness_u32).ok_or(VerifyError::NonCanonicalField)?;
            if !self.challenger.check_witness(GKR_GRINDING_BITS, witness) {
                return Err(VerifyError::GkrPowFailed);
            }
            self.s_gkr_alpha = self.challenger.sample_ef();
            for j in 0..GKR_BETA_SEED_DIM {
                self.point_a[49 + j] = self.challenger.sample_ef();
            }
            // `pv_challenge` is sampled (ShrinkAir `eval_public_values` is a no-op -> cumulative_sum = 0).
            let _pv_challenge = self.challenger.sample_ef();
            // Variable-length prefix for numerator slice (128).
            self.challenger.observe_u32(GKR_OUTPUT_LEN as u32);
        } else if is_den == 1 && start_idx == 0 {
            // Variable-length prefix for denominator slice (128).
            self.challenger.observe_u32(GKR_OUTPUT_LEN as u32);
        }

        let base_off = if is_den == 0 { 0 } else { GKR_OUTPUT_LEN };
        for i in 0..count {
            let ef = EF::try_from_le_bytes(&payload[8 + i * 16..8 + (i + 1) * 16])
                .ok_or(VerifyError::NonCanonicalField)?;
            self.scratch_ef[base_off + start_idx + i] = ef;
            self.challenger.observe_ef(ef);
        }

        let next_cursor = start_idx + count;
        if next_cursor < GKR_OUTPUT_LEN {
            self.cursor_u16 = next_cursor as u16;
            return Ok(());
        }

        if is_den == 0 {
            self.sub_step = 1;
            self.cursor_u16 = 0;
            return Ok(());
        }

        // Finished all 128 numerators & 128 denominators!
        // Verify no zero denominators and `sum(num[i] / den[i]) == 0`.
        let mut cum_sum = EF::ZERO;
        for i in 0..GKR_OUTPUT_LEN {
            let d = self.scratch_ef[GKR_OUTPUT_LEN + i];
            let d_inv = d.try_inv().ok_or(VerifyError::GkrZeroDenominator)?;
            cum_sum += self.scratch_ef[i] * d_inv;
        }
        if !cum_sum.is_zero() {
            return Err(VerifyError::GkrCumulativeSumMismatch);
        }

        // Sample `first_eval_point` (`INTERACTION_VARS + 1 = 7` coordinates).
        let init_vars = INTERACTION_VARS + 1;
        for i in 0..init_vars {
            self.point_a[i] = self.challenger.sample_ef();
        }
        self.gkr_eval_len = init_vars as u8;

        let first_pt = &self.point_a[0..init_vars];
        self.s_gkr_num_eval = eval_mle_at_point(&self.scratch_ef[0..GKR_OUTPUT_LEN], first_pt);
        self.s_gkr_den_eval =
            eval_mle_at_point(&self.scratch_ef[GKR_OUTPUT_LEN..2 * GKR_OUTPUT_LEN], first_pt);

        self.phase = Phase::GkrSumcheck as u8;
        self.gkr_round = 0;
        self.sc_var = 0;
        Ok(())
    }

    /// Op 3: Advance LogUp-GKR sumcheck layers (`round 0..18`, degree-3 polys = 64 B each).
    /// Payload: `[round: u8, start_var: u8, num_polys: u8, has_tail: u8, polys: num_polys*64 B, (optional tail: 64 B)]`.
    #[inline(never)]
    pub fn op_gkr_sumcheck_chunk(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::GkrSumcheck)?;
        if payload.len() < 4 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let round = payload[0];
        let start_var = payload[1];
        let num_polys = payload[2] as usize;
        let has_tail = payload[3];

        if round != self.gkr_round || start_var != self.sc_var || num_polys == 0 {
            return Err(VerifyError::BadChunkCursor);
        }
        let num_vars = (round as usize) + INTERACTION_VARS + 1;
        if (start_var as usize) + num_polys > num_vars {
            return Err(VerifyError::BadChunkCursor);
        }
        let tail_bytes = if has_tail == 1 { 64 } else { 0 };
        if payload.len() != 4 + num_polys * 64 + tail_bytes {
            return Err(VerifyError::InvalidPayloadLen);
        }

        for p_idx in 0..num_polys {
            let var = (start_var as usize) + p_idx;
            let off = 4 + p_idx * 64;
            let mut coeffs = [EF::ZERO; 4];
            for k in 0..4 {
                coeffs[k] = EF::try_from_le_bytes(&payload[off + k * 16..off + (k + 1) * 16])
                    .ok_or(VerifyError::NonCanonicalField)?;
            }

            if var == 0 {
                let lambda = self.challenger.sample_ef();
                self.s_gkr_sc_lambda = lambda;
                self.s_sc_expected = self.s_gkr_num_eval * lambda + self.s_gkr_den_eval;
                if eval_univariate_zero_plus_one(&coeffs) != self.s_sc_expected {
                    return Err(VerifyError::SumcheckClaimMismatch);
                }
            } else if eval_univariate_zero_plus_one(&coeffs) != self.s_sc_expected {
                return Err(VerifyError::SumcheckRoundInconsistency);
            }

            self.challenger.observe_ef_slice(&coeffs);
            let alpha = self.challenger.sample_ef();
            // `Point::add_dimension` inserts at FRONT (`sc_point` lives at `point_a[25..49]`).
            let mut j = var;
            while j > 0 {
                self.point_a[25 + j] = self.point_a[25 + j - 1];
                j -= 1;
            }
            self.point_a[25] = alpha;
            self.s_sc_expected = eval_univariate_poly(&coeffs, alpha);
        }

        self.sc_var = ((start_var as usize) + num_polys) as u8;
        if (self.sc_var as usize) < num_vars {
            if has_tail != 0 {
                return Err(VerifyError::BadChunkCursor);
            }
            return Ok(());
        }

        // End of GKR round: require tail `[num_0, num_1, den_0, den_1]`.
        if has_tail != 1 {
            return Err(VerifyError::BadChunkCursor);
        }
        let t_off = 4 + num_polys * 64;
        let num_0 = EF::try_from_le_bytes(&payload[t_off..t_off + 16])
            .ok_or(VerifyError::NonCanonicalField)?;
        let num_1 = EF::try_from_le_bytes(&payload[t_off + 16..t_off + 32])
            .ok_or(VerifyError::NonCanonicalField)?;
        let den_0 = EF::try_from_le_bytes(&payload[t_off + 32..t_off + 48])
            .ok_or(VerifyError::NonCanonicalField)?;
        let den_1 = EF::try_from_le_bytes(&payload[t_off + 48..t_off + 64])
            .ok_or(VerifyError::NonCanonicalField)?;

        let eq_eval =
            full_lagrange_eval_ef(&self.point_a[25..25 + num_vars], &self.point_a[0..num_vars]);
        let num_sc = num_0 * den_1 + num_1 * den_0;
        let den_sc = den_0 * den_1;
        let expected_final = eq_eval * (num_sc * self.s_gkr_sc_lambda + den_sc);
        if self.s_sc_expected != expected_final {
            return Err(VerifyError::GkrRoundEvalMismatch);
        }

        self.challenger.observe_ef(num_0);
        self.challenger.observe_ef(num_1);
        self.challenger.observe_ef(den_0);
        self.challenger.observe_ef(den_1);

        // New eval_point = sc_point ++ [last_coordinate] (`add_dimension_back`).
        for i in 0..num_vars {
            self.point_a[i] = self.point_a[25 + i];
        }
        let last_coord = self.challenger.sample_ef();
        self.point_a[num_vars] = last_coord;
        self.gkr_eval_len = (num_vars + 1) as u8;

        self.s_gkr_num_eval = num_0 + (num_1 - num_0) * last_coord;
        self.s_gkr_den_eval = den_0 + (den_1 - den_0) * last_coord;

        self.gkr_round += 1;
        self.sc_var = 0;

        if (self.gkr_round as usize) == GKR_NUM_ROUNDS {
            // `eval_point` has len `6 + 19 = 25`: `[0..6]=interaction_point`, `[6..25]=trace_point`.
            // Save `trace_point` into `point_b[0..19]` so it survives into Zerocheck.
            for i in 0..SHRINK_MAX_LOG_ROW_COUNT {
                self.point_b[i] = self.point_a[INTERACTION_VARS + i];
            }
            // Observe chip count (8) before observing chip GKR openings.
            self.challenger.observe_u32(NUM_CHIPS as u32);
            self.s_aux_a = EF::ZERO; // gkr_exp_num
            self.s_aux_b = EF::ZERO; // gkr_exp_den
            self.sub_step = 0; // chip idx (0..8)
            self.sub_sub = 0; // 0 = prep, 1 = main
            self.cursor_u16 = 0; // col offset inside prep/main
            self.bf_prep_cols = 0; // temporarily holds `gkr_inter_idx` (0..53)
            self.phase = Phase::GkrFinalChips as u8;
        }
        Ok(())
    }

    /// Op 4: Stream GKR final-layer trace openings chip-by-chip (`prep` then `main`),
    /// verify all 53 chip interactions, then initialize Zerocheck sumcheck!
    /// Payload: `[chip_idx: u8, is_main: u8, start_col: u16, vals: N*16 B]`.
    #[inline(never)]
    pub fn op_gkr_final_chip_chunk(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::GkrFinalChips)?;
        if payload.len() < 4 || (payload.len() - 4) % 16 != 0 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let chip_idx = payload[0];
        let is_main = payload[1];
        let start_col = read_u16_le(payload, 2) as usize;
        let count = (payload.len() - 4) / 16;

        if chip_idx != self.sub_step
            || is_main != self.sub_sub
            || start_col != self.cursor_u16 as usize
            || count == 0
        {
            return Err(VerifyError::BadChunkCursor);
        }

        let chip = &SHRINK_CHIPS[chip_idx as usize];
        let target_width = if is_main == 0 {
            chip.prep_width as usize
        } else {
            chip.main_width as usize
        };
        if start_col + count > target_width {
            return Err(VerifyError::BadChunkCursor);
        }

        if start_col == 0 {
            self.challenger.observe_u32(target_width as u32);
        }

        let (prep_off, main_off) = CHIP_SCRATCH_OFFSETS[chip_idx as usize];
        let dst_base = if is_main == 0 { prep_off } else { main_off };
        for i in 0..count {
            let ef = EF::try_from_le_bytes(&payload[4 + i * 16..4 + (i + 1) * 16])
                .ok_or(VerifyError::NonCanonicalField)?;
            self.scratch_ef[dst_base + start_col + i] = ef;
            self.challenger.observe_ef(ef);
        }

        let next_col = start_col + count;
        if next_col < target_width {
            self.cursor_u16 = next_col as u16;
            return Ok(());
        }

        if is_main == 0 {
            self.sub_sub = 1;
            self.cursor_u16 = 0;
            return Ok(());
        }

        // Finished both prep & main of `chip_idx` -> evaluate this chip's LogUp interactions!
        let betas = partial_lagrange_ef(&self.point_a[49..49 + GKR_BETA_SEED_DIM]);
        let inter_eq = partial_lagrange_ef(&self.point_a[0..INTERACTION_VARS]);

        let mut pt_ext = [EF::ZERO; SHRINK_MAX_LOG_ROW_COUNT + 1];
        pt_ext[0] = EF::ZERO;
        pt_ext[1..].copy_from_slice(&self.point_b[0..SHRINK_MAX_LOG_ROW_COUNT]);
        let geq_eval = full_geq_usize_be(self.chip_degrees[chip_idx as usize] as usize, &pt_ext);

        let prep_slice = &self.scratch_ef[prep_off..prep_off + chip.prep_width as usize];
        let main_slice = &self.scratch_ef[main_off..main_off + chip.main_width as usize];

        let mut inter_idx = self.bf_prep_cols as usize;
        let inters = &INTERACTIONS[chip.inters_start as usize..(chip.inters_start + chip.inters_len) as usize];
        for inter in inters {
            let (real_n, real_d) =
                eval_interaction(inter, prep_slice, main_slice, self.s_gkr_alpha, &betas);
            let (pad_n, pad_d) = eval_interaction_padding(inter, self.s_gkr_alpha, &betas);

            let mut n = real_n - pad_n * geq_eval;
            if !inter.is_send {
                n = -n;
            }
            let d = real_d + (EF::ONE - pad_d) * geq_eval;
            let w = inter_eq[inter_idx];
            self.s_aux_a += w * n;
            self.s_aux_b += w * d;
            inter_idx += 1;
        }
        self.bf_prep_cols = inter_idx as u16;

        self.sub_step += 1;
        self.sub_sub = 0;
        self.cursor_u16 = 0;

        if (self.sub_step as usize) == NUM_CHIPS {
            // Pad remaining `53..64` interaction slots: num += 0, den += 1 * inter_eq[idx].
            for idx in NUM_INTERACTIONS..(1 << INTERACTION_VARS) {
                self.s_aux_b += inter_eq[idx];
            }
            if self.s_gkr_num_eval != self.s_aux_a {
                return Err(VerifyError::GkrFinalNumMismatch);
            }
            if self.s_gkr_den_eval != self.s_aux_b {
                return Err(VerifyError::GkrFinalDenMismatch);
            }

            // Initialize Zerocheck! Sample `alpha`, `gkr_batch`, `lambda`.
            let zc_alpha = self.challenger.sample_ef();
            let zc_gkr_batch = self.challenger.sample_ef();
            let zc_lambda = self.challenger.sample_ef();

            // Compute `zerocheck_sum_modification` from stored GKR chip openings (`shard.rs:391-415`).
            // Order per chip: `main` chained with `prep`, multiplied by `gkr_batch^(k+1)`.
            let mut zc_claimed = EF::ZERO;
            for c in 0..NUM_CHIPS {
                let c_spec = &SHRINK_CHIPS[c];
                let (p_off, m_off) = CHIP_SCRATCH_OFFSETS[c];
                let mut chip_sum = EF::ZERO;
                let mut pow = zc_gkr_batch;
                for j in 0..c_spec.main_width as usize {
                    chip_sum += self.scratch_ef[m_off + j] * pow;
                    pow *= zc_gkr_batch;
                }
                for j in 0..c_spec.prep_width as usize {
                    chip_sum += self.scratch_ef[p_off + j] * pow;
                    pow *= zc_gkr_batch;
                }
                zc_claimed = zc_lambda * zc_claimed + chip_sum;
            }

            self.s_aux_a = zc_alpha;
            self.s_aux_b = zc_gkr_batch;
            self.s_aux_c = zc_lambda;
            self.s_sc_expected = zc_claimed;
            self.sc_var = 0;
            self.bf_prep_cols = 0;
            self.phase = Phase::ZerocheckSumcheck as u8;
        }
        Ok(())
    }

    /// Op 5: Verify Zerocheck sumcheck (`19` vars, degree-4 polys = `5 * 16 = 80 B` each).
    /// Payload: `[start_var: u8, num_polys: u8, polys: num_polys*80 B]`.
    #[inline(never)]
    pub fn op_zerocheck_sumcheck_chunk(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::ZerocheckSumcheck)?;
        if payload.len() < 2 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let start_var = payload[0];
        let num_polys = payload[1] as usize;
        if start_var != self.sc_var
            || num_polys == 0
            || (start_var as usize) + num_polys > SHRINK_MAX_LOG_ROW_COUNT
        {
            return Err(VerifyError::BadChunkCursor);
        }
        if payload.len() != 2 + num_polys * 80 {
            return Err(VerifyError::InvalidPayloadLen);
        }

        for p_idx in 0..num_polys {
            let var = (start_var as usize) + p_idx;
            let off = 2 + p_idx * 80;
            let mut coeffs = [EF::ZERO; 5];
            for k in 0..5 {
                coeffs[k] = EF::try_from_le_bytes(&payload[off + k * 16..off + (k + 1) * 16])
                    .ok_or(VerifyError::NonCanonicalField)?;
            }

            if eval_univariate_zero_plus_one(&coeffs) != self.s_sc_expected {
                return Err(if var == 0 {
                    VerifyError::SumcheckClaimMismatch
                } else {
                    VerifyError::SumcheckRoundInconsistency
                });
            }

            self.challenger.observe_ef_slice(&coeffs);
            let alpha = self.challenger.sample_ef();
            let mut j = var;
            while j > 0 {
                self.zc_point[j] = self.zc_point[j - 1];
                j -= 1;
            }
            self.zc_point[0] = alpha;
            self.s_sc_expected = eval_univariate_poly(&coeffs, alpha);
        }

        self.sc_var = ((start_var as usize) + num_polys) as u8;
        if (self.sc_var as usize) == SHRINK_MAX_LOG_ROW_COUNT {
            self.s_aux_d = self.s_sc_expected; // zc_final_eval
            self.s_aux_e = full_lagrange_eval_ef(
                &self.point_b[0..SHRINK_MAX_LOG_ROW_COUNT],
                &self.zc_point[0..SHRINK_MAX_LOG_ROW_COUNT],
            ); // zc_eq_val
            self.s_aux_f = EF::ZERO; // zc_rlc_eval
            // Observe opened_values chip count (8) right after zerocheck sumcheck (`shard.rs:444`).
            self.challenger.observe_u32(NUM_CHIPS as u32);
            self.sub_step = 0; // chip idx
            self.sub_sub = 0; // 0 = prep, 1 = main
            self.cursor_u16 = 0;
            self.phase = Phase::ZerocheckChips as u8;
        }
        Ok(())
    }

    /// Op 6: Upload Zerocheck `opened_values` chip-by-chip (`prep` then `main`), observe into
    /// challenger, evaluate all 8 ShrinkAir chip DAG constraints + padded-row adjustment,
    /// and verify `rlc_eval == zc_final_eval`!
    /// Payload: `[chip_idx: u8, is_main: u8, start_col: u16, vals: N*16 B]`.
    #[inline(never)]
    pub fn op_zerocheck_chip_chunk(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::ZerocheckChips)?;
        if payload.len() < 4 || (payload.len() - 4) % 16 != 0 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let chip_idx = payload[0];
        let is_main = payload[1];
        let start_col = read_u16_le(payload, 2) as usize;
        let count = (payload.len() - 4) / 16;

        if chip_idx != self.sub_step
            || is_main != self.sub_sub
            || start_col != self.cursor_u16 as usize
            || count == 0
        {
            return Err(VerifyError::BadChunkCursor);
        }

        let chip = &SHRINK_CHIPS[chip_idx as usize];
        let target_width = if is_main == 0 {
            chip.prep_width as usize
        } else {
            chip.main_width as usize
        };
        if start_col + count > target_width {
            return Err(VerifyError::BadChunkCursor);
        }

        if start_col == 0 {
            self.challenger.observe_u32(target_width as u32);
        }

        let (prep_off, main_off) = CHIP_SCRATCH_OFFSETS[chip_idx as usize];
        let dst_base = if is_main == 0 { prep_off } else { main_off };
        for i in 0..count {
            let ef = EF::try_from_le_bytes(&payload[4 + i * 16..4 + (i + 1) * 16])
                .ok_or(VerifyError::NonCanonicalField)?;
            self.scratch_ef[dst_base + start_col + i] = ef;
            self.challenger.observe_ef(ef);
        }

        let next_col = start_col + count;
        if next_col < target_width {
            self.cursor_u16 = next_col as u16;
            return Ok(());
        }

        if is_main == 0 {
            // Compute padded-row adjustment on its own tx right when `prep` completes
            // (splits Poseidon2WideDeg3 CU cleanly across two txs!).
            let rec_dig = self.rec_digest_fields();
            self.s_gkr_sc_lambda = eval_chip_padded_adjustment(chip, &rec_dig, self.s_aux_a);
            self.sub_sub = 1;
            self.cursor_u16 = 0;
            return Ok(());
        }

        // Finished both prep & main of `chip_idx` -> evaluate DAG constraints + openings_batch!
        let mut pt_ext = [EF::ZERO; SHRINK_MAX_LOG_ROW_COUNT + 1];
        pt_ext[0] = EF::ZERO;
        pt_ext[1..].copy_from_slice(&self.zc_point[0..SHRINK_MAX_LOG_ROW_COUNT]);
        let geq_val = full_geq_usize_be(self.chip_degrees[chip_idx as usize] as usize, &pt_ext);

        let rec_dig = self.rec_digest_fields();
        let zc_alpha = self.s_aux_a;
        let zc_gkr_batch = self.s_aux_b;
        let zc_lambda = self.s_aux_c;
        let zc_eq_val = self.s_aux_e;

        let prep_slice = &self.scratch_ef[prep_off..prep_off + chip.prep_width as usize];
        let main_slice = &self.scratch_ef[main_off..main_off + chip.main_width as usize];

        let padded_adj = self.s_gkr_sc_lambda;
        let c_eval = eval_chip_constraints(chip, prep_slice, main_slice, &rec_dig, zc_alpha)
            - padded_adj * geq_val;

        let mut openings_batch = EF::ZERO;
        let mut pow = zc_gkr_batch;
        for &v in main_slice {
            openings_batch += v * pow;
            pow *= zc_gkr_batch;
        }
        for &v in prep_slice {
            openings_batch += v * pow;
            pow *= zc_gkr_batch;
        }

        self.s_aux_f = self.s_aux_f * zc_lambda + zc_eq_val * (c_eval + openings_batch);

        self.sub_step += 1;
        self.sub_sub = 0;
        self.cursor_u16 = 0;

        if (self.sub_step as usize) == NUM_CHIPS {
            if self.s_aux_f != self.s_aux_d {
                return Err(VerifyError::ZerocheckEvalMismatch);
            }
            self.phase = Phase::JaggedInit as u8;
        }
        Ok(())
    }

    /// Op 7: Validate Jagged table metadata, Blake3 table-size commitments, padding columns,
    /// sample `z_col`, and compute Jagged sumcheck claimed sum!
    /// Payload (`241 B`):
    /// - `[0..80]`: `prep_rc_cc` (`10 * (u32, u32)`)
    /// - `[80..160]`: `main_rc_cc` (`10 * (u32, u32)`)
    /// - `[160..192]`: `orig_commit[0]` (prep Merkle+meta commit)
    /// - `[192..224]`: `orig_commit[1]` (main Merkle+meta commit)
    /// - `[224..240]`: `expected_eval` (`EF`)
    /// - `[240]`: `log_m` (`u8`)
    #[inline(never)]
    pub fn op_jagged_init(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::JaggedInit)?;
        if payload.len() != 241 {
            return Err(VerifyError::InvalidPayloadLen);
        }

        for i in 0..10 {
            self.jag_prep_rc[i] = read_u32_le(payload, i * 8);
            self.jag_prep_cc[i] = read_u32_le(payload, i * 8 + 4);
            self.jag_main_rc[i] = read_u32_le(payload, 80 + i * 8);
            self.jag_main_cc[i] = read_u32_le(payload, 80 + i * 8 + 4);
        }

        let mut orig_prep = [0u8; 32];
        let mut orig_main = [0u8; 32];
        orig_prep.copy_from_slice(&payload[160..192]);
        orig_main.copy_from_slice(&payload[192..224]);
        let expected_eval =
            EF::try_from_le_bytes(&payload[224..240]).ok_or(VerifyError::NonCanonicalField)?;
        let log_m = payload[240];
        if log_m == 0 || log_m >= 30 {
            return Err(VerifyError::JaggedBadShape);
        }

        // 1. Check real table row/col counts match `chip_degrees` & `SHRINK_CHIPS` (`shard.rs:692-772`).
        for c in 0..NUM_CHIPS {
            if self.jag_prep_rc[c] != self.chip_degrees[c]
                || self.jag_prep_cc[c] != SHRINK_CHIPS[c].prep_width as u32
                || self.jag_main_rc[c] != self.chip_degrees[c]
                || self.jag_main_cc[c] != SHRINK_CHIPS[c].main_width as u32
            {
                return Err(VerifyError::JaggedBadShape);
            }
        }

        // 2. Validate Blake3 table-size commitments (`slop-jagged/src/verifier.rs:258-289`).
        let check_round_commit =
            |rc: &[u32; 10], cc: &[u32; 10], orig: [u8; 32], modified: [u8; 32]| -> VResult {
                let mut vals = [0u32; 21];
                vals[0] = 10;
                for i in 0..10 {
                    if rc[i] >= P || cc[i] >= P {
                        return Err(VerifyError::NonCanonicalField);
                    }
                    vals[1 + i] = rc[i];
                    vals[11 + i] = cc[i];
                }
                let h = blake3_hash_u32_slice(&vals);
                if blake3_compress(orig, h) != modified {
                    return Err(VerifyError::JaggedCommitMismatch);
                }
                Ok(())
            };
        check_round_commit(
            &self.jag_prep_rc,
            &self.jag_prep_cc,
            orig_prep,
            PQ_VK_PREPROCESSED_COMMIT,
        )?;
        check_round_commit(&self.jag_main_rc, &self.jag_main_cc, orig_main, self.main_commit)?;

        // 3. Validate padding column formulas & total areas (`slop-jagged/src/verifier.rs:291-348`).
        let stack_h: usize = 1usize << PQ_LOG_STACKING_HEIGHT;
        let max_rows: usize = 1usize << SHRINK_MAX_LOG_ROW_COUNT;

        let check_padding = |rc: &[u32; 10], cc: &[u32; 10]| -> VResult<(usize, usize)> {
            let mut real_area = 0usize;
            for i in 0..8 {
                let r = rc[i] as usize;
                let c = cc[i] as usize;
                if r > max_rows {
                    return Err(VerifyError::JaggedPaddingMismatch);
                }
                real_area = real_area
                    .checked_add(r.checked_mul(c).ok_or(VerifyError::JaggedPaddingMismatch)?)
                    .ok_or(VerifyError::JaggedPaddingMismatch)?;
            }
            if real_area == 0 || real_area >= (1 << 30) {
                return Err(VerifyError::JaggedPaddingMismatch);
            }
            let next_mult = real_area.next_multiple_of(stack_h);
            let added_vals = next_mult - real_area;
            let expected_added_cols = added_vals.div_ceil(max_rows).max(1);
            let proof_added_cols = (cc[8] as usize)
                .checked_add(1)
                .ok_or(VerifyError::JaggedPaddingMismatch)?;
            let expected_last_rows = added_vals - (expected_added_cols - 1) * max_rows;
            if proof_added_cols != expected_added_cols
                || cc[9] != 1
                || rc[8] as usize != max_rows
                || rc[9] as usize != expected_last_rows
                || rc[9] as usize > max_rows
            {
                return Err(VerifyError::JaggedPaddingMismatch);
            }
            Ok((next_mult, proof_added_cols))
        };

        let (prep_total_area, prep_added_cols) =
            check_padding(&self.jag_prep_rc, &self.jag_prep_cc)?;
        let (main_total_area, main_added_cols) =
            check_padding(&self.jag_main_rc, &self.jag_main_cc)?;

        let grand_total_area = prep_total_area
            .checked_add(main_total_area)
            .ok_or(VerifyError::JaggedBadShape)?;
        if grand_total_area >= (1 << 30) {
            return Err(VerifyError::JaggedBadShape);
        }
        let expected_log_m = grand_total_area.next_power_of_two().ilog2() as u8;
        if log_m != expected_log_m {
            return Err(VerifyError::JaggedBadShape);
        }

        let prep_stacked_cols = prep_total_area >> (PQ_LOG_STACKING_HEIGHT as usize);
        let main_stacked_cols = main_total_area >> (PQ_LOG_STACKING_HEIGHT as usize);
        if prep_stacked_cols + main_stacked_cols > 64 {
            return Err(VerifyError::JaggedBadShape);
        }
        self.bf_prep_cols = prep_stacked_cols as u16;
        self.bf_main_cols = main_stacked_cols as u16;

        // Total columns across both rounds (including padding columns).
        let total_cols = TOTAL_PREP_COLS + prep_added_cols + TOTAL_MAIN_COLS + main_added_cols;
        let num_col_vars = total_cols.next_power_of_two().ilog2() as usize;
        if num_col_vars > 10 {
            return Err(VerifyError::JaggedBadShape);
        }

        // Sample `z_col` (`num_col_vars` elements).
        for i in 0..num_col_vars {
            self.jag_z_col[i] = self.challenger.sample_ef();
        }

        // Evaluate `column_mle(z_col)` from `scratch_ef` (prep claims, 0s for prep_added_cols,
        // main claims, 0s for main_added_cols)!
        let z_col_eq = partial_lagrange_ef(&self.jag_z_col[0..num_col_vars]);
        let mut sc_claim = EF::ZERO;
        let mut col_idx = 0usize;
        for c in 0..NUM_CHIPS {
            let (p_off, _) = CHIP_SCRATCH_OFFSETS[c];
            let pw = SHRINK_CHIPS[c].prep_width as usize;
            for j in 0..pw {
                sc_claim += self.scratch_ef[p_off + j] * z_col_eq[col_idx];
                col_idx += 1;
            }
        }
        col_idx += prep_added_cols; // artificial zero columns
        for c in 0..NUM_CHIPS {
            let (_, m_off) = CHIP_SCRATCH_OFFSETS[c];
            let mw = SHRINK_CHIPS[c].main_width as usize;
            for j in 0..mw {
                sc_claim += self.scratch_ef[m_off + j] * z_col_eq[col_idx];
                col_idx += 1;
            }
        }
        let _ = col_idx + main_added_cols;

        self.merkle_roots[0] = orig_prep;
        self.merkle_roots[1] = orig_main;
        self.jag_log_m = log_m;
        self.jag_num_col_vars = num_col_vars as u8;
        self.s_aux_a = expected_eval; // jag_expected_eval
        self.s_sc_expected = sc_claim;
        self.sc_var = 0;
        self.phase = Phase::JaggedSumcheck as u8;
        Ok(())
    }

    /// Op 8: Verify Jagged sumcheck (`log_m` vars, degree-2 polys = `3 * 16 = 48 B` each).
    /// Payload: `[start_var: u8, num_polys: u8, polys: num_polys*48 B]`.
    #[inline(never)]
    pub fn op_jagged_sumcheck_chunk(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::JaggedSumcheck)?;
        if payload.len() < 2 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let start_var = payload[0];
        let num_polys = payload[1] as usize;
        let log_m = self.jag_log_m as usize;
        if start_var != self.sc_var
            || num_polys == 0
            || (start_var as usize) + num_polys > log_m
        {
            return Err(VerifyError::BadChunkCursor);
        }
        if payload.len() != 2 + num_polys * 48 {
            return Err(VerifyError::InvalidPayloadLen);
        }

        for p_idx in 0..num_polys {
            let var = (start_var as usize) + p_idx;
            let off = 2 + p_idx * 48;
            let mut coeffs = [EF::ZERO; 3];
            for k in 0..3 {
                coeffs[k] = EF::try_from_le_bytes(&payload[off + k * 16..off + (k + 1) * 16])
                    .ok_or(VerifyError::NonCanonicalField)?;
            }
            if eval_univariate_zero_plus_one(&coeffs) != self.s_sc_expected {
                return Err(if var == 0 {
                    VerifyError::SumcheckClaimMismatch
                } else {
                    VerifyError::SumcheckRoundInconsistency
                });
            }
            self.challenger.observe_ef_slice(&coeffs);
            let alpha = self.challenger.sample_ef();
            let mut j = var;
            while j > 0 {
                self.point_b[j] = self.point_b[j - 1];
                j -= 1;
            }
            self.point_b[0] = alpha;
            self.s_sc_expected = eval_univariate_poly(&coeffs, alpha);
        }

        self.sc_var = ((start_var as usize) + num_polys) as u8;
        if (self.sc_var as usize) == log_m {
            self.s_aux_b = self.s_sc_expected; // jag_sc_final
            self.sc_var = 0;
            self.phase = Phase::JaggedEvalSumcheck as u8;
        }
        Ok(())
    }

    /// Op 9: Verify Jagged evaluation sumcheck (`2*(log_m + 1)` vars, degree-2 polys = `48 B` each).
    /// Payload: `[start_var: u8, num_polys: u8, has_jagged_eval: u8, _pad: u8, (opt jagged_eval: 16 B), polys: num_polys*48 B]`.
    #[inline(never)]
    pub fn op_jagged_eval_sumcheck_chunk(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::JaggedEvalSumcheck)?;
        if payload.len() < 4 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let start_var = payload[0];
        let num_polys = payload[1] as usize;
        let has_eval = payload[2];
        let num_vars = 2 * ((self.jag_log_m as usize) + 1);

        if start_var != self.sc_var
            || num_polys == 0
            || (start_var as usize) + num_polys > num_vars
            || num_vars > 60
        {
            return Err(VerifyError::BadChunkCursor);
        }

        let eval_hdr = if has_eval == 1 { 16 } else { 0 };
        if payload.len() != 4 + eval_hdr + num_polys * 48 {
            return Err(VerifyError::InvalidPayloadLen);
        }

        if start_var == 0 {
            if has_eval != 1 {
                return Err(VerifyError::BadChunkCursor);
            }
            let jagged_eval =
                EF::try_from_le_bytes(&payload[4..20]).ok_or(VerifyError::NonCanonicalField)?;
            self.challenger.observe_ef(jagged_eval);
            // Check `expected_eval * jagged_eval == sumcheck_proof.point_and_eval.1`!
            if self.s_aux_a * jagged_eval != self.s_aux_b {
                return Err(VerifyError::JaggedEvalProductMismatch);
            }
            self.s_aux_c = jagged_eval;
            self.s_sc_expected = jagged_eval;
        } else if has_eval != 0 {
            return Err(VerifyError::BadChunkCursor);
        }

        let base_off = 4 + eval_hdr;
        for p_idx in 0..num_polys {
            let var = (start_var as usize) + p_idx;
            let off = base_off + p_idx * 48;
            let mut coeffs = [EF::ZERO; 3];
            for k in 0..3 {
                coeffs[k] = EF::try_from_le_bytes(&payload[off + k * 16..off + (k + 1) * 16])
                    .ok_or(VerifyError::NonCanonicalField)?;
            }
            if eval_univariate_zero_plus_one(&coeffs) != self.s_sc_expected {
                return Err(if var == 0 {
                    VerifyError::SumcheckClaimMismatch
                } else {
                    VerifyError::SumcheckRoundInconsistency
                });
            }
            self.challenger.observe_ef_slice(&coeffs);
            let alpha = self.challenger.sample_ef();
            let mut j = var;
            while j > 0 {
                self.point_a[j] = self.point_a[j - 1];
                j -= 1;
            }
            self.point_a[0] = alpha;
            self.s_sc_expected = eval_univariate_poly(&coeffs, alpha);
        }

        self.sc_var = ((start_var as usize) + num_polys) as u8;
        if (self.sc_var as usize) == num_vars {
            self.s_aux_d = self.s_sc_expected; // jag_eval_final
            self.s_aux_e = EF::ZERO; // jag_eval_acc
            self.cursor_u16 = 0; // column cursor
            self.phase = Phase::JaggedEvalVerify as u8;
        }
        Ok(())
    }

    /// Op 10: Verify Jagged prefix-sum multilinear fold (chunkable by `max_cols`) + HR18
    /// `BranchingProgram::eval` on the final chunk!
    /// Payload: `[expected_start: u16, max_cols: u16]`.
    #[inline(never)]
    pub fn op_jagged_eval_verify_chunk(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::JaggedEvalVerify)?;
        if payload.len() != 4 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let expected_start = read_u16_le(payload, 0) as usize;
        let max_cols = read_u16_le(payload, 2) as usize;
        let start = self.cursor_u16 as usize;
        if expected_start != start {
            return Err(VerifyError::BadChunkCursor);
        }

        // Reconstruct `usize_prefix_sums` from the validated `jag_prep_rc/cc` + `jag_main_rc/cc`.
        let mut prefix_sums: Vec<usize> = Vec::with_capacity(384);
        let mut running = 0usize;
        for round in 0..2 {
            let (rc, cc) = if round == 0 {
                (&self.jag_prep_rc, &self.jag_prep_cc)
            } else {
                (&self.jag_main_rc, &self.jag_main_cc)
            };
            for t in 0..10 {
                let r = rc[t] as usize;
                let c = cc[t] as usize;
                for _ in 0..c {
                    prefix_sums.push(running);
                    running += r;
                }
            }
        }
        prefix_sums.push(running);

        let total_cols = prefix_sums.len() - 1;
        let dim = (self.jag_log_m as usize) + 1;
        let first_half = &self.point_a[0..dim];
        let second_half = &self.point_a[dim..2 * dim];

        // Dedicated `max_cols == 0` step runs `BranchingProgram::eval` on its own CU budget
        // once all column prefix sums have been accumulated!
        if max_cols == 0 {
            if start != total_cols {
                return Err(VerifyError::BadChunkCursor);
            }
            let bp = eval_branching_program(
                &self.zc_point[0..SHRINK_MAX_LOG_ROW_COUNT],
                &self.point_b[0..self.jag_log_m as usize],
                first_half,
                second_half,
            );
            if self.s_aux_e * bp != self.s_aux_d {
                return Err(VerifyError::JaggedEvalBranchingMismatch);
            }
            self.phase = Phase::BasefoldBatchEvals as u8;
            return Ok(());
        }

        if start >= total_cols {
            return Err(VerifyError::BadChunkCursor);
        }
        let end = (start + max_cols).min(total_cols);
        let num_col_vars = self.jag_num_col_vars as usize;
        let z_col = &self.jag_z_col[0..num_col_vars];

        let mut acc = self.s_aux_e;
        let mut prev_pair = (usize::MAX, usize::MAX);
        let mut prev_fl = EF::ZERO;

        for col in start..end {
            let t_cur = prefix_sums[col];
            let t_next = prefix_sums[col + 1];
            if t_next < t_cur {
                return Err(VerifyError::JaggedMonotonicityFailed);
            }
            let fl = if prev_pair == (t_cur, t_next) {
                prev_fl
            } else {
                let v = full_lagrange_eval_usize_be(t_cur, dim, first_half)
                    * full_lagrange_eval_usize_be(t_next, dim, second_half);
                prev_pair = (t_cur, t_next);
                prev_fl = v;
                v
            };
            let z_col_eq = full_lagrange_eval_usize_be(col, num_col_vars, z_col);
            acc += z_col_eq * fl;
        }
        self.s_aux_e = acc;
        self.cursor_u16 = end as u16;
        Ok(())
    }

    /// Op 11: Verify Stacked PCS `batch_evaluations`, check 5-bit BaseFold batch PoW witness,
    /// sample batching coefficients into `scratch_ef[0..64]`, and initialize BaseFold commit!
    /// Payload: `[batch_pow_witness: u32, batch_evals: (prep_cols + main_cols) * 16 B]`.
    #[inline(never)]
    pub fn op_basefold_batch_evals(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::BasefoldBatchEvals)?;
        let total_stacked = (self.bf_prep_cols as usize) + (self.bf_main_cols as usize);
        if payload.len() != 4 + total_stacked * 16 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let pow_witness = F::try_from_canonical_u32(read_u32_le(payload, 0))
            .ok_or(VerifyError::NonCanonicalField)?;

        let mut batch_evals = Vec::with_capacity(total_stacked);
        for i in 0..total_stacked {
            let ef = EF::try_from_le_bytes(&payload[4 + i * 16..4 + (i + 1) * 16])
                .ok_or(VerifyError::NonCanonicalField)?;
            batch_evals.push(ef);
        }

        // Split `jag_z_trace` (`point_b[0..log_m]`) into `(batch_point, stack_point)`.
        let log_m = self.jag_log_m as usize;
        if log_m < BASEFOLD_ROUNDS {
            return Err(VerifyError::JaggedBadShape);
        }
        let batch_dim = log_m - BASEFOLD_ROUNDS;
        let batch_point = &self.point_b[0..batch_dim];
        let stack_point = &self.point_b[batch_dim..log_m];

        // 1. `MultilinearPcsVerifier::verify_untrusted_evaluation` observes `evaluation_claim` first!
        self.challenger.observe_ef(self.s_aux_a);

        // 2. Check `stacked_mle(batch_point) == jag_expected_eval` (`slop-stacked/src/verifier.rs:90`).
        let expected_stacked = eval_mle_at_point(&batch_evals, batch_point);
        if expected_stacked != self.s_aux_a {
            return Err(VerifyError::StackedEvalMismatch);
        }

        // 2. Observe `batch_evaluations` (`verify_untrusted_evaluations` observes round 0 then round 1).
        self.challenger.observe_ef_slice(&batch_evals);

        // 3. Check 5-bit batch grinding witness.
        if !self
            .challenger
            .check_witness(BASEFOLD_BATCH_GRINDING_BITS, pow_witness)
        {
            return Err(VerifyError::BasefoldBatchPowFailed);
        }

        // 4. Sample `batching_point` & compute `batching_coeffs` -> store in `scratch_ef[0..64]`.
        let num_batch_vars = total_stacked.next_power_of_two().ilog2() as usize;
        let mut batch_pt = Vec::with_capacity(num_batch_vars);
        for _ in 0..num_batch_vars {
            batch_pt.push(self.challenger.sample_ef());
        }
        let coeffs = partial_lagrange_ef(&batch_pt);
        for i in 0..coeffs.len() {
            self.scratch_ef[i] = coeffs[i];
        }

        // 5. Compute batched evaluation claim.
        let mut eval_claim = EF::ZERO;
        for i in 0..total_stacked {
            eval_claim += batch_evals[i] * coeffs[i];
        }

        // 6. Reverse `stack_point` into `zc_point[0..19]` for BaseFold sumcheck rounds.
        for i in 0..BASEFOLD_ROUNDS {
            self.zc_point[i] = stack_point[BASEFOLD_ROUNDS - 1 - i];
        }

        // 7. Observe FRI rounds length (`19`, `basefold/verifier.rs:190`).
        self.challenger.observe_u32(BASEFOLD_ROUNDS as u32);

        self.s_sc_expected = eval_claim;
        self.sub_step = 0; // BaseFold round `0..19`
        self.phase = Phase::BasefoldCommit as u8;
        Ok(())
    }

    /// Op 12: Verify BaseFold sumcheck univariate messages & FRI commitments + Merkle metadata roots,
    /// check 22-bit PoW witness, and derive all 94 query indices & starting `x` values!
    /// Payload: `[start_round: u8, num_rounds: u8, has_tail: u8, _pad: u8, rounds: num_rounds * 96 B, (opt tail: 84 B)]`
    /// Each round entry (`96 B`): `poly[0] (16 B) | poly[1] (16 B) | fri_commit (32 B) | fri_merkle_root (32 B)`.
    /// Tail (`84 B`, required when `start_round + num_rounds == 19`):
    /// `final_poly (16 B) | pow_witness (4 B) | prep_merkle_root (32 B) | main_merkle_root (32 B)`.
    #[inline(never)]
    pub fn op_basefold_commit_chunk(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::BasefoldCommit)?;
        if payload.len() < 4 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let start_round = payload[0];
        let num_rounds = payload[1] as usize;
        let has_tail = payload[2];

        if start_round != self.sub_step
            || num_rounds == 0
            || (start_round as usize) + num_rounds > BASEFOLD_ROUNDS
        {
            return Err(VerifyError::BadChunkCursor);
        }
        let tail_bytes = if has_tail == 1 { 84 } else { 0 };
        if payload.len() != 4 + num_rounds * 96 + tail_bytes {
            return Err(VerifyError::InvalidPayloadLen);
        }

        for idx in 0..num_rounds {
            let r = (start_round as usize) + idx;
            let off = 4 + idx * 96;
            let p0 = EF::try_from_le_bytes(&payload[off..off + 16])
                .ok_or(VerifyError::NonCanonicalField)?;
            let p1 = EF::try_from_le_bytes(&payload[off + 16..off + 32])
                .ok_or(VerifyError::NonCanonicalField)?;
            let mut fri_commit = [0u8; 32];
            fri_commit.copy_from_slice(&payload[off + 32..off + 64]);
            let mut fri_root = [0u8; 32];
            fri_root.copy_from_slice(&payload[off + 64..off + 96]);

            // Verify TCS metadata commitment (`tree_height = 21 - r`, `width = 8` KoalaBear elements).
            let tree_height = (BASEFOLD_LOG_MAX_HEIGHT - 1 - r) as u32;
            let meta_hash = blake3_hash_u32_slice(&[tree_height, 8]);
            if blake3_compress(fri_root, meta_hash) != fri_commit {
                return Err(VerifyError::BasefoldFriCommitMismatch);
            }
            self.merkle_roots[2 + r] = fri_root;

            // Observe `poly` and `fri_commit`, sample `beta`.
            self.challenger.observe_ef(p0);
            self.challenger.observe_ef(p1);
            self.challenger.observe_digest(fri_commit);
            let beta = self.challenger.sample_ef();
            self.point_a[r] = beta;

            // Check BaseFold sumcheck consistency & fold!
            let pt = self.zc_point[r];
            let lhs = (EF::ONE - pt) * p0 + pt * p1;
            if lhs != self.s_sc_expected {
                return Err(VerifyError::BasefoldSumcheckMismatch);
            }
            self.s_sc_expected = p0 + beta * p1;
        }

        self.sub_step = ((start_round as usize) + num_rounds) as u8;
        if (self.sub_step as usize) < BASEFOLD_ROUNDS {
            if has_tail != 0 {
                return Err(VerifyError::BadChunkCursor);
            }
            return Ok(());
        }

        // Final round finished: process tail!
        if has_tail != 1 {
            return Err(VerifyError::BadChunkCursor);
        }
        let t_off = 4 + num_rounds * 96;
        let final_poly = EF::try_from_le_bytes(&payload[t_off..t_off + 16])
            .ok_or(VerifyError::NonCanonicalField)?;
        let pow_witness = F::try_from_canonical_u32(read_u32_le(payload, t_off + 16))
            .ok_or(VerifyError::NonCanonicalField)?;
        let mut prep_root = [0u8; 32];
        prep_root.copy_from_slice(&payload[t_off + 20..t_off + 52]);
        let mut main_root = [0u8; 32];
        main_root.copy_from_slice(&payload[t_off + 52..t_off + 84]);

        // 1. Check `final_poly == last_poly[0] + last_beta * last_poly[1]` (`s_sc_expected`).
        if final_poly != self.s_sc_expected {
            return Err(VerifyError::BasefoldFinalPolyMismatch);
        }

        // 2. Verify TCS metadata commitments for prep & main stacked polynomials.
        let prep_meta =
            blake3_hash_u32_slice(&[BASEFOLD_LOG_MAX_HEIGHT as u32, self.bf_prep_cols as u32]);
        if blake3_compress(prep_root, prep_meta) != self.merkle_roots[0] {
            return Err(VerifyError::BasefoldComponentCommitMismatch);
        }
        let main_meta =
            blake3_hash_u32_slice(&[BASEFOLD_LOG_MAX_HEIGHT as u32, self.bf_main_cols as u32]);
        if blake3_compress(main_root, main_meta) != self.merkle_roots[1] {
            return Err(VerifyError::BasefoldComponentCommitMismatch);
        }
        self.merkle_roots[0] = prep_root;
        self.merkle_roots[1] = main_root;

        // 3. Observe `final_poly` & check 22-bit PoW grinding witness!
        self.challenger.observe_ef(final_poly);
        if !self.challenger.check_witness(PQ_POW_BITS, pow_witness) {
            return Err(VerifyError::BasefoldPowFailed);
        }

        // 4. Derive all 94 query indices & initialize per-query state in `scratch_ef[64..252]`!
        let gen_max = F::two_adic_generator(BASEFOLD_LOG_MAX_HEIGHT);
        for q in 0..PQ_NUM_QUERIES {
            let q_idx = self.challenger.sample_bits(BASEFOLD_LOG_MAX_HEIGHT);
            let rev = reverse_bits_len(q_idx, BASEFOLD_LOG_MAX_HEIGHT) as u64;
            let x0 = gen_max.exp_u64(rev);
            self.scratch_ef[64 + q] = EF::ZERO;
            self.scratch_ef[158 + q] = EF {
                c: [
                    F::from_monty_raw(q_idx as u32),
                    F::from_monty_raw(q_idx as u32),
                    x0,
                    F::from_monty_raw(0), // stage = 0 (needs prep)
                ],
            };
        }

        self.s_aux_c = final_poly;
        self.bf_verified_queries = 0;
        self.phase = Phase::BasefoldQueries as u8;
        Ok(())
    }

    /// Op 13: Verify ONE component polynomial Blake3 Merkle opening (prep or main) for query `q_idx`.
    /// Payload: `[q_idx: u8, round_idx: u8, leaf_bytes: cols*4 B, path_bytes: 22*32 B]`.
    #[inline(never)]
    pub fn op_verify_component_query(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::BasefoldQueries)?;
        if payload.len() < 2 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let q = payload[0] as usize;
        let round_idx = payload[1] as usize;
        if q >= PQ_NUM_QUERIES || round_idx > 1 {
            return Err(VerifyError::QueryOutOfRange);
        }

        let meta = self.scratch_ef[158 + q];
        let stage = meta.c[3].value;
        if stage != round_idx as u32 {
            return Err(VerifyError::QueryWrongStage);
        }

        let cols = if round_idx == 0 {
            self.bf_prep_cols as usize
        } else {
            self.bf_main_cols as usize
        };
        let leaf_len = cols * 4;
        let path_len = BASEFOLD_LOG_MAX_HEIGHT * 32;
        if payload.len() != 2 + leaf_len + path_len {
            return Err(VerifyError::InvalidPayloadLen);
        }

        let leaf_bytes = &payload[2..2 + leaf_len];
        let path_bytes = &payload[2 + leaf_len..];

        // Validate every canonical KoalaBear u32 < P and accumulate into `folded_eval[q]`.
        let coeff_base = if round_idx == 0 {
            0
        } else {
            self.bf_prep_cols as usize
        };
        let mut acc = self.scratch_ef[64 + q];
        for j in 0..cols {
            let v = read_u32_le(leaf_bytes, j * 4);
            let f = F::try_from_canonical_u32(v).ok_or(VerifyError::NonCanonicalField)?;
            acc += self.scratch_ef[coeff_base + j].mul_base(f);
        }

        // Verify Blake3 leaf hash + 22-level Blake3 Merkle path!
        let leaf_digest = blake3_hash_canonical_u32_bytes(leaf_bytes);
        let init_idx = meta.c[0].value as usize;
        if !verify_merkle_path(
            leaf_digest,
            init_idx,
            path_bytes,
            BASEFOLD_LOG_MAX_HEIGHT,
            self.merkle_roots[round_idx],
        ) {
            return Err(VerifyError::MerkleVerifyFailed);
        }

        self.scratch_ef[64 + q] = acc;
        self.scratch_ef[158 + q].c[3] = F::from_monty_raw(stage + 1);
        Ok(())
    }

    /// Op 14: Verify `num_rounds` consecutive FRI query rounds for query `q_idx` (packed <=800 B/tx).
    /// Payload: `[q_idx: u8, num_rounds: u8, (for each round: opening_32B | path_(tree_h*32)B)]`.
    #[inline(never)]
    pub fn op_verify_fri_query_rounds(&mut self, payload: &[u8]) -> VResult {
        self.require_phase(Phase::BasefoldQueries)?;
        if payload.len() < 2 {
            return Err(VerifyError::InvalidPayloadLen);
        }
        let q = payload[0] as usize;
        let num_rounds = payload[1] as usize;
        if q >= PQ_NUM_QUERIES || num_rounds == 0 {
            return Err(VerifyError::QueryOutOfRange);
        }

        let meta = self.scratch_ef[158 + q];
        let mut cur_idx = meta.c[1].value as usize;
        let mut cur_x = meta.c[2];
        let mut stage = meta.c[3].value as usize;
        let mut folded_eval = self.scratch_ef[64 + q];

        if stage < 2 || stage + num_rounds > 2 + BASEFOLD_ROUNDS {
            return Err(VerifyError::QueryWrongStage);
        }

        let mut off = 2usize;
        for _ in 0..num_rounds {
            let r = stage - 2; // 0..19
            let tree_h = BASEFOLD_LOG_MAX_HEIGHT - 1 - r; // 21..3
            let need = 32 + tree_h * 32;
            if off + need > payload.len() {
                return Err(VerifyError::InvalidPayloadLen);
            }
            let open_bytes = &payload[off..off + 32];
            let path_bytes = &payload[off + 32..off + need];
            off += need;

            let e0 = EF::try_from_le_bytes(&open_bytes[0..16])
                .ok_or(VerifyError::NonCanonicalField)?;
            let e1 = EF::try_from_le_bytes(&open_bytes[16..32])
                .ok_or(VerifyError::NonCanonicalField)?;
            let evals = [e0, e1];

            // 1. Check consistency with current folded evaluation!
            if evals[cur_idx & 1] != folded_eval {
                return Err(VerifyError::FriQueryValueMismatch);
            }

            // 2. Fold `(e0, e1)` at `beta = point_a[r]` using `xs[sibling & 1] *= -1`.
            let mut xs = [cur_x, cur_x];
            xs[(cur_idx ^ 1) & 1] = -cur_x;
            let inv_dx = (xs[1] - xs[0])
                .try_inv()
                .ok_or(VerifyError::FriQueryValueMismatch)?;
            let beta = self.point_a[r];
            folded_eval = e0 + (beta - EF::from_base(xs[0])) * (e1 - e0).mul_base(inv_dx);

            // 3. Advance index & square `x`, then verify Blake3 Merkle opening at `cur_idx = index >> 1`!
            cur_idx >>= 1;
            cur_x = cur_x.square();

            let leaf_digest = blake3_hash_canonical_u32_bytes(open_bytes);
            if !verify_merkle_path(
                leaf_digest,
                cur_idx,
                path_bytes,
                tree_h,
                self.merkle_roots[2 + r],
            ) {
                return Err(VerifyError::MerkleVerifyFailed);
            }

            stage += 1;
        }

        if off != payload.len() {
            return Err(VerifyError::InvalidPayloadLen);
        }

        if stage == 2 + BASEFOLD_ROUNDS {
            if folded_eval != self.s_aux_c {
                return Err(VerifyError::FriQueryFinalPolyMismatch);
            }
            self.bf_verified_queries += 1;
        }

        self.scratch_ef[64 + q] = folded_eval;
        self.scratch_ef[158 + q].c[1] = F::from_monty_raw(cur_idx as u32);
        self.scratch_ef[158 + q].c[2] = cur_x;
        self.scratch_ef[158 + q].c[3] = F::from_monty_raw(stage as u32);
        Ok(())
    }

    /// Op 15: Assert all 94 queries reached stage 21 and mark session `Verified`.
    #[inline(never)]
    pub fn op_finalize(&mut self) -> VResult {
        self.require_phase(Phase::BasefoldQueries)?;
        if (self.bf_verified_queries as usize) != PQ_NUM_QUERIES {
            return Err(VerifyError::IncompleteQueries);
        }
        for q in 0..PQ_NUM_QUERIES {
            if self.scratch_ef[158 + q].c[3].value != (2 + BASEFOLD_ROUNDS) as u32 {
                return Err(VerifyError::IncompleteQueries);
            }
        }
        self.phase = Phase::Verified as u8;
        Ok(())
    }
}

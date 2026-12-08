#![cfg_attr(not(feature = "std"), no_std)]

//! On-chain Solana settlement checker for `zk-nanoda` SP1 proofs.
//!
//! Designed to be called directly inside the `leanqed.ai` Anchor program's
//! `settle_proof_zk` instruction right after cryptographic verification of the
//! SP1 proof (`sp1-solana::verify_proof` for Groth16 BN254 on Solana today, or
//! a future post-quantum STARK verifier syscall).
//!
//! # On-chain Anchor usage (with `sp1-solana`)
//! ```ignore
//! use sp1_solana::{verify_proof, GROTH16_VK_5_0_0_BYTES};
//! use zk_nanoda_solana_verifier::{verify_bounty_public_values, BountySettlementPolicy};
//!
//! // 1. Cryptographically verify the SP1 proof against the pinned `zk-nanoda-program` vkey hash.
//! verify_proof(
//!     &groth16_proof,
//!     &public_values_bytes,
//!     PINNED_ZK_NANODA_VKEY_HASH,
//!     GROTH16_VK_5_0_0_BYTES,
//! ).map_err(|_| ErrorCode::InvalidZkProof)?;
//!
//! // 2. Enforce canonical statement hash, bounty ID, solver pubkey (anti-front-running),
//! //    axiom policy, and constructive witness mode against the Bounty PDA.
//! let pv = verify_bounty_public_values(&public_values_bytes, &policy)
//!     .map_err(|_| ErrorCode::ZkPublicValuesMismatch)?;
//! ```

pub use zk_nanoda_shared::{
    ZkNanodaPublicValues, AXIOM_BIT_CLASSICAL_CHOICE, AXIOM_BIT_PROPEXT, AXIOM_BIT_QUOT_SOUND,
    MODE_STANDARD, MODE_WITNESS, PUBLIC_VALUES_LEN, STANDARD_AXIOMS_MASK, ZK_NANODA_ABI_VERSION,
};

/// Deterministic SP1 v6.10.0 verifying key hash (`vkey.bytes32()`) for the compiled
/// `zk-nanoda-program` 64-bit RISC-V ELF (`nanoda_lib v0.4.33` + SP1 SHA-256 precompile).
/// Pin this constant inside `qed_sol`'s `settle_proof_zk` instruction.
pub const PINNED_ZK_NANODA_VKEY_HASH: &str =
    "0x004b23a0fd535b73a8c32438787c27db91413a820eca0e7c879f962abc153f5d";

/// On-chain policy derived from the `Bounty` PDA and transaction signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BountySettlementPolicy {
    /// Expected `bounty_id` from the Anchor `Bounty` account.
    pub expected_bounty_id: u64,
    /// Expected 32-byte Solana pubkey of the claiming solver (`ctx.accounts.solver.key()`).
    pub expected_solver_pubkey: [u8; 32],
    /// Canonical `statement_kernel_hash` committed when the bounty was created
    /// (computed deterministically over `Statement.lean`'s transitive kernel closure).
    pub expected_statement_kernel_hash: [u8; 32],
    /// Expected mode (`MODE_STANDARD = 0` or `MODE_WITNESS = 1`).
    pub expected_mode: u8,
    /// Permitted subset of `STANDARD_AXIOMS_MASK` (e.g. `0b111` for standard Lean 4,
    /// or `0b000` to require a purely constructive 0-axiom proof).
    pub allowed_axioms_mask: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierError {
    InvalidLength,
    UnsupportedVersion,
    NonStandardAxiom,
    AxiomDisallowedByBounty,
    InvalidMode,
    ModeMismatch,
    ZeroDeclarsChecked,
    InvalidWitnessCommitment,
    BountyIdMismatch,
    SolverPubkeyMismatch,
    StatementKernelHashMismatch,
}

/// Decodes and validates the 146-byte `ZkNanodaPublicValues` committed by `zk-nanoda-program`
/// against the on-chain `BountySettlementPolicy`.
pub fn verify_bounty_public_values(
    public_values_bytes: &[u8],
    policy: &BountySettlementPolicy,
) -> Result<ZkNanodaPublicValues, VerifierError> {
    if public_values_bytes.len() != PUBLIC_VALUES_LEN {
        return Err(VerifierError::InvalidLength);
    }

    let pv = ZkNanodaPublicValues::from_bytes(public_values_bytes)
        .map_err(|_| VerifierError::InvalidLength)?;

    if pv.version != ZK_NANODA_ABI_VERSION {
        return Err(VerifierError::UnsupportedVersion);
    }
    if (pv.axioms_mask & !STANDARD_AXIOMS_MASK) != 0 {
        return Err(VerifierError::NonStandardAxiom);
    }
    if (pv.axioms_mask & !policy.allowed_axioms_mask) != 0 {
        return Err(VerifierError::AxiomDisallowedByBounty);
    }
    if pv.mode != MODE_STANDARD && pv.mode != MODE_WITNESS {
        return Err(VerifierError::InvalidMode);
    }
    if pv.mode != policy.expected_mode {
        return Err(VerifierError::ModeMismatch);
    }
    if pv.declars_checked == 0 {
        return Err(VerifierError::ZeroDeclarsChecked);
    }
    if pv.mode == MODE_WITNESS && pv.witness_kernel_hash == [0u8; 32] {
        return Err(VerifierError::InvalidWitnessCommitment);
    }
    if pv.mode == MODE_STANDARD && pv.witness_kernel_hash != [0u8; 32] {
        return Err(VerifierError::InvalidWitnessCommitment);
    }
    if pv.bounty_id != policy.expected_bounty_id {
        return Err(VerifierError::BountyIdMismatch);
    }
    if pv.solver_pubkey != policy.expected_solver_pubkey {
        return Err(VerifierError::SolverPubkeyMismatch);
    }
    if pv.statement_kernel_hash != policy.expected_statement_kernel_hash {
        return Err(VerifierError::StatementKernelHashMismatch);
    }

    Ok(pv)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pv() -> ZkNanodaPublicValues {
        ZkNanodaPublicValues {
            version: ZK_NANODA_ABI_VERSION,
            bounty_id: 8,
            solver_pubkey: [0xAA; 32],
            statement_kernel_hash: [0xBB; 32],
            proof_export_hash: [0xCC; 32],
            witness_kernel_hash: [0xDD; 32],
            declars_checked: 312,
            axioms_mask: AXIOM_BIT_PROPEXT,
            mode: MODE_WITNESS,
        }
    }

    fn sample_policy() -> BountySettlementPolicy {
        BountySettlementPolicy {
            expected_bounty_id: 8,
            expected_solver_pubkey: [0xAA; 32],
            expected_statement_kernel_hash: [0xBB; 32],
            expected_mode: MODE_WITNESS,
            allowed_axioms_mask: STANDARD_AXIOMS_MASK,
        }
    }

    #[test]
    fn accepts_valid_bounty_settlement() {
        let bytes = sample_pv().to_bytes();
        let verified = verify_bounty_public_values(&bytes, &sample_policy()).unwrap();
        assert_eq!(verified.bounty_id, 8);
        assert_eq!(verified.witness_kernel_hash, [0xDD; 32]);
    }

    #[test]
    fn rejects_frontrunning_solver_mismatch() {
        let bytes = sample_pv().to_bytes();
        let mut policy = sample_policy();
        policy.expected_solver_pubkey = [0x99; 32];
        assert_eq!(
            verify_bounty_public_values(&bytes, &policy),
            Err(VerifierError::SolverPubkeyMismatch)
        );
    }

    #[test]
    fn rejects_tampered_statement_hash() {
        let bytes = sample_pv().to_bytes();
        let mut policy = sample_policy();
        policy.expected_statement_kernel_hash = [0x01; 32];
        assert_eq!(
            verify_bounty_public_values(&bytes, &policy),
            Err(VerifierError::StatementKernelHashMismatch)
        );
    }

    #[test]
    fn rejects_disallowed_axiom_for_constructive_bounty() {
        let bytes = sample_pv().to_bytes();
        let mut policy = sample_policy();
        policy.allowed_axioms_mask = 0; // require 0 axioms
        assert_eq!(
            verify_bounty_public_values(&bytes, &policy),
            Err(VerifierError::AxiomDisallowedByBounty)
        );
    }

    #[test]
    fn verifies_real_sp1_cantor_theorem_public_values_vector() {
        // Real 146-byte public values committed by SP1 v6.10.0 Core STARK proof
        // for Cantor's Theorem (Lean 4.36.0 -> lean4export -> nanoda_lib v0.4.33).
        let hex_str = "010000000100000000000000fc5b1a2206d726b3596d6311105d5a19c55c193dfab156f48e2468186d9161cc63da401f0bbd0fac41c623180ab754fcf9afe9cf8e960ebf328d9036eb9d890c5120ee26d75a99f38d0cc19058435792fec699a21f390fd3b9a338131e528bbc00000000000000000000000000000000000000000000000000000000000000000f0000000000";
        let bytes: [u8; PUBLIC_VALUES_LEN] = (0..PUBLIC_VALUES_LEN)
            .map(|i| u8::from_str_radix(&hex_str[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
            .try_into()
            .unwrap();

        let solver_pubkey: [u8; 32] = [
            0xfc, 0x5b, 0x1a, 0x22, 0x06, 0xd7, 0x26, 0xb3, 0x59, 0x6d, 0x63, 0x11, 0x10, 0x5d,
            0x5a, 0x19, 0xc5, 0x5c, 0x19, 0x3d, 0xfa, 0xb1, 0x56, 0xf4, 0x8e, 0x24, 0x68, 0x18,
            0x6d, 0x91, 0x61, 0xcc,
        ];
        let cantor_statement_hash: [u8; 32] = [
            0x63, 0xda, 0x40, 0x1f, 0x0b, 0xbd, 0x0f, 0xac, 0x41, 0xc6, 0x23, 0x18, 0x0a, 0xb7,
            0x54, 0xfc, 0xf9, 0xaf, 0xe9, 0xcf, 0x8e, 0x96, 0x0e, 0xbf, 0x32, 0x8d, 0x90, 0x36,
            0xeb, 0x9d, 0x89, 0x0c,
        ];

        let policy = BountySettlementPolicy {
            expected_bounty_id: 1,
            expected_solver_pubkey: solver_pubkey,
            expected_statement_kernel_hash: cantor_statement_hash,
            expected_mode: MODE_STANDARD,
            allowed_axioms_mask: 0, // Cantor proof is purely constructive (0 axioms)
        };

        let pv = verify_bounty_public_values(&bytes, &policy).unwrap();
        assert_eq!(pv.declars_checked, 15);
        assert_eq!(pv.axioms_mask, 0);
        assert_eq!(pv.mode, MODE_STANDARD);
        assert_eq!(pv.statement_kernel_hash, cantor_statement_hash);
    }
}

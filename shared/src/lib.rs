#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Current binary ABI version for `ZkNanodaPublicValues`.
pub const ZK_NANODA_ABI_VERSION: u32 = 1;

/// Exact byte length of serialized `ZkNanodaPublicValues`.
/// Layout (little-endian):
/// - [0..4]     version: u32 (= 1)
/// - [4..12]    bounty_id: u64
/// - [12..44]   solver_pubkey: [u8; 32]
/// - [44..76]   statement_kernel_hash: [u8; 32]
/// - [76..108]  proof_export_hash: [u8; 32]
/// - [108..140] witness_kernel_hash: [u8; 32]
/// - [140..144] declars_checked: u32
/// - [144]      axioms_mask: u8
/// - [145]      mode: u8 (0 = Standard, 1 = Witness)
pub const PUBLIC_VALUES_LEN: usize = 146;

pub const AXIOM_BIT_PROPEXT: u8 = 1 << 0;
pub const AXIOM_BIT_CLASSICAL_CHOICE: u8 = 1 << 1;
pub const AXIOM_BIT_QUOT_SOUND: u8 = 1 << 2;
pub const STANDARD_AXIOMS_MASK: u8 =
    AXIOM_BIT_PROPEXT | AXIOM_BIT_CLASSICAL_CHOICE | AXIOM_BIT_QUOT_SOUND;

pub const MODE_STANDARD: u8 = 0;
pub const MODE_WITNESS: u8 = 1;

/// Private witness input supplied by the prover host into the SP1 zkVM guest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZkNanodaInput {
    /// Raw NDJSON v3.1.0 bytes produced by `lean4export`.
    pub export_ndjson: Vec<u8>,
    /// Fully qualified Lean 4 declaration name of the bounty target
    /// (e.g. `"Problem.Target"` or `"Problem.Verify"`).
    pub target_name: String,
    /// Fully qualified Lean 4 declaration name of the solver's theorem
    /// (e.g. `"Submission.solution"`).
    pub solution_name: String,
    /// Optional constructive witness definition name (e.g. `"Submission.witness"`).
    /// When `Some`, the guest verifies `solution : target witness` AND requires
    /// the witness to be a 0-axiom computable `Definition`.
    pub witness_name: Option<String>,
    /// On-chain bounty identifier bound into the proof's public values.
    pub bounty_id: u64,
    /// 32-byte Solana Ed25519 pubkey of the solver bound into the proof
    /// (prevents front-running / mempool theft of the proof).
    pub solver_pubkey: [u8; 32],
}

/// Canonical 146-byte public values committed by the SP1 zkVM guest and verified on Solana.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZkNanodaPublicValues {
    pub version: u32,
    pub bounty_id: u64,
    pub solver_pubkey: [u8; 32],
    pub statement_kernel_hash: [u8; 32],
    pub proof_export_hash: [u8; 32],
    pub witness_kernel_hash: [u8; 32],
    pub declars_checked: u32,
    pub axioms_mask: u8,
    pub mode: u8,
}

impl ZkNanodaPublicValues {
    pub fn to_bytes(&self) -> [u8; PUBLIC_VALUES_LEN] {
        let mut out = [0u8; PUBLIC_VALUES_LEN];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..12].copy_from_slice(&self.bounty_id.to_le_bytes());
        out[12..44].copy_from_slice(&self.solver_pubkey);
        out[44..76].copy_from_slice(&self.statement_kernel_hash);
        out[76..108].copy_from_slice(&self.proof_export_hash);
        out[108..140].copy_from_slice(&self.witness_kernel_hash);
        out[140..144].copy_from_slice(&self.declars_checked.to_le_bytes());
        out[144] = self.axioms_mask;
        out[145] = self.mode;
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != PUBLIC_VALUES_LEN {
            return Err("invalid ZkNanodaPublicValues byte length (expected 146)");
        }
        let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let bounty_id = u64::from_le_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        let mut solver_pubkey = [0u8; 32];
        solver_pubkey.copy_from_slice(&bytes[12..44]);
        let mut statement_kernel_hash = [0u8; 32];
        statement_kernel_hash.copy_from_slice(&bytes[44..76]);
        let mut proof_export_hash = [0u8; 32];
        proof_export_hash.copy_from_slice(&bytes[76..108]);
        let mut witness_kernel_hash = [0u8; 32];
        witness_kernel_hash.copy_from_slice(&bytes[108..140]);
        let declars_checked = u32::from_le_bytes([bytes[140], bytes[141], bytes[142], bytes[143]]);
        let axioms_mask = bytes[144];
        let mode = bytes[145];
        Ok(Self {
            version,
            bounty_id,
            solver_pubkey,
            statement_kernel_hash,
            proof_export_hash,
            witness_kernel_hash,
            declars_checked,
            axioms_mask,
            mode,
        })
    }

    /// Validates structural invariants of the decoded public values.
    pub fn validate_invariants(&self) -> Result<(), &'static str> {
        if self.version != ZK_NANODA_ABI_VERSION {
            return Err("unsupported zk-nanoda ABI version");
        }
        if (self.axioms_mask & !STANDARD_AXIOMS_MASK) != 0 {
            return Err("non-standard axiom bit set in axioms_mask");
        }
        if self.mode != MODE_STANDARD && self.mode != MODE_WITNESS {
            return Err("invalid verification mode");
        }
        if self.declars_checked == 0 {
            return Err("declars_checked must be > 0");
        }
        if self.mode == MODE_WITNESS && self.witness_kernel_hash == [0u8; 32] {
            return Err("witness mode requires non-zero witness_kernel_hash");
        }
        if self.mode == MODE_STANDARD && self.witness_kernel_hash != [0u8; 32] {
            return Err("standard mode must have zero witness_kernel_hash");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_public_values_146_bytes() {
        let pv = ZkNanodaPublicValues {
            version: ZK_NANODA_ABI_VERSION,
            bounty_id: 8,
            solver_pubkey: [0x11; 32],
            statement_kernel_hash: [0x22; 32],
            proof_export_hash: [0x33; 32],
            witness_kernel_hash: [0x44; 32],
            declars_checked: 263,
            axioms_mask: AXIOM_BIT_PROPEXT | AXIOM_BIT_QUOT_SOUND,
            mode: MODE_WITNESS,
        };
        let bytes = pv.to_bytes();
        assert_eq!(bytes.len(), PUBLIC_VALUES_LEN);
        let decoded = ZkNanodaPublicValues::from_bytes(&bytes).unwrap();
        assert_eq!(pv, decoded);
        decoded.validate_invariants().unwrap();
    }

    #[test]
    fn rejects_non_standard_axioms_and_bad_len() {
        assert!(ZkNanodaPublicValues::from_bytes(&[0u8; 10]).is_err());
        let bad = ZkNanodaPublicValues {
            version: ZK_NANODA_ABI_VERSION,
            bounty_id: 1,
            solver_pubkey: [1; 32],
            statement_kernel_hash: [2; 32],
            proof_export_hash: [3; 32],
            witness_kernel_hash: [0; 32],
            declars_checked: 10,
            axioms_mask: 0x08,
            mode: MODE_STANDARD,
        };
        assert!(bad.validate_invariants().is_err());
    }
}

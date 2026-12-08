//! Zero-curve, Post-Quantum Blake3 STARK verifier (`no_std`, Solana SBF compatible)
//! for SP1 v6.10.0 `zk-nanoda` Lean 4 proofs.
//!
//! Cryptographic primitives:
//! - Field: KoalaBear (`p = 2^31 - 2^24 + 1`) + degree-4 extension (`X^4 - 3`, ~124-bit soundness)
//! - Merkle Tree & Fiat-Shamir: pure 256-bit Blake3 (`sol_blake3` native syscall on Solana)
//! - Public Values Commitment: SHA-256 (`sol_sha256` on Solana) + 22 KoalaBear Poseidon2 perms
//! - Zero elliptic curves, zero BN254, zero pairings, zero trusted setup.

#![no_std]
#![allow(unexpected_cfgs)]

extern crate alloc;

pub mod air_eval;
pub mod blake3_fs;
pub mod branching;
pub mod field;
pub mod poseidon2_kb;
pub mod session;
pub mod shrink_spec;

pub use session::{Phase, PqSession, VerifyError, PQ_SESSION_MAGIC, PQ_SESSION_SIZE};

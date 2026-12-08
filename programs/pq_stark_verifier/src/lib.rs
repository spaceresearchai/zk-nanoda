//! Zero-curve, Post-Quantum Blake3 STARK verifier program for Solana SBF.
//!
//! Verifies SP1 v6.10.0 `zk-nanoda` Lean 4 proofs completely on-chain using ONLY:
//! - KoalaBear (`p = 2^31 - 2^24 + 1`) + degree-4 extension (`X^4 - 3`, ~124-bit soundness)
//! - Native `sol_blake3` syscall for all Merkle trees (94 queries × 21 layers) & Fiat-Shamir
//! - Native `sol_sha256` syscall for the 146-byte `ZkNanodaPublicValues` commitment
//! - Zero BN254, zero `alt_bn128`, zero elliptic curves, zero pairings, zero trusted setup.

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_program,
    sysvar::Sysvar,
};
use zk_nanoda_pq_verifier::{
    shrink_spec::{PQ_NUM_QUERIES, PQ_VK_HASH, ZK_NANODA_SP1_VK_KOALABEAR},
    PqSession, VerifyError, PQ_SESSION_MAGIC, PQ_SESSION_SIZE,
};

#[cfg(all(target_os = "solana", feature = "custom-panic"))]
#[no_mangle]
fn custom_panic(_info: &core::panic::PanicInfo<'_>) {
    solana_program::log::sol_log("pq panic");
}

/// Zero-bincode `SystemProgram::CreateAccount` (52-byte canonical wire format).
#[inline]
fn create_account_ix(
    payer: &Pubkey,
    new_account: &Pubkey,
    lamports: u64,
    space: u64,
    owner: &Pubkey,
) -> Instruction {
    let mut data = [0u8; 52];
    data[0..4].copy_from_slice(&0u32.to_le_bytes()); // CreateAccount = 0
    data[4..12].copy_from_slice(&lamports.to_le_bytes());
    data[12..20].copy_from_slice(&space.to_le_bytes());
    data[20..52].copy_from_slice(owner.as_ref());
    Instruction {
        program_id: system_program::ID,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*new_account, true),
        ],
        data: data.to_vec(),
    }
}

pub const PQ_RECEIPT_MAGIC: [u8; 8] = *b"PQRCPT01";
pub const PQ_RECEIPT_SIZE: usize = 256;

pub const OP_INIT: u8 = 0;
pub const OP_SET_REC_PVS: u8 = 1;
pub const OP_GKR_OUTPUT: u8 = 2;
pub const OP_GKR_SUMCHECK: u8 = 3;
pub const OP_GKR_FINAL_CHIP: u8 = 4;
pub const OP_ZC_SUMCHECK: u8 = 5;
pub const OP_ZC_CHIP: u8 = 6;
pub const OP_JAGGED_INIT: u8 = 7;
pub const OP_JAGGED_SUMCHECK: u8 = 8;
pub const OP_JAGGED_EVAL_SC: u8 = 9;
pub const OP_JAGGED_EVAL_VERIFY: u8 = 10;
pub const OP_BF_BATCH_EVALS: u8 = 11;
pub const OP_BF_COMMIT: u8 = 12;
pub const OP_BF_COMPONENT_Q: u8 = 13;
pub const OP_BF_FRI_Q: u8 = 14;
pub const OP_FINALIZE: u8 = 15;
pub const OP_CLOSE_SESSION: u8 = 16;

entrypoint!(process_instruction);

#[inline]
fn map_err(e: VerifyError) -> ProgramError {
    ProgramError::Custom(0x5051_0000 | (e as u32))
}

#[inline]
fn rent_min_balance(space: usize) -> Result<u64, ProgramError> {
    let rent = Rent::get()?;
    // IEEE-754 bit check avoids f64 soft-float (__muldf3 / __floatundidf) in SBF:
    // 1.0_f64 = 0x3ff0_0000_0000_0000 (Mainnet), 2.0_f64 = 0x4000_0000_0000_0000 (classic).
    let mult: u64 = match rent.exemption_threshold.to_bits() {
        0x3ff0_0000_0000_0000 => 1,
        0x4000_0000_0000_0000 => 2,
        _ => 2,
    };
    Ok((space as u64 + 128) * rent.lamports_per_byte_year * mult)
}

/// Zero-copy mutable view of `PqSession` inside a Solana account's data buffer
/// (zero stack copy of the ~8.6 KB state!).
#[inline]
fn session_mut(data: &mut [u8]) -> Result<&mut PqSession, ProgramError> {
    if data.len() != PQ_SESSION_SIZE {
        return Err(ProgramError::InvalidAccountData);
    }
    let ptr = data.as_mut_ptr();
    if (ptr as usize) % core::mem::align_of::<PqSession>() != 0 {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(unsafe { &mut *(ptr as *mut PqSession) })
}

fn close_account_to_payer(session_ai: &AccountInfo, payer_ai: &AccountInfo) -> ProgramResult {
    {
        let mut data = session_ai.try_borrow_mut_data()?;
        data.fill(0);
    }
    let lamports = session_ai.lamports();
    **session_ai.try_borrow_mut_lamports()? = 0;
    **payer_ai.try_borrow_mut_lamports()? = payer_ai
        .lamports()
        .checked_add(lamports)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    Ok(())
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let op = instruction_data[0];
    let payload = &instruction_data[1..];

    match op {
        OP_INIT => {
            // Accounts: [payer (signer, mut), session_pda (mut), system_program]
            // Payload:  [session_id (32 B), init_payload (210 B)] = 242 B
            if payload.len() != 242 {
                return Err(ProgramError::InvalidInstructionData);
            }
            let iter = &mut accounts.iter();
            let payer = next_account_info(iter)?;
            let session_ai = next_account_info(iter)?;
            let system_prog = next_account_info(iter)?;
            if !payer.is_signer {
                return Err(ProgramError::MissingRequiredSignature);
            }
            let mut session_id = [0u8; 32];
            session_id.copy_from_slice(&payload[0..32]);
            let (expected_pda, bump) = Pubkey::find_program_address(
                &[b"pq_session", payer.key.as_ref(), &session_id],
                program_id,
            );
            if *session_ai.key != expected_pda {
                return Err(ProgramError::InvalidSeeds);
            }

            let rent = rent_min_balance(PQ_SESSION_SIZE)?;
            invoke_signed(
                &create_account_ix(
                    payer.key,
                    session_ai.key,
                    rent,
                    PQ_SESSION_SIZE as u64,
                    program_id,
                ),
                &[payer.clone(), session_ai.clone(), system_prog.clone()],
                &[&[b"pq_session", payer.key.as_ref(), &session_id, &[bump]]],
            )?;

            let mut data = session_ai.try_borrow_mut_data()?;
            let sess = session_mut(&mut data)?;
            sess.op_init(payer.key.to_bytes(), session_id, &payload[32..])
                .map_err(map_err)?;
            Ok(())
        }

        OP_SET_REC_PVS..=OP_BF_FRI_Q => {
            // Accounts: [payer (signer), session_pda (mut)]
            let iter = &mut accounts.iter();
            let payer = next_account_info(iter)?;
            let session_ai = next_account_info(iter)?;
            if !payer.is_signer {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if session_ai.owner != program_id {
                return Err(ProgramError::IncorrectProgramId);
            }

            let mut data = session_ai.try_borrow_mut_data()?;
            let sess = session_mut(&mut data)?;
            if sess.magic != PQ_SESSION_MAGIC || sess.payer != payer.key.to_bytes() {
                return Err(ProgramError::IllegalOwner);
            }

            let res = match op {
                OP_SET_REC_PVS => sess.op_set_rec_pvs(payload),
                OP_GKR_OUTPUT => sess.op_gkr_output_chunk(payload),
                OP_GKR_SUMCHECK => sess.op_gkr_sumcheck_chunk(payload),
                OP_GKR_FINAL_CHIP => sess.op_gkr_final_chip_chunk(payload),
                OP_ZC_SUMCHECK => sess.op_zerocheck_sumcheck_chunk(payload),
                OP_ZC_CHIP => sess.op_zerocheck_chip_chunk(payload),
                OP_JAGGED_INIT => sess.op_jagged_init(payload),
                OP_JAGGED_SUMCHECK => sess.op_jagged_sumcheck_chunk(payload),
                OP_JAGGED_EVAL_SC => sess.op_jagged_eval_sumcheck_chunk(payload),
                OP_JAGGED_EVAL_VERIFY => sess.op_jagged_eval_verify_chunk(payload),
                OP_BF_BATCH_EVALS => sess.op_basefold_batch_evals(payload),
                OP_BF_COMMIT => sess.op_basefold_commit_chunk(payload),
                OP_BF_COMPONENT_Q => sess.op_verify_component_query(payload),
                OP_BF_FRI_Q => sess.op_verify_fri_query_rounds(payload),
                _ => Err(VerifyError::WrongPhase),
            };
            res.map_err(map_err)
        }

        OP_FINALIZE => {
            // Accounts: [payer (signer, mut), session_pda (mut), receipt_pda (mut), system_program]
            let iter = &mut accounts.iter();
            let payer = next_account_info(iter)?;
            let session_ai = next_account_info(iter)?;
            let receipt_ai = next_account_info(iter)?;
            let system_prog = next_account_info(iter)?;
            if !payer.is_signer {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if session_ai.owner != program_id {
                return Err(ProgramError::IncorrectProgramId);
            }

            let pv146 = {
                let mut data = session_ai.try_borrow_mut_data()?;
                let sess = session_mut(&mut data)?;
                if sess.magic != PQ_SESSION_MAGIC || sess.payer != payer.key.to_bytes() {
                    return Err(ProgramError::IllegalOwner);
                }
                sess.op_finalize().map_err(map_err)?;
                sess.public_values_146
            };

            let bounty_id_le = &pv146[4..12];
            let stmt_hash = &pv146[44..76];
            let (expected_receipt, bump) = Pubkey::find_program_address(
                &[b"pq_receipt", stmt_hash, bounty_id_le],
                program_id,
            );
            if *receipt_ai.key != expected_receipt {
                return Err(ProgramError::InvalidSeeds);
            }

            if receipt_ai.lamports() == 0 {
                let rent = rent_min_balance(PQ_RECEIPT_SIZE)?;
                invoke_signed(
                    &create_account_ix(
                        payer.key,
                        receipt_ai.key,
                        rent,
                        PQ_RECEIPT_SIZE as u64,
                        program_id,
                    ),
                    &[payer.clone(), receipt_ai.clone(), system_prog.clone()],
                    &[&[b"pq_receipt", stmt_hash, bounty_id_le, &[bump]]],
                )?;
            } else if receipt_ai.owner != program_id || receipt_ai.data_len() != PQ_RECEIPT_SIZE {
                return Err(ProgramError::InvalidAccountData);
            }

            let clock = Clock::get()?;
            {
                let mut rdata = receipt_ai.try_borrow_mut_data()?;
                rdata.fill(0);
                rdata[0..8].copy_from_slice(&PQ_RECEIPT_MAGIC);
                rdata[8..12].copy_from_slice(&pv146[0..4]); // version = 1
                rdata[12..20].copy_from_slice(&pv146[4..12]); // bounty_id
                rdata[20..52].copy_from_slice(&pv146[12..44]); // solver_pubkey
                rdata[52..84].copy_from_slice(&pv146[44..76]); // statement_kernel_hash
                rdata[84..116].copy_from_slice(&pv146[76..108]); // proof_export_hash
                rdata[116..148].copy_from_slice(&pv146[108..140]); // witness_kernel_hash
                rdata[148..152].copy_from_slice(&pv146[140..144]); // declars_checked
                rdata[152] = pv146[144]; // axioms_mask
                rdata[153] = pv146[145]; // mode
                rdata[154..156].copy_from_slice(&(PQ_NUM_QUERIES as u16).to_le_bytes());
                rdata[156..188].copy_from_slice(&PQ_VK_HASH);
                for i in 0..8 {
                    rdata[188 + i * 4..192 + i * 4]
                        .copy_from_slice(&ZK_NANODA_SP1_VK_KOALABEAR[i].to_le_bytes());
                }
                rdata[220..228].copy_from_slice(&clock.slot.to_le_bytes());
                rdata[228..236].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
            }

            // Refund 100% of temporary session PDA rent back to payer!
            close_account_to_payer(session_ai, payer)?;
            solana_program::log::sol_log("PQ-BLAKE3 STARK VERIFIED (ZERO CURVES, 94 QUERIES)");
            Ok(())
        }

        OP_CLOSE_SESSION => {
            // Accounts: [payer (signer, mut), session_pda (mut)]
            let iter = &mut accounts.iter();
            let payer = next_account_info(iter)?;
            let session_ai = next_account_info(iter)?;
            if !payer.is_signer {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if session_ai.owner != program_id {
                return Err(ProgramError::IncorrectProgramId);
            }
            {
                let mut data = session_ai.try_borrow_mut_data()?;
                let sess = session_mut(&mut data)?;
                if sess.magic != PQ_SESSION_MAGIC || sess.payer != payer.key.to_bytes() {
                    return Err(ProgramError::IllegalOwner);
                }
            }
            close_account_to_payer(session_ai, payer)
        }

        _ => Err(ProgramError::InvalidInstructionData),
    }
}

//! Compact `no_std` evaluator for auto-generated zero-pointer flat `ShrinkAir`
//! constraint DAGs (`u32`-packed ops) and LogUp interaction linear combinations.

use alloc::vec;
use alloc::vec::Vec;

use crate::field::{EF, F};
use crate::shrink_spec::{
    ChipSpec, InteractionSpec, LinCombo, CONSTRAINT_REGS, DAG_CONSTS, DAG_OPS, LIN_COMBOS,
    LIN_TERMS, NUM_PV_ELMS_TO_HASH,
};

/// Evaluates all constraints of `chip` at `(prep, main)` with public values digest
/// (`rec_pvs[175..183]`), accumulating with Horner's rule (`acc = acc * alpha + c_i`)
/// exactly matching `sp1_hypercube::VerifierConstraintFolder`.
#[inline(never)]
pub fn eval_chip_constraints(
    chip: &ChipSpec,
    prep: &[EF],
    main: &[EF],
    rec_digest: &[F; 8],
    alpha: EF,
) -> EF {
    let cregs = &CONSTRAINT_REGS[chip.cregs_start as usize..(chip.cregs_start + chip.cregs_len) as usize];
    if cregs.is_empty() {
        return EF::ZERO;
    }
    let ops = &DAG_OPS[chip.ops_start as usize..(chip.ops_start + chip.ops_len) as usize];
    let mut regs: Vec<EF> = vec![EF::ZERO; chip.num_slots as usize];
    for &packed in ops {
        let op = packed >> 29;
        let dst = ((packed >> 21) & 0xff) as usize;
        let a = ((packed >> 11) & 0x3ff) as usize;
        let b = (packed & 0x7ff) as usize;
        let val = match op {
            0 => EF::from_canonical_u32(DAG_CONSTS[a]),
            1 => prep[a],
            2 => main[a],
            3 => {
                // Verified statically: ShrinkAir only reads `rec_pvs.digest` at indices 175..183.
                if a >= NUM_PV_ELMS_TO_HASH && a < NUM_PV_ELMS_TO_HASH + 8 {
                    EF::from_base(rec_digest[a - NUM_PV_ELMS_TO_HASH])
                } else {
                    EF::ZERO
                }
            }
            4 => regs[a] + regs[b],
            5 => regs[a] - regs[b],
            6 => -regs[a],
            7 => regs[a] * regs[b],
            _ => EF::ZERO,
        };
        regs[dst] = val;
    }

    let mut acc = EF::ZERO;
    for &reg_idx in cregs {
        acc = acc * alpha + regs[reg_idx as usize];
    }
    acc
}

/// Evaluates the padded-row adjustment (`prep = 0`, `main = 0`) using base-field `F` ops
/// for all intermediate DAG nodes (~4x fewer operations than `EF`!).
#[inline(never)]
pub fn eval_chip_padded_adjustment(
    chip: &ChipSpec,
    rec_digest: &[F; 8],
    alpha: EF,
) -> EF {
    let cregs = &CONSTRAINT_REGS[chip.cregs_start as usize..(chip.cregs_start + chip.cregs_len) as usize];
    if cregs.is_empty() {
        return EF::ZERO;
    }
    let ops = &DAG_OPS[chip.ops_start as usize..(chip.ops_start + chip.ops_len) as usize];
    let mut regs: Vec<F> = vec![F::ZERO; chip.num_slots as usize];
    for &packed in ops {
        let op = packed >> 29;
        let dst = ((packed >> 21) & 0xff) as usize;
        let a = ((packed >> 11) & 0x3ff) as usize;
        let b = (packed & 0x7ff) as usize;
        let val = match op {
            0 => F::from_canonical_u32(DAG_CONSTS[a]),
            1 | 2 => F::ZERO,
            3 => {
                if a >= NUM_PV_ELMS_TO_HASH && a < NUM_PV_ELMS_TO_HASH + 8 {
                    rec_digest[a - NUM_PV_ELMS_TO_HASH]
                } else {
                    F::ZERO
                }
            }
            4 => regs[a] + regs[b],
            5 => regs[a] - regs[b],
            6 => -regs[a],
            7 => regs[a] * regs[b],
            _ => F::ZERO,
        };
        regs[dst] = val;
    }

    let mut acc = EF::ZERO;
    for &reg_idx in cregs {
        acc = acc * alpha + EF::from_base(regs[reg_idx as usize]);
    }
    acc
}

#[inline(never)]
fn eval_lin_combo(lc: &LinCombo, prep: &[EF], main: &[EF]) -> EF {
    let mut acc = EF::from_canonical_u32(lc.constant);
    let terms = &LIN_TERMS[lc.terms_start as usize..(lc.terms_start + lc.terms_len) as usize];
    for t in terms {
        let v = if t.is_prep != 0 {
            prep[t.col as usize]
        } else {
            main[t.col as usize]
        };
        if t.weight == 1 {
            acc += v;
        } else {
            acc += v.mul_base(F::from_canonical_u32(t.weight));
        }
    }
    acc
}

/// Evaluates an `InteractionSpec` at `(prep, main)` returning `(multiplicity, fingerprint)`,
/// matching `sp1_hypercube::Interaction::eval`.
#[inline(never)]
pub fn eval_interaction(
    inter: &InteractionSpec,
    prep: &[EF],
    main: &[EF],
    alpha: EF,
    betas: &[EF],
) -> (EF, EF) {
    let mult = eval_lin_combo(&LIN_COMBOS[inter.mult_idx as usize], prep, main);
    let mut fp = alpha + betas[0].mul_base(F::from_canonical_u32(inter.kind as u32));
    let vals = &LIN_COMBOS[inter.vals_start as usize..inter.vals_start as usize + inter.vals_len as usize];
    for (idx, val_lc) in vals.iter().enumerate() {
        let v = eval_lin_combo(val_lc, prep, main);
        fp += v * betas[idx + 1];
    }
    (mult, fp)
}

/// Evaluates an `InteractionSpec` on the all-zero padding row.
#[inline(never)]
pub fn eval_interaction_padding(
    inter: &InteractionSpec,
    alpha: EF,
    betas: &[EF],
) -> (EF, EF) {
    let mult = EF::from_canonical_u32(LIN_COMBOS[inter.mult_idx as usize].constant);
    let mut fp = alpha + betas[0].mul_base(F::from_canonical_u32(inter.kind as u32));
    let vals = &LIN_COMBOS[inter.vals_start as usize..inter.vals_start as usize + inter.vals_len as usize];
    for (idx, val_lc) in vals.iter().enumerate() {
        if val_lc.constant != 0 {
            fp += betas[idx + 1].mul_base(F::from_canonical_u32(val_lc.constant));
        }
    }
    (mult, fp)
}

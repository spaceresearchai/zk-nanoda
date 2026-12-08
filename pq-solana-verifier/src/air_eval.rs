//! Compact `no_std` evaluator for auto-generated `ShrinkAir` constraint DAGs and
//! LogUp interaction linear combinations.

use alloc::vec;
use alloc::vec::Vec;

use crate::field::{EF, F};
use crate::shrink_spec::{ChipSpec, InteractionSpec, LinCombo, NUM_PV_ELMS_TO_HASH};

/// Evaluates all constraints of `chip` at `(prep, main)` with public values digest
/// (`rec_pvs[175..183]`), accumulating with Horner's rule (`acc = acc * alpha + c_i`)
/// exactly matching `sp1_hypercube::VerifierConstraintFolder`.
pub fn eval_chip_constraints(
    chip: &ChipSpec,
    prep: &[EF],
    main: &[EF],
    rec_digest: &[F; 8],
    alpha: EF,
) -> EF {
    if chip.constraint_regs.is_empty() {
        return EF::ZERO;
    }
    let mut regs: Vec<EF> = vec![EF::ZERO; chip.num_slots];
    for &packed in chip.ops {
        let op = packed >> 60;
        let dst = ((packed >> 44) & 0xffff) as usize;
        let val = match op {
            0 => EF::from_canonical_u32((packed & 0xffff_ffff) as u32),
            1 => prep[(packed & 0xffff) as usize],
            2 => main[(packed & 0xffff) as usize],
            3 => {
                let pv_idx = (packed & 0xffff) as usize;
                // Verified statically: ShrinkAir only reads `rec_pvs.digest` at indices 175..183.
                if pv_idx >= NUM_PV_ELMS_TO_HASH && pv_idx < NUM_PV_ELMS_TO_HASH + 8 {
                    EF::from_base(rec_digest[pv_idx - NUM_PV_ELMS_TO_HASH])
                } else {
                    EF::ZERO
                }
            }
            4 => regs[(packed & 0xffff) as usize] + regs[((packed >> 16) & 0xffff) as usize],
            5 => regs[(packed & 0xffff) as usize] - regs[((packed >> 16) & 0xffff) as usize],
            6 => -regs[(packed & 0xffff) as usize],
            7 => regs[(packed & 0xffff) as usize] * regs[((packed >> 16) & 0xffff) as usize],
            _ => EF::ZERO,
        };
        regs[dst] = val;
    }

    let mut acc = EF::ZERO;
    for &reg_idx in chip.constraint_regs {
        acc = acc * alpha + regs[reg_idx as usize];
    }
    acc
}

/// Evaluates the padded-row adjustment (`prep = 0`, `main = 0`) using base-field `F` ops
/// for all intermediate DAG nodes (~4x fewer operations than `EF`!).
pub fn eval_chip_padded_adjustment(
    chip: &ChipSpec,
    rec_digest: &[F; 8],
    alpha: EF,
) -> EF {
    if chip.constraint_regs.is_empty() {
        return EF::ZERO;
    }
    let mut regs: Vec<F> = vec![F::ZERO; chip.num_slots];
    for &packed in chip.ops {
        let op = packed >> 60;
        let dst = ((packed >> 44) & 0xffff) as usize;
        let val = match op {
            0 => F::from_canonical_u32((packed & 0xffff_ffff) as u32),
            1 | 2 => F::ZERO,
            3 => {
                let pv_idx = (packed & 0xffff) as usize;
                if pv_idx >= NUM_PV_ELMS_TO_HASH && pv_idx < NUM_PV_ELMS_TO_HASH + 8 {
                    rec_digest[pv_idx - NUM_PV_ELMS_TO_HASH]
                } else {
                    F::ZERO
                }
            }
            4 => regs[(packed & 0xffff) as usize] + regs[((packed >> 16) & 0xffff) as usize],
            5 => regs[(packed & 0xffff) as usize] - regs[((packed >> 16) & 0xffff) as usize],
            6 => -regs[(packed & 0xffff) as usize],
            7 => regs[(packed & 0xffff) as usize] * regs[((packed >> 16) & 0xffff) as usize],
            _ => F::ZERO,
        };
        regs[dst] = val;
    }

    let mut acc = EF::ZERO;
    for &reg_idx in chip.constraint_regs {
        acc = acc * alpha + EF::from_base(regs[reg_idx as usize]);
    }
    acc
}

#[inline]
fn eval_lin_combo(lc: &LinCombo, prep: &[EF], main: &[EF]) -> EF {
    let mut acc = EF::from_canonical_u32(lc.constant);
    for t in lc.terms {
        let v = if t.is_prep {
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
#[inline]
pub fn eval_interaction(
    inter: &InteractionSpec,
    prep: &[EF],
    main: &[EF],
    alpha: EF,
    betas: &[EF],
) -> (EF, EF) {
    let mult = eval_lin_combo(&inter.mult, prep, main);
    let mut fp = alpha + betas[0].mul_base(F::from_canonical_u32(inter.kind as u32));
    for (idx, val_lc) in inter.values.iter().enumerate() {
        let v = eval_lin_combo(val_lc, prep, main);
        fp += v * betas[idx + 1];
    }
    (mult, fp)
}

/// Evaluates an `InteractionSpec` on the all-zero padding row.
#[inline]
pub fn eval_interaction_padding(
    inter: &InteractionSpec,
    alpha: EF,
    betas: &[EF],
) -> (EF, EF) {
    let mult = EF::from_canonical_u32(inter.mult.constant);
    let mut fp = alpha + betas[0].mul_base(F::from_canonical_u32(inter.kind as u32));
    for (idx, val_lc) in inter.values.iter().enumerate() {
        if val_lc.constant != 0 {
            fp += betas[idx + 1].mul_base(F::from_canonical_u32(val_lc.constant));
        }
    }
    (mult, fp)
}

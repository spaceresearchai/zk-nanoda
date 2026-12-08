//! zkVM-ready verification API for `nanoda_lib`.
//!
//! Provides single-threaded, in-memory Lean 4 kernel checking (`check_all_declars_serial`),
//! strict standard-axiom enforcement (zero `sorryAx`), definitional type checking of
//! `Submission.solution` against `Problem.Target` (or `Problem.Verify Submission.witness`),
//! and deterministic SHA-256 commitment over the full transitive kernel definition closure
//! of the target statement.

use std::io::Cursor;

use rustc_hash::FxHashSet;
use sha2::{Digest, Sha256};

use crate::env::{Declar, EnvLimit, ReducibilityHint};
use crate::expr::{BinderStyle, Expr};
use crate::level::Level;
use crate::name::Name;
use crate::parser::parse_export_file;
use crate::pretty_printer::PpOptions;
use crate::util::{Config, ExportFile, ExprPtr, LevelPtr, LevelsPtr, NamePtr};

pub const STANDARD_PERMITTED_AXIOMS: [&str; 3] = [
    "propext",
    "Classical.choice",
    "Quot.sound",
];

pub const AXIOM_BIT_PROPEXT: u8 = 1 << 0;
pub const AXIOM_BIT_CLASSICAL_CHOICE: u8 = 1 << 1;
pub const AXIOM_BIT_QUOT_SOUND: u8 = 1 << 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkCheckReport {
    pub statement_kernel_hash: [u8; 32],
    pub witness_kernel_hash: [u8; 32],
    pub proof_export_hash: [u8; 32],
    pub declars_checked: u32,
    pub axioms_mask: u8,
    pub witness_axioms_mask: u8,
}

fn default_zk_config() -> Config {
    Config {
        export_file_path: None,
        use_stdin: false,
        permitted_axioms: Some(
            STANDARD_PERMITTED_AXIOMS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        ),
        unpermitted_axiom_hard_error: true,
        num_threads: 1,
        stack_size_bytes: 32 * 1024 * 1024,
        nat_extension: true,
        string_extension: true,
        pp_declars: None,
        unknown_pp_declar_hard_error: true,
        pp_options: PpOptions::default(),
        pp_output_path: None,
        pp_to_stdout: false,
        print_success_message: false,
        print_axioms: false,
        unsafe_permit_all_axioms: false,
    }
}

fn format_name<'a>(ef: &ExportFile<'a>, n: NamePtr<'a>) -> String {
    match ef.dag.names.get_index(n.idx()).copied().unwrap() {
        Name::Anon => String::new(),
        Name::Str(pfx, sfx, _) => {
            let head = format_name(ef, pfx);
            let seg = ef.dag.strings.get_index(sfx.idx()).unwrap();
            if head.is_empty() {
                seg.to_string()
            } else {
                format!("{head}.{seg}")
            }
        }
        Name::Num(pfx, num, _) => {
            let head = format_name(ef, pfx);
            if head.is_empty() {
                num.to_string()
            } else {
                format!("{head}.{num}")
            }
        }
    }
}

fn axiom_bit_for_name(name: &str) -> Option<u8> {
    match name {
        "propext" => Some(AXIOM_BIT_PROPEXT),
        "Classical.choice" => Some(AXIOM_BIT_CLASSICAL_CHOICE),
        "Quot.sound" => Some(AXIOM_BIT_QUOT_SOUND),
        _ => None,
    }
}

fn hash_bytes(h: &mut Sha256, tag: u8, bytes: &[u8]) {
    h.update([tag]);
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

fn hash_name<'a>(ef: &ExportFile<'a>, n: NamePtr<'a>, h: &mut Sha256) {
    match ef.dag.names.get_index(n.idx()).copied().unwrap() {
        Name::Anon => h.update([0x01]),
        Name::Str(pfx, sfx, _) => {
            h.update([0x02]);
            hash_name(ef, pfx, h);
            let seg = ef.dag.strings.get_index(sfx.idx()).unwrap();
            hash_bytes(h, 0x03, seg.as_bytes());
        }
        Name::Num(pfx, num, _) => {
            h.update([0x04]);
            hash_name(ef, pfx, h);
            h.update(num.to_le_bytes());
        }
    }
}

fn hash_level<'a>(ef: &ExportFile<'a>, l: LevelPtr<'a>, h: &mut Sha256) {
    match ef.dag.levels.get_index(l.idx()).copied().unwrap() {
        Level::Zero => h.update([0x10]),
        Level::Succ(pred, _) => {
            h.update([0x11]);
            hash_level(ef, pred, h);
        }
        Level::Max(a, b, _) => {
            h.update([0x12]);
            hash_level(ef, a, h);
            hash_level(ef, b, h);
        }
        Level::IMax(a, b, _) => {
            h.update([0x13]);
            hash_level(ef, a, h);
            hash_level(ef, b, h);
        }
        Level::Param(n, _) => {
            h.update([0x14]);
            hash_name(ef, n, h);
        }
    }
}

fn hash_levels<'a>(ef: &ExportFile<'a>, ls: LevelsPtr<'a>, h: &mut Sha256) {
    let slice = ef.dag.uparams.get_index(ls.idx()).unwrap();
    h.update((slice.len() as u32).to_le_bytes());
    for &lvl in slice.iter() {
        hash_level(ef, lvl, h);
    }
}

fn binder_style_tag(s: BinderStyle) -> u8 {
    match s {
        BinderStyle::Default => 0,
        BinderStyle::Implicit => 1,
        BinderStyle::StrictImplicit => 2,
        BinderStyle::InstanceImplicit => 3,
    }
}

/// Recursively hashes a kernel expression structurally (ignoring cosmetic binder display names
/// so alpha-equivalent expressions hash identically) and collects referenced declaration names.
fn hash_expr_and_collect<'a>(
    ef: &ExportFile<'a>,
    e: ExprPtr<'a>,
    h: &mut Sha256,
    deps: &mut Vec<NamePtr<'a>>,
) {
    match ef.dag.exprs.get_index(e.idx()).copied().unwrap() {
        Expr::Var { dbj_idx, .. } => {
            h.update([0x20]);
            h.update(dbj_idx.to_le_bytes());
        }
        Expr::Sort { level, .. } => {
            h.update([0x21]);
            hash_level(ef, level, h);
        }
        Expr::Const { name, levels, .. } => {
            h.update([0x22]);
            hash_name(ef, name, h);
            hash_levels(ef, levels, h);
            deps.push(name);
        }
        Expr::App { fun, arg, .. } => {
            h.update([0x23]);
            hash_expr_and_collect(ef, fun, h, deps);
            hash_expr_and_collect(ef, arg, h, deps);
        }
        Expr::Pi {
            binder_style,
            binder_type,
            body,
            ..
        } => {
            h.update([0x24, binder_style_tag(binder_style)]);
            hash_expr_and_collect(ef, binder_type, h, deps);
            hash_expr_and_collect(ef, body, h, deps);
        }
        Expr::Lambda {
            binder_style,
            binder_type,
            body,
            ..
        } => {
            h.update([0x25, binder_style_tag(binder_style)]);
            hash_expr_and_collect(ef, binder_type, h, deps);
            hash_expr_and_collect(ef, body, h, deps);
        }
        Expr::Let {
            binder_type,
            val,
            body,
            nondep,
            ..
        } => {
            h.update([0x26, u8::from(nondep)]);
            hash_expr_and_collect(ef, binder_type, h, deps);
            hash_expr_and_collect(ef, val, h, deps);
            hash_expr_and_collect(ef, body, h, deps);
        }
        Expr::Proj {
            ty_name,
            idx,
            structure,
            ..
        } => {
            h.update([0x27]);
            hash_name(ef, ty_name, h);
            h.update((idx as u64).to_le_bytes());
            hash_expr_and_collect(ef, structure, h, deps);
            deps.push(ty_name);
        }
        Expr::NatLit { ptr, .. } => {
            h.update([0x28]);
            let big = ef
                .dag
                .bignums
                .as_ref()
                .and_then(|b| b.get_index(ptr.idx()))
                .expect("missing nat literal in dag");
            hash_bytes(h, 0x28, &big.to_bytes_le());
        }
        Expr::StringLit { ptr, .. } => {
            h.update([0x29]);
            let s = ef.dag.strings.get_index(ptr.idx()).unwrap();
            hash_bytes(h, 0x29, s.as_bytes());
        }
        Expr::Local { .. } => {
            panic!("unexpected free local variable in closed kernel declaration");
        }
    }
}

/// Deterministically hashes a declaration and all transitive declarations reachable from `root`.
/// Also collects the bitmask of standard axioms reachable from `root` and errors if any
/// non-standard axiom is encountered.
fn canonical_closure_hash_and_axioms<'a>(
    ef: &ExportFile<'a>,
    root: NamePtr<'a>,
) -> Result<([u8; 32], u8), String> {
    let mut visited: FxHashSet<NamePtr<'a>> = FxHashSet::default();
    let mut stack: Vec<NamePtr<'a>> = vec![root];
    let mut hasher = Sha256::new();
    hasher.update(b"leanqed:zk-nanoda:closure:v1");
    let mut axioms_mask: u8 = 0;

    while let Some(name_ptr) = stack.pop() {
        if !visited.insert(name_ptr) {
            continue;
        }
        let decl = ef.declars.get(&name_ptr).ok_or_else(|| {
            format!(
                "missing declaration in export environment: {}",
                format_name(ef, name_ptr)
            )
        })?;

        let mut deps: Vec<NamePtr<'a>> = Vec::new();
        let info = decl.info();
        hash_name(ef, info.name, &mut hasher);
        hash_levels(ef, info.uparams, &mut hasher);
        hash_expr_and_collect(ef, info.ty, &mut hasher, &mut deps);

        match decl {
            Declar::Axiom { .. } => {
                hasher.update([0xA0]);
                let name_str = format_name(ef, info.name);
                let bit = axiom_bit_for_name(&name_str).ok_or_else(|| {
                    format!("unpermitted axiom referenced by declaration: {name_str}")
                })?;
                axioms_mask |= bit;
            }
            Declar::Quot { .. } => {
                hasher.update([0xA1]);
            }
            Declar::Theorem { val, .. } => {
                hasher.update([0xA2]);
                // For theorems inside a statement's closure (proof-irrelevant), we still traverse
                // dependencies of `val` so any hidden axiom inside a helper lemma is caught in
                // `axioms_mask`, while keeping the type commitment canonical.
                let mut proof_hasher = Sha256::new();
                hash_expr_and_collect(ef, *val, &mut proof_hasher, &mut deps);
            }
            Declar::Definition { val, hint, .. } => {
                let hint_tag = match hint {
                    ReducibilityHint::Opaque => 0u8,
                    ReducibilityHint::Abbrev => 1u8,
                    ReducibilityHint::Regular(_) => 2u8,
                };
                hasher.update([0xA3, hint_tag]);
                hash_expr_and_collect(ef, *val, &mut hasher, &mut deps);
            }
            Declar::Opaque { val, .. } => {
                hasher.update([0xA4]);
                hash_expr_and_collect(ef, *val, &mut hasher, &mut deps);
            }
            Declar::Inductive(ind) => {
                hasher.update([0xA5, u8::from(ind.is_recursive), u8::from(ind.is_nested)]);
                hasher.update(ind.num_params.to_le_bytes());
                hasher.update(ind.num_indices.to_le_bytes());
                hasher.update((ind.all_ind_names.len() as u32).to_le_bytes());
                for &n in ind.all_ind_names.iter() {
                    hash_name(ef, n, &mut hasher);
                    deps.push(n);
                }
                hasher.update((ind.all_ctor_names.len() as u32).to_le_bytes());
                for &n in ind.all_ctor_names.iter() {
                    hash_name(ef, n, &mut hasher);
                    deps.push(n);
                }
            }
            Declar::Constructor(ctor) => {
                hasher.update([0xA6]);
                hash_name(ef, ctor.inductive_name, &mut hasher);
                hasher.update(ctor.ctor_idx.to_le_bytes());
                hasher.update(ctor.num_params.to_le_bytes());
                hasher.update(ctor.num_fields.to_le_bytes());
                deps.push(ctor.inductive_name);
            }
            Declar::Recursor(rec) => {
                hasher.update([0xA7, u8::from(rec.is_k)]);
                hasher.update(rec.num_params.to_le_bytes());
                hasher.update(rec.num_indices.to_le_bytes());
                hasher.update(rec.num_motives.to_le_bytes());
                hasher.update(rec.num_minors.to_le_bytes());
                hasher.update((rec.all_inductives.len() as u32).to_le_bytes());
                for &n in rec.all_inductives.iter() {
                    hash_name(ef, n, &mut hasher);
                    deps.push(n);
                }
                hasher.update((rec.rec_rules.len() as u32).to_le_bytes());
                for rr in rec.rec_rules.iter() {
                    hash_name(ef, rr.ctor_name, &mut hasher);
                    hasher.update(rr.ctor_telescope_size_wo_params.to_le_bytes());
                    hash_expr_and_collect(ef, rr.val, &mut hasher, &mut deps);
                    deps.push(rr.ctor_name);
                }
            }
        }

        // Push dependencies in reverse so DFS visits them in exact appearance order.
        for dep in deps.into_iter().rev() {
            if !visited.contains(&dep) {
                stack.push(dep);
            }
        }
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Ok((digest, axioms_mask))
}

/// Computes the canonical `statement_kernel_hash` of `target_name` (e.g. `"Problem.Target"`
/// or `"Problem.Verify"`) from a standalone `Statement.lean` NDJSON export (or submission export).
pub fn compute_statement_kernel_hash(
    ndjson_bytes: &[u8],
    target_name: &str,
) -> Result<[u8; 32], String> {
    let config = default_zk_config();
    let (ef, skipped) = parse_export_file(Cursor::new(ndjson_bytes), config)
        .map_err(|e| format!("failed to parse export NDJSON: {e}"))?;
    if !skipped.is_empty() {
        return Err(format!("unpermitted axioms skipped: {skipped:?}"));
    }
    let target_ptr = ef
        .dag
        .find_name(target_name)
        .ok_or_else(|| format!("target declaration `{target_name}` not found in export"))?;
    let (hash, _) = canonical_closure_hash_and_axioms(&ef, target_ptr)?;
    Ok(hash)
}

/// Full zero-trust Lean 4 kernel verification using `nanoda_lib`:
/// 1. Parses the Lean 4 NDJSON 3.1.0 export with strict standard-axiom allowlist.
/// 2. Type-checks EVERY declaration serially using `nanoda_lib`'s independent kernel.
/// 3. Audits every `Declar::Axiom` in the environment (zero `sorryAx`, zero custom axioms).
/// 4. Verifies `solution_name` is a monomorphic `Declar::Theorem` definitionally equal to
///    `target_name` (or `target_name witness_name` in Constructive Witness mode, where `witness_name`
///    must be a 0-axiom computable `Declar::Definition`).
/// 5. Computes canonical `statement_kernel_hash`, `witness_kernel_hash`, and `proof_export_hash`.
pub fn verify_submission_ndjson(
    ndjson_bytes: &[u8],
    target_name: &str,
    solution_name: &str,
    witness_name: Option<&str>,
) -> Result<ZkCheckReport, String> {
    let proof_export_hash: [u8; 32] = Sha256::digest(ndjson_bytes).into();

    let config = default_zk_config();
    let (ef, skipped) = parse_export_file(Cursor::new(ndjson_bytes), config)
        .map_err(|e| format!("failed to parse Lean 4 NDJSON export: {e}"))?;
    if !skipped.is_empty() {
        return Err(format!("unpermitted axioms skipped: {skipped:?}"));
    }

    // 1. Run full independent Lean 4 kernel type-checking across all declarations.
    ef.check_all_declars_serial();

    // 2. Global environment axiom audit: reject any axiom outside the 3 standard Lean 4 axioms.
    for (name_ptr, decl) in ef.declars.iter() {
        if let Declar::Axiom { .. } = decl {
            let name_str = format_name(&ef, *name_ptr);
            if axiom_bit_for_name(&name_str).is_none() {
                return Err(format!("forbidden axiom in environment: {name_str}"));
            }
        }
    }

    // 3. Locate and validate target declaration.
    let target_ptr = ef
        .dag
        .find_name(target_name)
        .ok_or_else(|| format!("target declaration `{target_name}` not found"))?;
    let target_decl = ef
        .declars
        .get(&target_ptr)
        .ok_or_else(|| format!("target declaration `{target_name}` missing from declars"))?;
    let target_uparams = ef.dag.uparams.get_index(target_decl.info().uparams.idx()).unwrap();
    if !target_uparams.is_empty() {
        return Err(format!(
            "target `{target_name}` must be universe-monomorphic (got {} level params)",
            target_uparams.len()
        ));
    }

    // 4. Locate and validate solution theorem (MUST be Declar::Theorem, never Axiom/Opaque).
    let sol_ptr = ef
        .dag
        .find_name(solution_name)
        .ok_or_else(|| format!("solution declaration `{solution_name}` not found"))?;
    let sol_decl = ef
        .declars
        .get(&sol_ptr)
        .ok_or_else(|| format!("solution declaration `{solution_name}` missing from declars"))?;
    let sol_ty = match sol_decl {
        Declar::Theorem { info, .. } => {
            let uparams = ef.dag.uparams.get_index(info.uparams.idx()).unwrap();
            if !uparams.is_empty() {
                return Err(format!(
                    "solution `{solution_name}` must have 0 universe params"
                ));
            }
            info.ty
        }
        other => {
            return Err(format!(
                "solution `{solution_name}` must be a Theorem, found {:?}",
                std::mem::discriminant(other)
            ));
        }
    };

    // 5. Optional Constructive Witness validation (must be 0-axiom computable Definition).
    let (witness_ptr, witness_kernel_hash, witness_axioms_mask) = if let Some(w_name) = witness_name {
        let w_ptr = ef
            .dag
            .find_name(w_name)
            .ok_or_else(|| format!("witness declaration `{w_name}` not found"))?;
        let w_decl = ef
            .declars
            .get(&w_ptr)
            .ok_or_else(|| format!("witness declaration `{w_name}` missing from declars"))?;
        match w_decl {
            Declar::Definition { info, .. } => {
                let uparams = ef.dag.uparams.get_index(info.uparams.idx()).unwrap();
                if !uparams.is_empty() {
                    return Err(format!("witness `{w_name}` must have 0 universe params"));
                }
            }
            _ => {
                return Err(format!(
                    "witness `{w_name}` must be a computable Definition (not Axiom/Theorem/Opaque)"
                ));
            }
        }
        let (w_hash, w_ax_mask) = canonical_closure_hash_and_axioms(&ef, w_ptr)?;
        if w_ax_mask != 0 {
            return Err(format!(
                "constructive witness `{w_name}` must use 0 axioms (got mask 0x{w_ax_mask:02x})"
            ));
        }
        (Some(w_ptr), w_hash, w_ax_mask)
    } else {
        (None, [0u8; 32], 0u8)
    };

    // 6. Verify `expected_ty` is a well-typed `Prop` and definitionally equal to `solution`'s type.
    let type_matches = ef.with_tc(EnvLimit::PpUnlimited, |tc| {
        let empty_levels = tc.ctx.alloc_levels_slice(&[]);
        let target_expr = tc.ctx.mk_const(target_ptr, empty_levels);
        let expected_ty = if let Some(w_ptr) = witness_ptr {
            let witness_expr = tc.ctx.mk_const(w_ptr, empty_levels);
            tc.ctx.mk_app(target_expr, witness_expr)
        } else {
            target_expr
        };
        let expected_sort = tc.infer(expected_ty, crate::tc::InferFlag::Check);
        let prop_sort = tc.ctx.prop();
        tc.def_eq(expected_sort, prop_sort) && tc.def_eq(sol_ty, expected_ty)
    });
    if !type_matches {
        return Err(format!(
            "solution `{solution_name}` type is NOT definitionally equal to target `{target_name}`"
        ));
    }

    // 7. Compute canonical statement kernel hash + solution axiom mask.
    let (statement_kernel_hash, _) = canonical_closure_hash_and_axioms(&ef, target_ptr)?;
    let (_, axioms_mask) = canonical_closure_hash_and_axioms(&ef, sol_ptr)?;

    Ok(ZkCheckReport {
        statement_kernel_hash,
        witness_kernel_hash,
        proof_export_hash,
        declars_checked: u32::try_from(ef.declars.len()).unwrap_or(u32::MAX),
        axioms_mask,
        witness_axioms_mask,
    })
}

#[cfg(test)]
mod zk_api_tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture(name: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/exported")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
    }

    #[test]
    fn cantor_valid_verifies_and_matches_statement_hash() {
        let stmt_bytes = fixture("cantor_stmt.ndjson");
        let sub_bytes = fixture("cantor_valid.ndjson");

        let expected_stmt_hash =
            compute_statement_kernel_hash(&stmt_bytes, "Problem.Target").unwrap();
        let report =
            verify_submission_ndjson(&sub_bytes, "Problem.Target", "Submission.solution", None)
                .unwrap();

        assert_eq!(report.statement_kernel_hash, expected_stmt_hash);
        assert_eq!(report.witness_kernel_hash, [0u8; 32]);
        assert_eq!(report.axioms_mask, 0);
        assert_eq!(report.witness_axioms_mask, 0);
        assert!(report.declars_checked > 0);
    }

    #[test]
    fn tampered_statement_changes_kernel_hash() {
        let stmt_bytes = fixture("cantor_stmt.ndjson");
        let tampered_bytes = fixture("cantor_tampered_stmt.ndjson");

        let h1 = compute_statement_kernel_hash(&stmt_bytes, "Problem.Target").unwrap();
        let h2 = compute_statement_kernel_hash(&tampered_bytes, "Problem.Target").unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn sorry_submission_is_rejected() {
        let sub_bytes = fixture("cantor_sorry.ndjson");
        let outcome = std::panic::catch_unwind(|| {
            verify_submission_ndjson(&sub_bytes, "Problem.Target", "Submission.solution", None)
        });
        assert!(
            outcome.is_err() || outcome.unwrap().is_err(),
            "sorryAx submission MUST be rejected"
        );
    }

    #[test]
    fn axiom_as_solution_is_rejected() {
        let sub_bytes = fixture("cantor_axiom.ndjson");
        let outcome = std::panic::catch_unwind(|| {
            verify_submission_ndjson(&sub_bytes, "Problem.Target", "Submission.solution", None)
        });
        assert!(
            outcome.is_err() || outcome.unwrap().is_err(),
            "axiom solution MUST be rejected"
        );
    }

    #[test]
    fn dlog_constructive_witness_verifies_and_matches_statement_hash() {
        let stmt_bytes = fixture("dlog_stmt.ndjson");
        let sub_bytes = fixture("dlog_valid.ndjson");

        let expected_stmt_hash =
            compute_statement_kernel_hash(&stmt_bytes, "Problem.Verify").unwrap();
        let report = verify_submission_ndjson(
            &sub_bytes,
            "Problem.Verify",
            "Submission.solution",
            Some("Submission.witness"),
        )
        .unwrap();

        assert_eq!(report.statement_kernel_hash, expected_stmt_hash);
        assert_ne!(report.witness_kernel_hash, [0u8; 32]);
        assert_eq!(report.witness_axioms_mask, 0);
        assert!(report.declars_checked > 0);
    }

    #[test]
    fn nonconstructive_classical_choose_witness_is_rejected() {
        let sub_bytes = fixture("dlog_nonconstructive.ndjson");
        let res = verify_submission_ndjson(
            &sub_bytes,
            "Problem.Verify",
            "Submission.solution",
            Some("Submission.witness"),
        );
        assert!(
            res.is_err(),
            "Classical.choose noncomputable witness MUST be rejected"
        );
        let err = res.unwrap_err();
        assert!(
            err.contains("0 axioms"),
            "expected 0-axiom error, got: {err}"
        );
    }
}

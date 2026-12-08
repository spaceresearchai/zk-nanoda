#![no_main]
sp1_zkvm::entrypoint!(main);

use nanoda_lib::zk_api::verify_submission_ndjson;
use zk_nanoda_shared::{
    ZkNanodaInput, ZkNanodaPublicValues, MODE_STANDARD, MODE_WITNESS, ZK_NANODA_ABI_VERSION,
};

pub fn main() {
    let input: ZkNanodaInput = sp1_zkvm::io::read();

    let report = verify_submission_ndjson(
        &input.export_ndjson,
        &input.target_name,
        &input.solution_name,
        input.witness_name.as_deref(),
    )
    .expect("nanoda_lib kernel verification failed");

    let mode = if input.witness_name.is_some() {
        MODE_WITNESS
    } else {
        MODE_STANDARD
    };

    let public_values = ZkNanodaPublicValues {
        version: ZK_NANODA_ABI_VERSION,
        bounty_id: input.bounty_id,
        solver_pubkey: input.solver_pubkey,
        statement_kernel_hash: report.statement_kernel_hash,
        proof_export_hash: report.proof_export_hash,
        witness_kernel_hash: report.witness_kernel_hash,
        declars_checked: report.declars_checked,
        axioms_mask: report.axioms_mask,
        mode,
    };

    public_values
        .validate_invariants()
        .expect("public values invariant check failed");

    sp1_zkvm::io::commit_slice(&public_values.to_bytes());
}

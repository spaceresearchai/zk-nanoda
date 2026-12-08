//! Zero-allocation `no_std` evaluator for the HR18 branching program used in SP1 v6.10.0's
//! Jagged polynomial commitment scheme (`slop-jagged-6.10.0/src/poly.rs`).

use crate::field::EF;

#[inline(always)]
fn get_lsb(point: &[EF], i: usize) -> EF {
    let dim = point.len();
    if dim <= i {
        EF::ZERO
    } else {
        point[dim - i - 1]
    }
}

/// Evaluates `BranchingProgram::new(z_row, z_trace).eval(prefix_sum, next_prefix_sum)`
/// bit-for-bit identically to `slop-jagged-6.10.0/src/poly.rs:407-464`.
pub fn eval_branching_program(
    z_row: &[EF],
    z_trace: &[EF],
    prefix_sum: &[EF],
    next_prefix_sum: &[EF],
) -> EF {
    let num_vars = if z_trace.len() > z_row.len() {
        z_trace.len()
    } else {
        z_row.len()
    };

    // Memory state index = carry + (comparison_so_far << 1).
    // success = { carry: false, comparison_so_far: true } => index 2.
    let mut state = [EF::ZERO, EF::ZERO, EF::ONE, EF::ZERO];

    let mut layer = num_vars + 1;
    while layer > 0 {
        layer -= 1;

        let p0 = get_lsb(z_row, layer);
        let p1 = get_lsb(z_trace, layer);
        let p2 = get_lsb(prefix_sum, layer);
        let p3 = get_lsb(next_prefix_sum, layer);

        // 4-variable partial Lagrange eq(p, bit_state) on the stack (16 EFs = 256 B).
        let mut eq = [EF::ZERO; 16];
        eq[0] = EF::ONE;
        let coords = [p0, p1, p2, p3];
        let mut cur_len = 1usize;
        let mut c_idx = 0;
        while c_idx < 4 {
            let coord = coords[c_idx];
            let mut k = cur_len;
            while k > 0 {
                k -= 1;
                let v = eq[k];
                let prod = v * coord;
                eq[2 * k + 1] = prod;
                eq[2 * k] = v - prod;
            }
            cur_len <<= 1;
            c_idx += 1;
        }

        let mut next_state = [EF::ZERO; 4];
        let mut mem_idx = 0usize;
        while mem_idx < 4 {
            let carry = mem_idx & 1;
            let cmp_so_far = (mem_idx >> 1) & 1;
            let mut accum = [EF::ZERO; 4];

            // i encodes (row_bit << 3) | (index_bit << 2) | (curr_col_bit << 1) | next_col_bit
            let mut i = 0usize;
            while i < 16 {
                let row_bit = (i >> 3) & 1;
                let index_bit = (i >> 2) & 1;
                let curr_col_bit = (i >> 1) & 1;
                let next_col_bit = i & 1;

                let sum = row_bit + carry + curr_col_bit;
                if index_bit == (sum & 1) {
                    let new_carry = sum >> 1;
                    let new_cmp = if index_bit == next_col_bit {
                        cmp_so_far
                    } else {
                        next_col_bit
                    };
                    let out_idx = new_carry + (new_cmp << 1);
                    accum[out_idx] += eq[i];
                }
                i += 1;
            }

            next_state[mem_idx] = accum[0] * state[0]
                + accum[1] * state[1]
                + accum[2] * state[2]
                + accum[3] * state[3];
            mem_idx += 1;
        }

        state = next_state;
    }

    // initial_state = { carry: false, comparison_so_far: false } => index 0.
    state[0]
}

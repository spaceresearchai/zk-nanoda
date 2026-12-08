//! Exact `no_std` KoalaBear width-16 Poseidon2 `PaddingFreeSponge<16, 8, 8>`
//! matching `slop-koala-bear 6.10.0` (`my_kb_16_perm`) bit-for-bit.
//!
//! Used ONLY once during `set_rec_public_values` (~22 permutations, <150k CU on Solana SBF)
//! to verify SP1's `RecursionPublicValues.digest` integrity.

use crate::field::{monty_reduce, F};

const DIAG_16_SHIFTS: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15];

const BEGIN_EXT_CONSTS: [[u32; 16]; 4] = [
    [
        0x7ee56a48, 0x11367045, 0x12e41941, 0x7ebbc12b,
        0x1970b7d5, 0x662b60e8, 0x3e4990c6, 0x679f91f5,
        0x350813bb, 0x00874ad4, 0x28a0081a, 0x18fa5872,
        0x5f25b071, 0x5e5d5998, 0x5e6fd3e7, 0x5b2e2660,
    ],
    [
        0x6f1837bf, 0x3fe6182b, 0x1edd7ac5, 0x57470d00,
        0x43d486d5, 0x1982c70f, 0x0ea53af9, 0x61d6165b,
        0x51639c00, 0x2dec352c, 0x2950e531, 0x2d2cb947,
        0x08256cef, 0x1a0109f6, 0x1f51faf3, 0x5cef1c62,
    ],
    [
        0x3d65e50e, 0x33d91626, 0x133d5a1e, 0x0ff49b0d,
        0x38900cd1, 0x2c22cc3f, 0x28852bb2, 0x06c65a02,
        0x7b2cf7bc, 0x68016e1a, 0x15e16bc0, 0x5248149a,
        0x6dd212a0, 0x18d6830a, 0x5001be82, 0x64dac34e,
    ],
    [
        0x5902b287, 0x426583a0, 0x0c921632, 0x3fe028a5,
        0x245f8e49, 0x43bb297e, 0x7873dbd9, 0x3cc987df,
        0x286bb4ce, 0x640a8dcd, 0x512a8e36, 0x03a4cf55,
        0x481837a2, 0x03d6da84, 0x73726ac7, 0x760e7fdf,
    ],
];

const PARTIAL_CONSTS: [u32; 20] = [
    0x54dfeb5d, 0x7d40afd6, 0x722cb316, 0x106a4573,
    0x45a7ccdb, 0x44061375, 0x154077a5, 0x45744faa,
    0x4eb5e5ee, 0x3794e83f, 0x47c7093c, 0x5694903c,
    0x69cb6299, 0x373df84c, 0x46a0df58, 0x46b8758a,
    0x3241ebcb, 0x0b09d233, 0x1af42357, 0x1e66cec2,
];

const END_EXT_CONSTS: [[u32; 16]; 4] = [
    [
        0x43e7dc24, 0x259a5d61, 0x27e85a3b, 0x1b9133fa,
        0x343e5628, 0x485cd4c2, 0x16e269f5, 0x165b60c6,
        0x25f683d9, 0x124f81f9, 0x174331f9, 0x77344dc5,
        0x5a821dba, 0x5fc4177f, 0x54153bf5, 0x5e3f1194,
    ],
    [
        0x3bdbf191, 0x088c84a3, 0x68256c9b, 0x3c90bbc6,
        0x6846166a, 0x03f4238d, 0x463335fb, 0x5e3d3551,
        0x6e59ae6f, 0x32d06cc0, 0x596293f3, 0x6c87edb2,
        0x08fc60b5, 0x34bcca80, 0x24f007f3, 0x62731c6f,
    ],
    [
        0x1e1db6c6, 0x0ca409bb, 0x585c1e78, 0x56e94edc,
        0x16d22734, 0x18e11467, 0x7b2c3730, 0x770075e4,
        0x35d1b18c, 0x22be3db5, 0x4fb1fbb7, 0x477cb3ed,
        0x7d5311c6, 0x5b62ae7d, 0x559c5fa8, 0x77f15048,
    ],
    [
        0x3211570b, 0x490fef6a, 0x77ec311f, 0x2247171b,
        0x4e0ac711, 0x2edf69c9, 0x3b5a8850, 0x65809421,
        0x5619b4aa, 0x362019a7, 0x6bf9d4ed, 0x5b413dff,
        0x617e181e, 0x5e7ab57b, 0x33ad7833, 0x3466c7ca,
    ],
];

#[inline(never)]
fn apply_mat4(x: &mut [F; 4]) {
    let t01 = x[0] + x[1];
    let t23 = x[2] + x[3];
    let t0123 = t01 + t23;
    let t01123 = t0123 + x[1];
    let t01233 = t0123 + x[3];
    x[3] = t01233 + x[0].double();
    x[1] = t01123 + x[2].double();
    x[0] = t01123 + t01;
    x[2] = t01233 + t23;
}

#[inline(never)]
fn external_linear_layer(state: &mut [F; 16]) {
    let mut b = 0;
    while b < 16 {
        let mut s4 = [state[b], state[b + 1], state[b + 2], state[b + 3]];
        apply_mat4(&mut s4);
        state[b] = s4[0];
        state[b + 1] = s4[1];
        state[b + 2] = s4[2];
        state[b + 3] = s4[3];
        b += 4;
    }
    let sums = [
        state[0] + state[4] + state[8] + state[12],
        state[1] + state[5] + state[9] + state[13],
        state[2] + state[6] + state[10] + state[14],
        state[3] + state[7] + state[11] + state[15],
    ];
    let mut i = 0;
    while i < 16 {
        state[i] += sums[i & 3];
        i += 1;
    }
}

#[inline(never)]
fn internal_linear_layer(state: &mut [F; 16]) {
    // Matches `p3_koala_bear::DiffusionMatrixKoalaBear` in Montgomery form bit-for-bit!
    let mut part_sum: u64 = 0;
    let mut i = 1;
    while i < 16 {
        part_sum += state[i].value as u64;
        i += 1;
    }
    let full_sum = part_sum + (state[0].value as u64);
    let s0 = part_sum + (-state[0]).value as u64;
    state[0] = F::from_monty_raw(monty_reduce(s0));
    let mut i = 1;
    while i < 16 {
        let si = full_sum + ((state[i].value as u64) << DIAG_16_SHIFTS[i - 1]);
        state[i] = F::from_monty_raw(monty_reduce(si));
        i += 1;
    }
}

pub fn poseidon2_permute_16(state: &mut [F; 16]) {
    external_linear_layer(state);

    for rc in &BEGIN_EXT_CONSTS {
        let mut i = 0;
        while i < 16 {
            state[i] = (state[i] + F::from_canonical_u32(rc[i])).cube();
            i += 1;
        }
        external_linear_layer(state);
    }

    for &rc in &PARTIAL_CONSTS {
        state[0] = (state[0] + F::from_canonical_u32(rc)).cube();
        internal_linear_layer(state);
    }

    for rc in &END_EXT_CONSTS {
        let mut i = 0;
        while i < 16 {
            state[i] = (state[i] + F::from_canonical_u32(rc[i])).cube();
            i += 1;
        }
        external_linear_layer(state);
    }
}

/// Padding-free overwrite sponge (`WIDTH=16, RATE=8, OUT=8`) over KoalaBear `F`.
pub fn poseidon2_hash_slice(input: &[F]) -> [F; 8] {
    let mut state = [F::ZERO; 16];
    let mut off = 0;
    while off < input.len() {
        let take = (input.len() - off).min(8);
        let mut i = 0;
        while i < take {
            state[i] = input[off + i];
            i += 1;
        }
        poseidon2_permute_16(&mut state);
        off += take;
    }
    [
        state[0], state[1], state[2], state[3],
        state[4], state[5], state[6], state[7],
    ]
}

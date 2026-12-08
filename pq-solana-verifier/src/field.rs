//! Zero-dependency `no_std` KoalaBear (`p = 2^31 - 2^24 + 1`) and degree-4 binomial
//! extension field (`F_p[X] / (X^4 - 3)`) arithmetic in Montgomery form, plus multilinear
//! Lagrange / `full_geq` / univariate evaluation helpers.
//!
//! Bit-identical to `p3-koala-bear 0.4.3-succinct` and `slop-multilinear 6.10.0`.

use alloc::vec::Vec;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// KoalaBear prime: `2^31 - 2^24 + 1 = 2,130,706,433 = 0x7f00_0001`.
pub const P: u32 = 0x7f00_0001;
const MONTY_BITS: u32 = 32;
/// `P^{-1} mod 2^32` (matches `p3-koala-bear` convention).
const MONTY_MU: u32 = 0x8100_0001;
const MONTY_MASK: u64 = 0xffff_ffff;

/// Two-adicity of `KoalaBear`: `2^24 | (P - 1)`.
pub const TWO_ADICITY: usize = 24;

/// Non-residue `W = 3` defining `EF = F[X] / (X^4 - 3)`.
const EXT_W: F = F::from_canonical_u32(3);

#[inline(always)]
pub const fn to_monty(x: u32) -> u32 {
    (((x as u64) << MONTY_BITS) % (P as u64)) as u32
}

#[inline(always)]
pub const fn monty_reduce(x: u64) -> u32 {
    let t = x.wrapping_mul(MONTY_MU as u64) & MONTY_MASK;
    let u = t * (P as u64);
    let (x_sub_u, over) = x.overflowing_sub(u);
    let hi = (x_sub_u >> MONTY_BITS) as u32;
    let corr = if over { P } else { 0 };
    hi.wrapping_add(corr)
}

#[inline(always)]
pub const fn from_monty(x: u32) -> u32 {
    monty_reduce(x as u64)
}

/// Element of `GF(2^31 - 2^24 + 1)` stored in Montgomery form (`val = x * 2^32 mod P`).
#[derive(Copy, Clone, Default, Eq, PartialEq, Debug)]
#[repr(transparent)]
pub struct F {
    pub value: u32,
}

impl F {
    pub const ZERO: F = F { value: to_monty(0) };
    pub const ONE: F = F { value: to_monty(1) };
    pub const TWO: F = F { value: to_monty(2) };
    pub const NEG_ONE: F = F { value: to_monty(P - 1) };

    #[inline(always)]
    pub const fn from_canonical_u32(n: u32) -> Self {
        Self { value: to_monty(n) }
    }

    #[inline(always)]
    pub const fn try_from_canonical_u32(n: u32) -> Option<Self> {
        if n < P {
            Some(Self { value: to_monty(n) })
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn from_canonical_usize(n: usize) -> Self {
        Self { value: to_monty(n as u32) }
    }

    #[inline(always)]
    pub const fn from_monty_raw(value: u32) -> Self {
        Self { value }
    }

    #[inline(always)]
    pub const fn as_canonical_u32(self) -> u32 {
        from_monty(self.value)
    }

    #[inline(always)]
    pub const fn is_zero(self) -> bool {
        self.value == 0
    }

    #[inline(always)]
    pub fn square(self) -> Self {
        self * self
    }

    #[inline(always)]
    pub fn double(self) -> Self {
        self + self
    }

    #[inline(always)]
    pub fn cube(self) -> Self {
        self * self * self
    }

    pub fn exp_u64(self, mut e: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while e > 0 {
            if e & 1 == 1 {
                acc *= base;
            }
            base = base.square();
            e >>= 1;
        }
        acc
    }

    /// Multiplicative inverse via Fermat's Little Theorem (`a^{P - 2}`), returning `None` for 0.
    #[inline(never)]
    pub fn try_inv(self) -> Option<Self> {
        if self.is_zero() {
            None
        } else {
            Some(self.exp_u64((P - 2) as u64))
        }
    }

    /// Exact two-adic generators matching `p3-koala-bear 0.4.3-succinct`.
    pub const fn two_adic_generator(bits: usize) -> Self {
        let c: u32 = match bits {
            0 => 1,
            1 => 0x7f00_0000,
            2 => 0x7e01_0002,
            3 => 0x6832_fe4a,
            4 => 0x08db_d69c,
            5 => 0x0a28_f031,
            6 => 0x5c4a_5b99,
            7 => 0x29b7_5a80,
            8 => 0x1766_8b8a,
            9 => 0x27ad_539b,
            10 => 0x334d_48c7,
            11 => 0x7744_959c,
            12 => 0x768f_c6fa,
            13 => 0x3039_64b2,
            14 => 0x3e68_7d4d,
            15 => 0x45a6_0e61,
            16 => 0x6e2f_4d7a,
            17 => 0x163b_d499,
            18 => 0x6c4a_8a45,
            19 => 0x143e_f899,
            20 => 0x514d_dcad,
            21 => 0x484e_f19b,
            22 => 0x205d_63c3,
            23 => 0x68e7_dd49,
            24 => 0x6ac4_9f88,
            _ => 0,
        };
        Self::from_canonical_u32(c)
    }
}

impl Add for F {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        let mut sum = self.value + rhs.value;
        let (corr, over) = sum.overflowing_sub(P);
        if !over {
            sum = corr;
        }
        Self { value: sum }
    }
}

impl AddAssign for F {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sub for F {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        let (diff, over) = self.value.overflowing_sub(rhs.value);
        Self { value: if over { diff.wrapping_add(P) } else { diff } }
    }
}

impl SubAssign for F {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl Neg for F {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        if self.value == 0 {
            Self::ZERO
        } else {
            Self { value: P - self.value }
        }
    }
}

impl Mul for F {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self { value: monty_reduce((self.value as u64) * (rhs.value as u64)) }
    }
}

impl MulAssign for F {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

/// Degree-4 binomial extension `EF = F[X] / (X^4 - 3)`, ~124-bit field size.
#[derive(Copy, Clone, Default, Eq, PartialEq, Debug)]
#[repr(C)]
pub struct EF {
    pub c: [F; 4],
}

impl EF {
    pub const ZERO: EF = EF { c: [F::ZERO; 4] };
    pub const ONE: EF = EF { c: [F::ONE, F::ZERO, F::ZERO, F::ZERO] };

    #[inline(always)]
    pub const fn from_base(x: F) -> Self {
        Self { c: [x, F::ZERO, F::ZERO, F::ZERO] }
    }

    #[inline(always)]
    pub const fn from_canonical_u32(x: u32) -> Self {
        Self::from_base(F::from_canonical_u32(x))
    }

    #[inline(always)]
    pub const fn new(c0: F, c1: F, c2: F, c3: F) -> Self {
        Self { c: [c0, c1, c2, c3] }
    }

    #[inline(always)]
    pub const fn is_zero(self) -> bool {
        self.c[0].is_zero() && self.c[1].is_zero() && self.c[2].is_zero() && self.c[3].is_zero()
    }

    #[inline(always)]
    pub fn mul_base(self, s: F) -> Self {
        Self { c: [self.c[0] * s, self.c[1] * s, self.c[2] * s, self.c[3] * s] }
    }

    /// Exact multiplicative inverse in `F[X]/(X^4 - 3)` using the quadratic tower norm.
    #[inline(never)]
    pub fn try_inv(self) -> Option<Self> {
        if self.is_zero() {
            return None;
        }
        let [a0, a1, a2, a3] = self.c;
        // norm = a * conj(a) = (n0, 0, n2, 0) where conj(a) = (a0, -a1, a2, -a3)
        let n0 = a0 * a0 + EXT_W * (a2 * a2 - (a1 * a3).double());
        let n2 = (a0 * a2).double() - a1 * a1 - EXT_W * (a3 * a3);
        // denom = n0^2 - W * n2^2 in base field F
        let d = n0 * n0 - EXT_W * (n2 * n2);
        let d_inv = d.try_inv()?;
        let i0 = n0 * d_inv;
        let i2 = -(n2 * d_inv);
        // inv = conj(a) * (i0, 0, i2, 0)
        // c0 = a0*i0 + W*a2*i2
        // c1 = -a1*i0 - W*a3*i2
        // c2 = a0*i2 + a2*i0
        // c3 = -a1*i2 - a3*i0
        Some(Self {
            c: [
                a0 * i0 + EXT_W * (a2 * i2),
                -(a1 * i0 + EXT_W * (a3 * i2)),
                a0 * i2 + a2 * i0,
                -(a1 * i2 + a3 * i0),
            ],
        })
    }

    #[inline]
    pub fn try_from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 16 {
            return None;
        }
        let c0 = F::try_from_canonical_u32(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))?;
        let c1 = F::try_from_canonical_u32(u32::from_le_bytes([b[4], b[5], b[6], b[7]]))?;
        let c2 = F::try_from_canonical_u32(u32::from_le_bytes([b[8], b[9], b[10], b[11]]))?;
        let c3 = F::try_from_canonical_u32(u32::from_le_bytes([b[12], b[13], b[14], b[15]]))?;
        Some(Self { c: [c0, c1, c2, c3] })
    }

    #[inline]
    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.c[0].as_canonical_u32().to_le_bytes());
        out[4..8].copy_from_slice(&self.c[1].as_canonical_u32().to_le_bytes());
        out[8..12].copy_from_slice(&self.c[2].as_canonical_u32().to_le_bytes());
        out[12..16].copy_from_slice(&self.c[3].as_canonical_u32().to_le_bytes());
        out
    }
}

impl Add for EF {
    type Output = Self;
    #[inline(never)]
    fn add(self, rhs: Self) -> Self {
        Self {
            c: [
                self.c[0] + rhs.c[0],
                self.c[1] + rhs.c[1],
                self.c[2] + rhs.c[2],
                self.c[3] + rhs.c[3],
            ],
        }
    }
}

impl AddAssign for EF {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        self.c[0] += rhs.c[0];
        self.c[1] += rhs.c[1];
        self.c[2] += rhs.c[2];
        self.c[3] += rhs.c[3];
    }
}

impl Sub for EF {
    type Output = Self;
    #[inline(never)]
    fn sub(self, rhs: Self) -> Self {
        Self {
            c: [
                self.c[0] - rhs.c[0],
                self.c[1] - rhs.c[1],
                self.c[2] - rhs.c[2],
                self.c[3] - rhs.c[3],
            ],
        }
    }
}

impl SubAssign for EF {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        self.c[0] -= rhs.c[0];
        self.c[1] -= rhs.c[1];
        self.c[2] -= rhs.c[2];
        self.c[3] -= rhs.c[3];
    }
}

impl Neg for EF {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        Self { c: [-self.c[0], -self.c[1], -self.c[2], -self.c[3]] }
    }
}

impl Mul for EF {
    type Output = Self;
    #[inline(never)]
    fn mul(self, rhs: Self) -> Self {
        let [a0, a1, a2, a3] = self.c;
        let [b0, b1, b2, b3] = rhs.c;
        let c0 = a0 * b0 + EXT_W * (a1 * b3 + a2 * b2 + a3 * b1);
        let c1 = a0 * b1 + a1 * b0 + EXT_W * (a2 * b3 + a3 * b2);
        let c2 = a0 * b2 + a1 * b1 + a2 * b0 + EXT_W * (a3 * b3);
        let c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
        Self { c: [c0, c1, c2, c3] }
    }
}

impl MulAssign for EF {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

/// Bit-reverse `x` within `bit_len` bits (matches `slop_utils::reverse_bits_len`).
#[inline(always)]
pub const fn reverse_bits_len(x: usize, bit_len: usize) -> usize {
    if bit_len == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - bit_len)
    }
}

/// Evaluates `eq(p1, p2) = prod_i (p1[i]*p2[i] + (1 - p1[i])*(1 - p2[i]))`.
#[inline]
pub fn full_lagrange_eval_ef(p1: &[EF], p2: &[EF]) -> EF {
    let mut acc = EF::ONE;
    let mut i = 0;
    while i < p1.len() {
        let x = p1[i];
        let y = p2[i];
        let prod = x * y;
        acc *= prod + prod + EF::ONE - x - y;
        i += 1;
    }
    acc
}

/// Evaluates `eq(bits_of_val, point)` where `bits_of_val` is the big-endian `dim`-bit
/// decomposition of `val` (all coordinates in `{0, 1}`).
#[inline]
pub fn full_lagrange_eval_usize_be(val: usize, dim: usize, point: &[EF]) -> EF {
    let mut acc = EF::ONE;
    let mut i = 0;
    while i < dim {
        let bit = (val >> (dim - 1 - i)) & 1;
        let y = point[i];
        acc *= if bit == 1 { y } else { EF::ONE - y };
        i += 1;
    }
    acc
}

/// Computes `partial_lagrange(point)` of length `2^point.len()`, big-endian order.
pub fn partial_lagrange_ef(point: &[EF]) -> Vec<EF> {
    let dim = point.len();
    let total = 1usize << dim;
    let mut buf = alloc::vec![EF::ZERO; total];
    buf[0] = EF::ONE;
    let mut cur_len = 1usize;
    for &coord in point {
        // Expand in reverse so we can operate completely in-place with zero extra allocation!
        let mut idx = cur_len;
        while idx > 0 {
            idx -= 1;
            let val = buf[idx];
            let prod = val * coord;
            buf[2 * idx + 1] = prod;
            buf[2 * idx] = val - prod;
        }
        cur_len <<= 1;
    }
    buf
}

/// Evaluates an MLE given by `vals` (implicitly zero-padded to `2^point.len()`) at `point`.
pub fn eval_mle_at_point(vals: &[EF], point: &[EF]) -> EF {
    let eq = partial_lagrange_ef(point);
    let n = vals.len().min(eq.len());
    let mut acc = EF::ZERO;
    let mut i = 0;
    while i < n {
        acc += vals[i] * eq[i];
        i += 1;
    }
    acc
}

/// Evaluates `full_geq(threshold_bits_be, eval_point)` matching `slop_multilinear::full_geq`.
/// Here `threshold` is a big-endian bit vector of length `eval_point.len()` representing `val`.
#[inline]
pub fn full_geq_usize_be(val: usize, eval_point: &[EF]) -> EF {
    let dim = eval_point.len();
    let mut acc = EF::ONE;
    // Iterate LSB to MSB (reverse of big-endian).
    let mut k = 0;
    while k < dim {
        let x_bit = (val >> k) & 1;
        let y = eval_point[dim - 1 - k];
        if x_bit == 1 {
            // (1 - y)*0 + y*1 * acc + y*0 = y * acc
            acc = y * acc;
        } else {
            // (1 - y)*1 * acc + y*1 = (1 - y)*acc + y
            acc = (EF::ONE - y) * acc + y;
        }
        k += 1;
    }
    acc
}

/// Evaluates a univariate polynomial `coeffs[0] + coeffs[1]*x + ...` via Horner's method.
#[inline]
pub fn eval_univariate_poly(coeffs: &[EF], x: EF) -> EF {
    let mut acc = EF::ZERO;
    let mut i = coeffs.len();
    while i > 0 {
        i -= 1;
        acc = acc * x + coeffs[i];
    }
    acc
}

/// Computes `poly(0) + poly(1) = 2*coeffs[0] + sum_{i >= 1} coeffs[i]`.
#[inline]
pub fn eval_univariate_zero_plus_one(coeffs: &[EF]) -> EF {
    if coeffs.is_empty() {
        return EF::ZERO;
    }
    let mut acc = coeffs[0];
    for &c in coeffs {
        acc += c;
    }
    acc
}

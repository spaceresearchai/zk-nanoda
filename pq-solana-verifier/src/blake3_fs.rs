//! Bit-identical `no_std` Blake3 Fiat-Shamir duplex challenger, Merkle leaf/node
//! hashing (`0x00` / `0x01`), and SHA-256 public-values commitment check.
//!
//! On Solana SBF (`feature = "solana"`), delegates directly to the native
//! `sol_blake3` (`solana_program::blake3::hashv`) and `sol_sha256` syscalls (~100 CU/call).
//! On host (`feature = "host"`), delegates to the standard `blake3` and `sha2` crates.

use crate::field::{EF, F, P};

pub const DOMAIN_LEAF: u8 = 0x00;
pub const DOMAIN_NODE: u8 = 0x01;
pub const DOMAIN_FS_ABSORB: u8 = 0x10;
pub const DOMAIN_FS_SQUEEZE: u8 = 0x20;
pub const FS_INIT_LABEL: &[u8] = b"zk-nanoda-pq-blake3-v1";

#[cfg(all(not(feature = "host"), not(target_feature = "static-syscalls")))]
extern "C" {
    fn sol_sha256(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
}

#[cfg(all(not(feature = "host"), target_feature = "static-syscalls"))]
const fn murmur3_32(buf: &[u8], seed: u32) -> u32 {
    const fn pre_mix(buf: [u8; 4]) -> u32 {
        u32::from_le_bytes(buf)
            .wrapping_mul(0xcc9e2d51)
            .rotate_left(15)
            .wrapping_mul(0x1b873593)
    }
    let mut hash = seed;
    let mut i = 0;
    while i < buf.len() / 4 {
        hash ^= pre_mix([buf[i * 4], buf[i * 4 + 1], buf[i * 4 + 2], buf[i * 4 + 3]]);
        hash = hash.rotate_left(13);
        hash = hash.wrapping_mul(5).wrapping_add(0xe6546b64);
        i += 1;
    }
    match buf.len() % 4 {
        1 => hash ^= pre_mix([buf[i * 4], 0, 0, 0]),
        2 => hash ^= pre_mix([buf[i * 4], buf[i * 4 + 1], 0, 0]),
        3 => hash ^= pre_mix([buf[i * 4], buf[i * 4 + 1], buf[i * 4 + 2], 0]),
        _ => {}
    }
    hash ^= buf.len() as u32;
    hash ^= hash.wrapping_shr(16);
    hash = hash.wrapping_mul(0x85ebca6b);
    hash ^= hash.wrapping_shr(13);
    hash = hash.wrapping_mul(0xc2b2ae35);
    hash ^= hash.wrapping_shr(16);
    hash
}

#[cfg(all(not(feature = "host"), target_feature = "static-syscalls"))]
#[inline]
unsafe fn sol_sha256(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64 {
    #[repr(usize)]
    enum Syscall {
        Code = murmur3_32(b"sol_sha256", 0) as usize,
    }
    let f: extern "C" fn(*const u8, u64, *mut u8) -> u64 = core::mem::transmute(Syscall::Code);
    f(vals, val_len, hash_result)
}

/// Compact pure-Rust `no_std` BLAKE3 single-chunk (`<= 1,024 B`) hash implementation
/// bit-identical to the official BLAKE3 specification and `blake3` crate.
///
/// Runs directly on Solana Mainnet SBF even while Solana's `sol_blake3` feature gate
/// (`HTW2pSyErTj4BV6KBM9NZ9VBUJVxt7sacNWcf76wtzb3`) remains inactive on Mainnet.
#[cfg(any(not(feature = "host"), test))]
mod pure_blake3 {
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];
    const CHUNK_START: u32 = 1 << 0;
    const CHUNK_END: u32 = 1 << 1;
    const ROOT: u32 = 1 << 3;

    #[inline(always)]
    fn g(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32, mx: u32, my: u32) {
        *a = a.wrapping_add(*b).wrapping_add(mx);
        *d = (*d ^ *a).rotate_right(16);
        *c = c.wrapping_add(*d);
        *b = (*b ^ *c).rotate_right(12);
        *a = a.wrapping_add(*b).wrapping_add(my);
        *d = (*d ^ *a).rotate_right(8);
        *c = c.wrapping_add(*d);
        *b = (*b ^ *c).rotate_right(7);
    }

    #[inline(never)]
    fn compress_block(cv: &mut [u32; 8], block: &[u8; 64], block_len: u32, flags: u32) {
        let mut m = [0u32; 16];
        let mut i = 0;
        while i < 16 {
            let o = i * 4;
            m[i] = u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
            i += 1;
        }
        let mut s0 = cv[0];
        let mut s1 = cv[1];
        let mut s2 = cv[2];
        let mut s3 = cv[3];
        let mut s4 = cv[4];
        let mut s5 = cv[5];
        let mut s6 = cv[6];
        let mut s7 = cv[7];
        let mut s8 = IV[0];
        let mut s9 = IV[1];
        let mut s10 = IV[2];
        let mut s11 = IV[3];
        let mut s12 = 0u32;
        let mut s13 = 0u32;
        let mut s14 = block_len;
        let mut s15 = flags;

        let mut round = 0;
        while round < 7 {
            g(&mut s0, &mut s4, &mut s8, &mut s12, m[0], m[1]);
            g(&mut s1, &mut s5, &mut s9, &mut s13, m[2], m[3]);
            g(&mut s2, &mut s6, &mut s10, &mut s14, m[4], m[5]);
            g(&mut s3, &mut s7, &mut s11, &mut s15, m[6], m[7]);
            g(&mut s0, &mut s5, &mut s10, &mut s15, m[8], m[9]);
            g(&mut s1, &mut s6, &mut s11, &mut s12, m[10], m[11]);
            g(&mut s2, &mut s7, &mut s8, &mut s13, m[12], m[13]);
            g(&mut s3, &mut s4, &mut s9, &mut s14, m[14], m[15]);
            round += 1;
            if round < 7 {
                m = [
                    m[2], m[6], m[3], m[10], m[7], m[0], m[4], m[13],
                    m[1], m[11], m[12], m[5], m[9], m[14], m[15], m[8],
                ];
            }
        }
        cv[0] = s0 ^ s8;
        cv[1] = s1 ^ s9;
        cv[2] = s2 ^ s10;
        cv[3] = s3 ^ s11;
        cv[4] = s4 ^ s12;
        cv[5] = s5 ^ s13;
        cv[6] = s6 ^ s14;
        cv[7] = s7 ^ s15;
    }

    #[inline(never)]
    pub fn hashv_single_chunk(slices: &[&[u8]]) -> [u8; 32] {
        let mut total_len = 0usize;
        for s in slices {
            total_len += s.len();
        }
        // All PQ STARK verifier Blake3 calls are <= 257 bytes (<= 1,024 B single chunk).
        debug_assert!(total_len <= 1024);

        let mut cv = IV;
        let mut block = [0u8; 64];
        let mut blen = 0usize;
        let mut seen = 0usize;
        let mut first_block = true;

        for &s in slices {
            let mut off = 0usize;
            while off < s.len() {
                let take = (64 - blen).min(s.len() - off);
                block[blen..blen + take].copy_from_slice(&s[off..off + take]);
                blen += take;
                off += take;
                seen += take;
                // Only flush a full 64-byte block if MORE bytes remain; keep the final block
                // so it receives `CHUNK_END | ROOT`.
                if blen == 64 && seen < total_len {
                    let flags = if first_block { CHUNK_START } else { 0 };
                    compress_block(&mut cv, &block, 64, flags);
                    first_block = false;
                    block = [0u8; 64];
                    blen = 0;
                }
            }
        }

        let flags = (if first_block { CHUNK_START } else { 0 }) | CHUNK_END | ROOT;
        compress_block(&mut cv, &block, blen as u32, flags);

        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&cv[i].to_le_bytes());
            i += 1;
        }
        out
    }
}

#[inline(never)]
pub fn blake3_hashv(slices: &[&[u8]]) -> [u8; 32] {
    #[cfg(not(feature = "host"))]
    {
        pure_blake3::hashv_single_chunk(slices)
    }
    #[cfg(feature = "host")]
    {
        let mut h = blake3::Hasher::new();
        for s in slices {
            h.update(s);
        }
        *h.finalize().as_bytes()
    }
}

#[inline]
pub fn sha256_hash(data: &[u8]) -> [u8; 32] {
    #[cfg(not(feature = "host"))]
    {
        let slices: &[&[u8]] = &[data];
        let mut out = [0u8; 32];
        unsafe {
            sol_sha256(slices.as_ptr() as *const u8, 1u64, out.as_mut_ptr());
        }
        out
    }
    #[cfg(feature = "host")]
    {
        use sha2::Digest;
        let out = sha2::Sha256::digest(data);
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }
}

/// 2-to-1 Blake3 Merkle internal node compression (`DOMAIN_NODE = 0x01`).
#[inline(never)]
pub fn blake3_compress(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    blake3_hashv(&[&[DOMAIN_NODE], &left, &right])
}

/// Blake3 hash of canonical little-endian `u32` KoalaBear field elements (`DOMAIN_LEAF = 0x00`).
/// Accepts raw canonical LE u32 bytes (already validated `< P`) for zero-copy SBF efficiency!
#[inline(never)]
pub fn blake3_hash_canonical_u32_bytes(le_bytes: &[u8]) -> [u8; 32] {
    blake3_hashv(&[&[DOMAIN_LEAF], le_bytes])
}

/// Blake3 hash of a slice of canonical `u32` values (`< P`).
/// Max 64 elements (stack buffer 256 B — tiny for SBF).
#[inline(never)]
pub fn blake3_hash_u32_slice(vals: &[u32]) -> [u8; 32] {
    let mut buf = [0u8; 256];
    let n = vals.len();
    debug_assert!(n <= 64);
    let mut i = 0;
    while i < n {
        buf[i * 4..i * 4 + 4].copy_from_slice(&vals[i].to_le_bytes());
        i += 1;
    }
    blake3_hashv(&[&[DOMAIN_LEAF], &buf[..n * 4]])
}

/// Verifies a single Blake3 Merkle opening from leaf digest up to `expected_root`.
#[inline(never)]
pub fn verify_merkle_path(
    leaf_digest: [u8; 32],
    mut index: usize,
    path_bytes: &[u8],
    path_len: usize,
    expected_root: [u8; 32],
) -> bool {
    if path_bytes.len() != path_len * 32 {
        return false;
    }
    let mut cur = leaf_digest;
    let mut level = 0;
    while level < path_len {
        let mut sibling = [0u8; 32];
        sibling.copy_from_slice(&path_bytes[level * 32..(level + 1) * 32]);
        let (left, right) = if (index & 1) == 0 {
            (cur, sibling)
        } else {
            (sibling, cur)
        };
        cur = blake3_compress(left, right);
        index >>= 1;
        level += 1;
    }
    index == 0 && cur == expected_root
}

/// Fixed 104-byte `#[repr(C)]` Blake3 Fiat-Shamir duplex challenger.
/// Bit-identical to `zk_nanoda_host::pq_blake3::Blake3Challenger`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Blake3Challenger {
    pub state: [u8; 32],
    pub absorb_buf: [u8; 32],
    pub output_buf: [u8; 32],
    pub squeeze_counter: u32,
    pub absorb_len: u8,
    pub output_rem: u8,
    pub _pad: [u8; 2],
}

impl Default for Blake3Challenger {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3Challenger {
    pub fn new() -> Self {
        let init = blake3_hashv(&[FS_INIT_LABEL]);
        Self {
            state: init,
            absorb_buf: [0u8; 32],
            output_buf: [0u8; 32],
            squeeze_counter: 0,
            absorb_len: 0,
            output_rem: 0,
            _pad: [0u8; 2],
        }
    }

    #[inline(never)]
    pub fn flush_absorb(&mut self) {
        if self.absorb_len > 0 {
            let len = self.absorb_len as usize;
            self.state = blake3_hashv(&[&[DOMAIN_FS_ABSORB], &self.state, &self.absorb_buf[..len]]);
            self.absorb_len = 0;
            self.squeeze_counter = 0;
            self.output_rem = 0;
        }
    }

    #[inline(never)]
    pub fn observe_bytes(&mut self, bytes: &[u8]) {
        self.output_rem = 0;
        self.squeeze_counter = 0;
        let mut off = 0;
        while off < bytes.len() {
            let space = 32 - (self.absorb_len as usize);
            let take = space.min(bytes.len() - off);
            let start = self.absorb_len as usize;
            self.absorb_buf[start..start + take].copy_from_slice(&bytes[off..off + take]);
            self.absorb_len += take as u8;
            off += take;
            if self.absorb_len == 32 {
                self.flush_absorb();
            }
        }
    }

    #[inline(never)]
    pub fn observe_u32(&mut self, canonical: u32) {
        self.observe_bytes(&canonical.to_le_bytes());
    }

    #[inline(never)]
    pub fn observe_f(&mut self, val: F) {
        self.observe_u32(val.as_canonical_u32());
    }

    #[inline(never)]
    pub fn observe_digest(&mut self, d: [u8; 32]) {
        self.observe_bytes(&d);
    }

    #[inline(never)]
    pub fn observe_ef(&mut self, ef: EF) {
        self.observe_bytes(&ef.to_le_bytes());
    }

    #[inline(never)]
    pub fn observe_ef_slice(&mut self, slice: &[EF]) {
        for &e in slice {
            self.observe_ef(e);
        }
    }

    #[inline(never)]
    pub fn observe_var_ef_slice(&mut self, slice: &[EF]) {
        self.observe_u32(slice.len() as u32);
        self.observe_ef_slice(slice);
    }

    #[inline(never)]
    pub fn next_u32(&mut self) -> u32 {
        self.flush_absorb();
        if self.output_rem == 0 {
            let ctr = self.squeeze_counter.to_le_bytes();
            self.output_buf = blake3_hashv(&[&[DOMAIN_FS_SQUEEZE], &self.state, &ctr]);
            self.squeeze_counter = self.squeeze_counter.wrapping_add(1);
            self.output_rem = 8;
        }
        let idx = (8 - self.output_rem) as usize;
        self.output_rem -= 1;
        let o = idx * 4;
        u32::from_le_bytes([
            self.output_buf[o],
            self.output_buf[o + 1],
            self.output_buf[o + 2],
            self.output_buf[o + 3],
        ])
    }

    #[inline(never)]
    pub fn sample_f(&mut self) -> F {
        loop {
            let w = self.next_u32() & 0x7fff_ffff;
            if w < P {
                return F::from_canonical_u32(w);
            }
        }
    }

    #[inline(never)]
    pub fn sample_ef(&mut self) -> EF {
        EF::new(self.sample_f(), self.sample_f(), self.sample_f(), self.sample_f())
    }

    #[inline(never)]
    pub fn sample_bits(&mut self, bits: usize) -> usize {
        if bits == 0 {
            return 0;
        }
        let w = self.next_u32();
        if bits == 32 {
            w as usize
        } else {
            (w as usize) & ((1usize << bits) - 1)
        }
    }

    #[inline]
    pub fn check_witness(&mut self, bits: usize, witness: F) -> bool {
        self.observe_f(witness);
        self.sample_bits(bits) == 0
    }
}

#[cfg(all(test, feature = "host"))]
mod tests {
    use super::*;

    #[test]
    fn pure_blake3_matches_official_crate_across_all_lengths() {
        for len in [0usize, 1, 22, 33, 37, 63, 64, 65, 127, 128, 129, 256, 257, 512, 1023, 1024] {
            let data: alloc::vec::Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            let expected = *blake3::hash(&data).as_bytes();
            let got = pure_blake3::hashv_single_chunk(&[&data]);
            assert_eq!(got, expected, "mismatch for single-slice len={len}");
            if len >= 3 {
                let got_multi = pure_blake3::hashv_single_chunk(&[&data[..1], &data[1..len / 2], &data[len / 2..]]);
                assert_eq!(got_multi, expected, "mismatch for multi-slice len={len}");
            }
        }
    }
}

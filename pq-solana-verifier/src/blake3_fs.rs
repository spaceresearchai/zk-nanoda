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

#[cfg(not(feature = "host"))]
extern "C" {
    fn sol_blake3(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
    fn sol_sha256(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
}

#[inline]
pub fn blake3_hashv(slices: &[&[u8]]) -> [u8; 32] {
    #[cfg(not(feature = "host"))]
    {
        let mut out = [0u8; 32];
        unsafe {
            sol_blake3(
                slices.as_ptr() as *const u8,
                slices.len() as u64,
                out.as_mut_ptr(),
            );
        }
        out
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
#[inline]
pub fn blake3_compress(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    blake3_hashv(&[&[DOMAIN_NODE], &left, &right])
}

/// Blake3 hash of canonical little-endian `u32` KoalaBear field elements (`DOMAIN_LEAF = 0x00`).
/// Accepts raw canonical LE u32 bytes (already validated `< P`) for zero-copy SBF efficiency!
#[inline]
pub fn blake3_hash_canonical_u32_bytes(le_bytes: &[u8]) -> [u8; 32] {
    blake3_hashv(&[&[DOMAIN_LEAF], le_bytes])
}

/// Blake3 hash of a slice of canonical `u32` values (`< P`).
/// Max 64 elements (stack buffer 256 B — tiny for SBF).
#[inline]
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
#[inline]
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

    #[inline]
    pub fn flush_absorb(&mut self) {
        if self.absorb_len > 0 {
            let len = self.absorb_len as usize;
            self.state = blake3_hashv(&[&[DOMAIN_FS_ABSORB], &self.state, &self.absorb_buf[..len]]);
            self.absorb_len = 0;
            self.squeeze_counter = 0;
            self.output_rem = 0;
        }
    }

    #[inline]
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

    #[inline]
    pub fn observe_u32(&mut self, canonical: u32) {
        self.observe_bytes(&canonical.to_le_bytes());
    }

    #[inline]
    pub fn observe_f(&mut self, val: F) {
        self.observe_u32(val.as_canonical_u32());
    }

    #[inline]
    pub fn observe_digest(&mut self, d: [u8; 32]) {
        self.observe_bytes(&d);
    }

    #[inline]
    pub fn observe_ef(&mut self, ef: EF) {
        self.observe_bytes(&ef.to_le_bytes());
    }

    #[inline]
    pub fn observe_ef_slice(&mut self, slice: &[EF]) {
        for &e in slice {
            self.observe_ef(e);
        }
    }

    #[inline]
    pub fn observe_var_ef_slice(&mut self, slice: &[EF]) {
        self.observe_u32(slice.len() as u32);
        self.observe_ef_slice(slice);
    }

    #[inline]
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

    #[inline]
    pub fn sample_f(&mut self) -> F {
        loop {
            let w = self.next_u32() & 0x7fff_ffff;
            if w < P {
                return F::from_canonical_u32(w);
            }
        }
    }

    #[inline]
    pub fn sample_ef(&mut self) -> EF {
        EF::new(self.sample_f(), self.sample_f(), self.sample_f(), self.sample_f())
    }

    #[inline]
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

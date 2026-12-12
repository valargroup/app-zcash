//! BLAKE2s-256 and BLAKE2b-512 (RFC 7693) for Bonsai's hashes. The OS's BLAKE2b cannot take a key,
//! and the tree hashes resume BLAKE2s from the state after the public seed's block, so both are
//! here. Only full digests are computed: a hash truncated to a node keeps its first 20 bytes.
use zeroize::Zeroize;

const SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The working-vector words each of a round's eight G calls mixes: four columns, then four
/// diagonals.
const LANES: [[usize; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
];

const IV_S: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const IV_B: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// Working memory of BLAKE2s compressions: the block to compress and the round state. A
/// key setup or signing step reuses one across its tree hashes, so the secrets that pass through
/// are erased once, on drop, instead of after each of the many thousands of hashes in a step.
pub(super) struct Scratch {
    pub(super) block: [u8; 64],
    m: [u32; 16],
    v: [u32; 16],
}

impl Scratch {
    /// Zeroed working memory.
    pub(super) const fn new() -> Self {
        Self {
            block: [0; 64],
            m: [0; 16],
            v: [0; 16],
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.block.zeroize();
        self.m.zeroize();
        self.v.zeroize();
    }
}

/// The BLAKE2s-256 state after `scratch.block`, the first block of a longer input: unkeyed,
/// sequential mode, 32-byte digest, with the 8-byte personalization `personal`.
#[optimize(speed)]
pub(super) fn blake2s_midstate(scratch: &mut Scratch, personal: &[u8; 8]) -> [u32; 8] {
    let mut h = IV_S;
    h[0] ^= 0x0101_0020;
    let (low, high) = personal.split_at(4);
    h[6] ^= u32::from_le_bytes(low.try_into().unwrap());
    h[7] ^= u32::from_le_bytes(high.try_into().unwrap());
    compress_s(&mut h, scratch, 64, false);
    h
}

/// The first 20 bytes of BLAKE2s-256 over a 64-byte block that left `midstate`, then the first
/// `len` bytes of `scratch.block`, which are the last block: 1 to 64 bytes.
#[optimize(speed)]
pub(super) fn blake2s_node(midstate: &[u32; 8], scratch: &mut Scratch, len: usize) -> [u8; 20] {
    scratch.block[len..].fill(0);
    let mut h = *midstate;
    // The input is at most two blocks long.
    compress_s(&mut h, scratch, 64 + len as u32, true);
    let mut node = [0; 20];
    for (out, word) in node.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *out = word.to_le_bytes();
    }
    node
}

/// Compresses `scratch.block` into `h`, `count` input bytes having been hashed through it.
#[optimize(speed)]
fn compress_s(h: &mut [u32; 8], scratch: &mut Scratch, count: u32, last: bool) {
    let Scratch { block, m, v } = scratch;
    for (word, bytes) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV_S);
    v[12] ^= count;
    if last {
        v[14] = !v[14];
    }
    rounds_s(v, m);
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// BLAKE2s's ten rounds, in Thumb-2 assembly from valargroup/bonsai (Apache-2.0), which signs
/// about a third faster than compiled Rust. It erases its stack copy of the message.
#[cfg(target_feature = "thumb2")]
#[optimize(speed)]
fn rounds_s(v: &mut [u32; 16], m: &[u32; 16]) {
    /// The message schedule as byte offsets into the message words.
    const OFFSETS: [[u8; 16]; 10] = {
        let mut offsets = SIGMA;
        let mut i = 0;
        while i < 160 {
            offsets[i / 16][i % 16] *= 4;
            i += 1;
        }
        offsets
    };
    // SAFETY: both arrays hold 16 aligned words, and every offset is a multiple of four below 64.
    // The routine writes only `v` and keeps no pointer.
    unsafe { b2s_rounds(v, m, &OFFSETS) }
}

#[cfg(target_feature = "thumb2")]
core::arch::global_asm!(include_str!("blake2s_rounds.S"), options(raw));

#[cfg(target_feature = "thumb2")]
unsafe extern "C" {
    fn b2s_rounds(v: &mut [u32; 16], m: &[u32; 16], offsets: &[[u8; 16]; 10]);
}

/// BLAKE2s's ten rounds, for targets without Thumb-2 (Nano X).
#[cfg(not(target_feature = "thumb2"))]
#[optimize(speed)]
fn rounds_s(v: &mut [u32; 16], m: &[u32; 16]) {
    for s in &SIGMA {
        for (lane, [a, b, c, d]) in LANES.iter().enumerate() {
            let (x, y) = (m[s[2 * lane] as usize], m[s[2 * lane + 1] as usize]);
            v[*a] = v[*a].wrapping_add(v[*b]).wrapping_add(x);
            v[*d] = (v[*d] ^ v[*a]).rotate_right(16);
            v[*c] = v[*c].wrapping_add(v[*d]);
            v[*b] = (v[*b] ^ v[*c]).rotate_right(12);
            v[*a] = v[*a].wrapping_add(v[*b]).wrapping_add(y);
            v[*d] = (v[*d] ^ v[*a]).rotate_right(8);
            v[*c] = v[*c].wrapping_add(v[*d]);
            v[*b] = (v[*b] ^ v[*c]).rotate_right(7);
        }
    }
}

/// BLAKE2b-512, unkeyed or keyed, over input given in parts. A clone resumes from the same point.
/// The state and the buffered block are erased on drop, since a keyed one holds the key.
#[derive(Clone)]
pub(super) struct Blake2b {
    h: [u64; 8],
    block: [u8; 128],
    /// Bytes in `block`, which is compressed only once more input follows: the last block must
    /// be compressed as the last.
    filled: usize,
    /// Bytes compressed so far.
    count: u64,
}

impl Blake2b {
    /// Starts an unkeyed hash.
    pub(super) fn new() -> Self {
        Self::keyed(&[])
    }

    /// Starts a hash keyed by `key`, at most 64 bytes. A keyed hash must then take a nonempty
    /// input, as all of Bonsai's do.
    pub(super) fn keyed(key: &[u8]) -> Self {
        let mut h = IV_B;
        // Sequential mode, the key length and a 64-byte digest. The key fits a byte.
        h[0] ^= 0x0101_0040 | ((key.len() as u64) << 8);
        let mut state = Self {
            h,
            block: [0; 128],
            filled: 0,
            count: 0,
        };
        if !key.is_empty() {
            state.block[..key.len()].copy_from_slice(key);
            state.filled = 128;
        }
        state
    }

    /// Starts a hash keyed by `key`, which may be empty, with a 16-byte personalization. The
    /// personalization changes only the initial state.
    pub(super) fn personal(key: &[u8], personal: &[u8; 16]) -> Self {
        let mut state = Self::keyed(key);
        let (low, high) = personal.split_at(8);
        state.h[6] ^= u64::from_le_bytes(low.try_into().unwrap());
        state.h[7] ^= u64::from_le_bytes(high.try_into().unwrap());
        state
    }

    /// Resumes an unkeyed hash after its first block, from that block's [`blake2b_midstate`].
    pub(super) fn resume(midstate: &[u64; 8]) -> Self {
        let mut state = Self::new();
        state.h = *midstate;
        state.count = 128;
        state
    }

    /// Appends `input`.
    #[optimize(speed)]
    pub(super) fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.filled == 128 {
                self.count += 128;
                compress_b(&mut self.h, &self.block, self.count, false);
                self.filled = 0;
            }
            let take = input.len().min(128 - self.filled);
            self.block[self.filled..self.filled + take].copy_from_slice(&input[..take]);
            self.filled += take;
            input = &input[take..];
        }
    }

    /// The digest of everything appended.
    #[optimize(speed)]
    pub(super) fn finalize(mut self) -> [u8; 64] {
        self.block[self.filled..].fill(0);
        // `filled` is at most 128.
        self.count += self.filled as u64;
        compress_b(&mut self.h, &self.block, self.count, true);
        let mut digest = [0; 64];
        for (out, word) in digest.as_chunks_mut::<8>().0.iter_mut().zip(self.h) {
            *out = word.to_le_bytes();
        }
        digest
    }

    /// The first 20 bytes of the digest.
    pub(super) fn node(self) -> [u8; 20] {
        let mut digest = self.finalize();
        let node = digest[..20].try_into().unwrap();
        digest.zeroize();
        node
    }
}

impl Drop for Blake2b {
    fn drop(&mut self) {
        self.h.zeroize();
        self.block.zeroize();
    }
}

/// The BLAKE2b-512 state after `block`, the first block of a longer unkeyed input.
pub(super) fn blake2b_midstate(block: &[u8; 128]) -> [u64; 8] {
    // Sequential mode, unkeyed, 64-byte digest, as in `Blake2b::new`.
    let mut h = IV_B;
    h[0] ^= 0x0101_0040;
    compress_b(&mut h, block, 128, false);
    h
}

/// Compresses one BLAKE2b block into `h`, `count` input bytes having been hashed through it.
#[optimize(speed)]
fn compress_b(h: &mut [u64; 8], block: &[u8; 128], count: u64, last: bool) {
    let mut m = [0u64; 16];
    for (word, bytes) in m.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV_B);
    v[12] ^= count;
    if last {
        v[14] = !v[14];
    }
    for round in 0..12 {
        let s = &SIGMA[round % 10];
        for (lane, [a, b, c, d]) in LANES.iter().enumerate() {
            let (x, y) = (m[s[2 * lane] as usize], m[s[2 * lane + 1] as usize]);
            v[*a] = v[*a].wrapping_add(v[*b]).wrapping_add(x);
            v[*d] = (v[*d] ^ v[*a]).rotate_right(32);
            v[*c] = v[*c].wrapping_add(v[*d]);
            v[*b] = (v[*b] ^ v[*c]).rotate_right(24);
            v[*a] = v[*a].wrapping_add(v[*b]).wrapping_add(y);
            v[*d] = (v[*d] ^ v[*a]).rotate_right(16);
            v[*c] = v[*c].wrapping_add(v[*d]);
            v[*b] = (v[*b] ^ v[*c]).rotate_right(63);
        }
    }
    m.zeroize();
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
    v.zeroize();
}

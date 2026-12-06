//! Bonsai's SHA-256 and SHA-512, ported from the valargroup/bonsai research signer, in plain Rust with no data-dependent branches or table
//! lookups: the compressions, the schedules of fixed padding blocks, and the word blocks F and
//! T hash. The compressions suit the small instruction cache of Ledger's ST33K1 chips. The
//! message schedule is expanded in its own loop, then the rounds run eight (SHA-256) or four
//! (SHA-512) per pass with the working variables renamed instead of moved. Callers keep the
//! schedule's scratch space across compressions, so none clears a fresh array.
use super::N;

/// SHA-256's initial state.
pub(super) const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-512's initial state.
pub(super) const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// SHA-512's round constants (FIPS 180-4).
pub(super) static K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// SHA-256's round constants: the high halves of SHA-512's first 64.
pub(super) static K256: [u32; 64] = {
    let mut k = [0; 64];
    let mut i = 0;
    while i < 64 {
        k[i] = (K512[i] >> 32) as u32;
        i += 1;
    }
    k
};

/// SHA-256's choice: each bit from `f` where `e` has a one, else from `g`.
#[inline(always)]
fn ch32(e: u32, f: u32, g: u32) -> u32 {
    g ^ (e & (f ^ g))
}
/// SHA-256's majority: each bit set where at least two inputs have it.
#[inline(always)]
fn maj32(a: u32, b: u32, c: u32) -> u32 {
    (a & b) | (c & (a | b))
}
/// One SHA-256 round on renamed working variables: adds `t1` into `d` and leaves the new `a`
/// in `h`, so the caller shifts the names by one instead of moving eight words.
macro_rules! round256 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $kw:expr) => {
        let t1 = $h
            .wrapping_add($e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25))
            .wrapping_add(ch32($e, $f, $g))
            .wrapping_add($kw);
        $d = $d.wrapping_add(t1);
        $h = t1
            .wrapping_add($a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22))
            .wrapping_add(maj32($a, $b, $c));
    };
}

/// Eight SHA-256 rounds over schedule words `w` and constants `k`. The names shift by one each
/// round, so after eight they are back where they started.
macro_rules! eight_rounds256 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $w:expr, $k:expr) => {
        round256!($a, $b, $c, $d, $e, $f, $g, $h, $w[0].wrapping_add($k[0]));
        round256!($h, $a, $b, $c, $d, $e, $f, $g, $w[1].wrapping_add($k[1]));
        round256!($g, $h, $a, $b, $c, $d, $e, $f, $w[2].wrapping_add($k[2]));
        round256!($f, $g, $h, $a, $b, $c, $d, $e, $w[3].wrapping_add($k[3]));
        round256!($e, $f, $g, $h, $a, $b, $c, $d, $w[4].wrapping_add($k[4]));
        round256!($d, $e, $f, $g, $h, $a, $b, $c, $w[5].wrapping_add($k[5]));
        round256!($c, $d, $e, $f, $g, $h, $a, $b, $w[6].wrapping_add($k[6]));
        round256!($b, $c, $d, $e, $f, $g, $h, $a, $w[7].wrapping_add($k[7]));
    };
}

/// Writes the SHA-256 message schedule of `block`, all 64 words, into `w`.
#[inline(always)]
fn schedule256(block: &[u32; 16], w: &mut [u32; 64]) {
    w[..16].copy_from_slice(block);
    for i in 16..64 {
        let (w2, w15) = (w[i - 2], w[i - 15]);
        w[i] = (w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10))
            .wrapping_add(w[i - 7])
            .wrapping_add(w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3))
            .wrapping_add(w[i - 16]);
    }
}

/// One SHA-256 compression of the 16 message words `block` into `state`, with `w` as scratch
/// space for the schedule.
pub(super) fn compress256(state: &mut [u32; 8], block: &[u32; 16], w: &mut [u32; 64]) {
    schedule256(block, w);
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (w, k) in w.as_chunks::<8>().0.iter().zip(K256.as_chunks::<8>().0) {
        eight_rounds256!(a, b, c, d, e, f, g, h, w, k);
    }
    for (word, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.wrapping_add(value);
    }
}

/// The first five rounds of a SHA-256 block, kept for blocks whose first five message words
/// stay fixed, such as the steps along one hash chain. Rounds 0 to 4 read only those words.
#[derive(Clone, Copy)]
pub(super) struct Prefix256 {
    /// The chaining state the blocks start from, added back after the last round.
    start: [u32; 8],
    /// The working variables after round 4, in the usual order.
    mid: [u32; 8],
}

impl Prefix256 {
    /// Runs rounds 0 to 4 of `block` from `start`.
    pub(super) fn new(start: &[u32; 8], block: &[u32; 16]) -> Self {
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *start;
        round256!(a, b, c, d, e, f, g, h, block[0].wrapping_add(K256[0]));
        round256!(h, a, b, c, d, e, f, g, block[1].wrapping_add(K256[1]));
        round256!(g, h, a, b, c, d, e, f, block[2].wrapping_add(K256[2]));
        round256!(f, g, h, a, b, c, d, e, block[3].wrapping_add(K256[3]));
        round256!(e, f, g, h, a, b, c, d, block[4].wrapping_add(K256[4]));
        // Five renamings put the variable for the new `a` in `d`.
        Self {
            start: *start,
            mid: [d, e, f, g, h, a, b, c],
        }
    }

    /// The chaining state after compressing `block` from the prefix's start state, with `w` as
    /// scratch space for the schedule. Message words 0 to 4 of `block` must be the ones the
    /// prefix was made from.
    pub(super) fn compress(&self, block: &[u32; 16], w: &mut [u32; 64]) -> [u32; 8] {
        schedule256(block, w);
        // Name the working variables as round 5 of a pass expects them.
        let [mut d, mut e, mut f, mut g, mut h, mut a, mut b, mut c] = self.mid;
        round256!(d, e, f, g, h, a, b, c, w[5].wrapping_add(K256[5]));
        round256!(c, d, e, f, g, h, a, b, w[6].wrapping_add(K256[6]));
        round256!(b, c, d, e, f, g, h, a, w[7].wrapping_add(K256[7]));
        for (w, k) in w[8..]
            .as_chunks::<8>()
            .0
            .iter()
            .zip(K256[8..].as_chunks::<8>().0)
        {
            eight_rounds256!(a, b, c, d, e, f, g, h, w, k);
        }
        let mut state = self.start;
        for (word, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *word = word.wrapping_add(value);
        }
        state
    }
}

/// [`ch32`] on 64-bit words, for SHA-512.
#[inline(always)]
fn ch64(e: u64, f: u64, g: u64) -> u64 {
    g ^ (e & (f ^ g))
}
/// [`maj32`] on 64-bit words, for SHA-512.
#[inline(always)]
fn maj64(a: u64, b: u64, c: u64) -> u64 {
    (a & b) | (c & (a | b))
}
/// SHA-512's Σ1, ROR 14 ^ ROR 18 ^ ROR 41, over 32-bit halves.
#[inline(always)]
fn big_sigma1(x: u64) -> u64 {
    let (h, l) = ((x >> 32) as u32, x as u32);
    let hi = (h >> 14) ^ (h >> 18) ^ (h << 23) ^ (l << 18) ^ (l << 14) ^ (l >> 9);
    let lo = (l >> 14) ^ (l >> 18) ^ (l << 23) ^ (h << 18) ^ (h << 14) ^ (h >> 9);
    (u64::from(hi) << 32) | u64::from(lo)
}

/// SHA-512's Σ0, ROR 28 ^ ROR 34 ^ ROR 39, over 32-bit halves.
#[inline(always)]
fn big_sigma0(x: u64) -> u64 {
    let (h, l) = ((x >> 32) as u32, x as u32);
    let hi = (h >> 28) ^ (h << 30) ^ (h << 25) ^ (l << 4) ^ (l >> 2) ^ (l >> 7);
    let lo = (l >> 28) ^ (l << 30) ^ (l << 25) ^ (h << 4) ^ (h >> 2) ^ (h >> 7);
    (u64::from(hi) << 32) | u64::from(lo)
}

/// [`round256`] for SHA-512.
macro_rules! round512 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $kw:expr) => {
        let t1 = $h
            .wrapping_add(big_sigma1($e))
            .wrapping_add(ch64($e, $f, $g))
            .wrapping_add($kw);
        $d = $d.wrapping_add(t1);
        $h = t1
            .wrapping_add(big_sigma0($a))
            .wrapping_add(maj64($a, $b, $c));
    };
}

/// SHA-512's σ0, ROR 1 ^ ROR 8 ^ SHR 7, written over 32-bit halves so each half is five or six
/// shifted XORs.
#[inline(always)]
fn small_sigma0(x: u64) -> u64 {
    let (h, l) = ((x >> 32) as u32, x as u32);
    let hi = (h >> 1) ^ (h >> 8) ^ (h >> 7) ^ (l << 31) ^ (l << 24);
    let lo = (l >> 1) ^ (l >> 8) ^ (l >> 7) ^ (h << 31) ^ (h << 24) ^ (h << 25);
    (u64::from(hi) << 32) | u64::from(lo)
}

/// SHA-512's σ1, ROR 19 ^ ROR 61 ^ SHR 6, written like [`small_sigma0`].
#[inline(always)]
fn small_sigma1(x: u64) -> u64 {
    let (h, l) = ((x >> 32) as u32, x as u32);
    let hi = (h >> 19) ^ (h >> 6) ^ (h << 3) ^ (l << 13) ^ (l >> 29);
    let lo = (l >> 19) ^ (l >> 6) ^ (l << 3) ^ (h << 13) ^ (h >> 29) ^ (h << 26);
    (u64::from(hi) << 32) | u64::from(lo)
}

/// One SHA-512 compression of the 16 message words `block` into `state`, with `w` as scratch
/// space for the schedule. Four rounds run per pass, after which the working variables are
/// rotated back by four names.
pub(super) fn compress512(state: &mut [u64; 8], block: &[u64; 16], w: &mut [u64; 80]) {
    w[..16].copy_from_slice(block);
    for i in 16..80 {
        w[i] = small_sigma1(w[i - 2])
            .wrapping_add(w[i - 7])
            .wrapping_add(small_sigma0(w[i - 15]))
            .wrapping_add(w[i - 16]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (w, k) in w.as_chunks::<4>().0.iter().zip(K512.as_chunks::<4>().0) {
        round512!(a, b, c, d, e, f, g, h, w[0].wrapping_add(k[0]));
        round512!(h, a, b, c, d, e, f, g, w[1].wrapping_add(k[1]));
        round512!(g, h, a, b, c, d, e, f, w[2].wrapping_add(k[2]));
        round512!(f, g, h, a, b, c, d, e, w[3].wrapping_add(k[3]));
        (a, b, c, d, e, f, g, h) = (e, f, g, h, a, b, c, d);
    }
    for (word, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.wrapping_add(value);
    }
}

/// The big-endian words of a 64-byte block.
pub(super) fn be32(bytes: &[u8; 64]) -> [u32; 16] {
    core::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
}

/// The big-endian words of a 128-byte block.
pub(super) fn be64(bytes: &[u8; 128]) -> [u64; 16] {
    core::array::from_fn(|i| u64::from_be_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap()))
}

/// A node's five big-endian words.
pub(super) fn node_words(node: &[u8; N]) -> [u32; 5] {
    core::array::from_fn(|i| u32::from_be_bytes(node[4 * i..4 * i + 4].try_into().unwrap()))
}

/// The node five big-endian words spell.
pub(super) fn words_node(words: &[u32; 5]) -> [u8; N] {
    let mut node = [0; N];
    for (bytes, word) in node.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    node
}

/// F's output, the first 20 bytes of a SHA-256 state, as words.
pub(super) fn f_output(state: &[u32; 8]) -> [u32; 5] {
    [state[0], state[1], state[2], state[3], state[4]]
}

/// T's output, the first 20 bytes of a SHA-512 state, as 32-bit words.
pub(super) fn t_output(state: &[u64; 8]) -> [u32; 5] {
    let [h0, h1, h2, ..] = *state;
    [
        (h0 >> 32) as u32,
        h0 as u32,
        (h1 >> 32) as u32,
        h1 as u32,
        (h2 >> 32) as u32,
    ]
}

/// An F block as SHA-256 words: a 22-byte address, the value from byte 22, the padding and the
/// length. Address words 1 and 2 straddle message words 3 to 5, and the value words 5 to 10.
#[derive(Clone, Copy)]
pub(super) struct FWords(pub(super) [u32; 16]);

impl FWords {
    /// The block for `address`, with the value words zero.
    pub(super) fn new(address: &[u8; 22]) -> Self {
        let mut block = [0; 64];
        block[..22].copy_from_slice(address);
        block[22 + N] = 0x80;
        block[56..].copy_from_slice(&(((64 + 22 + N) * 8) as u64).to_be_bytes());
        Self(be32(&block))
    }

    /// Sets address words 1 and 2 and the value.
    pub(super) fn set(&mut self, word1: u32, word2: u32, value: &[u32; 5]) {
        let w = &mut self.0;
        w[3] = (w[3] & 0xffff_0000) | (word1 >> 16);
        w[4] = (word1 << 16) | (word2 >> 16);
        w[5] = (word2 << 16) | (value[0] >> 16);
        w[6] = (value[0] << 16) | (value[1] >> 16);
        w[7] = (value[1] << 16) | (value[2] >> 16);
        w[8] = (value[2] << 16) | (value[3] >> 16);
        w[9] = (value[3] << 16) | (value[4] >> 16);
        w[10] = (value[4] << 16) | 0x8000;
    }
}

/// A two-node T block as SHA-512 words: a 22-byte address, the left and right nodes from byte
/// 22, the padding and the length.
#[derive(Clone, Copy)]
pub(super) struct TWords(pub(super) [u64; 16]);

impl TWords {
    /// The block for `address`, with the node words zero.
    pub(super) fn new(address: &[u8; 22]) -> Self {
        let mut block = [0; 128];
        block[..22].copy_from_slice(address);
        block[22 + 2 * N] = 0x80;
        block[112..].copy_from_slice(&(((128 + 22 + 2 * N) * 8) as u128).to_be_bytes());
        Self(be64(&block))
    }

    /// Sets address words 1 and 2 and the two nodes.
    pub(super) fn set(&mut self, word1: u32, word2: u32, left: &[u32; 5], right: &[u32; 5]) {
        let x = &mut self.0;
        let [l0, l1, l2, l3, l4] = left.map(u64::from);
        let [r0, r1, r2, r3, r4] = right.map(u64::from);
        let (word1, word2) = (u64::from(word1), u64::from(word2));
        x[1] = (x[1] & !0xffff) | (word1 >> 16);
        x[2] = ((word1 & 0xffff) << 48) | (word2 << 16) | (l0 >> 16);
        x[3] = ((l0 & 0xffff) << 48) | (l1 << 16) | (l2 >> 16);
        x[4] = ((l2 & 0xffff) << 48) | (l3 << 16) | (l4 >> 16);
        x[5] = ((l4 & 0xffff) << 48) | (r0 << 16) | (r1 >> 16);
        x[6] = ((r1 & 0xffff) << 48) | (r2 << 16) | (r3 >> 16);
        x[7] = ((r3 & 0xffff) << 48) | (r4 << 16) | 0x8000;
    }
}

/// SHA-512 over bytes, for the few hashes outside the trees: key derivation, the pruned nodes and
/// the key tag.
pub(super) struct Sha512 {
    state: [u64; 8],
    block: [u8; 128],
    len: usize,
    total: u128,
}

impl Sha512 {
    pub(super) fn new() -> Self {
        Self {
            state: SHA512_IV,
            block: [0; 128],
            len: 0,
            total: 0,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        // Inputs here are a few hundred bytes at most.
        self.total += data.len() as u128;
        while !data.is_empty() {
            let take = data.len().min(128 - self.len);
            self.block[self.len..self.len + take].copy_from_slice(&data[..take]);
            (self.len, data) = (self.len + take, &data[take..]);
            if self.len == 128 {
                compress512(&mut self.state, &be64(&self.block), &mut [0; 80]);
                self.len = 0;
            }
        }
    }

    pub(super) fn finalize(mut self) -> [u8; 64] {
        let bits = self.total * 8;
        self.block[self.len..].fill(0);
        self.block[self.len] = 0x80;
        if self.len + 17 > 128 {
            compress512(&mut self.state, &be64(&self.block), &mut [0; 80]);
            self.block = [0; 128];
        }
        self.block[112..].copy_from_slice(&bits.to_be_bytes());
        compress512(&mut self.state, &be64(&self.block), &mut [0; 80]);
        let mut out = [0; 64];
        for (bytes, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        self.block.fill(0);
        out
    }
}

/// HMAC-SHA-512 of the concatenated `parts` under `key`, which is at most one block long.
pub(super) fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let pad = |byte: u8| {
        let mut block = [byte; 128];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block
    };
    let mut inner = Sha512::new();
    inner.update(&pad(0x36));
    for part in parts {
        inner.update(part);
    }
    let inner = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(&pad(0x5c));
    outer.update(&inner);
    outer.finalize()
}

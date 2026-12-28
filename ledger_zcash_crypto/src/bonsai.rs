//! The public key of a Bonsai Lite key for regular signing, worked out in little memory.
//!
//! The key is the root of a tree of 1,024 one-time keys. Bonsai's own crate builds the whole tree
//! at once. Here one leaf at a time is made and only the left siblings of its path are kept, so
//! what is on the stack does not grow with the tree.

use ledger_device_sdk::hash::{
    HashInit as _,
    blake2::{Blake2b_512, Blake2bWithPerso},
};
use ledger_device_sdk::sys::{cx_blake2b_t, cx_hash_t};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, prf_expand, to_pallas_scalar_bytes};

/// Bytes of a tree node, of the public seed and of each secret seed.
const N: usize = 18;
type Node = [u8; N];

/// Bytes of the secret a key is built from.
pub const BONSAI_SECRET_SIZE: usize = 2 * N;
/// Bytes of a public seed.
pub const BONSAI_SEED_SIZE: usize = N;
/// Bytes of a public key: the public seed and the root.
pub const BONSAI_PUBLIC_KEY_SIZE: usize = 2 * N;

/// The personalization of `qk`, the hash of a public key that an address's `rivk` comes from.
const QK_PERSONALIZATION: &[u8; 16] = b"ZcashBonsaiLt_qk";
/// The `PRF^expand` domain of `rivk`. ZIP 2005 hashes its own `qk` the same way under `0x0d`.
const QK_RIVK_DOMAIN: u8 = 0x0e;

/// The top tree's layer. The bottom layer's trees are not part of the public key.
const LAYER: u8 = 1;
/// The top tree's height, and the height that a key for regular signing builds. Each level above that
/// has a pseudorandom sibling in place of the half that such a key never uses.
const HEIGHT: usize = 12;
const LIVE_HEIGHT: usize = 10;
/// Chains of a one-time key, each of a single step.
const CHAINS: usize = 144;
/// Chain ends hashed at a time.
const BATCH: usize = 16;
/// Leaves made between two calls of a caller's `stay_responsive`.
const LEAVES_AT_A_TIME: u32 = 16;

/// What a tree hash computes, as its address says.
#[derive(Clone, Copy)]
enum Kind {
    ChainStep = 0,
    OneTimeKey = 1,
    Tree = 2,
    ChainSecret = 5,
}

/// The parameters of Bonsai Lite, which the secret seeds are bound to.
const PARAMETERS: &[u8] = b"\
    \x00\x00\x00\x12\
    \x00\x00\x00\x11\
    \x00\x00\x00\x0a\
    \x00\x00\x00\x05\
    \x00\x00\x00\x02\
    \x00\x00\x00\x09\
    \x00\x00\x00\x07\
    \x00\x00\x00\x0c\
    \x00\x00\x00\x0a\
    \x00\x00\x00\x01\
    \x00\x00\x00\x90\
    \x00\x00\x00\x5b\
    \x00\x00\x00\x00\
    \x00\x00\x00\x04\
    \x00\x00\x00\x10ZPQMSGv1\0\0\0\0\0\0\0\0\
    \x00\x00\x00\x10ZPQDGSv1\0\0\0\0\0\0\0\0\
    \x00\x00\x00\x10ZPQRNDv1\0\0\0\0\0\0\0\0\
    \x00\x00\x00\x08ZPQWOTv1\
    \x00\x00\x00\x10ZPQPRNv1\0\0\0\0\0\0\0\0\
    \x00\x00\x00\x0bBLAKE2s-256";
/// The personalization of the pseudorandom siblings.
const SIBLING_PERSONALIZATION: &[u8; 16] = b"ZPQPRNv1\0\0\0\0\0\0\0\0";

const BLAKE2S_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
const BLAKE2S_SIGMA: [[u8; 16]; 10] = [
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
const BLAKE2S_BLOCK: usize = 64;

/// BLAKE2s's compression function. The SDK has BLAKE2b but not BLAKE2s. Nearly all of the time that a
/// key takes goes here and to its callers [`Hashes::short`] and [`address`], so these three are built
/// for speed, in an app that is otherwise built for size.
#[inline(never)]
#[optimize(speed)]
fn blake2s_compress(h: &mut [u32; 8], block: &[u32; 16], length: u32, last: bool) {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= length;
    if last {
        v[14] = !v[14];
    }
    // The mask changes nothing. It spares a check of the index against the block's size.
    let word = |at: u8| block[usize::from(at & 15)];
    let mut mix = |a: usize, b: usize, c: usize, d: usize, x: u8, y: u8| {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(word(x));
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(word(y));
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    };
    for s in &BLAKE2S_SIGMA {
        mix(0, 4, 8, 12, s[0], s[1]);
        mix(1, 5, 9, 13, s[2], s[3]);
        mix(2, 6, 10, 14, s[4], s[5]);
        mix(3, 7, 11, 15, s[6], s[7]);
        mix(0, 5, 10, 15, s[8], s[9]);
        mix(1, 6, 11, 12, s[10], s[11]);
        mix(2, 7, 8, 13, s[12], s[13]);
        mix(3, 4, 9, 14, s[14], s[15]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
    v.zeroize();
}

/// A tree hash's 22-byte address in the top tree's first and only tree.
#[optimize(speed)]
fn address(kind: Kind, words: [u32; 3]) -> [u8; 22] {
    let mut out = [0; 22];
    out[0] = LAYER;
    out[9] = kind as u8;
    for (slot, word) in out[10..].as_chunks_mut().0.iter_mut().zip(words) {
        *slot = word.to_be_bytes();
    }
    out
}

/// The tree hashes under one public seed.
struct Hashes {
    seed: Node,
    /// BLAKE2s-256's state after the seed padded to a block, which starts every short hash.
    start: [u32; 8],
}

impl Hashes {
    /// The hashes under `seed`.
    fn new(seed: &Node) -> Self {
        let mut start = BLAKE2S_IV;
        // A 32-byte digest, no key, and no tree.
        start[0] ^= 0x0101_0020;
        let mut block = [0; 16];
        load(&mut block, 0, seed);
        blake2s_compress(&mut start, &block, BLAKE2S_BLOCK as u32, false);
        Self { seed: *seed, start }
    }

    /// The seed, `address` and one or two nodes, which fit one block, by BLAKE2s-256.
    #[optimize(speed)]
    fn short(&self, address: [u8; 22], nodes: &[&Node]) -> Node {
        let mut block = Zeroizing::new([0; 16]);
        load(&mut block, 0, &address);
        for (i, node) in nodes.iter().enumerate() {
            load(&mut block, address.len() + i * N, *node);
        }
        let length = BLAKE2S_BLOCK + address.len() + nodes.len() * N;
        let mut state = Zeroizing::new(self.start);
        blake2s_compress(&mut state, &block, length as u32, true);
        first_bytes(&state)
    }

    /// Leaf `leaf`: the seed padded to a block, the address and the ends of the one-time key's
    /// chains, by BLAKE2b-512.
    #[inline(never)]
    fn leaf(&self, secret: &Node, leaf: u32) -> Result<Node, Error> {
        let mut hash = Blake2b_512::new();
        let mut block = [0; 128];
        block[..N].copy_from_slice(&self.seed);
        hash.update(&block)?;
        hash.update(&address(Kind::OneTimeKey, [leaf, 0, 0]))?;
        for batch in 0..CHAINS / BATCH {
            let ends: [Node; BATCH] = core::array::from_fn(|i| {
                let chain = (batch * BATCH + i) as u32;
                let start = address(Kind::ChainSecret, [leaf, chain, 0]);
                let start = Zeroizing::new(self.short(start, &[secret]));
                self.short(address(Kind::ChainStep, [leaf, chain, 0]), &[&start])
            });
            hash.update(ends.as_flattened())?;
        }
        let mut digest = [0; 64];
        hash.finalize(&mut digest)?;
        Ok(truncate(&digest))
    }

    /// The parent of `left` and `right`, at `height` and `index`.
    fn parent(&self, height: usize, index: u32, left: &Node, right: &Node) -> Node {
        self.short(
            address(Kind::Tree, [0, height as u32, index]),
            &[left, right],
        )
    }
}

/// The node that BLAKE2s-256's last state starts with.
fn first_bytes(state: &[u32; 8]) -> Node {
    let mut node = [0; N];
    let (words, end) = node.as_chunks_mut();
    for (bytes, word) in words.iter_mut().zip(state) {
        *bytes = word.to_le_bytes();
    }
    end.copy_from_slice(&state[N / 4].to_le_bytes()[..N % 4]);
    node
}

/// Puts `bytes` at byte `at` of a block of little-endian words, as every Ledger's are.
fn load(block: &mut [u32; 16], at: usize, bytes: &[u8]) {
    // SAFETY: these are the block's own bytes, borrowed as it is, and a word can hold any four.
    let block = unsafe { &mut *core::ptr::from_mut(block).cast::<[u8; BLAKE2S_BLOCK]>() };
    block[at..at + bytes.len()].copy_from_slice(bytes);
}

/// The node a longer digest starts with.
fn truncate(digest: &[u8; 64]) -> Node {
    let mut node = [0; N];
    node.copy_from_slice(&digest[..N]);
    node
}

/// The SDK's context behind `hash`.
fn context(hash: &mut Blake2b_512) -> *mut cx_blake2b_t {
    core::ptr::from_mut::<cx_hash_t>(hash.as_ctx_mut()).cast()
}

/// Keyed BLAKE2b-512 of `parts`, as the node its tag starts with.
#[inline(never)]
fn keyed(
    key: &[u8],
    personalization: Option<&[u8; 16]>,
    parts: &[&[u8]],
) -> Result<Zeroizing<Node>, Error> {
    let mut personalization = personalization.copied();
    let mut hash = Blake2b_512::new_with_salt_and_perso(
        None,
        personalization.as_mut().map(|bytes| &mut bytes[..]),
    )?;
    // The SDK has no keyed BLAKE2b. The key's length goes in the second byte of the parameters,
    // which are XORed into the state, and the key, padded to a block, comes first in the input.
    // SAFETY: a `Blake2b_512` is one `cx_blake2b_t`, which starts with the header this takes.
    unsafe { (*context(&mut hash)).ctx.h[0] ^= (key.len() as u64) << 8 };
    let mut block = Zeroizing::new([0; 128]);
    block[..key.len()].copy_from_slice(key);
    hash.update(&*block)?;
    for part in parts {
        hash.update(part)?;
    }
    let mut digest = Zeroizing::new([0; 64]);
    hash.finalize(&mut *digest)?;
    // SAFETY: as above, and the context is plain numbers that nothing reads again.
    unsafe { zeroize::zeroize_flat_type(context(&mut hash)) };
    Ok(Zeroizing::new(truncate(&digest)))
}

/// The public key of the regular signing key that `secret` and the public seed make.
///
/// Calls `stay_responsive` a few times a second. The time this takes and what it reads do not depend
/// on the secret.
pub fn bonsai_public_key(
    secret: &[u8; BONSAI_SECRET_SIZE],
    seed: &[u8; BONSAI_SEED_SIZE],
    stay_responsive: &mut dyn FnMut(),
) -> Result<[u8; BONSAI_PUBLIC_KEY_SIZE], Error> {
    let mut parameters = [0; 64];
    Blake2b_512::new().hash(PARAMETERS, &mut parameters)?;
    // A zero byte for a regular key, then which of the two secret seeds it is.
    let chain_seed = keyed(secret, None, &[&[0, 0], &parameters])?;
    let sibling_seed = keyed(secret, None, &[&[0, 1], &parameters])?;

    let hashes = Hashes::new(seed);
    // The left siblings of the leaf at hand. The slot at a height is in use when the leaf's number
    // has that bit set.
    let mut left = [[0; N]; LIVE_HEIGHT];
    let mut root = [0; N];
    for leaf in 0..1 << LIVE_HEIGHT {
        if leaf % LEAVES_AT_A_TIME == 0 {
            stay_responsive();
        }
        root = hashes.leaf(&chain_seed, leaf)?;
        let mut height = 0;
        while leaf >> height & 1 == 1 {
            root = hashes.parent(height + 1, leaf >> (height + 1), &left[height], &root);
            height += 1;
        }
        if height < LIVE_HEIGHT {
            left[height] = root;
        }
    }

    for height in LIVE_HEIGHT..HEIGHT {
        let sibling = keyed(
            &*sibling_seed,
            Some(SIBLING_PERSONALIZATION),
            &[seed, &address(Kind::Tree, [0, height as u32, 1])],
        )?;
        root = hashes.parent(height + 1, 0, &root, &sibling);
    }

    let mut public_key = [0; BONSAI_PUBLIC_KEY_SIZE];
    public_key[..N].copy_from_slice(seed);
    public_key[N..].copy_from_slice(&root);
    Ok(public_key)
}

/// The `rivk` of the addresses that commit to the Bonsai key `public_key`, for the wallet with
/// `ak` and `nk`. The rest of their viewing key is the wallet's own.
#[inline(never)]
pub fn bonsai_rivk(
    public_key: &[u8; BONSAI_PUBLIC_KEY_SIZE],
    ak: &[u8; 32],
    nk: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut personalization = *QK_PERSONALIZATION;
    let mut hash = Blake2b_512::new_with_salt_and_perso(None, Some(&mut personalization))?;
    hash.update(public_key)?;
    let mut digest = [0; 64];
    hash.finalize(&mut digest)?;
    let mut qk = [0; 32];
    qk.copy_from_slice(&digest[..32]);
    to_pallas_scalar_bytes(&*prf_expand(&qk, QK_RIVK_DOMAIN, &[ak, nk])?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ledger_device_sdk::testing::TestType;

    /// The root that the `zpq-blake2-144` crate's `SigningKey::from_seed` gives in regular mode for the
    /// secret 00, 01, .. 23 and the public seed 80, 81, .. 91.
    const ROOT: Node = [
        0xdc, 0x92, 0x1c, 0x04, 0x11, 0x7a, 0xac, 0xd1, 0x9a, 0xb9, 0x3e, 0xb1, 0xe8, 0x5f, 0x03,
        0x99, 0x26, 0x8c,
    ];

    #[test_case]
    const MATCHES_THE_BONSAI_CRATE: TestType = TestType {
        modname: module_path!(),
        name: "bonsai_public_key_matches_the_bonsai_crate",
        f: || {
            let secret = core::array::from_fn(|i| i as u8);
            let seed: Node = core::array::from_fn(|i| 0x80 + i as u8);
            let public_key = bonsai_public_key(&secret, &seed, &mut || ()).map_err(|_| ())?;
            if public_key[..N] != seed || public_key[N..] != ROOT {
                return Err(());
            }
            Ok(())
        },
    };

    /// `ak` and `nk` of the `orchard` crate's first key test vector.
    const AK: [u8; 32] = [
        0x74, 0x0b, 0xbe, 0x5d, 0x05, 0x80, 0xb2, 0xca, 0xd4, 0x30, 0x18, 0x0d, 0x02, 0xcc, 0x12,
        0x8b, 0x9a, 0x14, 0x0d, 0x5e, 0x07, 0xc1, 0x51, 0x72, 0x1d, 0xc1, 0x6d, 0x25, 0xd4, 0xe2,
        0x0f, 0x15,
    ];
    const NK: [u8; 32] = [
        0x9f, 0x2f, 0x82, 0x67, 0x38, 0x94, 0x5a, 0xd0, 0x1f, 0x47, 0xf7, 0x0d, 0xb0, 0xc3, 0x67,
        0xc2, 0x46, 0xc2, 0x0c, 0x61, 0xff, 0x55, 0x83, 0x94, 0x8c, 0x39, 0xde, 0xa9, 0x68, 0xfe,
        0xfd, 0x1b,
    ];
    /// The `rivk` that crate pins for them and the Bonsai key 00, 01, .. 23.
    const RIVK: [u8; 32] = [
        0xff, 0x01, 0xdd, 0x62, 0x15, 0xb6, 0xba, 0x6d, 0x9f, 0xba, 0xb7, 0x96, 0xe9, 0x13, 0x2e,
        0x07, 0x0a, 0xdf, 0xa9, 0xf7, 0x83, 0x95, 0xa5, 0xb9, 0x5e, 0xc0, 0xf1, 0x28, 0xe8, 0x38,
        0x59, 0x30,
    ];

    #[test_case]
    const MATCHES_THE_ORCHARD_CRATE: TestType = TestType {
        modname: module_path!(),
        name: "bonsai_rivk_matches_the_orchard_crate",
        f: || {
            let public_key = core::array::from_fn(|i| i as u8);
            let rivk = bonsai_rivk(&public_key, &AK, &NK).map_err(|_| ())?;
            if *rivk != RIVK {
                return Err(());
            }
            Ok(())
        },
    };
}

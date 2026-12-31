//! The public key and the signatures of a Bonsai Lite key for regular signing, worked out in little
//! memory.
//!
//! A signature has three parts. FORS, a few-time signature, signs the message. A one-time key from
//! a tree in the bottom layer signs the FORS key, and one from the top tree signs that tree's root.
//! The top tree's root is the public key. Bonsai's own crate builds whole trees at once. Here one
//! leaf at a time is made and only the left siblings of its path are kept, so what is on the stack
//! does not grow with the tree.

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
/// Bytes of a signature: the randomizer, a secret and a path for each FORS tree, then for each layer
/// a counter, the one-time key's chains and a path.
pub const BONSAI_SIGNATURE_SIZE: usize = N
    + FORS_TREES * (1 + FORS_HEIGHT) * N
    + LAYERS * (COUNTER + CHAINS * N)
    + (HEIGHTS[0] + HEIGHTS[1]) * N;

/// The personalization of `qk`, the hash of a public key that an address's `rivk` comes from.
const QK_PERSONALIZATION: &[u8; 16] = b"ZcashBonsaiLt_qk";
/// The `PRF^expand` domain of `rivk`. ZIP 2005 hashes its own `qk` the same way under `0x0d`.
const QK_RIVK_DOMAIN: u8 = 0x0e;

/// The FORS trees that sign a message, and their height.
const FORS_TREES: usize = 17;
const FORS_HEIGHT: usize = 10;
/// Bits of a message's digest that say which bottom leaf signs, and the ones after them that have to
/// be zero.
const POSITION_BITS: usize = HEIGHTS[0] + HEIGHTS[1];
const GRIND_BITS: usize = 5;

/// The layers of trees of one-time keys, and the heights of their trees from the bottom up.
const LAYERS: usize = 2;
const HEIGHTS: [usize; LAYERS] = [9, 12];
/// The heights that a key for regular signing builds. Each level above them has a pseudorandom
/// sibling in place of the half that such a key never uses.
const LIVE_HEIGHTS: [usize; LAYERS] = [7, 10];
/// The height whose nodes in the top tree are kept with the public key. None are on a Nano X, which
/// never signs and has little RAM to spare.
const KEPT_HEIGHT: usize = 5;
const KEPT: usize = if cfg!(ledger_device = "nanox") {
    0
} else {
    1 << (LIVE_HEIGHTS[1] - KEPT_HEIGHT)
};

/// Chains of a one-time key, each of a single step.
const CHAINS: usize = 144;
/// Chain ends hashed at a time.
const BATCH: usize = 16;
/// How many of the chains take their step in a signature. A counter is tried until they do.
const STEPS: u32 = 91;
/// Bytes of that counter.
const COUNTER: usize = 4;
/// Leaves made between two calls of a caller's `stay_responsive`.
const LEAVES_AT_A_TIME: u32 = 16;

/// What a tree hash computes, as its address says.
#[derive(Clone, Copy)]
enum Kind {
    ChainStep = 0,
    OneTimeKey = 1,
    Tree = 2,
    Fors = 3,
    ForsRoots = 4,
    ChainSecret = 5,
    ForsSecret = 6,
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
/// The personalizations of the pseudorandom siblings, of the randomizer, of the two hashes that make a
/// message's digest, and of the hash that says which chains take their step.
const SIBLING_PERSONALIZATION: &[u8; 16] = b"ZPQPRNv1\0\0\0\0\0\0\0\0";
const RANDOMIZER_PERSONALIZATION: &[u8; 16] = b"ZPQRNDv1\0\0\0\0\0\0\0\0";
const MESSAGE_PERSONALIZATION: &[u8; 16] = b"ZPQMSGv1\0\0\0\0\0\0\0\0";
const DIGEST_PERSONALIZATION: &[u8; 16] = b"ZPQDGSv1\0\0\0\0\0\0\0\0";
const STEPS_PERSONALIZATION: &[u8; 8] = b"ZPQWOTv1";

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
/// key or a signature takes goes here and to its callers [`Hashes::short`] and [`Tree::address`], so
/// these three are built for speed, in an app that is otherwise built for size.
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

/// A tree of one-time keys: its layer from the bottom up, and its place in it.
#[derive(Clone, Copy)]
struct Tree {
    layer: usize,
    index: u32,
}

/// The tree whose root is the public key.
const TOP: Tree = Tree { layer: 1, index: 0 };

impl Tree {
    /// The 22-byte address of a hash in this tree.
    #[optimize(speed)]
    fn address(self, kind: Kind, words: [u32; 3]) -> [u8; 22] {
        let mut out = [0; 22];
        out[0] = self.layer as u8;
        out[5..9].copy_from_slice(&self.index.to_be_bytes());
        out[9] = kind as u8;
        for (slot, word) in out[10..].as_chunks_mut().0.iter_mut().zip(words) {
            *slot = word.to_be_bytes();
        }
        out
    }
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
        let mut start = blake2s_start(&[0; 8]);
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

    /// The start of a BLAKE2b-512 hash of the seed padded to a block, `address` and more nodes than
    /// [`Hashes::short`] takes.
    fn long(&self, address: [u8; 22]) -> Result<Blake2b_512, Error> {
        let mut hash = Blake2b_512::new();
        let mut block = [0; 128];
        block[..N].copy_from_slice(&self.seed);
        hash.update(&block)?;
        hash.update(&address)?;
        Ok(hash)
    }

    /// The end of chain `chain` of one-time key `leaf`, from its secret start.
    fn step(&self, tree: Tree, leaf: u32, chain: u32, start: &Node) -> Node {
        self.short(tree.address(Kind::ChainStep, [leaf, chain, 0]), &[start])
    }

    /// Leaf `leaf` of `tree`: the hash of the ends of its one-time key's chains, which `end` gives.
    #[inline(never)]
    fn leaf(&self, tree: Tree, leaf: u32, end: &mut dyn FnMut(u32) -> Node) -> Result<Node, Error> {
        let mut hash = self.long(tree.address(Kind::OneTimeKey, [leaf, 0, 0]))?;
        for batch in 0..CHAINS / BATCH {
            let ends: [Node; BATCH] = core::array::from_fn(|i| end((batch * BATCH + i) as u32));
            hash.update(ends.as_flattened())?;
        }
        finish_long(hash)
    }

    /// The key that the FORS trees with `roots` make for the bottom leaf `leaf` of `tree`.
    fn fors_key(&self, tree: Tree, leaf: u32, roots: &[Node; FORS_TREES]) -> Result<Node, Error> {
        let mut hash = self.long(tree.address(Kind::ForsRoots, [leaf, 0, 0]))?;
        hash.update(roots.as_flattened())?;
        finish_long(hash)
    }

    /// The leaf `index` of the FORS trees at the bottom leaf `leaf` of `tree`, counted across them.
    fn fors_leaf(&self, tree: Tree, leaf: u32, index: u32, secret: &Node) -> Node {
        self.short(tree.address(Kind::Fors, [leaf, 0, index]), &[secret])
    }

    /// The parent of `left` and `right`, at `height` and `index` of what `nodes` says.
    fn parent(&self, nodes: Nodes, height: usize, index: u32, left: &Node, right: &Node) -> Node {
        let height = height as u32;
        let address = match nodes {
            Nodes::Of(tree) => tree.address(Kind::Tree, [0, height, index]),
            Nodes::Fors(tree, leaf) => tree.address(Kind::Fors, [leaf, height, index]),
        };
        self.short(address, &[left, right])
    }

    /// The root over the `1 << height` nodes from `first` on, which `node` gives and which are at height
    /// `base`. Calls `visit` with each node, its height above `base` and its index at that height.
    /// Keeps only the left siblings of the node at hand.
    #[inline(never)]
    fn root(
        &self,
        nodes: Nodes,
        (base, height): (usize, usize),
        first: u32,
        node: &mut dyn FnMut(u32) -> Result<Node, Error>,
        visit: &mut dyn FnMut(usize, u32, &Node),
    ) -> Result<Node, Error> {
        // The slot at a height is in use when the number of the node at hand has that bit set.
        let mut left = [[0; N]; FORS_HEIGHT];
        let mut root = [0; N];
        for i in 0..1u32 << height {
            let index = first + i;
            root = node(index)?;
            visit(0, index, &root);
            let mut at = 0;
            while i >> at & 1 == 1 {
                root = self.parent(nodes, base + at + 1, index >> (at + 1), &left[at], &root);
                at += 1;
                visit(at, index >> at, &root);
            }
            if at < height {
                left[at] = root;
            }
        }
        Ok(root)
    }

    /// The root that `node`, at `index`, and the siblings of its path lead to, lowest first.
    fn climb(&self, nodes: Nodes, index: u32, node: Node, path: &[Node]) -> Node {
        let mut root = node;
        for (at, sibling) in path.iter().enumerate() {
            let (left, right) = if index >> at & 1 == 0 {
                (&root, sibling)
            } else {
                (sibling, &root)
            };
            root = self.parent(nodes, at + 1, index >> (at + 1), left, right);
        }
        root
    }

    /// Which chains take their step to sign `node` with one-time key `leaf` of `tree` and `counter`: a bit
    /// for each, from the first byte's highest on. Fits one block.
    fn steps(&self, tree: Tree, leaf: u32, node: &Node, counter: [u8; COUNTER]) -> Node {
        let address = tree.address(Kind::ChainStep, [leaf, 0, 0]);
        let mut block = [0; 16];
        let mut length = 0;
        for part in [&self.seed[..], &address, node, &counter] {
            load(&mut block, length, part);
            length += part.len();
        }
        let mut state = blake2s_start(STEPS_PERSONALIZATION);
        blake2s_compress(&mut state, &block, length as u32, true);
        first_bytes(&state)
    }
}

/// The trees whose nodes a hash joins.
#[derive(Clone, Copy)]
enum Nodes {
    /// This one.
    Of(Tree),
    /// The FORS trees at this bottom leaf of it.
    Fors(Tree, u32),
}

/// Whether chain `chain` takes its step, from what [`Hashes::steps`] says.
fn takes_step(steps: &Node, chain: u32) -> bool {
    bits(steps, chain as usize, 1) == 1
}

/// How many chains take their step.
fn count_steps(steps: &Node) -> u32 {
    steps.iter().map(|byte| byte.count_ones()).sum()
}

/// Copies the siblings of the path from `leaf` out of the nodes it is shown, into `path`.
fn keep_path(leaf: u32, path: &mut [Node]) -> impl FnMut(usize, u32, &Node) {
    move |height, index, node| {
        if let Some(slot) = path.get_mut(height)
            && index == (leaf >> height) ^ 1
        {
            *slot = *node;
        }
    }
}

/// BLAKE2s-256's state before any input: no key, no tree and this personalization.
fn blake2s_start(personalization: &[u8; 8]) -> [u32; 8] {
    let mut state = BLAKE2S_IV;
    // The digest's 32 bytes, and one leaf at one level.
    state[0] ^= 0x0101_0020;
    for (word, bytes) in state[6..].iter_mut().zip(personalization.as_chunks().0) {
        *word ^= u32::from_le_bytes(*bytes);
    }
    state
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

/// The `count` bits of `bytes` from bit `start` on, from each byte's highest.
fn bits(bytes: &[u8], start: usize, count: usize) -> u32 {
    (start..start + count).fold(0, |bits, bit| {
        bits << 1 | u32::from(bytes[bit / 8] >> (7 - bit % 8) & 1)
    })
}

/// What a hash that [`Hashes::long`] started has come to.
fn finish_long(mut hash: Blake2b_512) -> Result<Node, Error> {
    let mut digest = [0; 64];
    hash.finalize(&mut digest)?;
    Ok(truncate(&digest))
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

/// A key's secret seeds, and the hashes under its public seed.
struct Key {
    hashes: Hashes,
    chain_seed: Zeroizing<Node>,
    sibling_seed: Zeroizing<Node>,
}

impl Key {
    /// The regular signing key that `secret` and the public seed make.
    fn new(secret: &[u8; BONSAI_SECRET_SIZE], seed: &Node) -> Result<Self, Error> {
        let mut parameters = [0; 64];
        Blake2b_512::new().hash(PARAMETERS, &mut parameters)?;
        // A zero byte for a regular key, then which of the two secret seeds it is.
        Ok(Self {
            hashes: Hashes::new(seed),
            chain_seed: keyed(secret, None, &[&[0, 0], &parameters])?,
            sibling_seed: keyed(secret, None, &[&[0, 1], &parameters])?,
        })
    }

    /// The secret at `address`.
    fn secret(&self, address: [u8; 22]) -> Zeroizing<Node> {
        Zeroizing::new(self.hashes.short(address, &[&self.chain_seed]))
    }

    /// The secret start of chain `chain` of one-time key `leaf`.
    fn chain(&self, tree: Tree, leaf: u32, chain: u32) -> Zeroizing<Node> {
        self.secret(tree.address(Kind::ChainSecret, [leaf, chain, 0]))
    }

    /// Leaf `leaf` of `tree`. The time this takes and what it reads don't depend on the secret.
    fn leaf(&self, tree: Tree, leaf: u32) -> Result<Node, Error> {
        self.hashes.leaf(tree, leaf, &mut |chain| {
            self.hashes
                .step(tree, leaf, chain, &self.chain(tree, leaf, chain))
        })
    }

    /// The root of `tree` from its node over all the leaves that this key uses. Puts the siblings on the
    /// way in `path`, from the lowest on.
    fn close(&self, tree: Tree, live: Node, path: &mut [Node]) -> Result<Node, Error> {
        let mut root = live;
        for (height, slot) in (LIVE_HEIGHTS[tree.layer]..).zip(path) {
            *slot = *keyed(
                &*self.sibling_seed,
                Some(SIBLING_PERSONALIZATION),
                &[
                    &self.hashes.seed,
                    &tree.address(Kind::Tree, [0, height as u32, 1]),
                ],
            )?;
            root = self
                .hashes
                .parent(Nodes::Of(tree), height + 1, 0, &root, slot);
        }
        Ok(root)
    }

    /// The randomizer that signs `message` and the digest it gives: the first whose position is one of
    /// those that this key uses.
    #[inline(never)]
    fn randomize(
        &self,
        public_key: &[u8; BONSAI_PUBLIC_KEY_SIZE],
        context: &[u8],
        message: &[u8],
        stay_responsive: &mut dyn FnMut(),
    ) -> Result<(Node, Digest), Error> {
        for counter in 0..u32::MAX {
            if counter % 128 == 127 {
                stay_responsive();
            }
            let randomizer = *keyed(
                &*self.sibling_seed,
                Some(RANDOMIZER_PERSONALIZATION),
                &[
                    &self.hashes.seed,
                    &[0, context.len() as u8],
                    context,
                    message,
                    &counter.to_be_bytes(),
                ],
            )?;
            let digest = Digest::new(&randomizer, public_key, context, message)?;
            let [(_, bottom), (_, top)] = digest.places();
            if digest.is_ground() && bottom >> LIVE_HEIGHTS[0] == 0 && top >> LIVE_HEIGHTS[1] == 0 {
                return Ok((randomizer, digest));
            }
        }
        Err(Error::InvalidSignature)
    }

    /// Signs `node` with one-time key `leaf` of `tree`, into a counter and the chains.
    ///
    /// Takes the first counter that will do. One that signed the same node with two of them would give
    /// away more of its chains.
    #[inline(never)]
    fn sign_node(
        &self,
        tree: Tree,
        leaf: u32,
        node: &Node,
        out: &mut Writer<'_>,
    ) -> Result<(), Error> {
        let (counter, steps) = (0..u32::MAX)
            .map(|counter| counter.to_be_bytes())
            .map(|counter| (counter, self.hashes.steps(tree, leaf, node, counter)))
            .find(|(_, steps)| count_steps(steps) == STEPS)
            .ok_or(Error::InvalidSignature)?;
        out.bytes(COUNTER)?.copy_from_slice(&counter);
        for (chain, slot) in (0..).zip(out.nodes(CHAINS)?) {
            let start = self.chain(tree, leaf, chain);
            *slot = if takes_step(&steps, chain) {
                self.hashes.step(tree, leaf, chain, &start)
            } else {
                *start
            };
        }
        Ok(())
    }
}

/// What a message's digest says: which leaf of each FORS tree and which bottom leaf sign it.
struct Digest([u8; 64]);

impl Digest {
    /// The digest of `message` under `randomizer`.
    fn new(
        randomizer: &Node,
        public_key: &[u8; BONSAI_PUBLIC_KEY_SIZE],
        context: &[u8],
        message: &[u8],
    ) -> Result<Self, Error> {
        let mut inner = [0; 64];
        let mut hash =
            Blake2b_512::new_with_salt_and_perso(None, Some(&mut { *MESSAGE_PERSONALIZATION }))?;
        for part in [
            &randomizer[..],
            public_key,
            &[0, context.len() as u8],
            context,
            message,
        ] {
            hash.update(part)?;
        }
        hash.finalize(&mut inner)?;
        let mut digest = [0; 64];
        let mut hash =
            Blake2b_512::new_with_salt_and_perso(None, Some(&mut { *DIGEST_PERSONALIZATION }))?;
        for part in [&randomizer[..], &public_key[..N], &inner] {
            hash.update(part)?;
        }
        hash.finalize(&mut digest)?;
        Ok(Self(digest))
    }

    /// The leaf that signs in FORS tree `tree`, counted across the trees.
    fn fors_leaf(&self, tree: usize) -> u32 {
        (tree << FORS_HEIGHT) as u32 | bits(&self.0, tree * FORS_HEIGHT, FORS_HEIGHT)
    }

    /// The one-time key that signs in each layer: its tree and its leaf there.
    fn places(&self) -> [(Tree, u32); LAYERS] {
        let position = bits(&self.0, FORS_TREES * FORS_HEIGHT, POSITION_BITS);
        let (index, leaf) = (position >> HEIGHTS[0], position & ((1 << HEIGHTS[0]) - 1));
        [(Tree { layer: 0, index }, leaf), (TOP, index)]
    }

    /// Whether the bits that have to be zero are.
    fn is_ground(&self) -> bool {
        bits(
            &self.0,
            FORS_TREES * FORS_HEIGHT + POSITION_BITS,
            GRIND_BITS,
        ) == 0
    }
}

/// Fills a signature front to back.
struct Writer<'a>(&'a mut [u8]);

impl<'a> Writer<'a> {
    /// The next `length` bytes.
    fn bytes(&mut self, length: usize) -> Result<&'a mut [u8], Error> {
        self.0
            .split_off_mut(..length)
            .ok_or(Error::InvalidSignature)
    }

    /// The next `count` nodes.
    fn nodes(&mut self, count: usize) -> Result<&'a mut [Node], Error> {
        Ok(self.bytes(count * N)?.as_chunks_mut().0)
    }
}

/// Bytes of a [`BonsaiPublicKey`] in one piece.
pub const BONSAI_SAVED_KEY_SIZE: usize = BONSAI_PUBLIC_KEY_SIZE + KEPT * N;

/// A public key, and the nodes of its tree that spare a signature most of the work of making the
/// key again. None of it is secret.
pub struct BonsaiPublicKey {
    pub bytes: [u8; BONSAI_PUBLIC_KEY_SIZE],
    kept: [Node; KEPT],
}

impl BonsaiPublicKey {
    /// The key and its nodes, for [`Self::from_saved`].
    pub fn to_saved(&self) -> [u8; BONSAI_SAVED_KEY_SIZE] {
        let mut saved = [0; BONSAI_SAVED_KEY_SIZE];
        let (bytes, kept) = saved.split_at_mut(BONSAI_PUBLIC_KEY_SIZE);
        bytes.copy_from_slice(&self.bytes);
        kept.copy_from_slice(self.kept.as_flattened());
        saved
    }

    /// What [`Self::to_saved`] gave. It can't tell whose key that was or if a byte of it changed, so
    /// the caller has to.
    pub fn from_saved(saved: &[u8; BONSAI_SAVED_KEY_SIZE]) -> Self {
        let mut key = Self {
            bytes: [0; BONSAI_PUBLIC_KEY_SIZE],
            kept: [[0; N]; KEPT],
        };
        let (bytes, kept) = saved.split_at(BONSAI_PUBLIC_KEY_SIZE);
        key.bytes.copy_from_slice(bytes);
        key.kept.as_flattened_mut().copy_from_slice(kept);
        key
    }
}

/// The public key of the regular signing key that `secret` and the public seed make.
///
/// Calls `stay_responsive` a few times a second. The time this takes and what it reads do not depend
/// on the secret.
pub fn bonsai_public_key(
    secret: &[u8; BONSAI_SECRET_SIZE],
    seed: &[u8; BONSAI_SEED_SIZE],
    stay_responsive: &mut dyn FnMut(),
) -> Result<BonsaiPublicKey, Error> {
    let key = Key::new(secret, seed)?;
    let mut kept = [[0; N]; KEPT];
    let live = key.hashes.root(
        Nodes::Of(TOP),
        (0, LIVE_HEIGHTS[1]),
        0,
        &mut |leaf| {
            if leaf % LEAVES_AT_A_TIME == 0 {
                stay_responsive();
            }
            key.leaf(TOP, leaf)
        },
        &mut |height, index, node| {
            if height == KEPT_HEIGHT {
                kept[index as usize] = *node;
            }
        },
    )?;
    let mut siblings = [[0; N]; HEIGHTS[1] - LIVE_HEIGHTS[1]];
    let root = key.close(TOP, live, &mut siblings)?;

    let mut bytes = [0; BONSAI_PUBLIC_KEY_SIZE];
    bytes[..N].copy_from_slice(seed);
    bytes[N..].copy_from_slice(&root);
    Ok(BonsaiPublicKey { bytes, kept })
}

/// Signs `message` under `context`, of 255 bytes at most, with the regular signing key of `secret`,
/// whose public key is `public_key`. The signature is the one that Bonsai's own crate makes.
///
/// Leaves no part of a signature behind when it fails. The signature is checked first: were one part
/// of it wrong, a one-time key could have signed the wrong thing, which helps a forger. Calls
/// `stay_responsive` a few times a second.
#[inline(never)]
pub fn bonsai_sign(
    secret: &[u8; BONSAI_SECRET_SIZE],
    public_key: &BonsaiPublicKey,
    context: &[u8],
    message: &[u8],
    signature: &mut [u8; BONSAI_SIGNATURE_SIZE],
    stay_responsive: &mut dyn FnMut(),
) -> Result<(), Error> {
    let signed = sign(
        secret,
        public_key,
        context,
        message,
        signature,
        stay_responsive,
    )
    .and_then(|()| verify(&public_key.bytes, context, message, signature));
    if signed.is_err() {
        signature.zeroize();
    }
    signed
}

/// Makes the signature that [`bonsai_sign`] checks.
#[inline(never)]
fn sign(
    secret: &[u8; BONSAI_SECRET_SIZE],
    public_key: &BonsaiPublicKey,
    context: &[u8],
    message: &[u8],
    signature: &mut [u8; BONSAI_SIGNATURE_SIZE],
    stay_responsive: &mut dyn FnMut(),
) -> Result<(), Error> {
    let seed = public_key
        .bytes
        .first_chunk()
        .ok_or(Error::InvalidSignature)?;
    let key = Key::new(secret, seed)?;
    let hashes = &key.hashes;
    let mut out = Writer(signature);

    let (randomizer, digest) =
        key.randomize(&public_key.bytes, context, message, stay_responsive)?;
    out.bytes(N)?.copy_from_slice(&randomizer);
    let [(tree, leaf), (_, top_leaf)] = digest.places();

    let mut roots = [[0; N]; FORS_TREES];
    for (i, root) in roots.iter_mut().enumerate() {
        stay_responsive();
        let chosen = digest.fors_leaf(i);
        let secret = |index| key.secret(tree.address(Kind::ForsSecret, [leaf, 0, index]));
        out.bytes(N)?.copy_from_slice(&*secret(chosen));
        *root = hashes.root(
            Nodes::Fors(tree, leaf),
            (0, FORS_HEIGHT),
            (i << FORS_HEIGHT) as u32,
            &mut |index| Ok(hashes.fors_leaf(tree, leaf, index, &secret(index))),
            &mut keep_path(chosen, out.nodes(FORS_HEIGHT)?),
        )?;
    }

    key.sign_node(tree, leaf, &hashes.fors_key(tree, leaf, &roots)?, &mut out)?;
    let (path, above) = out.nodes(HEIGHTS[0])?.split_at_mut(LIVE_HEIGHTS[0]);
    let mut leaves = |tree, index| {
        if index % LEAVES_AT_A_TIME == 0 {
            stay_responsive();
        }
        key.leaf(tree, index)
    };
    let live = hashes.root(
        Nodes::Of(tree),
        (0, LIVE_HEIGHTS[0]),
        0,
        &mut |index| leaves(tree, index),
        &mut keep_path(leaf, path),
    )?;
    let root = key.close(tree, live, above)?;

    // The nodes kept with the public key take the place of all but one small part of the top tree.
    key.sign_node(TOP, top_leaf, &root, &mut out)?;
    let (path, above) = out.nodes(HEIGHTS[1])?.split_at_mut(LIVE_HEIGHTS[1]);
    let (low, high) = path.split_at_mut(KEPT_HEIGHT);
    let kept = top_leaf >> KEPT_HEIGHT;
    hashes.root(
        Nodes::Of(TOP),
        (0, KEPT_HEIGHT),
        kept << KEPT_HEIGHT,
        &mut |index| leaves(TOP, index),
        &mut keep_path(top_leaf, low),
    )?;
    let live = hashes.root(
        Nodes::Of(TOP),
        (KEPT_HEIGHT, LIVE_HEIGHTS[1] - KEPT_HEIGHT),
        0,
        &mut |index| Ok(public_key.kept[index as usize]),
        &mut keep_path(kept, high),
    )?;
    key.close(TOP, live, above)?;
    Ok(())
}

/// Checks that `signature` is one of `message` under `context` by the key `public_key`.
#[inline(never)]
fn verify(
    public_key: &[u8; BONSAI_PUBLIC_KEY_SIZE],
    context: &[u8],
    message: &[u8],
    signature: &[u8; BONSAI_SIGNATURE_SIZE],
) -> Result<(), Error> {
    let mut rest = &signature[..];
    let mut take = |length| rest.split_off(..length).ok_or(Error::InvalidSignature);
    let node = |bytes: &[u8]| bytes.try_into().map_err(|_| Error::InvalidSignature);

    let seed: Node = node(&public_key[..N])?;
    let hashes = Hashes::new(&seed);
    let digest = Digest::new(&node(take(N)?)?, public_key, context, message)?;
    if !digest.is_ground() {
        return Err(Error::InvalidSignature);
    }
    let places = digest.places();
    let (tree, leaf) = places[0];

    let mut roots = [[0; N]; FORS_TREES];
    for (i, root) in roots.iter_mut().enumerate() {
        let index = digest.fors_leaf(i);
        let bottom = hashes.fors_leaf(tree, leaf, index, &node(take(N)?)?);
        let path = take(FORS_HEIGHT * N)?.as_chunks().0;
        *root = hashes.climb(Nodes::Fors(tree, leaf), index, bottom, path);
    }
    let mut signed = hashes.fors_key(tree, leaf, &roots)?;

    for (height, (tree, leaf)) in HEIGHTS.into_iter().zip(places) {
        let counter = take(COUNTER)?
            .try_into()
            .map_err(|_| Error::InvalidSignature)?;
        let steps = hashes.steps(tree, leaf, &signed, counter);
        if count_steps(&steps) != STEPS {
            return Err(Error::InvalidSignature);
        }
        let chains: &[Node] = take(CHAINS * N)?.as_chunks().0;
        let bottom = hashes.leaf(tree, leaf, &mut |chain| {
            let value = &chains[chain as usize];
            if takes_step(&steps, chain) {
                *value
            } else {
                hashes.step(tree, leaf, chain, value)
            }
        })?;
        let path = take(height * N)?.as_chunks().0;
        signed = hashes.climb(Nodes::Of(tree), leaf, bottom, path);
    }
    if signed != public_key[N..] {
        return Err(Error::InvalidSignature);
    }
    Ok(())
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
    use ledger_device_sdk::hash::blake2::Blake2b_256;
    use ledger_device_sdk::testing::TestType;

    /// The secret 00, 01, .. 23 and the public seed 80, 81, .. 91.
    fn test_key() -> ([u8; BONSAI_SECRET_SIZE], Node) {
        (
            core::array::from_fn(|i| i as u8),
            core::array::from_fn(|i| 0x80 + i as u8),
        )
    }

    /// The root that the `zpq-blake2-144` crate's `SigningKey::from_seed` gives in regular mode
    /// for [`test_key`].
    const ROOT: Node = [
        0xdc, 0x92, 0x1c, 0x04, 0x11, 0x7a, 0xac, 0xd1, 0x9a, 0xb9, 0x3e, 0xb1, 0xe8, 0x5f, 0x03,
        0x99, 0x26, 0x8c,
    ];

    #[test_case]
    const MATCHES_THE_BONSAI_CRATE: TestType = TestType {
        modname: module_path!(),
        name: "bonsai_public_key_matches_the_bonsai_crate",
        f: || {
            let (secret, seed) = test_key();
            let public_key = bonsai_public_key(&secret, &seed, &mut || ()).map_err(|_| ())?;
            if public_key.bytes[..N] != seed || public_key.bytes[N..] != ROOT {
                return Err(());
            }
            Ok(())
        },
    };

    /// BLAKE2b-256 of the signature that crate makes with [`test_key`] of 36 zero bytes, under the
    /// context `Zcash Ironwood spend`.
    const SIGNATURE_HASH: [u8; 32] = [
        0xb0, 0xc2, 0x8c, 0x22, 0x2b, 0x05, 0x32, 0x73, 0x0b, 0x9f, 0x0b, 0x30, 0xc7, 0x45, 0x98,
        0x96, 0xa7, 0x8e, 0x3e, 0xe0, 0xa5, 0x95, 0x64, 0x96, 0x03, 0xe2, 0xb2, 0xd3, 0xfc, 0xf5,
        0xe0, 0x56,
    ];

    #[test_case]
    const SIGNS: TestType = TestType {
        modname: module_path!(),
        name: "bonsai_signature_matches_the_bonsai_crate_and_is_checked",
        f: || {
            const CONTEXT: &[u8] = b"Zcash Ironwood spend";
            const MESSAGE: &[u8] = &[0; 36];
            let (secret, seed) = test_key();
            let mut key = bonsai_public_key(&secret, &seed, &mut || ()).map_err(|_| ())?;
            let mut signature = [0; BONSAI_SIGNATURE_SIZE];
            let sign = |key: &BonsaiPublicKey, signature: &mut _| {
                bonsai_sign(&secret, key, CONTEXT, MESSAGE, signature, &mut || ())
            };
            sign(&key, &mut signature).map_err(|_| ())?;
            let mut hash = [0; 32];
            Blake2b_256::new()
                .hash(&signature, &mut hash)
                .map_err(|_| ())?;
            if hash != SIGNATURE_HASH {
                return Err(());
            }

            // One byte of each part, from the randomizer to the top tree's path.
            for changed in [
                0,
                18,
                36,
                3384,
                3388,
                5980,
                6142,
                6146,
                8738,
                BONSAI_SIGNATURE_SIZE - 1,
            ] {
                signature[changed] ^= 1;
                if verify(&key.bytes, CONTEXT, MESSAGE, &signature).is_ok() {
                    return Err(());
                }
                signature[changed] ^= 1;
            }
            verify(&key.bytes, CONTEXT, MESSAGE, &signature).map_err(|_| ())?;

            // A wrong part of the top tree makes a wrong signature, of which nothing is left.
            for node in &mut key.kept {
                node[0] ^= 1;
            }
            if sign(&key, &mut signature).is_ok() || signature != [0; BONSAI_SIGNATURE_SIZE] {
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

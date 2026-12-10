//! Bonsai (ZPQ-B2SB-160, regular mode) key setup, ported from the valargroup/bonsai Ledger signer
//! as of zpq-blake2-160 0.4.0-rc.2. The device cannot hold a key's top tree, so setup sends its
//! public leaves out as they are made and keeps only the nodes needed to reach the root.
use super::blake2::{Blake2b, Scratch, blake2b_midstate, blake2s_midstate, blake2s_node};
use core::ops::Range;
use zeroize::Zeroize;

pub const N: usize = 20;
pub type Node = [u8; N];
const HEIGHTS: [u8; 3] = [8, 8, 16];
/// Height of each layer's live subtree, bottom layer first.
const LIVE_HEIGHTS: [u8; 3] = [7, 7, 9];
const LIVE_HEIGHT: usize = LIVE_HEIGHTS[HEIGHTS.len() - 1] as usize;
const FORS_TREES: usize = 18;
const FORS_HEIGHT: u32 = 10;
const GRIND_BITS: u32 = 0;
const TOP_HEIGHT: usize = HEIGHTS[HEIGHTS.len() - 1] as usize;
const TOP_LAYER: u32 = (HEIGHTS.len() - 1) as u32;
pub const TOP_LEAVES: u32 = 1 << LIVE_HEIGHT;
/// Derived right siblings above the live subtree, up to the root.
pub const UPPER_SIBLINGS: usize = TOP_HEIGHT - LIVE_HEIGHT;
const WOTS_CHAINS: usize = 53;
const WOTS_DIGIT_BITS: u32 = 3;
const WOTS_LEADING_ZERO_BITS: u32 = 1;
const WOTS_STEPS: u32 = 7;
const WOTS_DIGIT_SUM: u32 = 232;
const WOTS_COUNTER_BYTES: usize = 4;
/// BLAKE2b personalizations of the two message-digest stages and the randomizer.
const MESSAGE_PERSONALIZATION: &[u8; 16] = b"ZPQMSGv1\0\0\0\0\0\0\0\0";
const DIGEST_PERSONALIZATION: &[u8; 16] = b"ZPQDGSv1\0\0\0\0\0\0\0\0";
const RANDOMIZER_PERSONALIZATION: &[u8; 16] = b"ZPQRNDv1\0\0\0\0\0\0\0\0";
/// BLAKE2s personalization of the one-time signature's digit hash.
const WOTS_PERSONALIZATION: &[u8; 8] = b"ZPQWOTv1";
/// BLAKE2b personalization of a pruned subtree's derived root.
const PRUNED_NODE_PERSONALIZATION: &[u8; 16] = b"ZPQPRNv1\0\0\0\0\0\0\0\0";

/// Position bits a randomizer must leave zero: in each layer, the bits that would select a leaf
/// outside the live subtree.
const PRUNED_POSITION_BITS: u32 = {
    let mut mask = 0u32;
    let (mut layer, mut shift) = (0, 0);
    while layer < HEIGHTS.len() {
        let mut bit = LIVE_HEIGHTS[layer] as u32;
        while bit < HEIGHTS[layer] as u32 {
            mask |= 1 << (shift + bit);
            bit += 1;
        }
        shift += HEIGHTS[layer] as u32;
        layer += 1;
    }
    mask
};

const _: () = {
    // The digit reader, the randomizer search and the lower-tree code are written for these.
    assert!(GRIND_BITS == 0);
    assert!(WOTS_LEADING_ZERO_BITS == 1 && WOTS_DIGIT_BITS == 3);
    assert!(WOTS_STEPS == (1 << WOTS_DIGIT_BITS) - 1);
    assert!(WOTS_CHAINS as u32 == (8 * N as u32 - WOTS_LEADING_ZERO_BITS) / WOTS_DIGIT_BITS);
    assert!(HEIGHTS[0] == HEIGHTS[1] && LIVE_HEIGHTS[0] == LIVE_HEIGHTS[1]);
    assert!(LIVE_HEIGHTS[0] + 1 == HEIGHTS[0]);
    assert!(PRUNED_POSITION_BITS == 0xFE00_8080);
};

/// The hash personalizations and the parent hash's name in [`PARAMETER_BLOCK`], in order.
const PARAMETER_LABELS: [&[u8]; 6] = [
    MESSAGE_PERSONALIZATION,
    DIGEST_PERSONALIZATION,
    RANDOMIZER_PERSONALIZATION,
    WOTS_PERSONALIZATION,
    PRUNED_NODE_PERSONALIZATION,
    b"BLAKE2s-256",
];
const PARAMETER_BLOCK_BYTES: usize = {
    let mut bytes = 4 * (5 + 2 * HEIGHTS.len() + 5);
    let mut label = 0;
    while label < PARAMETER_LABELS.len() {
        bytes += 4 + PARAMETER_LABELS[label].len();
        label += 1;
    }
    bytes
};

/// Every parameter and label that decides what a one-time key signs, encoded as in the
/// specification. Seed derivation hashes it, and it must equal [`PUBLISHED_PARAMETER_BLOCK`].
const PARAMETER_BLOCK: [u8; PARAMETER_BLOCK_BYTES] = {
    let mut block = BlockWriter {
        bytes: [0; PARAMETER_BLOCK_BYTES],
        len: 0,
    };
    block.integer(N as u32);
    block.integer(FORS_TREES as u32);
    block.integer(FORS_HEIGHT);
    block.integer(GRIND_BITS);
    block.integer(HEIGHTS.len() as u32);
    let mut layer = 0;
    while layer < HEIGHTS.len() {
        block.integer(HEIGHTS[layer] as u32);
        block.integer(LIVE_HEIGHTS[layer] as u32);
        layer += 1;
    }
    block.integer(WOTS_DIGIT_BITS);
    block.integer(WOTS_CHAINS as u32);
    block.integer(WOTS_DIGIT_SUM);
    block.integer(WOTS_LEADING_ZERO_BITS);
    block.integer(WOTS_COUNTER_BYTES as u32);
    let mut label = 0;
    while label < PARAMETER_LABELS.len() {
        block.label(PARAMETER_LABELS[label]);
        label += 1;
    }
    assert!(block.len == PARAMETER_BLOCK_BYTES);
    let mut at = 0;
    while at < PARAMETER_BLOCK_BYTES {
        assert!(block.bytes[at] == PUBLISHED_PARAMETER_BLOCK[at]);
        at += 1;
    }
    block.bytes
};

/// The same bytes as `PUBLISHED_PARAMETER_BLOCK` in the reference signer (zpq-blake2-160 0.4.0-rc.2).
/// If this fails to compile, the device would derive different keys from the software wallet.
const PUBLISHED_PARAMETER_BLOCK: &[u8; PARAMETER_BLOCK_BYTES] = b"\
    \x00\x00\x00\x14\
    \x00\x00\x00\x12\
    \x00\x00\x00\x0a\
    \x00\x00\x00\x00\
    \x00\x00\x00\x03\
    \x00\x00\x00\x08\
    \x00\x00\x00\x07\
    \x00\x00\x00\x08\
    \x00\x00\x00\x07\
    \x00\x00\x00\x10\
    \x00\x00\x00\x09\
    \x00\x00\x00\x03\
    \x00\x00\x00\x35\
    \x00\x00\x00\xe8\
    \x00\x00\x00\x01\
    \x00\x00\x00\x04\
    \x00\x00\x00\x10ZPQMSGv1\0\0\0\0\0\0\0\0\
    \x00\x00\x00\x10ZPQDGSv1\0\0\0\0\0\0\0\0\
    \x00\x00\x00\x10ZPQRNDv1\0\0\0\0\0\0\0\0\
    \x00\x00\x00\x08ZPQWOTv1\
    \x00\x00\x00\x10ZPQPRNv1\0\0\0\0\0\0\0\0\
    \x00\x00\x00\x0bBLAKE2s-256";

struct BlockWriter {
    bytes: [u8; PARAMETER_BLOCK_BYTES],
    len: usize,
}

impl BlockWriter {
    const fn integer(&mut self, value: u32) {
        let bytes = value.to_be_bytes();
        let mut i = 0;
        while i < bytes.len() {
            self.bytes[self.len] = bytes[i];
            self.len += 1;
            i += 1;
        }
    }

    const fn label(&mut self, label: &[u8]) {
        self.integer(label.len() as u32);
        let mut i = 0;
        while i < label.len() {
            self.bytes[self.len] = label[i];
            self.len += 1;
            i += 1;
        }
    }
}

/// A FIPS 205 hash address (ADRS): layer, tree, type, then three type-specific words.
#[derive(Clone, Copy)]
struct Address([u8; 32]);

impl Address {
    const WOTS_PK: u32 = 1;
    const TREE: u32 = 2;
    const WOTS_PRF: u32 = 5;

    /// The WOTS hash address (type 0) of `tree` in `layer`, key pair zero.
    fn wots(layer: u32, tree: u64) -> Self {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&layer.to_be_bytes());
        bytes[8..16].copy_from_slice(&tree.to_be_bytes());
        Self(bytes)
    }

    fn word(&mut self, at: usize, value: u32) {
        self.0[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn set_key_pair(&mut self, key_pair: u32) {
        self.word(20, key_pair);
    }

    /// The same layer and tree under another type, with the type-specific words cleared except
    /// the key pair when `keep_key_pair`.
    fn retyped(&self, kind: u32, keep_key_pair: bool) -> Self {
        let mut out = *self;
        out.word(16, kind);
        if !keep_key_pair {
            out.word(20, 0);
        }
        out.0[24..].fill(0);
        out
    }

    fn wots_pk(&self) -> Self {
        self.retyped(Self::WOTS_PK, true)
    }

    fn wots_prf(&self) -> Self {
        self.retyped(Self::WOTS_PRF, true)
    }

    fn tree(&self) -> Self {
        self.retyped(Self::TREE, false)
    }

    /// ADRSc = ADRS[3] ‖ ADRS[8..16] ‖ ADRS[19] ‖ ADRS[20..32].
    fn compressed(&self) -> [u8; 22] {
        let mut out = [0; 22];
        out[0] = self.0[3];
        out[1..9].copy_from_slice(&self.0[8..16]);
        out[9] = self.0[19];
        out[10..].copy_from_slice(&self.0[20..]);
        out
    }
}

/// Sets the last two words of a compressed address: for a chain step its chain and step, for a
/// tree node its height and index.
fn set_words(address: &mut [u8; 22], second: u32, third: u32) {
    address[14..18].copy_from_slice(&second.to_be_bytes());
    address[18..].copy_from_slice(&third.to_be_bytes());
}

/// The tree hashes of one key, each over the public seed padded to a block, then an address and
/// nodes. F and H are BLAKE2s-256 and T is BLAKE2b-512, each resumed from its state after the seed
/// block.
struct TreeHash {
    /// The BLAKE2s state after the seed block.
    short: [u32; 8],
    /// The BLAKE2b state after the seed block.
    long: [u64; 8],
}

impl TreeHash {
    fn new(seed: &Node) -> Self {
        let mut scratch = Scratch::new();
        scratch.block[..N].copy_from_slice(seed);
        let mut long = [0; 128];
        long[..N].copy_from_slice(seed);
        Self {
            short: blake2s_midstate(&mut scratch),
            long: blake2b_midstate(&long),
        }
    }

    /// F: one node at `address`.
    #[optimize(speed)]
    fn f(&self, scratch: &mut Scratch, address: &[u8; 22], value: &Node) -> Node {
        scratch.block[..22].copy_from_slice(address);
        scratch.block[22..22 + N].copy_from_slice(value);
        blake2s_node(&self.short, scratch, 22 + N)
    }

    /// H: a parent at `address` from its left and right children.
    #[optimize(speed)]
    fn h(&self, scratch: &mut Scratch, address: &[u8; 22], left: &Node, right: &Node) -> Node {
        scratch.block[..22].copy_from_slice(address);
        scratch.block[22..22 + N].copy_from_slice(left);
        scratch.block[22 + N..22 + 2 * N].copy_from_slice(right);
        blake2s_node(&self.short, scratch, 22 + 2 * N)
    }

    /// F at each step of `steps` along chain `chain`, from `value`. `address` is the one-time
    /// key's chain-step address, whose last two words this sets.
    #[optimize(speed)]
    fn chain(
        &self,
        scratch: &mut Scratch,
        address: &mut [u8; 22],
        chain: u32,
        mut value: Node,
        steps: Range<u32>,
    ) -> Node {
        for step in steps {
            set_words(address, chain, step);
            value = self.f(scratch, address, &value);
        }
        value
    }

    /// T: the hash of `nodes` at `address`.
    #[optimize(speed)]
    fn t(&self, address: &[u8; 22], nodes: &[Node]) -> Node {
        let mut hash = Blake2b::resume(&self.long);
        hash.update(address);
        for node in nodes {
            hash.update(node);
        }
        hash.node()
    }
}

/// SK.seed and SK.prf of a regular key: BLAKE2b-512 keyed by the 40-byte secret over regular mode
/// (0), the secret's role (0 for tree secrets, 1 for randomizers) and the BLAKE2b-512 hash of the
/// parameter block.
fn regular_seeds(secret: &[u8; 2 * N]) -> (Node, Node) {
    let mut parameters = Blake2b::new();
    parameters.update(&PARAMETER_BLOCK);
    let parameters = parameters.finalize();
    let derive = |role: u8| {
        let mut mac = Blake2b::keyed(secret);
        mac.update(&[0, role]);
        mac.update(&parameters);
        mac.node()
    };
    (derive(0), derive(1))
}

/// A key whose secrets are known and whose root is known: computed by [`KeySetup`], or taken from
/// a public key the device authenticated with its tag.
pub struct Key {
    sk_seed: Node,
    sk_prf: Node,
    pk_seed: Node,
    root: Node,
    hash: TreeHash,
}

impl Drop for Key {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
    }
}

impl Key {
    /// The regular key with the given ZIP 32 secret and public seed and a root the caller already
    /// trusts, as `zpq_blake2_160::SigningKey::from_seed(KeyMode::Regular, ..)` would compute it.
    pub fn with_root(secret: &[u8; 2 * N], pk_seed: &Node, root: &Node) -> Self {
        let (sk_seed, sk_prf) = regular_seeds(secret);
        Self {
            sk_seed,
            sk_prf,
            pk_seed: *pk_seed,
            root: *root,
            hash: TreeHash::new(pk_seed),
        }
    }

    /// The root derived for the pruned right subtree at `height` of the tree at `tree`: BLAKE2b-512
    /// keyed by SK.prf and personalized, over the public seed and the compressed address.
    fn surrogate(&self, tree: &Address, height: usize) -> Node {
        let mut address = tree.tree();
        address.word(24, height as u32);
        address.word(28, 1);
        let mut mac = Blake2b::personal(&self.sk_prf, PRUNED_NODE_PERSONALIZATION);
        mac.update(&self.pk_seed);
        mac.update(&address.compressed());
        mac.node()
    }

    /// The derived right siblings from the live subtree's root up to the key's root, lowest first.
    pub fn upper_siblings(&self) -> [u8; UPPER_SIBLINGS * N] {
        let mut out = [0; UPPER_SIBLINGS * N];
        for (i, slot) in out.as_chunks_mut::<N>().0.iter_mut().enumerate() {
            slot.copy_from_slice(&self.surrogate(&Address::wots(TOP_LAYER, 0), LIVE_HEIGHT + i));
        }
        out
    }

    /// The public seed followed by the top tree root.
    pub fn public_key(&self) -> [u8; 2 * N] {
        let mut output = [0; 2 * N];
        output[..N].copy_from_slice(&self.pk_seed);
        output[N..].copy_from_slice(&self.root);
        output
    }

    /// The secret start of chain `chain` of the one-time key whose secret address is `address`.
    #[optimize(speed)]
    fn wots_secret(&self, scratch: &mut Scratch, address: &mut [u8; 22], chain: u32) -> Node {
        set_words(address, chain, 0);
        self.hash.f(scratch, address, &self.sk_seed)
    }

    /// The public leaf of the one-time key at `address`: its 53 chain ends hashed together.
    #[optimize(speed)]
    fn wots_public_key(&self, scratch: &mut Scratch, address: &Address) -> Node {
        let mut secrets = address.wots_prf().compressed();
        let mut steps = address.compressed();
        let mut ends = [[0u8; N]; WOTS_CHAINS];
        for (chain, end) in (0..).zip(ends.iter_mut()) {
            let secret = self.wots_secret(scratch, &mut secrets, chain);
            *end = self
                .hash
                .chain(scratch, &mut steps, chain, secret, 0..WOTS_STEPS);
        }
        self.hash.t(&address.wots_pk().compressed(), &ends)
    }

    #[optimize(speed)]
    fn parent(
        &self,
        scratch: &mut Scratch,
        address: &Address,
        height: u32,
        index: u32,
        left: &Node,
        right: &Node,
    ) -> Node {
        let mut parent = address.tree().compressed();
        set_words(&mut parent, height, index);
        self.hash.h(scratch, &parent, left, right)
    }
}

/// A key whose top tree is still being computed.
///
/// The device does not keep the top tree, and the host needs its public leaves to supply the
/// sibling path of whichever leaf a signature selects. So the leaves leave the device as they are
/// made, and only the nodes needed to reach the root stay behind.
pub struct KeySetup {
    key: Key,
    /// By height, the root of a finished subtree that still waits for its right sibling.
    waiting: [Node; LIVE_HEIGHT],
    next_leaf: u32,
}

impl KeySetup {
    /// Starts the setup of the regular key with the given ZIP 32 secret and public seed, as
    /// `zpq_blake2_160::SigningKey::from_seed(KeyMode::Regular, ..)` does.
    pub fn new(secret: &[u8; 2 * N], pk_seed: &Node) -> Self {
        Self {
            key: Key::with_root(secret, pk_seed, &[0; N]),
            waiting: [[0; N]; LIVE_HEIGHT],
            next_leaf: 0,
        }
    }

    /// Computes the next top-tree leaves in order, as many as fit in `out`, and returns the
    /// number of bytes written. Zero means every leaf has been produced.
    pub fn next_leaves(&mut self, out: &mut [u8]) -> usize {
        let scratch = &mut Scratch::new();
        let address = Address::wots(TOP_LAYER, 0);
        let mut written = 0;
        for slot in out.as_chunks_mut::<N>().0 {
            if self.next_leaf == TOP_LEAVES {
                break;
            }
            let mut leaf_address = address;
            leaf_address.set_key_pair(self.next_leaf);
            let mut node = self.key.wots_public_key(scratch, &leaf_address);
            slot.copy_from_slice(&node);
            written += N;

            // A leaf with an odd index completes a subtree: join it with the subtree waiting on
            // its left, and repeat one level up for as long as the result is a right child.
            let mut index = self.next_leaf;
            let mut height = 0;
            while index & 1 == 1 {
                index >>= 1;
                node = self.key.parent(
                    scratch,
                    &address,
                    height as u32 + 1,
                    index,
                    &self.waiting[height],
                    &node,
                );
                height += 1;
            }
            if height == LIVE_HEIGHT {
                for h in LIVE_HEIGHT..TOP_HEIGHT {
                    let sibling = self.key.surrogate(&address, h);
                    node = self
                        .key
                        .parent(scratch, &address, h as u32 + 1, 0, &node, &sibling);
                }
                self.key.root = node;
            } else {
                self.waiting[height] = node;
            }
            self.next_leaf += 1;
        }
        written
    }

    /// Whether every leaf has been produced, and so the root is known.
    pub fn is_complete(&self) -> bool {
        self.next_leaf == TOP_LEAVES
    }

    /// The key, once every leaf has been produced. It stays in the setup: dropping the setup where
    /// it lies is what wipes the key's secrets.
    pub fn key(&self) -> Option<&Key> {
        self.is_complete().then_some(&self.key)
    }
}

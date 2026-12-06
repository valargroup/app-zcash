//! Bonsai (ZPQ-SHA2-160, regular mode) key setup, ported from the valargroup/bonsai research
//! signer. The device cannot hold a key's top tree, so setup sends its public leaves out as they
//! are made and keeps only the nodes needed to reach the root.
use super::lean::{self, FWords, Prefix256, TWords};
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
const MESSAGE_LABEL: &[u8] = b"ZPQ-SHA2-160/FORS/v1";
const DIGEST_LABEL: &[u8] = b"ZPQ-SHA2-160/DGST/v1";
const WOTS_LABEL: &[u8] = b"ZPQ-SHA2-160/WOTS/v1";
const PRUNED_NODE_LABEL: &[u8] = b"ZPQ-SHA2-160/pruned-node/v1";
/// Label of the secret seed derivation. Its version changes with any change to the construction
/// that [`PARAMETER_BLOCK`] does not describe.
const KEY_LABEL: &[u8] = b"ZPQ-SHA2-160/key/v1";

/// The labels in [`PARAMETER_BLOCK`], in order.
const PARAMETER_LABELS: [&[u8]; 4] = [MESSAGE_LABEL, DIGEST_LABEL, WOTS_LABEL, PRUNED_NODE_LABEL];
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

/// The same bytes as `PUBLISHED_PARAMETER_BLOCK` in the reference signer (zpq-sha2-160 0.2.0).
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
    \x00\x00\x00\x14ZPQ-SHA2-160/FORS/v1\
    \x00\x00\x00\x14ZPQ-SHA2-160/DGST/v1\
    \x00\x00\x00\x14ZPQ-SHA2-160/WOTS/v1\
    \x00\x00\x00\x1bZPQ-SHA2-160/pruned-node/v1";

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

/// The tree hashes of one key. F is SHA-256 and H and T are SHA-512, each over the public seed
/// padded to a block, then an address and nodes. The seed block is compressed once, here.
struct TreeHash {
    /// The SHA-256 state after the seed block.
    short: [u32; 8],
    /// The SHA-512 state after the seed block.
    long: [u64; 8],
}

impl TreeHash {
    fn new(seed: &Node) -> Self {
        let mut padded = [0; 128];
        padded[..N].copy_from_slice(seed);
        let (mut short, mut long) = (lean::SHA256_IV, lean::SHA512_IV);
        lean::compress256(
            &mut short,
            &lean::be32(padded[..64].try_into().unwrap()),
            &mut [0; 64],
        );
        lean::compress512(&mut long, &lean::be64(&padded), &mut [0; 80]);
        Self { short, long }
    }

    /// F over a block of words, with `w` as schedule scratch.
    fn f(&self, block: &FWords, w: &mut [u32; 64]) -> [u32; 5] {
        let mut state = self.short;
        lean::compress256(&mut state, &block.0, w);
        lean::f_output(&state)
    }

    /// F at each step of `steps` along chain `chain`, from `value`. Chain and step numbers stay
    /// below 2^16, so the block's first five words hold only address bytes and one
    /// [`Prefix256`] serves every step.
    fn chain(
        &self,
        block: &mut FWords,
        chain: u32,
        mut value: [u32; 5],
        steps: Range<u32>,
        w: &mut [u32; 64],
    ) -> [u32; 5] {
        block.set(chain, steps.start, &value);
        let prefix = Prefix256::new(&self.short, &block.0);
        for step in steps {
            block.set(chain, step, &value);
            value = lean::f_output(&prefix.compress(&block.0, w));
        }
        value
    }

    /// H over a two-node block of words.
    fn h(&self, block: &TWords) -> [u32; 5] {
        let mut state = self.long;
        lean::compress512(&mut state, &block.0, &mut [0; 80]);
        lean::t_output(&state)
    }

    /// T: the hash of `nodes` at `address`, streamed through 128-byte blocks.
    fn t(&self, address: &[u8; 22], nodes: &[Node]) -> Node {
        let (mut state, mut w) = (self.long, [0; 80]);
        let mut block = [0; 128];
        block[..22].copy_from_slice(address);
        let mut len = 22;
        for node in nodes {
            let mut rest = &node[..];
            while !rest.is_empty() {
                let take = rest.len().min(128 - len);
                block[len..len + take].copy_from_slice(&rest[..take]);
                (len, rest) = (len + take, &rest[take..]);
                if len == 128 {
                    lean::compress512(&mut state, &lean::be64(&block), &mut w);
                    len = 0;
                }
            }
        }
        // The pad byte, then the bit length of the seed block and the input, in the last block.
        block[len..].fill(0);
        block[len] = 0x80;
        if len + 17 > 128 {
            lean::compress512(&mut state, &lean::be64(&block), &mut w);
            block = [0; 128];
        }
        let bits = (128 + 22 + nodes.len() * N) * 8;
        block[112..].copy_from_slice(&(bits as u128).to_be_bytes());
        lean::compress512(&mut state, &lean::be64(&block), &mut w);
        lean::words_node(&lean::t_output(&state))
    }
}

/// SK.seed and SK.prf of a regular key. The HMAC key is both secret inputs, first then second.
/// The message is the key label, regular mode (0), the secret role (0 for tree secrets, 1 for
/// randomizers), then the SHA-512 hash of the parameter block.
fn regular_seeds(first: &Node, second: &Node) -> (Node, Node) {
    let mut key = [0; 2 * N];
    key[..N].copy_from_slice(first);
    key[N..].copy_from_slice(second);
    let mut parameters = lean::Sha512::new();
    parameters.update(&PARAMETER_BLOCK);
    let parameters = parameters.finalize();
    let derive = |role: u8| {
        let mut mac = lean::hmac_sha512(&key, &[KEY_LABEL, &[0, role], &parameters]);
        let node = mac[..N].try_into().unwrap();
        mac.zeroize();
        node
    };
    let seeds = (derive(0), derive(1));
    key.zeroize();
    seeds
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
    /// The root derived for the pruned right subtree at `height` of the top tree. HMAC-SHA-512
    /// under SK.prf of the public seed, the label and the compressed address.
    fn surrogate(&self, height: usize) -> Node {
        let mut address = Address::wots(TOP_LAYER, 0).tree();
        address.word(24, height as u32);
        address.word(28, 1);
        let mac = lean::hmac_sha512(
            &self.sk_prf,
            &[&self.pk_seed, PRUNED_NODE_LABEL, &address.compressed()],
        );
        mac[..N].try_into().unwrap()
    }

    /// The derived right siblings from the live subtree's root up to the key's root, lowest first.
    pub fn upper_siblings(&self) -> [u8; UPPER_SIBLINGS * N] {
        let mut out = [0; UPPER_SIBLINGS * N];
        for (i, slot) in out.as_chunks_mut::<N>().0.iter_mut().enumerate() {
            slot.copy_from_slice(&self.surrogate(LIVE_HEIGHT + i));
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

    /// The public leaf of the one-time key at `address`: its 53 chain ends hashed together. All
    /// secrets come first, each in its chain end's slot, so the plain and the prefix SHA-256 code
    /// take turns in the instruction cache once per key, not once per chain.
    fn wots_public_key(&self, address: &Address) -> Node {
        let sk_seed = lean::node_words(&self.sk_seed);
        let mut secrets = FWords::new(&address.wots_prf().compressed());
        let mut steps = FWords::new(&address.compressed());
        let mut w = [0; 64];
        let mut ends = [[0u8; N]; WOTS_CHAINS];
        for (chain, end) in (0..).zip(ends.iter_mut()) {
            secrets.set(chain, 0, &sk_seed);
            *end = lean::words_node(&self.hash.f(&secrets, &mut w));
        }
        secrets.0.zeroize();
        for (chain, end) in (0..).zip(ends.iter_mut()) {
            let secret = lean::node_words(end);
            let value = self
                .hash
                .chain(&mut steps, chain, secret, 0..WOTS_STEPS, &mut w);
            *end = lean::words_node(&value);
        }
        self.hash.t(&address.wots_pk().compressed(), &ends)
    }

    fn parent(
        &self,
        address: &Address,
        height: u32,
        index: u32,
        left: &Node,
        right: &Node,
    ) -> Node {
        let mut block = TWords::new(&address.tree().compressed());
        block.set(
            height,
            index,
            &lean::node_words(left),
            &lean::node_words(right),
        );
        lean::words_node(&self.hash.h(&block))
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
    /// Starts the setup of the regular key with the given ZIP 32 seeds, as
    /// `zpq_sha2_160::SigningKey::from_seeds(KeyMode::Regular, ..)` does.
    pub fn new(sk_seed: &Node, sk_prf: &Node, pk_seed: &Node) -> Self {
        let (sk_seed, sk_prf) = regular_seeds(sk_seed, sk_prf);
        Self {
            key: Key {
                sk_seed,
                sk_prf,
                pk_seed: *pk_seed,
                root: [0; N],
                hash: TreeHash::new(pk_seed),
            },
            waiting: [[0; N]; LIVE_HEIGHT],
            next_leaf: 0,
        }
    }

    /// Computes the next top-tree leaves in order, as many as fit in `out`, and returns the
    /// number of bytes written. Zero means every leaf has been produced.
    pub fn next_leaves(&mut self, out: &mut [u8]) -> usize {
        let address = Address::wots(TOP_LAYER, 0);
        let mut written = 0;
        for slot in out.as_chunks_mut::<N>().0 {
            if self.next_leaf == TOP_LEAVES {
                break;
            }
            let mut leaf_address = address;
            leaf_address.set_key_pair(self.next_leaf);
            let mut node = self.key.wots_public_key(&leaf_address);
            slot.copy_from_slice(&node);
            written += N;

            // A leaf with an odd index completes a subtree: join it with the subtree waiting on
            // its left, and repeat one level up for as long as the result is a right child.
            let mut index = self.next_leaf;
            let mut height = 0;
            while index & 1 == 1 {
                index >>= 1;
                node = self.key.parent(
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
                    node =
                        self.key
                            .parent(&address, h as u32 + 1, 0, &node, &self.key.surrogate(h));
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

    /// The key, once every leaf has been produced. An incomplete setup is dropped.
    pub fn finish(self) -> Option<Key> {
        self.is_complete().then_some(self.key)
    }
}

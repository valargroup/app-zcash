//! Bonsai (ZPQ-B2SB-160, regular mode) key setup and signing, ported from the valargroup/bonsai
//! Ledger signer and checked against zpq-blake2-160 0.4.0.
//! The device cannot hold a key's top tree, so
//! setup sends its public leaves out as they are made and keeps only the nodes needed to reach the
//! root, and a signature takes the top tree's path from the host. The caller buffers and verifies all pieces
//! before releasing any signature data.
use super::blake2::{Blake2b, Scratch, blake2b_midstate, blake2s_midstate, blake2s_node};
use core::ops::Range;
use zeroize::Zeroize;

pub const N: usize = 20;
pub type Node = [u8; N];
const HEIGHTS: [u8; 3] = [8, 8, 16];
/// Height of each layer's live subtree, bottom layer first.
const LIVE_HEIGHTS: [u8; 3] = [7, 7, 9];
const LIVE_HEIGHT: usize = LIVE_HEIGHTS[HEIGHTS.len() - 1] as usize;
const TOTAL_HEIGHT: u32 = 32;
/// Live height of both lower trees. Each has one derived right sibling, at this height.
const LOWER_LIVE_HEIGHT: u32 = LIVE_HEIGHTS[0] as u32;
const FORS_TREES: usize = 18;
const FORS_HEIGHT: u32 = 10;
const GRIND_BITS: u32 = 0;
const TOP_HEIGHT: usize = HEIGHTS[HEIGHTS.len() - 1] as usize;
const TOP_LAYER: u32 = (HEIGHTS.len() - 1) as u32;
pub const TOP_LEAVES: u32 = 1 << LIVE_HEIGHT;
/// Derived right siblings above the live subtree, up to the root.
pub const UPPER_SIBLINGS: usize = TOP_HEIGHT - LIVE_HEIGHT;
/// The top tree's authentication path of the leaf a signature uses, which the host supplies.
pub const TOP_PATH_BYTES: usize = TOP_HEIGHT * N;
const WOTS_CHAINS: usize = 53;
const WOTS_DIGIT_BITS: u32 = 3;
const WOTS_LEADING_ZERO_BITS: u32 = 1;
const WOTS_STEPS: u32 = 7;
const WOTS_DIGIT_SUM: u32 = 232;
const WOTS_COUNTER_BYTES: usize = 4;
const WOTS_BYTES: usize = WOTS_COUNTER_BYTES + WOTS_CHAINS * N;
/// The largest piece of a signature: a one-time signature.
pub const MAX_PIECE_BYTES: usize = WOTS_BYTES;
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

/// The same bytes as `PUBLISHED_PARAMETER_BLOCK` in the reference signer (zpq-blake2-160 0.4.0).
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
    const FORS_TREE: u32 = 3;
    const FORS_ROOTS: u32 = 4;
    const WOTS_PRF: u32 = 5;
    const FORS_PRF: u32 = 6;

    /// The WOTS hash address (type 0) of `tree` in `layer`, key pair zero.
    fn wots(layer: u32, tree: u64) -> Self {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&layer.to_be_bytes());
        bytes[8..16].copy_from_slice(&tree.to_be_bytes());
        Self(bytes)
    }

    /// The FORS tree address (type 3) of key pair `key_pair` in bottom-layer tree `tree`.
    fn fors(tree: u64, key_pair: u32) -> Self {
        let mut address = Self::wots(0, tree).retyped(Self::FORS_TREE, false);
        address.set_key_pair(key_pair);
        address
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

    fn fors_prf(&self) -> Self {
        self.retyped(Self::FORS_PRF, true)
    }

    fn fors_roots(&self) -> Self {
        self.retyped(Self::FORS_ROOTS, true)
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
            short: blake2s_midstate(&mut scratch, &[0; 8]),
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

    /// The public seed.
    pub fn pk_seed(&self) -> &Node {
        &self.pk_seed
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

/// The digit of every chain, read from the first 160 bits of a digit hash.
fn wots_digits(digest: &Node) -> [u32; WOTS_CHAINS] {
    let mut bytes = digest[1..].iter();
    let mut buffer = u32::from(digest[0] & 0x7f);
    let mut held = 7;
    core::array::from_fn(|_| {
        if held < 3 {
            buffer = (buffer << 8) | u32::from(*bytes.next().unwrap());
            held += 8;
        }
        held -= 3;
        (buffer >> held) & WOTS_STEPS
    })
}

/// `count` bits of `bytes` from bit `start`, most significant first.
fn bits(bytes: &[u8], start: usize, count: usize) -> u32 {
    (start..start + count).fold(0, |acc, i| {
        (acc << 1) | u32::from((bytes[i / 8] >> (7 - i % 8)) & 1)
    })
}

/// Tries randomizer counters from zero until the message digest puts the signature in the live
/// subtrees, as the reference signer does. Returns the randomizer and the first 31 digest bytes.
/// About one try in 512 qualifies. The keyed state is cloned only after the public seed has
/// replaced the key in its buffer. The message is framed with `context` as in FIPS 205: a zero
/// byte, the context's length, the context, then the message. A context over 255 bytes fails.
fn find_randomizer(
    sk_prf: &Node,
    pk_seed: &Node,
    root: &Node,
    context: &[u8],
    message: &[u8],
) -> Option<(Node, [u8; 31])> {
    let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
    let prefix = [0, u8::try_from(context.len()).ok()?];
    let mut mac = Blake2b::personal(sk_prf, RANDOMIZER_PERSONALIZATION);
    for part in [&pk_seed[..], &prefix, context, message] {
        mac.update(part);
    }
    for counter in 0..=u32::MAX {
        let mut candidate = mac.clone();
        candidate.update(&counter.to_be_bytes());
        let randomizer = candidate.node();
        let mut first = Blake2b::personal(&[], MESSAGE_PERSONALIZATION);
        for part in [&randomizer[..], pk_seed, root, &prefix, context, message] {
            first.update(part);
        }
        let mut second = Blake2b::personal(&[], DIGEST_PERSONALIZATION);
        for part in [&randomizer[..], pk_seed, &first.finalize()] {
            second.update(part);
        }
        let digest: [u8; 31] = second.finalize()[..31].try_into().unwrap();
        if bits(&digest, fors_bits, TOTAL_HEIGHT as usize) & PRUNED_POSITION_BITS == 0 {
            return Some((randomizer, digest));
        }
    }
    None
}

/// Signing.
impl Key {
    /// Starts signing `message` under `context`: searches randomizers from counter zero for a
    /// position in the live subtrees.
    pub fn start(&self, context: &[u8], message: &[u8]) -> Option<Stream> {
        let (randomizer, digest) =
            find_randomizer(&self.sk_prf, &self.pk_seed, &self.root, context, message)?;
        Some(Stream {
            randomizer,
            address: bits(
                &digest,
                FORS_TREES * FORS_HEIGHT as usize,
                TOTAL_HEIGHT as usize,
            ),
            digest,
            roots: [[0; N]; FORS_TREES],
            message: [0; N],
            top_path: [0; TOP_PATH_BYTES],
            top_path_received: 0,
            path_accepted: false,
            piece: 0,
        })
    }

    /// Writes the one-time signature of `message` at `address` to `out` and returns the key's
    /// public leaf.
    // Release the chain ends before descending the XMSS authentication path.
    #[inline(never)]
    fn wots_sign(
        &self,
        scratch: &mut Scratch,
        address: &Address,
        message: &Node,
        out: &mut [u8; WOTS_BYTES],
    ) -> Option<Node> {
        let (counter, digits) = self.digit_search(scratch, address, message)?;
        out[..WOTS_COUNTER_BYTES].copy_from_slice(&counter.to_be_bytes());
        let mut secrets = address.wots_prf().compressed();
        let mut steps = address.compressed();
        let mut ends = [[0u8; N]; WOTS_CHAINS];
        let values = out[WOTS_COUNTER_BYTES..].as_chunks_mut::<N>().0;
        for ((chain, end), slot) in (0..).zip(ends.iter_mut()).zip(values) {
            let secret = self.wots_secret(scratch, &mut secrets, chain);
            let digit = digits[chain as usize];
            *slot = self
                .hash
                .chain(scratch, &mut steps, chain, secret, 0..digit);
            *end = self
                .hash
                .chain(scratch, &mut steps, chain, *slot, digit..WOTS_STEPS);
        }
        Some(self.hash.t(&address.wots_pk().compressed(), &ends))
    }

    /// The smallest counter whose digit hash of `message` at `address` has a clear leading bit
    /// and digits that add up to the required sum, with those digits; about one in 4,140
    /// qualifies. The 66-byte input ends with the counter's two low bytes in its second block,
    /// so the first block is compressed once for each value of the two high bytes.
    #[optimize(speed)]
    fn digit_search(
        &self,
        scratch: &mut Scratch,
        address: &Address,
        message: &Node,
    ) -> Option<(u32, [u32; WOTS_CHAINS])> {
        const { assert!(N + 22 + N + WOTS_COUNTER_BYTES == 66) };
        for high in 0..=u16::MAX {
            scratch.block[..20].copy_from_slice(&self.pk_seed);
            scratch.block[20..42].copy_from_slice(&address.compressed());
            scratch.block[42..62].copy_from_slice(message);
            scratch.block[62..].copy_from_slice(&high.to_be_bytes());
            let start = blake2s_midstate(scratch, WOTS_PERSONALIZATION);
            for low in 0..=u16::MAX {
                scratch.block[..2].copy_from_slice(&low.to_be_bytes());
                let hash = blake2s_node(&start, scratch, 2);
                if hash[0] & 0x80 != 0 {
                    continue;
                }
                let digits = wots_digits(&hash);
                if digits.iter().sum::<u32>() == WOTS_DIGIT_SUM {
                    return Some(((u32::from(high) << 16) | u32::from(low), digits));
                }
            }
        }
        None
    }

    /// The node at `height` and `index` of a lower tree, whose right half above the live subtree
    /// is a derived sibling.
    fn xmss_node(&self, scratch: &mut Scratch, address: &Address, height: u32, index: u32) -> Node {
        if height == LOWER_LIVE_HEIGHT && index == 1 {
            return self.surrogate(address, LOWER_LIVE_HEIGHT as usize);
        }
        if height == 0 {
            let mut leaf = *address;
            leaf.set_key_pair(index);
            return self.wots_public_key(scratch, &leaf);
        }
        let left = self.xmss_node(scratch, address, height - 1, index * 2);
        let right = self.xmss_node(scratch, address, height - 1, index * 2 + 1);
        self.parent(scratch, address, height, index, &left, &right)
    }

    /// The parent of `value` at `height` and `index` and its sibling.
    fn join(
        &self,
        scratch: &mut Scratch,
        address: &Address,
        height: u32,
        index: u32,
        value: &Node,
        sibling: &Node,
    ) -> Node {
        if index & 1 == 0 {
            self.parent(scratch, address, height + 1, index >> 1, value, sibling)
        } else {
            self.parent(scratch, address, height + 1, index >> 1, sibling, value)
        }
    }
}

/// A signature in progress. It waits for the top tree's path of its leaf, then gives out its
/// pieces in order.
pub struct Stream {
    randomizer: Node,
    digest: [u8; 31],
    /// The signature's position across all layers, bottom layer first in the low bits.
    address: u32,
    roots: [Node; FORS_TREES],
    /// The node the next layer signs.
    message: Node,
    top_path: [u8; TOP_PATH_BYTES],
    top_path_received: usize,
    path_accepted: bool,
    piece: usize,
}

impl Stream {
    /// The top-tree leaf whose path the host must provide.
    pub fn top_index(&self) -> u16 {
        // The top tree is 16 high, so the index fits.
        (self.address >> (TOTAL_HEIGHT - TOP_HEIGHT as u32)) as u16
    }

    /// Takes the next part of the top path. The last part completes it, and the path is accepted
    /// only if it hashes to the key's root. Refuses a part once pieces have gone out.
    pub fn accept_top_path(&mut self, key: &Key, chunk: &[u8], more: bool) -> bool {
        if self.piece != 0 {
            return false;
        }
        self.path_accepted = false;
        let end = self.top_path_received + chunk.len();
        if chunk.is_empty() || (more && end >= TOP_PATH_BYTES) || (!more && end != TOP_PATH_BYTES) {
            self.top_path_received = 0;
            return false;
        }
        self.top_path[self.top_path_received..end].copy_from_slice(chunk);
        if more {
            self.top_path_received = end;
            return true;
        }
        self.top_path_received = 0;

        let mut address = Address::wots(TOP_LAYER, 0);
        let leaf = u32::from(self.top_index());
        address.set_key_pair(leaf);
        let scratch = &mut Scratch::new();
        let mut node = key.wots_public_key(scratch, &address);
        for (height, sibling) in (0..).zip(self.top_path.as_chunks::<N>().0) {
            node = key.join(scratch, &address, height, leaf >> height, &node, sibling);
        }
        self.path_accepted = node == key.root;
        self.path_accepted
    }

    /// Writes the next piece to `out` and returns its length, 0 once the signature is complete.
    /// `None` before the top path is accepted.
    // Keep the signer stack separate from the reference verifier on Nano X.
    #[inline(never)]
    pub fn next_piece(&mut self, key: &Key, out: &mut [u8; MAX_PIECE_BYTES]) -> Option<usize> {
        if !self.path_accepted {
            return None;
        }
        // The randomizer, the FORS proofs, then a one-time signature and a path per layer.
        if self.piece >= 1 + FORS_TREES + 2 * HEIGHTS.len() {
            return Some(0);
        }
        let scratch = &mut Scratch::new();
        let size = if self.piece == 0 {
            out[..N].copy_from_slice(&self.randomizer);
            N
        } else if self.piece <= FORS_TREES {
            self.fors_piece(scratch, key, self.piece - 1, out);
            (FORS_HEIGHT as usize + 1) * N
        } else {
            self.xmss_piece(scratch, key, self.piece - FORS_TREES - 1, out)?
        };
        self.piece += 1;
        Some(size)
    }

    /// Writes FORS tree `tree`'s secret for the signed leaf and that leaf's path. The tree's
    /// 1,024 leaves are hashed into a stack of subtree roots as they are made, keeping each path
    /// node as it appears. After the last tree, compresses the roots into the node the bottom
    /// layer signs.
    fn fors_piece(&mut self, scratch: &mut Scratch, key: &Key, tree: usize, out: &mut [u8]) {
        let height = FORS_HEIGHT as usize;
        let leaf = bits(&self.digest, tree * height, height);
        // FORS nodes are numbered across all FORS trees.
        let first = (tree as u32) << FORS_HEIGHT;
        let bottom_height = HEIGHTS[0];
        let address = Address::fors(
            u64::from(self.address >> bottom_height),
            self.address & ((1 << bottom_height) - 1),
        );
        let hash = &key.hash;
        let mut secrets = address.fors_prf().compressed();
        let mut leaves = address.compressed();
        let mut parents = address.compressed();
        let (secret_out, path) = out.split_at_mut(N);
        let mut stack = [[0; N]; FORS_HEIGHT as usize + 1];
        let mut depth = 0;
        for i in 0..1 << FORS_HEIGHT {
            set_words(&mut secrets, 0, first + i);
            let mut secret = hash.f(scratch, &secrets, &key.sk_seed);
            if i == leaf {
                secret_out.copy_from_slice(&secret);
            }
            set_words(&mut leaves, 0, first + i);
            let mut node = hash.f(scratch, &leaves, &secret);
            secret.zeroize();
            // While the node is a right child, join it with the subtree root on its left.
            let (mut z, mut index) = (0, i);
            loop {
                if index == (leaf >> z) ^ 1 {
                    path[z * N..(z + 1) * N].copy_from_slice(&node);
                }
                if index & 1 == 0 {
                    break;
                }
                depth -= 1;
                z += 1;
                index >>= 1;
                // `z` is at most the FORS height, 10.
                set_words(&mut parents, z as u32, (first >> z) + index);
                node = hash.h(scratch, &parents, &stack[depth], &node);
            }
            stack[depth] = node;
            depth += 1;
        }
        self.roots[tree] = stack[0];
        if tree + 1 == FORS_TREES {
            self.message = hash.t(&address.fors_roots().compressed(), &self.roots);
        }
    }

    /// Writes layer `piece / 2`'s one-time signature (even pieces) or its path (odd pieces). The
    /// top layer's path is the one the host supplied.
    fn xmss_piece(
        &mut self,
        scratch: &mut Scratch,
        key: &Key,
        piece: usize,
        out: &mut [u8; MAX_PIECE_BYTES],
    ) -> Option<usize> {
        let path_piece = piece % 2 == 1;
        let layer = piece / 2;
        let height = u32::from(*HEIGHTS.get(layer)?);
        let shift: u32 = HEIGHTS[..layer].iter().copied().map(u32::from).sum();
        let index = self.address >> shift;
        let leaf = index & ((1 << height) - 1);
        // `layer` is below 3.
        let mut address = Address::wots(layer as u32, u64::from(index >> height));
        address.set_key_pair(leaf);
        if !path_piece {
            self.message = key.wots_sign(scratch, &address, &self.message, out)?;
            return Some(WOTS_BYTES);
        }
        let bytes = height as usize * N;
        if layer + 1 == HEIGHTS.len() {
            out[..bytes].copy_from_slice(&self.top_path);
        } else {
            let mut node = self.message;
            for level in 0..height {
                let sibling = key.xmss_node(scratch, &address, level, (leaf >> level) ^ 1);
                let offset = level as usize * N;
                out[offset..offset + N].copy_from_slice(&sibling);
                node = key.join(scratch, &address, level, leaf >> level, &node, &sibling);
            }
            self.message = node;
        }
        Some(bytes)
    }
}

"""ZPQ-B2SB-160 verifier, copied from `host/verify.py` of the published zpq-blake2-160 0.4.0-rc.1
crate (valargroup/bonsai commit ee1a5e4), the version Common verifies. Apache-2.0. Reformatted
by the repo's formatter, otherwise unchanged below this docstring."""
import hashlib
import struct

NODE_BYTES = 20
HEIGHTS = (16, 8, 8)  # Top first.
MESSAGE_LABEL = b"ZPQ-B2SB-160/FORS/v1"
DIGEST_LABEL = b"ZPQ-B2SB-160/DGST/v1"
WOTS_LABEL = b"ZPQ-B2SB-160/WOTS/v1"
WOTS_CHAINS = 53        # Base-8 digits of a 160-bit hash, after the required leading zero bit.
WOTS_DIGIT_SUM = 232    # Required sum of those digits, which replaces a checksum.
WOTS_COUNTER_BYTES = 4
WOTS_BYTES = WOTS_COUNTER_BYTES + WOTS_CHAINS * NODE_BYTES
SIGNATURE_BYTES = 7812
FORS_HEIGHT = 10
FORS_TREES = 18

def address(layer, tree, kind, first=0, second=0, third=0):
    return struct.pack(">BQBIII", layer, tree, kind, first, second, third)


def seeded_hash(seed_bytes, hash_function, block_size):
    prefix = hash_function(seed_bytes.ljust(block_size, b"\0"))

    def digest(adrs, data):
        state = prefix.copy()
        state.update(adrs)
        state.update(data)
        return state.digest()[:NODE_BYTES]

    return digest


def tree_hashes(seed_bytes):
    return (seeded_hash(seed_bytes, hashlib.blake2s, 64),
            seeded_hash(seed_bytes, hashlib.blake2b, 128))


def message_hash(randomizer, public_key, message):
    """D, after the first stage I. Each stage starts with its own label; only I takes the message."""
    first_stage = hashlib.blake2b(MESSAGE_LABEL + randomizer + public_key + message).digest()
    return hashlib.blake2b(DIGEST_LABEL + randomizer + public_key[:NODE_BYTES] + first_stage
                          + bytes(4)).digest()


def message_digest(randomizer, public_key, message):
    """The FORS indices and the position, as the leading bits of D."""
    digest = message_hash(randomizer, public_key, message)
    return int.from_bytes(digest, "big") >> (512 - (FORS_HEIGHT * FORS_TREES + sum(HEIGHTS)))


def chain(hash256, layer, tree, leaf, chain_index, value, start, end):
    for step in range(start, end):
        value = hash256(address(layer, tree, 0, leaf, chain_index, step), value)
    return value


def wots_digits(pk_seed, layer, tree, leaf, node, counter):
    """Base-8 digits, most significant first, of the hash of a signed node and a counter."""
    data = WOTS_LABEL + pk_seed + address(layer, tree, 0, leaf) + node + counter
    value = int.from_bytes(hashlib.blake2s(data).digest()[:NODE_BYTES], "big")
    if value >> (3 * WOTS_CHAINS):
        return None
    return [(value >> (i * 3)) & 7 for i in reversed(range(WOTS_CHAINS))]


def verify(public_key, message, signature):
    """Recover the root using only the signed message and public data."""
    if len(public_key) != 2 * NODE_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    pk_seed, root = public_key[:NODE_BYTES], public_key[NODE_BYTES:]
    hash256, hash512 = tree_hashes(pk_seed)
    digest = message_digest(signature[:NODE_BYTES], public_key, message)
    heights = HEIGHTS
    height = sum(heights)
    fors_height = FORS_HEIGHT
    digest_bits = FORS_TREES * fors_height + height
    index = digest & ((1 << height) - 1)

    at = NODE_BYTES
    fors_tree, fors_leaf = divmod(index, 1 << heights[-1])
    roots = []
    for tree_number in range(FORS_TREES):
        shift = digest_bits - fors_height * (tree_number + 1)
        leaf_index = (digest >> shift) & ((1 << fors_height) - 1)
        absolute = (tree_number << fors_height) + leaf_index
        value = hash256(address(0, fors_tree, 3, fors_leaf, 0, absolute), signature[at:at + NODE_BYTES])
        at += NODE_BYTES
        for height in range(1, fors_height + 1):
            sibling = signature[at:at + NODE_BYTES]
            at += NODE_BYTES
            pair = (sibling + value) if absolute & 1 else (value + sibling)
            absolute >>= 1
            value = hash256(address(0, fors_tree, 3, fors_leaf, height, absolute), pair)
        roots.append(value)
    value = hash512(address(0, fors_tree, 4, fors_leaf), b"".join(roots))

    for layer, tree_height in enumerate(reversed(heights)):
        tree, leaf = divmod(index, 1 << tree_height)
        counter = signature[at:at + WOTS_COUNTER_BYTES]
        at += WOTS_COUNTER_BYTES
        digits = wots_digits(pk_seed, layer, tree, leaf, value, counter)
        if digits is None or sum(digits) != WOTS_DIGIT_SUM:
            return False
        endpoints = []
        for chain_index, digit in enumerate(digits):
            element = signature[at:at + NODE_BYTES]
            at += NODE_BYTES
            endpoints.append(
                chain(hash256, layer, tree, leaf, chain_index, element, digit, 7)
            )
        value = hash512(address(layer, tree, 1, leaf), b"".join(endpoints))
        for height in range(1, tree_height + 1):
            sibling = signature[at:at + NODE_BYTES]
            at += NODE_BYTES
            pair = (sibling + value) if leaf & 1 else (value + sibling)
            leaf >>= 1
            value = hash256(address(layer, tree, 2, 0, height, leaf), pair)
        index = tree
    return value == root and at == len(signature)

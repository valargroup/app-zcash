"""Host side of Bonsai key setup: rebuilds a key's top tree from the leaves the device sends.

The hashes follow the ZPQ-B2SB-160 reference verifier (valargroup/bonsai `host/verify.py`). They
need only the public seed, so the host checks the device's public key without any secret.
"""

import hashlib
import struct
from dataclasses import dataclass

from .zcash_command_sender import CLA, P1, GetVkMode, InsType, ZcashCommandSender

NODE_BYTES = 20
TOP_LAYER = 2
TOP_HEIGHT = 16
# The device computes the leaves of the top tree's live subtree, below this height.
LIVE_HEIGHT = 9
TOP_LEAVES = 1 << LIVE_HEIGHT
UPPER_SIBLINGS = TOP_HEIGHT - LIVE_HEIGHT
LEAVES_PER_PAGE = 12
TAG_BYTES = 32
TREE_NODE = 2


def address(layer: int, tree: int, kind: int, first: int = 0, second: int = 0, third: int = 0) -> bytes:
    """The 32-byte hash address."""
    return struct.pack(">BQBIII", layer, tree, kind, first, second, third)


def parent_hash(pk_seed: bytes):
    """H: BLAKE2s-256 over the public seed padded to a block, an address and two child nodes."""
    prefix = hashlib.blake2s(pk_seed.ljust(64, b"\0"))

    def digest(adrs: bytes, data: bytes) -> bytes:
        state = prefix.copy()
        state.update(adrs + data)
        return state.digest()[:NODE_BYTES]

    return digest


@dataclass
class BonsaiKey:
    public_key: bytes
    tag: bytes
    # levels[h] holds the top tree's nodes at height h, from the leaves to the root.
    levels: list[list[bytes]]


def top_tree(public_key: bytes, leaves: list[bytes], upper: list[bytes]) -> list[list[bytes]]:
    """The top tree's levels, from the live leaves and the derived siblings above them. Raises
    when they don't hash to the public key's root."""
    parent = parent_hash(public_key[:NODE_BYTES])
    levels = [leaves]
    for height in range(1, LIVE_HEIGHT + 1):
        nodes = levels[-1]
        levels.append(
            [
                parent(address(TOP_LAYER, 0, TREE_NODE, 0, height, i // 2), nodes[i] + nodes[i + 1])
                for i in range(0, len(nodes), 2)
            ]
        )
    for sibling in upper:
        levels[-1].append(sibling)
        height = len(levels)
        levels.append([parent(address(TOP_LAYER, 0, TREE_NODE, 0, height, 0), b"".join(levels[-1]))])
    if levels[-1][0] != public_key[NODE_BYTES:]:
        raise ValueError("top leaves do not hash to the device's public key")
    return levels


def set_up_key(client: ZcashCommandSender, account: int, index: int) -> BonsaiKey:
    """Sets up key `index` of `account` on the device and checks its top tree."""
    client.bonsai_key_setup(account, index)
    raw = b"".join(client.bonsai_top_leaves().data for _ in range(-(-TOP_LEAVES // LEAVES_PER_PAGE)))
    return decode_key(raw, client.bonsai_key().data)


def export_first_key(client: ZcashCommandSender) -> BonsaiKey:
    """Collect the first mainnet receiving key in the same review as the viewing key."""
    with client.get_vk_with_confirmation("m/32'/133'/0'", client.review_export, GetVkMode.ACCOUNT, "m/44'/133'/0'") as response:
        assert response is not None
        first = response.data
    assert first[:12] == struct.pack(">III", 133, 0, 0)
    stream = first[12:28]
    page = 1

    def more():
        nonlocal page
        data = stream + bytes([page])
        page += 1
        return client.backend.exchange(
            cla=CLA, ins=InsType.GET_VK, p1=P1.P1_GET_VK_CONTINUE, p2=GetVkMode.ACCOUNT, data=data
        ).data

    size = int.from_bytes(first[28:30], "big")
    viewing_key = first[30:]
    while len(viewing_key) < size:
        viewing_key += more()
    assert len(viewing_key) == size
    raw = b"".join(more() for _ in range(-(-TOP_LEAVES // LEAVES_PER_PAGE)))
    key = decode_key(raw, more())
    client.backend.wait_for_home_screen()
    return key


def decode_key(raw: bytes, reply: bytes) -> BonsaiKey:
    leaves = [raw[i : i + NODE_BYTES] for i in range(0, len(raw), NODE_BYTES)]
    if len(leaves) != TOP_LEAVES:
        raise ValueError(f"device sent {len(leaves)} leaves")
    if len(reply) != (2 + UPPER_SIBLINGS) * NODE_BYTES + TAG_BYTES:
        raise ValueError("invalid key reply")
    public_key = reply[: 2 * NODE_BYTES]
    upper = [reply[at : at + NODE_BYTES] for at in range(2 * NODE_BYTES, (2 + UPPER_SIBLINGS) * NODE_BYTES, NODE_BYTES)]
    return BonsaiKey(public_key, reply[-TAG_BYTES:], top_tree(public_key, leaves, upper))


PATH_CHUNK_BYTES = 255


def top_path(key: BonsaiKey, leaf: int) -> bytes:
    """The siblings from top-tree leaf `leaf` up to the root, bottom first."""
    return b"".join(key.levels[height][(leaf >> height) ^ 1] for height in range(TOP_HEIGHT))


def sign_pq_input(client: ZcashCommandSender, key: BonsaiKey, input_index: int) -> bytes:
    """Signs PQ input `input_index` of the approved PCZT with `key`, sending the top path the device
    asks for, and returns the whole signature."""
    leaf = int.from_bytes(client.pczt_sign_pq(input_index).data, "big")
    path = top_path(key, leaf)
    for at in range(0, len(path), PATH_CHUNK_BYTES):
        client.pczt_sign_pq_path(path[at : at + PATH_CHUNK_BYTES], more=at + PATH_CHUNK_BYTES < len(path))
    signature = b""
    while chunk := client.pczt_sign_pq_next().data:
        signature += chunk
    return signature
